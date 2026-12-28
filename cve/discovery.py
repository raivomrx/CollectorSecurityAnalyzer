"""Independent product discovery and per-installation source resolution."""

from dataclasses import dataclass, replace
from datetime import datetime, timedelta, timezone
from pathlib import Path
import re
import zlib

from cve.cna_applicability import evaluate_cna_applicability
from cve.cpe_resolver import parse_cpe23_components
from cve.discovery_advisories import advisory_outcome, cvss_fields, valid_target
from cve.discovery_identity import CNA_FAMILIES, MSRC_FAMILIES, NUGET_RUNTIME_PACKAGES, DiscoveryIdentity, cna_family, discovery_identity
from cve.discovery_snapshot import CVE_ID, MAX_FAMILY_ROWS, SNAPSHOT_DIRECTORY, SOURCE_FILES, load_snapshot, safe_https, utc_date
from cve.environment import architecture_identity, platform_matches
from cve.exceptions import CveProductDeadline
from cve.models import ApplicabilityStatus as Status, CveAssessment, CveDataQuality, CveRecord
from cve.providers.cve_program import parse_cna_affected
from cve.vendor_identity import DELL_PRODUCTS, EUVD_FAMILIES, NVIDIA_PRODUCTS
from software.ecosystem import CATALOG
from software.version import compare_applicability_versions


_STABLE_NODE = re.compile(r"(0|[1-9]\d{0,8})\.(0|[1-9]\d{0,8})\.(0|[1-9]\d{0,8})", re.ASCII)
_STALE_AGE = timedelta(days=14)
_PACKAGE_FAMILIES = frozenset({*CATALOG, *(family for family, _ in NUGET_RUNTIME_PACKAGES.values())})
_PACKAGE_PROVIDERS = frozenset({"OSV", "GITHUB_ADVISORY"})
_SOURCE_FAMILIES = {
    "CVE_LIST_CNA": CNA_FAMILIES, "NODEJS_VENDOR": frozenset({"nodejs"}), "MSRC": MSRC_FAMILIES,
    "OSV": _PACKAGE_FAMILIES, "GITHUB_ADVISORY": _PACKAGE_FAMILIES,
    "ENISA_EUVD": EUVD_FAMILIES, "DELL_DSA": frozenset(DELL_PRODUCTS.values()),
    "NVIDIA_BULLETINS": frozenset(NVIDIA_PRODUCTS.values()),
}
_NORMALIZED_PROVIDERS = _SOURCE_FAMILIES.keys() - {"CVE_LIST_CNA", "NODEJS_VENDOR"}


@dataclass(slots=True)
class DiscoveryResult:
    identity: DiscoveryIdentity | None
    rows: list[CveAssessment]
    lookups: list[dict]


class ProductDiscovery:
    """Query versioned product indexes. Public data is read once per scan."""

    def __init__(self, directory: Path = SNAPSHOT_DIRECTORY, *, now=None):
        self.now = now or datetime.now(timezone.utc)
        self.snapshots = {}
        self.revisions = {}
        for provider, file in SOURCE_FILES.items():
            try:
                document, digest = load_snapshot(directory / file, provider)
                if utc_date(document["snapshotAt"]) > self.now:
                    raise ValueError("Snapshot date in the future")
            except (OSError, EOFError, ValueError, RecursionError, zlib.error):
                continue
            self.snapshots[provider] = document
            self.revisions[provider] = digest
        cna = self.snapshots.get("CVE_LIST_CNA", {})
        fresh = cna and self.now - utc_date(cna["snapshotAt"]) <= _STALE_AGE
        self.rejected = frozenset(cna.get("rejected", [])) if fresh else frozenset()

    def checkpoint_scope(self):
        return {
            provider: {"sha256": self.revisions[provider],
                       "stale": self.now - utc_date(snapshot["snapshotAt"]) > _STALE_AGE}
            for provider, snapshot in self.snapshots.items()
        }

    def lookup(self, software, operating_system, control):
        identity = discovery_identity(software, operating_system)
        result = DiscoveryResult(identity, [], [])
        for provider, families in _SOURCE_FAMILIES.items():
            trace = {"provider": provider, "status": "NOT_ATTEMPTED", "records": 0}
            result.lookups.append(trace)
            if identity is None or identity.family not in families:
                trace["reason"] = "IDENTITY_OUTSIDE_SOURCE_SCOPE"
                continue
            if provider in _PACKAGE_PROVIDERS and not identity.package:
                trace["reason"] = "PACKAGE_IDENTITY_UNVERIFIED"
                continue
            snapshot = self.snapshots.get(provider)
            if snapshot is None:
                trace.update(status="FAILED", reason="SNAPSHOT_UNAVAILABLE")
                continue
            trace.update(snapshotAt=snapshot["snapshotAt"], revision=snapshot["revision"],
                         scope=identity.family, indexSha256=self.revisions[provider])
            if snapshot.get("datasetScope"):
                trace["datasetScope"] = snapshot["datasetScope"]
            key = identity.package if provider in _PACKAGE_PROVIDERS else identity.family
            if key not in snapshot["products"]:
                trace["reason"] = "FAMILY_UNAVAILABLE_IN_SNAPSHOT"
                continue
            records = snapshot["products"][key]
            if provider == "MSRC" and identity.version.interpreted and not identity.version.reason:
                version = identity.version.interpreted
                records = [row for row in records if _may_cover_branch(row, version)]
                if not records:
                    trace["reason"] = "RELEASE_BRANCH_NOT_COVERED"
            stale = self.now - utc_date(snapshot["snapshotAt"]) > _STALE_AGE
            trace["status"] = "STALE" if stale else "COMPLETE" if records else "EMPTY"
            first = len(result.rows)
            for record in records[:MAX_FAMILY_ROWS]:
                try:
                    control.check()
                except CveProductDeadline:
                    trace.update(status="PARTIAL", reason="SOURCE_LOOKUP_DEADLINE")
                    break
                cve = record.get("id")
                if not isinstance(cve, str) or not CVE_ID.fullmatch(cve):
                    trace.update(status="PARTIAL", reason="MALFORMED_ADVISORY")
                    continue
                if (provider == "CVE_LIST_CNA" and not isinstance(record.get("affected"), list)
                        or provider == "NODEJS_VENDOR" and not all(isinstance(record.get(field), str) for field in ("affected", "fixed"))
                        or provider in _NORMALIZED_PROVIDERS and (
                            not isinstance(record.get("targets"), list) or not record["targets"]
                            or not all(map(valid_target, record["targets"])))):
                    trace.update(status="PARTIAL", reason="MALFORMED_ADVISORY")
                    continue
                trace["records"] += 1
                if cve in self.rejected:
                    continue
                if provider == "CVE_LIST_CNA":
                    outcome = _cna_outcome(software, identity, record)
                elif provider == "NODEJS_VENDOR":
                    outcome = _node_outcome(identity, record)
                else:
                    outcome = advisory_outcome(identity, record)
                if outcome is None:
                    if provider == "CVE_LIST_CNA":
                        trace.update(status="PARTIAL", reason="UNRESOLVED_CNA_SCOPE")
                    continue
                status, reason, code, fixed, ranges = outcome
                if stale and status == Status.NOT_AFFECTED:
                    continue
                if stale and status != Status.NOT_EVALUATED:
                    status, reason, code = Status.POSSIBLY_AFFECTED, "Advisory snapshot requires refresh", "PROVIDER_STALE"
                result.rows.append(_assessment(software, identity, provider, record, trace,
                                               status, reason, code, fixed, ranges, stale))
            if len(records) > MAX_FAMILY_ROWS:
                trace.update(status="PARTIAL", reason="SOURCE_RECORD_LIMIT")
            if trace["status"] in {"EMPTY", "COMPLETE"} and snapshot.get("datasetScope", {}).get("truncatedProducts"):
                trace.update(status="PARTIAL", reason="UPSTREAM_QUERY_LIMIT")
            if (trace["status"] in {"EMPTY", "COMPLETE"} and _covers_release(snapshot, identity)
                    and trace.get("reason") != "RELEASE_BRANCH_NOT_COVERED"
                    and all(row.applicability in {Status.AFFECTED, Status.NOT_AFFECTED}
                            for row in result.rows[first:])):
                trace["applicabilityScopeComplete"] = True
                break
        return result


def _covers_release(snapshot, identity):
    """Only explicit complete Windows coverage of the exact variant can prove absence."""
    scope = snapshot.get("datasetScope", {})
    releases = scope.get("completeWindowsReleases", [])
    version = identity.version.interpreted
    if not version or identity.version.reason or not identity.architecture or not isinstance(releases, list):
        return False
    if compare_applicability_versions(version, version, identity.version.scheme).order != 0:
        return False
    return any(isinstance(item, dict) and item.get("family") == identity.family
               and item.get("version") == version and item.get("architecture") == identity.architecture
               and item.get("package") == identity.package and item.get("complete") is True
               for item in releases)


def _may_cover_branch(record, version):
    targets = record.get("targets")
    return not isinstance(targets, list) or not targets or any(
        not valid_target(row) or not row.get("branch") or version.startswith(row["branch"] + ".") for row in targets
    )


def _known_constraints(identity, item):
    """Preserve structured constraints when an advisory happens to include CPEs."""
    conditional = any(item.get(key) for key in ("programFiles", "programRoutines", "modules",
                                                "packageName", "packageURL", "collectionURL"))
    cpes = item.get("cpes", [])
    if not isinstance(cpes, list):
        return None
    cpe_scopes = []
    for value in cpes:
        cpe = parse_cpe23_components(value) if isinstance(value, str) else None
        if cpe is None:
            cpe_scopes.append(None)
            continue
        target = None if cpe.target_sw == "-" else (
            True if cpe.target_sw == "*" else platform_matches(cpe.target_sw, identity.operating_system, exact_product=True)
        )
        arch = architecture_identity(cpe.target_hw)
        architecture = (True if cpe.target_hw == "*" else arch == identity.architecture
                        if arch and identity.architecture else None)
        if target is False or architecture is False:
            cpe_scopes.append(False)
            continue
        conditional_fields = (cpe.version, cpe.update, cpe.edition, cpe.language, cpe.sw_edition, cpe.other)
        cpe_scopes.append(True if target is True and architecture is True
                          and all(value == "*" for value in conditional_fields) else None)
    if cpe_scopes and all(value is False for value in cpe_scopes):
        return False
    if conditional or (cpe_scopes and not all(value is True for value in cpe_scopes)):
        return None
    return True


def _cna_outcome(software, identity, record):
    if not record["affected"]:
        return None
    scoped = []
    pending = []
    exclusions = []
    for item in record["affected"]:
        authority = record.get("authority")
        if not isinstance(item, dict) or not isinstance(authority, str):
            return None
        if cna_family(authority, str(item.get("vendor", "")), str(item.get("product", ""))) != identity.family:
            return None
        versions, platforms = item.get("versions", []), item.get("platforms", [])
        if (not isinstance(platforms, list) or not all(isinstance(p, str) for p in platforms)
                or not isinstance(versions, list) or any(
                    not isinstance(v, dict) or not isinstance(v.get("version"), str)
                    or not isinstance(v.get("changes", []), list)
                    or not all(isinstance(change, dict) for change in v.get("changes", [])) for v in versions)):
            return None
        # Registry view alone cannot prove the bitness of a per-user app.
        use_product = replace(software, architecture=identity.architecture if software.scope == "MACHINE" else None)
        state = _known_constraints(replace(identity, architecture=use_product.architecture), item)
        ranges = parse_cna_affected([{**item, "vendor": software.normalized_vendor,
                                     "product": software.normalized_product}])
        if authority.casefold() == "microsoft":
            ranges = [replace(row, version_type="numeric") if row.version_type == "custom" else row for row in ranges]
        if authority.casefold() == "psf" and identity.family == "cpython":
            ranges = [
                replace(row, version_type="cpython",
                        version="*" if row.version == "0" and (row.less_than or row.less_than_or_equal) else row.version)
                if row.version_type in {"python", "pep440", "cpython"} else row
                for row in ranges
            ]
        if state is False:
            exclusions.extend(ranges)
        elif state is True:
            scoped.extend(ranges)
        else:
            pending.extend(ranges)
    status, reason, _ = evaluate_cna_applicability(use_product, scoped, identity.operating_system)
    version_possible, _, _ = evaluate_cna_applicability(
        use_product, [replace(row, platforms=[], modules=[]) for row in (*scoped, *pending)],
        identity.operating_system,
    )
    if status == Status.AFFECTED and not pending:
        code = "CNA_PRODUCT_AFFECTED"
    elif version_possible == Status.AFFECTED and (pending or status == Status.NOT_EVALUATED):
        status, reason, code = (Status.POSSIBLY_AFFECTED, "The CNA version range matches; platform or advisory conditions require verification",
                                "ADVISORY_CONDITIONS_UNRESOLVED")
    elif (version_possible == Status.NOT_AFFECTED or
          not pending and (status == Status.NOT_AFFECTED or exclusions and not scoped)):
        status, reason, code = Status.NOT_AFFECTED, reason if scoped else "Advisory platform or architecture is disjoint", "CNA_EXPLICIT_EXCLUSION"
    elif scoped or pending:
        code = reason.partition(":")[0]
        if code in {"MISSING_AUTHORITATIVE_PRODUCT_MAPPING", "APPLICABILITY_INCOMPLETE"}:
            code = "ADVISORY_CONDITIONS_UNRESOLVED"
        elif not re.fullmatch(r"[A-Z_]+", code):
            code = "ADVISORY_CONDITIONS_UNRESOLVED"
        status = Status.POSSIBLY_AFFECTED
    else:
        return None
    evidence = [{"start": row.version, "lessThan": row.less_than, "lessThanOrEqual": row.less_than_or_equal,
                 "scheme": row.version_type or identity.version.scheme, "status": row.status,
                 "defaultStatus": row.default_status, "changes": row.changes, "platforms": row.platforms,
                 "modules": row.modules} for row in (*scoped, *pending, *exclusions)]
    return status, reason, code, None, evidence


def _node_version(value):
    match = _STABLE_NODE.fullmatch(value) if isinstance(value, str) else None
    return tuple(map(int, match.groups())) if match else None


def _node_term(installed, token):
    wildcard = re.fullmatch(r"(\d{1,9})(?:\.(\d{1,9}))?\.[xX*]", token, re.ASCII)
    if wildcard:
        fields = tuple(int(value) for value in wildcard.groups() if value is not None)
        return installed[:len(fields)] == fields
    match = re.fullmatch(r"(>=|<=|>|<|=|\^|~)?(.+)", token)
    bound = _node_version(match[2]) if match else None
    if not bound:
        return None
    operator = match[1] or "="
    if operator == "^":
        significant = 0 if bound[0] else 1 if bound[1] else 2
        return installed >= bound and installed[:significant + 1] == bound[:significant + 1]
    if operator == "~":
        return installed >= bound and installed[:2] == bound[:2]
    return {"=": installed == bound, ">": installed > bound, ">=": installed >= bound,
            "<": installed < bound, "<=": installed <= bound}[operator]


def _node_range(installed, expression):
    if not isinstance(expression, str) or not expression or len(expression) > 1024:
        return None
    groups = []
    for clause in expression.split("||"):
        terms = [_node_term(installed, term) for term in clause.split()]
        groups.append(all(terms) if terms and None not in terms else None)
    return True if True in groups else None if None in groups else False


def _node_outcome(identity, record):
    installed = _node_version(identity.version.interpreted)
    if installed is None or identity.version.reason:
        return None
    affected = _node_range(installed, record.get("affected"))
    fixed = _node_range(installed, record.get("fixed"))
    if affected is not True and fixed is not True:
        return None
    platforms = record.get("platforms")
    known = isinstance(platforms, list) and bool(platforms) and all(
        isinstance(p, str) and p in {"all", "win32", "linux", "aix", "darwin", "freebsd", "openbsd", "sunos", "android"} for p in platforms
    )
    if known and not {"all", "win32"}.intersection(platforms):
        status, reason, code = Status.NOT_AFFECTED, "Vendor documents a different platform", "VENDOR_PLATFORM_EXCLUSION"
    elif known and fixed is True:
        status, reason, code = Status.NOT_AFFECTED, "Installed release is in the vendor's patched range", "VENDOR_FIXED_RELEASE"
    elif known and affected is True and fixed is False:
        status, reason, code = Status.AFFECTED, "Vendor range includes the installed Windows release", "VENDOR_PRODUCT_AFFECTED"
    elif affected is True:
        status, reason, code = Status.POSSIBLY_AFFECTED, "Confirm the vendor platform and patched range", "ADVISORY_CONDITIONS_UNRESOLVED"
    else:
        return None
    fixes = []
    if isinstance(record.get("fixed"), str) and known and status == Status.AFFECTED:
        for clause in record["fixed"].split("||"):
            token = clause.strip()
            candidate = _node_version(token[1:]) if token.startswith("^") else None
            if candidate and candidate[0] == installed[0] and candidate > installed:
                fixes.append(token[1:])
    fix = min(fixes, key=_node_version) if fixes else None
    return status, reason, code, fix, [{"scheme": "node-release", "affected": record.get("affected"),
                                       "fixed": record.get("fixed"), "platforms": platforms}]


def node_fixed_release(relationships):
    """Find an advertised same-major upgrade covered by every vendor fix range."""
    constraints = []
    candidates = set()
    for relation in relationships:
        installed = _node_version(relation.get("evaluatedVersion"))
        if installed is None:
            return None
        ranges = [item["fixed"] for evidence in relation.get("discoveryEvidence", [])
                  if evidence.get("provider") == "NODEJS_VENDOR" and evidence.get("state") == "AFFECTED" and not evidence.get("stale")
                  for item in evidence.get("ranges", []) if item.get("fixed") and {"all", "win32"}.intersection(item.get("platforms") or [])]
        if not ranges:
            return None
        constraints.append((installed, ranges))
        candidates.update(version for version in relation["fixedVersions"] if _node_version(version) is not None)
    for candidate in sorted(candidates, key=_node_version):
        version = _node_version(candidate)
        if all(version[0] == installed[0] and version > installed and all(_node_range(version, bounds) is True for bounds in ranges)
               for installed, ranges in constraints):
            return candidate
    return None


def _assessment(software, identity, provider, row, lookup, status, reason, code, fixed, ranges, stale):
    cve = row["id"]
    references = [url for raw in row.get("references", []) if (url := safe_https(raw))] if isinstance(row.get("references"), list) else []
    references.insert(0, f"https://www.cve.org/CVERecord?id={cve}")
    cvss = row.get("cvss") if isinstance(row.get("cvss"), dict) else {}
    metrics = cvss_fields(cvss.get("baseScore"), cvss.get("vector"), cvss.get("baseSeverity") or row.get("severity"))
    score = metrics["baseScore"]
    record = CveRecord(cve, "", utc_date(row.get("published")), utc_date(row.get("modified")),
                       metrics["version"] or cvss.get("version"), score, metrics["baseSeverity"], metrics["vector"], [],
                       references, [], provider, "Published", CveDataQuality.PARTIAL,
                       vendor_advisory_urls=references[1:])
    evidence = {
        "provider": provider, "originalId": row.get("originalId", cve), "scope": identity.family,
        "state": status.value, "reasonCode": code, "reason": reason, "ranges": ranges,
        "versionSource": identity.version.source, "snapshotAt": lookup["snapshotAt"],
        "revision": lookup["revision"], "indexSha256": lookup["indexSha256"],
        "recordPublishedAt": row.get("published"), "recordUpdatedAt": row.get("modified"), "stale": stale,
        "authority": row.get("authority", "Node.js Security WG"), "references": references,
        "fixedVersion": fixed, "cvss": metrics,
    }
    return CveAssessment(software, None, record, status, reason, 90 if status != Status.POSSIBLY_AFFECTED else 50,
                         reason_code=code, operating_system=identity.operating_system, discovery_evidence=[evidence])


def merge_assessments(nvd, independent, rejected):
    """Resolve canonical CVEs in one installation while retaining source traces."""
    grouped = {}
    for row in (*nvd, *independent):
        if row.cve.cve_id not in rejected and str(row.cve.vuln_status).casefold() != "rejected":
            grouped.setdefault(row.cve.cve_id, []).append(row)
    resolved = []
    for rows in grouped.values():
        if not any(row.discovery_evidence for row in rows):
            resolved.append(rows[-1])
            continue
        authority = [row for row in rows if any(not entry["stale"] for entry in row.discovery_evidence)
                     and row.applicability in {Status.AFFECTED, Status.NOT_AFFECTED}]
        # A stale or conditional advisory cannot override a direct NVD decision.
        nvd_decisions = [row for row in rows if not row.discovery_evidence
                         and row.applicability in {Status.AFFECTED, Status.NOT_AFFECTED}
                         and row.reason_code != "PRODUCT_MISMATCH_CONFIRMED"]
        # A package- or vendor-specific decision takes precedence over a generic
        # CPE range. Retain the NVD evidence for technical review.
        available = authority or nvd_decisions or rows
        statuses = {row.applicability for row in available}
        conflict = Status.AFFECTED in statuses and Status.NOT_AFFECTED in statuses
        order = {Status.AFFECTED: 0, Status.NOT_AFFECTED: 1, Status.POSSIBLY_AFFECTED: 2, Status.NOT_EVALUATED: 3}
        winner = min(available, key=lambda row: order[row.applicability])
        trace = []
        for row in rows:
            trace.extend(row.discovery_evidence or [{"provider": "NVD", "state": row.applicability.value,
                                                     "reasonCode": row.reason_code, "reason": row.reason,
                                                     "cvss": cvss_fields(row.cve.cvss_score, row.cve.vector, row.cve.severity),
                                                     "recordUpdatedAt": row.cve.last_modified.isoformat() if row.cve.last_modified else None,
                                                     "references": [url for link in row.cve.references if (url := safe_https(link))]}])
        cve = winner.cve
        scores = cve
        if scores.cvss_score is None:
            scores = next((row.cve for row in rows if row.cve.cvss_score is not None), scores)
        if scores.cvss_score is None and scores.severity == "UNKNOWN":
            scores = next((row.cve for row in rows if row.cve.severity in {"LOW", "MEDIUM", "HIGH", "CRITICAL"}), scores)
        merged_record = replace(cve, cvss_score=scores.cvss_score, cvss_version=scores.cvss_version,
                                severity=scores.severity, vector=scores.vector,
                                references=list(dict.fromkeys(url for entry in trace for url in entry["references"])),
                                vendor_advisory_urls=list(dict.fromkeys(url for row in rows for link in row.cve.vendor_advisory_urls
                                                                       if (url := safe_https(link)))))
        if conflict:
            winner = replace(winner, applicability=Status.POSSIBLY_AFFECTED, confidence=50,
                             reason="Authoritative sources disagree on this installed version", reason_code="SOURCE_CONFLICT")
        constraints = tuple(item for row in rows for item in row.version_constraints)
        resolved.append(replace(winner, cve=merged_record, discovery_evidence=trace, version_constraints=constraints))
    return resolved
