"""Project public advisory records into CSA's bounded local discovery format."""

from collections import defaultdict
from datetime import datetime, timezone
import re

from cve.discovery_advisories import cvss_fields
from cve.discovery_identity import NUGET_RUNTIME_PACKAGES
from cve.discovery_snapshot import CVE_ID, safe_https
from software.dotnet_releases import sdk_band, windows_fixed_release
from software.ecosystem import VERSION_SCHEMES, canonical_package


_VERSION = re.compile(r"[0-9]{1,6}(?:\.[0-9]{1,6}){2,3}")
_MSRC_PRODUCTS = {
    "visual studio code": "vscode", "visual studio code - insiders": "vscode-insiders",
    "microsoft edge (chromium-based)": "edge", "microsoft edge webview2 runtime": "webview2",
    "microsoft edge webview2": "webview2", "microsoft webview2 runtime": "webview2",
    "microsoft onedrive for windows": "onedrive", "onedrive for windows": "onedrive",
    "microsoft visual c++ redistributable": "vc-redist-14",
    "microsoft visual c++ 2015-2022 redistributable": "vc-redist-14",
}
_MSRC_RUNTIME = re.compile(r"(?P<product>\.net(?: core)?(?: sdk| runtime)?|asp\.net core|(?:\.net )?windows desktop runtime) (?P<branch>[0-9]+\.[0-9]+) installed on windows(?: (?P<arch>x64|x86|arm64))?", re.I)


def _when(value):
    if not isinstance(value, str):
        return None
    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        return None
    return (parsed if parsed.tzinfo else parsed.replace(tzinfo=timezone.utc)).isoformat()


def _ids(values):
    return sorted({value for value in values if isinstance(value, str) and CVE_ID.fullmatch(value)})


def _references(values, advisory):
    return sorted({link for value in (*values, advisory) if (link := safe_https(value))})[:24]


def _msrc_identity(label):
    label = label.strip().casefold()
    if match := _MSRC_RUNTIME.fullmatch(label):
        if match["product"] in {".net", ".net core"}:
            families = ("dotnet-runtime", "dotnet-desktop", "dotnet-aspnet", "dotnet-sdk")
        elif match["product"].endswith(" sdk"):
            families = ("dotnet-sdk",)
        elif match["product"] in {".net runtime", ".net core runtime"}:
            families = ("dotnet-runtime",)
        elif match["product"] == "asp.net core":
            families = ("dotnet-aspnet",)
        else:
            families = ("dotnet-desktop",)
        return families, match["branch"], match["arch"]
    if family := _MSRC_PRODUCTS.get(label):
        return (family,), None, None
    return (), None, None


def msrc_records(document, document_id):
    """Use CVRF Known Affected product IDs and security-update FixedBuilds."""
    tree = document["ProductTree"]["FullProductName"]
    products = {row["ProductID"]: row["Value"] for row in tree}
    dates = document["DocumentTracking"]
    for advisory in document["Vulnerability"]:
        cve = advisory.get("CVE")
        if not isinstance(cve, str) or not CVE_ID.fullmatch(cve):
            continue
        affected = {product for row in advisory.get("ProductStatuses") or [] if row.get("Type") == 3
                    for product in row.get("ProductID", []) if product in products}
        if not affected:
            continue
        fixes = defaultdict(set)
        for remediation in advisory.get("Remediations") or []:
            if remediation.get("Type") == 2 and remediation.get("FixedBuild"):
                for product in affected.intersection(remediation.get("ProductID") or []):
                    fixes[product].add(remediation["FixedBuild"])
        by_family = defaultdict(list)
        for product in sorted(affected):
            label = products[product]
            families, branch, arch = _msrc_identity(label)
            for family in families:
                candidates = sorted(fixes[product])
                release_sources = set()
                if family.startswith("dotnet-"):
                    mappings = [windows_fixed_release(family, build, cve, arch) for build in candidates]
                    fixes_for_role = {version for version, _ in mappings if version}
                    release_sources = {source for _, source in mappings if source}
                    fixed = next(iter(fixes_for_role)) if len(fixes_for_role) == 1 else None
                    if family == "dotnet-sdk" and not fixed and families != ("dotnet-sdk",):
                        continue
                else:
                    fixed = candidates[0] if len(candidates) == 1 and _VERSION.fullmatch(candidates[0]) else None
                if branch and fixed and not fixed.startswith(branch + "."):
                    fixed = None
                # The .NET product label declares a release branch explicitly.
                # A desktop fixed build alone does not establish a lower bound.
                track = branch or (".".join(fixed.split(".")[:1 if family in {"edge", "webview2"} else 2]) if fixed else None)
                band = sdk_band(fixed) if family == "dotnet-sdk" else None
                minimum = f"{branch}.{band * 100 if band else 0}" if branch else None
                target = dict(productId=product, product=label, branch=track, architecture=arch,
                              platform="Windows", maximum=fixed, fixed=fixed,
                              minimum=minimum, sdkFeatureBand=band, releaseMetadata=sorted(release_sources),
                              conditions=[] if branch and fixed else ["Vendor release scope requires verification"],
                              unscoped=not track,
                              reasonCode="DOTNET_FIXED_RELEASE_UNVERIFIED" if family.startswith("dotnet-") and not fixed else "ADVISORY_CONDITIONS_UNRESOLVED",
                              scheme="numeric",
                              vendorFixedBuilds=candidates)
                by_family[family].append(target)
        for family, targets in by_family.items():
            ids = {row["productId"] for row in targets}
            scores = [row for row in advisory.get("CVSSScoreSets") or [] if ids.intersection(row.get("ProductID") or [])
                      and isinstance(row.get("BaseScore"), (float, int))]
            score = max(scores, key=lambda row: row["BaseScore"], default={})
            severity = {"Important": "HIGH", "Moderate": "MEDIUM", "Low": "LOW", "Critical": "CRITICAL"}
            rating = next((severity.get(row.get("Description", {}).get("Value")) for row in advisory.get("Threats") or []
                           if row.get("Type") == 1 and ids.intersection(row.get("ProductID") or [])), None)
            yield family, dict(id=cve, originalId=document_id + ":" + cve, authority="Microsoft Security Response Center",
                               published=_when(dates.get("InitialReleaseDate")), modified=_when(dates.get("CurrentReleaseDate")),
                               cvss=cvss_fields(score.get("BaseScore"), score.get("Vector"), rating),
                               references=sorted({f"https://msrc.microsoft.com/update-guide/vulnerability/{cve}",
                                                  *(source for target in targets for source in target["releaseMetadata"])}), targets=targets)


def _package(item):
    identity = item.get("package") or {}
    name = str(identity.get("name", ""))
    ecosystem = str(identity.get("ecosystem", "")).casefold()
    ecosystem = "pypi" if ecosystem == "pip" else ecosystem
    key = name.casefold() if ecosystem == "nuget" and name.casefold() in NUGET_RUNTIME_PACKAGES else canonical_package(ecosystem, name)
    purl = identity.get("purl")
    if not key or purl and str(purl).casefold() != f"pkg:{ecosystem}/" + name.casefold():
        return None
    return key, ecosystem


def _package_records(provider, record, targets, ids, date_fields, metrics, links):
    for package, rows in targets.items():
        for cve in _ids(ids):
            yield package, dict(id=cve, originalId=record, authority=provider, cvss=metrics, references=links,
                                targets=rows, **date_fields)


def _osv_intervals(ranges):
    for interval in ranges:
        events = interval.get("events", [])
        if interval.get("type") not in {"ECOSYSTEM", "SEMVER"} or not events:
            yield {"unsupported": True, "sourceRange": interval}
            continue
        start = None
        for event in events:
            if len(event) != 1 or not all(isinstance(value, str) for value in event.values()):
                yield {"unsupported": True, "sourceRange": interval}
                break
            kind, value = next(iter(event.items()))
            if kind == "introduced" and start is None:
                start = value
            elif start is not None and kind in {"fixed", "last_affected", "limit"}:
                yield dict(minimum=None if start == "0" else start, maximum=value, fixed=value if kind == "fixed" else None,
                           maximumInclusive=kind == "last_affected", sourceRange=interval)
                start = None
            else:
                yield {"unsupported": True, "sourceRange": interval}
                break
        else:
            if start is not None:
                yield dict(minimum=None if start == "0" else start, openEnded=True, sourceRange=interval)


def osv_records(record):
    if record.get("withdrawn"):
        return
    advisory_id = record["id"]
    targets = defaultdict(list)
    for affected in record.get("affected", []):
        scoped = _package(affected)
        if not scoped:
            continue
        package, ecosystem = scoped
        extra = affected.get("ecosystem_specific") or {}
        conditions = ["Review ecosystem-specific conditions"] if extra else []
        rows = list(_osv_intervals(affected.get("ranges", [])))
        versions = affected.get("versions", [])
        if versions or not rows:
            rows.append({"versions": versions, "exactVersionFallback": bool(rows)})
        for row in rows:
            targets[package].append(dict(package=package, ecosystem="NuGet" if ecosystem == "nuget" else ecosystem,
                                         scheme=VERSION_SCHEMES.get(ecosystem, "dotnet-release"), conditions=conditions,
                                         ecosystemConditions=extra, **row))
    metrics = next((row.get("score") for row in record.get("severity", []) if row.get("type") in {"CVSS_V3", "CVSS_V4"}), None)
    links = _references([row.get("url") for row in record.get("references", [])], f"https://osv.dev/vulnerability/{advisory_id}")
    yield from _package_records("OSV", advisory_id, targets, [advisory_id, *record.get("aliases", [])],
        dict(published=_when(record.get("published")), modified=_when(record.get("modified"))),
        cvss_fields(None, metrics, (record.get("database_specific") or {}).get("severity")), links)


def _github_interval(expression):
    row = {"sourceRange": expression}
    for part in expression.split(","):
        match = re.fullmatch(r"\s*(<=|>=|<|>|=)?\s*([^\s,]+)\s*", part)
        if not match:
            return {**row, "unsupported": True}
        operator, value = match.groups()
        if operator in {">", ">="} and "minimum" not in row:
            row.update(minimum=value, minimumInclusive=operator == ">=")
        elif operator in {"<", "<="} and "maximum" not in row:
            row.update(maximum=value, maximumInclusive=operator == "<=")
        elif operator in {None, "="} and "," not in expression:
            row["versions"] = [value]
        else:
            return {**row, "unsupported": True}
    return row


def github_records(record):
    if record.get("withdrawn_at") or record.get("type") != "reviewed":
        return
    advisory_id = record["ghsa_id"]
    targets = defaultdict(list)
    for affected in record.get("vulnerabilities", []):
        if not (scoped := _package(affected)):
            continue
        package, ecosystem = scoped
        functions = affected.get("vulnerable_functions") or []
        targets[package].append(dict(package=package, ecosystem="NuGet" if ecosystem == "nuget" else ecosystem,
            scheme=VERSION_SCHEMES.get(ecosystem, "dotnet-release"), fixed=affected.get("first_patched_version"),
            conditions=["Verify vulnerable function usage"] if functions else [], vulnerableFunctions=functions,
            **_github_interval(affected.get("vulnerable_version_range") or "")))
    severities = record.get("cvss_severities") or {}
    metrics = next((row for row in (severities.get("cvss_v4"), severities.get("cvss_v3"), record.get("cvss"))
                    if row and row.get("vector_string")), {})
    ids = [record.get("cve_id"), *(row.get("value") for row in record.get("identifiers", []) if row.get("type") == "CVE")]
    yield from _package_records("GitHub Advisory Database", advisory_id, targets, ids,
        dict(published=_when(record.get("published_at")), modified=_when(record.get("updated_at"))),
        cvss_fields(metrics.get("score"), metrics.get("vector_string"), record.get("severity")),
        _references(record.get("references") or [], f"https://github.com/advisories/{advisory_id}"))
