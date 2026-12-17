"""Project official ENISA and vendor advisory records into local indexes."""

from collections import defaultdict
from datetime import datetime
import re

from cve.advisory_import import _ids, _references, _when
from cve.discovery_advisories import cvss_fields
from cve.cpe_resolver import parse_cpe23_components
from cve.discovery_snapshot import CVE_ID, safe_https
from cve.vendor_identity import DELL_PRODUCTS, NVIDIA_PRODUCTS, advisory_family


_VERSION = r"[0-9]{1,9}(?:\.[0-9]{1,9}){1,3}"
_NUMERIC = re.compile(_VERSION)
_DELL_AUTHORITY = "c550e75a-17ff-4988-97f0-544cde3820fe"


def _range(expression):
    raw = {"sourceRange": expression, "scheme": "numeric"}
    if not isinstance(expression, str) or len(expression) > 400:
        return {**raw, "unsupported": True}
    expression = expression.strip().replace("≤", "<=")
    if _NUMERIC.fullmatch(expression):
        return {**raw, "versions": [expression]}
    if match := re.fullmatch(rf"(?:(0|unspecified|{_VERSION})\s+)?(<=|<)\s*({_VERSION})", expression):
        minimum, limit, maximum = match.groups()
        return dict(raw, minimum=minimum if minimum not in {"0", "unspecified"} else None,
                    maximum=maximum, maximumInclusive=limit == "<=")
    if match := re.fullmatch(r"(?:([0-9]+)\.0\s+<\1\.\*|([0-9]+)\.x)", expression):
        major = int(match[1] or match[2])
        return dict(raw, minimum=f"{major}.0", maximum=f"{major + 1}.0")
    if match := re.fullmatch(rf"({_VERSION})\s*(?:-|through)\s*({_VERSION})", expression):
        return dict(raw, minimum=match[1], maximum=match[2], maximumInclusive=True)
    if match := re.fullmatch(rf"(?:All (?:driver )?versions )?(?:prior to|before) ({_VERSION})(?: \(prod[0-9]+ hotfix\))?", expression, re.I):
        return dict(raw, maximum=match[1])
    if match := re.fullmatch(rf"(?:All versions up to and including ({_VERSION})(?: \(prod[0-9]+ hotfix\))?|({_VERSION}) and prior)", expression, re.I):
        return dict(raw, maximum=match[1] or match[2], maximumInclusive=True)
    if match := re.fullmatch(rf"(?:Versions )?({_VERSION}) and ({_VERSION})", expression, re.I):
        return dict(raw, versions=[match[1], match[2]])
    return {**raw, "unsupported": True}


def _euvd_date(value):
    direct = _when(value)
    if direct or not isinstance(value, str):
        return direct
    try:
        return _when(datetime.strptime(value, "%b %d, %Y, %I:%M:%S %p").isoformat())
    except ValueError:
        return None


def euvd_records(record):
    id = record.get("id", "")
    if not re.fullmatch(r"EUVD-20[0-9]{2}-[0-9]+", id) or record.get("withdrawn"):
        return
    identifiers = _ids(re.findall(r"\bCVE-[0-9]{4}-[0-9]+\b", record.get("aliases") or ""))
    by_family = defaultdict(list)
    for relation in record.get("enisaIdProduct") or []:
        product = relation.get("product") or {}
        vendor = (product.get("vendor") or {}).get("name", "")
        if not (family := advisory_family(vendor, product.get("name", ""))):
            continue
        target = _range(relation.get("product_version"))
        # Node's published advisories sometimes apply only on a particular OS,
        # configuration or module. EUVD's projection does not encode those prerequisites.
        conditions = ["Verify the upstream platform and configuration scope"] if family in {"nodejs", "nvidia-display-driver"} else []
        by_family[family].append(dict(target, product=product["name"], vendor=vendor, conditions=conditions))
    links = _references((record.get("references") or "").splitlines(), f"https://euvd.enisa.europa.eu/vulnerability/{id}")
    for family, rows in by_family.items():
        for cve in identifiers:
            yield family, dict(id=cve, originalId=id, authority="ENISA EUVD", assigner=record.get("assigner"),
                               published=_euvd_date(record.get("datePublished")), modified=_euvd_date(record.get("dateUpdated")),
                               cvss=cvss_fields(record.get("baseScore"), record.get("baseScoreVector")), references=links, targets=rows)


def _known_windows_target(affected, family):
    platforms = affected.get("platforms") or []
    if not platforms:
        return [] if family.startswith("dell-") or family in {"nvidia-app", "nvidia-geforce-experience"} else ["Verify the supported platform"]
    if not any("windows" in str(value).casefold() for value in platforms):
        return None
    return [] if any(str(value).casefold() == "windows" for value in platforms) else ["Verify the required Windows edition"]


def _cna_targets(affected, conditions):
    for row in affected.get("versions", []):
        if row.get("status") != "affected":
            continue
        first = row.get("version")
        last = row.get("lessThan") or row.get("lessThanOrEqual")
        scheme = row.get("versionType")
        if last and scheme in {"semver", "custom", "numeric", None}:
            start = None if first in {"0", "0.0.0", "n/a", "N/A", "unspecified", "*"} else first
            data = dict(scheme="numeric", minimum=start, maximum=last,
                        maximumInclusive=bool(row.get("lessThanOrEqual")))
            if not row.get("lessThanOrEqual") and affected.get("defaultStatus") == "unaffected" and isinstance(last, str) and _NUMERIC.fullmatch(last):
                data["fixed"] = last
        else:
            data = _range(first)
        qualifiers = any(affected.get(name) for name in ("modules", "programFiles", "programRoutines", "packageName", "packageURL"))
        extra_conditions = ["Verify component or version-change prerequisites"] if qualifiers or row.get("changes") else []
        yield dict(data, conditions=conditions + extra_conditions, product=affected.get("product"),
                   platforms=affected.get("platforms", []), sourceRange=row)


def vendor_cna_records(record, provider, source):
    meta = record.get("cveMetadata", {})
    cve = meta.get("cveId", "")
    cna = (record.get("containers") or {}).get("cna", {})
    publisher = cna.get("providerMetadata", {})
    if (meta.get("state") != "PUBLISHED" or not CVE_ID.fullmatch(cve) or not meta.get("assignerOrgId")
            or meta["assignerOrgId"] != publisher.get("orgId")):
        return
    dell = provider == "DELL_DSA"
    if dell and publisher["orgId"] != _DELL_AUTHORITY or not dell and publisher.get("shortName", "").casefold() != "nvidia":
        return
    references = [row.get("url") for row in cna.get("references", [])]
    vendor_refs = [url for raw in references if (url := safe_https(raw)) and url.startswith("https://www.dell.com/support/kbdoc/") and re.search(r"/dsa-20[0-9]{2}-[0-9]+", url)]
    if dell and not vendor_refs:
        return
    by_family = defaultdict(list)
    for affected in cna.get("affected", []):
        family = advisory_family(affected.get("vendor", ""), affected.get("product", ""))
        if family not in (DELL_PRODUCTS.values() if dell else NVIDIA_PRODUCTS.values()):
            continue
        conditions = _known_windows_target(affected, family)
        if conditions is not None:
            by_family[family].extend(_cna_targets(affected, conditions))
    metric = next((value for item in cna.get("metrics", []) if not item.get("scenarios")
                   for name in ("cvssV4_0", "cvssV3_1", "cvssV3_0") if (value := item.get(name))), {})
    links = _references(vendor_refs if dell else references, source)
    original = re.search(r"/dsa-(20[0-9]{2}-[0-9]+)", vendor_refs[0])[0].lstrip("/").upper() if dell else source.rsplit("/", 2)[-2]
    for family, targets in by_family.items():
        if targets:
            yield family, dict(id=cve, originalId=original, authority="Dell PSIRT" if dell else "NVIDIA PSIRT",
                               published=_when(meta.get("datePublished")), modified=_when(meta.get("dateUpdated")),
                               cvss=cvss_fields(metric.get("baseScore"), metric.get("vectorString"), metric.get("baseSeverity")),
                               references=links, targets=targets)


def _csaf_products(branches, scope=()):
    for branch in branches:
        path = (*scope, branch["name"])
        if product := branch.get("product"):
            yield product["product_id"], (product["name"], path)
        yield from _csaf_products(branch.get("branches", []), path)


def nvidia_csaf_records(document, source):
    info = document["document"]
    if info.get("csaf_version") not in {"2.0", "2.1"} or "gpu display driver" not in info.get("title", "").casefold():
        return
    tracking = info["tracking"]
    products = dict(_csaf_products(document["product_tree"]["branches"]))
    for item in document.get("vulnerabilities", []):
        cve = item.get("cve", "")
        if not CVE_ID.fullmatch(cve):
            continue
        status = item.get("product_status", {})
        fixes = defaultdict(list)
        for id in status.get("fixed", []):
            name, path = products.get(id, ("", ()))
            if _NUMERIC.fullmatch(name):
                fixes[path].append(name)
        targets, product_ids = [], set()
        for id in status.get("known_affected", []):
            affected, path = products.get(id, ("", ()))
            windows = next((item for item in path if re.fullmatch(r"Windows\(R[0-9]+\)", item)), None)
            if not windows or any("vgpu" in item.casefold() or "cloud gaming" in item.casefold() for item in path):
                continue
            bound = re.match(rf"All driver versions prior to ({_VERSION})(?:\s|$)", affected)
            if not bound or bound[1] not in fixes[path]:
                continue
            # The uninstall entry identifies the driver version. GPU edition,
            # hardware generation and NVIDIA release branch still need evidence.
            targets.append(dict(maximum=bound[1], branch=bound[1].split(".")[0], scheme="numeric", product=path[-1],
                                platform=windows, sourceRange=affected, vendorFixedBuilds=fixes[path],
                                conditions=["Verify the NVIDIA driver branch and GPU edition before updating"]))
            product_ids.add(id)
        if targets:
            score = next((row.get("cvss_v3", {}) for row in item.get("scores", []) if product_ids.intersection(row.get("products", []))), {})
            yield "nvidia-display-driver", dict(id=cve, originalId=tracking["id"], authority="NVIDIA PSIRT",
                       published=_when(tracking.get("initial_release_date")), modified=_when(tracking.get("current_release_date")),
                       cvss=cvss_fields(score.get("baseScore"), score.get("vectorString"), score.get("baseSeverity")),
                       references=[source], targets=targets)


_CVEDETAILS_CATALOG = {("nodejs", "node.js"): "nodejs", ("microsoft", "visual_studio_code"): "vscode",
                       ("microsoft", "edge"): "edge"}


def cvedetails_records(export):
    """Accept the NVD 2.0-compatible JSON export from an authorized account."""
    for envelope in export["vulnerabilities"]:
        record = envelope["cve"]
        cve = record["id"]
        if not CVE_ID.fullmatch(cve) or str(record.get("vulnStatus", "")).casefold() == "rejected":
            continue
        by_family = defaultdict(list)
        for config in record.get("configurations", []):
            nodes = config.get("nodes", [])
            if config.get("negate") or any(node.get("negate") or node.get("children") for node in nodes):
                continue
            for node in nodes:
                matches = node.get("cpeMatch", [])
                for match in matches:
                    cpe = parse_cpe23_components(match.get("criteria", ""))
                    if not match.get("vulnerable") or not cpe or cpe.part != "a":
                        continue
                    family = _CVEDETAILS_CATALOG.get((cpe.vendor, cpe.product))
                    if not family or cpe.target_sw not in {"windows", "*"}:
                        continue
                    conditional = (len(nodes) != 1 or (node.get("operator") != "OR" and len(matches) != 1)
                                   or any(getattr(cpe, key) != "*" for key in ("update", "edition", "language", "sw_edition", "target_hw", "other")))
                    minimum = match.get("versionStartIncluding") or match.get("versionStartExcluding")
                    maximum = match.get("versionEndExcluding") or match.get("versionEndIncluding")
                    versions = [cpe.version] if cpe.version not in {"*", "-"} and not (minimum or maximum) else []
                    if not (minimum or maximum or versions):
                        continue
                    if cpe.version not in {"*", "-"} and (minimum or maximum):
                        conditional = True
                    by_family[family].append(dict(sourceRange=match, minimum=minimum, maximum=maximum, versions=versions,
                        minimumInclusive="versionStartExcluding" not in match, maximumInclusive="versionEndIncluding" in match,
                        scheme="numeric", conditions=["Verify advisory product conditions"] if conditional else []))
        metrics = record.get("metrics", {})
        score = next((row.get("cvssData", {}) for field in ("cvssMetricV40", "cvssMetricV31", "cvssMetricV30")
                      for row in metrics.get(field, []) if row.get("type") == "Primary"), {})
        for family, targets in by_family.items():
            yield family, dict(id=cve, originalId=cve, authority="CVEDetails authorized export",
                               published=_when(record.get("published")), modified=_when(record.get("lastModified")),
                               cvss=cvss_fields(score.get("baseScore"), score.get("vectorString"), score.get("baseSeverity")),
                               references=_references([row.get("url") for row in record.get("references", [])],
                                                      f"https://www.cvedetails.com/cve/{cve}/"), targets=targets)
