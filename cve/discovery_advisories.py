"""Applicability for the indexed MSRC, OSV and GitHub vendor/package records."""

import re

from cve.models import ApplicabilityStatus as Status
from software.dotnet_releases import RUNTIME_COMPONENTS, sdk_band
from software.version import compare_applicability_versions


def advisory_outcome(identity, record):
    """Use local product and version evidence to evaluate a projected advisory."""
    targets = record["targets"]
    if identity.package:
        targets = [row for row in targets if not row.get("package") or row["package"] == identity.package]
    else:
        targets = [row for row in targets if not row.get("package")]
    if not targets:
        return None
    installed = identity.version.interpreted
    matches, pending, fixes = [], [], set()
    unscoped = False
    for row in targets:
        arch = row.get("architecture")
        if arch and identity.architecture and arch != identity.architecture:
            continue
        if row.get("unscoped"):
            unscoped = True
            continue
        if identity.version.reason or not installed:
            pending.append(identity.version.reason or "VERSION_UNAVAILABLE")
            continue
        branch = row.get("branch")
        if branch and not installed.startswith(branch + "."):
            continue
        if identity.family in RUNTIME_COMPONENTS and any(
            sdk_band(version) for version in (installed, row.get("fixed"), row.get("maximum"))
        ):
            pending.append("DOTNET_FIXED_RELEASE_UNVERIFIED")
            continue
        if row.get("sdkFeatureBand") is not None and sdk_band(installed) != row["sdkFeatureBand"]:
            pending.append("DOTNET_SDK_FEATURE_BAND_UNRESOLVED")
            continue
        scheme = row.get("scheme", "dotnet-release")
        matched = _matches(installed, row, scheme)
        if matched is False:
            continue
        if matched is None:
            pending.append(row.get("reasonCode", "VERSION_SCHEME_UNSUPPORTED"))
        elif row.get("conditions") or (arch and not identity.architecture):
            pending.append(row.get("reasonCode", "ADVISORY_CONDITIONS_UNRESOLVED"))
        else:
            matches.append(row)
            fixed = row.get("fixed")
            if compare_applicability_versions(installed, fixed, scheme).order == -1:
                fixes.add(fixed)
    if matches:
        bounded = [row for row in matches if not row.get("exactVersionFallback")]
        matches = bounded or matches
        if bounded:
            fixes = {row["fixed"] for row in bounded if row.get("fixed") in fixes}
        candidate, = fixes if len(fixes) == 1 else [None]
        fixed = candidate if all(row.get("fixed") == candidate for row in matches) else None
        return (Status.AFFECTED, "The advisory identifies the Windows product or exact runtime package and includes the installed release",
                "ADVISORY_PRODUCT_AFFECTED", fixed, targets)
    if pending:
        return (Status.POSSIBLY_AFFECTED, "The advisory identifies the product, but the installed release or advisory conditions require verification",
                pending[0], None, targets)
    if unscoped:
        return (Status.NOT_EVALUATED, "The vendor did not identify an applicable release range", "ADVISORY_VERSION_SCOPE_UNAVAILABLE",
                None, targets)
    return None


def _matches(installed, row, scheme):
    if row.get("unsupported"):
        return None
    versions = row.get("versions", [])
    if versions:
        orders = [compare_applicability_versions(installed, version, scheme).order for version in versions]
        if 0 in orders:
            return True
        return None if None in orders else False
    if not row.get("minimum") and not row.get("maximum") and not row.get("openEnded"):
        return None
    if row.get("minimum") and row.get("maximum"):
        bounds = compare_applicability_versions(row["minimum"], row["maximum"], scheme).order
        if bounds is None or bounds > 0 or (bounds == 0 and not row.get("maximumInclusive")):
            return None
    for field, outside in (("minimum", -1), ("maximum", 1)):
        bound = row.get(field)
        if bound is None:
            continue
        comparison = compare_applicability_versions(installed, bound, scheme).order
        if comparison is None:
            return None
        if comparison == outside or (comparison == 0 and not row.get(field + "Inclusive", field == "minimum")):
            return False
    return True


def valid_target(row):
    """Reject malformed rows locally so one source cannot stop another lookup."""
    if not isinstance(row, dict):
        return False
    return (all(value is None or isinstance(value, str) for value in (
                row.get("package"), row.get("architecture"), row.get("branch"), row.get("fixed"),
                row.get("minimum"), row.get("maximum"), row.get("scheme"), row.get("reasonCode")))
            and all(isinstance(row.get(key, []), list) and all(isinstance(value, str) for value in row.get(key, []))
                    for key in ("versions", "conditions")))


def cvss_fields(score, vector=None, severity=None):
    """Keep a documented base score and use the scale when a rating is missing."""
    if not isinstance(score, (int, float)) or isinstance(score, bool) or not 0 <= score <= 10:
        score = None
    severity = str(severity or "").upper()
    if score is not None:
        severity = ("CRITICAL" if score >= 9 else "HIGH" if score >= 7 else "MEDIUM" if score >= 4
                    else "LOW" if score > 0 else "NONE")
    elif severity not in {"CRITICAL", "HIGH", "MEDIUM", "LOW", "NONE"}:
        severity = "UNKNOWN"
    match = re.match(r"^CVSS:([34]\.[01])/", vector or "") if isinstance(vector, str) else None
    return {"baseScore": score, "baseSeverity": severity, "version": match[1] if match else None,
            "vector": vector if match else None}
