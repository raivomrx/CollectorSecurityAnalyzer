"""Evidence for a successful, release-specific vulnerability check."""

from datetime import datetime, timezone

from cve.cpe_resolver import parse_cpe23_components
from cve.environment import architecture_identity, os_identity, platform_matches
from software.version import compare_applicability_versions


def nvd_release_scope(software, version, cpe, trace, operating_system):
    """Bind the exact query to a current CPE catalogue entry and observed platform."""
    parsed = parse_cpe23_components(cpe.cpe_name)
    if (not parsed or parsed.part != "a" or parsed.update != "*"
            or parsed.vendor != cpe.vendor or parsed.product != cpe.product
            or trace.get("selectedCandidate") != cpe.cpe_name
            or trace.get("installedVersionCatalogued") is not True
            or trace.get("catalogState") not in {"FRESH", "SYNCHRONIZED"}
            or trace.get("catalogProvenance", {}).get("source") != "NVD_CPE_API"
            or trace.get("catalogProvenance", {}).get("sourceVersion") != "2.0"
            or compare_applicability_versions(version.interpreted, parsed.version, version.scheme).order != 0):
        return None
    identity = os_identity(operating_system)
    arch = architecture_identity(software.architecture)
    if not identity or identity[0] != "windows":
        return None
    if parsed.target_sw != "*" and platform_matches(parsed.target_sw, operating_system, exact_product=True) is not True:
        return None
    if parsed.target_hw != "*" and (not arch or architecture_identity(parsed.target_hw) != arch):
        return None
    if any(getattr(parsed, field) != "*" for field in ("edition", "sw_edition", "language", "other")):
        return None
    return {
        "provider": "NVD", "queryMode": "INSTALLED_VERSION", "cpe": cpe.cpe_name,
        "version": version.interpreted, "versionSource": version.source, "rawVersion": software.version,
        "platform": operating_system, "architecture": arch, "catalogState": trace["catalogState"],
        "checkedAt": datetime.now(timezone.utc).isoformat(),
    }


def has_zero_evidence(software):
    """Reject legacy or inconsistent clean labels, including broad family responses."""
    return (software.get("cveEvaluationStatus") == "NO_KNOWN_VULNERABILITIES"
            and software.get("cvePipeline", {}).get("cveResultStatus") == "NO_KNOWN_VULNERABILITIES"
            and not software.get("cveDetails") and has_release_evidence(software))


def has_release_evidence(software):
    """Validate stored release coverage independently of the number of findings."""
    pipe = software.get("cvePipeline", {})
    trace = pipe.get("discoveryTrace") or {}
    proof = trace.get("releaseCoverage") or {}
    if (pipe.get("terminalStatus") != "COMPLETED" or pipe.get("eligibilityStatus") != "ELIGIBLE"
            or pipe.get("productMappingStatus") != "SUCCESS" or pipe.get("versionEvaluationStatus") != "SUCCESS"
            or not proof.get("version") or not os_identity(proof.get("platform"))
            or pipe.get("version") != software.get("displayVersion")
            or proof.get("rawVersion", proof.get("version")) != software.get("displayVersion")
            or proof.get("architecture") != architecture_identity(software.get("architecture"))):
        return False
    if proof.get("provider") == "NVD":
        parsed = parse_cpe23_components(proof.get("cpe"))
        return (pipe.get("providerQueryStatus") == "SUCCESS"
                and trace.get("providerQueryMode") == proof.get("queryMode") == "INSTALLED_VERSION"
                and trace.get("installedVersionCatalogued") is True
                and trace.get("catalogState") == proof.get("catalogState") in {"FRESH", "SYNCHRONIZED"}
                and trace.get("selectedCandidate") == proof.get("cpe") == pipe.get("cpe")
                and parsed is not None and parsed.version == proof.get("version")
                and bool(proof.get("checkedAt")))
    return bool(proof.get("provider") and proof.get("revision") and proof.get("snapshotAt")) and any(
               lookup.get("provider") == proof.get("provider")
               and lookup.get("applicabilityScopeComplete") is True
               and lookup.get("status") in {"COMPLETE", "EMPTY"}
               and lookup.get("revision") == proof.get("revision")
               and lookup.get("snapshotAt") == proof.get("snapshotAt")
               for lookup in trace.get("productDiscovery", {}).get("lookups", []))
