"""CNA affected-version applicability evaluation."""

from __future__ import annotations

import re
from dataclasses import replace

from cve.enrichment_models import AffectedVersionRange
from cve.environment import architecture_identity, platform_matches
from cve.models import ApplicabilityStatus
from software.models import SoftwareProduct
from software.version import compare_applicability_versions, installed_version_evidence


def evaluate_cna_applicability(
    software: SoftwareProduct, affected: list[AffectedVersionRange], operating_system: str | None = None,
) -> tuple[ApplicabilityStatus, str, int]:
    if not affected:
        return ApplicabilityStatus.NOT_EVALUATED, "MISSING_AUTHORITATIVE_PRODUCT_MAPPING: CNA affected-version data is unavailable", 0
    matching = [item for item in affected if _product_matches(software, item)]
    if not matching:
        return _unknown("MISSING_AUTHORITATIVE_PRODUCT_MAPPING", "CNA data does not cover the installed product")
    evidence = installed_version_evidence(software)
    if evidence.reason or evidence.interpreted is None:
        return _unknown(evidence.reason or "VERSION_INCOMPARABLE", "Installed version could not be established")
    installed = evidence.interpreted
    scoped = []
    exclusions = []
    for item in matching:
        applies, reason = _platform_matches(software, operating_system, item.platforms)
        if applies is None:
            return _unknown(reason, "CNA platform constraint cannot be confirmed")
        if applies:
            scoped.append(item)
        else:
            exclusions.append(reason)
    if not scoped:
        return ApplicabilityStatus.NOT_AFFECTED, f"{exclusions[0]}: CNA platform is disjoint from collected evidence", 90

    statuses = set()
    for item in scoped:
        if item.modules:
            return _unknown("APPLICABILITY_INCOMPLETE", "CNA module constraint cannot be confirmed")
        scheme = item.version_type.casefold() if item.version_type else evidence.scheme
        if scheme == "pep440" and evidence.scheme == "cpython":
            scheme = "cpython"
        result = compare_applicability_versions(installed, installed, scheme)
        if result.reason:
            return _unknown(result.reason, "Installed version cannot be evaluated in the CNA version scheme")
        if item.version is None and item.status is None and item.default_status is not None:
            continue
        matches, reason = _version_matches(installed, item, scheme)
        if matches is None:
            return _unknown(reason, "CNA version range cannot be compared reliably")
        if matches:
            status, reason = _effective_status(installed, item, scheme)
            if status is None:
                return _unknown(reason, "CNA version changes cannot be compared reliably")
            statuses.add(status)
    if not statuses:
        statuses = {(item.default_status or "unknown").casefold() for item in scoped}
    if statuses == {"affected"}:
        return ApplicabilityStatus.AFFECTED, "CNA explicitly includes the installed version", 90
    if statuses == {"unaffected"}:
        return ApplicabilityStatus.NOT_AFFECTED, "CNA explicitly marks the installed version unaffected", 90
    return _unknown("APPLICABILITY_INCOMPLETE", "CNA status is missing, unknown or conflicting for the installed version")


def _platform_matches(
    software: SoftwareProduct, observed_os: str | None, platforms: list[str],
) -> tuple[bool | None, str]:
    if not platforms:
        return True, ""
    unknown = None
    mismatch = "PLATFORM_MISMATCH_CONFIRMED"
    for platform in platforms:
        # A combined label is a conjunction. Keep the architecture separate
        # from the OS name so a Windows host cannot establish an ARM64 match.
        combined = re.fullmatch(r"(.+?)[\s(/_-]+(x64|x86_64|amd64|x86|i[36]86|arm64|aarch64|arm32|armv7)\)?", platform, re.I)
        required_arch = architecture_identity(combined[2] if combined else platform)
        os_match = platform_matches(combined[1], observed_os, exact_product=True) if combined else True
        if required_arch:
            actual_arch = architecture_identity(software.architecture)
            if os_match is False:
                mismatch = "PLATFORM_MISMATCH_CONFIRMED"
                continue
            if os_match is True and required_arch == actual_arch:
                return True, ""
            if actual_arch is None:
                unknown = "ARCH_UNKNOWN"
            elif os_match is None and required_arch == actual_arch:
                unknown = "PLATFORM_UNKNOWN"
            mismatch = "ARCH_MISMATCH_CONFIRMED"
        else:
            result = platform_matches(platform, observed_os, exact_product=True)
            if result is True:
                return True, ""
            if result is None:
                unknown = "PLATFORM_UNKNOWN"
            mismatch = "PLATFORM_MISMATCH_CONFIRMED"
    return (None, unknown) if unknown else (False, mismatch)


def _version_matches(installed: str, item: AffectedVersionRange, scheme: str) -> tuple[bool | None, str]:
    if item.less_than is not None and item.less_than_or_equal is not None:
        return None, "APPLICABILITY_INCOMPLETE"
    bound = item.less_than if item.less_than is not None else item.less_than_or_equal
    if item.version is None or (item.version == "*" and bound is None):
        return None, "APPLICABILITY_INCOMPLETE"
    start = compare_applicability_versions(installed, item.version, scheme) if item.version != "*" else None
    if start is not None and start.order is None:
        return None, start.reason or "VERSION_INCOMPARABLE"
    if bound is None:
        return start is not None and start.order == 0, ""
    if bound == "*":
        return start is None or start.order >= 0, ""
    end = compare_applicability_versions(installed, bound, scheme)
    if end.order is None:
        return None, end.reason or "VERSION_INCOMPARABLE"
    if start is not None:
        bounds = compare_applicability_versions(item.version, bound, scheme)
        if bounds.order is None or bounds.order > 0 or (bounds.order == 0 and item.less_than is not None):
            return None, bounds.reason or "APPLICABILITY_INCOMPLETE"
    return (start is None or start.order >= 0) and (end.order < 0 or end.order == 0 and item.less_than is None), ""


def _effective_status(installed: str, item: AffectedVersionRange, scheme: str) -> tuple[str | None, str]:
    status = (item.status or "unknown").casefold()
    latest = None
    for change in item.changes:
        at = change.get("at")
        changed_status = str(change.get("status", "")).casefold()
        if not at or changed_status not in {"affected", "unaffected", "unknown"}:
            return None, "APPLICABILITY_INCOMPLETE"
        comparison = compare_applicability_versions(installed, at, scheme)
        if comparison.order is None:
            return None, comparison.reason or "VERSION_INCOMPARABLE"
        if comparison.order >= 0:
            if latest is not None:
                ordering = compare_applicability_versions(at, latest, scheme)
                if ordering.order is None:
                    return None, ordering.reason or "VERSION_INCOMPARABLE"
                if ordering.order == 0 and status != changed_status:
                    return None, "APPLICABILITY_INCOMPLETE"
                if ordering.order < 0:
                    continue
            latest, status = at, changed_status
    return status, ""


def _product_matches(software: SoftwareProduct, item: AffectedVersionRange) -> bool:
    vendor_ok = bool(item.vendor) and _key(item.vendor) == _key(software.normalized_vendor)
    package = item.package_url.rstrip("/").split("/")[-1] if item.package_url else None
    return vendor_ok and any(
        candidate and _key(candidate) == _key(software.normalized_product)
        for candidate in (item.product, item.package_name, package)
    )


def _key(value: str) -> str:
    return value.replace("_", " ").replace("-", " ").casefold().strip()


def _unknown(code: str, reason: str) -> tuple[ApplicabilityStatus, str, int]:
    return ApplicabilityStatus.NOT_EVALUATED, f"{code}: {reason}", 30


def evaluate_nvd_cna_version(software, record, identity, operating_system):
    """Evaluate the assigning CNA's structured version data in an NVD response.

    Called only for a matching, otherwise satisfied NVD criterion with no usable
    version constraint. ADP data and prose descriptions cannot supply a range.
    """
    from cve.cpe_resolver import parse_cpe23_components
    from cve.providers.cve_program import parse_cna_affected

    source = str(record.source_identifier or "").casefold()
    if not source or not operating_system or str(record.vuln_status).casefold() == "rejected":
        return None
    entries = []
    for group in record.affected:
        if not isinstance(group, dict) or str(group.get("source", "")).casefold() != source:
            continue
        data = group.get("affectedData")
        if not isinstance(data, list):
            return None
        for item in data:
            if not isinstance(item, dict):
                return None
            same_name = (_key(str(item.get("vendor", ""))) == _key(software.normalized_vendor)
                         and _key(str(item.get("product", ""))) == _key(software.normalized_product))
            if (source == "secure@microsoft.com" and software.vendor.casefold() in {"microsoft", "microsoft corporation"}
                    and str(item.get("vendor", "")).casefold() == "microsoft" and identity.vendor == "microsoft"):
                expected = {
                    "onedrive": ("microsoft onedrive", "onedrive for windows"),
                    "visual_studio_code": ("microsoft visual studio code", "visual studio code"),
                }.get(identity.product)
                if expected:
                    same_name = (software.product.casefold().removesuffix(" (user)").removesuffix(" (system)") == expected[0]
                                 and str(item.get("product", "")).casefold() == expected[1])
            cpes = item.get("cpes", [])
            if not isinstance(cpes, list):
                return None
            parsed = [parse_cpe23_components(cpe) for cpe in cpes if isinstance(cpe, str)]
            def same_family(cpe):
                return cpe and (cpe.part, cpe.vendor, cpe.product) == (
                    identity.part, identity.vendor, identity.product)
            if not same_name and not any(map(same_family, parsed)):
                continue
            # Embedded CPEs are usable as identity assertions only. A constrained
            # CPE cannot be silently flattened into a generic product range.
            if cpes and (len(parsed) != len(cpes) or not all(
                same_family(cpe) and all(getattr(cpe, field) == "*" for field in
                    ("version", "update", "edition", "language", "sw_edition", "target_sw", "target_hw", "other"))
                for cpe in parsed
            )):
                return None
            if any(item.get(key) for key in ("programFiles", "programRoutines", "modules", "packageName", "collectionURL", "packageURL")):
                return None
            versions = item.get("versions")
            platforms = item.get("platforms", [])
            if (not isinstance(platforms, list) or not all(isinstance(p, str) for p in platforms)
                    or not isinstance(versions, list) or not versions or any(
                        not isinstance(v, dict) or not isinstance(v.get("version"), str)
                        or ("changes" in v and (not isinstance(v["changes"], list)
                            or not all(isinstance(change, dict) for change in v["changes"])))
                        for v in versions)):
                return None
            # Use the already corroborated family rather than a loose CNA alias.
            entries.append({**item, "vendor": software.normalized_vendor,
                            "product": software.normalized_product})
    ranges = parse_cna_affected(entries)
    if source == "secure@microsoft.com" and software.normalized_vendor.casefold() == "microsoft":
        # Microsoft uses "custom" for numeric product builds. Strict version
        # comparison still rejects symbolic bounds and mismatched build widths.
        ranges = [replace(row, version_type=None) if row.version_type == "custom" else row for row in ranges]
    status, reason, confidence = evaluate_cna_applicability(software, ranges, operating_system)
    return (status, reason, confidence) if status in {ApplicabilityStatus.AFFECTED, ApplicabilityStatus.NOT_AFFECTED} else None
