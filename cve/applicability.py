"""Version- and evidence-aware NVD CVE applicability."""

from __future__ import annotations

from dataclasses import dataclass, replace
import re
from typing import Any

from cve.cpe_resolver import ParsedCpe23, parse_cpe23_components
from cve.cna_applicability import evaluate_cna_applicability, evaluate_nvd_cna_version
from cve.environment import ARCH_KEYS, OS_KEYS, architecture_identity, environment_key, platform_matches, read_environment
from cve.models import ApplicabilityStatus, CpeCandidate, CpeMatchStatus, CveRecord
from software.models import SoftwareProduct
from software.version import VersionEvidence, compare_applicability_versions, installed_version_evidence

ENVIRONMENT_COMPONENTS = {
    "update": ("Update", "OSUpdate", "CpeUpdate"),
    "edition": ("Edition", "OSEdition", "WindowsEdition", "operatingSystem.edition"),
    "language": ("Language", "OSLanguage", "Locale", "operatingSystem.language"),
    "sw_edition": ("SoftwareEdition", "SWEdition", "SwEdition"),
}
OS_VERSION_KEYS = ("OSVersion", "OperatingSystemVersion", "operatingSystem.version")
START = ("versionStartIncluding", "versionStartExcluding")
END = ("versionEndIncluding", "versionEndExcluding")
TEAMS_CLASSIC_VERSION = re.compile(r"1\.[0-9]{1,3}\.0{1,2}\.[0-9]{1,8}")
CHROME_SCOPE = re.compile(r"\bin Google Chrome (?:on(?:\s+on)?|for)\s+", re.I)
CHROME_PLATFORMS = r"Linux|Windows|macOS|Mac|Android|iOS|ChromeOS"
CHROME_PLATFORM = re.compile(CHROME_SCOPE.pattern + rf"({CHROME_PLATFORMS}) (?:prior to|before) ([0-9]+(?:\.[0-9]+){{3}})(?![\w-]|\.[0-9])", re.I)
CHROME_LINUX_TOOLKIT = re.compile(r"\bin Linux Toolkit Theming in Google Chrome prior to\b", re.I)
CHROME_UNPARSED_PLATFORM = re.compile(rf"\b(?:on|for)\s+(?:{CHROME_PLATFORMS})\b|\b(?:{CHROME_PLATFORMS})\s+(?:prior to|before)\b", re.I)
CHROME_RELEASE_REFERENCE = re.compile(r"https://chromereleases\.googleblog\.com/20[0-9]{2}/[0-9]{2}/[^?#]+\.html(?:[?#].*)?")


@dataclass(frozen=True, slots=True)
class EvaluationResult:
    status: ApplicabilityStatus
    reason: str
    confidence: int
    matched_criteria: list[str]
    has_vulnerable_match: bool = False
    reason_code: str = "APPLICABILITY_INCOMPLETE"
    version_constraints: tuple[dict[str, Any], ...] = ()


def evaluate_applicability(
    software: SoftwareProduct, cpe: CpeCandidate, cve: CveRecord,
    environment_data: dict[str, Any] | None = None,
) -> tuple[ApplicabilityStatus, str, int, list[str]]:
    result = evaluate_applicability_result(software, cpe, cve, environment_data)
    return result.status, result.reason, result.confidence, result.matched_criteria


def evaluate_applicability_result(
    software: SoftwareProduct, cpe: CpeCandidate, cve: CveRecord,
    environment_data: dict[str, Any] | None = None,
    *, version: VersionEvidence | None = None,
) -> EvaluationResult:
    identity = parse_cpe23_components(cpe.cpe_name)
    if cpe.deprecated or cpe.match_status in {CpeMatchStatus.AMBIGUOUS, CpeMatchStatus.NOT_FOUND} or cpe.confidence < 80 or identity is None:
        return _unknown("MISSING_AUTHORITATIVE_PRODUCT_MAPPING", "CPE product identity is uncertain")
    version = version or installed_version_evidence(software)
    if version.reason:
        return _unknown(version.reason, "Installed version evidence could not be established")
    if not cve.configurations:
        return _unknown("APPLICABILITY_INCOMPLETE", "NVD record has no applicability configuration")
    if str(cve.vuln_status).casefold() == "rejected" or cve.cve_id == "UNKNOWN":
        return _unknown("APPLICABILITY_INCOMPLETE", "NVD record has no active CVE identity")
    result = _combine("OR", [
        _evaluate_node(software, cpe, identity, cve, config, environment_data, version, (("OR", index),))
        for index, config in enumerate(cve.configurations)
    ])
    if result.status == ApplicabilityStatus.AFFECTED and not result.has_vulnerable_match:
        return _unknown("APPLICABILITY_INCOMPLETE", "CVE configuration contains no confirmed vulnerable software criteria", result.matched_criteria)
    if _is_chrome_cna(software, identity, cve):
        return _chrome_scope(software, cve, version, read_environment(environment_data, OS_KEYS), result)
    return result


def _is_chrome_cna(software: SoftwareProduct, identity: ParsedCpe23, cve: CveRecord) -> bool:
    return ((identity.part, identity.vendor, identity.product) == ("a", "google", "chrome")
            and software.product.casefold() == "google chrome"
            and software.vendor.casefold() in {"google", "google llc", "google inc.", "google inc"}
            and str(cve.source_identifier or "").casefold() == "chrome-cve-admin@google.com"
            and any(CHROME_RELEASE_REFERENCE.fullmatch(url) for url in cve.references))


def _chrome_scope(software, cve, version, operating_system, result):
    """Conjoin advisory scope with NVD evidence and retain source disagreements for review."""
    def review(code, reason):
        return replace(result, status=ApplicabilityStatus.NOT_EVALUATED, reason=reason,
                       confidence=30, reason_code=code, has_vulnerable_match=True)

    # A specific, structured OS witness has more weight than a wildcard CPE.
    structured = any((cpe := parse_cpe23_components(criterion)) and
                     (cpe.part == "o" or cpe.target_sw not in {"*", "-"})
                     for criterion in result.matched_criteria)
    cna = _chrome_structured_scope(software, cve, operating_system)
    if cna:
        status, reason, _ = cna
        if status == ApplicabilityStatus.NOT_EVALUATED:
            return result if result.status == ApplicabilityStatus.NOT_AFFECTED else review("CHROME_SCOPE_UNRESOLVED", reason)
        if status == result.status:
            return result
        if status == ApplicabilityStatus.NOT_AFFECTED and result.status == ApplicabilityStatus.AFFECTED and not structured:
            return replace(result, status=status, reason=reason, confidence=90,
                           has_vulnerable_match=False, reason_code=reason.partition(":")[0] if ":" in reason else "CNA_EXPLICIT_EXCLUSION")
        return review("CHROME_SOURCE_SCOPE_CONFLICT", "Structured Chrome CNA and NVD applicability differ")

    clauses = list(CHROME_PLATFORM.finditer(cve.description))
    hints = list(CHROME_SCOPE.finditer(cve.description))
    remaining = CHROME_PLATFORM.sub("", cve.description)
    if hints and (len(hints) != len(clauses) or CHROME_UNPARSED_PLATFORM.search(remaining)):
        return result if structured or result.status == ApplicabilityStatus.NOT_AFFECTED else review(
            "CHROME_SCOPE_UNRESOLVED", "Chrome CNA description contains a platform clause with incomplete bounds")
    toolkit = bool(CHROME_LINUX_TOOLKIT.search(cve.description))
    if not clauses and not toolkit:
        return result
    scopes = [("macOS" if m[1].casefold() == "mac" else m[1], m[2]) for m in clauses]
    if toolkit and not scopes:
        scopes = [("Linux", None)]
    for platform, bound in scopes:
        if any(other.casefold() == platform.casefold() and limit != bound for other, limit in scopes):
            return review("CHROME_SCOPE_UNRESOLVED", "Chrome CNA lists different bounds for the same platform")
    matching = [(name, bound) for name, bound in scopes if platform_matches(name, operating_system, exact_product=True) is True]
    if not matching and not operating_system and result.status != ApplicabilityStatus.NOT_AFFECTED:
        return review("PLATFORM_UNKNOWN", "The Chrome CNA requires platform evidence")
    if not matching:
        if result.status == ApplicabilityStatus.NOT_AFFECTED:
            return result
        if any(platform_matches(name, operating_system, exact_product=True) is None for name, _ in scopes):
            return review("PLATFORM_UNKNOWN", "The Chrome CNA requires platform evidence")
        if structured:
            return review("CHROME_SOURCE_SCOPE_CONFLICT", "Google's platform description conflicts with structured NVD evidence")
        return replace(result, status=ApplicabilityStatus.NOT_AFFECTED,
                       reason="The Chrome CNA advisory platforms exclude the collected OS", confidence=90,
                       reason_code="PLATFORM_MISMATCH_CONFIRMED", has_vulnerable_match=False)
    for name, bound in matching:
        if bound is None:
            if result.status != ApplicabilityStatus.AFFECTED:
                return result
            break
        comparison = compare_applicability_versions(version.interpreted, bound, version.scheme)
        if comparison.order is None:
            return review("CHROME_SCOPE_UNRESOLVED", "Chrome CNA clause uses an incomparable version")
        if comparison.order < 0:
            if result.reason_code in {"VERSION_OUTSIDE_RANGE", "PLATFORM_MISMATCH_CONFIRMED"}:
                return review("CHROME_SOURCE_SCOPE_CONFLICT", "Chrome CNA clause and structured NVD evidence differ")
            break
    else:
        if structured and result.status == ApplicabilityStatus.AFFECTED:
            return review("CHROME_SOURCE_SCOPE_CONFLICT", "Chrome CNA clause and structured NVD version bounds differ")
        return replace(result, status=ApplicabilityStatus.NOT_AFFECTED, reason="Installed version is at or above the Chrome CNA platform bounds",
                       confidence=90, reason_code="VERSION_OUTSIDE_RANGE", has_vulnerable_match=False)
    if result.status == ApplicabilityStatus.AFFECTED:
        return replace(result, reason=f"{result.reason}. The Chrome CNA platform requirement ({name}) matches")
    return result


def _chrome_structured_scope(software, cve, operating_system):
    from cve.providers.cve_program import parse_cna_affected

    items = [{**item, "vendor": software.normalized_vendor, "product": software.normalized_product}
             for group in cve.affected if isinstance(group, dict) and group.get("source") == cve.source_identifier
             for item in (group.get("affectedData") or []) if isinstance(item, dict)
             and str(item.get("vendor", "")).casefold() == "google"
             and str(item.get("product", "")).casefold() in {"chrome", "google chrome"}]
    if not items or not any(item.get("platforms") for item in items):
        return None
    if (any(item.get(field) for item in items for field in ("programFiles", "programRoutines", "cpes", "packageName", "packageURL"))
            or any(not isinstance(item.get("platforms", []), list) or not all(isinstance(value, str) for value in item.get("platforms", [])) for item in items)):
        return ApplicabilityStatus.NOT_EVALUATED, "Chrome CNA structured scope has additional conditions", 30
    ranges = [replace(row, version_type="numeric" if row.version_type == "custom" else row.version_type,
                      version="*" if row.version in {"0", "0.0.0", "0.0.0.0"} and (row.less_than or row.less_than_or_equal) else row.version)
              for row in parse_cna_affected(items)]
    return evaluate_cna_applicability(software, ranges, operating_system)


def _evaluate_node(
    software: SoftwareProduct, cpe: CpeCandidate, identity: ParsedCpe23,
    cve: CveRecord, node: Any, environment: dict[str, Any] | None, version: VersionEvidence, path: tuple,
) -> EvaluationResult:
    if not isinstance(node, dict) or node.get("negate", False) is not False:
        return _unknown("APPLICABILITY_INCOMPLETE", "Invalid or negated NVD applicability node")
    operator = str(node.get("operator", "OR")).upper()
    if operator not in {"AND", "OR"}:
        return _unknown("APPLICABILITY_INCOMPLETE", "Unsupported NVD applicability operator")
    results = []
    for key in ("nodes", "children", "cpeMatch"):
        values = node.get(key, [])
        if not isinstance(values, list):
            return _unknown("APPLICABILITY_INCOMPLETE", "Malformed NVD applicability criteria")
        for index, value in enumerate(values):
            branch = (*path, (operator, key, index))
            if key == "cpeMatch":
                results.append(_evaluate_match(software, cpe, identity, cve, value, environment, version, branch))
            else:
                results.append(_evaluate_node(software, cpe, identity, cve, value, environment, version, branch))
    return _combine(operator, results)


def _evaluate_match(
    software: SoftwareProduct, cpe: CpeCandidate, identity: ParsedCpe23,
    cve: CveRecord, match: Any, environment: dict[str, Any] | None, evidence: VersionEvidence, path: tuple,
) -> EvaluationResult:
    if not isinstance(match, dict) or type(match.get("vulnerable")) is not bool:
        return _unknown("APPLICABILITY_INCOMPLETE", "Invalid NVD vulnerability criterion")
    criteria = str(match.get("criteria", ""))
    parsed = parse_cpe23_components(criteria)
    if parsed is None:
        return _unknown("APPLICABILITY_INCOMPLETE", "CPE criteria could not be parsed")
    vulnerable = match["vulnerable"]
    if parsed.part == "h" and not vulnerable:
        return _unknown("ADVISORY_CONDITIONS_UNRESOLVED", "Required hardware is outside the evaluated software scope", [criteria])
    if parsed.part == "o" and not vulnerable:
        platform = platform_matches(parsed.product, read_environment(environment, OS_KEYS), exact_product=True)
        if platform is None:
            return _unknown("PLATFORM_UNKNOWN", "Operating-system applicability constraint cannot be confirmed", [criteria])
        if not platform:
            return _excluded("PLATFORM_MISMATCH_CONFIRMED", "Collected operating system excludes the required platform", criteria)
        installed, scheme = read_environment(environment, OS_VERSION_KEYS), "numeric"
        version_source = "OPERATING_SYSTEM_VERSION"
    else:
        if parsed.part not in {"a", "o"} or any(value in {"*", "-"} for value in (parsed.vendor, parsed.product)):
            return _unknown("MISSING_AUTHORITATIVE_PRODUCT_MAPPING", "CPE criterion has no concrete product identity", [criteria])
        if parsed.part != identity.part or (environment_key(parsed.vendor), environment_key(parsed.product)) != (
            environment_key(cpe.vendor), environment_key(cpe.product)
        ):
            if vulnerable:
                return _excluded("PRODUCT_MISMATCH_CONFIRMED", "Vulnerable criterion describes a different product", criteria)
            return _unknown("ADVISORY_CONDITIONS_UNRESOLVED", "Prerequisite application is outside the evaluated product", [criteria])
        installed, scheme = evidence.interpreted, evidence.scheme
        version_source = evidence.source

    exact = parsed.version
    if scheme == "java8-update" and (parsed.vendor, parsed.product) == ("oracle", "jre") and parsed.version == "1.8.0":
        update = re.fullmatch(r"update_([1-9][0-9]{0,4})", parsed.update)
        if update:
            exact = f"8u{update[1]}"
            parsed = replace(parsed, update="*")
        elif parsed.update == "*" and any(key in match for key in (*START, *END)):
            exact = "*"
    if parsed.part == "o" and not vulnerable and exact == "-" and not any(key in match for key in (*START, *END)):
        # This platform prerequisite names an OS family without a version axis.
        exact = "*"
    desktop_start = _teams_windows_desktop_start(software, cve, parsed, match, environment)
    if desktop_start:
        match = {**match, "versionStartIncluding": desktop_start}
        parsed = replace(parsed, target_sw="windows")
    if parsed.part == "a" and scheme == "numeric" and installed:
        exact, match = _historical_release_bounds(parsed, installed, exact, match)
    version = _evaluate_version(installed, scheme, exact, match, criteria, vulnerable)
    if desktop_start and version.status == ApplicabilityStatus.AFFECTED:
        version = replace(
            version,
            reason=f"Installed version matches Microsoft's affected Windows desktop range "
                   f"from {desktop_start} to before {match['versionEndExcluding']}, corroborating the NVD criterion",
        )
    environment_result = _evaluate_environment(parsed, software, identity, environment, criteria)
    if (vulnerable and environment_result is None and exact in {"-", "*"}
            and not any(key in match for key in (*START, *END))
            and version.status == ApplicabilityStatus.NOT_EVALUATED
            and version.reason_code in {"CPE_VERSION_NA", "APPLICABILITY_INCOMPLETE"}):
        source_result = evaluate_nvd_cna_version(software, cve, identity, read_environment(environment, OS_KEYS))
        if source_result:
            status, reason, confidence = source_result
            version = EvaluationResult(status, reason, confidence, [criteria],
                status == ApplicabilityStatus.AFFECTED, "CNA_STRUCTURED_VERSION")
    decision = _combine("AND", [version, environment_result]) if environment_result else version
    constraint = dict(source="NVD", sourceIdentifier=cve.source_identifier, cpe=criteria, path=path,
                      installedVersion=installed, versionScheme=scheme, versionSource=version_source,
                      exactVersion=exact, vulnerable=vulnerable, reasonCode=decision.reason_code,
                      bounds={key: match[key] for key in (*START, *END) if key in match})
    if desktop_start:
        constraint.update(derivedBoundSource="MICROSOFT_CNA")
    return replace(decision, version_constraints=(constraint,))


def _teams_windows_desktop_start(
    software: SoftwareProduct, cve: CveRecord, parsed: ParsedCpe23,
    match: dict[str, Any], environment: dict[str, Any] | None,
) -> str | None:
    """Scope the platformless classic Teams range using Microsoft's named range."""
    upper = match.get("versionEndExcluding")
    if (
        (parsed.part, parsed.vendor, parsed.product, parsed.target_sw, parsed.version) != ("a", "microsoft", "teams", "-", "*")
        or not match["vulnerable"] or any(key in match for key in (*START, END[0]))
        or software.vendor.casefold() not in {"microsoft", "microsoft corporation"}
        or software.product.casefold() != "microsoft teams"
        or not TEAMS_CLASSIC_VERSION.fullmatch(software.version)
        or not isinstance(upper, str) or not TEAMS_CLASSIC_VERSION.fullmatch(upper)
        or platform_matches("windows", read_environment(environment, OS_KEYS)) is not True
        or cve.source_identifier != "secure@microsoft.com"
    ):
        return None
    desktop = [
        product
        for source in cve.affected
        if isinstance(source, dict) and source.get("source") == cve.source_identifier
        and isinstance(source.get("affectedData"), list)
        for product in source["affectedData"]
        if isinstance(product, dict) and product.get("vendor") == "Microsoft"
        and product.get("product") == "Microsoft Teams for Desktop"
    ]
    if len(desktop) != 1 or any(key in desktop[0] for key in ("platforms", "modules", "defaultStatus")):
        return None
    versions = desktop[0].get("versions")
    if not isinstance(versions, list) or len(versions) != 1 or not isinstance(versions[0], dict):
        return None
    version = versions[0]
    if version != {"version": version.get("version"), "lessThan": upper, "versionType": "custom", "status": "affected"}:
        return None
    start = version["version"]
    return start if compare_applicability_versions(start, upper).order == -1 else None


def _historical_release_bounds(parsed, installed, exact, match):
    """Compare old build-qualified releases only across distinct release numbers."""
    family = (parsed.vendor, parsed.product)
    suffix = {("vmware", "workstation"): r"_build_\d+", ("wireshark", "wireshark"): r"[a-z]"}.get(family)
    if not suffix or not re.fullmatch(r"\d+\.\d+\.\d+", installed):
        return exact, match

    def release(value):
        if not isinstance(value, str):
            return value
        part = re.fullmatch(r"(\d+\.\d+\.\d+)" + suffix, value)
        if part and compare_applicability_versions(installed, part[1]).order in {-1, 1}:
            return part[1]
        return value

    return release(exact), {key: release(value) if key in (*START, *END) else value for key, value in match.items()}


def _evaluate_version(
    installed: str | None, scheme: str, exact: str, match: dict[str, Any], criteria: str, vulnerable: bool,
) -> EvaluationResult:
    if exact == "-" or any(match.get(key) == "-" for key in (*START, *END)):
        return _unknown("CPE_VERSION_NA", "CPE version has NA semantics", [criteria])
    if (scheme in {"dotnet-release", "node-release"} and re.fullmatch(r"[0-9]+\.[0-9]+", exact)
            and installed and installed.split(".")[:2] == exact.split(".")):
        return _unknown("VERSION_INCOMPARABLE", "Exact family label does not specify a patch version", [criteria])
    starts, ends = ([key for key in keys if key in match] for keys in (START, END))
    if len(starts) > 1 or len(ends) > 1:
        return _unknown("APPLICABILITY_INCOMPLETE", "NVD range contains duplicate bounds", [criteria])
    if starts and ends:
        order = compare_applicability_versions(match[starts[0]], match[ends[0]], scheme)
        if order.order is None:
            return _unknown(order.reason or "VERSION_INCOMPARABLE", "NVD range bounds use incompatible version evidence", [criteria])
        if order.order > 0 or (order.order == 0 and (starts[0].endswith("Excluding") or ends[0].endswith("Excluding"))):
            return _unknown("APPLICABILITY_INCOMPLETE", "NVD range bounds are contradictory", [criteria])
    if exact == "*" and not starts and not ends and vulnerable:
        return _unknown("APPLICABILITY_INCOMPLETE", "Wildcard CPE version has no reliable affected-version range", [criteria])
    tests = [(match[key], allowed) for key, allowed in (
        (START[0], {0, 1}), (START[1], {1}), (END[0], {-1, 0}), (END[1], {-1})
    ) if key in match]
    if exact != "*":
        tests.append((exact, {0}))
    comparisons = [(compare_applicability_versions(installed, bound, scheme), allowed) for bound, allowed in tests]
    for comparison, _ in comparisons:
        if comparison.order is None:
            return _unknown(comparison.reason or "VERSION_INCOMPARABLE", "Installed version cannot be compared reliably with NVD version criteria", [criteria])
    if any(comparison.order not in allowed for comparison, allowed in comparisons):
        return _excluded("VERSION_OUTSIDE_RANGE", "Installed version is outside the NVD version criteria", criteria)
    return EvaluationResult(ApplicabilityStatus.AFFECTED, "Installed version matches vulnerable NVD criteria" if vulnerable else "NVD prerequisite matched", 95, [criteria], vulnerable, "VERSION_MATCH")


def _evaluate_environment(
    parsed: ParsedCpe23, software: SoftwareProduct, identity: ParsedCpe23,
    environment: dict[str, Any] | None, criteria: str,
) -> EvaluationResult | None:
    unknown = None
    if parsed.target_sw != "*":
        platform = platform_matches(parsed.target_sw, read_environment(environment, OS_KEYS + ("TargetSW",)), exact_product=True)
        if platform is False:
            return _excluded("PLATFORM_MISMATCH_CONFIRMED", "Collected operating system excludes the required platform", criteria)
        if platform is None:
            unknown = _unknown("PLATFORM_UNKNOWN", "CPE platform (target_sw) cannot be confirmed", [criteria])
    if parsed.target_hw != "*":
        observed = software.architecture if parsed.part == "a" else read_environment(environment, ARCH_KEYS)
        actual, expected = architecture_identity(observed), architecture_identity(parsed.target_hw)
        if actual and expected and actual != expected:
            return _excluded("ARCH_MISMATCH_CONFIRMED", "Collected product architecture excludes the required architecture", criteria)
        if not (actual and expected) and unknown is None:
            unknown = _unknown("ARCH_UNKNOWN", "CPE architecture (target_hw) cannot be confirmed from the relevant product evidence", [criteria])
    for component, keys in ENVIRONMENT_COMPONENTS.items():
        expected_value = getattr(parsed, component)
        if expected_value == "*":
            continue
        if (component == "update" and expected_value == "-" and parsed.part == "a"
                and (identity.vendor, identity.product) == ("wireshark", "wireshark")
                and software.vendor.casefold().startswith("the wireshark developer community")
                and re.fullmatch(r"Wireshark \d+\.\d+\.\d+(?: (?:x64|x86))?", software.product, re.I)):
            continue
        if (component == "sw_edition" and expected_value == "-"
                and (identity.vendor, identity.product) == ("nodejs", "node.js")
                and software.product.casefold() == "node.js"
                and installed_version_evidence(software).source == "NODEJS_RELEASE_VERSION"):
            # The official Node.js runtime has no software edition dimension.
            continue
        if component == "sw_edition" and parsed.part == "a" and identity.sw_edition not in {"*", "-"}:
            if expected_value != "-" and environment_key(identity.sw_edition) != environment_key(expected_value):
                return _excluded("EDITION_MISMATCH_CONFIRMED", "CPE software edition differs from the validated product identity", criteria)
            observed_value = identity.sw_edition
        else:
            observed_value = read_environment(environment, keys)
        if component == "edition" and observed_value:
            editions = {"professional": "pro", "pro": "pro", "enterprise": "enterprise", "education": "education", "home": "home"}
            expected_edition = editions.get(environment_key(expected_value))
            actual_edition = editions.get(environment_key(observed_value))
            if expected_edition and actual_edition:
                if expected_edition != actual_edition:
                    return _excluded("EDITION_MISMATCH_CONFIRMED", "Observed edition excludes the required CPE edition", criteria)
                continue
        if not observed_value or expected_value == "-" or environment_key(observed_value) != environment_key(expected_value):
            if unknown is None:
                unknown = _unknown("EDITION_UNKNOWN" if "edition" in component else "APPLICABILITY_INCOMPLETE",
                                   f"CPE environment component {component} cannot be confirmed", [criteria])
    if parsed.other != "*" and unknown is None:
        unknown = _unknown("APPLICABILITY_INCOMPLETE", "CPE other component cannot be confirmed", [criteria])
    return unknown


def _combine(operator: str, results: list[EvaluationResult]) -> EvaluationResult:
    if not results:
        return _unknown("APPLICABILITY_INCOMPLETE", "NVD configuration has no evaluable criteria")
    constraints = tuple(item for result in results for item in result.version_constraints)
    if operator == "AND":
        excluded = next((item for item in results if item.status == ApplicabilityStatus.NOT_AFFECTED), None)
        if excluded:
            return replace(excluded, version_constraints=constraints)
        unknown = next((item for item in results if item.status != ApplicabilityStatus.AFFECTED), None)
        if unknown:
            known_match = any(item.has_vulnerable_match for item in results)
            reviewable_constraint = unknown.reason_code in {"PLATFORM_UNKNOWN", "ARCH_UNKNOWN", "EDITION_UNKNOWN"} or (
                "Prerequisite application is outside" in unknown.reason or "cannot be confirmed" in unknown.reason
            )
            criteria = [criterion for item in results for criterion in item.matched_criteria] if known_match else unknown.matched_criteria
            return replace(_unknown(unknown.reason_code, f"AND constraint unresolved: {unknown.reason}", criteria),
                           has_vulnerable_match=known_match and reviewable_constraint, version_constraints=constraints)
        affected = results
    else:
        affected = [item for item in results if item.status == ApplicabilityStatus.AFFECTED and item.has_vulnerable_match]
        if not affected:
            unresolved = [item for item in results if item.status == ApplicabilityStatus.NOT_EVALUATED]
            unknown = next((item for item in unresolved if item.has_vulnerable_match), unresolved[0] if unresolved else None)
            if unknown:
                return replace(unknown, version_constraints=constraints)
            if all(item.status == ApplicabilityStatus.NOT_AFFECTED for item in results):
                return replace(results[0], version_constraints=constraints)
            affected = [item for item in results if item.status == ApplicabilityStatus.AFFECTED]
    return EvaluationResult(
        ApplicabilityStatus.AFFECTED, affected[0].reason, 95,
        [criterion for item in affected for criterion in item.matched_criteria],
        any(item.has_vulnerable_match for item in affected), affected[0].reason_code,
        constraints,
    )


def _unknown(code: str, reason: str, criteria: list[str] | None = None) -> EvaluationResult:
    return EvaluationResult(ApplicabilityStatus.NOT_EVALUATED, reason, 30, criteria or [], reason_code=code)


def _excluded(code: str, reason: str, criteria: str) -> EvaluationResult:
    return EvaluationResult(ApplicabilityStatus.NOT_AFFECTED, reason, 90, [criteria], reason_code=code)
