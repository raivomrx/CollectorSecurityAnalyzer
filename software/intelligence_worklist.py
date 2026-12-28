"""Privacy-minimized, family-grouped vulnerability-intelligence gap worklist."""

from collections import Counter
import re
from typing import Any

from software.identity import canonical_family
from cve.discovery_snapshot import SOURCE_FILES


_PRIORITY_WORDS = re.compile(
    r"\b(?:browser|chrome|firefox|edge|webview2?|onedrive|teams|office|malware|defender|security|"
    r"vpn|remote|reader|acrobat|zip|driver|python|putty|nessus|wazuh)\b"
    r"|\bnode\.js\b|\bvisual studio code\b", re.I,
)


def _next_step(reason, version, product, scope):
    if scope.get("relation") == "CPYTHON_MSI_RELEASE_SET":
        return "CSA team", "Independent component scope", "Review the linked CPython interpreter and retain the component registration separately."
    if product.casefold().startswith("realtek ") and reason in {"MISSING_AUTHORITATIVE_PRODUCT_MAPPING", "NO_AUTHORITATIVE_MAPPING"}:
        return "CSA team", "Device-specific OEM driver branch", "Match the device model and driver release to its OEM security notices."
    if reason == "ADVISORY_VERSION_SCOPE_UNAVAILABLE":
        return "CSA team", "Full release coverage", "Find a current catalogue covering this release and compare the remaining advisories."
    if reason == "ADVISORY_CONDITIONS_UNRESOLVED":
        return "CSA team", "Advisory prerequisites", "Verify the required application, driver branch or platform against the collected inventory."
    if not version or version in {"Unknown", "Unverified"} or reason == "VERSION_UNAVAILABLE":
        return "Customer", "Installed release", "Confirm the version shown in the installed application."
    if reason in {"ARCH_UNKNOWN", "EDITION_UNKNOWN", "PLATFORM_UNKNOWN"}:
        return "Customer", "Installed edition, platform or architecture", "Confirm the installed variant against the advisory."
    if reason in {"MISSING_AUTHORITATIVE_PRODUCT_MAPPING", "NO_AUTHORITATIVE_MAPPING", "AMBIGUOUS_IDENTITY"}:
        return "CSA team", "Verified product or component identity", "Match the publisher, registration and release branch to the product catalogue."
    if reason in {"PROVIDER_STALE", "PROVIDER_ERROR", "PROVIDER_UNAVAILABLE", "NO_CVE_ROWS",
                  "PRODUCT_DEADLINE_EXCEEDED", "PROVIDER_RATE_LIMIT", "ANALYSIS_CANCELLED"}:
        return "CSA team", "Current source covering this release", "Refresh the applicable source and repeat the scoped lookup."
    if reason == "SOURCE_CONFLICT":
        return "CSA team", "Consistent applicability evidence", "Compare the conflicting source revisions and vendor conditions."
    if reason in {"VERSION_SCHEME_UNSUPPORTED", "VERSION_INCOMPARABLE", "CPE_VERSION_NA", "VERSION_SOURCE_CONFLICT"}:
        return "CSA team", "Comparable version bounds", "Check the vendor release scheme and the affected-version range."
    if reason == "NOT_EVALUATED":
        return "CSA team", "Completed product check", "Run CVE analysis for this installation."
    return "CSA team", "Applicable advisory scope", "Check the release branch, dependencies and vendor conditions."


def intelligence_worklist(endpoints: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Rank unresolved families by eligible impact, relevance and repetition."""
    grouped = {}
    for index, endpoint in enumerate(endpoints):
        legacy_seen = set()
        for software in endpoint.get("softwareResults", []):
            pipe = software.get("cvePipeline", {})
            if pipe.get("terminalStatus") == "COMPLETED" and not any(
                item.get("matchStatus") in {"POSSIBLE", "POSSIBLY_AFFECTED", "NOT_EVALUATED", "REVIEW_REQUIRED"}
                or item.get("sourceResolution", {}).get("status") == "SOURCE_CONFLICT"
                for item in software.get("cveDetails", [])
            ):
                continue
            vendor = str(software.get("normalizedVendor") or software.get("publisher") or "Unknown")
            product = str(software.get("normalizedProduct") or software.get("displayName") or "Unknown")
            version = str(software.get("evaluatedVersion") or software.get("normalizedVersion")
                          or software.get("displayVersion") or "Unknown")
            family = canonical_family(vendor, product)
            identity = (*family, version, software.get("architecture"))
            if "observationCount" not in software:
                # Legacy reports did not carry distinct installation observation counts.
                if identity in legacy_seen:
                    continue
                legacy_seen.add(identity)
            row = grouped.setdefault(family, {
                "canonicalVendor": vendor, "canonicalProduct": product,
                "displayVariants": set(), "versions": set(), "endpointInstanceCount": 0,
                "eligibleInstanceCount": 0, "endpoints": set(), "terminalReasons": Counter(),
                "candidateAuthoritativeSources": set(), "candidateCpeFamilies": set(),
                "confidenceBlockers": set(), "retryable": False,
                "componentClassifications": Counter(),
                "instanceGaps": [],
            })
            row["displayVariants"].add(str(software.get("displayName") or product))
            row["versions"].add(version)
            row["endpointInstanceCount"] += 1
            row["eligibleInstanceCount"] += int(pipe.get("eligibilityStatus") == "ELIGIBLE")
            row["endpoints"].add(index)
            reason = str(pipe.get("terminalReasonCode") or "NOT_EVALUATED")
            if reason == "EVALUATION_COMPLETED":
                reason = "APPLICABILITY_INCOMPLETE"
            row["terminalReasons"][reason] += 1
            discovery = pipe.get("discoveryTrace", {}).get("productDiscovery") or {}
            scope = software.get("componentScope", {})
            display = software.get("displayName") or product
            owner, missing, next_step = _next_step(reason, version, display, scope)
            driver = pipe.get("discoveryTrace", {}).get("driverScope", {})
            if driver.get("oemModelObserved"):
                missing = "Device ID and OEM driver branch"
                next_step = "Match the recorded system model and driver version to its device-specific OEM advisory."
            candidates = [
                {"cveId": item["cveId"], "reasonCode": item.get("applicabilityReasonCode") or reason,
                 "reason": item.get("matchRationale", ""),
                 "sources": [source for source in item.get("discoveryEvidence", [])
                             if source.get("provider") in SOURCE_FILES or source.get("provider") == "NVD"],
                 "sourceResolution": item.get("sourceResolution", {})}
                for item in software.get("cveDetails", [])
                if item.get("matchStatus") not in {"AFFECTED", "CONFIRMED"}
                or item.get("sourceResolution", {}).get("status") == "SOURCE_CONFLICT"
            ]
            row["instanceGaps"].append({
                    "endpointOrdinal": index + 1,
                    "endpoint": endpoint.get("displayName", f"Endpoint {index + 1:02d}"),
                    "installationKey": software.get("installationKey", ""),
                    "product": display,
                    "owner": owner, "missingEvidence": missing, "nextAction": next_step,
                    "candidates": candidates,
                    "version": version,
                    "architecture": software.get("architecture", "UNKNOWN"),
                    "scope": software.get("scope", "UNKNOWN"),
                    "eligibilityStatus": pipe.get("eligibilityStatus", "NOT_EVALUATED"),
                    "terminalStatus": pipe.get("terminalStatus", "NOT_EVALUATED"),
                    "terminalReasonCode": reason,
                    "sourceLookups": [item for item in discovery.get("lookups", [])
                                      if item.get("provider") in SOURCE_FILES or item.get("provider") == "NVD"],
            })
            row["componentClassifications"][scope.get("classification", "INDEPENDENT_PRODUCT")] += 1
            if scope.get("evidenceSource"):
                row["candidateAuthoritativeSources"].add(scope["evidenceSource"])
            trace = pipe.get("discoveryTrace") or {}
            if trace.get("aliasSource"):
                row["candidateAuthoritativeSources"].add(trace["aliasSource"])
            if trace.get("mappingEvidence"):
                row["candidateAuthoritativeSources"].add(trace["mappingEvidence"])
            if pipe.get("cpe"):
                row["candidateCpeFamilies"].add(pipe["cpe"])
            for candidate in trace.get("topCandidates", []):
                if candidate.get("cpe"):
                    row["candidateCpeFamilies"].add(candidate["cpe"])
                if candidate.get("rejectionReason"):
                    row["confidenceBlockers"].add(candidate["rejectionReason"])
            if pipe.get("failureReason"):
                row["confidenceBlockers"].add(pipe["failureReason"])
            row["retryable"] |= bool(pipe.get("retryable"))
    result = []
    for row in grouped.values():
        reasons = dict(sorted(row.pop("terminalReasons").items()))
        row["terminalReasons"] = reasons
        row["componentClassifications"] = dict(sorted(row["componentClassifications"].items()))
        row["endpointCount"] = len(row.pop("endpoints"))
        row["instanceGaps"].sort(key=lambda gap: (gap["endpointOrdinal"], gap["installationKey"]))
        for key in ("displayVariants", "versions", "candidateAuthoritativeSources", "candidateCpeFamilies", "confidenceBlockers"):
            row[key] = sorted(row[key])
        row["securityRelevance"] = bool(_PRIORITY_WORDS.search(row["canonicalProduct"]))
        row["recommendedResolverAction"] = (
            "Validate effective edition/platform and authoritative affected-version bounds."
            if any(key in reasons for key in ("APPLICABILITY_INCOMPLETE", "EDITION_UNKNOWN", "CPE_VERSION_NA")) else
            "Verify exact vendor/product/component identity against the authoritative product catalog."
        )
        result.append(row)
    return sorted(result, key=lambda row: (-row["eligibleInstanceCount"], -row["securityRelevance"],
                                         -row["endpointCount"], sorted(row["terminalReasons"]),
                                         row["canonicalVendor"], row["canonicalProduct"]))
