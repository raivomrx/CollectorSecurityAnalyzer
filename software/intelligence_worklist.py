"""Privacy-minimized, family-grouped vulnerability-intelligence gap worklist."""

from collections import Counter
import re
from typing import Any

from software.identity import canonical_family


_PRIORITY_WORDS = re.compile(
    r"\b(?:browser|chrome|firefox|edge|webview2?|onedrive|teams|office|malware|defender|security|"
    r"vpn|remote|reader|acrobat|zip|driver|python|putty|nessus|wazuh)\b"
    r"|\bnode\.js\b|\bvisual studio code\b", re.I,
)


def intelligence_worklist(endpoints: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Rank unresolved families by eligible impact, relevance and repetition."""
    grouped = {}
    for index, endpoint in enumerate(endpoints):
        legacy_seen = set()
        for software in endpoint.get("softwareResults", []):
            pipe = software.get("cvePipeline", {})
            if pipe.get("terminalStatus") == "COMPLETED":
                continue
            vendor = str(software.get("normalizedVendor") or software.get("publisher") or "Unknown")
            product = str(software.get("normalizedProduct") or software.get("displayName") or "Unknown")
            version = str(software.get("normalizedVersion") or software.get("displayVersion") or "Unknown")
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
            reason = str(pipe.get("terminalReasonCode") or "NO_AUTHORITATIVE_MAPPING")
            row["terminalReasons"][reason] += 1
            if instance_key := software.get("installationKey"):
                discovery = pipe.get("discoveryTrace", {}).get("productDiscovery") or {}
                row["instanceGaps"].append({
                    "endpointOrdinal": index + 1,
                    "installationKey": instance_key,
                    "version": version,
                    "architecture": software.get("architecture", "UNKNOWN"),
                    "scope": software.get("scope", "UNKNOWN"),
                    "eligibilityStatus": pipe.get("eligibilityStatus", "NOT_EVALUATED"),
                    "terminalStatus": pipe.get("terminalStatus", "NOT_EVALUATED"),
                    "terminalReasonCode": reason,
                    "sourceLookups": discovery.get("lookups", []),
                })
            scope = software.get("componentScope", {})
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
