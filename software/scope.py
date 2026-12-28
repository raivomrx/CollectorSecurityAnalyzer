"""Reconcile installation observations and evidence-backed evaluation scope."""

import re
from collections import Counter

from software.identity import installation_key
from software.version import python_registration


_COMPONENT = re.compile(
    r"core interpreter|standard library|documentation|development libraries|python launcher|"
    r"test suite|tcl/tk support|pip bootstrap|python .* executables|"
    r"minimum runtime|additional runtime|remediation|os recovery plugin|"
    r"container|add-in|helper|updater", re.I
)


def classify_components(products):
    """Keep distinct installed components. Verify packaging through the catalog."""
    python_groups = {}
    for product in products:
        role = python_registration(product)
        if role and product.install_date and product.scope in {"MACHINE", "USER"}:
            key = (product.source, product.scope, product.architecture, product.version, product.install_date)
            python_groups.setdefault(key, []).append((role, product))
    for registrations in python_groups.values():
        parents = [item for role, item in registrations if role.casefold() == "core interpreter"]
        if len(parents) != 1 or len({role.casefold() for role, _ in registrations}) != len(registrations):
            continue
        parent = parents[0]
        for role, product in registrations:
            if role.casefold() in {"tcl/tk support", "pip bootstrap", "core interpreter"}:
                continue
            product.component_scope = {
                "classification": "PACKAGING_ARTIFACT", "role": role,
                "relation": "CPYTHON_MSI_RELEASE_SET", "parentInstallationKey": installation_key(parent),
                "evidenceSource": "https://docs.python.org/3.14/using/windows.html",
                "inheritsApplicability": False,
            }
    groups = {}
    for product in products:
        package = product.normalization_trace.get("packageIdentity")
        if package:
            group = groups.setdefault((package["release"], package["architecture"], product.scope), {})
            group.setdefault(package["role"], []).append(product)

    required = {"DESKTOP_RUNTIME", "CORE_RUNTIME", "HOST", "HOST_RESOLVER"}
    for product in products:
        package = product.normalization_trace.get("packageIdentity")
        if package:
            group = groups[(package["release"], package["architecture"], product.scope)]
            reference = package["source"]["url"]
            if package["role"] == "DESKTOP_BUNDLE":
                found = required.intersection(group)
                product.component_scope = {
                    "classification": "PACKAGING_ARTIFACT" if found == required else "UNRESOLVED_COMPONENT",
                    "relation": "REGISTERS_VERIFIED_PACKAGE_SET",
                    "evidenceSource": reference,
                    "relatedRoles": sorted(found),
                    "missingRoles": sorted(required - found),
                    "release": package["release"],
                    "architecture": package["architecture"],
                    "inheritsApplicability": False,
                }
            else:
                product.component_scope = {
                    "classification": "INDEPENDENT_COMPONENT",
                    "relation": "OBSERVED_PAYLOAD_OF_VERIFIED_BUNDLE" if "DESKTOP_BUNDLE" in group else "VERIFIED_PAYLOAD",
                    "role": package["role"],
                    "release": package["release"],
                    "architecture": package["architecture"],
                    "evidenceSource": reference,
                    "inheritsApplicability": False,
                }
        elif not product.component_scope and _COMPONENT.search(product.product):
            product.component_scope = {
                "classification": "UNRESOLVED_COMPONENT",
                "relation": "PARENT_SCOPE_NOT_ESTABLISHED",
                "inheritsApplicability": False,
            }


def coverage_bridge(endpoints):
    """Report observed eligibility and independently assessable scope per endpoint."""
    counts = Counter()
    present = any("softwareResults" in endpoint for endpoint in endpoints)
    if not present:
        return {"status": "NOT_EVALUATED"}
    for endpoint in endpoints:
        for row in endpoint.get("softwareResults", []):
            pipeline = row.get("cvePipeline", {})
            scope = row.get("componentScope", {})
            counts["reportedInstances"] += 1
            counts["rawObservations"] += int(row.get("observationCount", 1) or 1)
            eligible = pipeline.get("eligibilityStatus") == "ELIGIBLE"
            completed = eligible and pipeline.get("terminalStatus") == "COMPLETED"
            counts["eligibleObserved"] += eligible
            counts["completedObserved"] += completed
            counts["identified"] += pipeline.get("productMappingStatus") == "SUCCESS"
            kind = scope.get("classification", "INDEPENDENT_PRODUCT")
            if kind in {"PACKAGING_ARTIFACT", "VERIFIED_COVERED_COMPONENT"}:
                counts["packagingArtifacts" if kind == "PACKAGING_ARTIFACT" else "verifiedCoveredComponents"] += 1
            else:
                unresolved = kind == "UNRESOLVED_COMPONENT" or not eligible
                counts["unresolvedCandidates" if unresolved else "independentlyAssessable"] += 1
                counts["independentDenominator"] += 1
                counts["independentCompleted"] += completed
                counts["completedUnresolvedCandidates"] += completed and unresolved
    counts["noneligibleObserved"] = counts["reportedInstances"] - counts["eligibleObserved"]
    keys = ("reportedInstances", "rawObservations", "eligibleObserved", "completedObserved",
            "noneligibleObserved", "identified", "packagingArtifacts", "verifiedCoveredComponents",
            "unresolvedCandidates", "independentlyAssessable", "independentDenominator",
            "independentCompleted", "completedUnresolvedCandidates")
    return {key: counts[key] for key in keys} | {
        "kpiA": _ratio(counts["completedObserved"], counts["eligibleObserved"]),
        "kpiB": _ratio(counts["independentCompleted"], counts["independentDenominator"]),
    }


def _ratio(completed, total):
    return {"completed": completed, "total": total,
            "percent": round(100 * completed / total, 1) if total else None,
            "status": "AVAILABLE" if total else "NOT_EVALUATED"}
