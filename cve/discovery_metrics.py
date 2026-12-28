"""Installation-level lookup and applicability counters for Lab and replay."""

from collections import Counter

from cve.discovery_snapshot import SOURCE_FILES


_COMPLETE = {"COMPLETE", "EMPTY"}


def discovery_metrics(endpoints):
    eligible = identified = 0
    states = Counter()
    providers = {}
    candidates = resolved = 0
    found = set()
    for endpoint in endpoints:
        for software in endpoint.get("softwareResults", []):
            pipeline = software.get("cvePipeline", {})
            if pipeline.get("eligibilityStatus") != "ELIGIBLE":
                continue
            eligible += 1
            trace = pipeline.get("discoveryTrace", {}).get("productDiscovery")
            if not isinstance(trace, dict):
                states["UNAVAILABLE"] += 1
                continue
            identified += bool(trace.get("identified"))
            candidates += int(trace.get("candidateRelationships", 0))
            resolved += int(trace.get("resolvedRelationships", 0))
            lookups = [lookup for lookup in trace.get("lookups", [])
                       if lookup["provider"] == "NVD" or lookup["provider"] in SOURCE_FILES]
            outcomes = {lookup["status"] for lookup in lookups}
            status = next((name for name in ("COMPLETE", "EMPTY", "PARTIAL", "STALE", "FAILED") if name in outcomes), "NOT_ATTEMPTED")
            states[status] += 1
            nvd_complete = any(lookup["provider"] == "NVD" and lookup["status"] in _COMPLETE for lookup in lookups)
            for lookup in lookups:
                provider = providers.setdefault(lookup["provider"], {
                    "states": Counter(), "records": 0, "snapshots": set(),
                    "newlySearchableInstallations": 0, "additionalRelationships": 0, "cves": set(), "additionalIds": set(),
                })
                provider["states"][lookup["status"]] += 1
                provider["records"] += lookup.get("records", 0)
                provider["newlySearchableInstallations"] += (
                    not nvd_complete and lookup["status"] in _COMPLETE and lookup["provider"] != "NVD"
                )
                if lookup.get("snapshotAt"):
                    provider["snapshots"].add(lookup["snapshotAt"])
            for detail in software.get("cveDetails", []):
                if detail.get("matchStatus") not in {"AFFECTED", "POSSIBLY_AFFECTED", "REVIEW_REQUIRED"}:
                    continue
                cve = detail["cveId"]
                found.add(cve)
                evidence = detail.get("discoveryEvidence", [])
                already_nvd = any(row["provider"] == "NVD" and row["state"] in {"AFFECTED", "POSSIBLY_AFFECTED"} for row in evidence)
                sources = {row["provider"] for row in evidence if row["state"] in {"AFFECTED", "POSSIBLY_AFFECTED"}}
                if not evidence:
                    sources.add("NVD")
                for provider in sources.intersection(providers):
                    stats = providers[provider]
                    stats["cves"].add(cve)
                    if not already_nvd and provider != "NVD":
                        stats["additionalIds"].add(cve)
                        stats["additionalRelationships"] += 1
    available = eligible - states["UNAVAILABLE"]
    return {
        "status": "AVAILABLE" if available else "NOT_EVALUATED",
        "eligibleInstallations": eligible,
        "auditedInstallations": available,
        "identifiedInstallations": identified,
        "completedLookupInstallations": states["COMPLETE"] + states["EMPTY"],
        "lookupStates": dict(sorted(states.items())),
        "candidateRelationships": candidates,
        "resolvedRelationships": resolved,
        "identifiedCvesForReview": len(found),
        "providers": {
            name: {**values, "states": dict(sorted(values["states"].items())), "snapshots": sorted(values["snapshots"]),
                   "cves": len(values["cves"]), "additionalIds": len(values["additionalIds"])}
            for name, values in sorted(providers.items())
        },
    }
