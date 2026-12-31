"""Generate one deterministic self-contained CSA assessment report."""

from __future__ import annotations

import json
import re
from collections import Counter, defaultdict
from functools import lru_cache
from pathlib import Path
from time import perf_counter
from typing import Any

from jinja2 import Environment, FileSystemLoader, select_autoescape

from cve.status import normalize_metadata, aggregate_statuses, kev_display
from cve.prioritization import kev_priority_basis
from cve.release_coverage import has_release_evidence, has_zero_evidence
from csa_console.integrity import verify_recorded_evidence
from csa_console.endpoint_names import endpoint_labels as device_labels, short_computer_name
from csa_console.audit import ConsoleAuditLog
from csa_console.canonical import sha256_bytes, sha256_value
from csa_console.finding_semantics import client_finding_semantics, is_internal_summary_control
from csa_console.fleet import FleetAnalyzer
from csa_console.identifiers import utc_text
from csa_console.sessions import AssessmentSessionService
from csa_console.storage import AssessmentStorage
from csa_lab.bitlocker_presentation import bitlocker_presentation
from csa_lab.branding import logo_style
from csa_lab.remediation_xlsx import remediation_workbook
from frameworks.loader import load_pack
from frameworks.models import FrameworkPack
from knowledge.repository import KnowledgeRepository
from evidence.bitlocker import resolve_bitlocker
from evidence.credential_posture import credential_posture
from evidence.ntlm import ntlm_audit
from evidence.identity_posture import identity_posture
from evidence.administrative_privileges import administrative_privilege_posture
from software.identity import canonical_family
from software.intelligence_worklist import intelligence_worklist
from software.scope import coverage_bridge
from software.version import compare_applicability_versions
from cve.discovery_metrics import discovery_metrics
from cve.discovery_snapshot import safe_https
from cve.discovery import node_fixed_release
from software.dotnet_releases import is_published_windows_runtime, runtime_family, sdk_band, stable_parts

TEMPLATE_ROOT = Path(__file__).resolve().parent / "templates"
FRAMEWORK_ROOT = Path(__file__).resolve().parents[1] / "frameworks"
SEVERITY_ORDER = {
    "CRITICAL": 0,
    "HIGH": 1,
    "MEDIUM": 2,
    "LOW": 3,
    "INFO": 4,
}
SECRET_KEYS = {
    "enrollmenttoken",
    "tokenhash",
    "privatekey",
    "wrappedkey",
    "password",
    "ntlmresponse",
    "recoverykey",
    "browsercookie",
    "privacycontext",
    "assessmentprivacykey",
}


def planned_endpoint_count(value: Any) -> int | None:
    """Interpret a recorded plan count without inventing one for legacy assessments."""
    if isinstance(value, str) and value.isascii() and value.isdecimal() and len(value) <= 10:
        value = int(value)
    return value if type(value) is int and value > 0 else None


class UnifiedReportGenerator:
    """Build and render the primary offline CSA customer report."""

    def __init__(self, storage: AssessmentStorage | None = None) -> None:
        """Create a unified report generator."""

        self.storage = storage or AssessmentStorage()
        self.environment = Environment(
            loader=FileSystemLoader(TEMPLATE_ROOT),
            autoescape=select_autoescape(["html", "xml"]),
        )
        self.environment.filters["json_pretty"] = lambda value: json.dumps(
            value, ensure_ascii=False, indent=2, sort_keys=True
        )
        self.environment.filters["cve_percent"] = lambda value: "Not established" if value is None else f"{value:.1f}%"
        self.environment.filters["remediation_workbook"] = remediation_workbook

    def build_model(
        self,
        assessment_id: str,
        *,
        include_technical_evidence: bool = True,
        include_audit: bool = True,
        include_endpoint_details: bool = True,
    ) -> dict[str, Any]:
        """Build the deterministic report model from latest accepted endpoints."""

        assessment = AssessmentSessionService(self.storage).load_assessment(
            assessment_id
        )
        state_path = self.storage.path(assessment_id, "lab-state.json")
        state = (
            self.storage.read_json(assessment_id, "lab-state.json")
            if state_path.exists()
            else {}
        )
        analyzer = FleetAnalyzer(self.storage)
        fleet = analyzer.analyze(assessment_id)
        latest, _all_endpoints, index = analyzer.load_latest_endpoint_data(
            assessment_id
        )
        if not latest:
            raise ValueError(
                "At least one completed endpoint analysis is required"
            )
        index_by_submission = {
            str(item.get("submissionId")): item
            for item in index
            if isinstance(item, dict)
        }
        endpoints = [
            self._endpoint_model(
                assessment_id,
                endpoint,
                index_by_submission.get(str(endpoint["submissionId"]), {}),
                include_technical_evidence,
            )
            for endpoint in latest
        ]
        labels = device_labels(index, {item["deviceId"]: item["displayName"] for item in endpoints})
        for endpoint in endpoints:
            endpoint["displayName"] = labels[endpoint["deviceId"]]
            endpoint["identity"]["computerName"] = endpoint["displayName"]
        endpoints.sort(key=lambda item: (item["displayName"], item["submissionId"]))
        for endpoint in endpoints:
            endpoint["anchorId"] = f"endpoint-{_slug(endpoint['submissionId'])}"
            endpoint["cveSummary"] = _endpoint_cve_summary(endpoint)
            endpoint["risk"] = _endpoint_risk_model(endpoint)
            for software in endpoint.get("softwareResults", []):
                software["anchorId"] = (
                    f"software-{_slug(endpoint['submissionId'])}-"
                    f"{_slug(str(software.get('productKey') or software.get('displayName')))}"
                )
                software["productLabel"] = _product_label(software)
                for source in ("lifecycleSource", "lifecycleSupplementalSource"):
                    software[source] = safe_https(software.get(source))
        risk_control_findings = [
            self._fleet_finding(item) for item in fleet.fleet_findings
        ]
        fleet_findings = [
            item for item in risk_control_findings
            if not is_internal_summary_control(item["ruleId"])
        ]
        endpoint_labels = {
            item["deviceId"]: item["displayName"] for item in endpoints
        }
        for item in fleet_findings:
            item["deviceIds"] = list(item["endpointReferences"])
            item["endpointReferences"] = [
                endpoint_labels.get(value, "Endpoint")
                for value in item["endpointReferences"]
            ]
        software_findings = _software_security_findings(endpoints)
        fleet_findings.extend(software_findings)
        risk_control_findings.extend(software_findings)
        for endpoint in endpoints:
            endpoint_findings = [
                item
                for item in software_findings
                if endpoint["deviceId"] in item["affectedDevices"]
            ]
            endpoint["softwareSecurityFindings"] = endpoint_findings
            endpoint["securityFindingCount"] += len(endpoint_findings)
            endpoint["findingCount"] = endpoint["securityFindingCount"]
            for finding in endpoint_findings:
                severity = finding["affectedDevices"][endpoint["deviceId"]]["severity"]
                endpoint["severityCounts"][severity] = (
                    endpoint["severityCounts"].get(severity, 0) + 1
                )
                endpoint["riskSeverityCounts"][severity] = (
                    endpoint["riskSeverityCounts"].get(severity, 0) + 1
                )
            endpoint["risk"] = _endpoint_risk_model(endpoint)
        fleet_findings.sort(
            key=lambda item: (
                SEVERITY_ORDER.get(item["severity"], 9),
                item.get("findingKey", item["ruleId"]),
            )
        )
        priority = [item for item in fleet_findings if item["severity"] in {"CRITICAL", "HIGH"}]
        if not priority:
            priority = fleet_findings
        severity_distribution = Counter()
        risk_distribution = Counter()
        coverage_bands = Counter()
        status_summary = {
            "bitLocker": Counter(),
            "malwareProtection": Counter(),
            "updates": Counter(),
        }
        control_status_distribution = Counter()
        total_control_results = 0
        for endpoint in endpoints:
            total_control_results += endpoint["controlResultCount"]
            for status, count in endpoint["statusCounts"].items():
                control_status_distribution[status] += count
            for severity, count in endpoint["severityCounts"].items():
                severity_distribution[severity] += count
            risk_distribution[endpoint["risk"]["rating"]] += 1
            coverage_bands[_coverage_band(float(endpoint["coverage"]))] += 1
            for key, rule_id in (
                ("bitLocker", "BIT-001"),
                ("malwareProtection", "AV-001"),
                ("updates", "UPD-001"),
            ):
                status = endpoint["bitLocker"]["status"] if key == "bitLocker" else _rule_status(endpoint["findings"], rule_id)
                status_summary[key][status] += 1
        assessment_limitations = []
        for endpoint in endpoints:
            for limitation in endpoint["coverageLimitations"]:
                assessment_limitations.append(
                    {
                        "endpoint": endpoint["displayName"],
                        "endpointAnchor": endpoint["anchorId"],
                        "submissionId": endpoint["submissionId"],
                        "capabilityId": limitation.get(
                            "capabilityId", "UNKNOWN"
                        ),
                        "domain": limitation.get("domain", "UNKNOWN"),
                        "status": _limitation_status(limitation),
                        "check": _limitation_check(limitation),
                        "reason": _limitation_reason(limitation),
                        "scopeNote": _limitation_scope_note(limitation),
                    }
                )
        audit = ConsoleAuditLog(
            self.storage.path(assessment_id, "audit", "audit.jsonl")
        )
        audit_summary = audit.verify()
        all_audit_events = _safe_audit_events(audit.path)
        audit_events = all_audit_events if include_audit else []
        cve = _aggregate_cve(endpoints)
        vulnerability_exposure = _vulnerability_exposure(endpoints)
        software = _aggregate_software(endpoints)
        software_intelligence = _aggregate_software_intelligence(endpoints)
        software_matrix = _software_matrix(endpoints)
        for finding in fleet_findings:
            finding["observations"] = _finding_observations(finding, endpoints)
            finding["verification"] = _verification_for_finding(finding)
        software_actions = _software_remediation(endpoints, cve["relationships"])
        remediation_plan = _remediation_plan(_priority_actions(endpoints, fleet_findings, software_actions, limit=None),
                                            fleet_findings, software_actions)
        for action in remediation_plan:
            if "anchorId" not in action:
                action["anchorId"] = "action-" + sha256_value([action["action"], action["affectedEndpoints"], action["relatedFindings"]]).split(":", 1)[1][:16]
        main_limitations = _main_coverage_limitations(endpoints)
        executive_endpoint_metrics = _executive_endpoint_metrics(endpoints)
        malware_product_inventory = _malware_product_inventory(endpoints)
        highest_severity = next(
            (
                severity
                for severity in (
                    "CRITICAL",
                    "HIGH",
                    "MEDIUM",
                    "LOW",
                    "INFO",
                )
                if severity_distribution.get(severity, 0)
            ),
            "NONE",
        )
        generated_at = max(
            [str(item.get("receivedAt", "")) for item in index]
            + [assessment.created_at]
        )
        risk = _assessment_risk(
            fleet.fleet_risk_score,
            risk_control_findings,
            cve,
        )
        anchors_by_device = {row["deviceId"]: row["anchorId"] for row in endpoints}
        endpoint_anchor_by_name = {
            item["displayName"]: item["anchorId"] for item in endpoints
        }
        # A shared update can cover different installed versions on different
        # devices. Bind each target by installation, never by product name.
        installations = {
            software["anchorId"]: {
                "endpoint": endpoint["displayName"], "anchor": endpoint["anchorId"],
                "software": software["productLabel"], "version": _customer_version(software),
            }
            for endpoint in endpoints for software in endpoint["softwareResults"]
        }
        controls = {item["ruleId"]: item for item in fleet_findings if item.get("kind") != "SOFTWARE_CVE"}
        for action in remediation_plan:
            action["owner"] = "CSA" if action.get("kind") == "CVE_REVIEW" else "Customer"
            identifiers = {item["anchor"]: item["cveIds"] for item in action.get("installationCves", [])}
            action["targets"] = sorted(
                ({**installations[link["anchor"]], "installationAnchor": link["anchor"],
                  "cveIds": identifiers.get(link["anchor"], []), "vendorAdvisoryUrls": link["sources"]}
                 for link in action.get("softwareLinks", [])
                 if link["anchor"] in installations),
                key=lambda target: (target["endpoint"], target["software"], target["version"], target["installationAnchor"]),
            )
            # The software targets already carry the endpoint anchor. Controls
            # and legacy summaries use the assessment's disambiguated labels.
            affected = {target["anchor"]: target["endpoint"] for target in action["targets"]}
            if not affected:
                affected = {endpoint_anchor_by_name[name]: name for name in action["affectedEndpoints"]}
            action["affectedEndpointLinks"] = []
            for anchor, name in sorted(affected.items(), key=lambda pair: pair[1]):
                ids = set(identifiers.get(anchor, ()))
                for target in action["targets"]:
                    if target["anchor"] == anchor:
                        ids.update(target["cveIds"])
                for rule_id in action["relatedFindings"]:
                    if rule_id in controls and any(anchors_by_device[device] == anchor
                                                   for device in controls[rule_id]["deviceIds"]):
                        ids.add(rule_id)
                action["affectedEndpointLinks"].append({"name": name, "anchor": anchor, "relatedFindings": sorted(ids)})
            action["controlTitles"] = {
                key: controls[key]["title"] for key in action["relatedFindings"] if key in controls
            }
            if not action.get("kind"):
                verb, _, rest = action["action"].partition(" ")
                action["action"] = f"{verb.upper()} {rest}" if verb.casefold() in {
                    "apply", "check", "configure", "disable", "enable", "enforce", "ensure", "investigate",
                    "remove", "replace", "restore", "restrict", "review", "set", "update", "use", "verify",
                } else f"REVIEW the following recommendation. {action['action']}"
        for finding in fleet_findings:
            anchor_source = (
                finding.get("fleetFindingId")
                if finding.get("kind") == "SOFTWARE_CVE"
                else finding.get("findingKey") or finding["ruleId"]
            )
            finding["anchorId"] = (
                f"finding-{_slug(str(anchor_source))}"
            )
            device_ids = finding["affectedDevices"] if finding.get("kind") == "SOFTWARE_CVE" else finding["deviceIds"]
            finding["endpointLinks"] = [
                {
                    "name": endpoint_labels[device_id],
                    "anchor": anchors_by_device[device_id],
                }
                for device_id in device_ids if device_id in anchors_by_device
            ]
        framework_rows = _framework_rows(fleet_findings)
        inventory = _software_security_overview(endpoints, vulnerability_exposure, remediation_plan, fleet_findings)
        software_security = [row for row in inventory if row["cveStatus"]]
        for row in inventory:
            if row["cveStatus"]:
                continue
            for installation in row["installations"]:
                installation["inventoryAnchor"] = row["anchorId"]
        security_by_installation = {item["anchor"]: {"anchor": row["anchorId"], "label": f"{row['software']} {row['version']}"}
                                    for row in inventory for item in row["installations"]}
        for finding in fleet_findings:
            finding["actionLinks"] = []
            finding["frameworkLinks"] = [
                {"anchor": row["anchorId"], "label": row["framework"] + " " + row["controlId"]}
                for row in framework_rows
                if any(link["anchor"] == "finding-details-" + finding["anchorId"] for link in row["findingLinks"])
            ]
        software_by_finding = {row["findingAnchor"]: row["anchorId"] for row in software_security}
        for finding in software_findings:
            finding["softwareAnchor"] = software_by_finding.get(finding["anchorId"])
        for action in remediation_plan:
            software_links = [security_by_installation.get(link["anchor"], link) for link in action.get("softwareLinks", [])]
            action["relatedFindingLinks"] = list({link["anchor"]: link for link in software_links}.values()) + [
                {"anchor": "finding-details-" + finding["anchorId"], "label": finding.get("displayId", finding["ruleId"])}
                for finding in fleet_findings
                if finding["ruleId"] in action["relatedFindings"]
                or finding["recommendation"].casefold() == action["action"].casefold()
            ]
            related = {link["anchor"] for link in action["relatedFindingLinks"]}
            for finding in fleet_findings:
                anchor = finding["anchorId"]
                if finding.get("kind") == "SOFTWARE_CVE":
                    if not set(finding["cveIds"]).intersection(action["relatedFindings"]):
                        continue
                    if software_by_finding.get(anchor) not in related:
                        continue
                elif f"finding-details-{anchor}" not in related:
                    continue
                finding["actionLinks"].append({"anchor": action["anchorId"], "priority": action["priority"]})
        _link_endpoint_findings(endpoints, fleet_findings, remediation_plan)
        antivirus_attention = _antivirus_attention(endpoints)
        model: dict[str, Any] = {
            "reportType": "UNIFIED_ASSESSMENT",
            "reportVersion": "CSA-5.7.2",
            "generatedAt": generated_at,
            "dataClassification": "Confidential - Security Assessment Data",
            "containsPersonalData": True,
            "metadata": {
                "generatedAt": generated_at,
                "assessmentId": assessment.assessment_id,
                "assessmentName": assessment.name,
                "dataClassification": (
                    "Confidential - Security Assessment Data"
                ),
                "containsPersonalData": True,
            },
            "assessment": {
                "assessmentId": assessment.assessment_id,
                "name": assessment.name,
                "organization": str(state.get("organization", "")),
                "referenceNumber": str(
                    state.get(
                        "referenceNumber", assessment.customer_reference
                    )
                ),
                "description": str(state.get("description", "")),
                "assessorNotes": str(state.get("assessorNotes", "")),
                "createdAt": assessment.created_at,
                "expectedEndpoints": planned_endpoint_count(state.get("expectedEndpoints")),
            },
            "scope": {
                "uniqueEndpointCount": fleet.endpoint_count,
                "endpointsAssessed": fleet.endpoint_count,
                "endpointsAccepted": fleet.accepted_endpoint_count,
                "submissionCount": fleet.submission_count,
                "latestSubmissionCount": len(endpoints),
                "duplicateSubmissionCount": (
                    fleet.duplicate_endpoint_submission_count
                ),
                "rejectedSubmissionCount": fleet.rejected_submission_count,
                "analysisPendingCount": fleet.analysis_pending_count,
                "analysisFailedCount": fleet.analysis_failed_count,
                "transportCounts": dict(
                    sorted(
                        Counter(
                            _transport_label(
                                str(item.get("transport", "UNKNOWN"))
                            )
                            for item in index
                        ).items()
                    )
                ),
                "collectionMode": "Standard Privileges Assessment",
                "activeValidationPerformed": False,
                "identityMode": "REAL_ENDPOINT_IDENTITIES",
            },
            "executiveEndpointMetrics": executive_endpoint_metrics,
            "administrativePrivileges": _administrative_privileges_summary(endpoints),
            "intelligenceWorklist": intelligence_worklist(endpoints),
            "cveCoverageBridge": coverage_bridge(endpoints),
            "malwareProtection": {
                "statusCounts": dict(sorted(status_summary["malwareProtection"].items())),
                "activeCoverageEndpoints": sum(
                    1 for item in endpoints
                    if item["malwareProtection"].get(
                        "active_protection_confirmed", False
                    )
                ),
                "attentionEndpoints": antivirus_attention,
                "attentionSummary": _antivirus_summary(antivirus_attention),
                "healthyPostureEndpoints": status_summary["malwareProtection"].get("PASS", 0),
                "activeProductCounts": dict(sorted(Counter(
                    item["malwareProtection"]["active_product"]
                    for item in endpoints
                    if item["malwareProtection"]["active_product"]
                ).items())),
                "productInventory": malware_product_inventory,
                "installedProductInventory": (
                    _malware_installed_inventory(endpoints)
                ),
            },
            "risk": {
                **risk,
                "highestFindingSeverity": highest_severity,
                "criticalFindings": severity_distribution.get("CRITICAL", 0),
                "highFindings": severity_distribution.get("HIGH", 0),
                "criticalRiskEndpoints": risk_distribution.get(
                    "CRITICAL", 0
                ),
                "averageCoverage": fleet.average_coverage_percent,
                "coverageByDomain": fleet.coverage_by_domain,
            },
            "controlResults": {
                "total": total_control_results,
                "vulnerabilityAssessmentStatusCounts": dict(sorted(Counter(
                    _rule_status(endpoint["findings"], "CVE-001") for endpoint in endpoints
                ).items())),
                "statusDistribution": dict(
                    sorted(control_status_distribution.items())
                ),
            },
            "coverage": {
                "corePassiveCoverage": fleet.average_coverage_percent,
                "optionalActiveValidation": "NOT PERFORMED",
                "cveCoverage": (
                    f"{cve['coveragePercent']}%"
                    if cve["status"] in {"COMPLETE", "PARTIAL"} and cve["coveragePercent"] is not None
                    else "NOT PERFORMED"
                    if cve["status"] == "NOT_PERFORMED"
                    else cve["status"]
                ),
                "mainLimitations": main_limitations,
            },
            "cve": cve,
            "softwareVulnerabilityEvaluation": cve["softwareVulnerabilityEvaluation"],
            "vulnerabilityExposure": vulnerability_exposure,
            "software": software,
            "softwareIntelligence": software_intelligence,
            "softwareMatrix": software_matrix,
            "softwareSecurity": software_security,
            "softwareInventory": inventory,
            "passwordPolicySummary": _password_policy_summary(endpoints),
            "charts": {
                "severityDistribution": _counter_rows(
                    severity_distribution,
                    ("CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"),
                ),
                "riskDistribution": _counter_rows(
                    risk_distribution,
                    ("CRITICAL", "HIGH", "MEDIUM", "LOW", "INFORMATIONAL"),
                ),
                "coverageDistribution": _counter_rows(
                    coverage_bands,
                    ("95-100%", "80-94%", "60-79%", "Below 60%"),
                ),
                "securityControls": {
                    key: dict(sorted(value.items()))
                    for key, value in status_summary.items()
                },
            },
            "findings": fleet_findings,
            "priorityFindings": priority,
            "systemicFindings": [
                item for item in fleet_findings if item["systemic"]
            ],
            "remediationPlan": remediation_plan,
            "endpoints": endpoints,
            "assessmentLimitations": assessment_limitations,
            "customerLimitations": _customer_limitations(assessment_limitations),
            "coverageGaps": assessment_limitations,
            "frameworkRows": framework_rows,
            "methodology": {
                "summary": (
                    "CSA validates session-bound standard-user evidence, "
                    "normalizes canonical endpoint data, evaluates coverage-aware "
                    "rules, and deduplicates the fleet by latest device submission."
                ),
                "limitations": (
                    "Controls requiring elevated access remain coverage gaps and "
                    "are not converted into failures. Active Validation was not run."
                ),
            },
            "integrity": {
                **verify_recorded_evidence(self.storage, assessment_id, latest, index),
                "auditChain": audit_summary[
                    "auditVerificationStatus"
                ],
                "offlinePackagePathsNormalized": (
                    "RECORDED"
                    if any(
                        item.get("eventType")
                        == "offline_archive_paths_normalized"
                        for item in all_audit_events
                    )
                    else "NOT APPLICABLE"
                ),
                "auditVerificationStatus": audit_summary[
                    "auditVerificationStatus"
                ],
                "auditEntryCount": audit_summary["auditEntryCount"],
                "auditHashAtGeneration": audit_summary[
                    "finalAuditEntryHash"
                ],
                "evidenceSetDigest": fleet.evidence_set_digest,
                "frameworkPackDigests": _framework_pack_digests(
                    self.storage, assessment_id
                ),
                "auditEvents": audit_events,
            },
            "options": {
                "includeTechnicalEvidence": include_technical_evidence,
                "includeAudit": include_audit,
                "includeEndpointDetails": include_endpoint_details,
            },
        }
        _assert_no_secret_keys(model)
        model["integrity"]["reportModelDigest"] = sha256_value(model)
        return model

    def generate(
        self,
        assessment_id: str,
        *,
        include_technical_evidence: bool = True,
        include_audit: bool = True,
        include_endpoint_details: bool = True,
    ) -> Path:
        """Render, integrity-record and audit one self-contained HTML file."""

        started = perf_counter()
        model = self.build_model(
            assessment_id,
            include_technical_evidence=include_technical_evidence,
            include_audit=include_audit,
            include_endpoint_details=include_endpoint_details,
        )
        style = (TEMPLATE_ROOT / "unified.css").read_text(encoding="utf-8")
        script = (TEMPLATE_ROOT / "unified.js").read_text(encoding="utf-8")
        model_ready = perf_counter()
        html = self.environment.get_template("unified.html").render(
            model=model, inline_style=style + logo_style(), inline_script=script
        )
        name = _safe_filename(str(model["assessment"]["name"]))
        output = self.storage.path(
            assessment_id,
            "reports",
            "unified",
            f"{name}-CSA-Assessment-Report.html",
        )
        output.parent.mkdir(parents=True, exist_ok=True)
        temporary = output.with_suffix(".tmp")
        temporary.write_text(html, encoding="utf-8")
        temporary.replace(output)
        digest = sha256_bytes(output.read_bytes())
        self.storage.write_json(assessment_id, ("reports", "unified", "intelligence-worklist.json"), {
            "schemaVersion": "intelligence-worklist-1.1", "generatedAt": model["generatedAt"],
            "families": model["intelligenceWorklist"],
            "coverageBridge": model["cveCoverageBridge"],
            "softwareVulnerabilityEvaluation": model["softwareVulnerabilityEvaluation"],
            "softwareIntelligence": model["softwareIntelligence"],
            "lifecycle": {key: model["software"][key] for key in (
                "lifecycleAssessed", "lifecycleScope", "lifecycleInventoryEndpoints", "unsupportedCount",
            )},
            "kevCheck": model["cve"]["kevCheck"],
            "providerCoverage": model["cve"]["providerCoverage"],
            "productDiscoveryCoverage": model["cve"]["productDiscoveryCoverage"],
            "collectionLimitations": model["assessmentLimitations"],
            "endpoints": [
                {"endpoint": endpoint["displayName"], "kevCheck": endpoint["cveSummary"].get("kevCheck", {}),
                 "providers": endpoint["cveSummary"].get("providerCoverage", []),
                 "collectionCoverage": endpoint["coverage"],
                 "coverageByDomain": endpoint["coverageByDomain"],
                 "bitLockerProviderAttempts": endpoint["bitLocker"]["providerAttempts"]}
                for endpoint in model["endpoints"]
            ],
        })
        self.storage.write_json(
            assessment_id,
            (
                "reports",
                "unified",
                f"{name}-CSA-Assessment-Report.integrity.json",
            ),
            {
                "reportPath": output.name,
                "reportDigest": digest,
                "reportModelDigest": model["integrity"]["reportModelDigest"],
                "generatedAt": utc_text(),
            },
        )
        ConsoleAuditLog(
            self.storage.path(assessment_id, "audit", "audit.jsonl")
        ).append(
            "unified_report_generated",
            {
                "reportDigest": digest,
                "reportModelDigest": model["integrity"]["reportModelDigest"],
                "endpointCount": len(model["endpoints"]),
                "modelBuildSeconds": model_ready - started,
                "renderAndPersistSeconds": perf_counter() - model_ready,
            },
        )
        return output

    def _endpoint_model(
        self,
        assessment_id: str,
        endpoint: dict[str, Any],
        index: dict[str, Any],
        include_evidence: bool,
    ) -> dict[str, Any]:
        submission_id = str(endpoint["submissionId"])
        normalized_path = self.storage.path(
            assessment_id, "normalized", f"{submission_id}.json"
        )
        evidence = (
            self.storage.read_json(
                assessment_id, "normalized", f"{submission_id}.json"
            )
            if normalized_path.exists()
            else {}
        )
        findings = sorted(
            endpoint.get("findings", []),
            key=lambda item: (
                SEVERITY_ORDER.get(
                    str(item.get("finding", {}).get("severity", "INFO")), 9
                ),
                str(item.get("finding", {}).get("rule_id", "")),
            ),
        )
        risk_severity_counts = Counter(
            str(item.get("finding", {}).get("severity", "INFO"))
            for item in findings
            if item.get("finding", {}).get("status") in {"FAIL", "WARNING"}
        )
        status_counts = Counter(
            str(item.get("finding", {}).get("status", "UNKNOWN"))
            for item in findings
        )
        security_findings = _security_findings(findings)
        for row in findings + security_findings:
            control = row.get("finding", {})
            row["verification"] = _verification_for_finding({
                "ruleId": control.get("rule_id", ""), "status": control.get("status", "NOT_EVALUATED"),
                "evidence": control.get("evidence", {}),
            })
        severity_counts = Counter(
            str(item.get("finding", {}).get("severity", "INFO")) for item in security_findings
        )
        security_finding_count = len(security_findings)
        privilege = evidence.get("privilegeContext", {})
        device = evidence.get("identity", evidence.get("device", {}))
        display_name = _endpoint_display_name(device)
        users = _endpoint_users(evidence, device)
        bitlocker = _bitlocker_detail(evidence)
        malware_protection = _malware_protection_detail(findings)
        software_results = list(
            endpoint.get("cveSummary", {}).get("softwareResults", [])
        )
        unverified_coverage = set()
        for software in software_results:
            pipe = software.get("cvePipeline", {})
            trace = pipe.get("discoveryTrace") or {}
            unsupported_zero = (software.get("cveEvaluationStatus") == "NO_KNOWN_VULNERABILITIES"
                                and pipe.get("cveResultStatus") == "NO_KNOWN_VULNERABILITIES"
                                and not has_zero_evidence(software))
            family_only = (pipe.get("terminalStatus") == "COMPLETED"
                           and trace.get("providerQueryMode") == "FAMILY_RANGE"
                           and not has_release_evidence(software))
            if unsupported_zero or family_only:
                # Retain historical findings while correcting the coverage shown in this report.
                unverified_coverage.add(pipe.get("productKey"))
                pipe.update(terminalStatus="PARTIAL", terminalReasonCode="ADVISORY_VERSION_SCOPE_UNAVAILABLE",
                            versionEvaluationStatus="PARTIAL", failureStage="PRODUCT_SCOPE",
                            failureReason="Release coverage requires a new check")
                if unsupported_zero:
                    pipe["cveResultStatus"] = "NOT_EVALUATED"
                    software.update(cveEvaluationStatus="NOT_EVALUATED", securityStatus="CVE not evaluated")
            for detail in software.get("cveDetails", []):
                if detail.get("discoveryEvidence"):
                    detail["discoveryEvidence"] = [
                        source for source in detail["discoveryEvidence"]
                        if str(source.get("provider", "")).casefold() != "cvedetails"
                    ]
            software.setdefault(
                "cvePipeline",
                {
                    "eligibilityStatus": "NOT_EVALUATED",
                    "provider": "NVD",
                    "productMappingStatus": "NOT_RUN",
                    "cpeCandidateCount": 0,
                    "providerQueryStatus": "NOT_RUN",
                    "providerReason": "Detailed CVE pipeline data is unavailable",
                    "reason": "Detailed CVE pipeline data is unavailable",
                    "versionEvaluationStatus": "NOT_RUN",
                    "cveResultStatus": "NOT_EVALUATED",
                    "terminalStatus": "NOT_EVALUATED",
                    "terminalReasonCode": "NO_AUTHORITATIVE_MAPPING",
                    "failureStage": "CVE_SCAN",
                    "failureReason": "Detailed CVE pipeline data is unavailable",
                    "retryable": False,
                },
            )
        malware_protection = _reconcile_malware_inventory(
            malware_protection,
            software_results,
        )
        unsupported_count = sum(
            1
            for item in software_results
            if item.get("lifecycleStatus") == "OUT_OF_SUPPORT"
        )
        software_intelligence = _software_intelligence_coverage(
            software_results
        )
        raw_summary = endpoint.get("cveSummary", {})
        if unverified_coverage:
            raw_summary = {**raw_summary, "coverageComplete": False,
                           "successfullyEvaluatedProducts": software_intelligence["cveEvaluated"],
                           "productEvaluations": [
                               dict(item, terminalStatus="PARTIAL", versionEvaluationStatus="PARTIAL",
                                    cveResultStatus="CONFIRMED" if item.get("cveResultStatus") == "CONFIRMED" else "NOT_EVALUATED",
                                    terminalReasonCode="ADVISORY_VERSION_SCOPE_UNAVAILABLE")
                               if item.get("productKey") in unverified_coverage else item
                               for item in raw_summary.get("productEvaluations", [])
                           ]}
        cve_metadata = normalize_metadata(raw_summary,
            evidence.get("softwareCollection", {}).get("status", "NOT_EVALUATED"), endpoint.get("cveAnalysisStatus", "NOT_PERFORMED"))
        return {
            "deviceId": str(endpoint.get("deviceId", "UNKNOWN")),
            "displayName": display_name,
            "identity": {
                "computerName": display_name,
                "domainOrWorkgroup": (
                    device.get("domainOrWorkgroup")
                    or device.get("domain")
                    or device.get("workgroup")
                ),
                "entraJoined": device.get("entraJoined"),
                "entraTenantId": device.get("entraTenantId"),
                "entraDeviceId": device.get("deviceId"),
                "operatingSystem": evidence.get("operatingSystem", {}),
            },
            "users": users,
            "primaryUser": users["currentUser"].get("name", "Unknown"),
            "submissionId": submission_id,
            "transport": _transport_label(
                str(index.get("transport", "UNKNOWN"))
            ),
            "receivedAt": str(index.get("receivedAt", "")),
            "score": float(endpoint.get("score", 0)),
            "coverage": float(
                endpoint.get("coverage", {}).get(
                    "overallCoveragePercent", 0.0
                )
            ),
            "coverageByDomain": endpoint.get("coverage", {}).get(
                "coverageByDomain", {}
            ),
            "coverageLimitations": endpoint.get("coverage", {}).get(
                "limitations", []
            ),
            "findings": findings,
            "securityFindings": security_findings,
            "findingCount": security_finding_count,
            "securityFindingCount": security_finding_count,
            "controlResultCount": len(findings),
            "statusCounts": dict(sorted(status_counts.items())),
            "severityCounts": dict(sorted(severity_counts.items())),
            "riskSeverityCounts": dict(sorted(risk_severity_counts.items())),
            "collectorVersion": str(
                evidence.get("collectorVersion", "UNKNOWN")
            ),
            "collectorBuildDigest": str(
                evidence.get("collectorBuildDigest", "")
            ),
            "collectorBuildCommit": str(
                evidence.get("collectorBuildCommit", "")
            ),
            "cveAnalysisStatus": cve_metadata["status"],
            "cveSummary": cve_metadata,
            "softwareCollection": evidence.get("softwareCollection", {}),
            "softwareResults": software_results,
            "softwareIntelligence": software_intelligence,
            "unsupportedSoftwareCount": unsupported_count,
            "bitLocker": bitlocker,
            "malwareProtection": malware_protection,
            "ntlmAudit": ntlm_audit(evidence),
            "credentialPosture": credential_posture([
                setting for group in ("networkConfiguration", "securityPolicies", "endpointProtection")
                for setting in evidence.get(group, {}).get("settings", [])
            ]),
            "identityPosture": identity_posture(evidence, findings),
            "administrativePrivileges": administrative_privilege_posture(evidence, findings),
            "securityControls": _security_control_summary(
                findings, bitlocker, evidence, malware_protection
            ),
            "privilegeContext": {
                "executionMode": str(
                    privilege.get("executionMode", "UNKNOWN")
                ),
                "integrityLevel": str(
                    privilege.get("integrityLevel", "UNKNOWN")
                ),
                "isElevated": bool(privilege.get("isElevated", False)),
                "isLocalAdministratorMember": privilege.get(
                    "isLocalAdministratorMember"
                ),
            },
            "evidenceSetDigest": str(endpoint.get("evidenceSetDigest", "")),
            "technicalEvidence": {
                key: value for key, value in evidence.items()
                if key not in {"collectionCoverage", "collectionLimitations"}
            } if include_evidence else {},
            "collectedInformation": _collected_system_information(evidence),
        }

    @staticmethod
    def _fleet_finding(value: Any) -> dict[str, Any]:
        return {
            "fleetFindingId": value.fleet_finding_id,
            "ruleId": value.rule_id,
            "title": value.title,
            "severity": value.severity,
            "affectedEndpointCount": value.affected_endpoint_count,
            "assessedEndpointCount": value.assessed_endpoint_count,
            "affectedPercent": value.affected_percent,
            "endpointReferences": value.endpoint_references,
            "systemic": value.systemic,
            "frameworkMappings": value.framework_mappings,
            "recommendation": value.recommendation,
            "confidence": value.confidence,
            "riskScore": value.risk_score,
        }


def _security_findings(
    findings: list[dict[str, Any]],
) -> list[dict[str, Any]]:
    """Return failed or warning controls that represent security findings."""

    result: list[dict[str, Any]] = []
    for item in findings:
        finding = item.get("finding", {})
        if is_internal_summary_control(str(finding.get("rule_id", ""))):
            continue
        if finding.get("status") not in {"FAIL", "WARNING"}:
            continue
        knowledge = item.get("knowledge", {})
        row = dict(item)
        client = client_finding_semantics(
            str(finding.get("rule_id", finding.get("ruleId", ""))),
            str(knowledge.get("title", "Security control finding")),
            str(knowledge.get("recommendation", "Review the affected control.")),
            finding.get("evidence")
            if isinstance(finding.get("evidence"), dict)
            else None,
        )
        row["client"] = client
        row["knowledge"] = {
            **knowledge,
            "title": client["title"],
            "description": client["reason"],
            "recommendation": client["recommendation"],
        }
        result.append(row)
    return result


def _security_finding_count(findings: list[dict[str, Any]]) -> int:
    """Count failed or warning controls that represent security findings."""

    return len(_security_findings(findings))


def _counter_rows(
    counter: Counter[str],
    order: tuple[str, ...],
) -> list[dict[str, Any]]:
    maximum = max(counter.values(), default=1)
    return [
        {
            "label": label,
            "count": int(counter.get(label, 0)),
            "percentOfMaximum": round(
                int(counter.get(label, 0)) * 100.0 / maximum, 1
            ),
        }
        for label in order
    ]


def _aggregate_cve(
    endpoints: list[dict[str, Any]],
) -> dict[str, Any]:
    """Aggregate CVEs with confirmed applicability dominating possible matches."""

    summaries = [normalize_metadata(item.get("cveSummary", {}), workflow_status=item.get("cveAnalysisStatus"))
                 for item in endpoints]
    status = aggregate_statuses(item["status"] for item in summaries)

    def total(key: str) -> int:
        return sum(int(item.get(key, 0) or 0) for item in summaries)

    software_coverage = [
        endpoint["softwareIntelligence"]
        for endpoint in endpoints
        if "softwareIntelligence" in endpoint
    ]
    if software_coverage:
        eligible = sum(
            int(item.get("cveEligible", 0) or 0)
            for item in software_coverage
        )
        evaluated = sum(
            int(item.get("cveEvaluated", 0) or 0)
            for item in software_coverage
        )
    else:
        eligible = total("cveEligibleProducts")
        evaluated = total("successfullyEvaluatedProducts")
    if eligible == 0:
        if status in {"COMPLETE", "PARTIAL"}:
            status = "NOT_EVALUATED"
    elif status == "COMPLETE" and evaluated != eligible:
        status = "PARTIAL"
    coverage = (
        round(evaluated * 100.0 / eligible, 1)
        if eligible
        else 0.0
    )
    if coverage == 100.0 and status != "COMPLETE":
        coverage = None
    relationships = _cve_relationships(endpoints)
    confirmed_ids: set[str] = set()
    possible_ids: set[str] = set()
    critical_ids: set[str] = set()
    possible_critical_ids: set[str] = set()
    high_ids: set[str] = set()
    kev_ids: set[str] = set()
    summary_only_confirmed_ids: set[str] = set()
    summary_only_possible_ids: set[str] = set()
    evidence_provenance: list[dict[str, Any]] = []
    affected_endpoint_count = 0
    for endpoint in endpoints:
        reconciled = _reconciled_endpoint_cve_evidence(endpoint)
        endpoint_confirmed = reconciled["confirmed"]
        endpoint_possible = reconciled["possible"]
        endpoint_summary_only_confirmed = reconciled[
            "summaryOnlyConfirmed"
        ]
        endpoint_summary_only_possible = reconciled[
            "summaryOnlyPossible"
        ]
        if endpoint_confirmed or endpoint_possible:
            affected_endpoint_count += 1
        confirmed_ids.update(endpoint_confirmed)
        possible_ids.update(endpoint_possible)
        summary_only_confirmed_ids.update(endpoint_summary_only_confirmed)
        summary_only_possible_ids.update(endpoint_summary_only_possible)

        critical_ids.update(reconciled["critical"])
        possible_critical_ids.update(reconciled["possibleCritical"])
        high_ids.update(reconciled["high"])
        kev_ids.update(reconciled["knownExploited"])
        evidence_provenance.append(
            {
                "endpoint": endpoint.get("displayName", "Endpoint"),
                "submissionId": endpoint.get("submissionId", ""),
                **reconciled["provenance"],
            }
        )

    checks = [endpoint.get("cveSummary", {}).get("kevCheck", {}) for endpoint in endpoints]
    kev_states = {check.get("state", "NOT_EVALUATED") for check in checks}
    if kev_states == {"COMPLETE"} and status == "COMPLETE":
        kev_state = "COMPLETE"
    elif len(kev_states) == 1 and kev_states <= {"STALE", "FAILED", "NOT_EVALUATED"}:
        kev_state = next(iter(kev_states))
    else:
        kev_state = "PARTIAL" if checks else "NOT_EVALUATED"
    if kev_ids and kev_state == "NOT_EVALUATED":
        kev_state = "PARTIAL"
    checked = sum(check.get("checked", 0) for check in checks)
    eligible_checks = sum(check.get("eligible", 0) for check in checks)
    catalogue_complete = (checked == eligible_checks and checked > 0 and all(
        check.get("catalogueState", check.get("state")) == "COMPLETE" or (
            "catalogueState" not in check and check.get("state") == "PARTIAL"
            and check.get("revision") and check.get("checked") == check.get("eligible")
        ) for check in checks
    ))
    kev_scope = {"state": kev_state, "catalogueComplete": catalogue_complete, "checked": checked,
                 "eligible": eligible_checks}
    possible_ids -= confirmed_ids
    possible_critical_ids -= confirmed_ids
    summary_only_possible_ids -= confirmed_ids
    unique_ids = confirmed_ids | possible_ids
    not_evaluated = max(0, eligible - evaluated)
    coverage_complete = status == "COMPLETE" and eligible > 0 and not_evaluated == 0
    primary_display = (
        str(len(unique_ids))
        if unique_ids or coverage_complete
        else "NOT EVALUATED"
    )
    return {
        "status": status,
        "timestamp": max(
            (str(item.get("timestamp", "")) for item in summaries),
            default="",
        ),
        "installedSoftwareRecords": total("installedSoftwareRecords"),
        "normalizedProducts": total("normalizedProducts"),
        "coverageUnit": "endpoint_product_version_instances",
        "eligibleSoftwareInstances": eligible,
        "evaluatedSoftwareInstances": evaluated,
        "cveEligibleProducts": eligible,
        "successfullyEvaluatedProducts": evaluated,
        "notEvaluatedProducts": not_evaluated,
        "detectedCves": len(unique_ids),
        "primaryDisplay": primary_display,
        "evaluated": primary_display != "NOT EVALUATED",
        "uniqueCves": len(unique_ids),
        "identifiedCvesForReview": len(unique_ids),
        "affectedOrReviewInstallations": len({row["softwareAnchor"] for row in relationships}),
        "productDiscoveryCoverage": discovery_metrics(endpoints),
        "confirmedUniqueCves": len(confirmed_ids),
        "confirmedProductCveRelationships": total(
            "confirmedProductCveRelationships"
        ),
        "possibleUniqueCves": len(possible_ids),
        "possibleProductCveRelationships": total(
            "possibleProductCveRelationships"
        ),
        "criticalUniqueCves": len(critical_ids),
        "confirmedCriticalCves": len(critical_ids),
        "possibleCriticalCves": len(possible_critical_ids),
        "highUniqueCves": len(high_ids),
        "cisaKevUniqueCves": len(kev_ids),
        "cisaKevCveIds": sorted(kev_ids),
        "kevCheck": kev_scope,
        "kevDisplay": kev_display(len(kev_ids), kev_state),
        "knownExploitedVulnerabilities": len(kev_ids),
        "softwareCveMatches": total("confirmedProductCveRelationships")
        + total("possibleProductCveRelationships"),
        "affectedEndpoints": affected_endpoint_count,
        "coveragePercent": coverage,
        "softwareVulnerabilityEvaluation": _software_vulnerability_evaluation(eligible, evaluated, coverage),
        "coverageComplete": coverage_complete,
        "assessmentScope": "EMPTY" if eligible == 0 else "ELIGIBLE_PRODUCTS",
        "coverageStatement": "No eligible software products were assessed; vulnerability assessment was not established." if eligible == 0 else _cve_coverage_statement(
            status, coverage, len(unique_ids)
        ),
        "relationships": relationships,
        "evidenceProvenance": evidence_provenance,
        "summaryOnlyEndpointCount": sum(
            item["mode"] in {
                "LEGACY_SUMMARY_ONLY", "DETAILED_AND_SUMMARY_ONLY"
            }
            for item in evidence_provenance
        ),
        "summaryOnlyConfirmedCveIds": sorted(summary_only_confirmed_ids),
        "summaryOnlyPossibleCveIds": sorted(summary_only_possible_ids),
        "providerCoverage": [
            {
                "endpoint": endpoint["displayName"],
                **provider,
            }
            for endpoint in endpoints
            for provider in endpoint.get("cveSummary", {}).get(
                "providerCoverage", []
            )
            if str(provider.get("provider", "")).casefold() != "cvedetails"
        ],
    }


def _cve_relationships(
    endpoints: list[dict[str, Any]],
) -> list[dict[str, Any]]:
    """Return deterministic software/CVE/endpoint relationships."""

    rows: list[dict[str, Any]] = []
    seen: set[tuple[str, str, str, str]] = set()
    for endpoint in endpoints:
        for software in endpoint.get("softwareResults", []):
            installed_version = _customer_version(software)
            runtime = runtime_family(software.get("displayName") or "")
            software_anchor = (
                f"software-{_slug(endpoint['submissionId'])}-"
                f"{_slug(str(software.get('productKey') or software.get('displayName')))}"
            )
            software["anchorId"] = software_anchor
            for cve in software.get("cveDetails", []):
                match = str(cve.get("matchStatus", "NOT_EVALUATED"))
                if cve.get("sourceResolution", {}).get("status") == "SOURCE_CONFLICT":
                    match = "REVIEW_REQUIRED"
                applicability = (
                    "CONFIRMED" if match in {"AFFECTED", "CONFIRMED"}
                    else "POSSIBLE" if match in {"POSSIBLY_AFFECTED", "POSSIBLE", "REVIEW_REQUIRED"}
                    else "NOT_EVALUATED"
                )
                if applicability == "NOT_EVALUATED":
                    continue
                cve_id = str(cve.get("cveId", "UNKNOWN"))
                key = (
                    endpoint["submissionId"],
                    str(software.get("productKey") or software.get("displayName")),
                    cve_id,
                    applicability,
                )
                if key in seen:
                    continue
                seen.add(key)
                fixed = _string_values(cve.get("fixedVersions", cve.get("fixedVersion")))
                if runtime:
                    fixed = [version for version in fixed if stable_parts(version) and not sdk_band(version)]
                rows.append(
                    {
                        "cveId": cve_id,
                        "severity": str(cve.get("severity", "UNKNOWN")).upper(),
                        "cvss": cve.get("cvssScore"),
                        "applicability": applicability,
                        "reviewState": "AFFECTED" if applicability == "CONFIRMED" else "REVIEW_REQUIRED",
                        "rationale": str(cve.get("matchRationale", "")),
                        "affectedVersionRange": str(
                            cve.get("affectedVersionRange", "")
                        ),
                        "versionConstraints": cve.get("versionConstraints", []),
                        "knownExploited": bool(cve.get("cisaKev", False)),
                        "priority": cve.get("priority", cve.get("priorityLevel")),
                        "software": _product_label(software),
                        "installedVersion": installed_version,
                        "evaluatedVersion": installed_version,
                        "rawInstalledVersion": str(software.get("displayVersion") or "Unknown"),
                        "lifecycleStatus": software.get("lifecycleStatus"),
                        "architecture": software.get("architecture"),
                        "runtimeFamily": runtime,
                        "normalizedProduct": str(
                            software.get("normalizedProduct") or software.get("displayName") or "Unknown"
                        ),
                        "normalizedVendor": str(
                            software.get("normalizedVendor") or software.get("publisher") or "Unknown"
                        ),
                        "endpoint": endpoint["displayName"],
                        "deviceId": endpoint.get("deviceId") or endpoint["submissionId"],
                        "endpointAnchor": endpoint["anchorId"],
                        "softwareAnchor": software_anchor,
                        "nvdUrl": f"https://nvd.nist.gov/vuln/detail/{cve_id}",
                        "recordUrl": f"https://www.cve.org/CVERecord?id={cve_id}",
                        "cisaUrl": (
                            "https://www.cisa.gov/known-exploited-vulnerabilities-catalog"
                            if cve.get("cisaKev") else ""
                        ),
                        "fixedVersions": fixed,
                        "vendorAdvisoryUrls": _vendor_advisory_urls(cve),
                        "sourceResolution": dict(
                            cve.get("sourceResolution", {})
                        ),
                        "discoveryEvidence": cve.get("discoveryEvidence", []),
                    }
                )
    return sorted(
        rows,
        key=lambda item: (
            SEVERITY_ORDER.get(item["severity"], 9),
            item["cveId"],
            item["endpoint"],
            item["software"],
        ),
    )


def _software_security_findings(
    endpoints: list[dict[str, Any]],
) -> list[dict[str, Any]]:
    """Group confirmed CVEs into one security finding per software version."""

    grouped: dict[tuple[str, str, str], dict[str, Any]] = {}
    for relationship in _cve_relationships(endpoints):
        if relationship["applicability"] != "CONFIRMED":
            continue
        key = (
            relationship["normalizedVendor"],
            relationship["normalizedProduct"],
            relationship["installedVersion"],
        )
        row = grouped.setdefault(
            key,
            {
                "software": relationship["software"],
                "normalizedVendor": relationship["normalizedVendor"],
                "normalizedProduct": relationship["normalizedProduct"],
                "installedVersion": relationship["installedVersion"],
                "devices": {},
                "cveIds": set(),
                "severities": set(),
                "knownExploited": set(),
                "cvssScores": [],
                "fixedVersions": set(),
                "vendorAdvisoryUrls": set(),
            },
        )
        device = row["devices"].setdefault(relationship["deviceId"], {
            "name": relationship["endpoint"], "cveIds": set(), "installations": defaultdict(list),
            "severity": relationship["severity"],
        })
        device["cveIds"].add(relationship["cveId"])
        device["installations"][relationship["softwareAnchor"]].append(relationship)
        if SEVERITY_ORDER.get(relationship["severity"], 9) < SEVERITY_ORDER.get(device["severity"], 9):
            device["severity"] = relationship["severity"]
        row["cveIds"].add(relationship["cveId"])
        row["severities"].add(relationship["severity"])
        if relationship["knownExploited"]:
            row["knownExploited"].add(relationship["cveId"])
        if relationship.get("cvss") is not None:
            row["cvssScores"].append(float(relationship["cvss"]))
        row["fixedVersions"].update(relationship["fixedVersions"])
        row["vendorAdvisoryUrls"].update(
            relationship["vendorAdvisoryUrls"]
        )

    knowledge = KnowledgeRepository().get("CVE-001")
    findings = []
    assessed_count = len(endpoints)
    for key, row in grouped.items():
        devices = {
            device_id: {
                "name": device["name"], "cveIds": sorted(device["cveIds"]),
                "softwareAnchors": sorted(device["installations"]),
                "guidance": [
                    _installation_guidance(rows)
                    for _, rows in sorted(device["installations"].items())
                ],
                "severity": device["severity"] if device["severity"] in SEVERITY_ORDER else "MEDIUM",
            }
            for device_id, device in sorted(row["devices"].items())
        }
        endpoints_affected = sorted(device["name"] for device in devices.values())
        cve_ids = sorted(row["cveIds"])
        severity = min(
            row["severities"],
            key=lambda value: SEVERITY_ORDER.get(value, 9),
            default="MEDIUM",
        )
        if severity not in SEVERITY_ORDER:
            severity = "MEDIUM"
        software = row["software"]
        version = row["installedVersion"]
        finding_key = "CVE-001:" + ":".join(key)
        recommendation = (
            f"Update {software} {version} to a vendor-supported non-affected version."
        )
        verification = (
            f"Collect again to verify the installed {software} version, then rerun CVE "
            "analysis and confirm that " + ", ".join(cve_ids[:3])
            + (f" and {len(cve_ids) - 3} other listed CVEs" if len(cve_ids) > 3 else "")
            + " are no longer applicable."
        )
        affected_count = len(endpoints_affected)
        findings.append(
            {
                "fleetFindingId": (
                    f"CVE-001-{sha256_value(finding_key)[:12]}"
                ),
                "findingKey": finding_key,
                "kind": "SOFTWARE_CVE",
                "displayId": "SW-VULN-" + sha256_value(finding_key).split(":", 1)[1][:12],
                "ruleId": "CVE-001",
                "title": (
                    f"Confirmed vulnerabilities affect {software} {version}"
                ),
                "severity": severity,
                "affectedEndpointCount": affected_count,
                "assessedEndpointCount": assessed_count,
                "affectedPercent": round(
                    affected_count * 100.0 / assessed_count, 1
                ) if assessed_count else 0.0,
                "endpointReferences": endpoints_affected,
                "affectedDevices": devices,
                "systemic": affected_count > 1 and (
                    affected_count * 100.0 / assessed_count >= 50.0
                ) if assessed_count else False,
                "frameworkMappings": {
                    name: list(controls)
                    for name, controls in knowledge.frameworks.items()
                },
                "recommendation": recommendation,
                "verification": verification,
                "confidence": 95,
                "riskScore": max(row["cvssScores"], default=0.0) * 10.0,
                "software": software,
                "normalizedVendor": row["normalizedVendor"],
                "normalizedProduct": row["normalizedProduct"],
                "installedVersion": version,
                "cveIds": cve_ids,
                "cveCount": len(cve_ids),
                "knownExploitedCveIds": sorted(row["knownExploited"]),
                "highestCvss": max(row["cvssScores"], default=None),
                "fixedVersions": sorted(row["fixedVersions"]),
                "vendorAdvisoryUrls": sorted(
                    row["vendorAdvisoryUrls"]
                ),
            }
        )
    return sorted(
        findings,
        key=lambda item: (
            SEVERITY_ORDER.get(item["severity"], 9),
            item["software"],
            item["installedVersion"],
        ),
    )


def _string_values(value: Any) -> list[str]:
    """Return unique non-empty strings from a scalar or list value."""

    values = value if isinstance(value, list) else [value]
    return sorted(
        {
            str(item).strip()
            for item in values
            if item is not None and str(item).strip()
        }
    )


def _vendor_advisory_urls(cve: dict[str, Any]) -> list[str]:
    """Preserve explicitly identified vendor advisory URLs when available."""

    urls = _string_values(
        cve.get("vendorAdvisoryUrls", cve.get("vendorAdvisoryUrl"))
    )
    for reference in cve.get("references", []):
        if not isinstance(reference, dict):
            continue
        tags = {
            str(tag).casefold().replace("_", "-").replace(" ", "-")
            for tag in reference.get("tags", [])
        }
        if "vendor-advisory" in tags and reference.get("url"):
            urls.append(str(reference["url"]).strip())
    return sorted(
        {
            url
            for url in urls
            if safe_https(url)
        }
    )


def _endpoint_cve_summary(endpoint: dict[str, Any]) -> dict[str, Any]:
    """Normalize endpoint CVE counters from version applicability details."""

    summary = dict(endpoint.get("cveSummary", {}))
    reconciled = _reconciled_endpoint_cve_evidence(endpoint)
    confirmed = reconciled["confirmed"]
    possible = reconciled["possible"]
    kev_state = summary.get("kevCheck", {}).get("state", "NOT_EVALUATED")
    if endpoint.get("cveAnalysisStatus", summary.get("status")) != "COMPLETE" and kev_state == "COMPLETE":
        kev_state = "PARTIAL"
    summary["kevDisplay"] = kev_display(len(reconciled["knownExploited"]), kev_state)
    if not reconciled["relationships"] and not confirmed and not possible:
        return summary
    summary.update(
        {
            "confirmedCveIds": sorted(confirmed),
            "possibleCveIds": sorted(possible),
            "uniqueCveIds": sorted(confirmed | possible),
            "uniqueCves": len(confirmed | possible),
            "identifiedCvesForReview": len(confirmed | possible),
            "confirmedUniqueCves": len(confirmed),
            "possibleUniqueCves": len(possible),
            "cisaKevCveIds": sorted(reconciled["knownExploited"]),
            "cisaKevUniqueCves": len(reconciled["knownExploited"]),
            "knownExploitedVulnerabilities": len(
                reconciled["knownExploited"]
            ),
            "criticalCveIds": sorted(reconciled["critical"]),
            "criticalUniqueCves": len(reconciled["critical"]),
            "highCveIds": sorted(reconciled["high"]),
            "highUniqueCves": len(reconciled["high"]),
            "summaryOnlyConfirmedCveIds": sorted(
                reconciled["summaryOnlyConfirmed"]
            ),
            "summaryOnlyPossibleCveIds": sorted(
                reconciled["summaryOnlyPossible"]
            ),
            "evidenceProvenance": reconciled["provenance"],
        }
    )
    return summary


def _reconciled_endpoint_cve_evidence(
    endpoint: dict[str, Any],
) -> dict[str, Any]:
    """Reconcile detailed and legacy CVE identifiers for one endpoint."""

    relationships = _cve_relationships([endpoint])
    summary = endpoint.get("cveSummary", {})
    detailed_confirmed = {
        item["cveId"] for item in relationships
        if item["applicability"] == "CONFIRMED"
    }
    detailed_possible = {
        item["cveId"] for item in relationships
        if item["applicability"] == "POSSIBLE"
    } - detailed_confirmed
    summary_confirmed = {
        str(value) for value in summary.get("confirmedCveIds", [])
    } - {row["cveId"] for row in relationships if row["sourceResolution"].get("status") == "SOURCE_CONFLICT"}
    summary_possible = {
        str(value) for value in summary.get("possibleCveIds", [])
    } - summary_confirmed
    detailed_ids = detailed_confirmed | detailed_possible
    summary_only_confirmed = summary_confirmed - detailed_ids
    summary_only_possible = (
        summary_possible - detailed_ids - summary_confirmed
    )
    confirmed = detailed_confirmed | summary_confirmed
    possible = (detailed_possible | summary_possible) - confirmed
    critical = {
        item["cveId"] for item in relationships
        if item["applicability"] == "CONFIRMED"
        and item["severity"] == "CRITICAL"
    } | (
        {str(value) for value in summary.get("criticalCveIds", [])}
        & confirmed
    )
    possible_critical = {
        item["cveId"] for item in relationships
        if item["applicability"] == "POSSIBLE"
        and item["severity"] == "CRITICAL"
    } | (
        {
            str(value)
            for value in summary.get("possibleCriticalCveIds", [])
        }
        & possible
    )
    high = {
        item["cveId"] for item in relationships
        if item["applicability"] == "CONFIRMED"
        and item["severity"] == "HIGH"
    } | (
        {str(value) for value in summary.get("highCveIds", [])}
        & confirmed
    )
    known_exploited = {
        item["cveId"] for item in relationships
        if item["applicability"] in {"CONFIRMED", "POSSIBLE"}
        and item["knownExploited"]
    } | (
        {str(value) for value in summary.get("cisaKevCveIds", [])}
        & (confirmed | possible)
    )
    if relationships and (summary_only_confirmed or summary_only_possible):
        mode = "DETAILED_AND_SUMMARY_ONLY"
    elif relationships:
        mode = "DETAILED_RELATIONSHIPS"
    elif summary_confirmed or summary_possible:
        mode = "LEGACY_SUMMARY_ONLY"
    else:
        mode = "NO_CVE_IDENTIFIERS"
    return {
        "relationships": relationships,
        "confirmed": confirmed,
        "possible": possible,
        "critical": critical,
        "possibleCritical": possible_critical,
        "high": high,
        "knownExploited": known_exploited,
        "summaryOnlyConfirmed": summary_only_confirmed,
        "summaryOnlyPossible": summary_only_possible,
        "provenance": {
            "mode": mode,
            "detailedRelationshipCount": len(relationships),
            "summaryOnlyConfirmedCveCount": len(summary_only_confirmed),
            "summaryOnlyPossibleCveCount": len(summary_only_possible),
        },
    }


def _software_vulnerability_evaluation(eligible: int, evaluated: int, percent: float | None) -> dict[str, Any]:
    """Name the existing instance ratio without changing CVE engine semantics."""

    remaining = max(0, eligible - evaluated)
    return {
        "label": "Software fully evaluated for known vulnerabilities",
        "unit": "endpoint_product_version_instances",
        "eligibleInstances": eligible,
        "fullyEvaluatedInstances": evaluated,
        "notFullyEvaluatedInstances": remaining,
        "percent": percent,
        "ratio": f"{evaluated} of {eligible} eligible software instances",
        "explanation": (
            "This metric shows how much CVE-eligible installed software CSA could fully "
            "evaluate against known vulnerability data. It does not represent the "
            "percentage of all CVEs discovered."
        ),
        "limitation": (
            "No eligible software products were assessed; assessment coverage was not established."
            if eligible == 0 else
            "Product counts do not establish a complete assessment: scanning, collection or eligible evaluation remains incomplete."
            if percent is None else
            f"{remaining} CVE-eligible software instances were not fully evaluated. "
            "This limits the completeness of software vulnerability assessment and "
            "does not mean that those products are vulnerable."
            if remaining else "No eligible software instances remain partially or unevaluated."
        ),
    }


def _cve_coverage_statement(status: str, coverage: float | None, count: int) -> str:
    """Explain clean, incomplete and unevaluated CVE states distinctly."""

    if status == "COMPLETE" and coverage == 100.0 and count == 0:
        return "No known vulnerabilities found in evaluated software versions."
    if status not in {"COMPLETE", "PARTIAL"} or coverage == 0.0:
        return "Vulnerability status was not evaluated."
    if coverage is None or coverage < 100.0 or status != "COMPLETE":
        return (
            "Software vulnerability assessment is incomplete. Confirmed CVEs remain "
            "valid findings even where software analysis is only partially complete."
        )
    return "CVE analysis completed for all eligible software products."


def _assessment_risk(
    score: float,
    findings: list[dict[str, Any]],
    cve: dict[str, Any],
) -> dict[str, Any]:
    """Return deterministic trigger-based assessment risk and reasoning.

    A numeric score never promotes an assessment to CRITICAL. Critical rating
    requires explicit confirmed critical evidence, such as a CRITICAL finding
    or an applicable Critical CVE. Systemic HIGH findings affect prioritization
    and support a HIGH rating, but their count never creates a CRITICAL rating.
    """

    critical_findings = [
        item for item in findings if item["severity"] == "CRITICAL"
    ]
    systemic_high = [
        item for item in findings
        if item["severity"] == "HIGH" and item.get("systemic")
    ]
    confirmed_critical_cves = int(cve.get("confirmedCriticalCves", 0))
    triggers: list[str] = []
    if critical_findings:
        triggers.append("At least one confirmed CRITICAL security finding")
    if confirmed_critical_cves:
        triggers.append("At least one confirmed Critical CVE")
    if triggers:
        rating = "CRITICAL"
    elif any(item["severity"] == "HIGH" for item in findings) or int(
        cve.get("highUniqueCves", 0)
    ):
        rating = "HIGH"
    elif any(item["severity"] == "MEDIUM" for item in findings):
        rating = "MEDIUM"
    elif any(item["severity"] == "LOW" for item in findings):
        rating = "LOW"
    else:
        rating = "INFORMATIONAL"
    if triggers:
        reason = "; ".join(triggers)
    elif len(systemic_high) >= 2:
        reason = (
            "Multiple high-severity weaknesses affect a significant portion "
            "of assessed endpoints. No Critical-risk condition was confirmed."
        )
    elif systemic_high:
        reason = (
            "A systemic high-severity weakness was confirmed. No Critical-risk "
            "condition was confirmed."
        )
    else:
        reason = f"Highest confirmed risk evidence supports a {rating} rating."
    return {
        "score": score,
        "scoreLabel": "Prioritization and exposure score",
        "scoreExplanation": (
            "This numeric metric ranks cumulative exposure and remediation "
            "priority. It does not independently determine Overall Security "
            "Risk severity."
        ),
        "rating": rating,
        "assessmentRiskRating": rating,
        "criticalTriggers": triggers,
        "systemicHighRiskFindings": len(systemic_high),
        "confirmedCriticalCves": confirmed_critical_cves,
        "knownExploitedVulnerabilities": int(
            cve.get("knownExploitedVulnerabilities", 0)
        ),
        "kevDisplay": cve.get("kevDisplay", "Not evaluated"),
        "coverageModifier": (
            "Incomplete coverage reduces certainty; it does not lower or "
            "increase the rating automatically."
            if not cve.get("coverageComplete", False)
            else "No software vulnerability evaluation scope modifier was applied."
        ),
        "reason": reason,
    }


def _endpoint_risk_model(endpoint: dict[str, Any]) -> dict[str, Any]:
    """Calculate endpoint risk without treating its numeric score as severity."""

    # Presentation hides the aggregate CVE control; risk still consumes it.
    severities = endpoint.get("riskSeverityCounts", endpoint.get("severityCounts", {}))
    confirmed_critical = 0
    confirmed_high = 0
    for software in endpoint.get("softwareResults", []):
        for cve in software.get("cveDetails", []):
            if str(cve.get("matchStatus")) not in {"AFFECTED", "CONFIRMED"}:
                continue
            if str(cve.get("severity", "")).upper() == "CRITICAL":
                confirmed_critical += 1
            elif str(cve.get("severity", "")).upper() == "HIGH":
                confirmed_high += 1
    if int(severities.get("CRITICAL", 0)) or confirmed_critical:
        rating = "CRITICAL"
    elif int(severities.get("HIGH", 0)) or confirmed_high:
        rating = "HIGH"
    elif int(severities.get("MEDIUM", 0)):
        rating = "MEDIUM"
    elif int(severities.get("LOW", 0)):
        rating = "LOW"
    else:
        rating = "INFORMATIONAL"
    return {"rating": rating, "score": endpoint.get("score", 0)}


def _security_control_summary(
    findings: list[dict[str, Any]],
    bitlocker: dict[str, Any],
    evidence: dict[str, Any],
    malware_protection: dict[str, Any] | None = None,
) -> dict[str, str]:
    """Return compact, independently labelled endpoint control states."""

    controls = {
        "BitLocker": bitlocker.get("status", "NOT_EVALUATED"),
        "TPM": _setting_status(evidence, "TPM_READY"),
        "Malware protection": (malware_protection or _malware_protection_detail(findings))["status"],
        "Firewall": _rule_status(findings, "FW-001"),
    }
    return {key: str(value) for key, value in controls.items()}


def _malware_protection_detail(findings: list[dict[str, Any]]) -> dict[str, Any]:
    """Read AV-001's assessed result without re-evaluating evidence in the reporter."""

    default = {
        "status": "NOT_EVALUATED",
        "active_product": None,
        "active_protection_confirmed": False,
        "registered_products": [],
        "protection_enabled": None,
        "real_time_protection": None,
        "signature_age_days": None,
        "product_version": None,
        "engine_version": None,
        "signature_version": None,
        "signature_updated_at": None,
        "signature_status": None,
        "security_center_signature_status": None,
        "freshness_status": "UNKNOWN",
        "freshness_source": "Not available",
        "freshness_conflict": False,
        "freshness_reason": "Freshness evidence was not available.",
        "registration_conflict": False,
        "cloud_protection": None,
        "pua_protection": None,
        "defender_mode": None,
        "third_party_active": False,
        "reason": (
            "Dedicated anti-malware protection assessment was not available "
            "for this submission."
        ),
        "source": "Not available",
    }
    for item in findings:
        finding = item.get("finding", {})
        if finding.get("rule_id") == "AV-001":
            evidence = finding.get("evidence", {})
            if isinstance(evidence, dict):
                return {
                    **default,
                    **evidence,
                    "status": finding.get("status", "NOT_EVALUATED"),
                }
    return default


def _antivirus_attention(endpoints):
    actions = {
        "FAIL": "Check the active antivirus product and restore the protection or signature setting identified below.",
        "PARTIAL": "Verify the unresolved checks with Windows Security or the antivirus management console, then collect again.",
        "NOT_EVALUATED": "Collect antivirus evidence again or confirm protection and signature status in the antivirus console.",
        "ERROR": "Check the antivirus evidence source and repeat the assessment.",
    }
    rows = []
    for endpoint in endpoints:
        posture = endpoint["malwareProtection"]
        status = posture.get("status") or "NOT_EVALUATED"
        reason = posture.get("reason")
        if status == "PASS":
            if not (posture.get("freshness_conflict") or posture.get("registration_conflict")
                    or posture.get("freshness_status") in {"OUT_OF_DATE", "SOURCE_CONFLICT"}):
                continue
            status, reason = "PARTIAL", "Antivirus evidence sources disagree."
        action = actions.get(status, actions["PARTIAL"])
        freshness = posture.get("freshness_status")
        defender = "defender" in str(posture.get("active_product") or "").casefold()
        # AV-001 has already established the protection failure. Keep the
        # freshness advice as a second step on the same endpoint.
        realtime_off = (
            status == "FAIL" and posture.get("real_time_protection") is False
            and posture.get("third_party_active") is False
            and "passive" not in str(posture.get("defender_mode") or "").casefold()
        )
        if posture.get("freshness_conflict") or freshness == "SOURCE_CONFLICT":
            category = "conflict"
            direct = str(posture.get("signature_status") or "UNKNOWN").replace("_", " ").lower()
            center = str(posture.get("security_center_signature_status") or "UNKNOWN").replace("_", " ").lower()
            reason = (f"Microsoft Defender security intelligence reports {direct}. "
                      f"Windows Security Center reports {center}. The freshness results disagree.")
            action = "Verify the current security intelligence in Microsoft Defender and refresh the Windows Security Center status."
            if defender and posture.get("active_protection_confirmed") and posture.get("real_time_protection") is True:
                reason = "Defender protection is active. Windows reports different antivirus update statuses. " + reason
                action = "Check Protection updates in Windows Security."
        elif defender and freshness == "OUT_OF_DATE":
            category = "outdated"
            reason = "Microsoft Defender security intelligence is outdated."
            action = "Update Microsoft Defender security intelligence."
        elif status == "NOT_EVALUATED" or (freshness == "UNKNOWN" and status == "PARTIAL"
                                           and not posture.get("registration_conflict")):
            category = "missing"
            reason = reason or "Antivirus evidence is missing."
        else:
            category = "other"
        follow_up = None
        if realtime_off:
            if category in {"outdated", "conflict"}:
                follow_up = {"reason": reason, "action": action}
            category = "realtime"
            reason = "Microsoft Defender real-time protection is disabled and no other antivirus is active."
            action = "Restore Microsoft Defender real-time protection."
        rows.append(dict(name=endpoint["displayName"], anchor=endpoint["anchorId"], status=status,
                         reason=reason, action=action, followUp=follow_up, category=category,
                         product=posture.get("active_product"),
                         productVersion=posture.get("product_version"), engineVersion=posture.get("engine_version"),
                         intelligenceVersion=posture.get("signature_version"), updated=posture.get("signature_updated_at")))
    return rows


def _antivirus_summary(rows):
    """Count each assessed device once, using its recorded antivirus finding."""
    counts = Counter(row["category"] for row in rows)
    messages = []
    for category, message in (
        ("realtime", "Microsoft Defender real-time protection turned off"),
        ("outdated", "outdated Defender security intelligence"),
        ("conflict", "Windows sources disagree about freshness"),
        ("missing", "missing antivirus evidence"),
        ("other", "an antivirus finding requiring review"),
    ):
        count = counts[category]
        if not count:
            continue
        devices = "1 device" if count == 1 else f"{count} devices"
        if category == "conflict":
            messages.append(f"On {devices}, {message}.")
        else:
            messages.append(f"{devices} {'has' if count == 1 else 'have'} {message}.")
    return " ".join(messages)


def _password_policy_summary(endpoints):
    failures = {}
    unresolved = set()
    for endpoint in endpoints:
        key = endpoint.get("deviceId") or endpoint.get("submissionId") or endpoint["displayName"]
        policy = endpoint.get("identityPosture", {}).get("passwordPolicy", {})
        minimum, required = policy.get("minimumLength"), policy.get("baselineMinimumLength")
        state = _rule_status(endpoint.get("findings", []), "ACC-006")
        if (state == "FAIL" and policy.get("scope") == "LOCAL_POLICY" and type(minimum) in {int, float}
                and type(required) in {int, float} and 0 <= minimum < required):
            failures[key] = (minimum, required)
        elif state != "PASS" or policy.get("state") != "PASS":
            unresolved.add(key)
    return {"failedEndpoints": len(failures), "unresolvedEndpoints": len(unresolved - failures.keys()),
            "observations": [{"minimum": minimum, "baseline": required} for minimum, required in sorted(set(failures.values()))]}


def _malware_product_inventory(
    endpoints: list[dict[str, Any]],
) -> list[dict[str, Any]]:
    """Aggregate registered AV product health and freshness across endpoints."""

    grouped: dict[str, dict[str, Any]] = {}
    for endpoint in endpoints:
        endpoint_name = str(endpoint.get("displayName", "Endpoint"))
        for product in endpoint.get("malwareProtection", {}).get(
            "registered_products", []
        ):
            if not isinstance(product, dict) or not product.get("name"):
                continue
            name = str(product["name"])
            row = grouped.setdefault(
                name.casefold(),
                {
                    "name": name,
                    "endpoints": set(),
                    "roles": Counter(),
                    "protection": Counter(),
                    "freshness": Counter(),
                    "agentVersions": set(),
                    "signatureVersions": set(),
                    "sourceConflicts": 0,
                },
            )
            row["endpoints"].add(endpoint_name)
            row["roles"][str(product.get("role", "UNKNOWN"))] += 1
            protection = str(product.get("protectionStatus", "UNKNOWN"))
            freshness = str(product.get("freshnessStatus", "UNKNOWN"))
            row["protection"][protection] += 1
            row["freshness"][freshness] += 1
            if product.get("agentVersion"):
                row["agentVersions"].add(str(product["agentVersion"]))
            if product.get("signatureVersion"):
                row["signatureVersions"].add(str(product["signatureVersion"]))
            row["sourceConflicts"] += int(bool(product.get("sourceConflict")))
    return [
        {
            "name": row["name"],
            "endpointCount": len(row["endpoints"]),
            "roles": dict(sorted(row["roles"].items())),
            "protection": dict(sorted(row["protection"].items())),
            "freshness": dict(sorted(row["freshness"].items())),
            "agentVersions": sorted(row["agentVersions"]),
            "signatureVersions": sorted(row["signatureVersions"]),
            "sourceConflicts": row["sourceConflicts"],
        }
        for row in sorted(grouped.values(), key=lambda item: item["name"].casefold())
    ]


def _reconcile_malware_inventory(
    posture: dict[str, Any],
    software_results: list[dict[str, Any]],
) -> dict[str, Any]:
    """Keep installed security products distinct from registered AV providers."""

    registered = [
        dict(item)
        for item in posture.get("registered_products", [])
        if isinstance(item, dict)
    ]
    installed: list[dict[str, Any]] = []
    for software in software_results:
        name = str(
            software.get("normalizedProduct")
            or software.get("displayName")
            or ""
        ).strip()
        if not _looks_like_security_product(name):
            continue
        match = next(
            (
                item for item in registered
                if _security_product_key(str(item.get("name", "")))
                == _security_product_key(name)
            ),
            None,
        )
        installed.append(
            {
                "name": name,
                "version": str(software.get("displayVersion") or ""),
                "publisher": str(software.get("publisher") or ""),
                "correlationStatus": (
                    "REGISTERED" if match else "INSTALLED_NOT_REGISTERED"
                ),
                "registeredProvider": (
                    str(match.get("name")) if match else None
                ),
                "role": (
                    str(match.get("role", "ROLE_UNKNOWN"))
                    if match else "ROLE_UNKNOWN"
                ),
                "protectionState": (
                    str(match.get("protectionStatus", "NOT_EVALUATED"))
                    if match else "NOT_EVALUATED"
                ),
                "evidenceSource": "Installed software inventory",
            }
        )
    installed_keys = {
        _security_product_key(item["name"]) for item in installed
    }
    for product in registered:
        product["inventoryCorrelationStatus"] = (
            "REGISTERED"
            if _security_product_key(str(product.get("name", "")))
            in installed_keys
            else "REGISTERED_NOT_IN_INVENTORY"
        )
    return {
        **posture,
        "registered_products": registered,
        "installed_security_products": installed,
    }


def _malware_installed_inventory(
    endpoints: list[dict[str, Any]],
) -> list[dict[str, Any]]:
    """Aggregate installed-product correlations without inferring AV activity."""

    grouped: dict[tuple[str, str], dict[str, Any]] = {}
    for endpoint in endpoints:
        for product in endpoint.get("malwareProtection", {}).get(
            "installed_security_products", []
        ):
            key = (
                _security_product_key(str(product.get("name", ""))),
                str(product.get("version", "")),
            )
            row = grouped.setdefault(
                key,
                {
                    "name": product.get("name", "Unknown"),
                    "version": product.get("version", ""),
                    "endpoints": set(),
                    "correlations": Counter(),
                    "protectionStates": Counter(),
                },
            )
            row["endpoints"].add(endpoint["displayName"])
            row["correlations"][product["correlationStatus"]] += 1
            row["protectionStates"][product["protectionState"]] += 1
    return [
        {
            "name": row["name"],
            "version": row["version"],
            "endpointCount": len(row["endpoints"]),
            "correlations": dict(sorted(row["correlations"].items())),
            "protectionStates": dict(
                sorted(row["protectionStates"].items())
            ),
        }
        for row in sorted(
            grouped.values(),
            key=lambda item: (
                str(item["name"]).casefold(), str(item["version"])
            ),
        )
    ]


def _looks_like_security_product(name: str) -> bool:
    """Identify security-product inventory rows without assigning an AV role."""

    return bool(re.search(
        r"\b(?:defender|malwarebytes|avast|avg|bitdefender|eset|kaspersky|"
        r"norton|mcafee|sophos|trend micro|sentinelone|crowdstrike|antivirus)\b",
        name,
        flags=re.IGNORECASE,
    ))


def _security_product_key(name: str) -> str:
    """Return a conservative AV product correlation key."""

    normalized = re.sub(r"[^a-z0-9]+", " ", name.casefold()).strip()
    if normalized in {
        "microsoft defender antivirus",
        "windows defender",
        "windows defender antivirus",
    }:
        return "microsoft defender antivirus"
    if normalized in {
        "malwarebytes",
        "malwarebytes antivirus",
        "malwarebytes premium",
    }:
        return "malwarebytes antivirus"
    return normalized


def _executive_endpoint_metrics(
    endpoints: list[dict[str, Any]],
) -> dict[str, int]:
    """Count evidence-backed endpoint posture facts for the executive view."""

    bitlocker_enabled = sum(
        1
        for endpoint in endpoints
        if str(endpoint.get("bitLocker", {}).get("status", "")).upper()
        == "PASS"
    )
    daily_user_local_admin = sum(
        1
        for endpoint in endpoints
        if _daily_user_has_local_admin_privileges(endpoint)
    )
    return {
        "assessedEndpoints": len(endpoints),
        "bitLockerEnabledEndpoints": bitlocker_enabled,
        "bitLockerReportedOnEndpoints": sum(
            endpoint.get("bitLocker", {}).get("presentation", {}).get("reportedOn", False)
            for endpoint in endpoints
        ),
        "bitLockerUnresolvedEndpoints": sum(
            endpoint.get("bitLocker", {}).get("status", "NOT_EVALUATED") not in {"PASS", "FAIL"}
            for endpoint in endpoints
        ),
        "bitLockerShellOnEndpoints": sum(endpoint.get("bitLocker", {}).get("shellProtectionIndication") == "ON" for endpoint in endpoints),
        "bitLockerShellOffUnverifiedEndpoints": sum(endpoint.get("bitLocker", {}).get("shellProtectionIndication") == "OFF"
                                                    and endpoint.get("bitLocker", {}).get("authoritativeProtectionStatus") is None
                                                    for endpoint in endpoints),
        "bitLockerShellHeuristicEndpoints": sum(endpoint.get("bitLocker", {}).get("shellInterpretationMethod") == "FIELD_HEURISTIC" for endpoint in endpoints),
        "bitLockerNotEnabledEndpoints": sum(
            endpoint.get("bitLocker", {}).get("status") == "FAIL" for endpoint in endpoints
        ),
        "bitLockerNotEvaluatedEndpoints": sum(
            endpoint.get("bitLocker", {}).get("status", "NOT_EVALUATED") == "NOT_EVALUATED"
            for endpoint in endpoints
        ),
        "bitLockerErrorEndpoints": sum(
            endpoint.get("bitLocker", {}).get("status") == "ERROR" for endpoint in endpoints
        ),
        "bitLockerAttentionEndpoints": sum(
            endpoint.get("bitLocker", {}).get("status") == "PARTIAL"
            and endpoint.get("bitLocker", {}).get("state") != "SOURCE_CONFLICT"
            for endpoint in endpoints
        ),
        "bitLockerConflictEndpoints": sum(
            endpoint.get("bitLocker", {}).get("state") == "SOURCE_CONFLICT"
            for endpoint in endpoints
        ),
        "dailyUserLocalAdminEndpoints": daily_user_local_admin,
    }


def _daily_user_has_local_admin_privileges(
    endpoint: dict[str, Any],
) -> bool:
    """Return whether trusted evidence identifies the daily user as an admin."""

    posture = endpoint.get("administrativePrivileges") or administrative_privilege_posture(
        {"privilegeContext": endpoint.get("privilegeContext", {})}, endpoint.get("findings", [])
    )
    return posture["isAdministratorMember"] is True


def _administrative_privileges_summary(endpoints: list[dict[str, Any]]) -> dict[str, Any]:
    """Deduplicate observed administrator users by SID, never by display name."""

    users: dict[tuple[str, str], dict[str, Any]] = {}
    affected = 0
    evaluated = 0
    elevated = 0
    process_evaluated = 0
    source_conflicts = 0
    for index, endpoint in enumerate(endpoints):
        posture = endpoint.get("administrativePrivileges") or administrative_privilege_posture(
            {"privilegeContext": endpoint.get("privilegeContext", {})}, endpoint.get("findings", [])
        )
        if posture["status"] in {"PASS", "FAIL"}:
            evaluated += 1
        source_conflicts += int(posture.get("state") == "SOURCE_CONFLICT")
        process = posture["processElevation"]["isElevated"]
        if process is not None:
            process_evaluated += 1
            elevated += int(process)
        if posture["isAdministratorMember"] is not True:
            continue
        affected += 1
        user = posture["user"]
        # Local identities are scoped to a device, including cloned-machine SIDs.
        local_scope = ""
        if user["classification"] not in {"DOMAIN", "ENTRA"}:
            local_scope = str(endpoint.get("deviceId") or endpoint.get("submissionId") or f"observation-{index}")
        key = (local_scope, user["identity"])
        row = users.setdefault(key, {
            "name": user["name"], "classification": user["classification"], "endpointLinks": [],
            "membershipTypes": [], "tokenStates": [],
        })
        row["name"] = min(row["name"], user["name"], key=str.casefold)
        row["membershipTypes"] = sorted(set(row["membershipTypes"] + [posture.get("membershipType", "DIRECT")]))
        row["tokenStates"] = sorted(set(row["tokenStates"] + [posture.get("tokenState", "NOT_EVALUATED")]))
        row["endpointLinks"].append({
            "name": endpoint.get("displayName", "Endpoint"), "anchor": endpoint.get("anchorId", "endpoints"),
        })
    for user in users.values():
        user["endpointLinks"].sort(key=lambda row: (row["name"], row["anchor"]))
    return {
        "status": "NOT_EVALUATED" if not evaluated else "PARTIAL" if evaluated < len(endpoints) else "EVALUATED",
        "observedAdminUsers": len(users) if evaluated else None,
        "affectedEndpoints": affected if evaluated else None,
        "evaluatedEndpoints": evaluated,
        "notEvaluatedEndpoints": len(endpoints) - evaluated,
        "users": sorted(users.values(), key=lambda row: (row["name"].casefold(), row["endpointLinks"][0]["name"])),
        "elevatedCollectorProcesses": elevated if process_evaluated else None,
        "processNotEvaluatedEndpoints": len(endpoints) - process_evaluated,
        "sourceConflictEndpoints": source_conflicts,
        "desktopUsersState": "NOT_EVALUATED",
        "scope": "Collector execution accounts only. Actual interactive desktop users and other sessions were NOT EVALUATED.",
    }


def _setting_status(evidence: dict[str, Any], setting_id: str) -> str:
    value, setting = _setting_value(evidence, setting_id)
    status = str(setting.get("collectionStatus", "NOT_AVAILABLE"))
    if status == "SUCCESS":
        return "PASS" if value is True else "FAIL" if value is False else "INFO"
    if status == "PARTIAL":
        return "PARTIAL"
    if status == "FAILED":
        return "ERROR"
    return "NOT_EVALUATED"


def _all_settings(evidence: dict[str, Any]) -> dict[str, dict[str, Any]]:
    """Index normalized settings for human-readable report summaries."""

    result: dict[str, dict[str, Any]] = {}
    for section in evidence.values():
        if not isinstance(section, dict):
            continue
        for setting in section.get("settings", []):
            if isinstance(setting, dict) and setting.get("settingId"):
                result[str(setting["settingId"])] = setting
    return result


def _collected_system_information(evidence: dict[str, Any]) -> dict[str, Any]:
    """Build a concise human-readable layer without exposing raw JSON."""

    settings = _all_settings(evidence)
    identity = evidence.get("identity", evidence.get("device", {}))
    users = _endpoint_users(evidence, identity)

    def value(setting_id: str, fallback: Any = "Not available") -> Any:
        item = settings.get(setting_id, {})
        result = item.get("effectiveValue")
        return fallback if result is None else result

    firewall = {
        profile: value(f"WINDOWS_FIREWALL_{profile}_ENABLED")
        for profile in ("DOMAIN", "PRIVATE", "PUBLIC")
    }
    return {
        "system": {
            "Computer name": identity.get("computerName")
            or identity.get("hostName")
            or "Not available",
            "Operating system": evidence.get("operatingSystem", {}).get(
                "name", "Not available"
            ),
            "OS version": evidence.get("operatingSystem", {}).get(
                "version", "Not available"
            ),
            "OS build": evidence.get("operatingSystem", {}).get(
                "build", "Not available"
            ),
            "Architecture": evidence.get("hardware", {}).get(
                "architecture", evidence.get("operatingSystem", {}).get(
                    "architecture", "Not available"
                )
            ),
            "Domain / Workgroup": identity.get("domainOrWorkgroup")
            or identity.get("domain")
            or identity.get("workgroup")
            or "Not available",
            "Entra joined": identity.get("entraJoined", "Not available"),
            "Last boot": evidence.get("operatingSystem", {}).get(
                "lastBoot", "Not available"
            ),
            "Collector version": evidence.get("collectorVersion", "UNKNOWN"),
        },
        "users": {
            "Current user": users["currentUser"].get("name", "Unknown"),
            "Local users": len(users["localUsers"]),
            "Local administrators": len(users["localAdministrators"]),
            "User profiles": len(users["userProfiles"]),
        },
        "security": {
            "BitLocker": resolve_bitlocker(settings.get("BITLOCKER_OS_PROTECTION"))["displayLabel"],
            "TPM": _setting_display(settings.get("TPM_READY")),
            "Secure Boot": _setting_display(settings.get("SECURE_BOOT_ENABLED")),
            "Microsoft Defender": _setting_display(settings.get("DEFENDER_ENABLED")),
            "Credential Guard": _setting_display(settings.get("CREDENTIAL_GUARD_RUNNING")),
            "LSA protection": _setting_display(settings.get("LSA_PROTECTION_ENABLED")),
            "Firewall Domain / Private / Public": " / ".join(
                _display_value(firewall[item]) for item in ("DOMAIN", "PRIVATE", "PUBLIC")
            ),
        },
        "updates": {
            "Last successful update": value("UPDATE_LAST_INSTALL_AT"),
            "Days since last install": value("WINDOWS_UPDATE_LAST_INSTALL_AGE_DAYS"),
            "Pending reboot": value("WINDOWS_UPDATE_PENDING_REBOOT"),
            "Recent updates": value("RECENT_WINDOWS_UPDATES", "Not available"),
        },
        "network": {
            "Active network category": _network_category_display(settings),
            "Active interfaces": value("ACTIVE_NETWORK_ADAPTERS", "Not available"),
            "DNS configuration": value("DNS_SERVERS", "Not available"),
            "LLMNR": _setting_display(settings.get("LLMNR_ENABLED")),
            "NetBIOS over TCP/IP": _setting_display(settings.get("NETBIOS_TCPIP_ENABLED")),
        },
        "softwareAndServices": {
            "Installed software records": len(evidence.get("software", [])),
            "Relevant services": _relevant_services(evidence),
        },
    }


def _setting_display(setting: dict[str, Any] | None) -> str:
    """Present one setting with explicit unavailable states."""

    if not setting:
        return "Not evaluated"
    status = str(setting.get("collectionStatus", "NOT_AVAILABLE"))
    if status != "SUCCESS":
        return status.replace("_", " ").title()
    return _display_value(setting.get("effectiveValue"))


def _display_value(value: Any) -> str:
    """Return a compact display value for collected evidence."""

    if value is True:
        return "Enabled"
    if value is False:
        return "Disabled"
    if value is None:
        return "Not available"
    if isinstance(value, list):
        return f"{len(value)} collected" if value else "None"
    if isinstance(value, dict):
        return f"{len(value)} values"
    return str(value)


def _network_category_display(settings: dict[str, dict[str, Any]]) -> str:
    """Render a network category without exposing PowerShell object artifacts."""

    setting = settings.get("ACTIVE_NETWORK_CATEGORY", {})
    raw_value = setting.get("effectiveValue")
    values = raw_value if isinstance(raw_value, list) else [raw_value]
    categories: list[str] = []
    for value in values:
        if isinstance(value, str) and value.strip():
            categories.append(value.strip().title())
        elif isinstance(value, dict):
            for key in ("NetworkCategory", "Category", "Value"):
                candidate = value.get(key)
                if isinstance(candidate, str) and candidate.strip():
                    categories.append(candidate.strip().title())
                    break
    if categories:
        return ", ".join(sorted(set(categories)))

    public_count = settings.get("PUBLIC_NETWORK_ADAPTER_COUNT", {}).get(
        "effectiveValue"
    )
    try:
        if int(public_count) > 0:
            return "Public"
    except (TypeError, ValueError):
        pass
    return "Not evaluated"


def _relevant_services(evidence: dict[str, Any]) -> str:
    """Summarize bounded non-Microsoft or non-running service observations."""

    services = evidence.get("services", [])
    if not isinstance(services, list):
        return "Not available"
    names = []
    for service in services:
        if not isinstance(service, dict):
            continue
        publisher = str(service.get("publisher", ""))
        state = str(service.get("state", service.get("status", ""))).upper()
        is_microsoft = "microsoft" in publisher.casefold()
        if is_microsoft and state in {"RUNNING", ""}:
            continue
        name = str(
            service.get("displayName") or service.get("name") or ""
        ).strip()
        if name and name not in names:
            names.append(name)
    if not names:
        return "No relevant service deviation collected"
    suffix = f" (+{len(names) - 20} more)" if len(names) > 20 else ""
    return ", ".join(names[:20]) + suffix


def _customer_limitations(limitations):
    """Describe the decisions affected by missing evidence, without provider diagnostics."""
    guidance = {
        "COL-BITLOCKER-STATUS-001": ("BitLocker protection", "Confirm encryption and protection on the system drive."),
        "COL-AUDIT-POLICY-001": ("Audit policy", "Ask the administrator to confirm the effective audit policy."),
        "COL-UPDATES-001": ("Windows updates", "Check installed quality updates in Windows Update history."),
        "COL-DEFENDER-001": ("Antivirus settings", "Check the unverified protection settings in Windows Security."),
        "COL-CREDENTIAL-GUARD-001": ("Credential Guard", "Confirm whether Credential Guard is running."),
        "COL-DEVICE-GUARD-001": ("Device Guard", "Confirm the effective device security settings."),
        "COL-POWERSHELL-001": ("PowerShell policy", "Ask the administrator to confirm the effective PowerShell policy."),
        "COL-SOFTWARE-001": ("Software inventory", "Confirm any missing applications and installed versions."),
    }
    return [
        {"endpoint": item["endpoint"], "anchor": item["endpointAnchor"],
         "check": guidance[item["capabilityId"]][0], "action": guidance[item["capabilityId"]][1]}
        for item in limitations if item["capabilityId"] in guidance
    ]


def _limitation_status(limitation: dict[str, Any]) -> str:
    reason = str(limitation.get("reason", "NOT_EVALUATED")).upper()
    return "PARTIAL" if "PARTIAL" in reason else "NOT_EVALUATED"


def _limitation_check(limitation: dict[str, Any]) -> str:
    capability = str(limitation.get("capabilityId", "UNKNOWN"))
    labels = {
        "COL-AUDIT-POLICY-001": "Audit policy",
        "COL-BITLOCKER-STATUS-001": "BitLocker protection",
        "COL-DEVICE-GUARD-001": "Device Guard and Credential Guard",
    }
    if capability in labels:
        return labels[capability]
    domain = str(limitation.get("domain", "Security control"))
    return domain.replace("_", " ").replace(".", " / ").title()


def _limitation_reason(limitation: dict[str, Any]) -> str:
    reason = str(limitation.get("reason", "Evidence was not available"))
    normalized = reason.upper()
    if "ACCESS_DENIED" in normalized:
        return "Windows did not permit this evidence to be read with standard privileges."
    if "NOT_SUPPORTED" in normalized:
        return "This check is not supported by the endpoint or collector provider."
    if "NOT_COLLECTED" in normalized:
        return "Required evidence was not collected, so no security conclusion was made."
    return reason.replace("_", " ").capitalize()


def _limitation_scope_note(limitation: dict[str, Any]) -> str:
    reason = str(limitation.get("reason", "")).upper()
    if "ACCESS_DENIED" in reason or "PRIVILEGE" in reason:
        return (
            "This check is not available in Standard Privileges Assessment. "
            "Admin Privileges Assessment may provide additional evidence."
        )
    return "The limitation affects evidence confidence, not control status."


def _endpoint_display_name(device: dict[str, Any]) -> str:
    """Resolve a real endpoint name without promoting a technical hash."""

    return short_computer_name(device)


def _setting_value(
    evidence: dict[str, Any], setting_id: str
) -> tuple[Any, dict[str, Any]]:
    """Return one normalized setting value and its record."""

    for section in (
        "securityPolicies",
        "diskEncryption",
        "endpointProtection",
        "networkConfiguration",
    ):
        section_value = evidence.get(section)
        if not isinstance(section_value, dict):
            continue
        settings = section_value.get("settings", [])
        if not isinstance(settings, list):
            continue
        for setting in settings:
            if isinstance(setting, dict) and setting.get("settingId") == setting_id:
                return setting.get("effectiveValue"), setting
    return None, {}


def _endpoint_users(
    evidence: dict[str, Any], device: dict[str, Any]
) -> dict[str, Any]:
    """Build deduplicated user inventories from account evidence."""

    current, _ = _setting_value(evidence, "CURRENT_EXECUTION_USER")
    local_users, _ = _setting_value(evidence, "LOCAL_USERS")
    administrators, _ = _setting_value(evidence, "LOCAL_ADMINISTRATORS")
    logged_on, _ = _setting_value(evidence, "LOGGED_ON_USERS")
    profiles, _ = _setting_value(evidence, "USER_PROFILES")
    current_value = current if isinstance(current, dict) else {
        "Name": device.get("currentUser", "Unknown"),
        "Sid": device.get("currentUserSid"),
    }
    return {
        "currentUser": _user_row(current_value),
        "loggedOnUsers": _dedupe_rows(logged_on),
        "localUsers": _dedupe_rows(local_users),
        "localAdministrators": _dedupe_rows(administrators),
        "userProfiles": _dedupe_rows(
            profiles, name_keys=("ProfileName", "profileName")
        ),
    }


def _user_row(value: dict[str, Any]) -> dict[str, Any]:
    return {
        str(key[:1].lower() + key[1:]): item
        for key, item in value.items()
    }


def _dedupe_rows(
    value: Any,
    name_keys: tuple[str, ...] = ("Name", "name"),
) -> list[dict[str, Any]]:
    rows = value if isinstance(value, list) else []
    seen: set[str] = set()
    result: list[dict[str, Any]] = []
    for row in rows:
        if not isinstance(row, dict):
            continue
        fallback_name = next(
            (row.get(name) for name in name_keys if row.get(name)), ""
        )
        key = str(row.get("Sid") or row.get("sid") or fallback_name).casefold()
        if not key or key in seen:
            continue
        seen.add(key)
        result.append(_user_row(row))
    return result


def _bitlocker_detail(evidence: dict[str, Any]) -> dict[str, Any]:
    _value, setting = _setting_value(evidence, "BITLOCKER_OS_PROTECTION")
    metadata = setting.get("metadata", {})
    metadata = metadata if isinstance(metadata, dict) else {}
    conclusion = resolve_bitlocker(setting)
    volumes = []
    seen: set[str] = set()
    disk_encryption = evidence.get("diskEncryption")
    disk_encryption = disk_encryption if isinstance(disk_encryption, dict) else {}
    settings = disk_encryption.get("settings")
    for item in settings if isinstance(settings, list) else []:
        if not isinstance(item, dict):
            continue
        item_metadata = item.get("metadata", {})
        item_metadata = item_metadata if isinstance(item_metadata, dict) else {}
        mount = str(item_metadata.get("mountPoint", ""))
        if not mount or mount in seen:
            continue
        seen.add(mount)
        volume = resolve_bitlocker(item)
        volumes.append({
            "mountPoint": mount,
            "volumeType": item_metadata.get("volumeType", "UNKNOWN"),
            "protectionEnabled": volume["protectionEnabled"],
            "encryptionState": volume["encryptionState"],
            "encryptionPercentage": volume["encryptionPercentage"],
            "provider": item_metadata.get("provider", item.get("provider", "UNKNOWN")),
        })
    return {
        **conclusion,
        "mountPoint": metadata.get("mountPoint", "Unknown"),
        "provider": metadata.get("provider", setting.get("provider", "Unknown") if setting else "Unknown"),
        "confidence": setting.get("confidence", 0) if setting else 0,
        "configured": metadata.get("configured"),
        "fallbacksAttempted": conclusion["providerAttempts"],
        "presentation": bitlocker_presentation(conclusion),
        "volumes": volumes,
    }


def _aggregate_software(endpoints: list[dict[str, Any]]) -> dict[str, Any]:
    rows = [
        row
        for endpoint in endpoints
        for row in endpoint.get("softwareResults", [])
    ]
    lifecycle_rows = [
        (endpoint, row) for endpoint in endpoints
        for row in _deduplicated_software_instances(endpoint.get("softwareResults", []))
        if row.get("componentScope", {}).get("classification") not in {"PACKAGING_ARTIFACT", "VERIFIED_COVERED_COMPONENT"}
    ]
    return {
        "installedRecords": len(rows),
        "lifecycleScope": len(lifecycle_rows),
        "lifecycleAssessed": sum(
            row.get("lifecycleStatus") in {"SUPPORTED", "OUT_OF_SUPPORT", "NEARING_END_OF_SUPPORT"}
            for _, row in lifecycle_rows
        ),
        "lifecycleInventoryEndpoints": sum(bool(endpoint.get("softwareResults")) for endpoint in endpoints),
        "unsupportedCount": sum(row.get("lifecycleStatus") == "OUT_OF_SUPPORT" for _, row in lifecycle_rows),
        "unsupportedInstallations": [
            {"endpoint": endpoint.get("displayName"), "anchor": endpoint.get("anchorId"),
             "software": _product_label(row), "version": _customer_version(row)}
            for endpoint, row in lifecycle_rows if row.get("lifecycleStatus") == "OUT_OF_SUPPORT"
        ],
        "nearingEndOfSupportCount": sum(
            1 for row in rows
            if row.get("lifecycleStatus") == "NEARING_END_OF_SUPPORT"
        ),
        "notEvaluatedCount": sum(
            1 for row in rows
            if row.get("cveEvaluationStatus") == "NOT_EVALUATED"
        ),
    }


def _vulnerability_exposure(
    endpoints: list[dict[str, Any]],
) -> list[dict[str, Any]]:
    """Group version-specific CVE exposure by software and installed version."""

    grouped: dict[tuple[str, str, str], dict[str, Any]] = {}
    for relationship in _cve_relationships(endpoints):
        key = (relationship["normalizedVendor"].casefold(), relationship["normalizedProduct"].casefold(),
               relationship["installedVersion"])
        row = grouped.setdefault(
            key,
            {
                "software": relationship["software"],
                "installedVersion": relationship["installedVersion"],
                "endpoints": set(),
                "endpointLinks": {},
                "cves": {},
                "confirmed": set(),
                "possible": set(),
                "highestCvss": None,
                "highestSeverity": "UNKNOWN",
                "knownExploited": set(),
                "confirmedKnownExploited": set(),
                "reviewRelationships": 0,
                "softwareAnchors": set(),
            },
        )
        row["endpoints"].add(relationship["endpoint"])
        row["endpointLinks"][relationship["endpoint"]] = relationship[
            "endpointAnchor"
        ]
        row["softwareAnchors"].add(relationship["softwareAnchor"])
        cve_id = relationship["cveId"]
        previous = row["cves"].get(cve_id)
        if previous is None or relationship["applicability"] == "CONFIRMED":
            row["cves"][cve_id] = {**relationship, "installations": previous["installations"] if previous else []}
        row["cves"][cve_id]["installations"].append(relationship)
        if relationship["applicability"] == "CONFIRMED":
            row["confirmed"].add(cve_id)
            row["possible"].discard(cve_id)
        elif cve_id not in row["confirmed"]:
            row["possible"].add(cve_id)
        row["reviewRelationships"] += relationship["applicability"] == "POSSIBLE"
        score = relationship.get("cvss")
        if score is not None:
            row["highestCvss"] = max(float(score), row["highestCvss"] or 0.0)
        if SEVERITY_ORDER.get(relationship["severity"], 9) < SEVERITY_ORDER.get(row["highestSeverity"], 9):
            row["highestSeverity"] = relationship["severity"]
        if relationship["knownExploited"]:
            row["knownExploited"].add(cve_id)
            if relationship["applicability"] == "CONFIRMED":
                row["confirmedKnownExploited"].add(cve_id)
    result = []
    for key, row in grouped.items():
        result.append(
            {
                "identityKey": key,
                "software": row["software"],
                "installedVersion": row["installedVersion"],
                "endpoints": sorted(row["endpoints"]),
                "endpointLinks": [
                    {"name": name, "anchor": row["endpointLinks"][name]}
                    for name in sorted(row["endpoints"])
                ],
                "detected": len(row["confirmed"] | row["possible"]),
                "confirmed": len(row["confirmed"]),
                "possible": len(row["possible"]),
                "highestCvss": row["highestCvss"],
                "highestSeverity": row["highestSeverity"],
                "knownExploited": len(row["knownExploited"]),
                "confirmedKnownExploited": len(row["confirmedKnownExploited"]),
                "reviewRelationships": row["reviewRelationships"],
                "cves": sorted(row["cves"].values(), key=_cve_security_order),
                "detailAnchor": sorted(row["softwareAnchors"])[0],
            }
        )
    return sorted(
        result,
        key=lambda item: (
            -int(bool(item["confirmedKnownExploited"])),
            -int(bool(item["confirmed"])),
            -(item["highestCvss"] or 0),
            item["software"],
            item["installedVersion"],
        ),
    )


def _software_security_overview(endpoints, exposure, plan, findings):
    """Present inventory and version-specific CVE evidence through one software table."""
    affected = {tuple(row["identityKey"]): row for row in exposure}
    anchors = {(row["normalizedVendor"].casefold(), row["normalizedProduct"].casefold(), row["installedVersion"]): row["anchorId"]
               for row in findings if row.get("kind") == "SOFTWARE_CVE"}
    actions = defaultdict(list)
    cve_actions = defaultdict(list)
    for action in plan:
        for link in action.get("softwareLinks", []):
            actions[link["anchor"]].append(action)
        for target in action.get("installationCves", []):
            for cve_id in target["cveIds"]:
                cve_actions[target["anchor"], cve_id].append(
                    {"anchor": action["anchorId"], "priority": action["priority"]}
                )
    grouped = {}
    for endpoint in endpoints:
        for software in endpoint.get("softwareResults", []):
            version = _customer_version(software)
            vendor = str(software.get("normalizedVendor") or software.get("publisher") or "Unknown")
            product = str(software.get("normalizedProduct") or software.get("displayName") or "Unknown")
            identity = (vendor.casefold(), product.casefold(), version)
            details = affected.get(identity, {})
            row = grouped.setdefault(identity, {
                "software": _product_label(software), "version": version, "vendor": vendor,
                "installations": {}, "endpoints": {}, "lifecycle": set(), "coverage": set(), "actions": {},
                "cves": details.get("cves", []), "detected": details.get("detected", 0),
                "highestCvss": details.get("highestCvss"), "highestSeverity": details.get("highestSeverity", "UNKNOWN"),
                "knownExploited": details.get("knownExploited", 0), "confirmed": details.get("confirmed", 0),
                "possible": details.get("possible", 0),
                "review": details.get("reviewRelationships", 0), "affectedEndpointLinks": details.get("endpointLinks", []),
                "remote": "remote" in product.casefold() or product.casefold() in {"anydesk", "teamviewer", "screenconnect"},
                "anchorId": "software-security-" + sha256_value(identity).split(":", 1)[1][:16],
                "findingAnchor": anchors.get(identity),
            })
            state = software.get("lifecycleStatus") or "NOT_EVALUATED"
            coverage = software.get("cvePipeline", {}).get("terminalStatus") or "NOT_EVALUATED"
            anchor = software["anchorId"]
            row["lifecycle"].add(state)
            row["coverage"].add(coverage)
            row["endpoints"][endpoint["displayName"]] = endpoint["anchorId"]
            row["installations"][anchor] = {"endpoint": endpoint["displayName"], "anchor": anchor,
                "architecture": software.get("architecture"), "scope": software.get("scope"),
                "lifecycle": state, "coverage": coverage,
                "confirmed": any(detail.get("matchStatus") in {"AFFECTED", "CONFIRMED"}
                                 and detail.get("sourceResolution", {}).get("status") != "SOURCE_CONFLICT"
                                 for detail in software.get("cveDetails", [])),
                "evaluatedZero": has_zero_evidence(software),
                "releaseCoverage": software.get("cvePipeline", {}).get("discoveryTrace", {}).get("releaseCoverage"),
            }
            for action in actions[anchor]:
                row["actions"][action["anchorId"]] = action

    rows = []
    versions_by_family = Counter(key[:2] for key in grouped)
    labels = {"OUT_OF_SUPPORT": "Outside vendor support", "NEARING_END_OF_SUPPORT": "Support ends soon", "SUPPORTED": "Supported"}
    for identity, row in grouped.items():
        row["different"] = len(row["endpoints"]) != len(endpoints) or versions_by_family[identity[:2]] > 1
        row["unsupported"] = "OUT_OF_SUPPORT" in row["lifecycle"]
        row["lifecycle"] = sorted({labels.get(state, "Lifecycle not evaluated") for state in row["lifecycle"]})
        row["cveStatus"] = None
        if row["confirmed"]:
            row["cveStatus"] = f"{row['confirmed']} confirmed"
        elif not row["possible"] and row["coverage"] == {"COMPLETED"} and all(
            item["evaluatedZero"] for item in row["installations"].values()
        ):
            row["cveStatus"] = "No known vulnerabilities found"
        row["coverage"] = sorted(row["coverage"])
        row["installations"] = sorted(row["installations"].values(), key=lambda item: (item["endpoint"], item["anchor"]))
        row["actions"] = [{"anchor": action["anchorId"], "label": {"CVE_UPDATE": "Update or mitigate",
                           "LIFECYCLE": "Replace or upgrade", "CVE_REVIEW": "CSA review"}.get(action["kind"], "Review finding")}
                          for action in row["actions"].values()]
        for cve in row["cves"]:
            for installation in cve["installations"]:
                installation["verifiedFix"] = (
                    _installation_fix([installation]) if installation["applicability"] == "CONFIRMED" else None
                )
                installation["actionLinks"] = cve_actions[installation["softwareAnchor"], installation["cveId"]]
            cve["references"] = sorted({url for installation in cve["installations"] for url in installation["vendorAdvisoryUrls"]})
            cve["hasNvdEvidence"] = any(not installation["discoveryEvidence"] or any(
                source.get("provider") == "NVD" for source in installation["discoveryEvidence"]
            ) for installation in cve["installations"])
        rows.append(row)
    return sorted(rows, key=lambda row: (not row["detected"], not row["unsupported"], row["software"].casefold(), row["version"]))


def _cve_security_order(cve: dict[str, Any]) -> tuple:
    confirmed = cve.get("applicability") == "CONFIRMED"
    priority = cve.get("priority")
    if isinstance(priority, dict):
        priority = priority.get("level")
    return (
        SEVERITY_ORDER.get(str(cve.get("severity", "UNKNOWN")).upper(), 5),
        -int(confirmed and bool(cve.get("knownExploited"))), -int(confirmed),
        {"P1": 1, "P2": 2, "P3": 3, "P4": 4}.get(str(priority).split("_", 1)[0], 5),
        -float(cve.get("cvss") or 0), str(cve.get("cveId", "")),
    )


def _software_cve_status(row: dict[str, Any]) -> str:
    """Keep positive findings and incomplete fleet evaluation visible together."""

    states = row["cveEvaluationStates"]
    partial = "PARTIAL" in states or (
        "COMPLETED" in states and "NOT_EVALUATED" in states
    )
    if row["confirmedCves"] or row["possibleCves"]:
        label = (
            f"{row['confirmedCves']} confirmed"
            if row["confirmedCves"]
            else f"{row['possibleCves']} possible"
        )
        return f"{label} · Partially evaluated" if partial else label
    if partial:
        return "Partially evaluated"
    if states == {"COMPLETED"}:
        return "No known vulnerabilities found"
    return "Not evaluated"


def _software_matrix(endpoints: list[dict[str, Any]]) -> dict[str, Any]:
    """Build a compact software-by-endpoint matrix for offline comparison."""

    grouped: dict[tuple[str, str], dict[str, Any]] = {}
    endpoint_names = [item["displayName"] for item in endpoints]
    for endpoint in endpoints:
        for software in endpoint.get("softwareResults", []):
            name = str(
                software.get("normalizedProduct")
                or software.get("displayName")
                or "Unknown"
            )
            row = grouped.setdefault(
                canonical_family(str(software.get("normalizedVendor") or software.get("publisher") or ""), name),
                {
                    "software": name,
                    "versions": {},
                    "risk": set(),
                    "installedOn": set(),
                    "endpointLinks": {},
                    "confirmedCves": 0,
                    "possibleCves": 0,
                    "highestCvss": None,
                    "lifecycleStatuses": set(),
                    "cveEvaluationStates": set(),
                    "reviewIds": set(),
                    "productDiscovery": False,
                    "remoteAccess": "remote" in name.casefold()
                    or name.casefold() in {"anydesk", "teamviewer", "screenconnect"},
                },
            )
            row["versions"].setdefault(endpoint["displayName"], set()).add(_customer_version(software))
            row["installedOn"].add(endpoint["displayName"])
            row["endpointLinks"][endpoint["displayName"]] = endpoint.get(
                "anchorId", f"endpoint-{_slug(endpoint['displayName'])}"
            )
            row["confirmedCves"] += int(
                software.get("confirmedCves", 0) or 0
            )
            row["possibleCves"] += int(
                software.get("possibleCves", 0) or 0
            )
            score = software.get("highestCvss")
            if score is not None:
                row["highestCvss"] = max(
                    float(score), row["highestCvss"] or 0.0
                )
            row["lifecycleStatuses"].add(
                str(software.get("lifecycleStatus") or "NOT_EVALUATED")
            )
            if int(software.get("confirmedCves", 0) or 0):
                row["risk"].add("CVE")
            elif int(software.get("possibleCves", 0) or 0):
                row["risk"].add("Possible CVE")
            if software.get("lifecycleStatus") == "OUT_OF_SUPPORT":
                row["risk"].add("End of support")
            elif software.get("lifecycleStatus") in {
                "NOT_EVALUATED",
                "UNKNOWN_VERSION",
            }:
                row["risk"].add("Lifecycle not evaluated")
            pipeline = software.get("cvePipeline", {})
            row["productDiscovery"] |= bool(pipeline.get("discoveryTrace", {}).get("productDiscovery"))
            row["reviewIds"].update(
                item["cveId"] for item in software.get("cveDetails", [])
                if item.get("cveId") and item.get("matchStatus") in {"AFFECTED", "CONFIRMED", "POSSIBLY_AFFECTED", "POSSIBLE", "REVIEW_REQUIRED"}
            )
            mapping_status = str(
                pipeline.get("productMappingStatus", "NOT_RUN")
            )
            # Evaluation belongs to this product instance. Risk labels and the
            # assessment-wide status cannot establish successful evaluation.
            evaluation_state = pipeline.get("terminalStatus", "NOT_EVALUATED")
            if evaluation_state not in {"COMPLETED", "PARTIAL"}:
                evaluation_state = "NOT_EVALUATED"
            row["cveEvaluationStates"].add(evaluation_state)
            if (
                int(software.get("normalizationConfidence", 0) or 0) < 95
                and mapping_status != "SUCCESS"
            ) or mapping_status in {
                "NO_RELIABLE_MAPPING",
                "AMBIGUOUS",
                "AMBIGUOUS_MAPPING",
                "FAILED",
            }:
                row["risk"].add("Product not recognized")
            if evaluation_state == "NOT_EVALUATED":
                row["risk"].add("CVE not evaluated")
            elif evaluation_state == "PARTIAL":
                row["risk"].add("CVE partially evaluated")
    rows = [
        {
            "software": row["software"],
            "versions": [", ".join(sorted(row["versions"].get(name, {"-"}))) for name in endpoint_names],
            "versionDisplay": ", ".join(sorted(set().union(*row["versions"].values()))),
            "installedCount": len(row["installedOn"]),
            "endpointLinks": [
                {"name": name, "anchor": row["endpointLinks"][name]}
                for name in sorted(row["installedOn"])
            ],
            "cveStatus": (
                f"{len(row['reviewIds'])} CVEs for review"
                + (" · Assessment incomplete" if row["cveEvaluationStates"] != {"COMPLETED"} else "")
                if row["productDiscovery"] and row["reviewIds"] else _software_cve_status(row)
            ),
            "lifecycleStatus": (
                "Outside vendor support"
                if "OUT_OF_SUPPORT" in row["lifecycleStatuses"]
                else (
                    "Lifecycle not evaluated"
                    if row["lifecycleStatuses"]
                    & {"NOT_EVALUATED", "UNKNOWN_VERSION"}
                    else "Supported"
                )
            ),
            "highestCvss": row["highestCvss"],
            "risk": ", ".join(sorted(row["risk"])) or "None identified",
            "vulnerable": "CVE" in row["risk"] or "Possible CVE" in row["risk"],
            "endOfSupport": "End of support" in row["risk"],
            "remoteAccess": row["remoteAccess"],
            "different": len({frozenset(versions) for versions in row["versions"].values()}) > 1
            or len(row["versions"]) != len(endpoint_names),
        }
        for row in grouped.values()
    ]
    return {
        "endpointNames": endpoint_names,
        "compact": len(endpoint_names) > 12,
        "rows": sorted(rows, key=lambda item: item["software"]),
    }


def _software_intelligence_coverage(
    software_results: list[dict[str, Any]],
) -> dict[str, Any]:
    """Summarize auditable software-intelligence coverage for one endpoint."""

    installation_records = sum(int(item.get("observationCount", 1) or 1) for item in software_results)
    products = _deduplicated_software_instances(software_results)
    discovered = len(products)
    normalized = sum(
        1 for item in products
        if int(item.get("normalizationConfidence", 0) or 0) >= 95
    )
    identified = sum(
        1
        for item in products
        if _software_identified(item)
    )
    eligible = sum(
        1
        for item in products
        if _software_is_cve_eligible(item)
    )
    evaluated = sum(
        1
        for item in products
        if item.get("cvePipeline", {}).get("terminalStatus") == "COMPLETED"
    )
    terminal_counts = Counter(
        str(item.get("cvePipeline", {}).get("terminalStatus", "NOT_EVALUATED"))
        for item in products
    )
    eligible_products = [
        item for item in products if _software_is_cve_eligible(item)
    ]
    eligible_terminal_counts = Counter(
        str(item.get("cvePipeline", {}).get("terminalStatus", "NOT_EVALUATED"))
        for item in eligible_products
    )
    lifecycle_evaluated = sum(
        1
        for item in products
        if item.get("lifecycleStatus") in {
            "SUPPORTED",
            "OUT_OF_SUPPORT",
            "NEARING_END_OF_SUPPORT",
        }
    )
    unknown_or_unmapped = sum(
        1
        for item in products
        if _software_is_unknown_or_unmapped(item)
    )
    confirmed_vulnerable = sum(
        1
        for item in products
        if int(item.get("confirmedCves", 0) or 0) > 0
        or item.get("cveEvaluationStatus") == "CONFIRMED"
    )
    confirmed_cves = {
        str(cve.get("cveId"))
        for item in products
        for cve in item.get("cveDetails", [])
        if str(cve.get("matchStatus")) in {"AFFECTED", "CONFIRMED"}
        and cve.get("cveId")
    }
    return {
        "countingUnit": "endpoint_product_version_instances",
        "softwareRecordsDiscovered": installation_records,
        "productsDiscovered": installation_records,
        "endpointProductInstances": discovered,
        "normalizedConfidently": normalized,
        "identifiedForSecurityAnalysis": identified,
        "cveEligible": eligible,
        "cveEvaluated": evaluated,
        "cveEligiblePartial": eligible_terminal_counts.get("PARTIAL", 0),
        "cveEligibleNotEvaluated": eligible_terminal_counts.get(
            "NOT_EVALUATED", 0
        ),
        "cveEligibleFailed": eligible_terminal_counts.get("FAILED", 0),
        "nonEligibleOrUnsupported": discovered - eligible,
        "allSoftwareNotCompleted": discovered - terminal_counts.get(
            "COMPLETED", 0
        ),
        "lifecycleEvaluated": lifecycle_evaluated,
        "unknownOrUnmapped": unknown_or_unmapped,
        "notEvaluated": max(0, eligible - evaluated),
        "notFullyEvaluated": max(0, discovered - evaluated),
        "confirmedVulnerableProductInstances": confirmed_vulnerable,
        "confirmedCves": len(confirmed_cves),
        "identificationCoveragePercent": (
            round((identified / discovered) * 100, 1)
            if discovered else 100.0
        ),
        "eligibleCveCoveragePercent": (
            round((evaluated / eligible) * 100, 1)
            if eligible else 0.0
        ),
        "coveragePercent": (
            round((evaluated / discovered) * 100, 1)
            if discovered else 0.0
        ),
    }


def _aggregate_software_intelligence(
    endpoints: list[dict[str, Any]],
) -> dict[str, Any]:
    """Aggregate instance and fleet-unique software coverage separately."""

    rows = [
        _software_intelligence_coverage(list(endpoint["softwareResults"]))
        if "softwareResults" in endpoint else endpoint.get("softwareIntelligence", {})
        for endpoint in endpoints
    ]
    aggregate = {
        key: sum(int(row.get(key, 0) or 0) for row in rows)
        for key in (
            "softwareRecordsDiscovered",
            "productsDiscovered",
            "endpointProductInstances",
            "normalizedConfidently",
            "identifiedForSecurityAnalysis",
            "cveEligible",
            "cveEvaluated",
            "lifecycleEvaluated",
            "unknownOrUnmapped",
            "notEvaluated",
            "notFullyEvaluated",
            "confirmedVulnerableProductInstances",
            "cveEligiblePartial",
            "cveEligibleNotEvaluated",
            "cveEligibleFailed",
            "nonEligibleOrUnsupported",
            "allSoftwareNotCompleted",
        )
    }
    fleet_installations = [
        software
        for endpoint in endpoints
        for software in endpoint.get("softwareResults", [])
    ]
    fleet_products = _deduplicated_software_instances(fleet_installations, product_versions=True)
    aggregate.update(
        {
            "countingUnit": "endpoint_product_version_instances",
            "uniqueProductVersions": len(fleet_products),
            "uniqueReliablyIdentified": sum(
                1
                for item in fleet_products
                if _software_identified(item)
            ),
            "uniqueCveEligible": sum(
                1 for item in fleet_products
                if _software_is_cve_eligible(item)
            ),
            "uniqueCveEvaluated": sum(
                1
                for item in fleet_products
                if item.get("cvePipeline", {}).get("terminalStatus")
                == "COMPLETED"
            ),
            "confirmedVulnerableProducts": len({
                _software_identity_key(item)
                for item in fleet_installations
                if int(item.get("confirmedCves", 0) or 0) > 0
                or item.get("cveEvaluationStatus") == "CONFIRMED"
            }),
            "confirmedCves": len(
                {
                    str(cve.get("cveId"))
                    for item in fleet_installations
                    for cve in item.get("cveDetails", [])
                    if str(cve.get("matchStatus"))
                    in {"AFFECTED", "CONFIRMED"}
                    and cve.get("cveId")
                }
            ),
            "terminalReasonWorklist": _terminal_reason_worklist(endpoints),
        }
    )
    discovered = aggregate["endpointProductInstances"]
    eligible = aggregate["cveEligible"]
    aggregate["identificationCoveragePercent"] = (
        round((aggregate["identifiedForSecurityAnalysis"] / discovered) * 100, 1)
        if discovered else 100.0
    )
    aggregate["eligibleCveCoveragePercent"] = (
        round((aggregate["cveEvaluated"] / eligible) * 100, 1)
        if eligible else 0.0
    )
    aggregate["coveragePercent"] = (
        round((aggregate["cveEvaluated"] / discovered) * 100, 1)
        if discovered else 0.0
    )
    return aggregate


def _deduplicated_software_instances(
    software_results: list[dict[str, Any]],
    *,
    product_versions: bool = False,
) -> list[dict[str, Any]]:
    """Select one row per installation or per fleet product/version."""

    selected: dict[str | tuple[str, str, str, str], dict[str, Any]] = {}
    for index, item in enumerate(software_results):
        key = (None if product_versions else item.get("installationKey")) or _software_identity_key(item)
        if not any(key):
            key = ("", f"unidentified-record-{index}", "", "")
        current = selected.get(key)
        if current is None or _software_result_rank(item) > _software_result_rank(
            current
        ):
            selected[key] = item
    return list(selected.values())


def _software_identity_key(item: dict[str, Any]) -> tuple[str, str, str, str]:
    """Return one stable vendor/product/version/architecture identity."""

    return tuple(
        str(value or "").strip().casefold()
        for value in (
            item.get("normalizedVendor") or item.get("publisher"),
            item.get("normalizedProduct") or item.get("displayName"),
            item.get("normalizedVersion") or item.get("displayVersion"),
            item.get("architecture"),
        )
    )


def _software_result_rank(item: dict[str, Any]) -> tuple[int, int, int]:
    """Prefer the most complete duplicate result deterministically."""

    terminal_order = {
        "COMPLETED": 5,
        "PARTIAL": 4,
        "FAILED": 3,
        "NOT_EVALUATED": 2,
        "NOT_ELIGIBLE": 1,
        "NOT_RUN": 0,
    }
    terminal = str(
        item.get("cvePipeline", {}).get("terminalStatus", "NOT_RUN")
    )
    return (
        terminal_order.get(terminal, 0),
        int(item.get("normalizationConfidence", 0) or 0),
        int(item.get("confirmedCves", 0) or 0),
    )


def _software_is_unknown_or_unmapped(item: dict[str, Any]) -> bool:
    """Return whether security-analysis identity is still unconfirmed."""

    return not _software_identified(item)


def _software_identified(item: dict[str, Any]) -> bool:
    """Count security identity only after a reliable product mapping."""

    pipeline = item.get("cvePipeline", {})
    return bool(
        pipeline.get("productMappingStatus") == "SUCCESS"
        or pipeline.get("terminalStatus") == "COMPLETED"
    )


def _terminal_reason_worklist(
    endpoints: list[dict[str, Any]],
) -> list[dict[str, Any]]:
    """Deduplicate incomplete product identities into an analyst worklist."""

    grouped: dict[tuple[str, str], dict[str, Any]] = {}
    for endpoint in endpoints:
        for software in endpoint.get("softwareResults", []):
            pipeline = software.get("cvePipeline", {})
            if pipeline.get("terminalStatus") == "COMPLETED":
                continue
            reason = str(
                pipeline.get("terminalReasonCode")
                or "NO_AUTHORITATIVE_MAPPING"
            )
            identity = "|".join(_software_identity_key(software))
            key = (reason, identity)
            row = grouped.setdefault(
                key,
                {
                    "reasonCode": reason,
                    "product": str(
                        software.get("normalizedProduct")
                        or software.get("displayName")
                        or "Unknown"
                    ),
                    "version": str(
                        software.get("normalizedVersion")
                        or software.get("displayVersion")
                        or "Unknown"
                    ),
                    "retryable": False,
                    "endpointCount": 0,
                },
            )
            row["retryable"] = row["retryable"] or bool(
                pipeline.get("retryable", False)
            )
            row["endpointCount"] += 1
    return sorted(
        grouped.values(),
        key=lambda item: (
            item["reasonCode"], item["product"], item["version"]
        ),
    )


def _product_label(item: dict[str, Any]) -> str:
    """Avoid rendering an installed version twice in the software table."""

    name = str(item.get("displayName") or "Unknown")
    version = _customer_version(item)
    if version == "Unverified":
        version = str(item.get("displayVersion") or "")
    return _name_without_version(name, version)


def _customer_version(software):
    trace = (software.get("normalizationTrace") or {}).get("version") or {}
    if "interpretedVersion" in trace:
        return str(trace["interpretedVersion"] or "Unverified")
    return str(software.get("displayVersion") or "Unknown")


def _name_without_version(name: str, version: str) -> str:
    """Remove a collector-embedded installed version from a display label."""

    version = version.strip()
    if not version or version.casefold() == "unknown":
        return name.strip()
    # Product display versions may differ from Windows MSI build versions
    # (Python 3.12.4 versus 3.12.4150.0). Only strip dotted version tokens,
    # preserving release generations such as Office 2019 and VC++ 2012.
    pattern = re.compile(
        r"\s+(?:version\s+|release\s+)?\d+(?:\.\d+)+(?:[-\w.]*)"
        r"(?=\s*(?:(?:\([^)]*(?:x64|x86|64-bit|32-bit)[^)]*\))|x64|x86)?\s*$)",
        re.IGNORECASE,
    )
    cleaned = pattern.sub("", name, count=1).strip()
    return cleaned or name.strip()


def _software_is_cve_eligible(item: dict[str, Any]) -> bool:
    """Infer eligibility even when CVE analysis has not been started."""

    pipeline_status = str(
        item.get("cvePipeline", {}).get("eligibilityStatus", "NOT_EVALUATED")
    )
    if pipeline_status == "ELIGIBLE":
        return True
    if pipeline_status == "NOT_ELIGIBLE":
        return False
    has_identity = bool(
        item.get("normalizedProduct") or item.get("displayName")
    )
    has_version = bool(
        item.get("normalizedVersion") or item.get("displayVersion")
    )
    return bool(
        has_identity
        and has_version
        and (
            int(item.get("normalizationConfidence", 0) or 0) >= 80
            or item.get("discoveryEligible") is True
        )
    )


def _priority_actions(
    endpoints: list[dict[str, Any]], findings: list[dict[str, Any]],
    software_actions: list[dict[str, Any]] | None = None,
    *, limit: int | None = 5,
) -> list[dict[str, Any]]:
    """Rank and deduplicate the candidate actions before applying any display limit."""

    candidates: list[tuple[str, dict[str, Any]]] = []
    for row in software_actions or []:
        candidates.append((row["action"], row))
    for finding in findings if software_actions is None else []:
        if finding.get("kind") != "SOFTWARE_CVE":
            continue
        known_exploited = bool(finding.get("knownExploitedCveIds"))
        action = _action(
            finding["recommendation"],
            (
                f"{finding['cveCount']} confirmed CVE(s) affect "
                f"{finding['software']} {finding['installedVersion']}"
                + (
                    ". At least one is in CISA KEV."
                    if known_exploited else "."
                )
            ),
            finding["endpointReferences"],
            finding["severity"].title(),
            "Medium",
            finding.get("cveIds", ["Software vulnerability"]),
            finding["verification"],
        )
        _set_action_priority(action, finding["severity"], kev=known_exploited)
        candidates.append((str(finding.get("findingKey", finding["title"])), action))
    unsupported = [item["displayName"] for item in endpoints if item.get("unsupportedSoftwareCount", 0)]
    if unsupported and software_actions is None:
        action = _action("Upgrade or remove unsupported software", "Vendor support has ended for installed software.", unsupported, "High", "Medium", ["LIFECYCLE"], "Verify the replacement release is supported by the vendor.")
        _set_action_priority(action, "HIGH", unsupported=True)
        candidates.append(("unsupported", action))
    for finding in findings:
        if finding["ruleId"] == "BIT-001" and finding["severity"] in {"CRITICAL", "HIGH"}:
            for state, action in (
                ("DISABLED_FULLY_DECRYPTED", "Enable BitLocker protection"),
                ("PROTECTION_OFF_ENCRYPTED", "Investigate suspension and resume BitLocker protection"),
            ):
                affected = [item["displayName"] for item in endpoints if item.get("bitLocker", {}).get("state") == state]
                if affected:
                    row = _action(action, finding["title"], affected, finding["severity"].title(), "Medium", ["BIT-001"], "Confirm protection is on and encryption is complete.")
                    _set_action_priority(row, finding["severity"])
                    candidates.append(("bitlocker-" + state, row))
        if software_actions is None and finding["ruleId"].startswith("DEF-") and finding["severity"] in {"CRITICAL", "HIGH", "MEDIUM"}:
            affected = [row["endpoint"] for row in finding["observations"]
                        if row.get("status") in {"FAIL", "WARN", "WARNING"}]
            if affected:
                row = _action("Harden Microsoft Defender configuration", finding["title"], affected, finding["severity"].title(), "Low", [finding["ruleId"]], _verification_for_finding(finding))
                _set_action_priority(row, finding["severity"])
                candidates.append(("defender", row))
    deduped = {}
    for key, action in sorted(candidates, key=lambda item: _action_order(item[1])):
        deduped.setdefault(key, action)
    return list(deduped.values())[:limit]


def _action_order(row):
    return (row.get("priority", "P3"), not row.get("knownExploited", False),
            SEVERITY_ORDER.get(row["riskReduction"].upper(), 9),
            row["action"].casefold(), tuple(row["relatedFindings"]))


def _set_action_priority(row, severity, *, kev=False, review=False, unsupported=False):
    severity = str(severity).upper()
    if kev:
        rank, basis = 1, kev_priority_basis(review)
    elif severity == "CRITICAL":
        rank, basis = 1, "Potential critical severity" if review else "Critical severity"
    elif severity == "HIGH":
        rank, basis = 2, "Potential high severity" if review else "High severity"
    elif unsupported:
        rank, basis = 2, "Vendor support has ended"
    else:
        rank = 3
        basis = "Verify applicability and severity" if review else "Severity " + severity.lower()
    key = (rank, 0 if kev else 1, SEVERITY_ORDER.get(severity, 9), basis)
    current = row.get("_priorityKey")
    if current is None or key < current:
        row.update(priority=f"P{rank}", priorityBasis=basis, knownExploited=kev, _priorityKey=key)
    if SEVERITY_ORDER.get(severity, 9) < SEVERITY_ORDER.get(row["riskReduction"].upper(), 9):
        row["riskReduction"] = severity.title()


def _remediation_plan(
    priority_actions: list[dict[str, Any]],
    findings: list[dict[str, Any]],
    software_actions: list[dict[str, Any]] | None = None,
) -> list[dict[str, Any]]:
    """Build an action-centric, deduplicated remediation plan."""

    grouped: dict[str, dict[str, Any]] = {}
    for action in priority_actions:
        if software_actions is None or not action.get("kind"):
            grouped[action["action"].casefold()] = dict(action)
    for finding in findings:
        if software_actions is not None and finding.get("kind") == "SOFTWARE_CVE":
            continue
        if is_internal_summary_control(str(finding.get("ruleId", ""))) and finding.get("kind") != "SOFTWARE_CVE":
            continue
        if software_actions is not None and finding["ruleId"] == "BIT-001":
            specific = {endpoint for action in priority_actions if "BIT-001" in action["relatedFindings"]
                        for endpoint in action["affectedEndpoints"]}
            if specific >= set(finding["endpointReferences"]):
                continue
        recommendation = str(finding.get("recommendation", "")).strip()
        if not recommendation or recommendation == "Unknown":
            continue
        key = recommendation.casefold()
        row = grouped.setdefault(
            key,
            {
                "action": recommendation,
                "reason": finding["title"],
                "affectedEndpoints": [],
                "riskReduction": finding["severity"].title(),
                "estimatedEffort": "Review required",
                "relatedFindings": [],
                "findingLinks": [],
                "verificationGuidance": _verification_for_finding(finding),
            },
        )
        row["affectedEndpoints"] = sorted(
            set(row["affectedEndpoints"]) | set(finding["endpointReferences"])
        )
        row["relatedFindings"] = sorted(
            set(row["relatedFindings"]) | set(
                finding.get("cveIds", ["Software vulnerability"])
                if finding.get("kind") == "SOFTWARE_CVE" else [finding["ruleId"]]
            )
        )
        _set_action_priority(row, finding["severity"], kev=bool(finding.get("knownExploitedCveIds")))
        if finding.get("anchorId"):
            row.setdefault("findingLinks", []).append({"anchor": "finding-details-" + finding["anchorId"], "label": finding["ruleId"]})
    return [{key: value for key, value in row.items() if key != "_priorityKey"}
            for row in sorted([*grouped.values(), *(software_actions or [])], key=_action_order)]


def _runtime_fixes(relation):
    """Keep only published patches for this supported Windows runtime and architecture."""
    installed = stable_parts(relation["evaluatedVersion"])
    family = relation.get("runtimeFamily")
    if (not family or not installed or relation["reviewState"] != "AFFECTED"
            or relation.get("lifecycleStatus") not in {"SUPPORTED", "NEARING_END_OF_SUPPORT"}):
        return set()
    proven = {entry["fixedVersion"] for entry in relation.get("discoveryEvidence", [])
              if entry.get("fixedVersion") and entry.get("provider") in {"MSRC", "OSV", "GITHUB_ADVISORY"}
              and _supports_fix(relation, entry, entry["fixedVersion"])}
    return {
        version for version in relation["fixedVersions"]
        if version in proven and (parts := stable_parts(version))
        and parts[:2] == installed[:2] and parts > installed
        and is_published_windows_runtime(family, version, relation.get("architecture"))
    }


def _installation_fix(relationships):
    """Recommend one release only when it addresses every confirmed CVE on this installation."""
    first = relationships[0]
    if first.get("lifecycleStatus") == "OUT_OF_SUPPORT":
        return None
    if _is_node(first):
        if first.get("lifecycleStatus") not in {"SUPPORTED", "NEARING_END_OF_SUPPORT"}:
            return None
        return node_fixed_release(relationships)
    if first.get("runtimeFamily"):
        patches = [_runtime_fixes(row) for row in relationships]
        if all(patches):
            return max(set.union(*patches), key=stable_parts)
        return None
    common = set.intersection(*(set(row["fixedVersions"]) for row in relationships))
    if len(common) != 1:
        return None
    candidate, = common
    installed = first["evaluatedVersion"]
    if compare_applicability_versions(installed, candidate).order != -1:
        return None
    for row in relationships:
        evidence = row.get("discoveryEvidence", [])
        if evidence and not any(_supports_fix(row, source, candidate) for source in evidence):
            return None
    return candidate


def _supports_fix(relation, source, candidate):
    """Respect the branch and architecture of the advisory that supplied the fix."""
    if (source.get("fixedVersion") != candidate or source.get("state") != "AFFECTED"
            or source.get("stale")):
        return False
    for scope in source.get("ranges") or [{}]:
        if not isinstance(scope, dict) or scope.get("fixed") not in (None, candidate):
            continue
        if scope.get("architecture") and scope["architecture"] != relation.get("architecture"):
            continue
        branch = scope.get("branch")
        if not branch or (relation["evaluatedVersion"].startswith(branch + ".")
                          and candidate.startswith(branch + ".")):
            return True
    return False


def _installation_guidance(relationships):
    first = relationships[0]
    version = _installation_fix(relationships)
    product = f"{first['software']} {first['installedVersion']}"
    if version:
        recommendation = f"Update {product} to vendor-listed fixed version {version}."
    else:
        recommendation = (
            f"Check vendor guidance for {product}. Select a supported release or mitigation "
            "that addresses all listed CVEs for this installation."
        )
    return {
        "anchor": first["softwareAnchor"], "architecture": first.get("architecture"),
        "cveIds": sorted(row["cveId"] for row in relationships),
        "fixedVersion": version, "recommendation": recommendation,
        "vendorAdvisoryUrls": sorted({url for row in relationships for url in row["vendorAdvisoryUrls"]}),
    }


def _update_paths(relationships):
    """Use the same evidence for the plan and findings, including partial fixes."""
    installations = defaultdict(list)
    for relation in relationships:
        if relation["reviewState"] == "AFFECTED":
            installations[relation["softwareAnchor"]].append(relation)
    updates = {}
    for anchor, rows in installations.items():
        common = _installation_fix(rows)
        if not common and rows[0].get("runtimeFamily"):
            # A published runtime patch can cover a subset of the CVEs. Keep
            # unverified CVEs in their own vendor-guidance action.
            rows = [row for row in rows if _runtime_fixes(row)]
            if not rows:
                continue
            common = _installation_fix(rows)
        for row in rows:
            updates[anchor, row["cveId"]] = common or _installation_fix([row])
    return updates


def _software_remediation(endpoints, relationships):
    """Keep distinct update paths, review actions and support migrations."""
    grouped = {}
    updates = _update_paths(relationships)

    def add(key, row, endpoint, anchor, label, identifiers, sources=()):
        group = grouped.setdefault(key, {
            **row, "affectedEndpoints": set(), "relatedFindings": set(),
            "softwareLinks": {}, "sources": set(), "installationCves": {}, "estimatedEffort": "Review required",
        })
        group["affectedEndpoints"].add(endpoint)
        group["relatedFindings"].update(identifiers)
        links = group["softwareLinks"].setdefault(anchor, {"anchor": anchor, "label": label, "sources": set()})
        links["sources"].update(link for raw in sources if (link := safe_https(raw)))
        group["sources"].update(links["sources"])
        if identifiers:
            group["installationCves"].setdefault(anchor, set()).update(identifiers)
        return group

    for relation in relationships:
        vendor, product = relation["normalizedVendor"], relation["normalizedProduct"]
        name, version = relation["software"], relation["evaluatedVersion"]
        review = relation["reviewState"] == "REVIEW_REQUIRED"
        unsupported = relation.get("lifecycleStatus") == "OUT_OF_SUPPORT"
        architecture = relation.get("architecture")
        update = None if review else updates.get((relation["softwareAnchor"], relation["cveId"]))
        key_path = (update,) if update else (version,)
        if not review and not update and relation["fixedVersions"]:
            # Different vendor update paths retain their own CVE and advisory
            # scope even when a release cannot be recommended to the customer.
            key_path = tuple(sorted(set(relation["fixedVersions"])))
        if not review and not update and _is_node(relation):
            key_path = (version, relation["cveId"])
        key = (vendor.casefold(), product.casefold(), architecture, "review" if review else "update", key_path)
        if review:
            action = f"CHECK CVE applicability for {name} {version} against the listed vendor conditions."
            reason = ("Source conflict: compare the opposing applicability evidence for this installation."
                      if relation.get("sourceResolution", {}).get("status") == "SOURCE_CONFLICT"
                      else "The installed software requires an applicability review.")
            if relation.get("sourceResolution", {}).get("status") == "SOURCE_CONFLICT":
                key = (*key, "SOURCE_CONFLICT")
        elif update:
            action = f"UPDATE {name} to the vendor-listed fixed version {update} or apply the vendor mitigation."
            reason = "The affected installations share a documented vendor update path."
        else:
            action = f"CHECK vendor guidance and UPDATE affected {name} {version} installations to a supported fixed release or apply a mitigation."
            reason = "Vulnerability applicability is established for the affected installations."
        if unsupported and not review:
            key = (vendor.casefold(), product.casefold(), architecture, "vendor support", (version,))
            action = f"REPLACE or UPGRADE unsupported {name} {version}. Verify application dependencies and select a supported release that addresses the listed CVEs."
            reason = "Vendor support has ended and these installations have affected CVEs."
        group = add(key, {
            "action": action, "reason": reason, "riskReduction": "Review" if review else "Unknown",
            "kind": "CVE_REVIEW" if review else "LIFECYCLE" if unsupported else "CVE_UPDATE",
            "verificationGuidance": (
                "Check the installed version and prerequisites against the advisory before choosing a remediation."
                if review else "Recollect the installed version or mitigation evidence and rerun CVE analysis."
            ),
        }, relation["endpoint"], relation["softwareAnchor"], f"{name} {version}",
            [relation["cveId"]], relation["vendorAdvisoryUrls"])
        if record := safe_https(relation["recordUrl"]):
            group["sources"].add(record)
        if not review and not unsupported and group["action"] != action:
            # A common action must also be safe for installations with weaker
            # evidence. The target list retains their individual versions.
            group["action"] = (
                f"CHECK vendor guidance and UPDATE affected {name} installations "
                "to a supported fixed release or apply a mitigation."
            )
            group["reason"] = "The update path needs confirmation for the listed installations."
        _set_action_priority(group, relation["severity"], kev=relation["knownExploited"], review=review,
                             unsupported=unsupported)

    for endpoint in endpoints:
        for row in endpoint.get("softwareResults", []):
            if row.get("lifecycleStatus") != "OUT_OF_SUPPORT" or row.get("componentScope", {}).get("classification") in {
                "PACKAGING_ARTIFACT", "VERIFIED_COVERED_COMPONENT",
            }:
                continue
            name, version = _product_label(row), _customer_version(row)
            key = (*_software_identity_key(row)[:2], row.get("architecture"), "vendor support", (version,))
            item = add(key, {
                "action": f"REPLACE or UPGRADE unsupported {name} {version} to a vendor-supported release. Remove it if unused.",
                "reason": "Vendor support for the installed release has ended.",
                "riskReduction": "Maintenance",
                "kind": "LIFECYCLE",
                "verificationGuidance": "Check application dependencies, confirm the replacement is within vendor support, and recollect the installed version.",
                "priority": "P2", "priorityBasis": "Vendor support has ended",
            }, endpoint["displayName"], row["anchorId"], f"{name} {version}", (),
                [row.get("lifecycleSource"), row.get("lifecycleSupplementalSource")])
            _set_action_priority(item, "UNKNOWN", unsupported=True)
        summary = endpoint.get("cveSummary", {})
        ids = sorted(set(summary.get("summaryOnlyConfirmedCveIds", ())) | set(summary.get("summaryOnlyPossibleCveIds", ())))
        if ids:
            item = add(("legacy", "verify installation attribution"), {
                "action": "REANALYSE legacy CVE findings to identify the installed software and verify applicability.",
                "reason": "The stored CVE summary identifies CVEs without installation-level evidence.",
                "riskReduction": "Review", "priority": "P3", "priorityBasis": "Verify installation attribution",
                "kind": "CVE_REVIEW",
                "verificationGuidance": "Regenerate the assessment and confirm that each legacy CVE has a documented outcome.",
            }, endpoint["displayName"], endpoint["anchorId"], endpoint["displayName"], ids)
            _set_action_priority(item, "UNKNOWN", review=True, kev=bool(set(ids) & set(summary.get("cisaKevCveIds", ()))))

    return [
        {**{key: value for key, value in row.items() if key != "_priorityKey"},
         "anchorId": "action-software-" + sha256_value(key).split(":", 1)[1][:16],
         "affectedEndpoints": sorted(row["affectedEndpoints"]), "relatedFindings": sorted(row["relatedFindings"]),
         "softwareLinks": [
             {**link, "sources": sorted(link["sources"])}
             for link in sorted(row["softwareLinks"].values(), key=lambda link: (link["label"], link["anchor"]))
         ],
         "installationCves": [
             {"anchor": anchor, "label": row["softwareLinks"][anchor]["label"], "cveIds": sorted(ids)}
             for anchor, ids in sorted(row["installationCves"].items())
         ],
         "sources": sorted(row["sources"])}
        for key, row in grouped.items()
    ]


def _is_node(relation):
    return relation["normalizedProduct"].casefold() == "node.js" and relation["normalizedVendor"].casefold() in {
        "node.js", "node.js foundation", "node.js contributors", "openjs foundation",
    }


def _link_endpoint_findings(endpoints, fleet_findings, plan):
    """Project shared findings onto the installations and controls of each device."""
    controls = {item["ruleId"]: item for item in fleet_findings if item.get("kind") != "SOFTWARE_CVE"}
    actions = defaultdict(list)
    for action in plan:
        for target in action.get("installationCves", []):
            actions[target["anchor"]].append((set(target["cveIds"]), action))
    for endpoint in endpoints:
        device_id = endpoint["deviceId"]
        rows = []
        for control in endpoint["securityFindings"]:
            raw = control["finding"]
            group = controls.get(raw["rule_id"])
            if group and device_id in group["deviceIds"]:
                rows.append({
                    "severity": raw["severity"], "anchor": group["anchorId"],
                    "control": control, "actionLinks": group["actionLinks"],
                })
        for group in endpoint["softwareSecurityFindings"]:
            evidence = group["affectedDevices"][device_id]
            links = {}
            for guidance in evidence["guidance"]:
                guidance["actionLinks"] = [
                    {"anchor": action["anchorId"], "priority": action["priority"]}
                    for ids, action in actions[guidance["anchor"]]
                    if ids.intersection(guidance["cveIds"])
                ]
                links.update((link["anchor"], link) for link in guidance["actionLinks"])
            rows.append({
                "severity": evidence["severity"], "anchor": group["anchorId"],
                "software": group["software"], "version": group["installedVersion"],
                "cveIds": evidence["cveIds"], "guidance": evidence["guidance"],
                "recommendation": evidence["guidance"][0]["recommendation"] if len(evidence["guidance"]) == 1
                else group["recommendation"],
                "actionLinks": list(links.values()),
            })
        rows.sort(key=lambda row: (SEVERITY_ORDER.get(row["severity"], 9), row["anchor"]))
        endpoint["deviceFindings"] = rows
        drivers = [row for row in rows if row["severity"] == endpoint["risk"]["rating"]]
        endpoint["riskCause"] = {
            "findingCount": len(drivers),
            "softwareCount": sum("software" in row for row in drivers),
        }


def _finding_observations(
    finding: dict[str, Any], endpoints: list[dict[str, Any]],
) -> list[dict[str, Any]]:
    """Retain each affected endpoint's observed facts beside the action."""
    observations = []
    for endpoint in endpoints:
        if finding.get("kind") == "SOFTWARE_CVE":
            device = finding["affectedDevices"].get(endpoint.get("deviceId") or endpoint["submissionId"])
            if not device:
                continue
            observed_cves = device["cveIds"]
            observations.append({
                "endpoint": endpoint["displayName"],
                "status": "CONFIRMED",
                "guidance": device["guidance"],
                "summary": f"Installed {finding['software']} {finding['installedVersion']} has {len(observed_cves)} confirmed applicable CVEs.",
                "evidence": {"confirmedCveIds": sorted(observed_cves)},
            })
            continue
        if "deviceIds" in finding and endpoint["deviceId"] not in finding["deviceIds"]:
            continue
        if "deviceIds" not in finding and endpoint["displayName"] not in finding["endpointReferences"]:
            continue
        for row in endpoint.get("securityFindings", []):
            control = row.get("finding", {})
            if control.get("rule_id") == finding["ruleId"]:
                observations.append({
                    "endpoint": endpoint["displayName"],
                    "status": control.get("status", "NOT_EVALUATED"),
                    "summary": row.get("client", {}).get("reason") or row.get("knowledge", {}).get("description", ""),
                    "evidence": control.get("evidence", {}),
                })
    return observations


def _verification_for_finding(finding: dict[str, Any]) -> str:
    """Return deterministic post-remediation verification guidance."""

    rule_id = str(finding.get("ruleId", "the control"))
    statuses = {str(row.get("status", "NOT_EVALUATED")).upper() for row in finding.get("observations", [])}
    if finding.get("status"):
        statuses.add(str(finding["status"]).upper())
    incomplete = not statuses or bool(statuses - {"FAIL", "WARN", "WARNING", "CONFIRMED", "AFFECTED", "PASS"})
    if finding.get("kind") == "SOFTWARE_CVE":
        incomplete = False
    if incomplete:
        proven = statuses & {"FAIL", "WARN", "WARNING", "CONFIRMED", "AFFECTED"}
        separate = (" Correct independently confirmed deviations on the endpoints where they were observed; "
                    "verify the effective setting there." if proven else "")
        return (f"For {rule_id}, inspect the recorded evidence source, collection time and limitations. "
            "Resolve missing permissions, inaccessible providers, enforced policy and contradictory observations with the authorized owner. "
            "Recollect the required evidence and reevaluate; retain an unresolved result until sufficient evidence is available." + separate)
    if statuses == {"PASS"}:
        return "Maintain the observed control state and verify current evidence at the next scheduled assessment."
    explicit = str(finding.get("verification", "")).strip()
    if explicit:
        return explicit
    if rule_id == "BIT-001":
        return "Rerun CSA and verify BitLocker protection is enabled on the OS volume."
    if rule_id == "AV-001":
        return "Rerun CSA; confirm the active AV product, protection state and security intelligence are current."
    if rule_id.startswith("DEF-"):
        return "Apply the approved Defender configuration change, independently inspect its effective setting and protection state, then recollect and reevaluate the affected control."
    if rule_id.startswith("FW-"):
        return "Correct the confirmed firewall configuration under the approved policy, independently inspect every applicable profile, then recollect and reevaluate."
    if rule_id == "ACC-011":
        return (
            "Collect again for the identified Collector execution account. Review direct and inherited "
            "group assignments; verify complete token-group evidence confirms non-membership and "
            "ACC-011 reports PASS. Investigate missing or conflicting evidence before closing the action."
        )
    if rule_id == "ACC-006":
        return (
            "Collect the endpoints again and verify PASSWORD_POLICY_MIN_LENGTH "
            "meets the selected policy-profile threshold and ACC-006 reports PASS."
        )
    return f"Apply the recommended configuration correction for {rule_id}, independently verify its effective state and recorded evidence source, then recollect and reevaluate the control."


def _action(
    action: str,
    reason: str,
    endpoints: list[str],
    risk: str,
    effort: str,
    findings: list[str],
    verify: str,
) -> dict[str, Any]:
    return {
        "action": action,
        "reason": reason,
        "affectedEndpoints": sorted(set(endpoints)),
        "riskReduction": risk,
        "estimatedEffort": effort,
        "relatedFindings": sorted(set(findings)),
        "verificationGuidance": verify,
    }


def _main_coverage_limitations(
    endpoints: list[dict[str, Any]],
) -> list[str]:
    """Return concise, deterministic Executive Summary limitations."""

    labels = {
        "COL-BITLOCKER-STATUS-001": (
            "BitLocker state could not be read as a standard user"
        ),
        "COL-AUDIT-POLICY-001": "Audit policy requires elevated access",
    }
    values: list[str] = []
    for endpoint in endpoints:
        for item in endpoint.get("coverageLimitations", []):
            capability = str(item.get("capabilityId", "UNKNOWN"))
            reason = str(item.get("reason", "NOT_COLLECTED"))
            text = labels.get(
                capability,
                f"{capability}: {reason.replace('_', ' ').lower()}",
            )
            if text not in values:
                values.append(text)
    return values[:6]


def _transport_label(value: str) -> str:
    """Return a precise user-facing transport label."""

    labels = {
        "HTTPS": "HTTPS submission",
        "OFFLINE_ENCRYPTED": "Encrypted offline import",
    }
    return labels.get(value, value.replace("_", " ").title())


def _coverage_band(value: float) -> str:
    if value >= 95:
        return "95-100%"
    if value >= 80:
        return "80-94%"
    if value >= 60:
        return "60-79%"
    return "Below 60%"


def _rule_status(findings: list[dict[str, Any]], rule_id: str) -> str:
    for item in findings:
        finding = item.get("finding", {})
        if finding.get("rule_id") == rule_id:
            return str(finding.get("status", "NOT_EVALUATED"))
    return "NOT_EVALUATED"


def _framework_rows(findings: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Build action-oriented traceability rows without claiming compliance."""

    grouped: dict[
        tuple[str, str], dict[str, Any]
    ] = {}
    for finding in findings:
        for framework, controls in finding["frameworkMappings"].items():
            for control in controls:
                for mapping in _framework_mapping_metadata(
                    str(framework), str(control), finding["ruleId"]
                ):
                    key = (mapping["framework"], mapping["controlId"])
                    row = grouped.setdefault(
                        key,
                        {"metadata": mapping, "findings": []},
                    )
                    row["findings"].append(finding)
    rows = []
    for key, grouped_row in sorted(grouped.items()):
        mapped_findings = grouped_row["findings"]
        metadata = grouped_row["metadata"]
        endpoints = sorted(
            {
                endpoint
                for finding in mapped_findings
                for endpoint in finding["endpointReferences"]
            }
        )
        endpoint_links = {
            link["name"]: link["anchor"]
            for finding in mapped_findings
            for link in finding.get("endpointLinks", [])
        }
        rows.append(
            {
                "framework": key[0],
                "anchorId": "framework-" + _slug(key[0] + "-" + key[1]),
                "controlId": key[1],
                "controlTitle": metadata["controlTitle"],
                "controlSourceTitle": metadata["controlSourceTitle"],
                "controlSourceUrl": metadata["controlSourceUrl"],
                "sourceVersion": metadata["sourceVersion"],
                "contentNotice": metadata["contentNotice"],
                "assessmentStatus": "ATTENTION_REQUIRED",
                "findingIds": sorted(
                    {finding["ruleId"] for finding in mapped_findings}
                ),
                "findingLinks": [
                    {
                        "id": finding["ruleId"],
                        "title": finding["title"],
                        "anchor": f"finding-details-{finding['anchorId']}",
                    }
                    for finding in sorted(
                        mapped_findings,
                        key=lambda item: str(
                            item.get("findingKey", item["ruleId"])
                        ),
                    )
                ],
                "affectedEndpoints": endpoints,
                "affectedEndpointLinks": [
                    {
                        "name": name,
                        "anchor": endpoint_links.get(name, "endpoints"),
                    }
                    for name in endpoints
                ],
                "recommendedAction": "; ".join(
                    sorted(
                        {
                            finding["recommendation"]
                            for finding in mapped_findings
                            if finding["recommendation"] != "Unknown"
                        }
                    )
                ) or "Review the related technical finding.",
                "mappingStatus": metadata["mappingStatus"],
                "mappingConfidence": min(
                    (int(finding.get("confidence", 0)) for finding in mapped_findings),
                    default=0,
                ),
            }
        )
    return rows


def _framework_mapping_metadata(
    framework: str,
    control_id: str,
    rule_id: str,
) -> list[dict[str, str]]:
    """Resolve report-safe source metadata for one knowledge mapping."""

    packs = _report_framework_packs()
    if framework == "NIS2" or framework.upper().startswith("ISO"):
        pack = packs.get(framework)
        if not pack:
            return []
        return [
            {
                "framework": framework, "controlId": control.control_id,
                "controlTitle": control.title, "controlSourceTitle": pack.name,
                "controlSourceUrl": mapping.source_reference or pack.source.reference,
                "sourceVersion": pack.version, "contentNotice": mapping.rationale,
                "mappingStatus": mapping.status.value,
            }
            for control in pack.controls if control.control_id == control_id
            for mapping in control.mappings if mapping.rule_id == rule_id
            if framework == "NIS2" or (
                mapping.status.value == "VALIDATED" and mapping.rationale and safe_https(mapping.source_reference)
            )
        ]
    if framework == "E-ITS" and "EITS" in packs:
        pack = packs["EITS"]
        mappings = []
        for control in pack.controls:
            for mapping in control.mappings:
                if mapping.rule_id != rule_id:
                    continue
                mappings.append(
                    {
                        "framework": "E-ITS",
                        "controlId": control.control_id,
                        "controlTitle": control.title,
                        "controlSourceTitle": (
                            f"E-ITS {pack.version} official measure"
                        ),
                        "controlSourceUrl": (
                            mapping.source_reference or pack.source.reference
                        ),
                        "sourceVersion": pack.version,
                        "contentNotice": (
                            "Official wording is not reproduced; use the "
                            "linked E-ITS source as authoritative content."
                        ),
                        "mappingStatus": mapping.status.value,
                    }
                )
        if mappings:
            return mappings
        return []
    if framework == "CIS" and "CIS" in packs:
        pack = packs["CIS"]
        return [{
            "framework": "CIS",
            "controlId": control_id,
            "controlTitle": control_id,
            "controlSourceTitle": pack.name,
            "controlSourceUrl": pack.source.reference,
            "sourceVersion": pack.version,
            "contentNotice": (
                "Licensed CIS Benchmark content is not embedded. Import an "
                "authorized content pack to display control titles and text."
            ),
            "mappingStatus": "PROVISIONAL",
        }]
    return [{
        "framework": framework,
        "controlId": control_id,
        "controlTitle": control_id,
        "controlSourceTitle": "Knowledge Base mapping identifier",
        "controlSourceUrl": "",
        "sourceVersion": "",
        "contentNotice": "",
        "mappingStatus": "PROVISIONAL",
    }]


@lru_cache(maxsize=1)
def _report_framework_packs() -> dict[str, FrameworkPack]:
    """Load immutable framework source metadata once per report process."""

    paths = {
        "EITS": FRAMEWORK_ROOT / "eits" / "2026" / "pack.json",
        "NIS2": FRAMEWORK_ROOT / "nis2" / "eu-2022-2555" / "pack.json",
        "CIS": (
            FRAMEWORK_ROOT
            / "cis"
            / "windows-11-enterprise"
            / "5.0.1"
            / "pack.json"
        ),
    }
    return {
        name: load_pack(path)
        for name, path in paths.items()
        if path.exists()
    }


def _safe_audit_events(path: Path) -> list[dict[str, Any]]:
    values = []
    for line in path.read_text(encoding="utf-8").splitlines():
        value = json.loads(line)
        values.append(
            {
                "timestamp": value.get("timestamp", ""),
                "eventType": value.get("eventType", ""),
                "displayEvent": "submission_quarantined — CSA immutable staging before validation"
                if value.get("eventType") == "submission_quarantined" else value.get("eventType", ""),
                "entryHash": value.get("entryHash", ""),
            }
        )
    return values


def _framework_pack_digests(
    storage: AssessmentStorage, assessment_id: str
) -> dict[str, str]:
    values: dict[str, str] = {}
    for path in sorted(
        storage.path(assessment_id, "sessions").glob("*.json"),
        key=lambda item: item.name,
    ):
        session = storage.read_json(assessment_id, "sessions", path.name)
        configured = session.get("reportConfiguration", {}).get(
            "frameworkPackDigests", {}
        )
        if isinstance(configured, dict):
            values.update(
                {str(key): str(value) for key, value in configured.items()}
            )
    return dict(sorted(values.items()))


def _safe_filename(value: str) -> str:
    normalized = re.sub(r"[^A-Za-z0-9._-]+", "-", value.strip())
    normalized = normalized.strip(".-_")[:80]
    return normalized or "CSA-Assessment"


def _slug(value: str) -> str:
    """Return a deterministic HTML-safe fragment identifier."""

    return re.sub(r"[^a-z0-9]+", "-", value.casefold()).strip("-") or "item"


def _assert_no_secret_keys(value: Any, path: str = "$") -> None:
    if isinstance(value, dict):
        for key, item in value.items():
            normalized = re.sub(r"[^a-z0-9]", "", str(key).casefold())
            if normalized in SECRET_KEYS:
                raise ValueError(f"Report model contains forbidden key at {path}")
            _assert_no_secret_keys(item, f"{path}.{key}")
    elif isinstance(value, list):
        for index, item in enumerate(value):
            _assert_no_secret_keys(item, f"{path}[{index}]")
