"""HTML report generation for Collector Security Analyzer."""

from __future__ import annotations

import json
import re
import shutil
from collections import Counter
from pathlib import Path
from typing import TYPE_CHECKING, Any

from jinja2 import Environment, FileSystemLoader, select_autoescape

from collector_schema.enums import PrivacyMode
from csa_console.finding_semantics import is_internal_summary_control
from collector_schema.models import CollectorDocument
from evidence.provenance import pseudonymize_hostname, redact_value
from evidence.registry import WindowsEvidenceRegistry
from frameworks.models import FrameworkEvaluation
from risk import AuditFinding
from compliance.models import ComplianceSummary
from cve.enrichment_models import EnrichedCveScanSummary
from cve.discovery_snapshot import safe_https
from cve.models import ApplicabilityStatus, CveScanSummary
from active_validation.evidence import validate_evidence
from active_validation.serialization import active_run_to_dict
from rules.metadata import RuleMetadata
from policies.loader import WindowsEndpointPolicy
from software.models import SoftwareInventory, SoftwareProduct
from utils import safe_get

if TYPE_CHECKING:
    from active_validation.models import ActiveValidationRun

TEMPLATE_DIR = Path(__file__).resolve().parent / "templates"
REPORT_TEMPLATE = "report.html"
STYLE_FILE = "style.css"
SCRIPT_FILE = "report.js"


def generate_html_report(
    data: dict[str, Any],
    audit_findings: list[AuditFinding],
    score: int,
    software_inventory: SoftwareInventory,
    rule_metadata: dict[str, RuleMetadata],
    cve_summary: CveScanSummary | None,
    output_path: str | Path,
    cve_enrichment: EnrichedCveScanSummary | None = None,
    compliance_summary: ComplianceSummary | None = None,
    collector_document: CollectorDocument | None = None,
    evidence_registry: WindowsEvidenceRegistry | None = None,
    policy_profile: WindowsEndpointPolicy | None = None,
    privacy_mode: PrivacyMode = PrivacyMode.STANDARD,
    framework_evaluations: list[FrameworkEvaluation] | None = None,
    active_validation: "ActiveValidationRun | None" = None,
) -> Path:
    """Generate an HTML audit report from analyzer results."""

    output = Path(output_path)
    from dataclasses import replace
    from cve.enrichment_service import kev_check, resolved_assessments
    from cve.status import kev_display, scan_metadata
    cve_assessment = scan_metadata(cve_summary, software_inventory.collection_status, cve_enrichment) if cve_summary is not None else None
    kev = kev_check(cve_enrichment, cve_assessment and cve_assessment["coverageComplete"])
    if cve_summary is not None and cve_enrichment is not None:
        rows = resolved_assessments(cve_summary, cve_enrichment)
        cve_summary = replace(cve_summary, assessments=rows,
                              confirmed_vulnerabilities=sum(row.applicability.value == "AFFECTED" for row in rows),
                              possible_vulnerabilities=sum(row.applicability.value == "POSSIBLY_AFFECTED" for row in rows))
    output.parent.mkdir(parents=True, exist_ok=True)
    _copy_stylesheet(output.parent)
    _copy_script(output.parent)

    environment = Environment(
        loader=FileSystemLoader(TEMPLATE_DIR),
        autoescape=select_autoescape(["html", "xml"]),
    )
    environment.filters["json"] = _to_pretty_json
    environment.filters["confidence_class"] = _confidence_class
    environment.filters["redact"] = lambda value: redact_value(value, privacy_mode)
    environment.filters["safe_reference"] = _safe_reference
    environment.filters["safe_https"] = safe_https
    template = environment.get_template(REPORT_TEMPLATE)
    collection_quality = _build_collection_quality(collector_document, privacy_mode)
    if active_validation is not None:
        validate_evidence([active_run_to_dict(active_validation)])
    client_findings = [
        item for item in audit_findings if not is_internal_summary_control(item.finding.rule_id)
    ]
    html = template.render(
        data=data,
        summary=_build_summary(data, client_findings, score, privacy_mode),
        collection_quality=collection_quality,
        windows_evidence=_group_evidence(evidence_registry),
        missing_evidence=_missing_evidence(evidence_registry),
        policy_profile=policy_profile,
        audit_findings=client_findings,
        high_findings=_high_findings(client_findings),
        score=score,
        software_inventory=software_inventory,
        cve_summary=cve_summary,
        cve_assessment=cve_assessment,
        cve_enrichment=cve_enrichment,
        kev_check=kev,
        kev_display=kev_display(cve_enrichment.unique_known_exploited_cves if cve_enrichment else 0, kev["state"]),
        compliance_summary=compliance_summary,
        framework_evaluations=framework_evaluations,
        cve_rows=_visible_cve_rows(cve_summary),
        enriched_cve_rows=_visible_enriched_cve_rows(cve_enrichment),
        metadata=_build_metadata(audit_findings),
        rule_metadata=rule_metadata,
        active_validation=active_validation,
    )
    output.write_text(html, encoding="utf-8")
    return output


def _build_summary(
    data: dict[str, Any],
    audit_findings: list[AuditFinding],
    score: int,
    privacy_mode: PrivacyMode = PrivacyMode.STANDARD,
) -> dict[str, Any]:
    """Build executive summary values for the report template."""

    findings = [audit_finding.finding for audit_finding in audit_findings]
    status_counts = Counter(finding.status.value for finding in findings)
    severity_counts = Counter(finding.severity.value for finding in findings)
    return {
        "computer_name": pseudonymize_hostname(
            str(_first_value(data, "ComputerName", "Computer.Name", "device.hostname")),
            privacy_mode,
        ),
        "os": _first_value(data, "OS", "OperatingSystem", "Computer.OS", "operatingSystem.name"),
        "domain": _first_value(data, "Domain", "Workgroup", "Computer.Domain", "device.domain", "device.workgroup"),
        "forensics_date": _first_value(data, "ForensicsDate", "Forensics.Date", "collectionCompletedAt"),
        "current_user": (
            pseudonymize_hostname(
                str(_first_value(data, "Current_user", "CurrentUser", "device.currentUser")),
                privacy_mode,
            )
            if privacy_mode == PrivacyMode.STRICT
            else redact_value(
                _first_value(data, "Current_user", "CurrentUser", "device.currentUser"),
                privacy_mode,
            )
        ),
        "score": score,
        "finding_count": len(audit_findings),
        "status_counts": status_counts,
        "severity_counts": severity_counts,
    }


def _build_collection_quality(
    document: CollectorDocument | None,
    privacy_mode: PrivacyMode,
) -> dict[str, Any] | None:
    """Build collector quality values for the report."""

    if document is None:
        return None
    duration = document.collection_completed_at - document.collection_started_at
    return {
        "schema_version": document.schema_version,
        "collector_version": document.collector_version,
        "hostname": pseudonymize_hostname(document.device.hostname, privacy_mode),
        "elevated": document.collection_summary.elevated,
        "duration_seconds": max(0, round(duration.total_seconds(), 1)),
        "successful_modules": document.collection_summary.successful_collectors,
        "partial_modules": document.collection_summary.partial_collectors,
        "failed_modules": document.collection_summary.failed_collectors,
        "unsupported_modules": document.collection_summary.unsupported_collectors,
        "access_denied_modules": document.collection_summary.access_denied_collectors,
        "module_invocation_coverage": document.collection_summary.module_invocation_coverage_percent,
        "successful_module_percent": document.collection_summary.successful_module_percent,
        "evidence_unit_coverage": document.collection_summary.evidence_unit_coverage_percent,
        "mandatory_evidence_coverage": document.collection_summary.mandatory_evidence_coverage_percent,
        "collection_coverage": document.collection_summary.collection_coverage_percent,
        "mandatory_evidence_applicable": document.collection_summary.mandatory_evidence_applicable,
        "mandatory_evidence_collected": document.collection_summary.mandatory_evidence_collected,
        "warnings": document.collection_summary.warnings,
        "errors": document.errors,
    }


def _group_evidence(registry: WindowsEvidenceRegistry | None) -> dict[str, list[Any]]:
    """Group normalized Windows evidence by category."""

    if registry is None:
        return {}
    grouped: dict[str, list[Any]] = {}
    for setting in registry.all():
        grouped.setdefault(setting.category, []).append(setting)
    return dict(sorted(grouped.items()))


def _missing_evidence(registry: WindowsEvidenceRegistry | None) -> list[Any]:
    """Return settings whose collection did not succeed."""

    if registry is None:
        return []
    return registry.missing_or_problematic()


def _build_metadata(audit_findings: list[AuditFinding]) -> list[dict[str, Any]]:
    """Build rule metadata rows from audit findings."""

    return [
        {
            "rule_id": item.finding.rule_id,
            "knowledge_version": item.knowledge.knowledge_version,
            "title": item.knowledge.title,
            "status": item.finding.status.value,
            "severity": item.finding.severity.value,
        }
        for item in audit_findings
    ]


def _high_findings(audit_findings: list[AuditFinding]) -> list[AuditFinding]:
    """Return critical and high findings."""

    return [
        item
        for item in audit_findings
        if item.finding.severity.value in {"CRITICAL", "HIGH"}
        and item.finding.status.value != "PASS"
    ]


def _visible_cve_rows(cve_summary: CveScanSummary | None) -> list[Any]:
    """Return CVE rows shown in the main vulnerability table."""

    if cve_summary is None:
        return []
    return [
        item
        for item in cve_summary.assessments
        if item.applicability
        in {
            ApplicabilityStatus.AFFECTED,
            ApplicabilityStatus.POSSIBLY_AFFECTED,
            ApplicabilityStatus.NOT_EVALUATED,
        }
    ]


def _visible_enriched_cve_rows(cve_enrichment: EnrichedCveScanSummary | None) -> list[Any]:
    """Return enriched CVE rows shown in the vulnerability table."""

    if cve_enrichment is None:
        return []
    return [item for item in cve_enrichment.assessments if item.effective_applicability.value != "NOT_AFFECTED"]


def _first_value(data: dict[str, Any], *paths: str) -> Any:
    """Return the first non-empty value from supported summary paths."""

    for path in paths:
        value = safe_get(data, path)
        if value not in (None, ""):
            return value
    return "Unknown"


def _to_pretty_json(value: Any) -> str:
    """Format values as readable JSON."""

    return json.dumps(value, indent=2, default=str, ensure_ascii=False)


def _confidence_class(product: SoftwareProduct) -> str:
    """Return a CSS class for software confidence."""

    if product.confidence >= 95:
        return "confidence-high"
    if product.confidence >= 60:
        return "confidence-medium"
    return "confidence-low"


def _safe_reference(value: Any) -> str:
    """Redact local filesystem references from client-facing output."""

    reference = str(value or "")
    if re.search(
        r"(?:^file:|^[a-zA-Z]:[\\/]|^\\\\|^/home/|^/Users/)",
        reference,
        re.IGNORECASE,
    ):
        return "[LOCAL SOURCE REDACTED]"
    return reference


def _copy_stylesheet(output_dir: Path) -> None:
    """Copy report stylesheet next to the generated report."""

    source = TEMPLATE_DIR / STYLE_FILE
    if source.exists():
        shutil.copyfile(source, output_dir / STYLE_FILE)


def _copy_script(output_dir: Path) -> None:
    """Copy report JavaScript next to the generated report."""

    source = TEMPLATE_DIR / SCRIPT_FILE
    if source.exists():
        shutil.copyfile(source, output_dir / SCRIPT_FILE)
