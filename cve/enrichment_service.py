"""Multi-source CVE enrichment orchestration."""

from __future__ import annotations

import logging
import time
from dataclasses import replace
from threading import Event
from collections.abc import Callable
from typing import Any

from cve.cna_applicability import evaluate_cna_applicability
from cve.control import AnalysisControl, interruptible_call
from cve.discovery_snapshot import utc_date
from cve.exceptions import CveProductDeadline, CveScanCancelled, NvdRequestError
from cve.enrichment_models import (
    ApplicabilityResolutionStatus,
    EnrichedCveAssessment,
    EnrichedCveScanSummary,
    ExploitationStatus,
    KevRecord,
    ProviderExecutionState,
    ProviderStatus,
    RansomwareUse,
    ReferenceRecord,
    SourceEnrichment,
    SourceType,
    SsvcDecision,
    SsvcExploitation,
)
from cve.models import ApplicabilityStatus, CveAssessment, CveScanSummary
from cve.prioritization import PriorityLevel, calculate_priority
from cve.providers.base import VulnerabilityDataProvider
from cve.providers.cisa_kev import CisaKevProvider
from cve.providers.cve_program import CveProgramProvider
from cve.provenance import ConflictType, DataConflict, ProvenanceRecord, retrieved_now

LOGGER = logging.getLogger(__name__)
EnrichmentProgressCallback = Callable[[dict[str, Any]], None]


class VulnerabilityEnrichmentService:
    """Enrich NVD CVE assessments with additional official sources."""

    def __init__(
        self,
        providers: list[VulnerabilityDataProvider],
        prioritization_weights: dict[str, Any] | None = None,
        enrich_not_affected: bool = False,
    ) -> None:
        """Create an enrichment service."""

        self.providers = providers
        self.prioritization_weights = prioritization_weights or {}
        self.enrich_not_affected = enrich_not_affected
        self.provider_seconds: dict[str, float] = {}

    def enrich_summary(
        self,
        summary: CveScanSummary,
        progress_callback: EnrichmentProgressCallback | None = None,
        cancel_event: Event | None = None,
        *,
        timeout: float = 60,
    ) -> EnrichedCveScanSummary:
        """Enrich a CVE scan summary."""

        self.provider_seconds.clear()
        cache: dict[str, list[SourceEnrichment]] = {}
        execution_states = {
            provider.name: ProviderExecutionState(provider=provider.name)
            for provider in self.providers
        }
        enriched: list[EnrichedCveAssessment] = []
        candidates = sorted((row for row in summary.assessments if self._should_enrich(row)),
                            key=lambda row: row.applicability == ApplicabilityStatus.NOT_AFFECTED)
        ordered_eligible_ids = list(dict.fromkeys(row.cve.cve_id for row in candidates))
        eligible_ids = set(ordered_eligible_ids)
        cves_total = len(ordered_eligible_ids)
        _notify_progress(
            progress_callback,
            cves_processed=0,
            cves_total=cves_total,
            current_cve="",
        )
        interruption = None
        processed = set()
        deadline = None
        for provider in sorted(self.providers, key=lambda source: not isinstance(source, CisaKevProvider)):
            state = execution_states[provider.name]
            provider_ids = ordered_eligible_ids
            if isinstance(provider, CveProgramProvider):
                unresolved = {row.cve.cve_id for row in candidates if row.applicability in {
                    ApplicabilityStatus.POSSIBLY_AFFECTED, ApplicabilityStatus.NOT_EVALUATED
                } or not row.reason_code}
                provider_ids = [cve_id for cve_id in ordered_eligible_ids if cve_id in unresolved]
            state.eligible = len(provider_ids)
            if not provider_ids:
                continue
            started = time.monotonic()
            local_kev = isinstance(provider, CisaKevProvider)
            if local_kev:
                try:
                    interruptible_call(lambda signal: provider.prepare(signal), cancel_event, timeout=min(timeout, 35))
                except (CveProductDeadline, CveScanCancelled, NvdRequestError) as error:
                    state.interrupted = _interruption_code(error)
                    provider.prepare(cached_only=True)
            elif deadline is None:
                # The fixed catalog is independent of the slower CVE record budget.
                deadline = time.monotonic() + timeout
            control = AnalysisControl(cancel_event, deadline)
            for cve_id in provider_ids:
                try:
                    if local_kev:
                        evidence, status = provider.enrich(cve_id), provider.status()
                    else:
                        control.check()
                        evidence, status = interruptible_call(
                            lambda signal: _provider_result(provider, cve_id, signal), cancel_event,
                            timeout=max(0, deadline - time.monotonic()),
                        )
                    state.attempts += 1
                    _merge_provider_status(state, status, evidence)
                    if evidence and evidence.cve_id == cve_id:
                        cache.setdefault(cve_id, []).append(evidence)
                except (CveProductDeadline, CveScanCancelled, NvdRequestError) as error:
                    state.interrupted = _interruption_code(error)
                    break
                except Exception:
                    LOGGER.exception("CVE enrichment provider failed")
                    state.attempts += 1
                    state.succeeded = False
                    state.errors.append("Provider exception")
                if cve_id not in processed:
                    processed.add(cve_id)
                    _notify_progress(progress_callback, cves_processed=len(processed), cves_total=cves_total, current_cve=cve_id)
            self.provider_seconds[provider.name] = time.monotonic() - started
            if state.interrupted and (interruption is None or state.interrupted == "CANCELLED"):
                interruption = state.interrupted
        if cancel_event is not None and cancel_event.is_set():
            interruption = "CANCELLED"
        for assessment in candidates:
            enriched.append(self._enrich_assessment(assessment, cache.get(assessment.cve.cve_id, [])))

        provider_statuses = [_provider_status(state) for state in execution_states.values()]
        unique_enriched_cves = len({item.base_assessment.cve.cve_id for item in enriched})
        enriched_assessment_count = len(enriched)
        unique_known_exploited_cves = len(
            {
                item.base_assessment.cve.cve_id
                for item in enriched
                if item.reportable_kev
            }
        )
        known_exploited_count = sum(
            1 for item in enriched if item.reportable_kev
        )
        unique_ransomware_cves = len(
            {
                item.base_assessment.cve.cve_id
                for item in enriched
                if item.kev and item.kev.known_ransomware_campaign_use == RansomwareUse.KNOWN
            }
        )
        ransomware_known_count = sum(
            1 for item in enriched
            if item.kev and item.kev.known_ransomware_campaign_use == RansomwareUse.KNOWN
        )
        cna_confirmed_count = sum(
            1 for item in enriched if item.cna_applicability == ApplicabilityStatus.AFFECTED
        )
        conflict_count = sum(len(item.conflicts) for item in enriched)
        manual_review_count = sum(
            1
            for item in enriched
            if item.priority.level == PriorityLevel.MANUAL_REVIEW
            or any(conflict.requires_manual_review for conflict in item.conflicts)
        )
        enrichment_coverage_percent = 100.0
        if eligible_ids:
            # A successful membership lookup cannot cover a missing CNA record.
            enrichment_coverage_percent = min(
                (round(100 * (state.checked - state.missing) / state.eligible, 1)
                 for state in execution_states.values() if state.eligible), default=0.0)
        enrichment_complete = (
            enrichment_coverage_percent == 100.0
            and all(status.succeeded and not status.partial and not status.error_message for status in provider_statuses if status.enabled)
        )
        LOGGER.info(
            "Enrichment completed: kev=%s, conflicts=%s",
            known_exploited_count,
            conflict_count,
        )
        return EnrichedCveScanSummary(
            base_summary=summary,
            assessments=enriched,
            unique_enriched_cves=unique_enriched_cves,
            enriched_assessment_count=enriched_assessment_count,
            unique_known_exploited_cves=unique_known_exploited_cves,
            known_exploited_assessment_count=known_exploited_count,
            unique_ransomware_cves=unique_ransomware_cves,
            ransomware_assessment_count=ransomware_known_count,
            known_exploited_count=known_exploited_count,
            ransomware_known_count=ransomware_known_count,
            cna_confirmed_count=cna_confirmed_count,
            conflict_count=conflict_count,
            manual_review_count=manual_review_count,
            provider_statuses=provider_statuses,
            enrichment_complete=enrichment_complete,
            enrichment_coverage_percent=enrichment_coverage_percent,
            interruption=interruption,
        )

    def _should_enrich(self, assessment):
        if assessment.reason_code == "ADVISORY_VERSION_SCOPE_UNAVAILABLE":
            return False
        return self.enrich_not_affected or assessment.reason_code != "PRODUCT_MISMATCH_CONFIRMED"

    def _enrich_assessment(
        self,
        assessment: CveAssessment,
        source_enrichments: list[SourceEnrichment],
    ) -> EnrichedCveAssessment:
        """Merge source enrichments onto one assessment."""

        kev = _first_kev(source_enrichments)
        ssvc = _first_ssvc(source_enrichments)
        cna_affected = [
            replace(affected, version_type="numeric")
            if (enrichment.source == SourceType.CVE_PROGRAM
                and (enrichment.provider_short_name or "").casefold() == "microsoft"
                and (affected.vendor or "").casefold() == "microsoft"
                and affected.product in {"Visual Studio Code", "OneDrive for Windows", "Microsoft OneDrive"}
                and affected.version_type == "custom")
            else affected
            for enrichment in source_enrichments if not enrichment.warnings
            for affected in enrichment.affected
            if affected.source == SourceType.CNA
        ]
        cna_status, cna_reason, _ = evaluate_cna_applicability(assessment.software, cna_affected, assessment.operating_system)
        if cna_status == ApplicabilityStatus.AFFECTED:
            LOGGER.info("CNA applicability confirmed: AFFECTED")

        exploitation_status = _exploitation_status(source_enrichments)
        conflicts = _detect_conflicts(assessment, cna_status, source_enrichments, exploitation_status)
        resolution, resolution_reason, authoritative_sources = (
            _resolve_applicability_trust(
                assessment,
                cna_status,
                conflicts,
            )
        )
        ransomware_use = kev.known_ransomware_campaign_use if kev else RansomwareUse.NOT_LISTED
        priority = calculate_priority(
            assessment=assessment,
            exploitation_status=exploitation_status,
            ransomware_use=ransomware_use,
            cna_applicability=cna_status,
            conflicts=conflicts,
            adp_exploitation_status=ssvc.exploitation if ssvc else SsvcExploitation.UNKNOWN,
            weights=self.prioritization_weights,
            resolution=resolution,
        )
        LOGGER.info("Vulnerability priority calculated: %s", priority.level.value)

        provenance = _build_provenance(assessment, source_enrichments, kev, ssvc, cna_status)
        return EnrichedCveAssessment(
            base_assessment=assessment,
            exploitation_status=exploitation_status,
            kev=kev,
            ssvc=ssvc,
            cna_affected=cna_affected,
            cna_applicability=cna_status,
            cna_applicability_reason=cna_reason,
            applicability_resolution=resolution,
            applicability_resolution_reason=resolution_reason,
            authoritative_sources=authoritative_sources,
            merged_references=_dedupe_references(_discovery_references(assessment) + _source_references(source_enrichments)),
            source_enrichments=source_enrichments,
            priority=priority,
            conflicts=conflicts,
            provenance=provenance,
            enrichment_complete=all(enrichment.data_quality.value != "UNKNOWN" for enrichment in source_enrichments),
        )


def _notify_progress(
    callback: EnrichmentProgressCallback | None,
    **details: Any,
) -> None:
    """Publish enrichment progress without coupling providers to the UI."""

    if callback is None:
        return
    try:
        callback(details)
    except Exception:
        LOGGER.exception("CVE enrichment progress callback failed")


def _first_kev(enrichments: list[SourceEnrichment]) -> KevRecord | None:
    """Return the first KEV record in source enrichments."""

    for enrichment in enrichments:
        if enrichment.kev is not None:
            return enrichment.kev
    return None


def _interruption_code(error):
    if isinstance(error, CveScanCancelled):
        return "CANCELLED"
    return "DEADLINE_EXCEEDED" if isinstance(error, CveProductDeadline) else "PROVIDER_BUSY"


def _provider_result(provider, cve_id, signal):
    result = provider.enrich(cve_id, cancel_event=signal) if isinstance(provider, CveProgramProvider) else provider.enrich(cve_id)
    if result is not None and result.cve_id != cve_id:
        raise ValueError("Enrichment record ID mismatch")
    try:
        status = provider.status()
    except Exception:
        LOGGER.exception("CVE enrichment provider status failed")
        status = ProviderStatus(provider.name, True, False, False, 0, "Provider status unavailable")
    return result, status


def _merge_provider_status(
    state: ProviderExecutionState,
    status: ProviderStatus,
    evidence: SourceEnrichment | None,
) -> None:
    """Merge provider-reported status into orchestrator state when available."""

    state.last_status = status
    if evidence is not None or status.state == "NOT_FOUND":
        state.checked += 1
        state.missing += evidence is None
    state.used_stale_cache = state.used_stale_cache or status.used_stale_cache
    state.records_loaded = max(state.records_loaded, status.records_loaded)
    state.partial = state.partial or status.partial or bool(evidence and evidence.warnings)
    if status.error_message:
        state.succeeded = False
        state.errors.append(status.error_message)
    elif not status.succeeded:
        state.succeeded = False


def _provider_status(state: ProviderExecutionState) -> ProviderStatus:
    """Convert execution state to public provider status."""

    source = state.last_status
    status = "NOT_EVALUATED"
    if state.attempts or state.interrupted:
        if state.used_stale_cache:
            status = "STALE"
        elif state.missing and state.missing == state.eligible:
            status = "NOT_FOUND"
        elif state.checked != state.eligible or state.missing or state.errors or state.interrupted:
            status = "PARTIAL" if state.checked else (state.interrupted or "FAILED")
        else:
            status = "COMPLETE"
    return ProviderStatus(
        provider=state.provider,
        enabled=True,
        succeeded=state.succeeded,
        used_stale_cache=state.used_stale_cache,
        records_loaded=state.records_loaded,
        error_message="; ".join(state.errors) if state.errors else None,
        partial=state.partial or bool(state.interrupted) or bool(state.missing) or state.checked != state.eligible,
        attempts=state.attempts,
        checked=state.checked,
        eligible=state.eligible,
        missing=state.missing,
        state=status,
        revision=source.revision if source else None,
        catalog_at=source.catalog_at if source else None,
        retrieved_at=source.retrieved_at if source else None,
    )


def _first_ssvc(enrichments: list[SourceEnrichment]) -> SsvcDecision | None:
    """Return the first SSVC decision in source enrichments."""

    for enrichment in enrichments:
        if enrichment.ssvc is not None:
            return enrichment.ssvc
    return None


def _exploitation_status(enrichments: list[SourceEnrichment]) -> ExploitationStatus:
    """Derive KEV semantics from CISA KEV source availability."""

    cisa = [enrichment for enrichment in enrichments if enrichment.source == SourceType.CISA_KEV]
    if not cisa:
        return ExploitationStatus.UNKNOWN
    if any(enrichment.kev is not None for enrichment in cisa):
        return ExploitationStatus.KNOWN_EXPLOITED
    return ExploitationStatus.UNKNOWN if all(item.warnings for item in cisa) else ExploitationStatus.NO_KEV_EVIDENCE


def _detect_conflicts(
    assessment: CveAssessment,
    cna_status: ApplicabilityStatus,
    source_enrichments: list[SourceEnrichment],
    exploitation_status: ExploitationStatus,
) -> list[DataConflict]:
    """Detect source disagreements that require visibility."""

    conflicts: list[DataConflict] = []
    source = _discovery_source(assessment.cve.source_identifier)
    if (
        assessment.applicability == ApplicabilityStatus.AFFECTED
        and cna_status == ApplicabilityStatus.NOT_AFFECTED
    ):
        conflicts.append(
            DataConflict(
                conflict_type=ConflictType.AFFECTED_VERSION_DISAGREEMENT,
                description=(
                    f"{source.value} marks the installed version affected but CNA affected "
                    "data does not."
                ),
                sources=[source, SourceType.CNA],
                requires_manual_review=True,
            )
        )
    elif (
        assessment.applicability == ApplicabilityStatus.NOT_AFFECTED
        and cna_status == ApplicabilityStatus.AFFECTED
    ):
        conflicts.append(
            DataConflict(
                conflict_type=ConflictType.AFFECTED_VERSION_DISAGREEMENT,
                description=(
                    f"CNA marks the installed version affected but {source.value} "
                    "applicability does not."
                ),
                sources=[source, SourceType.CNA],
                requires_manual_review=True,
            )
        )
    if (
        _has_adp_kev_evidence(source_enrichments)
        and exploitation_status != ExploitationStatus.KNOWN_EXPLOITED
    ):
        conflicts.append(
            DataConflict(
                conflict_type=ConflictType.OTHER,
                description=(
                    "CISA ADP contains KEV-related metadata but direct CISA "
                    "KEV feed did not confirm membership."
                ),
                sources=[SourceType.CISA_ADP, SourceType.CISA_KEV],
                requires_manual_review=True,
            )
        )
    if conflicts:
        LOGGER.warning(
            "Vulnerability source conflict detected: %s",
            ",".join(item.conflict_type.value for item in conflicts),
        )
    return conflicts


def _resolve_applicability_trust(
    assessment: CveAssessment,
    cna_status: ApplicabilityStatus,
    conflicts: list[DataConflict],
) -> tuple[ApplicabilityResolutionStatus, str, list[str]]:
    """Resolve source trust without treating missing data as disagreement."""

    has_applicability_conflict = any(
        item.conflict_type == ConflictType.AFFECTED_VERSION_DISAGREEMENT for item in conflicts)
    if has_applicability_conflict or assessment.reason_code in {"SOURCE_CONFLICT", "CHROME_SOURCE_SCOPE_CONFLICT"}:
        sources = {item["provider"] for item in assessment.discovery_evidence}
        if has_applicability_conflict:
            sources.update({SourceType.CNA.value, _discovery_source(assessment.cve.source_identifier).value})
        elif not sources:
            sources.update({SourceType.NVD.value, SourceType.CNA.value})
        return (ApplicabilityResolutionStatus.SOURCE_CONFLICT,
                "Authoritative sources provide contradictory installed-version applicability evidence",
                sorted(sources))
    if cna_status == ApplicabilityStatus.AFFECTED and assessment.applicability in {
        ApplicabilityStatus.POSSIBLY_AFFECTED, ApplicabilityStatus.NOT_EVALUATED
    }:
        return (ApplicabilityResolutionStatus.AUTHORITATIVE_CONFIRMED,
                "The assigning CNA explicitly includes the installed version and observed scope",
                [SourceType.CNA.value])
    if assessment.discovery_evidence:
        sources = sorted({item["provider"] for item in assessment.discovery_evidence})
        if assessment.applicability == ApplicabilityStatus.AFFECTED:
            authoritative = any(item["provider"] != "NVD" and item["state"] == "AFFECTED" and not item.get("stale")
                                for item in assessment.discovery_evidence)
            resolved = (ApplicabilityResolutionStatus.AUTHORITATIVE_CONFIRMED if authoritative
                        else ApplicabilityResolutionStatus.NVD_CONFIRMED)
            return resolved, assessment.reason, sources
        if assessment.applicability == ApplicabilityStatus.POSSIBLY_AFFECTED:
            return ApplicabilityResolutionStatus.POSSIBLE, assessment.reason, sources
        if assessment.applicability == ApplicabilityStatus.NOT_AFFECTED:
            return ApplicabilityResolutionStatus.NOT_AFFECTED, assessment.reason, sources

    if assessment.reason_code == "CNA_STRUCTURED_VERSION":
        return (
            ApplicabilityResolutionStatus.AUTHORITATIVE_CONFIRMED
            if assessment.applicability == ApplicabilityStatus.AFFECTED
            else ApplicabilityResolutionStatus.NOT_AFFECTED,
            assessment.reason,
            [SourceType.NVD.value, SourceType.CNA.value],
        )

    nvd_status = assessment.applicability
    if nvd_status == ApplicabilityStatus.AFFECTED:
        sources = [SourceType.NVD.value]
        if assessment.cve.vendor_advisory_urls:
            sources.append("VENDOR_ADVISORY")
            if cna_status == ApplicabilityStatus.AFFECTED:
                sources.append(SourceType.CNA.value)
            return (
                ApplicabilityResolutionStatus.AUTHORITATIVE_CONFIRMED,
                "NVD version applicability confirms the installed version and "
                "an official vendor advisory is linked; absent enrichment data "
                "does not reduce this result",
                sources,
            )
        if cna_status == ApplicabilityStatus.AFFECTED:
            return (
                ApplicabilityResolutionStatus.CORROBORATED,
                "NVD and CNA affected-version data both include the installed "
                "version",
                [SourceType.NVD.value, SourceType.CNA.value],
            )
        return (
            ApplicabilityResolutionStatus.NVD_CONFIRMED,
            "NVD version applicability confirms the installed version; other "
            "sources supplied no contradictory applicability evidence",
            sources,
        )
    if nvd_status == ApplicabilityStatus.POSSIBLY_AFFECTED:
        return (
            ApplicabilityResolutionStatus.POSSIBLE,
            "NVD data does not contain enough version evidence for a confirmed "
            "applicability result",
            [SourceType.NVD.value],
        )
    if nvd_status == ApplicabilityStatus.NOT_AFFECTED:
        return (
            ApplicabilityResolutionStatus.NOT_AFFECTED,
            "NVD applicability excludes the installed version and no "
            "authoritative source contradicts it",
            [SourceType.NVD.value],
        )
    return (
        ApplicabilityResolutionStatus.NOT_EVALUATED,
        "Available sources do not establish installed-version applicability",
        [],
    )


def _has_adp_kev_evidence(enrichments: list[SourceEnrichment]) -> bool:
    """Return whether ADP metadata contains KEV evidence."""

    return any(
        metric.get("adpKev") is True
        for enrichment in enrichments
        for metric in enrichment.metrics
        if isinstance(metric, dict)
    )


def resolved_assessments(summary, enrichment):
    """Use one endpoint's source resolution without mutating its base evidence."""
    if enrichment is None:
        return summary.assessments
    resolved = {id(item.base_assessment): item for item in enrichment.assessments}
    rows = []
    for row in summary.assessments:
        result = resolved.get(id(row))
        if result is None or result.effective_applicability == row.applicability and result.applicability_resolution != ApplicabilityResolutionStatus.SOURCE_CONFLICT:
            rows.append(row)
        else:
            rows.append(replace(row, applicability=result.effective_applicability,
                                reason=result.applicability_resolution_reason,
                                reason_code=result.applicability_resolution.value))
    return rows


def kev_check(enrichment, assessment_complete):
    """Scope and freshness for the report's verified membership count."""
    source = next((item for item in enrichment.provider_statuses if item.provider == CisaKevProvider.name), None) if enrichment else None
    catalogue_state = source.state if source and source.state else "NOT_EVALUATED"
    state = catalogue_state
    if state == "COMPLETE" and not assessment_complete:
        state = "PARTIAL"
    return {"state": state, "catalogueState": catalogue_state,
            "checked": source.checked if source else 0, "eligible": source.eligible if source else 0,
            "retrievedAt": source.retrieved_at if source else None, "catalogAt": source.catalog_at if source else None,
            "revision": source.revision if source else None}


def _build_provenance(
    assessment: CveAssessment,
    enrichments: list[SourceEnrichment],
    kev: KevRecord | None,
    ssvc: SsvcDecision | None,
    cna_status: ApplicabilityStatus,
) -> list[ProvenanceRecord]:
    """Build provenance records for enriched fields."""

    now = retrieved_now()
    records = []
    if assessment.discovery_evidence:
        for item in assessment.discovery_evidence:
            provider = item["provider"]
            source = _discovery_source(provider)
            observed = utc_date(item.get("snapshotAt")) or now
            records.append(ProvenanceRecord("applicability", item["state"], source, provider, observed))
            score = item.get("cvss", {}).get("baseScore")
            if score is not None:
                records.append(ProvenanceRecord("cvss_score", str(score), source, provider, observed))
    else:
        records.extend([
            ProvenanceRecord("nvd_applicability", assessment.applicability.value, SourceType.NVD, "NVD", now),
            ProvenanceRecord("cvss_score", str(assessment.cve.cvss_score), SourceType.NVD, "NVD", now),
        ])
    if kev:
        records.append(ProvenanceRecord("known_exploited", kev.cve_id, SourceType.CISA_KEV, "CISA KEV", now))
    if ssvc:
        records.append(ProvenanceRecord("ssvc_decision", str(ssvc.decision), ssvc.source, "CISA ADP", now))
        records.append(ProvenanceRecord("ssvc_exploitation", str(ssvc.exploitation_raw), ssvc.source, "CISA ADP", now))
    has_cna_applicability = any(
        affected.source == SourceType.CNA
        for enrichment in enrichments
        for affected in enrichment.affected
    )
    if has_cna_applicability:
        records.append(
            ProvenanceRecord(
                "cna_applicability",
                cna_status.value,
                SourceType.CNA,
                "CVE Program",
                now,
            )
        )
    for enrichment in enrichments:
        if enrichment.affected:
            records.append(
                ProvenanceRecord(
                    "affected_versions",
                    str(len(enrichment.affected)),
                    enrichment.source,
                    enrichment.provider_short_name or enrichment.provider_name,
                    now,
                )
            )
    return records


def _discovery_source(value):
    if value == "CVE_LIST_CNA":
        return SourceType.CNA
    if value in SourceType._value2member_map_:
        return SourceType(value)
    return SourceType.NVD


def _discovery_references(assessment: CveAssessment) -> list[ReferenceRecord]:
    """Retain the source of each reference when records merge across providers."""

    if assessment.discovery_evidence:
        return [ReferenceRecord(url=url, title=None, tags=(), source=_discovery_source(item["provider"]))
                for item in assessment.discovery_evidence for url in item.get("references", [])]
    return [
        ReferenceRecord(url=url, title=None, tags=(), source=SourceType.NVD)
        for url in assessment.cve.references
    ]


def _source_references(enrichments: list[SourceEnrichment]) -> list[ReferenceRecord]:
    """Collect source references."""

    return [reference for enrichment in enrichments for reference in enrichment.references]


def _dedupe_references(references: list[ReferenceRecord]) -> list[ReferenceRecord]:
    """Deduplicate references by normalized URL."""

    seen: set[str] = set()
    deduped: list[ReferenceRecord] = []
    for reference in references:
        key = reference.url.rstrip("/").casefold()
        if key in seen:
            continue
        seen.add(key)
        deduped.append(reference)
    return deduped
