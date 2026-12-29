"""CVE inventory scanning service."""

from __future__ import annotations

import logging
import re
import time
from threading import Event
from collections.abc import Callable
from collections import Counter
from typing import Any

from cve.applicability import evaluate_applicability_result
from cve.client import NvdClient
from cve.cpe_resolver import CpeResolver, replace_cpe23_version
from cve.control import AnalysisControl
from cve.discovery import ProductDiscovery, merge_assessments
from cve.environment import OS_KEYS, read_environment
from cve.exceptions import CveScanCancelled, NvdRequestError
from cve.models import (
    ApplicabilityStatus,
    CpeMatchStatus,
    CveAssessment,
    CveRecord,
    CveTerminalReason,
    CveProductEvaluation,
    CveScanError,
    CveScanSummary,
)
from cve.parser import parse_cve_items
from cve.release_coverage import nvd_release_scope
from software.identity import installation_key as _product_key
from software.ecosystem import CATALOG
from software.models import SoftwareInventory, SoftwareProduct
from software.version import compare_applicability_versions, installed_version_evidence

LOGGER = logging.getLogger(__name__)
CveProgressCallback = Callable[[dict[str, Any]], None]
MINIMUM_SOFTWARE_CONFIDENCE = 80


class CveService:
    """Scan software inventory for known vulnerabilities."""

    def __init__(
        self,
        client: NvdClient | None = None,
        resolver: CpeResolver | None = None,
        minimum_cpe_confidence: int = 80,
        discovery: ProductDiscovery | None = None,
        overall_deadline_seconds: float = 900,
    ) -> None:
        """Create a CVE scanning service."""

        self.client = NvdClient() if client is None else client
        self.resolver = resolver or CpeResolver(
            client=self.client,
            minimum_confidence=minimum_cpe_confidence,
        )
        self.minimum_cpe_confidence = minimum_cpe_confidence
        self.discovery = discovery
        self.overall_deadline_seconds = overall_deadline_seconds

    def scan_inventory(
        self,
        inventory: SoftwareInventory,
        raw_data: dict[str, Any] | None = None,
        progress_callback: CveProgressCallback | None = None,
        cancel_event: Event | None = None,
        checkpoint=None,
    ) -> CveScanSummary:
        """Scan a software inventory for CVEs."""

        scan_started = time.perf_counter()
        deadline = time.monotonic() + self.overall_deadline_seconds
        unique_products = _deduplicate(inventory.products)
        eligible_total = sum(1 for item in unique_products if _is_eligible(item))
        LOGGER.info("CVE scan started: %s unique software products", len(unique_products))
        assessment_rows: dict[str, dict[tuple[str, ApplicabilityStatus], CveAssessment]] = {}
        errors: list[CveScanError] = []
        products_with_cpe = 0
        products_without_cpe = 0
        ambiguous = 0
        eligible_products = 0
        evaluated_products = 0
        product_evaluations: list[CveProductEvaluation] = []
        applicability_seconds = 0.0
        discovery_seconds = mapping_seconds = 0.0
        def metrics():
            return {**getattr(self.client, "metrics", {}), **getattr(self.resolver, "metrics", {})}

        metrics_before = metrics()

        def metric_delta():
            return {name: value - metrics_before.get(name, 0) if type(value) in {int, float} else value
                    for name, value in metrics().items()}
        current: dict[str, Any] = {"current_product": "", "current_version": "", "products_processed": 0}
        previous=checkpoint.load() if checkpoint is not None else None
        saved = {}
        if previous:
            for row in previous.product_evaluations:
                completed_at = row.discovery_trace.get("checkpointCompletedAt", previous.telemetry["checkpointSavedAt"])
                if (row.terminal_status in {"COMPLETED", "NOT_ELIGIBLE"}
                        and 0 <= time.time() - completed_at < checkpoint.ttl_seconds):
                    # Preserve expiry across repeated saves, including rows not
                    # yet revisited when a resumed scan is cancelled again.
                    row.discovery_trace["checkpointCompletedAt"] = completed_at
                    saved[row.product_key] = row
        if previous:
            for row in previous.assessments:
                assessment_rows.setdefault(_product_key(row.software), {})[
                    row.cve.cve_id, row.applicability
                ] = row

        def all_assessments() -> list[CveAssessment]:
            return [row for rows in assessment_rows.values() for row in rows.values()]

        def snapshot(cancelled=False):
            evaluations = {**saved, **{row.product_key: row for row in product_evaluations}}
            rows = list(evaluations.values())
            result=_summary(scanned_products=inventory.product_count,unique_products=len(unique_products),
                eligible_products=eligible_total,
                evaluated_products=sum(row.terminal_status == "COMPLETED" for row in rows),
                products_with_cpe=sum(row.product_mapping_status == "SUCCESS" for row in rows),
                products_without_cpe=sum(row.product_mapping_status != "SUCCESS" for row in rows),
                ambiguous_cpe_matches=ambiguous,assessments=all_assessments(),errors=errors,
                product_evaluations=rows)
            result.scan_complete=False;result.coverage_complete=False
            result.telemetry.update(metric_delta(),
                                    cancelled=cancelled, checkpointRecovered=bool(previous))
            return result
        def save(cancelled=False):
            result=snapshot(cancelled)
            if checkpoint is not None: checkpoint.save(result)
            return result
        if isinstance(self.client, NvdClient):
            self.client.cancel_event = cancel_event
            self.client.progress_callback = lambda details: _notify(
                progress_callback, **current, products_total=eligible_total, **details
            )

        _notify(
            progress_callback,
            phase="SCANNING_PRODUCTS",
            products_processed=0,
            products_total=eligible_total,
        )

        for software in unique_products:
            if cancel_event is not None and cancel_event.is_set():
                error=CveScanCancelled("CVE scan cancelled");error.partial_summary=save(True);raise error
            product_key = _product_key(software)
            eligible = _is_eligible(software)
            retained = saved.get(product_key)
            if retained:
                product_evaluations.append(retained)
                if eligible:
                    eligible_products+=1; evaluated_products+=int(retained.terminal_status=="COMPLETED")
                    products_with_cpe+=int(bool(retained.cpe)); software.cpe=retained.cpe
                else: products_without_cpe+=1
                _notify(progress_callback,phase="RECOVERED_PRODUCT",products_processed=eligible_products,
                    products_total=eligible_total,current_product=software.product,current_version=software.version)
                continue
            evaluation = CveProductEvaluation(
                product_key=product_key,
                display_name=software.product,
                version=software.version,
                normalization_status=_normalization_stage_status(software),
                normalization_confidence=software.confidence,
                eligibility_status="ELIGIBLE" if eligible else "NOT_ELIGIBLE",
                provider_reason=(
                    None if eligible else _ineligible_reason(software)
                ),
                discovery_trace={
                    "normalization": software.normalization_trace,
                },
            )
            product_evaluations.append(evaluation)
            if not eligible:
                evaluation.terminal_status = "NOT_ELIGIBLE"
                evaluation.failure_stage = "ELIGIBILITY"
                evaluation.failure_reason = evaluation.provider_reason
                evaluation.terminal_reason_code = _ineligible_reason_code(
                    software
                ).value
                evaluation.discovery_trace["checkpointCompletedAt"] = time.time()
                products_without_cpe += 1
                continue

            eligible_products += 1
            current.update(current_product=software.product, current_version=software.version,
                           products_processed=eligible_products - 1)
            _notify(
                progress_callback,
                phase="MAPPING_PRODUCT",
                products_processed=eligible_products - 1,
                products_total=eligible_total,
                current_product=software.product,
                current_version=software.version,
            )
            nvd_assessments: list[CveAssessment] = []
            previous_rows = list(assessment_rows.get(product_key, {}).values())
            discovered = None
            cancellation = None
            try:
                AnalysisControl(cancel_event, deadline).check()
                if self.discovery is not None:
                    discovery_started = time.perf_counter()
                    discovered = self.discovery.lookup(
                        software, read_environment(raw_data, OS_KEYS),
                        AnalysisControl(cancel_event, min(deadline, time.monotonic() + 2)),
                    )
                    discovery_seconds += time.perf_counter() - discovery_started
                    if any(lookup.get("applicabilityScopeComplete") is True
                           and lookup["status"] in {"COMPLETE", "EMPTY"} for lookup in discovered.lookups):
                        evaluation.product_mapping_status = "SUCCESS"
                        evaluation.mapping_source = "SCOPED_PRODUCT_INDEX"
                        continue
                    if discovered.identity and discovered.identity.family in CATALOG:
                        _mark_terminal_failure(evaluation, stage="PRODUCT_MAPPING",
                                               reason="Explicit ecosystem package uses a public package advisory index",
                                               reason_code=CveTerminalReason.NO_AUTHORITATIVE_MAPPING)
                        products_without_cpe += 1
                        continue
                if isinstance(self.client,NvdClient):
                    self.client.product_deadline = min(deadline, time.monotonic() + self.client.product_deadline_seconds)
                    self.client._check_cancelled()
                if (software.vendor.casefold().startswith("realtek")
                        and software.product.casefold().startswith("realtek ")
                        and any(word in software.product.casefold() for word in ("driver", "card reader"))):
                    hardware = (raw_data or {}).get("hardware") or {}
                    model_known = bool(hardware.get("manufacturer") and hardware.get("model"))
                    evaluation.discovery_trace["driverScope"] = {
                        "oemModelObserved": model_known, "driverVersion": software.version,
                        "component": software.product, "branchVerified": False,
                    }
                    _mark_terminal_failure(evaluation, stage="PRODUCT_SCOPE",
                        reason="Match the observed OEM model to the device and driver branch" if model_known
                        else "The driver needs an exact device and OEM release branch",
                        reason_code=CveTerminalReason.NO_AUTHORITATIVE_MAPPING)
                    products_without_cpe += 1
                    continue
                if (software.normalization_trace.get("packageIdentity", {}).get("role") == "DESKTOP_BUNDLE"
                        or software.component_scope.get("relation") == "CPYTHON_MSI_RELEASE_SET"):
                    _mark_terminal_failure(evaluation, stage="PRODUCT_SCOPE",
                        reason="Installer registration; assess its observed runtime and components separately",
                        reason_code=CveTerminalReason.UNSUPPORTED_COMPONENT)
                    products_without_cpe += 1
                    continue
                version = installed_version_evidence(software)
                comparison = compare_applicability_versions(version.interpreted, version.interpreted, version.scheme)
                version_reason = version.reason or comparison.reason
                if version_reason:
                    evaluation.version_evaluation_status = "PARTIAL"
                    _mark_terminal_failure(evaluation, stage="VERSION_EVALUATION", reason="Installed version evidence does not establish a supported version",
                                           reason_code=CveTerminalReason(version_reason), terminal_status="PARTIAL")
                    products_without_cpe += 1
                    continue
                resolution_method = getattr(
                    self.resolver, "resolve_with_trace", None
                )
                mapping_started = time.perf_counter()
                if callable(resolution_method):
                    resolution = (
                        resolution_method(software, raw_data)
                        if isinstance(self.resolver, CpeResolver)
                        else resolution_method(software)
                    )
                    cpe = resolution.candidate
                    evaluation.cpe_candidate_count = resolution.candidate_count
                    evaluation.product_mapping_status = resolution.status
                    evaluation.provider_reason = resolution.reason
                    evaluation.discovery_trace = {
                        "normalization": software.normalization_trace,
                        **getattr(resolution, "trace", {}),
                    }
                else:
                    cpe = self.resolver.resolve(software)
                    evaluation.cpe_candidate_count = 1 if cpe else 0
                    evaluation.product_mapping_status = (
                        "SUCCESS" if cpe else "NO_RELIABLE_MAPPING"
                    )
                mapping_seconds += time.perf_counter() - mapping_started
                if cpe is None:
                    _mark_terminal_failure(
                        evaluation,
                        stage="PRODUCT_MAPPING",
                        reason=(
                            evaluation.provider_reason
                            or "No reliable CPE mapping was found"
                        ),
                        reason_code=(
                            CveTerminalReason.AMBIGUOUS_IDENTITY
                            if evaluation.product_mapping_status == "AMBIGUOUS"
                            else CveTerminalReason(evaluation.discovery_trace.get("reasonCode") or "MISSING_AUTHORITATIVE_PRODUCT_MAPPING")
                        ),
                    )
                    products_without_cpe += 1
                    continue
                if cpe.match_status == CpeMatchStatus.AMBIGUOUS:
                    ambiguous += 1
                    products_without_cpe += 1
                    evaluation.product_mapping_status = "AMBIGUOUS"
                    _mark_terminal_failure(
                        evaluation,
                        stage="PRODUCT_MAPPING",
                        reason=(
                            evaluation.provider_reason
                            or "CPE mapping is ambiguous"
                        ),
                        reason_code=CveTerminalReason.AMBIGUOUS_IDENTITY,
                    )
                    continue
                if cpe.confidence < self.minimum_cpe_confidence or cpe.deprecated or cpe.match_status == CpeMatchStatus.NOT_FOUND:
                    products_without_cpe += 1
                    evaluation.product_mapping_status = "NO_RELIABLE_MAPPING"
                    evaluation.provider_reason = (
                        f"CPE confidence {cpe.confidence} is below "
                        f"{self.minimum_cpe_confidence}"
                    )
                    _mark_terminal_failure(
                        evaluation,
                        stage="PRODUCT_MAPPING",
                        reason=evaluation.provider_reason,
                        reason_code=CveTerminalReason.NO_AUTHORITATIVE_MAPPING,
                    )
                    continue

                products_with_cpe += 1
                software.cpe = cpe.cpe_name
                evaluation.cpe = cpe.cpe_name
                evaluation.product_mapping_status = "SUCCESS"
                evaluation.mapping_source = cpe.source
                _notify(
                    progress_callback,
                    phase="QUERYING_PROVIDER",
                    products_processed=eligible_products - 1,
                    products_total=eligible_total,
                    current_product=software.product,
                    current_version=software.version,
                )
                scope = nvd_release_scope(software, version, cpe, evaluation.discovery_trace,
                                          read_environment(raw_data, OS_KEYS))
                if scope:
                    query = {"cpeName": cpe.cpe_name}
                    evaluation.discovery_trace["providerQueryMode"] = "INSTALLED_VERSION"
                    evaluation.discovery_trace["releaseCoverage"] = scope
                else:
                    query = {"virtualMatchString": replace_cpe23_version(cpe.cpe_name, "*") or cpe.cpe_name}
                    evaluation.discovery_trace["providerQueryMode"] = "FAMILY_RANGE"
                partial_provider_error = None
                try:
                    if isinstance(self.client, NvdClient):
                        records, candidate_count = self.client.get_cve_records(query)
                    else:
                        items = self.client.get_cves(query)
                        records, candidate_count = parse_cve_items(items), len(items)
                except NvdRequestError as error:
                    cve_items = getattr(error, "partial_items", [])
                    if not cve_items:
                        raise
                    partial_provider_error = error
                    records, candidate_count = parse_cve_items(cve_items), len(cve_items)
                evaluation.provider_query_status = "PARTIAL" if partial_provider_error else "SUCCESS"
                evaluation.provider_reason = None
                evaluation.records_received = len(records)
                _notify(
                    progress_callback,
                    phase="EVALUATING_VERSIONS",
                    products_processed=eligible_products - 1,
                    products_total=eligible_total,
                    current_product=software.product,
                    current_version=software.version,
                )
                applicability_started = time.perf_counter()
                for record in records:
                    if isinstance(self.client, NvdClient):
                        self.client._check_cancelled()
                    assessment = _assess(software, cpe, record, raw_data, self.discovery is not None, version)
                    nvd_assessments.append(assessment)
                    assessment_rows.setdefault(product_key, {})[
                        assessment.cve.cve_id, assessment.applicability
                    ] = assessment
                malformed_rows = len(records) != candidate_count
                _complete_evaluation(evaluation, nvd_assessments, malformed_rows=malformed_rows, strict=True)
                if malformed_rows:
                    evaluation.discovery_trace["nvdMalformedRows"] = True
                if partial_provider_error:
                    reason = _safe_error_reason(partial_provider_error)
                    evaluation.terminal_status = "PARTIAL"
                    evaluation.terminal_reason_code = _provider_reason_code(partial_provider_error, evaluation.discovery_trace).value
                    evaluation.failure_stage = "PROVIDER_QUERY"
                    evaluation.failure_reason = reason
                    evaluation.retryable = True
                    evaluation.version_evaluation_status = "PARTIAL"
                    if not evaluation.confirmed_cves and not evaluation.possible_cves:
                        evaluation.cve_result_status = "NOT_EVALUATED"
                    errors.append(CveScanError(product_key, "PROVIDER_QUERY", reason, True))
                applicability_seconds += time.perf_counter() - applicability_started
            except CveScanCancelled as error:
                _mark_terminal_failure(evaluation,stage="PROVIDER_QUERY",reason="Analysis cancelled; retry incomplete product",
                    reason_code=CveTerminalReason.ANALYSIS_CANCELLED,terminal_status="PARTIAL",retryable=True)
                cancellation = error
                raise
            except Exception as error:
                evaluation.discovery_trace = getattr(error, "discovery_trace", evaluation.discovery_trace)
                LOGGER.exception("CVE scan failed for a product")
                endpoint = getattr(error, "endpoint_label", None)
                if endpoint == "CPES" or evaluation.product_mapping_status == "NOT_RUN":
                    evaluation.product_mapping_status = "FAILED"
                    failure_stage = "PRODUCT_MAPPING"
                else:
                    evaluation.provider_query_status = "FAILED"
                    failure_stage = "PROVIDER_QUERY"
                error_reason = _safe_error_reason(error)
                evaluation.provider_reason = error_reason
                _mark_terminal_failure(
                    evaluation,
                    stage=failure_stage,
                    reason=error_reason,
                    retryable=bool(getattr(error, "retryable", False)),
                    terminal_status="PARTIAL" if getattr(error,"reason_code",None)=="PRODUCT_DEADLINE_EXCEEDED" else "FAILED",
                    reason_code=_provider_reason_code(
                        error,
                        evaluation.discovery_trace,
                    ),
                )
                errors.append(
                    CveScanError(
                        product_key=product_key,
                        stage="SCAN_PRODUCT",
                        message=_safe_error_reason(error),
                        retryable=bool(getattr(error, "retryable", False)),
                    )
                )
            finally:
                rows = _reconcile_discovery(evaluation, nvd_assessments, discovered,
                                            self.discovery.rejected if self.discovery else set(),
                                            previous_rows, cancelled=cancellation is not None)
                assessment_rows[product_key] = {(row.cve.cve_id, row.applicability): row for row in rows}
                if evaluation.terminal_status == "COMPLETED":
                    evaluated_products += 1
                    evaluation.discovery_trace["checkpointCompletedAt"] = time.time()
                if cancellation is not None:
                    cancellation.partial_summary = snapshot(True)
                if checkpoint is not None:
                    save(evaluation.terminal_reason_code == "ANALYSIS_CANCELLED"
                         or bool(cancel_event is not None and cancel_event.is_set()))
                if isinstance(self.client,NvdClient): self.client.product_deadline=None
                _notify(
                    progress_callback,
                    phase="SCANNING_PRODUCTS",
                    products_processed=eligible_products,
                    products_total=eligible_total,
                    current_product=software.product,
                    current_version=software.version,
                    product_status=evaluation.cve_result_status,
                )

        summary = _summary(
            scanned_products=inventory.product_count,
            unique_products=len(unique_products),
            eligible_products=eligible_products,
            evaluated_products=evaluated_products,
            products_with_cpe=products_with_cpe,
            products_without_cpe=products_without_cpe,
            ambiguous_cpe_matches=ambiguous,
            assessments=all_assessments(),
            errors=errors,
            product_evaluations=product_evaluations,
        )
        LOGGER.info(
            "CVE scan completed: confirmed=%s, possible=%s, not_evaluated=%s",
            summary.confirmed_vulnerabilities,
            summary.possible_vulnerabilities,
            summary.not_evaluated,
        )
        summary.telemetry = {
            **metric_delta(),
            "cveScanSeconds": time.perf_counter() - scan_started,
            "applicabilityEvaluationSeconds": applicability_seconds,
            "providerErrors": summary.api_errors,
            "independentDiscoverySeconds": discovery_seconds,
            "cpeResolutionSeconds": mapping_seconds,
        }
        if self.discovery is not None:
            summary.telemetry["discoverySnapshots"] = self.discovery.revisions
        if checkpoint is not None: checkpoint.save(summary)
        return summary


def empty_summary(
    scan_complete: bool = False,
    message: str | None = None,
) -> CveScanSummary:
    """Return an empty CVE summary for skipped or failed scans."""

    errors = []
    if message:
        errors.append(
            CveScanError(
                product_key=None,
                stage="CVE_SCAN",
                message=message,
                retryable=True,
            )
        )
    return CveScanSummary(
        scanned_products=0,
        unique_products=0,
        eligible_products=0,
        evaluated_products=0,
        coverage_percent=0.0,
        coverage_complete=False,
        products_with_cpe=0,
        products_without_cpe=0,
        ambiguous_cpe_matches=0,
        confirmed_vulnerabilities=0,
        possible_vulnerabilities=0,
        not_evaluated=0,
        api_errors=len(errors),
        assessments=[],
        errors=errors,
        scan_complete=scan_complete,
        product_evaluations=[],
    )


def _assess(
    software: SoftwareProduct,
    cpe,
    record: CveRecord,
    raw_data: dict[str, Any] | None,
    review_prerequisites: bool = False,
    version=None,
) -> CveAssessment:
    """Create an applicability assessment."""

    result = evaluate_applicability_result(
        software,
        cpe,
        record,
        raw_data,
        version=version,
    )
    applicability = (ApplicabilityStatus.POSSIBLY_AFFECTED
                     if review_prerequisites and result.status == ApplicabilityStatus.NOT_EVALUATED
                     and result.has_vulnerable_match else result.status)
    LOGGER.debug("CVE applicability: %s = %s", record.cve_id, result.status.value)
    return CveAssessment(
        software=software,
        cpe=cpe,
        cve=record,
        applicability=applicability,
        reason=result.reason,
        confidence=result.confidence,
        matched_criteria=result.matched_criteria,
        reason_code=result.reason_code,
        operating_system=read_environment(raw_data, OS_KEYS),
        version_constraints=result.version_constraints,
    )


def _summary(
    scanned_products: int,
    unique_products: int,
    eligible_products: int,
    evaluated_products: int,
    products_with_cpe: int,
    products_without_cpe: int,
    ambiguous_cpe_matches: int,
    assessments: list[CveAssessment],
    errors: list[CveScanError],
    product_evaluations: list[CveProductEvaluation],
) -> CveScanSummary:
    """Build a scan summary from assessments."""

    confirmed = sum(
        1
        for item in assessments
        if item.applicability == ApplicabilityStatus.AFFECTED
    )
    possible = sum(
        1
        for item in assessments
        if item.applicability == ApplicabilityStatus.POSSIBLY_AFFECTED
    )
    not_evaluated = sum(
        1
        for item in assessments
        if item.applicability == ApplicabilityStatus.NOT_EVALUATED
    )
    coverage_percent = 0.0
    if eligible_products:
        coverage_percent = round((evaluated_products / eligible_products) * 100, 1)
    return CveScanSummary(
        scanned_products=scanned_products,
        unique_products=unique_products,
        eligible_products=eligible_products,
        evaluated_products=evaluated_products,
        coverage_percent=coverage_percent,
        coverage_complete=eligible_products > 0 and evaluated_products == eligible_products and not errors and not not_evaluated,
        products_with_cpe=products_with_cpe,
        products_without_cpe=products_without_cpe,
        ambiguous_cpe_matches=ambiguous_cpe_matches,
        confirmed_vulnerabilities=confirmed,
        possible_vulnerabilities=possible,
        not_evaluated=not_evaluated,
        api_errors=len(errors),
        assessments=assessments,
        errors=errors,
        scan_complete=len(errors) == 0,
        product_evaluations=product_evaluations,
    )


def _reconcile_discovery(evaluation, nvd, discovered, rejected, previous, *, cancelled):
    """Keep NVD trace separate from final version applicability."""
    original_terminal = evaluation.terminal_status
    status = evaluation.provider_query_status
    if cancelled or evaluation.discovery_trace.get("nvdMalformedRows"):
        status = "PARTIAL" if status in {"PARTIAL", "SUCCESS"} else status
    if status == "SUCCESS":
        status = "COMPLETE" if nvd else "EMPTY"
    if status == "NOT_RUN":
        status = "FAILED" if evaluation.product_mapping_status == "FAILED" else "NOT_ATTEMPTED"
    lookups = [{"provider": "NVD", "status": status, "records": len(nvd),
                "scope": evaluation.discovery_trace.get("providerQueryMode"),
                "reason": evaluation.terminal_reason_code}]
    if discovered:
        lookups.extend(discovered.lookups)
    evaluation.discovery_trace["productDiscovery"] = {
        "identified": evaluation.product_mapping_status == "SUCCESS" or bool(discovered and discovered.identity),
        "family": discovered.identity.family if discovered and discovered.identity else None,
        "nvdTerminalStatus": "NOT_EVALUATED" if evaluation.mapping_source == "SCOPED_PRODUCT_INDEX" else original_terminal,
        "nvdMapped": evaluation.product_mapping_status == "SUCCESS" and evaluation.mapping_source != "SCOPED_PRODUCT_INDEX",
        "lookups": lookups,
    }
    rows = merge_assessments(nvd, discovered.rows if discovered else [], rejected)
    if status not in {"COMPLETE", "EMPTY"}:
        evaluated_ids = {row.cve.cve_id for row in rows} | rejected
        rows.extend(row for row in previous if row.cve.cve_id not in evaluated_ids)
    relevant = [row for row in rows if row.reason_code != "PRODUCT_MISMATCH_CONFIRMED"]
    evaluation.discovery_trace["productDiscovery"]["candidateRelationships"] = len(relevant)
    evaluation.discovery_trace["productDiscovery"]["resolvedRelationships"] = sum(
        row.applicability in {ApplicabilityStatus.AFFECTED, ApplicabilityStatus.NOT_AFFECTED} for row in relevant
    )
    alternate = next((lookup for lookup in lookups if lookup["status"] in {"COMPLETE", "EMPTY"}
                      and lookup.get("applicabilityScopeComplete") is True), None)
    trace = evaluation.discovery_trace
    scoped_nvd = (status in {"COMPLETE", "EMPTY"} and trace.get("providerQueryMode") == "INSTALLED_VERSION"
                  and trace.get("releaseCoverage", {}).get("provider") == "NVD"
                  and trace.get("installedVersionCatalogued") is True
                  and trace.get("catalogState") in {"FRESH", "SYNCHRONIZED"}
                  and (not nvd or any(row.reason_code != "PRODUCT_MISMATCH_CONFIRMED" for row in nvd)))
    if not rows and not nvd and not alternate and not scoped_nvd:
        return rows
    if alternate and discovered.identity:
        identity = discovered.identity
        trace["releaseCoverage"] = {
            "provider": alternate["provider"], "family": identity.family,
            "version": identity.version.interpreted, "platform": identity.operating_system,
            "rawVersion": evaluation.version,
            "architecture": identity.architecture, "package": identity.package,
            "revision": alternate["revision"], "snapshotAt": alternate["snapshotAt"],
        }
    # A match establishes the individual finding. The installation needs
    # separate proof that the source covered its release and platform.
    complete_lookup = scoped_nvd or alternate
    if status == "COMPLETE" and not scoped_nvd and original_terminal == "COMPLETED":
        trace["productDiscovery"]["nvdTerminalStatus"] = "PARTIAL"
    prior = (evaluation.terminal_status, evaluation.terminal_reason_code, evaluation.failure_stage, evaluation.failure_reason)
    _complete_evaluation(evaluation, rows, strict=True)
    if (alternate or scoped_nvd) and not rows and not cancelled:
        evaluation.version_evaluation_status = "SUCCESS"
        evaluation.terminal_status = "COMPLETED"
        evaluation.terminal_reason_code = "EVALUATION_COMPLETED"
        evaluation.cve_result_status = "NO_KNOWN_VULNERABILITIES"
    if cancelled or not complete_lookup:
        evaluation.terminal_status, evaluation.terminal_reason_code, evaluation.failure_stage, evaluation.failure_reason = prior
        if prior[0] == "COMPLETED" or evaluation.confirmed_cves or evaluation.possible_cves:
            evaluation.terminal_status = "PARTIAL"
        if prior[0] == "COMPLETED":
            evaluation.terminal_reason_code = "ADVISORY_VERSION_SCOPE_UNAVAILABLE"
            evaluation.failure_stage = "PRODUCT_SCOPE"
            evaluation.failure_reason = "The NVD lookup did not establish coverage for this installed release"
        elif not cancelled and status == "NOT_ATTEMPTED" and evaluation.confirmed_cves and not evaluation.possible_cves:
            evaluation.terminal_reason_code = "ADVISORY_VERSION_SCOPE_UNAVAILABLE"
            evaluation.failure_reason = "The advisory proves this finding but lacks full release coverage"
        elif not cancelled and status == "NOT_ATTEMPTED" and evaluation.possible_cves and not evaluation.confirmed_cves:
            evaluation.terminal_reason_code = next(row.reason_code for row in rows
                                                   if row.applicability == ApplicabilityStatus.POSSIBLY_AFFECTED)
            evaluation.failure_stage = "VERSION_EVALUATION"
            evaluation.failure_reason = "The candidate requires additional applicability evidence"
        evaluation.version_evaluation_status = "PARTIAL"
        if evaluation.cve_result_status == "NO_KNOWN_VULNERABILITIES":
            evaluation.cve_result_status = "NOT_EVALUATED"
    if evaluation.terminal_status == "COMPLETED":
        evaluation.failure_stage = None
        evaluation.failure_reason = None
    return rows


def _complete_evaluation(
    evaluation: CveProductEvaluation,
    assessments: list[CveAssessment],
    *, malformed_rows: bool = False,
    strict: bool = True,
) -> None:
    """Finalize version and result stages from parsed CVE assessments."""

    evaluation.applicability_reason_counts = dict(Counter(item.reason_code for item in assessments if item.reason_code))
    incomplete = malformed_rows or not assessments
    unresolved_statuses = {ApplicabilityStatus.NOT_EVALUATED}
    if strict:
        unresolved_statuses.add(ApplicabilityStatus.POSSIBLY_AFFECTED)
    evaluation.version_evaluation_status = (
        "PARTIAL"
        if incomplete or any(
            item.applicability in unresolved_statuses
            for item in assessments
        )
        else "SUCCESS"
    )
    evaluation.confirmed_cves = len(
        {
            item.cve.cve_id
            for item in assessments
            if item.applicability == ApplicabilityStatus.AFFECTED
        }
    )
    evaluation.possible_cves = len(
        {
            item.cve.cve_id
            for item in assessments
            if item.applicability == ApplicabilityStatus.POSSIBLY_AFFECTED
        }
    )
    evaluation.not_affected_cves = len(
        {
            item.cve.cve_id
            for item in assessments
            if item.applicability == ApplicabilityStatus.NOT_AFFECTED
        }
    )
    if evaluation.confirmed_cves:
        evaluation.cve_result_status = "CONFIRMED"
    elif evaluation.possible_cves:
        evaluation.cve_result_status = "POSSIBLE"
    elif evaluation.version_evaluation_status == "PARTIAL":
        evaluation.cve_result_status = "NOT_EVALUATED"
    else:
        evaluation.cve_result_status = "NO_KNOWN_VULNERABILITIES"
    if evaluation.version_evaluation_status == "PARTIAL":
        unresolved = next(
            (
                item
                for item in assessments
                if item.applicability in unresolved_statuses
            ),
            None,
        )
        evaluation.terminal_status = "PARTIAL"
        evaluation.terminal_reason_code = (unresolved.reason_code if unresolved else None) or (
            "NO_CVE_ROWS" if not assessments and not malformed_rows else "APPLICABILITY_INCOMPLETE")
        evaluation.failure_stage = "VERSION_EVALUATION"
        evaluation.failure_reason = unresolved.reason if unresolved else (
            "Provider returned no CVE rows in the evaluated source scope"
            if not malformed_rows else "Provider returned rows that could not be evaluated")
    else:
        evaluation.terminal_status = "COMPLETED"
        evaluation.terminal_reason_code = (
            CveTerminalReason.EVALUATION_COMPLETED.value
        )


def _mark_terminal_failure(
    evaluation: CveProductEvaluation,
    *,
    stage: str,
    reason: str,
    retryable: bool = False,
    terminal_status: str = "NOT_EVALUATED",
    reason_code: CveTerminalReason = (
        CveTerminalReason.NO_AUTHORITATIVE_MAPPING
    ),
) -> None:
    """Finalize an auditable product outcome that did not reach evaluation."""

    evaluation.cve_result_status = "NOT_EVALUATED"
    evaluation.terminal_status = terminal_status
    evaluation.terminal_reason_code = reason_code.value
    evaluation.failure_stage = stage
    evaluation.failure_reason = reason
    evaluation.retryable = retryable


def _ineligible_reason(software: SoftwareProduct) -> str:
    """Explain why a normalized inventory row cannot enter CVE matching."""

    if (
        software.confidence < MINIMUM_SOFTWARE_CONFIDENCE
        and not software.discovery_eligible
    ):
        return "Normalization confidence is below the CVE eligibility threshold"
    if not software.version:
        return "Installed version is missing"
    return "Normalized product identity is missing"


def _ineligible_reason_code(
    software: SoftwareProduct,
) -> CveTerminalReason:
    """Classify permanent identity gaps without guessing product mappings."""

    if not software.version:
        return CveTerminalReason.VERSION_UNAVAILABLE
    identity = f"{software.vendor} {software.product}".casefold()
    if re.search(r"\b(?:internal|custom|in-house|proprietary)\b", identity):
        return CveTerminalReason.CUSTOM_OR_INTERNAL_SOFTWARE
    if re.search(
        r"\b(?:helper|updater|add-in|runtime|redistributable|driver package)\b",
        identity,
    ):
        return CveTerminalReason.UNSUPPORTED_COMPONENT
    return CveTerminalReason.NO_AUTHORITATIVE_MAPPING


def _provider_reason_code(
    error: Exception,
    trace: dict[str, Any],
) -> CveTerminalReason:
    """Classify transient provider failures independently from identity gaps."""

    if getattr(error,"reason_code",None)=="PRODUCT_DEADLINE_EXCEEDED":
        return CveTerminalReason.PRODUCT_DEADLINE_EXCEEDED
    if isinstance(error, NvdRequestError) and error.status_code == 429:
        return CveTerminalReason.PROVIDER_RATE_LIMIT
    if trace.get("catalogState") == "STALE":
        return CveTerminalReason.PROVIDER_STALE
    return CveTerminalReason.PROVIDER_ERROR


def _normalization_stage_status(software: SoftwareProduct) -> str:
    """Translate normalization confidence to a pipeline stage result."""

    if software.confidence >= 95:
        return "SUCCESS"
    if software.confidence >= 60:
        return "PARTIAL"
    if software.discovery_eligible:
        return "DISCOVERY_CANDIDATE"
    return "FAILED"


def _safe_error_reason(error: Exception) -> str:
    """Return structured provider diagnostics without response bodies."""

    if isinstance(error, NvdRequestError):
        endpoint = error.endpoint_label or "UNKNOWN"
        status = f" HTTP {error.status_code}" if error.status_code else ""
        return f"NVD {endpoint}{status}"
    return f"{type(error).__name__}: CVE evaluation stage failed"


def _notify(
    callback: CveProgressCallback | None,
    **details: Any,
) -> None:
    """Emit best-effort progress without allowing UI failures to stop scans."""

    if callback is None:
        return
    try:
        callback(details)
    except Exception:
        LOGGER.exception("CVE progress callback failed")


def _deduplicate(products: list[SoftwareProduct]) -> list[SoftwareProduct]:
    """Coalesce corroborating observations without merging installations."""

    unique: dict[str, SoftwareProduct] = {}
    for product in products:
        unique.setdefault(_product_key(product), product)
    return list(unique.values())


def _is_eligible(software: SoftwareProduct) -> bool:
    """Return whether a product has enough data for CVE evaluation."""

    return bool(
        software.normalized_product
        and software.version
        and (
            software.confidence >= MINIMUM_SOFTWARE_CONFIDENCE
            or software.discovery_eligible
        )
    )
