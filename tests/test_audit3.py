"""Synthetic regressions for the AUDIT 3 evidence paths."""
from dataclasses import replace
from datetime import datetime, timedelta, timezone
import json
from pathlib import Path
from tempfile import TemporaryDirectory
from threading import Event
import unittest
from unittest.mock import patch

from analyzer import AnalysisContext, _cve_analysis_metadata
from csa_lab.unified_report import _aggregate_cve, _cve_relationships, _software_remediation
from cve.applicability import evaluate_applicability_result
from cve.cpe_resolver import CpeResolver
from cve.checkpoint import ProductCheckpoint
from cve.client import NvdClient
from cve.exceptions import NvdRequestError
from cve.intelligence_refresh import IntelligenceRefresh, KEV_FILE
from cve.enrichment_models import SourceEnrichment, SourceType
from cve.enrichment_service import VulnerabilityEnrichmentService
from cve.models import ApplicabilityStatus as Status, CveProductEvaluation
from cve.prioritization import PriorityLevel
from cve.providers.cisa_kev import CisaKevProvider
from cve.providers.cve_program import CveProgramProvider
from cve.service import _reconcile_discovery
from cve.discovery import DiscoveryResult
from rules.cve import KnownVulnerabilitiesRule
from software.models import SoftwareInventory
from software.normalizer import normalize_software
from tests.test_cve_enrichment import _affected, _assessment, _kev_record, _Provider, _Response, _Session, _summary
from tests.test_nvd_client import _MemoryCache
from tests.test_sprint521_reporting import _endpoint

def _catalog(*ids):
    return {"catalogVersion": "2099.1", "dateReleased": "2026-01-01T00:00:00Z", "count": len(ids),
            "vulnerabilities": [{"cveID": cve, "vulnerabilityName": "Synthetic"} for cve in ids]}

def _context(summary, enriched):
    inventory = SoftwareInventory(products=[summary.assessments[0].software], product_count=1,
                                  collection_status="SUCCESS")
    return AnalysisContext({}, inventory, cve_summary=summary, cve_enrichment=enriched)


class Audit3EnrichmentTests(unittest.TestCase):
    def test_bad_catalog_preserves_validated_stale_copy_and_unknown_absence(self):
        with TemporaryDirectory() as folder:
            cache = Path(folder) / "kev.json"
            cached = {"cached_at": (datetime.now(timezone.utc) - timedelta(hours=7)).isoformat(),
                      "data": _catalog("CVE-2026-0001")}
            cache.write_text(json.dumps(cached), encoding="utf-8")
            original = cache.read_bytes()
            provider = CisaKevProvider(cache_path=cache, session=_Session([_Response({})]))
            self.assertEqual(provider.exploitation_status("CVE-2026-0001").value, "KNOWN_EXPLOITED")
            self.assertEqual(provider.exploitation_status("CVE-2026-0002").value, "UNKNOWN")
            self.assertEqual(cache.read_bytes(), original)
            self.assertTrue(provider.status().used_stale_cache)

    def test_conflict_precedes_discovery_and_is_p1_even_with_zero_weights(self):
        base = _assessment()
        for state, cna in ((Status.AFFECTED, "unaffected"), (Status.NOT_AFFECTED, "affected")):
            for discovery in ([], [{"provider": "NVD", "state": state.value, "stale": False, "references": []}]):
                with self.subTest(state=state, discovery=bool(discovery)):
                    assessment = replace(base, applicability=state, discovery_evidence=discovery)
                    kev = _Provider(SourceEnrichment(base.cve.cve_id, SourceType.CISA_KEV, kev=_kev_record()))
                    source = SourceEnrichment(base.cve.cve_id, SourceType.CNA,
                                              affected=[_affected(version=base.software.version, status=cna)])
                    cna_provider = _Provider(source)
                    cna_provider.name = "Fixture CNA"
                    summary = _summary([assessment])
                    enriched = VulnerabilityEnrichmentService([kev, cna_provider],
                        prioritization_weights={"KevWeight": 0, "AffectedWeight": 0}).enrich_summary(summary)
                    self.assertEqual(enriched.assessments[0].applicability_resolution.value, "SOURCE_CONFLICT")
                    self.assertEqual(enriched.assessments[0].priority.level, PriorityLevel.P1_IMMEDIATE)
                    metadata = _cve_analysis_metadata(_context(summary, enriched))
                    self.assertEqual(metadata["possibleCveIds"], [base.cve.cve_id])
                    self.assertEqual(metadata["softwareResults"][0]["cveDetails"][0]["sourceResolution"]["status"], "SOURCE_CONFLICT")

    def test_kev_count_and_id_list_share_reportable_scope(self):
        affected = _assessment()
        unknown = replace(affected, applicability=Status.NOT_EVALUATED,
                          cve=replace(affected.cve, cve_id="CVE-2026-0002"))
        with TemporaryDirectory() as folder:
            provider = CisaKevProvider(cache_path=Path(folder) / "kev.json",
                session=_Session([_Response(_catalog(affected.cve.cve_id, unknown.cve.cve_id))]))
            summary = _summary([affected, unknown])
            enriched = VulnerabilityEnrichmentService([provider]).enrich_summary(summary)
            metadata = _cve_analysis_metadata(_context(summary, enriched))
            self.assertEqual(metadata["cisaKevCveIds"], [affected.cve.cve_id])
            self.assertEqual(metadata["cisaKevUniqueCves"], len(metadata["cisaKevCveIds"]))

    def test_held_provider_preserves_kev_and_completed_enrichments(self):
        affected = _assessment()
        next_assessment = replace(affected, cve=replace(affected.cve, cve_id="CVE-2026-0002"))
        release = Event()

        class Slow(_Provider):
            name = "Slow fixture"
            def enrich(self, cve_id):
                if cve_id == next_assessment.cve.cve_id:
                    release.wait(5)
                return SourceEnrichment(cve_id, SourceType.CNA, raw_available=True)

        with TemporaryDirectory() as folder:
            provider = CisaKevProvider(cache_path=Path(folder) / "kev.json", session=_Session([_Response(
                _catalog(affected.cve.cve_id, next_assessment.cve.cve_id))]))
            try:
                result = VulnerabilityEnrichmentService([Slow(None), provider]).enrich_summary(
                    _summary([affected, next_assessment]), timeout=.2)
            finally:
                release.set()
            self.assertEqual([item.kev.cve_id for item in result.assessments],
                             [affected.cve.cve_id, next_assessment.cve.cve_id])
            self.assertEqual(result.interruption, "DEADLINE_EXCEEDED")
            self.assertTrue(any(row.source == SourceType.CNA for row in result.assessments[0].source_enrichments))

    def test_cancelled_run_retains_fixed_catalog_and_critical_cve001(self):
        first = _assessment()
        unknown = replace(first, applicability=Status.NOT_EVALUATED,
                          cve=replace(first.cve, cve_id="CVE-2026-0002"))
        cancelled = Event()

        class CancelProvider(_Provider):
            name = "Cancel fixture"
            def enrich(self, cve_id):
                cancelled.set()
                return None

        with TemporaryDirectory() as folder:
            provider = CisaKevProvider(cache_path=Path(folder) / "kev.json",
                session=_Session([_Response(_catalog(unknown.cve.cve_id))]))
            summary = _summary([first, unknown])
            enriched = VulnerabilityEnrichmentService([CancelProvider(None), provider]).enrich_summary(summary, cancel_event=cancelled)
            self.assertEqual(enriched.interruption, "CANCELLED")
            self.assertEqual(enriched.assessments[1].kev.cve_id, unknown.cve.cve_id)
            finding, = KnownVulnerabilitiesRule().check({}, _context(summary, enriched))
            self.assertEqual((finding.status.value, finding.severity.value), ("FAIL", "CRITICAL"))

    def test_provider_status_failure_preserves_returned_evidence(self):
        first = _assessment()
        evidence = SourceEnrichment(first.cve.cve_id, SourceType.CNA, raw_available=True)

        class BadStatus(_Provider):
            def status(self):
                raise RuntimeError("Status unavailable")

        with self.assertLogs("cve.enrichment_service", level="ERROR"):
            result = VulnerabilityEnrichmentService([BadStatus(evidence)]).enrich_summary(_summary([first]))
        self.assertIn(evidence, result.assessments[0].source_enrichments)
        provider, = result.provider_statuses
        self.assertEqual((provider.checked, provider.state, provider.succeeded), (1, "PARTIAL", False))
        self.assertFalse(result.enrichment_complete)

    def test_second_endpoint_reuses_catalog_and_rechecks_local_version(self):
        first = _assessment()
        fixed = replace(first, applicability=Status.NOT_AFFECTED,
                        software=replace(first.software, version="999.0"))
        with TemporaryDirectory() as folder:
            session = _Session([_Response(_catalog(first.cve.cve_id))])
            kev = CisaKevProvider(cache_path=Path(folder) / "kev.json", session=session)
            for assessment, expected in ((first, 1), (fixed, 0)):
                scan = VulnerabilityEnrichmentService([kev]).enrich_summary(_summary([assessment]))
                self.assertEqual(scan.unique_known_exploited_cves, expected)
            self.assertEqual(session.calls, 1)

    def test_missing_cna_record_and_transport_failure_have_distinct_coverage(self):
        with TemporaryDirectory() as folder:
            first = _assessment()
            for response, expected in ((_Response({}, status_code=404), "NOT_FOUND"),
                                       (_Response({}, status_code=503), "FAILED")):
                kev = CisaKevProvider(cache_path=Path(folder) / "kev.json", session=_Session([_Response(_catalog(first.cve.cve_id))]))
                from cve.providers.cve_program import CveProgramCache
                cna = CveProgramProvider(session=_Session([response]), max_retries=0,
                                         cache=CveProgramCache(Path(folder) / "records.sqlite"))
                scan = VulnerabilityEnrichmentService([kev, cna]).enrich_summary(_summary([first]))
                source = next(item for item in scan.provider_statuses if item.provider == "CVE Program")
                self.assertEqual(source.state, expected)
                self.assertEqual(scan.enrichment_coverage_percent, 0)
                self.assertEqual(scan.unique_known_exploited_cves, 1)

    def test_report_flags_unknown_and_keeps_conflicting_kev_as_p1_review(self):
        endpoint = _endpoint(cves=[{"cveId": "CVE-2026-0001", "severity": "HIGH",
            "matchStatus": "AFFECTED", "cisaKev": True, "sourceResolution": {"status": "SOURCE_CONFLICT"}}])
        endpoint["cveSummary"]["kevCheck"] = {"state": "PARTIAL", "checked": 1, "eligible": 2}
        fleet = _aggregate_cve([endpoint])
        self.assertEqual(fleet["kevDisplay"], "1 found · incomplete")
        self.assertEqual(fleet["cisaKevCveIds"], ["CVE-2026-0001"])
        self.assertEqual(fleet["confirmedUniqueCves"], 0)
        plan = _software_remediation([endpoint], _cve_relationships([endpoint]))
        self.assertEqual(plan[0]["priority"], "P1")
        self.assertIn("Verify applicability", plan[0]["priorityBasis"])
        self.assertEqual(_aggregate_cve([_endpoint()])["kevDisplay"], "Not evaluated")

    def test_cli_and_lab_html_preserve_same_conflict_and_incomplete_kev(self):
        from csa_lab.unified_report import UnifiedReportGenerator
        from report import generate_html_report
        from tests.test_lab_sprint51 import UnifiedReportTests
        base = _assessment()
        case = UnifiedReportTests()
        case.setUp()
        self.addCleanup(case.doCleanups)
        sid = "SUB-AUDIT3-REPORT"
        case._accept_and_analyze(sid)
        case._write_lab_state(1)
        with TemporaryDirectory() as folder:
            path = Path(folder)
            kev = CisaKevProvider(cache_path=path / "kev.json",
                session=_Session([_Response(_catalog(base.cve.cve_id))]))
            cna = _Provider(SourceEnrichment(base.cve.cve_id, SourceType.CNA,
                affected=[_affected(version=base.software.version, status="unaffected")]))
            summary = _summary([base])
            summary.telemetry["enrichmentIncomplete"] = True
            enrichment = VulnerabilityEnrichmentService([kev, cna]).enrich_summary(summary)
            context = _context(summary, enrichment)
            cli = generate_html_report(data={}, audit_findings=[], score=0, software_inventory=context.software_inventory,
                rule_metadata={}, output_path=path / "audit.html", cve_summary=summary,
                cve_enrichment=enrichment).read_text(encoding="utf-8")
        filename = sid + ".json"
        aid = case.assessment.assessment_id
        stored = case.storage.read_json(aid, "findings", filename)
        stored["cveSummary"] = _cve_analysis_metadata(context)
        stored["cveAnalysisStatus"] = stored["cveSummary"]["status"]
        case.storage.write_json(aid, ("findings", filename), stored)
        lab = UnifiedReportGenerator(case.storage).generate(aid).read_text(encoding="utf-8")
        self.assertIn("1 found · incomplete", cli)
        self.assertIn("1 found", lab)
        self.assertNotIn("1 found · incomplete", lab)
        for html in (cli, lab):
            self.assertIn("source conflict", html.casefold())
        self.assertIn("Verify applicability of a CISA KEV vulnerability", lab)


class Audit3IdentityAndFreshnessTests(unittest.TestCase):
    def test_firefox_esr_and_stable_are_separate(self):
        class Catalog:
            def get_cpes(self, _):
                return [{"cpe": {"cpeName": f"cpe:2.3:a:mozilla:{name}:140.2.0:*:*:*:*:*:*:*"}}
                        for name in ("firefox", "firefox_esr")]
        with TemporaryDirectory() as folder:
            mapping = Path(folder) / "empty.json"
            mapping.write_text("{}", encoding="utf-8")
            resolver = CpeResolver(Catalog(), mapping_path=mapping)
            for display, expected in (("Mozilla Firefox 140.2.0 ESR (x64 en-US)", "firefox_esr"),
                                      ("Mozilla Firefox 140.2.0 (x64 en-US)", "firefox")):
                row = normalize_software("Mozilla", display, "140.2.0")
                self.assertEqual(resolver.resolve(row).product, expected)

    def test_java_8_update_criteria_use_same_scheme_as_registration(self):
        base = _assessment()
        criterion = "cpe:2.3:a:oracle:jre:1.8.0:update_471:*:*:*:*:*:*"
        cpe = replace(base.cpe, vendor="oracle", product="jre", cpe_name=criterion)
        record = replace(base.cve, configurations=[{"operator": "OR", "cpeMatch": [{"criteria": criterion, "vulnerable": True}]}])
        for update, raw, expected in ((461, "8.0.4610.11", Status.NOT_AFFECTED), (471, "8.0.4710.9", Status.AFFECTED),
                                      (481, "8.0.4810.10", Status.NOT_AFFECTED), (471, "installer-a", Status.NOT_EVALUATED)):
            software = normalize_software("Oracle Corporation", f"Java 8 Update {update} (64-bit)", raw)
            self.assertEqual(evaluate_applicability_result(software, cpe, record).status, expected)

    def test_failed_query_and_single_exclusion_do_not_confirm_zero(self):
        for coverage, disposition, expected in ((False, Status.NOT_AFFECTED, "NOT_EVALUATED"),
                                                (True, Status.NOT_AFFECTED, "NO_KNOWN_VULNERABILITIES"),
                                                (False, Status.AFFECTED, "CONFIRMED")):
            base = _assessment()
            found = replace(base, applicability=disposition, cve=replace(base.cve, source_identifier="VENDOR"))
            evaluation = CveProductEvaluation("fixture", "Fixture", "1.0", "NORMALIZED", 100, "ELIGIBLE",
                provider_query_status="FAILED", terminal_status="FAILED")
            discovery = DiscoveryResult(None, [found], [{"provider":"VENDOR","status":"COMPLETE",
                "applicabilityScopeComplete":coverage}])
            _reconcile_discovery(evaluation, [], discovery, set(), [], cancelled=False)
            self.assertEqual(evaluation.cve_result_status, expected)
            if not coverage and disposition == Status.NOT_AFFECTED:
                self.assertNotEqual(evaluation.terminal_status, "COMPLETED")

    def test_invalid_nvd_page_does_not_enter_cache(self):
        cache = _MemoryCache()
        client = NvdClient(cache=cache, session=_Session([_Response({"totalResults": 2, "vulnerabilities": []})]),
                           max_retries=0)
        with self.assertRaises(NvdRequestError):
            client.get_cves({})
        self.assertEqual(cache.values, {})

    def test_expired_checkpoint_keeps_evidence_and_original_age(self):
        with TemporaryDirectory() as folder:
            checkpoint = ProductCheckpoint(Path(folder) / "progress.json", "fixture", ttl_seconds=10)
            with patch("cve.checkpoint.time.time", return_value=100):
                checkpoint.save(_summary([_assessment()]))
            with patch("cve.checkpoint.time.time", return_value=111):
                restored = checkpoint.load()
            self.assertTrue(restored.telemetry["checkpointStale"])
            self.assertEqual(restored.telemetry["checkpointSavedAt"], 100)
            self.assertEqual(len(restored.assessments), 1)

    def test_kev_is_due_after_six_hours_without_refreshing_all_sources(self):
        now = [datetime(2026, 12, 21, tzinfo=timezone.utc)]
        calls = []
        with TemporaryDirectory() as folder:
            path = Path(folder)
            def refresh(name, inputs, out, when):
                calls.append(name)
                (out / (KEV_FILE if name == "CISA_KEV" else "vendor_lifecycle_snapshot.json")).write_text(
                    json.dumps({"cached_at": when.isoformat(), "data": _catalog("CVE-2026-0001")}), encoding="utf-8")
            service = IntelligenceRefresh(path, now=lambda: now[0], refresh_provider=refresh, providers=("CISA_KEV", "LIFECYCLE"))
            self.assertTrue(service.start())
            service._worker.join(3)
            now[0] += timedelta(hours=5, minutes=59)
            self.assertFalse(service.start())
            now[0] += timedelta(minutes=1)
            self.assertTrue(service.start())
            service._worker.join(3)
            self.assertEqual(calls, ["CISA_KEV", "LIFECYCLE", "CISA_KEV"])
