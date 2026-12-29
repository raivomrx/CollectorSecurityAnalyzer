"""Regression for broad NVD retrieval, from installation to customer HTML."""

from analyzer import AnalysisContext, _cve_analysis_metadata
from csa_console.pipeline import ConsoleAnalysisPipeline
from csa_console.submission import SubmissionService
from csa_lab.unified_report import UnifiedReportGenerator
from cve.cache import NvdCache
from cve.cpe_resolver import CpeResolver, build_cpe23
from cve.discovery import ProductDiscovery
from cve.exceptions import NvdRequestError
from cve.service import CveService
from software.inventory import build_inventory
from tests.test_console_sprint5 import Sprint5TestCase
from tests.test_product_discovery import _OS, _registration


class FixtureNvd:
    def __init__(self, count, reason, *, exact=False):
        self.count, self.reason, self.exact = count, reason, exact
        self.queries = []

    def get_cpes(self, params):
        release = "3.7.7" if self.exact else "3.7.6"
        return [{"cpe": {"cpeName": build_cpe23("a", "audacityteam", "audacity", release),
                        "titles": [{"lang": "en", "title": "Audacity"}], "deprecated": False}}]

    def get_cves(self, params):
        self.queries.append(params)
        if self.reason == "FAILED":
            raise NvdRequestError("Synthetic outage")
        records = []
        for index in range(self.count):
            family = "other" if self.reason == "PRODUCT_MISMATCH_CONFIRMED" else "audacity"
            version = "3.7.6"
            if self.reason in {"MIXED", "CONFIRMED"}:
                version = "3.7.7" if index == 0 else "-"
            criteria = build_cpe23("a", "audacityteam", family, version)
            records.append({"cve": {"id": f"CVE-2099-{12340 + index}", "configurations": [
                {"cpeMatch": [{"criteria": criteria, "vulnerable": True}]}
            ]}})
        return records


class ZeroResultTests(Sprint5TestCase):
    def scan(self, source, os_data=_OS, *, discovery=True):
        source.cache = NvdCache(self.storage.root / f"nvd-{source.exact}.sqlite")
        inventory = build_inventory([_registration("Audacity 3.7.7", "Audacity Team", "3.7.7")],
                                    self.storage.root / "unknown.log")
        resolver = CpeResolver(client=source)
        index = ProductDiscovery(self.storage.root) if discovery else None
        summary = CveService(client=source, resolver=resolver, discovery=index).scan_inventory(inventory, os_data)
        return _cve_analysis_metadata(AnalysisContext(os_data, inventory, cve_summary=summary))

    def render(self, metadata, submission="SUB-ZERO-TEST"):
        service = SubmissionService(self.storage)
        aid, session = self.assessment.assessment_id, self.session.session_id
        nonce = service.request_nonce(aid, session, submission, self.token, "127.0.0.1")
        _, package, _ = service.accept(assessment_id=aid, session_id=session, submission_id=submission,
            enrollment_token=self.token, nonce=nonce, source_address="127.0.0.1",
            archive_bytes=self.package(submission, nonce).read_bytes())
        ConsoleAnalysisPipeline(self.storage).analyze(package)
        findings = self.storage.read_json(aid, "findings", submission + ".json")
        findings.update(cveSummary=metadata, cveAnalysisStatus=metadata["status"])
        self.storage.write_json(aid, ("findings", submission + ".json"), findings)
        return UnifiedReportGenerator(self.storage).generate(aid).read_text(encoding="utf-8")

    def worklist(self):
        data = self.storage.read_json(self.assessment.assessment_id, "reports", "unified", "intelligence-worklist.json")
        return [gap for family in data["families"] for gap in family["instanceGaps"]]

    def test_family_exclusions_never_prove_release_coverage(self):
        for reason in ("PRODUCT_MISMATCH_CONFIRMED", "VERSION_OUTSIDE_RANGE"):
            for count in (1, 2, 8):
                with self.subTest(reason=reason, count=count):
                    source = FixtureNvd(count, reason)
                    result = self.scan(source)
                    row, = result["softwareResults"]
                    pipe = row["cvePipeline"]
                    self.assertEqual(pipe["applicabilityReasonCounts"], {reason: count})
                    self.assertEqual(pipe["terminalStatus"], "PARTIAL")
                    self.assertEqual(row["cveEvaluationStatus"], "NOT_EVALUATED")
                    self.assertEqual(result["successfullyEvaluatedProducts"], 0)
                    self.assertIn("virtualMatchString", source.queries[0])
                    self.assertEqual(self.scan(source, discovery=False)["successfullyEvaluatedProducts"], 0)

    def test_family_exclusions_stay_in_the_worklist(self):
        for reason in ("PRODUCT_MISMATCH_CONFIRMED", "VERSION_OUTSIDE_RANGE"):
            for count in (1, 2, 8):
                result = self.scan(FixtureNvd(count, reason))
                html = self.render(result, f"SUB-{reason}-{count}")
                self.assertNotIn('data-label="CVE status">No known vulnerabilities found', html)
                self.assertIn("Audacity", html.split('id="software-inventory"')[1])
                self.assertTrue(any("Audacity" in gap["product"] and gap["owner"] == "CSA" for gap in self.worklist()))
                self.assertNotIn("technical-worklist", html)

    def test_exact_fresh_windows_release_can_prove_zero(self):
        source = FixtureNvd(0, "EMPTY", exact=True)
        result = self.scan(source)
        self.assertEqual(source.queries, [{"cpeName": build_cpe23("a", "audacityteam", "audacity", "3.7.7")}])
        self.assertEqual(result["successfullyEvaluatedProducts"], 1)
        html = self.render(result)
        self.assertIn('data-label="CVE status">No known vulnerabilities found', html)
        self.assertIn(source.queries[0]["cpeName"], html)
        self.assertIn("Windows 11", html)

    def test_legacy_family_zero_is_removed_from_the_report_and_coverage(self):
        result = self.scan(FixtureNvd(0, "EMPTY", exact=True))
        trace = result["softwareResults"][0]["cvePipeline"]["discoveryTrace"]
        trace.pop("releaseCoverage")
        trace["providerQueryMode"] = "FAMILY_RANGE"
        html = self.render(result)
        self.assertNotIn('data-label="CVE status">No known vulnerabilities found', html)
        self.assertTrue(any("Audacity" in gap["product"] for gap in self.worklist()))
        model = UnifiedReportGenerator(self.storage).build_model(self.assessment.assessment_id)
        self.assertEqual(model["cve"]["successfullyEvaluatedProducts"], 0)
        self.assertFalse(model["cve"]["coverageComplete"])

    def test_confirmed_family_hit_needs_release_coverage(self):
        self.check_confirmed_coverage(exact=False)

    def test_confirmed_release_hit_completes_coverage(self):
        self.check_confirmed_coverage(exact=True)

    def check_confirmed_coverage(self, *, exact):
        source = FixtureNvd(1, "CONFIRMED", exact=exact)
        result = self.scan(source)
        expected = "COMPLETED" if exact else "PARTIAL"
        row, = result["softwareResults"]
        self.assertEqual(row["cvePipeline"]["terminalStatus"], expected)
        self.assertEqual(result["successfullyEvaluatedProducts"], int(exact))
        self.assertEqual(result["confirmedCveIds"], ["CVE-2099-12340"])
        self.assertEqual(len(source.queries), 1)
        self.assertIn("cpeName" if exact else "virtualMatchString", source.queries[0])
        html = self.render(result)
        self.assertIn('data-label="CVE status">1 confirmed', html)
        self.assertIn("https://nvd.nist.gov/vuln/detail/CVE-2099-12340", html)
        worklist = self.worklist()
        self.assertEqual(any("Audacity" in gap["product"] for gap in worklist), not exact)
        if not exact:
            self.assertEqual(worklist[0]["owner"], "CSA")
            self.assertEqual(self.scan(source, discovery=False)["successfullyEvaluatedProducts"], 0)

    def test_legacy_family_positive_keeps_the_finding_but_loses_full_coverage(self):
        result = self.scan(FixtureNvd(1, "CONFIRMED", exact=True))
        trace = result["softwareResults"][0]["cvePipeline"]["discoveryTrace"]
        # A stored exact CPE is insufficient if the actual request covered only the family.
        trace["providerQueryMode"] = "FAMILY_RANGE"
        html = self.render(result)
        self.assertIn('data-label="CVE status">1 confirmed', html)
        self.assertIn("https://nvd.nist.gov/vuln/detail/CVE-2099-12340", html)
        self.assertTrue(any("Audacity" in gap["product"] for gap in self.worklist()))
        model = UnifiedReportGenerator(self.storage).build_model(self.assessment.assessment_id)
        self.assertEqual(model["cve"]["successfullyEvaluatedProducts"], 0)
        self.assertFalse(model["cve"]["coverageComplete"])

    def test_positive_with_unresolved_candidate_keeps_id_and_reference(self):
        result = self.scan(FixtureNvd(2, "MIXED"))
        html = self.render(result)
        self.assertIn('data-label="CVE status">1 confirmed', html)
        self.assertIn("https://nvd.nist.gov/vuln/detail/CVE-2099-12340", html)
        self.assertIn("CVE-2099-12341", {c["cveId"] for gap in self.worklist() for c in gap["candidates"]})

    def test_failure_and_missing_platform_do_not_prove_zero(self):
        failed = self.scan(FixtureNvd(0, "FAILED", exact=True))
        unknown = self.scan(FixtureNvd(0, "EMPTY", exact=True), {})
        for result in (failed, unknown):
            self.assertEqual(result["successfullyEvaluatedProducts"], 0)
            self.assertEqual(result["softwareResults"][0]["cveEvaluationStatus"], "NOT_EVALUATED")

    def test_confirmed_hit_with_missing_platform_stays_partial(self):
        result = self.scan(FixtureNvd(1, "CONFIRMED", exact=True), {})
        self.assertEqual(result["confirmedCveIds"], ["CVE-2099-12340"])
        self.assertEqual(result["successfullyEvaluatedProducts"], 0)
        self.assertEqual(result["softwareResults"][0]["cvePipeline"]["terminalStatus"], "PARTIAL")
