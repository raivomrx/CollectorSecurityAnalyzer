"""Verify independent discovery, source resolution and customer review totals."""

from dataclasses import replace
from datetime import datetime, timezone
import gzip
import hashlib
import json
from pathlib import Path
import tempfile
import unittest

from analysis_context import AnalysisContext
from analyzer import _cve_analysis_metadata
from csa_console.pipeline import ConsoleAnalysisPipeline
from csa_console.submission import SubmissionService
from csa_lab.unified_report import UnifiedReportGenerator
from cve.checkpoint import ProductCheckpoint
from cve.discovery import ProductDiscovery, merge_assessments
from cve.discovery_snapshot import MAX_INDEX_BYTES, SOURCE_FILES, load_snapshot, safe_https
from cve.exceptions import CveScanCancelled, NvdRequestError
from cve.models import ApplicabilityStatus as Status, CveAssessment, CveProductEvaluation
from cve.service import CveService, _assess, _complete_evaluation
from software.identity import installation_key
from software.inventory import build_inventory
from tests.test_cve_engine import _cpe, _cve_record, _software


_NOW = datetime(2026, 12, 8, tzinfo=timezone.utc)
_OS = {"OS": "Windows 11"}
_CVE = "CVE-2099-17001"


def _registration(name="Microsoft Visual Studio Code (User)", vendor="Microsoft Corporation",
                  version="1.120.0", **kwargs):
    return {"displayName": name, "publisher": vendor, "displayVersion": version,
            "architecture": "x64", "scope": "MACHINE", "source": "HKLM_UNINSTALL",
            "uninstallKey": "{10000000-0000-0000-0000-000000000001}", **kwargs}


def _affected(product="Visual Studio Code", vendor="Microsoft", **kwargs):
    return {"vendor": vendor, "product": product, "defaultStatus": "unaffected",
            "versions": [{"version": "1.0.0", "lessThan": "1.121.0", "versionType": "semver", "status": "affected"}],
            **kwargs}


class NoCpe:
    def resolve(self, software):
        return None


class ProductDiscoveryTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.path = Path(temporary.name)

    def inventory(self, *rows):
        return build_inventory(rows, self.path / "unknown.log")

    def snapshot(self, provider, families, *, at="2026-12-07T12:01:00+00:00", rejected=()):
        (self.path / SOURCE_FILES[provider]).write_bytes(gzip.compress(json.dumps({
            "schema": 1, "provider": provider, "revision": "b" * 40, "archiveSha256": "a" * 64,
            "snapshotAt": at, "products": families, "rejected": list(rejected),
        }).encode("utf-8")))
        return ProductDiscovery(self.path, now=_NOW)

    def cna(self, *items, rejected=()):
        return self.snapshot("CVE_LIST_CNA", {"vscode": [
            {"id": _CVE, "authority": "microsoft", "affected": list(items),
             "references": ["https://msrc.microsoft.com/", "javascript:alert(1)"]}
        ]}, rejected=rejected)

    @staticmethod
    def scan(inventory, discovery, resolver=None, **options):
        return CveService(client=object(), resolver=resolver or NoCpe(), discovery=discovery).scan_inventory(
            inventory, _OS, **options,
        )

    def test_real_bundled_cna_without_nvd_and_independent_vendor_node_ranges(self):
        index = ProductDiscovery(now=_NOW)
        self.assertEqual(len(index.revisions), 2)
        products = self.inventory(_registration(), _registration("Node.js", "Node.js Foundation", "24.15.0"))
        summary = self.scan(products, index)
        rows = [row for row in summary.assessments if row.applicability == Status.AFFECTED]
        self.assertIn(("CVE-2026-81381", "CVE_LIST_CNA"), {(row.cve.cve_id, row.cve.source_identifier) for row in rows})

        self.assertTrue(any(row.cve.source_identifier == "NODEJS_VENDOR" for row in rows))
        self.assertEqual(summary.products_with_cpe, 0)
        self.assertTrue(all(row.cpe is None for row in rows))

    def test_scoped_source_stops_before_fallback_and_proves_only_its_own_release(self):
        from unittest.mock import Mock

        products = self.inventory(_registration())
        for records, result in (([], "NO_KNOWN_VULNERABILITIES"), (
                [{"id": _CVE, "authority": "microsoft", "affected": [_affected()]}], "CONFIRMED")):
            with self.subTest(result=result):
                discovery = self.snapshot("CVE_LIST_CNA", {"vscode": records})
                discovery.snapshots["CVE_LIST_CNA"]["datasetScope"] = {"completeWindowsReleases": [
                    {"family": "vscode", "version": "1.120.0", "architecture": "x64", "complete": True}
                ]}
                fallback = Mock(spec=NoCpe)
                summary = self.scan(products, discovery, fallback)
                fallback.resolve.assert_not_called()
                self.assertEqual(summary.evaluated_products, 1)
                self.assertEqual(summary.product_evaluations[0].cve_result_status, result)
                other = self.inventory(_registration(version="1.121.0"))
                self.assertEqual(self.scan(other, discovery).evaluated_products, 0)
                discovery.now = datetime(2026, 12, 27, tzinfo=timezone.utc)
                self.assertEqual(self.scan(products, discovery).evaluated_products, 0)
    def test_verified_and_unverified_registrations_stable_when_reversed(self):
        index = self.cna(_affected())
        verified, unverified = _registration(), _registration(uninstallKey="")
        expected = None
        for rows in ((verified, unverified), (unverified, verified)):
            products = self.inventory(*rows)
            summary = self.scan(products, index)
            states = {item.product_key: item.terminal_status for item in summary.product_evaluations}
            match, = summary.assessments
            self.assertEqual(match.applicability, Status.AFFECTED)
            self.assertTrue(match.software.uninstall_key)
            self.assertEqual(len(states), 2)
            if expected:
                self.assertEqual(expected, states)
            expected = states

    def test_disjoint_or_unverified_scope_never_confirms(self):
        cases = [
            (self.cna(_affected(platforms=["Windows arm64"])), _registration(), Status.NOT_AFFECTED),
            (self.cna(_affected(platforms=["Linux"])), _registration(), Status.NOT_AFFECTED),
            (self.cna(_affected(modules=["extension"])), _registration(), Status.POSSIBLY_AFFECTED),
            (self.cna(_affected(cpes=["cpe:2.3:a:microsoft:visual_studio_code:*:*:*:*:insiders:windows:*:*"])),
             _registration(), Status.POSSIBLY_AFFECTED),
            (self.cna(_affected()), _registration(version="1.121.0"), Status.NOT_AFFECTED),
            (self.cna(_affected(), rejected=[_CVE]), _registration(), None),
            (self.cna(_affected()), _registration("Microsoft Visual Studio Code Insiders"), None),
            (self.cna(_affected()), _registration("Microsoft Visual Studio Code Extension"), None),
            (self.cna(_affected()), _registration(vendor="Other Publisher"), None),
        ]
        for index, record, expected in cases:
            with self.subTest(record=record, expected=expected):
                summary = self.scan(self.inventory(record), index)
                self.assertEqual([row.applicability for row in summary.assessments], [expected] if expected else [])
        self.assertIsNone(safe_https("https://user:password@example.invalid/"))

    def test_three_providers_deduplicate_and_conflict_is_reviewed(self):
        node = _registration("Node.js", "Node.js Foundation", "24.0.0")
        window = _affected("Node.js", "The Node.js Project")
        window["versions"] = [{"version": "24.0.0", "lessThan": "24.1.0", "versionType": "semver", "status": "affected"}]
        self.snapshot("CVE_LIST_CNA", {"nodejs": [{"id": _CVE, "authority": "nodejs", "affected": [window]}]})
        vendor = {"id": _CVE, "affected": "24.x", "fixed": "^24.1.0", "platforms": ["all"]}
        discovery = self.snapshot("NODEJS_VENDOR", {"nodejs": [vendor]})
        products = self.inventory(node)
        software, = products.products
        independent = self.scan(products, discovery).assessments
        discovered, = independent
        self.assertEqual(discovered.applicability, Status.AFFECTED)
        nvd = CveAssessment(software, None, replace(_cve_record([]), cve_id=_CVE),
                            Status.AFFECTED, "NVD supports the installed release", 95)
        merged, = merge_assessments([nvd], independent, set())
        self.assertEqual(merged.applicability, Status.AFFECTED)
        self.assertEqual({row["provider"] for row in merged.discovery_evidence}, {"NVD", "CVE_LIST_CNA", "NODEJS_VENDOR"})
        fixed = self.snapshot("NODEJS_VENDOR", {"nodejs": [{**vendor, "fixed": "^24.0.0"}]})
        conflict, = self.scan(products, fixed).assessments
        self.assertEqual((conflict.applicability, conflict.reason_code), (Status.POSSIBLY_AFFECTED, "SOURCE_CONFLICT"))
        self.assertEqual(self.scan(products, fixed).evaluated_products, 0)
        (self.path / SOURCE_FILES["CVE_LIST_CNA"]).unlink()
        vendor_only = ProductDiscovery(self.path, now=_NOW)
        negative, = self.scan(products, vendor_only).assessments
        adjudicated, = merge_assessments([nvd], [negative], set())
        self.assertEqual(adjudicated.applicability, Status.NOT_AFFECTED)

    def test_stale_malformed_empty_and_unattempted_are_distinct(self):
        row = {"id": _CVE, "authority": "microsoft", "affected": [_affected()]}
        products = self.inventory(_registration())
        discovery = self.snapshot("CVE_LIST_CNA", {"vscode": [row]}, at="2026-11-02T00:00:00+00:00")
        summary = self.scan(products, discovery)
        stale, = summary.assessments
        self.assertEqual((stale.applicability, stale.reason_code), (Status.POSSIBLY_AFFECTED, "PROVIDER_STALE"))
        self.assertEqual(summary.evaluated_products, 0)
        good_partial = self.snapshot("CVE_LIST_CNA", {"vscode": [row, {"id": "invalid"}]})
        partial = self.scan(products, good_partial)
        self.assertEqual(partial.assessments[0].applicability, Status.AFFECTED)
        meta = _cve_analysis_metadata(AnalysisContext(_OS, products, cve_summary=partial))["productDiscoveryCoverage"]
        self.assertEqual(meta["lookupStates"], {"PARTIAL": 1})
        empty = self.scan(products, self.snapshot("CVE_LIST_CNA", {"vscode": []}))
        empty_meta = _cve_analysis_metadata(AnalysisContext(_OS, products, cve_summary=empty))["productDiscoveryCoverage"]
        self.assertEqual((empty_meta["lookupStates"], empty.evaluated_products), ({"EMPTY": 1}, 0))
        path = self.path / SOURCE_FILES["CVE_LIST_CNA"]
        path.write_bytes(gzip.compress(b"x" * (MAX_INDEX_BYTES + 1)))
        with self.assertRaises(ValueError):
            load_snapshot(path, "CVE_LIST_CNA")
        bad = self.scan(products, ProductDiscovery(self.path, now=_NOW))
        lookup = bad.product_evaluations[0].discovery_trace["productDiscovery"]["lookups"]
        self.assertEqual({row["provider"]: row["status"] for row in lookup},
                         {"NVD": "NOT_ATTEMPTED", "CVE_LIST_CNA": "FAILED", "NODEJS_VENDOR": "NOT_ATTEMPTED",
                          "MSRC": "FAILED", "OSV": "NOT_ATTEMPTED", "GITHUB_ADVISORY": "NOT_ATTEMPTED",
                          "ENISA_EUVD": "NOT_ATTEMPTED", "DELL_DSA": "NOT_ATTEMPTED", "NVIDIA_BULLETINS": "NOT_ATTEMPTED"})

    def test_nvd_outage_and_cancel_checkpoint_keep_authoritative_hit(self):
        products = self.inventory(_registration())
        index = self.cna(_affected())
        class Error:
            def __init__(self, error):
                self.error = error

            def resolve(self, software):
                raise self.error

        outage = self.scan(products, index, resolver=Error(NvdRequestError("Synthetic outage", endpoint_label="CPES")))
        self.assertEqual(outage.assessments[0].applicability, Status.AFFECTED)
        checkpoint = ProductCheckpoint(self.path / "checkpoint.json", "sources")
        with self.assertRaises(CveScanCancelled) as caught:
            self.scan(products, index, resolver=Error(CveScanCancelled("Synthetic cancellation")), checkpoint=checkpoint)
        self.assertEqual(caught.exception.partial_summary.assessments[0].applicability, Status.AFFECTED)
        saved = checkpoint.load()
        self.assertEqual(saved.assessments[0].discovery_evidence[0]["provider"], "CVE_LIST_CNA")
        self.assertEqual(saved.product_evaluations[0].terminal_status, "PARTIAL")
        resumed = self.scan(products, index, checkpoint=checkpoint)
        # A proven hit survives the outage, but a single advisory cannot prove full coverage.
        self.assertEqual((resumed.evaluated_products, len(resumed.assessments)), (0, 1))
        self.assertEqual(resumed.assessments[0].applicability, Status.AFFECTED)

    def test_strict_possible_candidate_is_incomplete(self):
        software, = self.inventory(_registration()).products
        evaluation = CveProductEvaluation(installation_key(software), software.product, software.version, "NORMALIZED", 100, "ELIGIBLE")
        row = CveAssessment(software, None, _cve_record([]), Status.POSSIBLY_AFFECTED, "Unresolved prerequisite", 40)
        _complete_evaluation(evaluation, [row])
        self.assertEqual((evaluation.terminal_status, evaluation.version_evaluation_status), ("PARTIAL", "PARTIAL"))

    def test_nvd_matched_version_with_unresolved_platform_is_reviewable(self):
        software, cpe = _software(), _cpe()
        criterion = {"criteria": "cpe:2.3:a:google:chrome:*:*:*:*:*:windows:*:*",
                     "versionEndExcluding": "149.0.0.0", "vulnerable": True}
        record = _cve_record([{"nodes": [{"cpeMatch": [criterion]}]}])
        self.assertEqual(_assess(software, cpe, record, {}, True).applicability, Status.POSSIBLY_AFFECTED)
        self.assertEqual(_assess(software, cpe, record, {"OS": "Linux"}, True).applicability, Status.NOT_AFFECTED)
        unknown = _cve_record([{"nodes": [{"cpeMatch": [{**criterion, "versionEndExcluding": "unknown"}]}]}])
        self.assertEqual(_assess(software, cpe, unknown, {}, True).applicability, Status.NOT_EVALUATED)

    def test_120_distinct_review_actions_and_installation_attribution_in_html(self):
        from tests.test_console_sprint5 import Sprint5TestCase

        case = Sprint5TestCase()
        self.addCleanup(case.doCleanups)
        case.setUp()
        inventory = self.inventory(_registration(), _registration(uninstallKey="{10000000-0000-0000-0000-000000000002}"))
        index = self.snapshot("CVE_LIST_CNA", {"vscode": [
            {"id": f"CVE-2099-{17001 + number}", "authority": "microsoft",
             "affected": [_affected(**({"modules": ["Unverified prerequisite"]} if number >= 12 else {}))],
             "cvss": {"baseScore": 9.8 if number >= 12 else 4.0, "baseSeverity": "CRITICAL" if number >= 12 else "MEDIUM"}}
            for number in range(120)
        ]})
        summary = self.scan(inventory, index)
        metadata = _cve_analysis_metadata(AnalysisContext(_OS, inventory, cve_summary=summary))
        self.assertEqual((metadata["confirmedUniqueCves"], metadata["possibleUniqueCves"]), (12, 108))
        submission_id = "SUB-MULTI-SOURCE-REVIEW"
        submissions = SubmissionService(case.storage)
        aid, sid = case.assessment.assessment_id, case.session.session_id
        nonce = submissions.request_nonce(aid, sid, submission_id, case.token, "127.0.0.1")
        _, package, _ = submissions.accept(
            assessment_id=aid, session_id=sid, submission_id=submission_id, enrollment_token=case.token,
            nonce=nonce, source_address="127.0.0.1", archive_bytes=case.package(submission_id, nonce).read_bytes(),
        )
        ConsoleAnalysisPipeline(case.storage).analyze(package)
        filename = f"{submission_id}.json"
        findings = case.storage.read_json(aid, "findings", filename)
        findings.update(cveAnalysisStatus=metadata["status"], cveSummary=metadata)
        case.storage.write_json(aid, ("findings", filename), findings)
        report = UnifiedReportGenerator(case.storage)
        model = report.build_model(aid)
        exposure, = model["vulnerabilityExposure"]
        self.assertEqual((exposure["detected"], exposure["confirmed"], exposure["possible"]), (120, 12, 108))
        self.assertEqual(sum(len(cve["installations"]) for cve in exposure["cves"]), 240)
        self.assertEqual(model["cve"]["confirmedCriticalCves"], 0)
        self.assertEqual(model["cve"]["productDiscoveryCoverage"]["resolvedRelationships"], 24)
        output = report.generate(aid)
        html = output.read_text(encoding="utf-8")
        self.assertIn("Identified CVEs for review</span><strong>120", html)
        self.assertNotIn("<span>Possible CVEs</span>", html)
        self.assertNotIn("<span>Confirmed CVEs</span>", html)
        self.assertIn("Review applicability", html)
        self.assertNotIn(inventory.products[0].uninstall_key, html)
        integrity = json.loads(output.with_suffix(".integrity.json").read_bytes())
        self.assertEqual(integrity["reportDigest"], "sha256:" + hashlib.sha256(output.read_bytes()).hexdigest())
