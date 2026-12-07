"""CVE coverage regressions using synthetic observations and frozen source shapes."""
from dataclasses import replace
import tempfile
from pathlib import Path
from threading import Event
import unittest
from unittest.mock import patch

from cve.applicability import evaluate_applicability_result
from cve.checkpoint import ProductCheckpoint
from cve.client import NvdClient
from cve.cpe_resolver import CpeResolver
from cve.exceptions import CveProductDeadline, CveScanCancelled, NvdRequestError
from cve.models import ApplicabilityStatus, CveAssessment
from cve.service import CveService
from software.intelligence_worklist import intelligence_worklist
from software.inventory import build_inventory
from software.models import SoftwareInventory
from software.package_identity import _catalog
from software.scope import coverage_bridge
from software.version import installed_version_evidence
from tests.test_cve_engine import _software, _cpe, _cve_record
from tests.test_nvd_client import _MemoryCache, _Response, _Session


class CoverageTests(unittest.TestCase):
    def test_exact_package_codes_verify_four_dotnet_releases_and_bundle_scope(self):
        labels = {
            "CORE_RUNTIME": ".NET Runtime", "HOST": ".NET Host",
            "HOST_RESOLVER": ".NET Host FX Resolver",
            "DESKTOP_RUNTIME": "Windows Desktop Runtime", "DESKTOP_BUNDLE": "Windows Desktop Runtime",
        }
        cases = []
        for release, manifest in _catalog().items():
            for code, package in manifest["packages"].items():
                bundle = package["role"] == "DESKTOP_BUNDLE"
                cases.append(dict(displayName=f"Microsoft {labels[package['role']]} - {release} (x64)",
                    publisher="Microsoft Corporation", displayVersion=package["version"],
                    architecture="x86" if bundle else "AMD64", scope="MACHINE", uninstallKey=code))
        with tempfile.TemporaryDirectory() as path:
            inventory = build_inventory([*cases, cases[0]], Path(path) / "unknown.json")
            self.assertEqual(inventory.raw_record_count, 21)
            self.assertEqual(len(inventory.observations), 21)
            self.assertEqual(len(inventory.products), 20)
            self.assertEqual(sum(p.observation_count for p in inventory.products), 21)
            resolver = CpeResolver()
            for product in inventory.products:
                package = product.normalization_trace["packageIdentity"]
                self.assertEqual(installed_version_evidence(product).interpreted, package["release"])
                self.assertEqual(product.architecture, "x64")
                if package["role"] == "DESKTOP_BUNDLE":
                    self.assertEqual(product.component_scope["classification"], "PACKAGING_ARTIFACT")
                    self.assertFalse(product.component_scope["inheritsApplicability"])
                cpe = resolver.resolve_with_trace(product, {"OS": "Windows 11"}).candidate
                self.assertEqual(bool(cpe), package["role"] == "CORE_RUNTIME")
            maliciously_mixed = {**cases[4], "displayName": "Microsoft Windows Desktop Runtime - 8.0.19 (x64)"}
            mismatched = build_inventory([maliciously_mixed], Path(path) / "unknown.json").products[0]
            self.assertIsNone(installed_version_evidence(mismatched).interpreted)

    def test_counting_bridge_preserves_unresolved_distinct_instances_and_priority(self):
        rows = [
            {"displayName": name, "observationCount": observations, "componentScope": {"classification": scope},
             "cvePipeline": {"eligibilityStatus": eligible, "terminalStatus": state}}
            for name, observations, scope, eligible, state in (
                ("VirtualCloneDrive", 2, "INDEPENDENT_PRODUCT", "ELIGIBLE", "NOT_EVALUATED"),
                ("Node.js", 1, "INDEPENDENT_PRODUCT", "ELIGIBLE", "PARTIAL"),
                ("Python Standard Library", 1, "UNRESOLVED_COMPONENT", "NOT_ELIGIBLE", "NOT_ELIGIBLE"),
                ("Synthetic Installer Bundle", 1, "PACKAGING_ARTIFACT", "ELIGIBLE", "NOT_EVALUATED"),
                ("Synthetic Completed", 1, "INDEPENDENT_COMPONENT", "ELIGIBLE", "COMPLETED"),
            )
        ]
        endpoints = [{"softwareResults": rows}, {"softwareResults": rows[-1:]}]
        result = coverage_bridge(endpoints)
        self.assertEqual((result["rawObservations"], result["reportedInstances"]), (7, 6))
        self.assertEqual((result["kpiA"]["completed"], result["kpiA"]["total"]), (2, 5))
        self.assertEqual((result["kpiB"]["completed"], result["kpiB"]["total"]), (2, 5))
        self.assertEqual(result["unresolvedCandidates"], 1)
        grouped = {row["canonicalProduct"]: row for row in intelligence_worklist(endpoints)}
        self.assertFalse(grouped["VirtualCloneDrive"]["securityRelevance"])
        self.assertTrue(grouped["Node.js"]["securityRelevance"])
        self.assertTrue(grouped["Python Standard Library"]["securityRelevance"])

    def test_cna_range_can_resolve_na_but_cannot_replace_platform_or_prerequisite(self):
        software = _software()
        cpe = _cpe()
        match = {"vulnerable": True, "criteria": "cpe:2.3:a:google:chrome:-:*:*:*:*:windows:*:*"}
        record = replace(_cve_record([{"nodes": [{"cpeMatch": [match]}]}]),
            source_identifier="assigner@example.invalid", affected=[{
                "source": "assigner@example.invalid", "affectedData": [{
                    "vendor": software.normalized_vendor, "product": software.normalized_product,
                    "platforms": ["Windows"], "defaultStatus": "unaffected",
                    "versions": [{"version": "140.0.0.0", "lessThan": "145.0.0.0", "status": "affected"}],
                }]
            }])
        windows = {"OS": "Windows 11"}
        result = evaluate_applicability_result(software, cpe, record, windows)
        self.assertEqual((result.status, result.reason_code), (ApplicabilityStatus.AFFECTED, "CNA_STRUCTURED_VERSION"))
        self.assertEqual(evaluate_applicability_result(replace(software, version="145.0.0.0"),
                         cpe, record, windows).status, ApplicabilityStatus.NOT_AFFECTED)
        self.assertEqual(evaluate_applicability_result(software, cpe, record, {}).status, ApplicabilityStatus.NOT_EVALUATED)
        wrong_source = replace(record, source_identifier="different@example.invalid")
        self.assertEqual(evaluate_applicability_result(software, cpe, wrong_source, windows).reason_code, "CPE_VERSION_NA")
        with_prerequisite = replace(record, configurations=[{"operator": "AND", "cpeMatch": [match,
            {"vulnerable": False, "criteria": "cpe:2.3:a:other:prerequisite:*:*:*:*:*:*:*:*"}]}])
        self.assertEqual(evaluate_applicability_result(software, cpe, with_prerequisite, windows).status,
                         ApplicabilityStatus.NOT_EVALUATED)

    def test_incomplete_pagination_keeps_validated_prefix_for_gaps(self):
        first = {"startIndex": 0, "totalResults": 2, "vulnerabilities": [{"cve": {"id": "CVE-2099-1111"}}]}
        second = {"startIndex": 1, "totalResults": 2, "vulnerabilities": first["vulnerabilities"]}
        client = NvdClient(cache=_MemoryCache(), session=_Session([_Response(first), _Response(second)]))
        with self.assertRaises(NvdRequestError) as caught:
            client.get_cves({"resultsPerPage": 1})
        self.assertEqual(caught.exception.partial_items, first["vulnerabilities"])

    def test_resume_cancel_resume_retains_later_completed_checkpoint_rows(self):
        products = [replace(_software(), product=name, normalized_product=name) for name in ("Gap", "Later")]
        calls = []
        class Resolver:
            def resolve(self, software):
                calls.append(software.product)
                return _cpe()
        class Client:
            mode = "first"
            def get_cves(self, params):
                if calls[-1] == "Gap" and self.mode == "first":
                    raise CveProductDeadline()
                if calls[-1] == "Gap" and self.mode == "cancel":
                    raise CveScanCancelled("Interrupted replay")
                return [{}]
        client = Client()
        service = CveService(client=client, resolver=Resolver())
        record = _cve_record([])
        def assess(product, *_):
            return CveAssessment(product, _cpe(), record, ApplicabilityStatus.AFFECTED, "fixture", 95)
        with tempfile.TemporaryDirectory() as path, patch("cve.service.parse_cve_items", return_value=[record]), patch("cve.service._assess", side_effect=assess):
            checkpoint = ProductCheckpoint(Path(path) / "saved.json", "same input")
            inventory = SoftwareInventory(products=products, product_count=2)
            first = service.scan_inventory(inventory, checkpoint=checkpoint)
            self.assertEqual(first.evaluated_products, 1)
            completed_at = first.product_evaluations[-1].discovery_trace["checkpointCompletedAt"]
            client.mode = "cancel"
            with self.assertRaises(CveScanCancelled):
                service.scan_inventory(inventory, cancel_event=Event(), checkpoint=checkpoint)
            retained = next(row for row in checkpoint.load().product_evaluations if row.display_name == "Later")
            self.assertEqual(retained.discovery_trace["checkpointCompletedAt"], completed_at)
            self.assertEqual(retained.terminal_status, "COMPLETED")
            client.mode = "finish"
            calls.clear()
            resumed = service.scan_inventory(inventory, checkpoint=checkpoint)
            self.assertEqual(calls, ["Gap"])
            self.assertEqual((resumed.evaluated_products, resumed.confirmed_vulnerabilities), (2, 2))
