"""Installation-level CVE and reporting regressions."""

import importlib.util
import json
from dataclasses import replace
from pathlib import Path
import tempfile
from unittest import TestCase
from unittest.mock import patch

from analysis_context import AnalysisContext
from analyzer import _cve_analysis_metadata
from csa_console.pipeline import ConsoleAnalysisPipeline
from csa_console.submission import SubmissionService
from csa_lab.unified_report import UnifiedReportGenerator, _software_matrix
from cve.checkpoint import ProductCheckpoint
from cve.client import NvdClient
from cve.cpe_resolver import CpeResolver
from cve.exceptions import CveScanCancelled
from cve.service import CveService, _deduplicate
from software.identity import installation_key
from software.inventory import build_inventory
from software.package_identity import _catalog
from tests.test_cve_engine import _nvd_cve_payload
from tests.test_nvd_client import _limiter, _MemoryCache, _Response, _Session


def _dotnet(role):
    packages = _catalog()["8.0.19"]["packages"]
    code, package = next((code, data) for code, data in packages.items() if data["role"] == role)
    title = ".NET Runtime" if role == "CORE_RUNTIME" else "Windows Desktop Runtime"
    return {
        "displayName": f"Microsoft {title} - 8.0.19 (x64)",
        "publisher": "Microsoft Corporation",
        "displayVersion": package["version"],
        "architecture": "x64",
        "scope": "MACHINE",
        "source": "HKLM_64",
        "uninstallKey": code,
    }


def _replay_module():
    path = Path(__file__).resolve().parents[1] / "scripts" / "Replay-CveCoverage.py"
    spec = importlib.util.spec_from_file_location("replay", path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


class InstallationIdentityTests(TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.path = Path(directory.name)
        self.verified = _dotnet("CORE_RUNTIME")
        self.unverified = {**self.verified, "uninstallKey": "{10000000-0000-0000-0000-000000000001}"}
        self.second = {**self.verified, "installLocation": r"C:\Fixture\OtherInstallation"}
        self.environment = {"OS": "Windows 11"}

    def inventory(self, items):
        return build_inventory(items, self.path / "unknown.log")

    def service(self):
        payload = _nvd_cve_payload()
        match = payload["configurations"][0]["nodes"][0]["cpeMatch"][0]
        match.update(criteria="cpe:2.3:a:microsoft:.net:*:*:*:*:*:*:*:*", versionEndExcluding="8.0.20")
        session = _Session([_Response({"totalResults": 1, "vulnerabilities": [{"cve": payload}]})])
        client = NvdClient(cache=_MemoryCache(), session=session, limiter=_limiter(), max_retries=0)
        resolver = CpeResolver(client=client)
        # A family match proves the CVE, but completed installations also
        # require a current catalogue entry for the interpreted release.
        key = "microsoft|microsoft .net runtime"
        resolver.mappings = {**resolver.mappings, key: {**resolver.mappings[key], "catalogQuery": ".NET Runtime"}}
        catalogue = patch.object(client, "get_cpes", return_value=[{
            "cpe": {"cpeName": "cpe:2.3:a:microsoft:.net:8.0.19:*:*:*:*:*:*:*", "deprecated": False}
        }])
        catalogue.start()
        self.addCleanup(catalogue.stop)
        discovery = patch.object(resolver, "_resolve_nvd", return_value=[])
        discovery.start()
        self.addCleanup(discovery.stop)
        return CveService(client=client, resolver=resolver), session

    def test_confirmed_installs_share_query_and_unverified_stays_unresolved_in_both_orders(self):
        items = [self.verified, self.second, self.verified, self.unverified]
        expected = None
        for records in (items, list(reversed(items))):
            with self.subTest(first=records[0]):
                inventory = self.inventory(records)
                service, session = self.service()
                summary = service.scan_inventory(inventory, self.environment)
                self.assertEqual(len(session.calls), 1)
                self.assertEqual(service.client.metrics["cveCacheHits"], 1)
                self.assertEqual((inventory.raw_record_count, inventory.product_count), (4, 3))
                self.assertEqual(sorted(row.observation_count for row in inventory.products), [1, 1, 2])
                self.assertEqual((summary.eligible_products, summary.evaluated_products), (3, 2))
                self.assertEqual(summary.confirmed_vulnerabilities, 2)
                states = {row.product_key: row.terminal_status for row in summary.product_evaluations}
                confirmed = {installation_key(row.software) for row in summary.assessments}
                unverified = next(row for row in inventory.products if row.uninstall_key == self.unverified["uninstallKey"])
                self.assertNotEqual(states[installation_key(unverified)], "COMPLETED")
                self.assertNotIn(installation_key(unverified), confirmed)
                self.assertEqual(len(confirmed), 2)
                if expected is not None:
                    self.assertEqual((states, confirmed), expected)
                expected = (states, confirmed)

    def test_scope_architecture_version_and_authoritative_role_stay_distinct(self):
        user = {**self.verified, "scope": "USER", "source": "HKCU_64"}
        other_arch = {**self.unverified, "architecture": "x86"}
        other_version = {**self.unverified, "displayVersion": "8.0.20.1"}
        desktop, bundle = _dotnet("DESKTOP_RUNTIME"), _dotnet("DESKTOP_BUNDLE")
        rows = [self.verified, self.unverified, user, other_arch, other_version, desktop, bundle]
        inventory = self.inventory([*rows, desktop])
        products = inventory.products
        self.assertEqual(len(products), 7)
        self.assertEqual(len(_deduplicate([*products, products[0]])), 7)
        self.assertEqual({row.scope for row in products}, {"MACHINE", "USER"})
        self.assertEqual({p.normalization_trace["packageIdentity"]["role"] for p in products[-2:]},
                         {"DESKTOP_BUNDLE", "DESKTOP_RUNTIME"})
        runtime, registration = products[-2:]
        same_canonical_version = replace(registration, normalized_version=runtime.normalized_version)
        self.assertEqual([runtime, same_canonical_version], _deduplicate([runtime, same_canonical_version]))
        self.assertEqual(products[-2].observation_count, 2)
        self.assertNotEqual(installation_key(products[1]), installation_key(products[3]))
        self.assertNotEqual(installation_key(products[1]), installation_key(products[4]))
        mock_report = {"displayName": "Fixture", "softwareResults": [
            {"displayName": "Microsoft .NET Runtime", "displayVersion": p.version}
            for p in (products[1], products[4])
        ]}
        self.assertEqual(_software_matrix([mock_report])["rows"][0]["versions"],
                         [", ".join(sorted([products[1].version, products[4].version]))])

    def test_cancel_resume_keeps_only_the_completed_installation(self):
        inventory = self.inventory([self.verified, self.second])
        first, second = map(installation_key, inventory.products)
        checkpoint = ProductCheckpoint(self.path / "checkpoint.json", "fixture")
        service, _ = self.service()
        get_cves = service.client.get_cves
        with patch.object(service.client, "get_cves", side_effect=[get_cves({"cpeName":
            "cpe:2.3:a:microsoft:.net:8.0.19:*:*:*:*:*:*:*"}), CveScanCancelled("Interrupted")]):
            with self.assertRaises(CveScanCancelled):
                service.scan_inventory(inventory, self.environment, checkpoint=checkpoint)
        saved = checkpoint.load()
        self.assertEqual({row.product_key: row.terminal_status for row in saved.product_evaluations},
                         {first: "COMPLETED", second: "PARTIAL"})
        self.assertEqual([installation_key(row.software) for row in saved.assessments], [first])

        with patch.object(service.client, "get_cves", wraps=get_cves) as queried:
            resumed = service.scan_inventory(inventory, self.environment, checkpoint=checkpoint)
        queried.assert_called_once()
        self.assertEqual(resumed.evaluated_products, 2)
        self.assertEqual({installation_key(row.software) for row in resumed.assessments}, {first, second})
        old_data = json.loads(checkpoint.path.read_bytes())
        old_data["schema"] = 1
        checkpoint.path.write_text(json.dumps(old_data), encoding="utf-8")
        self.assertIsNone(checkpoint.load())

    def test_engine_worklist_replay_and_html_agree_on_installation_counts(self):
        from tests.test_console_sprint5 import Sprint5TestCase

        case = Sprint5TestCase()
        self.addCleanup(case.doCleanups)
        case.setUp()
        inventory = self.inventory([self.verified, self.unverified, self.second, self.verified])
        service, _ = self.service()
        summary = service.scan_inventory(inventory, self.environment)
        metadata = _cve_analysis_metadata(AnalysisContext(self.environment, inventory, cve_summary=summary))
        self.assertEqual((metadata["installedSoftwareRecords"], metadata["normalizedProducts"]), (4, 1))
        submission_id = "SUB-INSTALLATION-IDENTITY"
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
        html = report.generate(aid).read_text(encoding="utf-8")
        bridge = model["cveCoverageBridge"]
        self.assertEqual((bridge["rawObservations"], bridge["reportedInstances"]), (4, 3))
        self.assertEqual(bridge["kpiA"], bridge["kpiB"])
        self.assertEqual((bridge["kpiA"]["completed"], bridge["kpiA"]["total"]), (2, 3))
        self.assertEqual(model["softwareIntelligence"]["uniqueProductVersions"], 1)
        self.assertEqual(model["softwareVulnerabilityEvaluation"]["ratio"], "2 of 3 eligible software instances")
        self.assertNotIn("2 of 3 eligible software instances", html)
        self.assertNotIn("Software coverage", html)
        worklist = case.storage.read_json(aid, "reports", "unified", "intelligence-worklist.json")
        self.assertEqual(worklist["coverageBridge"], bridge)
        self.assertEqual(model["cve"]["confirmedUniqueCves"], 1)
        self.assertEqual(model["cve"]["confirmedProductCveRelationships"], 2)
        anchors = {row["softwareAnchor"] for row in model["cve"]["relationships"]}
        self.assertEqual(len(anchors), 2)
        for anchor in anchors:
            self.assertIn(f'id="{anchor}"', html)
        self.assertNotIn(self.unverified["uninstallKey"], html)
        gap, = model["intelligenceWorklist"]
        self.assertEqual((gap["endpointInstanceCount"], gap["eligibleInstanceCount"]), (1, 1))

        replay = _replay_module()
        evaluations = {row.product_key: row for row in summary.product_evaluations}
        rows = replay.describe_observations(inventory.products, evaluations)
        self.assertEqual(len({row["observationKey"] for row in rows}), 3)
        self.assertEqual((sum(row["eligible"] for row in rows),
                          sum(row["state"] == "COMPLETED" for row in rows)), (3, 2))
        unverified, = [row for row in rows if row["state"] != "COMPLETED"]
        self.assertEqual(gap["instanceGaps"][0]["installationKey"], unverified["productKey"])
        old_key = "legacy-shared"
        with patch.object(replay, "_product_key", return_value=old_key):
            legacy = replay.describe_observations(inventory.products, {old_key: summary.product_evaluations[0]})
        common = dict(replaySchemaVersion=2, inputSha256="fixture", snapshotAsOf="fixture", supplementAsOf=None)
        cve = _nvd_cve_payload()["id"]
        delta = replay.compare({**common, "observations": legacy, "confirmed": [(old_key, cve)]}, {
            **common, "observations": rows, "confirmed": [(installation_key(row.software), cve)
                                                           for row in summary.assessments],
        })
        self.assertEqual(delta["afterBridge"], bridge)
        self.assertEqual(delta["confirmedRelationshipsAdded"], 1)
        self.assertEqual(delta["confirmedRelationshipsRemoved"], 0)
        self.assertEqual(delta["legacyProjectedRelationshipCount"], 2)
        self.assertEqual(delta["confirmedIdsAdded"], [])
