"""Sprint 5.4: authoritative product identities, passive posture and secrets."""
from __future__ import annotations

import json
import os
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from analysis_context import AnalysisContext
from analyzer import _cve_analysis_metadata
from csa_lab.secrets import NvdSecretStore
from csa_lab.unified_report import _cve_security_order, _software_matrix
from cve.cache import NvdCache
from cve.client import NvdClient, NVD_CPE_ENDPOINT
from cve.cpe_resolver import CpeResolver, replace_cpe23_version
from cve.enrichment_service import VulnerabilityEnrichmentService
from cve.models import ApplicabilityStatus
from cve.providers.cve_program import CveProgramCache, CveProgramProvider
from evidence.credential_posture import credential_posture
from software.inventory import build_inventory
from tests.test_sprint523_software_intelligence import _cpe_product, _discovery_product
from tests.test_console_sprint5 import Sprint5TestCase

FIXTURES = Path(__file__).parent / "fixtures" / "sprint54"


def fixture(name):
    return json.loads((FIXTURES / name).read_text(encoding="utf-8"))


class PublicFixtureClient:
    def __init__(self):
        self.queries = []
        self.cve_queries = []

    def get_cpes(self, params):
        query = params["keywordSearch"].casefold()
        self.queries.append(query)
        for token in ("lightroom", "premiere", "libreoffice"):
            if token in query:
                return fixture(f"{token}-cpes.json")
        if query == "audacity":
            return fixture("audacity-cpes.json")
        # A helper is deliberately offered its parent. Selection must reject it.
        if "ccleaner" in query:
            return [_cpe_product("piriform", "ccleaner", "6.0", "CCleaner")]
        if "webview" in query:
            return [_cpe_product("microsoft", "edge_chromium", "152.0", "Microsoft Edge")]
        return []

    def get_cves(self, params):
        self.cve_queries.append(params)
        identity = params.get("cpeName", params.get("virtualMatchString", ""))
        if ":lightroom:" in identity:
            assert ":classic:" in identity
            return fixture("CVE-2021-40776-nvd.json")
        if ":premiere_pro:" in identity:
            return fixture("CVE-2020-9653-nvd.json")
        if ":audacity:" in identity:
            return [{"cve": {"id": "CVE-2099-1054", "configurations": [{"cpeMatch": [{
                "criteria": replace_cpe23_version(identity, "1.0.0"), "vulnerable": True,
            }]}]}}]
        return []


class Response:
    status_code = 200
    headers = {}
    text = ""

    def __init__(self, value):
        self.value = value

    def json(self):
        return self.value

    def raise_for_status(self):
        pass


class FakeSession:
    def __init__(self, value):
        self.value = value
        self.calls = 0

    def get(self, *args, **kwargs):
        self.calls += 1
        return Response(self.value)


class Sprint54IdentityTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)

    def inventory(self, rows):
        return build_inventory(rows, unknown_products_path=self.root / "unknown.json")

    def test_public_lightroom_record_through_normalization_discovery_applicability_and_trust(self):
        from cve.service import CveService
        inventory = self.inventory([{"Publisher": "Adobe", "DisplayName": "Adobe Lightroom Classic", "DisplayVersion": "8.4"}])
        client = PublicFixtureClient()
        summary = CveService(client=client, resolver=CpeResolver(client=client)).scan_inventory(
            inventory, raw_data={"OS": "Microsoft Windows 11", "Architecture": "x64"},
        )
        self.assertEqual(summary.product_evaluations[0].terminal_status, "PARTIAL")
        self.assertEqual(summary.assessments[0].applicability, ApplicabilityStatus.AFFECTED)
        session = FakeSession(fixture("CVE-2021-40776-cna.json"))
        provider = CveProgramProvider(session=session, cache=CveProgramCache(self.root / "cna.sqlite3"))
        enrichment = VulnerabilityEnrichmentService([provider]).enrich_summary(summary)
        detail = _cve_analysis_metadata(AnalysisContext(raw_data={}, software_inventory=inventory, cve_summary=summary, cve_enrichment=enrichment))["softwareResults"][0]["cveDetails"][0]
        self.assertEqual(detail["cveId"], "CVE-2021-40776")
        self.assertEqual(detail["sourceResolution"]["status"], "AUTHORITATIVE_CONFIRMED")
        self.assertEqual(detail["priority"], enrichment.assessments[0].priority.level.value)
        self.assertIn("https://helpx.adobe.com/security/products/lightroom/apsb21-97.html", detail["vendorAdvisoryUrls"])
        trace = summary.product_evaluations[0].discovery_trace
        self.assertTrue(trace["queries"])
        self.assertIn(":classic:", trace["selectedCandidate"])

    def test_premiere_and_libreoffice_use_authoritative_families(self):
        from cve.service import CveService
        inventory = self.inventory([
            {"Publisher": "Adobe", "DisplayName": "Adobe Premiere Pro 2019", "DisplayVersion": "13.1.3"},
            {"Publisher": "The Document Foundation", "DisplayName": "LibreOffice", "DisplayVersion": "25.8.3.2"},
        ])
        client = PublicFixtureClient()
        summary = CveService(client=client, resolver=CpeResolver(client=client)).scan_inventory(inventory, raw_data={"OS": "Microsoft Windows 11"})
        self.assertEqual([row.terminal_status for row in summary.product_evaluations], ["PARTIAL", "PARTIAL"])
        self.assertEqual(summary.product_evaluations[1].terminal_reason_code, "NO_CVE_ROWS")
        self.assertTrue(any(":adobe:premiere_pro:" in row.cpe for row in summary.product_evaluations))
        self.assertTrue(any(":libreoffice:libreoffice:" in row.cpe for row in summary.product_evaluations))
        self.assertEqual({item.cve.cve_id for item in summary.assessments}, {"CVE-2020-9653"})
        self.assertTrue(all(item.applicability == ApplicabilityStatus.AFFECTED for item in summary.assessments))

    def test_lightroom_requires_classic_edition_and_windows_prerequisite(self):
        from dataclasses import replace
        from cve.applicability import evaluate_applicability
        from cve.parser import parse_cve_items
        software = self.inventory([{"Publisher": "Adobe", "DisplayName": "Adobe Lightroom Classic", "DisplayVersion": "8.4"}]).products[0]
        candidate = CpeResolver(client=PublicFixtureClient()).resolve(software)
        record = parse_cve_items(fixture("CVE-2021-40776-nvd.json"))[0]
        windows = {"OS": "Microsoft Windows 11"}
        self.assertEqual(evaluate_applicability(software, candidate, record, windows)[0], ApplicabilityStatus.AFFECTED)
        unknown = replace(candidate, cpe_name=candidate.cpe_name.replace(":classic:", ":*:"))
        other = replace(candidate, cpe_name=candidate.cpe_name.replace(":classic:", ":mobile:"))
        self.assertEqual(evaluate_applicability(software, unknown, record, windows)[0], ApplicabilityStatus.NOT_EVALUATED)
        self.assertEqual(evaluate_applicability(software, other, record, windows)[0], ApplicabilityStatus.NOT_AFFECTED)
        self.assertEqual(evaluate_applicability(software, candidate, record, {})[0], ApplicabilityStatus.NOT_EVALUATED)

    def test_edge_webview_helper_and_audacity_coexist_without_conflation(self):
        from cve.service import CveService
        inventory = self.inventory([
            {"Publisher": "Microsoft Corporation", "DisplayName": "Microsoft Edge", "DisplayVersion": "153.0.4234.32"},
            {"Publisher": "Microsoft Corporation", "DisplayName": "Microsoft Edge WebView2 Runtime", "DisplayVersion": "152.0.4191.66"},
            {"Publisher": "Piriform", "DisplayName": "CCleaner Update Helper", "DisplayVersion": "1.0"},
            {"Publisher": "Audacity Team", "DisplayName": "Audacity 2.4.2", "DisplayVersion": "2.4.2"},
        ])
        client = PublicFixtureClient()
        summary = CveService(client=client, resolver=CpeResolver(client=client)).scan_inventory(inventory)
        rows = _cve_analysis_metadata(AnalysisContext(raw_data={}, software_inventory=inventory, cve_summary=summary))["softwareResults"]
        by_name = {row["normalizedProduct"]: row for row in rows}
        self.assertEqual(by_name["Microsoft Edge"]["displayVersion"], "153.0.4234.32")
        self.assertEqual(by_name["Microsoft Edge WebView2 Runtime"]["displayVersion"], "152.0.4191.66")
        self.assertEqual(by_name["Microsoft Edge WebView2 Runtime"]["cveEvaluationStatus"], "NOT_EVALUATED")
        self.assertEqual(by_name["CCleaner Update Helper"]["cveEvaluationStatus"], "NOT_EVALUATED")
        self.assertEqual(by_name["Audacity"]["cveEvaluationStatus"], "NOT_EVALUATED")
        self.assertIn(":audacityteam:audacity:", by_name["Audacity"]["cpe"])
        self.assertEqual(by_name["Audacity"]["cvePipeline"]["terminalStatus"], "PARTIAL")
        self.assertEqual(len(_software_matrix([{"displayName": "HOME", "softwareResults": rows}])["rows"]), 4)

    def test_ambiguity_and_rejections_are_auditable(self):
        class Client:
            def get_cpes(self, params):
                return [_cpe_product("acme", product, "1.0", "Acme Tool") for product in ("acme_tool", "acme_tool_2026")]
        result = CpeResolver(client=Client()).resolve_with_trace(_discovery_product())
        self.assertEqual(result.status, "AMBIGUOUS")
        self.assertIsNone(result.trace["selectedCandidate"])
        self.assertIn("too close", result.trace["rejectionReason"])
        self.assertEqual(len(result.trace["topCandidates"]), 2)

    def test_positive_and_negative_nvd_cache_avoid_remote_calls_until_expiry(self):
        for products in ([], [_cpe_product("acme", "acme_tool", "1.0", "Acme Tool")]):
            with self.subTest(positive=bool(products)):
                cache = NvdCache(self.root / f"cache-{bool(products)}.sqlite3")
                session = FakeSession({"products": products, "totalResults": len(products)})
                params = {"keywordSearch": "Acme Tool"}
                cold = NvdClient(cache=cache, session=session)
                cold.get_cpes(params)
                warm = NvdClient(cache=cache, session=session)
                warm.get_cpes(params)
                self.assertEqual(session.calls, 1)
                self.assertEqual(cold.metrics["cpeCacheMisses"], 1)
                self.assertEqual(warm.metrics["cpeCacheHits"], 1)
                self.assertEqual(warm.metrics["nvdRequests"], 0)
                page = {**params, "startIndex": 0, "resultsPerPage": 2000}
                cache.set(NvdCache.make_key(NVD_CPE_ENDPOINT, page), NVD_CPE_ENDPOINT, page, session.value, -1)
                warm.get_cpes(params)
                self.assertEqual(session.calls, 2)

    def test_cve_program_persistent_cache_telemetry(self):
        session = FakeSession(fixture("CVE-2021-40776-cna.json"))
        cache = CveProgramCache(self.root / "program.sqlite3")
        cold = CveProgramProvider(cache=cache, session=session)
        warm = CveProgramProvider(cache=cache, session=session)
        cold.enrich("CVE-2021-40776")
        warm.enrich("CVE-2021-40776")
        self.assertEqual(cold.metrics["cveProgramRequests"], 1)
        self.assertEqual(warm.metrics["cveProgramRequests"], 0)
        self.assertEqual(warm.metrics["cveProgramCacheHits"], 1)


class Sprint54SecretTests(unittest.TestCase):
    @unittest.skipUnless(os.name == "nt", "Windows DPAPI")
    def test_lab_http_key_lifecycle_csrf_and_exports_never_return_key(self):
        import threading
        import zipfile
        import requests
        from csa_lab.service import LabApplicationService
        from csa_lab.web import LabAdminServer
        from csa_lab.firewall import NullFirewallManager
        with tempfile.TemporaryDirectory() as directory, patch.dict(os.environ, {"NVD_API_KEY": ""}):
            root = Path(directory)
            service = LabApplicationService(root / "assessments", firewall=NullFirewallManager())
            admin = LabAdminServer(service)
            thread = threading.Thread(target=admin.server.serve_forever, daemon=True)
            thread.start()
            key = "TEST-ONLY-HTTP-12345678-87654321"
            url = admin.url + "api/v1/nvd-settings"
            headers = {"X-CSA-Lab-CSRF": admin.csrf_token}
            try:
                denied = requests.post(url, json={"action": "save", "key": key}, timeout=5)
                self.assertEqual(denied.status_code, 403)
                saved = requests.post(url, headers=headers, json={"action": "save", "key": key}, timeout=5)
                self.assertEqual(saved.status_code, 200)
                self.assertTrue(saved.json()["savedKey"])
                self.assertNotIn(key, saved.text)
                status = requests.get(url, timeout=5)
                self.assertNotIn(key, status.text)
                with patch("cve.client.NvdClient._get_json", return_value={}) as probe:
                    checked = requests.post(url, headers=headers, json={"action": "test"}, timeout=5)
                    self.assertEqual(checked.status_code, 200)
                    probe.assert_called_once()
                    self.assertNotIn(key, checked.text)
                with patch("csa_lab.service._application_control_metadata", return_value={}), patch("csa_lab.service._authenticode_metadata", return_value={}):
                    (root / "logs").mkdir(exist_ok=True)
                    (root / "logs" / "csa-lab.log").write_text("NVD_API_KEY=" + key, encoding="utf-8")
                    bundle = service.export_diagnostic_bundle()
                with zipfile.ZipFile(bundle) as archive:
                    self.assertFalse(any("dpapi" in name or "config/" in name for name in archive.namelist()))
                    self.assertTrue(all(key.encode() not in archive.read(name) for name in archive.namelist()))
                self.assertTrue(all(key.encode() not in path.read_bytes() for path in root.rglob("*.jsonl")))
                removed = requests.post(url, headers=headers, json={"action": "remove"}, timeout=5)
                self.assertFalse(removed.json()["configured"])
            finally:
                admin.server.shutdown()
                thread.join(timeout=5)
                admin.server.server_close()
                service.shutdown()

    def test_http_provider_echo_cannot_expose_key(self):
        from cve.client import _http_error
        response = Response({})
        response.status_code = 403
        key = "NVD-PRIVATE-TEST-ONLY-123456"
        response.text = "Invalid apiKey: " + key
        error = _http_error(NVD_CPE_ENDPOINT, response, False, key)
        self.assertNotIn(key, str(error))
        self.assertIn("[REDACTED]", str(error))

    @unittest.skipUnless(os.name == "nt", "Windows DPAPI")
    def test_dpapi_roundtrip_replace_remove_and_no_plaintext(self):
        with tempfile.TemporaryDirectory() as directory, patch.dict(os.environ, {}, clear=True):
            store = NvdSecretStore(Path(directory))
            first = "TEST-ONLY-00000000-11111111-22222222"
            second = "TEST-ONLY-33333333-44444444-55555555"
            store.save(first)
            self.assertNotIn(first.encode(), store.path.read_bytes())
            self.assertNotIn(first, json.dumps(store.status()))
            self.assertEqual(store.load(), first)
            store.save(second)
            self.assertEqual(store.load(), second)
            store.remove()
            self.assertFalse(store.status()["configured"])
            self.assertIsNone(store.load())

    def test_invalid_keys_are_not_echoed_or_written(self):
        with tempfile.TemporaryDirectory() as directory:
            store = NvdSecretStore(Path(directory))
            for key in ("secret\r\nheader", "bad value", "x" * 200, None):
                with self.assertRaises(ValueError) as raised:
                    store.save(key)
                if key:
                    self.assertNotIn(key, str(raised.exception))
            self.assertFalse(store.path.exists())

    def test_environment_configuration_remains_supported(self):
        with tempfile.TemporaryDirectory() as directory, patch.dict(os.environ, {"NVD_API_KEY": "test-environment-key"}):
            store = NvdSecretStore(Path(directory))
            self.assertEqual(store.status()["source"], "Environment variable")
            self.assertIsNone(store.load())
            client = NvdClient(cache=NvdCache(Path(directory) / "nvd.sqlite3"))
            self.addCleanup(client.session.close)
            self.assertEqual(client.api_key, "test-environment-key")
            self.assertEqual(client.limiter.requests, 50)


class Sprint54PostureTests(unittest.TestCase):
    def test_password_policy_control_pass_fail_and_unavailable_are_distinct(self):
        from collector_schema.loader import _parse_setting
        from evidence.registry import WindowsEvidenceRegistry
        from rules.windows.account_rules import Acc006Rule, Acc009Rule
        from software.models import SoftwareInventory
        for value, collection, expected in ((14, "SUCCESS", "FAIL"), (15, "SUCCESS", "PASS"), (0, "SUCCESS", "FAIL"), (None, "NOT_AVAILABLE", "NOT_EVALUATED"), (None, "ACCESS_DENIED", "NOT_EVALUATED")):
            with self.subTest(value=value, collection=collection):
                setting = _parse_setting({"settingId": "PASSWORD_POLICY_MIN_LENGTH", "category": "Accounts", "configuredValue": value, "effectiveValue": value, "source": "LOCAL_POLICY", "collectionStatus": collection, "confidence": 95, "provider": "NetUserModalsGet"})
                context = AnalysisContext(raw_data={}, software_inventory=SoftwareInventory(), evidence_registry=WindowsEvidenceRegistry([setting]))
                self.assertEqual(Acc006Rule().check({}, context)[0].status.value, expected)
        self.assertEqual(Acc006Rule.metadata.title, "Local password policy strength")
        self.assertEqual(Acc009Rule.metadata.title, "Password requirement for enabled local accounts")

    def test_password_policy_finding_has_concrete_client_semantics(self):
        from collector_schema.loader import _parse_setting
        from csa_console.finding_semantics import client_finding_semantics
        from evidence.registry import WindowsEvidenceRegistry
        from rules.windows.account_rules import Acc006Rule
        from software.models import SoftwareInventory

        setting = _parse_setting({
            "settingId": "PASSWORD_POLICY_MIN_LENGTH",
            "category": "Accounts",
            "configuredValue": 0,
            "effectiveValue": 0,
            "source": "LOCAL_POLICY",
            "collectionStatus": "SUCCESS",
            "confidence": 95,
            "provider": "NetUserModalsGet",
        })
        context = AnalysisContext(
            raw_data={},
            software_inventory=SoftwareInventory(),
            evidence_registry=WindowsEvidenceRegistry([setting]),
        )
        finding = Acc006Rule().check({}, context)[0]
        self.assertEqual(finding.evidence["observed_value"], 0)
        self.assertEqual(finding.evidence["required_minimum"], 15)
        self.assertEqual(finding.evidence["policy_scope"], "LOCAL_POLICY")
        self.assertEqual(
            finding.evidence["domain_effective_policy_status"],
            "NOT_EVALUATED",
        )
        semantics = client_finding_semantics(
            "ACC-006", "Local password policy strength", "Configure policy.",
            finding.evidence,
        )
        self.assertIn("0 is below required 15", semantics["title"])
        self.assertIn("at least 15 characters", semantics["recommendation"])
        self.assertIn("LOCAL_POLICY", semantics["reason"])
        self.assertIn("did not inspect, capture, relay or crack", semantics["reason"])
        legacy = client_finding_semantics(
            "ACC-006", "Local password policy strength", "Configure policy.",
            {"reason": "Value 0; minimum 12"},
        )
        self.assertIn("0 is below required 12", legacy["title"])

    def test_acc009_lists_enabled_accounts_without_password_requirement(self):
        from collector_schema.loader import _parse_setting
        from csa_console.finding_semantics import client_finding_semantics
        from evidence.registry import WindowsEvidenceRegistry
        from rules.windows.account_rules import Acc009Rule
        from software.models import SoftwareInventory

        settings = [
            _parse_setting({
                "settingId": "LOCAL_PASSWORD_NOT_REQUIRED_COUNT",
                "category": "Accounts", "configuredValue": 2,
                "effectiveValue": 2, "source": "RUNTIME_STATE",
                "collectionStatus": "SUCCESS", "confidence": 90,
                "provider": "Get-LocalUser",
            }),
            _parse_setting({
                "settingId": "LOCAL_USERS", "category": "Accounts",
                "configuredValue": [],
                "effectiveValue": [
                    {"Name": "Külaline", "Sid": "id-1", "Enabled": True,
                     "PasswordRequired": False},
                    {"Name": "Varukonto", "Sid": "id-2", "Enabled": True,
                     "PasswordRequired": False},
                    {"Name": "Suletud", "Sid": "id-3", "Enabled": False,
                     "PasswordRequired": False},
                ],
                "source": "RUNTIME_STATE", "collectionStatus": "SUCCESS",
                "confidence": 90, "provider": "Get-LocalUser",
            }),
        ]
        context = AnalysisContext(
            raw_data={}, software_inventory=SoftwareInventory(),
            evidence_registry=WindowsEvidenceRegistry(settings),
        )
        finding = Acc009Rule().check({}, context)[0]
        self.assertEqual(finding.status.value, "FAIL")
        self.assertEqual(
            [item["name"] for item in finding.evidence["affected_accounts"]],
            ["Külaline", "Varukonto"],
        )
        semantics = client_finding_semantics(
            "ACC-009", "Password requirement", "Review accounts.",
            finding.evidence,
        )
        self.assertIn("Külaline", semantics["recommendation"])
        self.assertIn("Varukonto", semantics["reason"])

    def test_one_weak_setting_is_not_proven_credential_exposure(self):
        result = credential_posture([{"settingId": "LLMNR_ENABLED", "effectiveValue": True, "collectionStatus": "SUCCESS"}])
        self.assertEqual(result["rating"], "NOT FULLY EVALUATED")
        self.assertEqual(result["evidenceCompleteness"], "PARTIAL")
        self.assertEqual(
            result["credentialCaptureExposure"]["state"],
            "NOT_EVALUATED",
        )
        self.assertEqual(
            result["smbRelayExposure"]["state"],
            "NOT_EVALUATED",
        )
        self.assertEqual(
            result["smbRelayExposure"]["evidenceCompleteness"],
            "PARTIAL",
        )
        self.assertFalse(result["correlatedPrerequisitesObserved"])
        self.assertIn("No credential capture", result["explanation"])

    def test_incomplete_smb_retains_independent_policy_results(self):
        rows = [{"settingId": name, "effectiveValue": value, "collectionStatus": "SUCCESS"} for name, value in (
            ("LLMNR_ENABLED", True), ("NTLM_RESTRICTION_LEVEL", 0), ("WPAD_RELEVANT_STATE", "ENABLED_OR_DEFAULT"), ("SMB_CLIENT_SIGNING_REQUIRED", False),
        )]
        rows.append({"settingId": "SMB_SERVER_SIGNING_REQUIRED", "effectiveValue": None, "collectionStatus": "ACCESS_DENIED"})
        result = credential_posture(rows)
        self.assertTrue(result["correlatedPrerequisitesObserved"])
        self.assertEqual(result["rating"], "ELEVATED")
        self.assertEqual(result["evidenceCompleteness"], "PARTIAL")
        self.assertEqual(
            result["credentialCaptureExposure"]["state"],
            "EXPOSURE_PREREQUISITES_CONFIRMED",
        )
        self.assertEqual(
            result["smbRelayExposure"]["state"],
            "EXPOSURE_PREREQUISITES_CONFIRMED",
        )
        self.assertEqual(
            result["smbRelayExposure"]["evidenceCompleteness"],
            "PARTIAL",
        )
        self.assertTrue(any("ACCESS_DENIED" in reason for reason in result["limitations"]))

    def test_severity_then_confirmed_kev_then_applicability_then_cvss(self):
        rows = [
            {"cveId": "critical", "severity": "CRITICAL", "cvss": 9.1, "applicability": "POSSIBLE"},
            {"cveId": "high-score", "severity": "HIGH", "cvss": 8.9, "applicability": "CONFIRMED"},
            {"cveId": "high-kev", "severity": "HIGH", "cvss": 7.0, "knownExploited": True, "applicability": "CONFIRMED"},
            {"cveId": "high-possible", "severity": "HIGH", "cvss": 8.9, "knownExploited": True, "applicability": "POSSIBLE"},
            {"cveId": "medium", "severity": "MEDIUM", "cvss": 6.0},
            {"cveId": "low", "severity": "LOW", "cvss": 3.0},
            {"cveId": "unknown", "severity": "UNKNOWN"},
        ]
        self.assertEqual([row["cveId"] for row in sorted(reversed(rows), key=_cve_security_order)], ["critical", "high-kev", "high-score", "high-possible", "medium", "low", "unknown"])

    def test_actual_priority_enum_values_precede_cvss_within_same_severity(self):
        rows = [{"cveId": "urgent", "severity": "HIGH", "applicability": "CONFIRMED", "priority": "P2_URGENT", "cvss": 7.1},
                {"cveId": "planned", "severity": "HIGH", "applicability": "CONFIRMED", "priority": "P3_PLANNED", "cvss": 8.8}]
        self.assertEqual([row["cveId"] for row in sorted(reversed(rows), key=_cve_security_order)], ["urgent", "planned"])


class PassiveNtlmTests(unittest.TestCase):
    @staticmethod
    def summary(state="READABLE", counts=None, unknown=0):
        status = {"READABLE": "SUCCESS", "ACCESS_DENIED": "ACCESS_DENIED", "CHANNEL_MISSING": "NOT_AVAILABLE",
                  "CHANNEL_DISABLED": "NOT_AVAILABLE", "ERROR": "FAILED"}.get(state, "PARTIAL")
        metadata = {"windowStart": "2026-12-24T10:00:00Z", "windowEnd": "2026-12-31T10:00:00Z"}
        if state in {"READABLE", "UNSUPPORTED_VERSION", "LIMIT_REACHED"}:
            metadata.update(counts=counts or {}, unknownVersions=unknown)
        return {"settingId": "NTLM_OPERATIONAL_SUMMARY", "category": "Protocols",
                "configuredValue": None, "effectiveValue": state, "source": "RUNTIME_STATE",
                "collectionStatus": status, "confidence": 90, "provider": "Microsoft-Windows-NTLM",
                "sourcePath": "Microsoft-Windows-NTLM/Operational", "metadata": metadata,
                "collectedAt": "2026-12-31T10:00:01Z"}

    def test_log_visibility_and_audit_policy_are_independent(self):
        from evidence.ntlm import ntlm_audit
        outgoing = {"settingId": "NTLM_RESTRICTION_LEVEL", "effectiveValue": 1,
                    "collectionStatus": "SUCCESS", "source": "REGISTRY"}
        incoming = {**outgoing, "settingId": "NTLM_INCOMING_AUDIT_LEVEL", "effectiveValue": 0}
        def result(*rows):
            return ntlm_audit({"networkConfiguration": {"settings": list(rows)}})

        data = result(outgoing, incoming, self.summary(counts={"4002": 1, "8001": 2}))
        self.assertEqual((data["auditCount"], data["blockedCount"]), (2, 1))
        self.assertEqual([row["id"] for row in data["events"]], ["8001", "4002"])
        self.assertIn("Local registry", data["policies"][0]["source"])
        self.assertIn("No matching events", result(outgoing, self.summary())["message"])
        self.assertIn("No matching events", result({**incoming, "effectiveValue": 2}, self.summary())["message"])
        for rows in ([], [{**outgoing, "source": "DEFAULT"}], [{**outgoing, "source": "UNKNOWN"}],
                     [{**outgoing, "effectiveValue": 0}, incoming]):
            data = result(*rows, self.summary())
            self.assertIn("Limited visibility", data["message"])
            self.assertNotIn("No matching events", data["message"])
        for state in ("CHANNEL_MISSING", "CHANNEL_DISABLED", "ACCESS_DENIED", "TIMEOUT", "ERROR"):
            data = result(outgoing, self.summary(state))
            self.assertEqual(data["state"], state)
            self.assertIsNone(data["auditCount"])
            self.assertIsNone(data["blockedCount"])
            self.assertNotIn("No matching events", data["message"])
        self.assertEqual(result(outgoing)["state"], "NOT_COLLECTED")
        partial = result(outgoing, self.summary("UNSUPPORTED_VERSION", {"4001": 1}, 2))
        self.assertEqual((partial["auditCount"], partial["blockedCount"]), (0, 1))
        self.assertIn("Unrecognized", partial["message"])
        self.assertIn("1,000", result(outgoing, self.summary("LIMIT_REACHED", {"8002": 1000}))["message"])

    def test_raw_log_fields_and_unverified_event_types_are_rejected(self):
        from collector_schema.validation import CollectorSchemaError, _validate_setting
        _validate_setting(self.summary(counts={"8001": 2}))
        protected = self.summary(counts={"4001": 1})
        protected["errorMessage"] = "Diagnostic detail withheld by privacy policy."
        _validate_setting(protected)
        with self.assertRaises(CollectorSchemaError):
            _validate_setting({**protected, "errorMessage": "PRIVATE-FIXTURE"})
        for extra in ({"message": "PRIVATE-FIXTURE"}, {"counts": {"7001": 1}},
                      {"counts": {"8001": -1}}, {"counts": {"8002": 1001}},
                      {"windowStart": "2025-01-01T10:00:00Z"}, {"unknownVersions": 1}):
            setting = self.summary()
            setting["metadata"].update(extra)
            with self.assertRaises(CollectorSchemaError):
                _validate_setting(setting)


class Sprint54ReportIntegrationTests(Sprint5TestCase):
    def test_accepted_protocol_evidence_reaches_credential_posture_and_html(self):
        from csa_console.submission import SubmissionService
        from csa_console.pipeline import ConsoleAnalysisPipeline
        from csa_lab.unified_report import UnifiedReportGenerator
        evidence = self.evidence()
        values = {"LLMNR_ENABLED": True, "NETBIOS_TCPIP_ENABLED": False,
                  "WPAD_RELEVANT_STATE": "DISABLED", "NTLM_RESTRICTION_LEVEL": 0,
                  "LAN_MANAGER_AUTHENTICATION_LEVEL": 5, "SMB_CLIENT_SIGNING_REQUIRED": False,
                  "SMB_SERVER_SIGNING_REQUIRED": True, "INSECURE_GUEST_LOGONS_ENABLED": False}
        evidence["security"]["settings"] = [item for item in evidence["security"]["settings"] if item["settingId"] not in values]
        for name, value in values.items():
            evidence["security"]["settings"].append({"settingId": name, "category": "Protocols", "configuredValue": value,
                "effectiveValue": value, "source": "RUNTIME_STATE", "collectionStatus": "SUCCESS", "confidence": 90,
                "provider": "Structured test provider", "collectedAt": evidence["collectionCompletedAt"]})
        evidence["security"]["settings"].append(PassiveNtlmTests.summary(counts={"8002": 3, "4001": 1}))
        aid, sid = self.assessment.assessment_id, "SUB-SPRINT54-REPORT"
        service = SubmissionService(self.storage)
        nonce = service.request_nonce(aid, self.session.session_id, sid, self.token, "127.0.0.1")
        _, package, _ = service.accept(assessment_id=aid, session_id=self.session.session_id, submission_id=sid,
            enrollment_token=self.token, nonce=nonce, source_address="127.0.0.1", archive_bytes=self.package(sid, nonce, evidence=evidence).read_bytes())
        ConsoleAnalysisPipeline(self.storage).analyze(package)
        generator = UnifiedReportGenerator(self.storage)
        posture = generator.build_model(aid)["endpoints"][0]["credentialPosture"]
        self.assertEqual(posture["rating"], "ELEVATED")
        self.assertTrue(posture["correlatedPrerequisitesObserved"])
        self.assertEqual(posture["limitations"], [])
        self.assertEqual(len(posture["components"]), 8)
        html = generator.generate(aid).read_text(encoding="utf-8")
        self.assertIn("Credential Exposure Posture", html)
        self.assertIn("not proven credential exploitability", html)
        self.assertIn("Allow outbound NTLM", html)
        self.assertIn("NTLM usage audit", html)
        self.assertIn("Audit events 3 · Blocked attempts 1", html)
        self.assertIn("8002 (v0)", html)
        self.assertIn("4001 (v0)", html)
        self.assertIn("2026-12-24T10:00:00 – 2026-12-31T10:00:00 UTC", html)
        from csa_lab.service import LabApplicationService
        dashboard, = LabApplicationService(self.storage.root).dashboard(aid)
        self.assertEqual(dashboard.ntlm_audit, generator.build_model(aid)["endpoints"][0]["ntlmAudit"])


if __name__ == "__main__":
    unittest.main()
