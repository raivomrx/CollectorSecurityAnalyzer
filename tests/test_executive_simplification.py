"""Executive report and per-installation lifecycle/remediation regressions."""

from datetime import date
import re
import unittest

from csa_lab.unified_report import (
    _aggregate_software, _antivirus_attention, _cve_relationships, _executive_endpoint_metrics,
    _malware_protection_detail, _software_matrix, _software_remediation, _vulnerability_exposure,
)
from software.lifecycle import LifecycleRepository
from software.models import LifecycleStatus
from software.normalizer import normalize_software


class ExecutiveSimplificationTests(unittest.TestCase):
    def test_customer_views_use_interpreted_release_and_keep_raw_msi_version(self):
        version = "3.12.4"
        software = {"displayName": "Python 3.12.4 (64-bit)", "displayVersion": "3.12.4150.0",
                    "productKey": "python-fixture", "installationKey": "python-fixture", "publisher": "Python Software Foundation",
                    "normalizedProduct": "Python", "normalizedVendor": "Python Software Foundation", "lifecycleStatus": "OUT_OF_SUPPORT",
                    "normalizationTrace": {"version": {"interpretedVersion": version, "reasonCode": "CPYTHON_MSI_TITLE_MATCHED"}},
                    "cveDetails": [{"cveId": "CVE-2099-5405", "matchStatus": "AFFECTED", "severity": "UNKNOWN"}]}
        endpoints = [{"displayName": "Fixture", "anchorId": "endpoint-one", "submissionId": "one", "softwareResults": [software]}]
        relations = _cve_relationships(endpoints)
        self.assertEqual(relations[0]["rawInstalledVersion"], "3.12.4150.0")
        self.assertEqual(relations[0]["software"], "Python (64-bit)")
        self.assertEqual(_vulnerability_exposure(endpoints)[0]["installedVersion"], version)
        self.assertEqual(_software_matrix(endpoints)["rows"][0]["versionDisplay"], version)
        self.assertTrue(all(version in row["action"] for row in _software_remediation(endpoints, relations)))
        self.assertTrue(all("3.12.4150.0" not in row["action"] for row in _software_remediation(endpoints, relations)))

    def test_antivirus_attention_counts_each_endpoint_and_retains_uncertainty(self):
        statuses = (("Healthy", "PASS", False), ("Unhealthy", "FAIL", False),
                    ("Conflict", "PARTIAL", True), ("Unavailable", "NOT_EVALUATED", False))
        endpoints = []
        for name, status, conflict in statuses:
            findings = [{"finding": {"rule_id": "AV-001", "status": status,
                                    "evidence": {"freshness_conflict": conflict, "registration_conflict": conflict,
                                                 "active_protection_confirmed": status in {"PASS", "PARTIAL"}}}}] if name != "Unavailable" else []
            endpoints.append({"displayName": name, "anchorId": name.lower(), "malwareProtection": _malware_protection_detail(findings)})
        attention = _antivirus_attention(endpoints)
        self.assertEqual([(row["name"], row["status"]) for row in attention], list((name, status) for name, status, _ in statuses[1:]))
        self.assertIn("Windows Security Center", attention[1]["reason"])
        self.assertEqual(attention[2]["category"], "missing")
        self.assertNotIn("outdated", attention[2]["reason"].lower())
        self.assertNotIn("Update Microsoft Defender", attention[2]["action"])
        self.assertNotIn("restore", attention[2]["action"].lower())
        self.assertTrue(endpoints[2]["malwareProtection"]["active_protection_confirmed"])

    def test_node_upgrade_is_shared_only_when_supported_and_fixed_for_all(self):
        def relation(number, patch, bounds, support="SUPPORTED"):
            return {"normalizedVendor": "Node.js Foundation", "normalizedProduct": "Node.js", "software": "Node.js",
                    "evaluatedVersion": "24.0.0", "reviewState": "AFFECTED", "fixedVersions": [patch],
                    "endpoint": "Fixture", "softwareAnchor": "node", "cveId": f"CVE-2099-54{number:02d}",
                    "recordUrl": "https://example.invalid/advisory", "vendorAdvisoryUrls": [],
                    "knownExploited": False, "severity": "HIGH", "lifecycleStatus": support,
                    "discoveryEvidence": [{"provider": "NODEJS_VENDOR", "state": "AFFECTED", "stale": False,
                                           "ranges": [{"fixed": bounds, "platforms": ["win32"]}]}]}
        shared = _software_remediation([], [relation(6, "24.1.0", "^24.1.0"), relation(7, "24.2.0", "^24.2.0")])
        self.assertEqual(len(shared), 1)
        self.assertIn("24.2.0", shared[0]["action"])
        self.assertEqual(shared[0]["relatedFindings"], ["CVE-2099-5406", "CVE-2099-5407"])
        split = _software_remediation([], [relation(6, "24.1.0", "=24.1.0"), relation(7, "24.2.0", "^24.2.0")])
        self.assertEqual(len(split), 2)
        end_of_support = _software_remediation([], [relation(6, "24.1.0", "^24.1.0", "OUT_OF_SUPPORT")])
        self.assertNotIn("24.1.0", end_of_support[0]["action"])

    def test_vendor_lifecycle_boundaries_and_supplement(self):
        repository = LifecycleRepository()
        observed_on = date(2026, 12, 19)
        node = normalize_software("Node.js Foundation", "Node.js", "11.15.0")
        result = repository.assess(node, assessed_on=observed_on)
        self.assertEqual(result.status, LifecycleStatus.OUT_OF_SUPPORT)
        self.assertEqual(result.end_of_support_date, date(2019, 6, 1))
        self.assertEqual(result.supplemental_source, "https://endoflife.date/nodejs")
        self.assertIn("CSA used the vendor date", result.rationale)
        self.assertEqual(repository.assess(node, assessed_on=date(2026, 12, 1)).status, LifecycleStatus.NOT_EVALUATED)
        current = normalize_software("OpenJS Foundation", "Node.js", "24.15.0")
        self.assertEqual(repository.assess(current, assessed_on=observed_on).status, LifecycleStatus.SUPPORTED)
        self.assertEqual(repository.assess(current, assessed_on=date(2027, 4, 1)).status, LifecycleStatus.NOT_EVALUATED)
        unknown = normalize_software("OpenJS Foundation", "Node.js", "24.15.0-rc.1")
        self.assertEqual(repository.assess(unknown, assessed_on=observed_on).status, LifecycleStatus.UNKNOWN_VERSION)
        runtime = normalize_software("Microsoft Corporation", "Microsoft .NET Runtime - 8.0.19 (x64)", "8.0.19")
        self.assertEqual(repository.assess(runtime, assessed_on=observed_on).status, LifecycleStatus.OUT_OF_SUPPORT)
        runtime.version = "64.77.1196"
        self.assertEqual(repository.assess(runtime, assessed_on=observed_on).status, LifecycleStatus.UNKNOWN_VERSION)

    def test_plan_covers_every_cve_without_merging_different_update_paths(self):
        def relation(endpoint, version, cve, state, fixes=(), kev=False):
            return {
                "normalizedVendor": "Fixture", "normalizedProduct": "App", "software": "App",
                "evaluatedVersion": version, "reviewState": state, "fixedVersions": fixes,
                "endpoint": endpoint, "softwareAnchor": f"{endpoint}-{version}",
                "cveId": cve, "recordUrl": f"https://www.cve.org/CVERecord?id={cve}",
                "vendorAdvisoryUrls": ["javascript:alert(1)"], "knownExploited": kev, "severity": "CRITICAL",
            }
        inputs = [
            relation("A", "1.1", "CVE-2099-4001", "AFFECTED", ("1.5",), kev=True),
            relation("B", "1.2", "CVE-2099-4002", "AFFECTED", ("1.5",)),
            relation("C", "2.0", "CVE-2099-4003", "AFFECTED", ("2.1",)),
            relation("D", "2.0", "CVE-2099-4001", "REVIEW_REQUIRED"),
        ]
        endpoints = [{"displayName": "E", "softwareResults": [{
            "displayName": "App", "displayVersion": "0.9", "anchorId": "E-0.9",
            "lifecycleStatus": "OUT_OF_SUPPORT", "lifecycleSource": "https://example.invalid/support",
        }]}]
        rows = _software_remediation(endpoints, inputs)
        affected = [row for row in rows if row["kind"] == "CVE_UPDATE"]
        self.assertEqual(len(affected), 2)
        together, = [row for row in affected if row["affectedEndpoints"] == ["A", "B"]]
        self.assertEqual(together["priority"], "P1")
        self.assertEqual({row["anchor"]: row["cveIds"] for row in together["installationCves"]},
                         {"A-1.1": ["CVE-2099-4001"], "B-1.2": ["CVE-2099-4002"]})
        review, = [row for row in rows if row["kind"] == "CVE_REVIEW"]
        self.assertEqual((review["priority"], review["affectedEndpoints"]), ("P1", ["D"]))
        self.assertTrue(any(row["kind"] == "LIFECYCLE" for row in rows))
        self.assertFalse(any("javascript:" in source for row in rows for source in row["sources"]))

    def test_executive_cards_and_counts_at_four_report_sizes(self):
        from tests.test_console_sprint5 import Sprint5TestCase
        from tests.test_report_clarity import prepare_clarity_report

        case = Sprint5TestCase()
        self.addCleanup(case.doCleanups)
        case.setUp()
        generator = prepare_clarity_report(case)
        model = generator.build_model(case.assessment.assessment_id)
        self.assertEqual(model["cve"]["identifiedCvesForReview"], 206)
        html = generator.environment.get_template("unified.html")
        wrappers = ("Software fully evaluated for known vulnerabilities", "Software products identified for security analysis",
                    "Independent software instances fully evaluated for CVEs", "Eligible software not fully evaluated")
        on, off = sorted(model["endpoints"], key=lambda endpoint: not endpoint["bitLocker"]["presentation"]["reportedOn"])
        for count in (1, 2, 10, 100):
            with self.subTest(count=count):
                endpoints = [dict(on if i % 2 == 0 else off) for i in range(count)]
                data = dict(model, endpoints=endpoints, executiveEndpointMetrics=_executive_endpoint_metrics(endpoints),
                            scope={**model["scope"], "endpointsAssessed": count})
                options = {"inline_style": "", "inline_script": ""}
                no_lifecycle = html.render(model=data, **options).split('<section id="executive"', 1)[1].split("</section>", 1)[0]
                self.assertNotIn("Software outside vendor support", no_lifecycle)
                self.assertNotIn("CVE scope:", no_lifecycle)
                self.assertTrue(all(label not in no_lifecycle for label in wrappers))
                self.assertRegex(no_lifecycle, re.escape("BitLocker protection reported ON (not necessarily verified)")
                                 + rf"</span>\s*<strong>{(count + 1) // 2} / {count}</strong>\s*</a>")
                data["software"] = _aggregate_software([{"softwareResults": [
                    {"installationKey": "supported", "lifecycleStatus": "SUPPORTED"},
                    {"installationKey": "unknown", "lifecycleStatus": "NOT_EVALUATED"},
                ]}])
                partial = html.render(model=data, **options).split('<section id="executive"', 1)[1].split("</section>", 1)[0]
                self.assertIn("Software outside vendor support</span><strong>0</strong>", partial)
                self.assertNotIn("Support status established", partial)
                self.assertIn('href="#unsupported-software"', partial)
