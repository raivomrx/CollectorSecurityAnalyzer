"""Executive report and per-installation lifecycle/remediation regressions."""

from datetime import date
import re
import unittest

from csa_lab.unified_report import _aggregate_software, _executive_endpoint_metrics, _software_remediation
from software.lifecycle import LifecycleRepository
from software.models import LifecycleStatus
from software.normalizer import normalize_software


class ExecutiveSimplificationTests(unittest.TestCase):
    def test_vendor_lifecycle_boundaries_and_supplement(self):
        repository = LifecycleRepository()
        observed_on = date(2026, 12, 15)
        node = normalize_software("Node.js Foundation", "Node.js", "11.15.0")
        result = repository.assess(node, assessed_on=observed_on)
        self.assertEqual(result.status, LifecycleStatus.OUT_OF_SUPPORT)
        self.assertEqual(result.end_of_support_date, date(2019, 6, 1))
        self.assertEqual(result.supplemental_source, "https://endoflife.date/nodejs")
        self.assertIn("CSA used the vendor date", result.rationale)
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
        self.assertEqual((review["priority"], review["affectedEndpoints"]), ("P3", ["D"]))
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
                self.assertIn("Support assessed for 1 / 2 inventoried installations", partial)
