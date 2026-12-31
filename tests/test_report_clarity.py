"""Synthetic report regressions for counting units and evidence limitations."""
import copy
import base64
import hashlib
import json
import re
import time
from html.parser import HTMLParser
from io import BytesIO
from xml.etree import ElementTree
from zipfile import ZipFile
from unittest import TestCase
from unittest import mock

from csa_console.pipeline import ConsoleAnalysisPipeline
from csa_console.submission import SubmissionService
from csa_lab.bitlocker_presentation import bitlocker_presentation
from csa_lab.remediation_xlsx import remediation_workbook
from csa_lab.unified_report import (
    UnifiedReportGenerator, _finding_observations, _framework_rows, _installation_fix, _software_security_findings,
)
from evidence.bitlocker import resolve_bitlocker
from knowledge.repository import KnowledgeRepository
from risk import AuditFinding, Finding, Severity, Status
from tests.test_bitlocker_boundaries import shell_setting
from tests.test_console_sprint5 import Sprint5TestCase
from tests.test_sprint531_exposure import analyzed_product
from tests.test_sprint531_semantics import bitlocker_setting
from tests.test_effective_admin_membership import membership_settings


def clarity_software(endpoint):
    """Build 219 source rows, 200 eligible instances and 231 CVE relationships."""
    rows = []
    full = 15 if endpoint == 0 else 14
    count = 110 if endpoint == 0 else 109
    for index in range(count):
        identity = index if endpoint == 0 or index < 63 else index + 47
        terminal = "NOT_ELIGIBLE" if index >= 100 else (
            "COMPLETED" if index < full else "PARTIAL" if index < full + 21 else "NOT_EVALUATED"
        )
        ids = [f"CVE-2099-{70000 + number % 206}" for number in range(index, 231, 20)] if endpoint == 0 and index < 20 else []
        matches = tuple(["AFFECTED"] * len(ids) + (["NOT_EVALUATED"] if terminal == "PARTIAL" else []))
        row = analyzed_product(f"Fixture Product {identity:03}", terminal=terminal, matches=matches)
        row["lifecycleStatus"] = "NOT_EVALUATED"
        for detail, cve_id in zip(row["cveDetails"], ids):
            detail["cveId"] = cve_id
            detail["cisaKev"] = cve_id == "CVE-2099-70000"
        rows.append(row)
    return rows


def prepare_clarity_report(case, *, same_name=False):
    """Exercise acceptance and rendering using only synthetic endpoint inputs."""
    assessment = case.assessment.assessment_id
    service = SubmissionService(case.storage)
    for index, raw in enumerate((0, 1)):
        submission = f"SUB-CLARITY-{index}"
        evidence = case.evidence()
        rows = clarity_software(index)
        evidence["software"].update(
            collectionStatus="SUCCESS", recordsCollected=len(rows),
            items=[{"displayName": row["displayName"], "publisher": row["publisher"],
                    "displayVersion": row["displayVersion"]} for row in rows],
        )
        evidence["device"]["hostname"] = f"id-{'1' if index == 0 else '2'}" + "0" * 11
        if same_name:
            evidence["device"].update(hostname="SHARED-PC", computerName="SHARED-PC")
        evidence["device"]["windowsHelloProvisioned"] = True
        evidence["device"]["domainJoined"] = False
        evidence["privilegeContext"]["isLocalAdministratorMember"] = True
        membership = membership_settings("INHERITED", sid=f"id-{index + 1:012d}", classification="LOCAL")
        membership_ids = {row["settingId"] for row in membership}
        for section in evidence.values():
            if isinstance(section, dict) and isinstance(section.get("settings"), list):
                section["settings"] = [row for row in section["settings"] if row.get("settingId") not in membership_ids]
                for row in section["settings"]:
                    if row.get("settingId") == "PASSWORD_POLICY_MIN_LENGTH":
                        row.update(effectiveValue=0, configuredValue=0)
        settings = evidence["security"]["settings"]
        bitlocker = shell_setting(raw)
        bitlocker["metadata"]["fallbacksAttempted"] = [{
            "provider": "Get-BitLockerVolume", "status": "ERROR", "errorCategory": "ACCESS_DENIED",
            "observedAt": "2026-11-05T07:00:00Z", "volume": "C:",
        }]
        evidence["security"]["settings"] = [row for row in settings if not row["settingId"].startswith("BITLOCKER_")] + [bitlocker] + membership
        for capability in evidence["capabilityResults"]:
            if capability["capabilityId"] == "COL-BITLOCKER-STATUS-001":
                capability.update(status="NOT_COLLECTED_ERROR", evidenceCount=0, limitationCode="PROVIDER_ERROR")
        nonce = service.request_nonce(assessment, case.session.session_id, submission, case.token, "127.0.0.1")
        with mock.patch.object(case, "capability_results", return_value=evidence["capabilityResults"]):
            archive = case.package(submission, nonce, evidence=evidence).read_bytes()
        _, package, _ = service.accept(assessment_id=assessment, session_id=case.session.session_id,
            submission_id=submission, enrollment_token=case.token, nonce=nonce, source_address="127.0.0.1",
            archive_bytes=archive)
        with mock.patch("software.normalizer.log_unknown_product"):
            ConsoleAnalysisPipeline(case.storage).analyze(package)
        findings = case.storage.read_json(assessment, "findings", submission + ".json")
        # A report fixture supplies a known assessment outcome independently
        # of the CVE provider outcome, without re-evaluating controls here.
        findings["coverage"]["overallCoveragePercent"] = 71.7
        findings["cveAnalysisStatus"] = "PARTIAL"
        confirmed = sorted({detail["cveId"] for row in rows for detail in row["cveDetails"] if detail["matchStatus"] == "AFFECTED"})
        full = 15 if index == 0 else 14
        findings["cveSummary"].update({
            "status": "PARTIAL", "providerStatus": "SUCCESS", "scanCompleted": True,
            "softwareCollectionStatus": "SUCCESS", "cveEligibleProducts": 100,
            "successfullyEvaluatedProducts": full, "notEvaluatedProducts": 100 - full,
            "coveragePercent": float(full), "coverageComplete": False,
            "confirmedCveIds": confirmed, "confirmedUniqueCves": len(confirmed),
            "confirmedProductCveRelationships": sum(row["confirmedCves"] for row in rows),
            "softwareResults": rows, "productEvaluations": [row["cvePipeline"] for row in rows],
        })
        for row in findings["findings"]:
            if row["finding"]["rule_id"] == "SW-001":
                row["finding"].update(status="NOT_EVALUATED", evidence={
                    "reason": "Synthetic provider identities are supplied by the report fixture.",
                })
            if row["finding"]["rule_id"] == "AV-001":
                row["finding"].update(status="PARTIAL", evidence={
                    "active_product": "Microsoft Defender", "active_protection_confirmed": True,
                    "freshness_status": "SOURCE_CONFLICT", "freshness_conflict": True,
                    "reason": "Synthetic signature freshness providers disagree.",
                })
        for rule_id, recommendation, observed in (
            ("ACC-011", "Review the synthetic execution account's administrator-group assignments.", {"isLocalAdministratorMember": True, "isElevated": False}),
            ("DEF-004", "Review cloud-delivered protection using the approved policy.", {"cloud_protection": False}),
            ("DEF-005", "Configure potentially unwanted application protection using the approved policy.", {"pua_protection": False}),
        ):
            row = AuditFinding(Finding(rule_id, Severity.HIGH, Status.FAIL, evidence=observed),
                               KnowledgeRepository().get(rule_id)).to_dict()
            if rule_id == "ACC-011":
                row = next(item for item in findings["findings"] if item["finding"]["rule_id"] == rule_id)
            row["knowledge"]["recommendation"] = recommendation
            findings["findings"] = [item for item in findings["findings"] if item["finding"]["rule_id"] != rule_id] + [row]
        case.storage.write_json(assessment, ("findings", submission + ".json"), findings)
    case.storage.write_json(assessment, ("lab-state.json",), {
        "organization": "Synthetic report review",
        "description": "Synthetic õäöü report. Release HOLD. No live customer evidence.",
    })
    return UnifiedReportGenerator(case.storage)


class LinkIndex(HTMLParser):
    def __init__(self):
        super().__init__()
        self.ids = []
        self.links = []

    def handle_starttag(self, tag, attrs):
        data = dict(attrs)
        if "id" in data:
            self.ids.append(data["id"])
        if data.get("href", "").startswith("#"):
            self.links.append(data["href"][1:])


class BitLockerPresentationTests(TestCase):
    def test_fleet_cve_group_keeps_each_endpoint_observation_count(self):
        rows = [
            {"displayName": "Fixture A", "submissionId": "SUB-A", "anchorId": "endpoint-a", "softwareResults": [analyzed_product("Shared fixture", matches=("AFFECTED", "AFFECTED"))]},
            {"displayName": "Fixture B", "submissionId": "SUB-B", "anchorId": "endpoint-b", "softwareResults": [analyzed_product("Shared fixture", matches=("AFFECTED",))]},
        ]
        finding = _software_security_findings(rows)[0]
        observations = _finding_observations(finding, rows)
        self.assertEqual(len(observations[0]["evidence"]["confirmedCveIds"]), 2)
        self.assertEqual(len(observations[1]["evidence"]["confirmedCveIds"]), 1)

    def test_shared_adapter_retains_verified_states_and_indications(self):
        encrypted_off = bitlocker_setting(False)
        encrypted_off["metadata"].update(encryptionState="FULLY_ENCRYPTED", encryptionPercentage=100)
        converting = bitlocker_setting(True)
        converting["metadata"].update(encryptionState="ENCRYPTION_IN_PROGRESS", encryptionPercentage=48)
        conflict = bitlocker_setting(True)
        conflict["metadata"]["encryptionState"] = "SOURCE_CONFLICT"
        for setting, reported, confirmed, unresolved in (
            (shell_setting(1), True, False, True), (shell_setting(0), False, False, True),
            (bitlocker_setting(True), True, True, False), (bitlocker_setting(False), False, False, False),
            (encrypted_off, False, False, False), (converting, True, False, True),
            (conflict, False, False, True), (None, False, False, True),
        ):
            result = resolve_bitlocker(setting)
            view = bitlocker_presentation(result)
            self.assertEqual((view["reportedOn"], view["confirmedProtected"], view["unresolved"]),
                             (reported, confirmed, unresolved))
            if unresolved:
                self.assertNotIn("Enable BitLocker", view["recommendation"])


def workbook_rows(encoded):
    with ZipFile(BytesIO(base64.b64decode(encoded, validate=True))) as book:
        sheet = ElementTree.fromstring(book.read("xl/worksheets/sheet1.xml"))
        cells = sheet.findall(".//{*}c")
        assert all(cell.get("t") == "inlineStr" and cell.find("{*}f") is None for cell in cells)
        assert sheet.find(".//{*}pane").get("topLeftCell") == "A2"
        assert sheet.find(".//{*}autoFilter").get("ref") == f'A1:L{len(sheet.findall(".//{*}row"))}'
        assert all(item.get("wrapText") == "1" for item in ElementTree.fromstring(
            book.read("xl/styles.xml")).findall(".//{*}alignment"))
        return [[cell.findtext("{*}is/{*}t") for cell in row] for row in sheet.findall(".//{*}row")]


class RemediationWorkbookTests(TestCase):
    def test_grouped_rows_keep_each_computers_installations_and_advisories(self):
        def target(anchor, version, cve, url):
            return {"anchor": anchor, "software": "=Tööriist õäöü", "version": version,
                    "cveIds": [cve], "vendorAdvisoryUrls": [url]}

        action = {
            "priority": "P1", "anchorId": "action-0007", "owner": "Customer", "action": "+Kontrolli",
            "reason": "-Põhjus", "priorityBasis": "KEV", "verificationGuidance": "@Tõenda",
            "relatedFindings": ["CVE-2099-10001", "CVE-2099-10002", "CVE-2099-10003"],
            "affectedEndpointLinks": [
                {"anchor": "one", "name": "PC (Endpoint 01)", "relatedFindings": ["CVE-2099-10001", "CVE-2099-10002"]},
                {"anchor": "two", "name": "PC (Endpoint 02)", "relatedFindings": ["CVE-2099-10003"]},
            ],
            "targets": [
                target("one", "01.2.0", "CVE-2099-10001", "https://vendor.example/1"),
                target("one", "02.3.0", "CVE-2099-10002", "https://vendor.example/2"),
                target("two", "03.4.0", "CVE-2099-10003", "https://vendor.example/3"),
            ],
        }
        control = {**action, "priority": "P2", "anchorId": "action-0008", "owner": "CSA",
                   "affectedEndpointLinks": [{**device, "relatedFindings": ["FW-001"]}
                                             for device in action["affectedEndpointLinks"]],
                   "controlTitles": {"FW-001": "Firewall profile"}, "targets": [], "relatedFindings": ["FW-001"]}
        encoded = remediation_workbook([control, action])
        self.assertEqual(encoded, remediation_workbook([control, action]))
        headers, first, check = workbook_rows(encoded)
        self.assertEqual(headers[:4], ["Prioriteet", "Leid", "Mõjutatud arvutid", "Parandustegevus"])
        self.assertEqual(headers[-4:], ["Vastutaja", "Tähtaeg", "Staatus", "Märkused"])
        self.assertNotIn("Tegevuse ID", headers)
        self.assertNotIn("Omanik", headers)
        self.assertEqual(first[:4], [
            "P1", "PC (Endpoint 01): =Tööriist õäöü 01.2.0\n=Tööriist õäöü 02.3.0\nPC (Endpoint 02): =Tööriist õäöü 03.4.0",
            "PC (Endpoint 01), PC (Endpoint 02)", "+Kontrolli",
        ])
        self.assertEqual(first[4:8], [
            "KEV\n-Põhjus", "PC (Endpoint 01): CVE-2099-10001, CVE-2099-10002\nPC (Endpoint 02): CVE-2099-10003",
            "PC (Endpoint 01): https://vendor.example/1\nhttps://vendor.example/2\nPC (Endpoint 02): https://vendor.example/3",
            "@Tõenda",
        ])
        self.assertEqual(check[:4], ["P2", "Firewall profile", "PC (Endpoint 01), PC (Endpoint 02)", "+Kontrolli"])
        self.assertEqual(check[5:7], ["FW-001", ""])
        self.assertTrue(all(not any(row[-4:]) for row in (first, check)))


class ReportClarityTests(Sprint5TestCase):
    def test_summary_only_cves_keep_their_device_when_installation_details_are_missing(self):
        generator = prepare_clarity_report(self, same_name=True)
        aid = self.assessment.assessment_id
        for index in range(2):
            name = f"SUB-CLARITY-{index}.json"
            findings = self.storage.read_json(aid, "findings", name)
            summary = findings["cveSummary"]
            summary["confirmedCveIds"].append(f"CVE-2099-9900{index}")
            if index:
                summary["softwareResults"] = []
                summary["productEvaluations"] = []
            self.storage.write_json(aid, ("findings", name), findings)
        model = generator.build_model(aid)
        action, = [row for row in model["remediationPlan"] if row["action"].startswith("REANALYSE")]
        html = generator.generate(aid).read_text(encoding="utf-8")
        rows = workbook_rows(html.split("spreadsheetml.sheet;base64,", 1)[1].split('"', 1)[0])
        row, = [row for row in rows if row[3] == action["action"]]
        devices = sorted(model["endpoints"], key=lambda endpoint: endpoint["submissionId"])
        for index, device in enumerate(devices):
            link, = [link for link in action["affectedEndpointLinks"] if link["anchor"] == device["anchorId"]]
            self.assertIn(f"CVE-2099-9900{index}", link["relatedFindings"])
            self.assertNotIn(f"CVE-2099-9900{1-index}", link["relatedFindings"])
            self.assertIn(f'{device["displayName"]}: ' + ", ".join(link["relatedFindings"]), row[5])
        self.assertNotIn("CVE-2099-70000", row[5])
        self.assertTrue(any("CVE-2099-70000" in row[5] for row in rows if row[3] != action["action"]))

    def test_framework_chapter_reflects_only_present_mappings(self):
        generator = prepare_clarity_report(self)
        model = generator.build_model(self.assessment.assessment_id)
        template = generator.environment.get_template("unified.html")
        mapping = {
            "ruleId": "CVE-001", "frameworkMappings": {"NIS2": ["NIS2-21.2.E"], "ISO/IEC 27001:2022": ["A.8.8"]},
            "endpointReferences": ["PC"], "title": "Finding", "anchorId": "finding-demo",
            "recommendation": "Check the vendor advisory.",
        }
        rows = _framework_rows([mapping])
        self.assertEqual([row["framework"] for row in rows], ["NIS2"])
        self.assertTrue(rows[0]["controlSourceUrl"].startswith("https://eur-lex.europa.eu/"))
        for finding in model["findings"]:
            finding["frameworkLinks"] = []
        for mappings in (rows, []):
            model["frameworkRows"] = mappings
            html = template.render(model=model, inline_style="", inline_script="")
            self.assertEqual('id="frameworks"' in html, bool(mappings))
            self.assertEqual('href="#frameworks"' in html, bool(mappings))
            self.assertEqual('data-framework-filter="nis2"' in html, bool(mappings))
            self.assertNotIn('data-framework-filter="iso', html)
            self.assertNotIn('data-framework-filter="cis"', html)
            self.assertNotIn('id="evidence"', html)
            self.assertNotIn('id="fleet"', html)
            count = 13 if mappings else 12
            self.assertEqual(re.findall(r'class="section-number">(\d+)', html),
                             [f"{i:02d}" for i in range(2, count + 1)])
            self.assertIn('<details id="gaps" class="report-section collapsible-section">', html)

    def test_only_fresh_applicable_fixes_reach_the_report_and_workbook(self):
        original = clarity_software
        cases = [
            ("Fresh", "2.5.0", {"branch": "2"}, False),
            ("Stale", "2.7.0", {"branch": "2"}, True),
            ("Branch", "3.8.0", {"branch": "3"}, False),
            ("Architecture", "2.9.0", {"architecture": "x86"}, False),
        ]

        def software(index):
            rows = original(index)
            if index:
                return rows
            for i, (name, version, scope, stale) in enumerate(cases):
                row = analyzed_product(name + " Application", matches=("AFFECTED",))
                row["architecture"] = "x64"
                row["cveDetails"][0].update(
                    cveId=f"CVE-2099-9000{i}", cisaKev=True, fixedVersions=[version],
                    vendorAdvisoryUrls=[f"https://vendor.example/security/{i}"],
                    discoveryEvidence=[
                        {"provider": "NVD", "state": "AFFECTED", "stale": False},
                        {"provider": "MSRC", "state": "AFFECTED", "fixedVersion": version,
                         "stale": stale, "ranges": [scope]},
                    ],
                )
                rows[i] = row
            return rows

        with mock.patch(__name__ + ".clarity_software", side_effect=software):
            generator = prepare_clarity_report(self)
        aid = self.assessment.assessment_id
        model = generator.build_model(aid)
        html = generator.generate(aid).read_text(encoding="utf-8")
        book = workbook_rows(html.split("spreadsheetml.sheet;base64,", 1)[1].split('"', 1)[0])
        for i, (name, version, _, _) in enumerate(cases):
            cve = f"CVE-2099-9000{i}"
            action, = [a for a in model["remediationPlan"] if cve in a["relatedFindings"]]
            row, = [work for work in book if work[3] == action["action"]]
            self.assertEqual(row[0], "P1")
            self.assertIn(cve, row[5])
            self.assertIn(f"https://vendor.example/security/{i}", row[6])
            self.assertEqual(row[3], action["action"])
            finding, = [x for x in model["findings"] if x.get("software") == name + " Application"]
            card = html.split(f'id="finding-details-{finding["anchorId"]}"', 1)[1].split("</article>", 1)[0]
            detail = html.split('id="endpoints"', 1)[1].split(
                f'href="#finding-details-{finding["anchorId"]}"', 1
            )[1].split("</article>", 1)[0]
            plan = html.split(f'id="{action["anchorId"]}"', 1)[1].split("</tr>", 1)[0]
            matrix = html.split(f'<tr id="{finding["softwareAnchor"]}-details"', 1)[1]
            matrix = matrix.split('<article class="cve-detail">', 1)[1].split("</article>", 1)[0]
            self.assertIn(f'href="#{action["anchorId"]}"', matrix)
            self.assertEqual(version in matrix, i == 0)
            for view in (card, detail, plan, row[3]):
                self.assertEqual(version in view, i == 0)
                if i:
                    self.assertIn("vendor guidance", view)
            self.assertIn(f'href="#{action["anchorId"]}"', detail)
            self.assertIn(f'href="#{action["anchorId"]}"', card)
            self.assertIn(cve, card)
            self.assertIn(cve, detail)

    def test_software_filter_follows_highest_severity_even_when_cvss_disagrees(self):
        original = clarity_software

        def software(index):
            rows = original(index)
            if not index:
                cases = [("Mixed", ["HIGH", "CRITICAL"], 7.5), ("High only", ["HIGH"], 9.5)]
                for position, (name, levels, score) in enumerate(cases):
                    product = analyzed_product(name, matches=("AFFECTED",) * len(levels))
                    for i, detail in enumerate(product["cveDetails"]):
                        detail.update(cveId=f"CVE-2099-91{position}0{i}", severity=levels[i], cvssScore=score)
                    rows[position] = product
            return rows

        with mock.patch(__name__ + ".clarity_software", side_effect=software):
            generator = prepare_clarity_report(self)
        aid = self.assessment.assessment_id
        model = generator.build_model(aid)
        html = generator.generate(aid).read_text(encoding="utf-8")
        for name, level in (("Mixed", "critical"), ("High only", "high")):
            row, = [item for item in model["softwareSecurity"] if item["software"] == name]
            section = html.split(f'id="{row["anchorId"]}"', 1)[1].split("</tr>", 1)[0]
            self.assertIn(f'data-severity="{level}"', section)
            self.assertIn(f'>{level.upper()}</span>', section)
            self.assertNotIn("data-high=", section)
            self.assertNotIn("data-critical=", section)

    def test_common_fix_requires_compatible_vendor_evidence_for_every_confirmed_cve(self):
        first = {
            "normalizedProduct": "Demo", "normalizedVendor": "Vendor", "evaluatedVersion": "2.4.2",
            "fixedVersions": ["2.5.0", "2.7.0"], "architecture": "x64",
        }
        source = {"state": "AFFECTED", "fixedVersion": "2.5.0", "ranges": [{"branch": "2", "architecture": "x64"}]}
        second = {**first, "fixedVersions": ["2.5.0"], "discoveryEvidence": [source]}
        self.assertEqual(_installation_fix([first, second]), "2.5.0")
        for invalid in (
            {**source, "stale": True}, {**source, "ranges": [{"branch": "3"}]},
            {**source, "ranges": [{"architecture": "x86"}]},
        ):
            self.assertIsNone(_installation_fix([first, {**second, "discoveryEvidence": [invalid]}]))
        self.assertIsNone(_installation_fix([first]))
        self.assertIsNone(_installation_fix([second, {**first, "fixedVersions": ["2.7.0"]}]))
        self.assertIsNone(_installation_fix([second, {**first, "fixedVersions": []}]))

    def test_same_windows_name_keeps_each_device_fix_and_advisory(self):
        self._check_shared_application("2.7.0")

    def test_same_windows_name_does_not_borrow_a_missing_fix(self):
        self._check_shared_application(None)

    def _check_shared_application(self, second_fix):
        original = clarity_software
        fixes = ("2.5.0", second_fix)
        advisories = ("https://vendor.example/security/first", "https://vendor.example/security/second")

        def software(index):
            rows = original(index)
            row = analyzed_product("Shared Application", terminal="COMPLETED", matches=("AFFECTED",))
            row["cveDetails"][0].update(
                cveId=f"CVE-2099-8000{index}", severity="CRITICAL" if index == 0 else "HIGH",
                fixedVersions=[fixes[index]] if fixes[index] else [],
                vendorAdvisoryUrls=[advisories[index]],
            )
            rows[0] = row
            return rows

        with mock.patch(__name__ + ".clarity_software", side_effect=software):
            generator = prepare_clarity_report(self, same_name=True)
        aid = self.assessment.assessment_id
        model = generator.build_model(aid)
        devices = sorted(model["endpoints"], key=lambda endpoint: endpoint["submissionId"])
        self.assertNotEqual(devices[0]["deviceId"], devices[1]["deviceId"])
        self.assertTrue(all(device["displayName"].startswith("SHARED-PC") for device in devices))
        shared, = [item for item in model["findings"] if item.get("software") == "Shared Application"]
        self.assertEqual(set(shared["affectedDevices"]), {item["deviceId"] for item in devices})
        self.assertEqual({link["anchor"] for link in shared["endpointLinks"]},
                         {item["anchorId"] for item in devices})
        html = generator.generate(aid).read_text(encoding="utf-8")
        card = html.split(f'id="finding-details-{shared["anchorId"]}"', 1)[1].split("</article>", 1)[0]
        book = workbook_rows(html.split("spreadsheetml.sheet;base64,", 1)[1].split('"', 1)[0])
        shared_rows = [row for row in book if "Shared Application" in row[1]]
        self.assertEqual(len(shared_rows), 2)
        for index, device in enumerate(devices):
            own, = [row for row in device["deviceFindings"] if row.get("software") == "Shared Application"]
            self.assertEqual(own["severity"], ("CRITICAL", "HIGH")[index])
            self.assertEqual(own["cveIds"], [f"CVE-2099-8000{index}"])
            section = html.split(f'id="{device["anchorId"]}-findings"', 1)[1].split("<h3>Control Results", 1)[0]
            self.assertIn(f"CVE-2099-8000{index}", section)
            self.assertNotIn(f"CVE-2099-8000{1-index}", section)
            self.assertIn(f'href="#finding-details-{shared["anchorId"]}"', section)
            self.assertIn("Shared Application 2.4.2", section)
            self.assertIn(own["recommendation"], section)
            if fixes[index]:
                self.assertIn(fixes[index], own["recommendation"])
            else:
                self.assertIn("vendor guidance", own["recommendation"])
                self.assertIsNone(own["guidance"][0]["fixedVersion"])
            if fixes[1-index]:
                self.assertNotIn(fixes[1-index], section)
            self.assertIn(f'href="{advisories[index]}"', section)
            self.assertNotIn(advisories[1-index], section)
            self.assertTrue(own["actionLinks"])
            action, = own["actionLinks"]
            self.assertIn(f'href="#{action["anchor"]}"', section)
            target, = [row for row in model["remediationPlan"] if row["anchorId"] == action["anchor"]]
            self.assertEqual([device["anchorId"]], [item["anchor"] for item in target["targets"]])
            self.assertEqual(target["relatedFindings"], own["cveIds"])
            work, = [row for row in shared_rows if row[2] == device["displayName"]]
            self.assertEqual(work[3], target["action"])
            self.assertEqual(work[5], own["cveIds"][0])
            self.assertEqual(work[6], advisories[index])
            if fixes[index]:
                self.assertIn(fixes[index], work[3])
            else:
                self.assertTrue(work[3].startswith("CHECK vendor guidance"))
            self.assertIn(advisories[index], target["sources"])
            self.assertNotIn(advisories[1-index], target["sources"])
            guidance = card.split(f'<strong>{device["displayName"]}</strong>', 1)[1].split("</section>", 1)[0]
            self.assertIn(own["recommendation"], guidance)
            self.assertIn(f'href="{advisories[index]}"', guidance)
            self.assertIn(f'href="#{action["anchor"]}"', guidance)
            self.assertNotIn(f'CVE-2099-8000{1-index}', guidance)
            self.assertNotIn(advisories[1-index], guidance)
            if fixes[1-index]:
                self.assertNotIn(fixes[1-index], guidance)

    def test_lower_severities_are_visible_when_no_critical_or_high_findings_exist(self):
        generator = prepare_clarity_report(self)
        model = generator.build_model(self.assessment.assessment_id)
        model["findings"] = [row for row in model["findings"] if row["severity"] not in {"CRITICAL", "HIGH"}]
        model["risk"].update(criticalFindings=0, highFindings=0, rating="MEDIUM")
        html = generator.environment.get_template("unified.html").render(
            model=model, inline_style="", inline_script=""
        )
        section = html.split('id="security-findings"', 1)[1].split('id="cve"', 1)[0]
        self.assertIn('class="filter-button active" data-filter="all"', section)
        self.assertNotIn('data-filter="priority"', section)
        self.assertNotIn('class="finding searchable hidden"', section)
        levels = re.findall(r'data-kind="finding" data-severity="(\w+)"', section)
        self.assertTrue(levels)
        self.assertEqual(levels, sorted(levels, key=["medium", "low", "info"].index))

    def test_two_endpoint_counts_report_and_integrity(self):
        generator = prepare_clarity_report(self)
        model = generator.build_model(self.assessment.assessment_id)
        metrics = model["executiveEndpointMetrics"]
        self.assertEqual((metrics["bitLockerReportedOnEndpoints"], metrics["bitLockerEnabledEndpoints"],
                          metrics["bitLockerUnresolvedEndpoints"]), (1, 0, 2))
        intelligence = model["softwareIntelligence"]
        for key, count in (("softwareRecordsDiscovered", 219), ("cveEligible", 200), ("cveEvaluated", 29),
                           ("cveEligiblePartial", 42), ("cveEligibleNotEvaluated", 129),
                           ("nonEligibleOrUnsupported", 19), ("allSoftwareNotCompleted", 190),
                           ("cveEligibleFailed", 0), ("lifecycleEvaluated", 0),
                           ("confirmedVulnerableProducts", 20)):
            self.assertEqual(intelligence[key], count, key)
        self.assertEqual(model["cve"]["confirmedUniqueCves"], 206)
        self.assertEqual(model["cve"]["status"], "PARTIAL")
        self.assertEqual(model["coverage"]["corePassiveCoverage"], 71.7)
        self.assertEqual(model["cve"]["confirmedProductCveRelationships"], 231)
        self.assertEqual(len(model["findings"]), 35)
        self.assertEqual(len(model["remediationPlan"]), 30)
        self.assertEqual(model["controlResults"]["total"], 134)
        self.assertEqual(model["softwareVulnerabilityEvaluation"]["percent"], 14.5)
        self.assertEqual(len(model["softwareMatrix"]["rows"]), 156)
        self.assertEqual(model["malwareProtection"]["activeCoverageEndpoints"], 2)
        self.assertEqual(model["malwareProtection"]["healthyPostureEndpoints"], 0)
        self.assertEqual(model["malwareProtection"]["statusCounts"].get("PARTIAL"), 2)
        self.assertEqual(model["administrativePrivileges"]["affectedEndpoints"], 2)
        self.assertEqual(model["administrativePrivileges"]["elevatedCollectorProcesses"], 0)
        for endpoint in model["endpoints"]:
            limitation = next(row for row in endpoint["coverageLimitations"] if row["capabilityId"] == "COL-BITLOCKER-STATUS-001")
            self.assertEqual(limitation["reason"], "PROVIDER_ERROR")
            self.assertEqual(endpoint["bitLocker"]["providerAttempts"][0]["errorCategory"], "ACCESS_DENIED")
            self.assertEqual(endpoint["administrativePrivileges"]["tokenState"], "UAC_FILTERED_DENY_ONLY")
            self.assertEqual(endpoint["identityPosture"]["mfa"]["state"], "NOT_EVALUATED")
            self.assertEqual(endpoint["identityPosture"]["passwordPolicy"]["minimumLength"], 0)
            self.assertEqual(endpoint["identityPosture"]["passwordPolicy"]["scope"], "LOCAL_POLICY")
        kev_actions = [row for row in model["remediationPlan"] if "CVE-2099-70000" in row["relatedFindings"]]
        self.assertTrue(kev_actions)
        self.assertTrue(all(row["priority"] == "P1" for row in kev_actions))
        report = generator.generate(self.assessment.assessment_id)
        html = report.read_text(encoding="utf-8")
        self.assertIn("<strong>1 / 2</strong>", html)
        self.assertIn("0 confirmed protected / 2 unresolved", html)
        self.assertNotIn("Software lifecycle NOT EVALUATED", html)
        self.assertNotIn("171/200 eligible instances incomplete", html)
        self.assertNotIn("231 affected software-version/CVE relationships", html)
        technical = json.loads((report.parent / "intelligence-worklist.json").read_bytes())
        self.assertEqual(technical["softwareVulnerabilityEvaluation"]["notFullyEvaluatedInstances"], 171)
        self.assertTrue(technical["collectionLimitations"])
        self.assertTrue(all(row["bitLockerProviderAttempts"] for row in technical["endpoints"]))
        self.assertNotIn("BitLocker provider diagnostics", html)
        self.assertNotIn("collectionCoverage", html)
        self.assertIn('<details id="gaps" class="report-section collapsible-section">', html)
        self.assertIn("Confirm encryption and protection on the system drive.", html)
        self.assertEqual(technical["kevCheck"], model["cve"]["kevCheck"])
        self.assertEqual(technical["providerCoverage"], model["cve"]["providerCoverage"])
        self.assertIn("No capture or relay was performed", html)
        self.assertIn("õäöü", html)
        index = LinkIndex()
        index.feed(html)
        self.assertEqual(len(index.ids), len(set(index.ids)))
        self.assertFalse(set(index.links) - set(index.ids), set(index.links) - set(index.ids))
        sidecar = json.loads(report.with_suffix(".integrity.json").read_text(encoding="utf-8"))
        self.assertEqual("sha256:" + hashlib.sha256(report.read_bytes()).hexdigest(), sidecar["reportDigest"])
        self.assertNotEqual("sha256:" + hashlib.sha256(report.read_bytes() + b"changed").hexdigest(), sidecar["reportDigest"])
        self.assertTrue(all(row["relatedFindingLinks"] for row in model["remediationPlan"]))

    def test_customer_metrics_and_technical_worklist_use_the_same_two_devices(self):
        def software(endpoint):
            rows = []
            for index in range(64):
                number = endpoint * 64 + index
                if index < 17:
                    count = 20 if endpoint * 17 + index < 8 else 19
                    matches = ("AFFECTED",) * count + ("NOT_EVALUATED",)
                    row = analyzed_product(f"Fixture {number}", terminal="PARTIAL", matches=matches)
                    for offset, detail in enumerate(row["cveDetails"][:-1]):
                        detail.update(cveId=f"CVE-2099-{10000 + 20 * number + offset}",
                                      cisaKev=number < 3 and offset == 0)
                elif index < 20:
                    row = analyzed_product(f"Fixture {number}")
                else:
                    row = analyzed_product(f"Fixture {number}", terminal="NOT_EVALUATED")
                row["lifecycleStatus"] = ("OUT_OF_SUPPORT" if number < 6 else
                                          "SUPPORTED" if number < 9 else "NOT_EVALUATED")
                if index >= 62:
                    row["componentScope"] = {"classification": "PACKAGING_ARTIFACT"}
                rows.append(row)
            return rows

        with mock.patch(__name__ + ".clarity_software", side_effect=software):
            generator = prepare_clarity_report(self)
        aid = self.assessment.assessment_id
        for index in range(2):
            name = f"SUB-CLARITY-{index}.json"
            findings = self.storage.read_json(aid, "findings", name)
            summary = findings["cveSummary"]
            summary.update(cveEligibleProducts=64, successfullyEvaluatedProducts=3,
                           notEvaluatedProducts=61, coveragePercent=4.7,
                           kevCheck={"state": "PARTIAL", "checked": 327, "eligible": 327,
                                     "catalogueState": "COMPLETE"})
            av = next(item["finding"]["evidence"] for item in findings["findings"]
                      if item["finding"]["rule_id"] == "AV-001")
            av.update(product_version="4.1", engine_version="1.2", signature_version=f"1.3.{index}")
            if index == 0:
                av.update(freshness_conflict=False, freshness_status="OUT_OF_DATE", signature_status="OUT_OF_DATE")
            else:
                av.update(signature_status="UP_TO_DATE", security_center_signature_status="OUT_OF_DATE")
            self.storage.write_json(aid, ("findings", name), findings)

        model = generator.build_model(aid)
        report = generator.generate(aid)
        html = report.read_text(encoding="utf-8")
        executive = html.split('<section id="executive"', 1)[1].split("</section>", 1)[0]
        self.assertIn("1 device has outdated Defender security intelligence. On 1 device, Windows sources disagree about freshness.", executive)
        for level in ("critical", "high"):
            self.assertIn(f'data-activate-finding-filter="{level}"', executive)
            self.assertIn(f'{level.title()} findings</span><strong>{model["risk"][level + "Findings"]}</strong>', executive)
        self.assertEqual(html.count("34 installations with CVE review or remediation"), 2)
        self.assertEqual(html.count("Identified CVEs for review</span><strong>654</strong>"), 2)
        self.assertIn("3 found", executive)
        self.assertIn("Software outside vendor support</span><strong>6</strong>", executive)
        for label in ("6 of 128", "6 / 128", "4.7%", "9 / 124", "Not fully evaluated",
                      "Software coverage", "Coverage details", "Support status established", "incomplete",
                      "Priority actions for", "Core passive evidence coverage", "Critical / High findings"):
            self.assertNotIn(label.lower(), html.lower())
        for device in model["endpoints"]:
            detail = html.split(f'<h4><a href="#{device["anchorId"]}">{device["displayName"]}</a>', 1)[1].split("</article>", 1)[0]
            self.assertIn("Engine version", detail)
            self.assertIn("Security intelligence version", detail)
            if device["malwareProtection"]["freshness_conflict"]:
                self.assertIn("Windows Security Center reports out of date", detail)
                self.assertNotIn("Update Microsoft Defender security intelligence.", detail)
            else:
                self.assertIn("Update Microsoft Defender security intelligence.", detail)
        technical = json.loads((report.parent / "intelligence-worklist.json").read_bytes())
        self.assertEqual(technical["softwareVulnerabilityEvaluation"]["ratio"], "6 of 128 eligible software instances")
        self.assertEqual(technical["kevCheck"]["checked"], 654)
        self.assertEqual(technical["lifecycle"]["lifecycleAssessed"], 9)
        self.assertEqual(technical["lifecycle"]["lifecycleScope"], 124)
        self.assertEqual(len(model["cve"]["cisaKevCveIds"]), 3)
        p1 = {key for row in model["remediationPlan"] if row["priority"] == "P1" for key in row["relatedFindings"]}
        self.assertTrue(set(model["cve"]["cisaKevCveIds"]) <= p1)
        links = LinkIndex()
        links.feed(html)
        self.assertEqual(len(links.ids), len(set(links.ids)))
        self.assertFalse(set(links.links) - set(links.ids))

    def test_priority_targets_are_bound_to_the_actual_installed_version(self):
        original = clarity_software

        def software(endpoint):
            rows = original(endpoint)
            if endpoint == 0:
                for row in rows[:7]:
                    row["cveDetails"][0]["cisaKev"] = True
                rows[0]["cveDetails"][0]["severity"] = "CRITICAL"
            else:
                rows[0] = analyzed_product(
                    "Fixture Product 000", terminal="PARTIAL", matches=("AFFECTED", "NOT_EVALUATED")
                )
                rows[0]["lifecycleStatus"] = "NOT_EVALUATED"
                rows[0]["displayVersion"] = "2.4.3"
                rows[0]["normalizationTrace"] = {"version": {"interpretedVersion": "2.4.3"}}
            rows[0]["cveDetails"][0]["fixedVersions"] = ["2.5.0"]
            return rows

        with mock.patch(__name__ + ".clarity_software", side_effect=software):
            generator = prepare_clarity_report(self, same_name=True)
        aid = self.assessment.assessment_id
        model = generator.build_model(aid)
        first, second = sorted(model["endpoints"], key=lambda endpoint: endpoint["submissionId"])
        plan = model["remediationPlan"]
        self.assertGreater(len(plan), 5)
        self.assertGreaterEqual(sum(action.get("knownExploited", False) for action in plan), 7)
        self.assertTrue(all(action["priority"] == "P1" for action in plan if action.get("knownExploited")))
        self.assertTrue(plan[0]["knownExploited"])
        shared, = [action for action in plan if "CVE-2099-70000" in action["relatedFindings"]
                   and len(action["targets"]) == 2]
        self.assertEqual(shared["owner"], "Customer")
        self.assertEqual({row["anchor"]: row["version"] for row in shared["targets"]},
                         {first["anchorId"]: "2.4.2", second["anchorId"]: "2.4.3"})
        html = generator.generate(aid).read_text(encoding="utf-8")
        workbook = workbook_rows(html.split("spreadsheetml.sheet;base64,", 1)[1].split('"', 1)[0])
        row, = [row for row in workbook if row[3] == shared["action"]]
        self.assertEqual(row[2], ", ".join(sorted([first["displayName"], second["displayName"]])))
        for device, version in ((first, "2.4.2"), (second, "2.4.3")):
            self.assertIn(f'{device["displayName"]}: Fixture Product 000 {version}', row[1])
        summary = html.split('<section id="executive"', 1)[1].split("</section>", 1)[0]
        self.assertNotIn("Priority actions for", summary)
        self.assertNotIn("View all", summary)
        self.assertNotIn("software-evaluation-help", html)
        self.assertNotIn("CVE analysis not fully evaluated", html)
        self.assertIn('href="#remediation"', html)
        self.assertIn(f'href="#{shared["anchorId"]}"', html)
        self.assertIn(f'id="{shared["anchorId"]}"', html)
        self.assertTrue(all(f'id="{row["anchorId"]}"' in html for row in plan))
        for device, version in ((first, "2.4.2"), (second, "2.4.3")):
            name, anchor = device["displayName"], device["anchorId"]
            self.assertIn(f'<a href="#{anchor}">{name}</a> · Fixture Product 000 {version}', html)
        self.assertIn("https://www.cve.org/CVERecord?id=CVE-2099-70000", html)
        self.assertIn("CISA Known Exploited Vulnerabilities (KEV)", summary)

    def test_scaled_offline_report_keeps_unique_ids_and_escapes_values(self):
        generator = prepare_clarity_report(self)
        original = generator.build_model(self.assessment.assessment_id)
        for count in (1, 2, 10, 50, 100):
            model = copy.deepcopy(original)
            model["endpoints"] = [copy.deepcopy(original["endpoints"][0]) for _ in range(count)]
            for number, endpoint in enumerate(model["endpoints"]):
                endpoint["anchorId"] = f"scale-endpoint-{number}"
                endpoint["displayName"] = f"õäöü <script>scale-{number}</script>"
                endpoint["softwareResults"] = []
                endpoint["securityFindings"] = []
                endpoint["softwareSecurityFindings"] = []
            started = time.perf_counter()
            html = generator.environment.get_template("unified.html").render(model=model, inline_style="", inline_script="")
            self.assertLess(time.perf_counter() - started, 15)
            self.assertIn("BitLocker protection reported ON (not necessarily verified)", html)
            self.assertIn("Recollect the required evidence and reevaluate", html)
            self.assertIn("Verification per accepted submission", html)
            for number in range(count):
                self.assertNotIn(f"<script>scale-{number}</script>", html)
            ids = LinkIndex()
            ids.feed(html)
            self.assertEqual(len(ids.ids), len(set(ids.ids)), count)
            self.assertEqual(len(re.findall(r'<tr[^>]+data-kind="endpoint"', html)), count)
