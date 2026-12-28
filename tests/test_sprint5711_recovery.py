"""Verify that accepted evidence can recover independently of collection."""

import threading
from unittest.mock import patch

import requests

from csa_console.enums import SessionStatus
from csa_console.fleet import submission_progress
from csa_console.server import ConsoleHttpsServer
from csa_console.submission import SubmissionService
from csa_lab.firewall import NullFirewallManager
from csa_lab.models import LabAssessmentState, LabAssessmentStatus
from csa_lab.service import LabApplicationService
from csa_lab.unified_report import UnifiedReportGenerator, _software_remediation
from csa_lab.web import LabAdminServer
from tests.test_console_sprint5 import Sprint5TestCase


class AnalysisRecoveryTests(Sprint5TestCase):
    def test_failed_pending_and_repeat_endpoint_counts_are_separate(self):
        complete = {"submissionId": "SUB-A", "deviceId": "DEVICE-A"}
        index = [
            {**complete, "processingState": "COMPLETE"},
            {"submissionId": "SUB-A-REPEAT", "deviceId": "DEVICE-A", "processingState": "ERROR"},
            {"submissionId": "SUB-B", "deviceId": "DEVICE-B", "processingState": "NORMALIZING"},
        ]
        self.assertEqual(submission_progress([complete], [complete], index), {
            "acceptedSubmissionCount": 3, "acceptedEndpointCount": 2, "assessedEndpointCount": 1,
            "failedAnalysisCount": 1, "pendingAnalysisCount": 1,
        })

    def test_two_accepted_endpoints_recover_through_local_admin_without_collection(self):
        assessment_id, session_id = self.assessment.assessment_id, self.session.session_id
        receiver = ConsoleHttpsServer(assessment_id, session_id, self.storage)
        listener = threading.Thread(target=receiver.serve_forever, daemon=True)
        listener.start()
        self.addCleanup(receiver.shutdown)
        origin = "https://{}:{}".format(*receiver.address)
        certificate = self.session.tls_certificate_path
        authorization = {"Authorization": f"CSA-Enrollment {self.token}"}
        update = SubmissionService.update_processing_state

        def fail_before_normalization(service, assessment, submission, state, **kwargs):
            if submission == "SUB-SECOND" and state == "NORMALIZING":
                raise PermissionError(13, "synthetic path that must stay out of diagnostics")
            return update(service, assessment, submission, state, **kwargs)

        for submission in ("SUB-FIRST", "SUB-SECOND"):
            nonce = requests.post(origin + "/api/v1/nonce", json={"submissionId": submission},
                                  headers=authorization, verify=certificate, timeout=10)
            nonce.raise_for_status()
            evidence = self.evidence()
            evidence["device"]["computerName"] = "LAB-EXE" if submission == "SUB-FIRST" else "HOME-QUICK"
            package = self.package(submission, nonce.json()["nonce"], evidence=evidence)
            with patch.object(SubmissionService, "update_processing_state", fail_before_normalization):
                result = requests.post(
                    origin + "/api/v1/submissions/" + submission, data=package.read_bytes(),
                    headers={**authorization, "X-CSA-Nonce": nonce.json()["nonce"],
                             "Content-Type": "application/vnd.csa.submission+zip"},
                    verify=certificate, timeout=15,
                )
            self.assertEqual(result.status_code, 201)
            self.assertEqual(result.json()["analysisState"], "FAILED" if submission == "SUB-SECOND" else "COMPLETED")

        receiver.shutdown()
        listener.join(timeout=5)
        self.assertFalse(listener.is_alive())
        self.sessions.set_session_status(assessment_id, session_id, SessionStatus.CLOSED)
        lab = LabApplicationService(self.storage.root, firewall=NullFirewallManager())
        self.addCleanup(lab.shutdown)
        lab._write_state(LabAssessmentState(
            assessment_id=assessment_id, session_id=session_id, name="Synthetic LAB-TEST",
            organization="", reference_number="", description="", assessor_notes="", created_at=self.assessment.created_at,
            expected_endpoints=2, listener_address="127.0.0.1", listener_port=0, source_subnet="127.0.0.0/8",
            network_profile="Private", interface_id="", status=LabAssessmentStatus.READY_FOR_REPORT,
            expires_at=self.session.expires_at, offline_collection=True, firewall_rule_name="", collector_path="",
        ))
        retained = self.storage.path(assessment_id, "submissions", "accepted")
        artifacts = {path: path.read_bytes() for path in retained.glob("*.csa.zip")}
        artifacts.update({path: path.read_bytes() for path in retained.glob("*.receipt.json")})
        token_uses = self.sessions.load_session(assessment_id, session_id).token_uses
        first_finding = self.storage.path(assessment_id, "findings", "SUB-FIRST.json")
        first_bytes = first_finding.read_bytes()
        self.assertFalse((retained / "SUB-SECOND.evidence.json").exists())
        self.assertFalse(self.storage.path(assessment_id, "normalized", "SUB-SECOND.json").exists())

        partial = lab.generate_unified_report(assessment_id, allow_without_cve=True)
        scope = UnifiedReportGenerator(self.storage).build_model(assessment_id)["scope"]
        self.assertEqual((scope["endpointsAssessed"], scope["submissionCount"], scope["analysisFailedCount"],
                          scope["analysisPendingCount"], scope["duplicateSubmissionCount"]), (1, 2, 1, 0, 0))

        admin = LabAdminServer(lab, port=0)
        worker = threading.Thread(target=admin.server.serve_forever, daemon=True)
        worker.start()
        self.addCleanup(admin.server.server_close)
        self.addCleanup(worker.join, 5)
        self.addCleanup(admin.server.shutdown)
        api = admin.url + "api/v1/assessments/" + assessment_id
        headers = {"X-CSA-Lab-CSRF": admin.csrf_token}
        retry = api + "/retry-endpoint-analysis"
        request = {"submissionId": "SUB-SECOND"}

        before = requests.get(api, timeout=10).json()
        self.assertEqual((before["acceptedEndpointCount"], before["assessedEndpointCount"],
                          before["failedAnalysisCount"], before["pendingAnalysisCount"]), (2, 1, 1, 0))
        failed = next(row for row in before["endpoints"] if row["submissionId"] == "SUB-SECOND")
        self.assertEqual({row["displayName"] for row in before["endpoints"]}, {"LAB-EXE", "HOME-QUICK"})
        self.assertEqual(failed["displayName"], "HOME-QUICK")
        self.assertEqual(failed["analysisError"], {
            "code": "CSA-ENDPOINT-ANALYSIS-FAILED", "stage": "NORMALIZATION_STATE", "errorType": "PermissionError", "osCode": 13,
        })
        self.assertEqual(requests.post(retry, json=request, timeout=10).status_code, 403)
        for name in ("SUB-SECOND.csa.zip", "SUB-SECOND.receipt.json"):
            path = retained / name
            with self.subTest(tampered=name):
                path.write_bytes(artifacts[path] + b"tampered")
                refusal = requests.post(retry, json=request, headers=headers, timeout=10)
                self.assertEqual(refusal.status_code, 400)
                self.assertIn("CSA-ANALYSIS-ACCEPTED-", refusal.text)
                self.assertFalse(self.storage.path(assessment_id, "normalized", "SUB-SECOND.json").exists())
                path.write_bytes(artifacts[path])
        self.assertEqual(requests.post(retry, json=request, headers=headers, timeout=20).status_code, 200)
        self.assertEqual(requests.post(retry, json=request, headers=headers, timeout=20).status_code, 200)
        after = requests.get(api, timeout=10).json()
        self.assertEqual((after["acceptedEndpointCount"], after["assessedEndpointCount"],
                          after["failedAnalysisCount"], after["pendingAnalysisCount"]), (2, 2, 0, 0))
        self.assertEqual(after["assessment"]["reportPath"], "")
        self.assertTrue(partial.is_file())
        self.assertEqual(first_finding.read_bytes(), first_bytes)
        self.assertEqual({path: path.read_bytes() for path in artifacts}, artifacts)
        self.assertEqual(self.sessions.load_session(assessment_id, session_id).token_uses, token_uses)
        for item in after["endpoints"]:
            self.assertEqual(item["status"], "COMPLETE")
            self.assertGreater(item["findingCount"], 0)
        model = UnifiedReportGenerator(self.storage).build_model(assessment_id)
        names = {"LAB-EXE", "HOME-QUICK"}
        self.assertEqual({row["displayName"] for row in model["endpoints"]}, names)
        self.assertEqual({name for row in model["findings"] for name in row["endpointReferences"]}, names)
        self.assertEqual({name for row in model["remediationPlan"] for name in row["affectedEndpoints"]}, names)
        proof = model["integrity"]
        self.assertEqual(proof["signedReceiptIntegrity"], "VERIFIED")
        self.assertEqual(proof["evidencePackageIntegrity"], "VERIFIED")
        report = lab.generate_unified_report(assessment_id, allow_without_cve=True)
        self.assertIn("2 of 2 planned endpoints assessed", report.read_text(encoding="utf-8"))

    def test_actions_with_same_name_and_different_installations_keep_distinct_anchors(self):
        software = [
            {"displayName": "Synthetic Remediation", "normalizedVendor": "fixture",
             "normalizedProduct": "remediation", "displayVersion": "1.0", "version": "1.0",
             "lifecycleStatus": "OUT_OF_SUPPORT", "anchorId": f"fixture-{arch}", "architecture": arch}
            for arch in ("X64", "ARM64")
        ]
        actions = _software_remediation([{"displayName": "Endpoint 1", "softwareResults": software}], [])
        self.assertEqual(len(actions), 2)
        self.assertEqual(actions[0]["action"], actions[1]["action"])
        self.assertEqual(len({action["anchorId"] for action in actions}), 2)
