"""Session-bound submission validation and storage pipeline."""

from __future__ import annotations

import logging
import threading
from datetime import datetime
from pathlib import Path
from typing import Any

from cryptography import x509
from cryptography.hazmat.primitives import serialization

from csa_console.audit import ConsoleAuditLog
from csa_console.canonical import (
    path_lock,
    sha256_bytes,
    write_canonical_json,
)
from csa_console.enums import SubmissionState
from csa_console.endpoint_names import short_computer_name
from csa_console.identifiers import random_id, utc_now, utc_text
from csa_console.models import AssessmentSession, SubmissionReceipt
from csa_console.network import source_is_allowed
from csa_console.nonces import NonceError, NonceService
from csa_console.package import (
    EvidencePackageValidator,
    PackageValidationError,
    ValidatedPackage,
)
from csa_console.receipts import sign_receipt, verify_receipt
from csa_console.serde import model_to_dict
from csa_console.sessions import AssessmentSessionService, SessionError
from csa_console.storage import AssessmentStorage

LOGGER = logging.getLogger(__name__)


class SubmissionRejected(ValueError):
    """Expose only a structured submission rejection state."""

    def __init__(self, state: SubmissionState, safe_message: str) -> None:
        """Create a rejection without retaining raw package content."""

        super().__init__(safe_message)
        self.state = state
        self.safe_message = safe_message


class AcceptedEvidenceError(ValueError):
    """Report a safe refusal to reopen recorded evidence."""


class SubmissionService:
    """Issue nonces and process endpoint packages through one trust boundary."""

    def __init__(self, storage: AssessmentStorage | None = None) -> None:
        """Create a submission service."""

        self.storage = storage or AssessmentStorage()
        self.sessions = AssessmentSessionService(self.storage)
        self.nonces = NonceService(self.storage)
        self._lock = threading.Lock()

    def request_nonce(
        self,
        assessment_id: str,
        session_id: str,
        submission_id: str,
        enrollment_token: str,
        source_address: str,
        trusted_envelope: tuple[str, str] | None = None,
        requested_execution_mode: str = "NOT_RECORDED",
    ) -> str:
        """Authenticate a collector and issue a one-use nonce."""

        session = self.sessions.load_session(assessment_id, session_id)
        self._require_source(session, source_address)
        try:
            self.sessions.verify_token(session, enrollment_token)
        except SessionError as error:
            raise SubmissionRejected(
                SubmissionState.REJECTED_TOKEN, str(error)
            ) from error
        from csa_console.trusted_grants import TrustedGrantStore
        if TrustedGrantStore(self.storage).required(session):
            try:
                envelope_id, proof = trusted_envelope or ("", "")
                TrustedGrantStore(self.storage).consume(session, envelope_id, proof, submission_id, "HTTPS", source_address, requested_execution_mode)
            except ValueError as error:
                raise SubmissionRejected(SubmissionState.REJECTED_REPLAY, "CSA-TRUST-SESSION") from error
        nonce = self.nonces.issue(session, submission_id, source_address)
        self._audit(assessment_id).append(
            "submission_requested",
            {
                "sessionId": session_id,
                "submissionId": submission_id,
                "sourceAddressHash": sha256_bytes(source_address.encode("utf-8")),
            },
        )
        return nonce.nonce

    def accept(
        self,
        *,
        assessment_id: str,
        session_id: str,
        submission_id: str,
        enrollment_token: str,
        nonce: str,
        source_address: str,
        archive_bytes: bytes,
    ) -> tuple[SubmissionReceipt, ValidatedPackage, Path]:
        """Validate, store and acknowledge one endpoint package."""

        received_digest = sha256_bytes(archive_bytes)
        session = self.sessions.load_session(assessment_id, session_id)
        self._audit(assessment_id).append(
            "submission_received",
            {
                "sessionId": session_id,
                "submissionId": submission_id,
                "transportDigest": received_digest,
            },
        )
        self._require_source(session, source_address)
        try:
            self.sessions.verify_token(session, enrollment_token)
        except SessionError as error:
            self._reject(
                assessment_id,
                submission_id,
                SubmissionState.REJECTED_TOKEN,
                received_digest,
            )
            raise SubmissionRejected(
                SubmissionState.REJECTED_TOKEN, str(error)
            ) from error
        try:
            from csa_console.trusted_grants import TrustedGrantStore
            if TrustedGrantStore(self.storage).required(session):
                TrustedGrantStore(self.storage).require_authorized_submission(session, submission_id)
            self.nonces.consume(
                session, submission_id, nonce, source_address
            )
        except (NonceError, ValueError) as error:
            self._reject(
                assessment_id,
                submission_id,
                SubmissionState.REJECTED_REPLAY,
                received_digest,
            )
            raise SubmissionRejected(
                SubmissionState.REJECTED_REPLAY, str(error)
            ) from error
        if len(archive_bytes) > session.maximum_package_size:
            self._reject(
                assessment_id,
                submission_id,
                SubmissionState.REJECTED_PACKAGE_LIMIT,
                received_digest,
            )
            raise SubmissionRejected(
                SubmissionState.REJECTED_PACKAGE_LIMIT,
                "Package exceeds the session size limit",
            )
        quarantine_path = self.storage.path(
            assessment_id,
            "submissions",
            "quarantine",
            f"{submission_id}.csa.zip",
        )
        quarantine_path.write_bytes(archive_bytes)
        quarantine_path.chmod(0o600)
        self._audit(assessment_id).append(
            "submission_quarantined",
            {"submissionId": submission_id, "transportDigest": received_digest,
             "stage": "IMMUTABLE_STAGING", "eventClass": "STAGING", "code": "CSA-SUB-STAGED"},
        )
        validator = EvidencePackageValidator(
            maximum_package_size=session.maximum_package_size
        )
        try:
            package = validator.validate(
                archive_bytes,
                enrollment_token=enrollment_token,
                expected_assessment_id=assessment_id,
                expected_session_id=session_id,
                expected_submission_id=submission_id,
                expected_nonce=nonce,
                expected_profile_digest=session.collection_profile_digest,
            )
        except PackageValidationError as error:
            quarantine_path.unlink(missing_ok=True)
            state = _submission_state(error.state)
            self._reject(
                assessment_id, submission_id, state, received_digest
            )
            raise SubmissionRejected(state, error.safe_message) from error
        trusted_builds = {
            str(item)
            for item in session.report_configuration.get(
                "trustedCollectorBuildDigests", []
            )
        }
        if package.manifest.get("collectorBuildDigest") not in trusted_builds:
            quarantine_path.unlink(missing_ok=True)
            self._reject(
                assessment_id,
                submission_id,
                SubmissionState.REJECTED_UNTRUSTED_COLLECTOR,
                package.package_digest,
            )
            raise SubmissionRejected(
                SubmissionState.REJECTED_UNTRUSTED_COLLECTOR,
                "Collector build digest is not trusted for this session",
            )
        index_path = self.storage.path(
            assessment_id, "submissions", "index.json"
        )
        try:
            TrustedGrantStore(self.storage).require_evidence_binding(session, submission_id, "HTTPS", package)
        except ValueError as error:
            quarantine_path.unlink(missing_ok=True)
            self._reject(assessment_id, submission_id, SubmissionState.REJECTED_UNTRUSTED_COLLECTOR, package.package_digest)
            raise SubmissionRejected(SubmissionState.REJECTED_UNTRUSTED_COLLECTOR, "CSA-TRUST-ENGINE") from error
        with self._lock, path_lock(index_path):
            index = self._load_index(assessment_id)
            duplicate = any(
                item.get("submissionId") == submission_id
                or item.get("packageDigest") == package.package_digest
                for item in index
            )
            if duplicate:
                quarantine_path.unlink(missing_ok=True)
                self._reject(
                    assessment_id,
                    submission_id,
                    SubmissionState.REJECTED_REPLAY,
                    package.package_digest,
                )
                raise SubmissionRejected(
                    SubmissionState.REJECTED_REPLAY,
                    "Duplicate submission ID or package digest",
                )
            repeat_endpoint = any(item.get("deviceId") == package.manifest["deviceId"] for item in index)
            accepted_path = self.storage.path(
                assessment_id,
                "submissions",
                "accepted",
                f"{submission_id}.csa.zip",
            )
            receipt_components = ("submissions", "accepted", f"{submission_id}.receipt.json")
            receipt_path = self.storage.path(assessment_id, *receipt_components)
            received_at = utc_text()
            index.append(
                {
                    "assessmentId": assessment_id,
                    "sessionId": session_id,
                    "submissionId": submission_id,
                    "deviceId": package.manifest["deviceId"],
                    "computerName": short_computer_name(package.evidence.get("device", {})),
                    "packageDigest": package.package_digest,
                    "transportDigest": received_digest,
                    "transport": "HTTPS",
                    "state": SubmissionState.EVIDENCE_ACCEPTED.value,
                    "receivedAt": received_at,
                    "sourceAddressHash": sha256_bytes(
                        source_address.encode("utf-8")
                    ),
                }
            )
            index.sort(key=lambda item: str(item["submissionId"]))
            try:
                unsigned_receipt = {
                    "assessmentId": assessment_id,
                    "sessionId": session_id,
                    "submissionId": submission_id,
                    "receivedAt": received_at,
                    "packageDigest": package.package_digest,
                    "validationStatus": "ACCEPTED",
                    "serverReceiptId": random_id("RCP-"),
                    "cleanupConfirmed": None,
                }
                if not session.tls_private_key_path:
                    raise RuntimeError("Session receipt signing key is unavailable")
                receipt = SubmissionReceipt(
                    assessment_id=assessment_id,
                    session_id=session_id,
                    submission_id=submission_id,
                    received_at=received_at,
                    package_digest=package.package_digest,
                    validation_status="ACCEPTED",
                    server_receipt_id=unsigned_receipt["serverReceiptId"],
                    server_signature=sign_receipt(unsigned_receipt, session.tls_private_key_path),
                )
                receipt_value = model_to_dict(receipt)
                quarantine_path.replace(accepted_path)
                self.storage.write_json(assessment_id, receipt_components, receipt_value)
                # The index publishes acceptance only after the package, receipt
                # and enrollment accounting have been persisted.
                self.sessions.record_token_use(session)
                self.storage.write_json(
                    assessment_id, ("submissions", "index.json"), {"items": index}
                )
            except Exception:
                for path in (quarantine_path, accepted_path, receipt_path):
                    try:
                        path.unlink(missing_ok=True)
                    except OSError:
                        LOGGER.warning("CSA-SUB-STAGING-CLEANUP-FAILED submission=%s", submission_id)
                raise
        from csa_console.trust_receipts import record_accepted_provenance
        record_accepted_provenance(self.storage, session, package, receipt_value, "HTTPS")
        try:
            self._audit(assessment_id).append(
                "submission_accepted",
                {
                    "stage": "EVIDENCE_ACCEPTED", "eventClass": "ACCEPTED",
                    "repeatEndpoint": repeat_endpoint,
                    "sessionId": session_id,
                    "submissionId": submission_id,
                    "packageDigest": package.package_digest,
                    "receiptId": receipt.server_receipt_id,
                },
            )
        except (OSError, ValueError):
            LOGGER.warning("CSA-AUDIT-WRITE-FAILED stage=EVIDENCE_ACCEPTED submission=%s", submission_id)
        return receipt, package, accepted_path

    def list_submissions(self, assessment_id: str) -> list[dict[str, Any]]:
        """Return accepted submission metadata in deterministic order."""

        return self._load_index(assessment_id)

    def load_accepted_package(self, assessment_id: str, submission_id: str) -> ValidatedPackage:
        """Verify and reopen an accepted package without changing its authorization."""
        rows = [row for row in self.list_submissions(assessment_id) if row.get("submissionId") == submission_id]
        if len(rows) != 1 or rows[0].get("state") != SubmissionState.EVIDENCE_ACCEPTED.value:
            raise AcceptedEvidenceError("CSA-ANALYSIS-ACCEPTED-ENTRY")
        entry = rows[0]
        try:
            session = self.sessions.load_session(assessment_id, entry["sessionId"])
            transport = entry["transport"]
            status_by_transport = {"HTTPS": "ACCEPTED", "OFFLINE_ENCRYPTED": "ACCEPTED_OFFLINE"}
            if entry.get("assessmentId") != assessment_id or transport not in status_by_transport:
                raise AcceptedEvidenceError("CSA-ANALYSIS-ACCEPTED-ENTRY")
            receipt = self.storage.read_json(assessment_id, "submissions", "accepted", f"{submission_id}.receipt.json")
            cert_path = session.tls_certificate_path
            certificate = x509.load_pem_x509_certificate(Path(cert_path).read_bytes())
            expected = {"assessmentId": assessment_id, "sessionId": session.session_id,
                        "submissionId": submission_id, "packageDigest": entry["packageDigest"],
                        "validationStatus": status_by_transport[transport]}
            if (sha256_bytes(certificate.public_bytes(serialization.Encoding.DER)) != session.tls_fingerprint
                    or any(receipt.get(key) != value for key, value in expected.items())
                    or not verify_receipt(receipt, cert_path)):
                raise AcceptedEvidenceError("CSA-ANALYSIS-ACCEPTED-RECEIPT")
            archive = self.storage.path(assessment_id, "submissions", "accepted", f"{submission_id}.csa.zip")
            with archive.open("rb") as stream:
                data = stream.read(session.maximum_package_size + 1)
            transport_digest = entry.get("transportDigest")
            if ((transport == "HTTPS" and not transport_digest)
                    or (transport_digest and transport_digest != sha256_bytes(data))):
                raise AcceptedEvidenceError("CSA-ANALYSIS-ACCEPTED-ARCHIVE")
            package = EvidencePackageValidator(maximum_package_size=session.maximum_package_size).validate_recorded(
                data, assessment_id=assessment_id, session_id=session.session_id, submission_id=submission_id,
                profile_digest=session.collection_profile_digest, verified_receipt_digest=receipt["packageDigest"],
            )
            if ("computerName" in entry and entry["computerName"] != short_computer_name(package.evidence.get("device", {}))):
                raise AcceptedEvidenceError("CSA-ANALYSIS-ACCEPTED-ENTRY")
            if (package.manifest["deviceId"] != entry["deviceId"] or package.manifest["collectorBuildDigest"]
                    not in session.report_configuration.get("trustedCollectorBuildDigests", [])):
                raise AcceptedEvidenceError("CSA-ANALYSIS-ACCEPTED-COLLECTOR")
            from csa_console.trusted_grants import TrustedGrantStore
            from csa_console.trust_receipts import verify_trust_receipt
            grants = TrustedGrantStore(self.storage)
            if grants.required(session):
                grants.require_evidence_binding(session, submission_id, transport, package)
                trust = self.storage.read_json(assessment_id, "submissions", "accepted", f"{submission_id}.trust.json")
                if not verify_trust_receipt(trust, session=session, receipt=receipt, manifest=package.manifest,
                                            transport=transport,
                                            source=grants.submission_provenance(session, submission_id, transport)):
                    raise AcceptedEvidenceError("CSA-ANALYSIS-ACCEPTED-TRUST")
            return package
        except AcceptedEvidenceError:
            raise
        except (OSError, ValueError, KeyError, TypeError) as error:
            raise AcceptedEvidenceError("CSA-ANALYSIS-ACCEPTED-EVIDENCE") from error

    def update_processing_state(
        self,
        assessment_id: str,
        submission_id: str,
        state: str,
        *,
        analysis_error: dict[str, Any] | None = None,
    ) -> None:
        """Persist one allowlisted endpoint processing transition."""

        allowed = {
            "RECEIVED",
            "VALIDATING",
            "NORMALIZING",
            "ANALYZING",
            "COMPLETE",
            "ERROR",
        }
        if state not in allowed:
            raise ValueError("Unknown endpoint processing state")
        index_path = self.storage.path(
            assessment_id, "submissions", "index.json"
        )
        with self._lock, path_lock(index_path):
            index = self._load_index(assessment_id)
            matched = False
            for item in index:
                if item.get("submissionId") == submission_id:
                    if state == "ERROR" and item.get("processingState") == state and analysis_error is None:
                        return
                    item["processingState"] = state
                    if analysis_error is not None:
                        item["analysisError"] = analysis_error
                    elif state != "ERROR":
                        item.pop("analysisError", None)
                    matched = True
                    break
            if not matched:
                raise ValueError("Submission was not found")
            self.storage.write_json(
                assessment_id, ("submissions", "index.json"), {"items": index}
            )
        self._audit(assessment_id).append(
            "submission_processing_state_changed",
            {"submissionId": submission_id, "processingState": state},
        )

    def remove_submission(
        self,
        assessment_id: str,
        submission_id: str,
    ) -> None:
        """Remove one explicitly selected endpoint submission and derived data."""

        index_path = self.storage.path(
            assessment_id, "submissions", "index.json"
        )
        with self._lock, path_lock(index_path):
            index = self._load_index(assessment_id)
            remaining = [
                item
                for item in index
                if item.get("submissionId") != submission_id
            ]
            if len(remaining) == len(index):
                raise ValueError("Submission was not found")
            for components in (
                ("submissions", "accepted", f"{submission_id}.csa.zip"),
                ("submissions", "accepted", f"{submission_id}.evidence.json"),
                ("submissions", "accepted", f"{submission_id}.receipt.json"),
                ("normalized", f"{submission_id}.json"),
                ("findings", f"{submission_id}.json"),
            ):
                self.storage.path(assessment_id, *components).unlink(
                    missing_ok=True
                )
            report_root = self.storage.path(
                assessment_id, "reports", "endpoints"
            )
            for path in report_root.glob(f"{submission_id}*"):
                if path.is_file():
                    path.unlink()
            self.storage.write_json(
                assessment_id,
                ("submissions", "index.json"),
                {"items": remaining},
            )
        self._audit(assessment_id).append(
            "submission_removed",
            {"submissionId": submission_id},
        )

    def _require_source(
        self, session: AssessmentSession, source_address: str
    ) -> None:
        """Enforce the session source network contract."""

        if utc_now() >= _parse_utc(session.expires_at):
            raise SubmissionRejected(
                SubmissionState.REJECTED_EXPIRED, "Assessment session has expired"
            )
        if not source_is_allowed(session, source_address):
            raise SubmissionRejected(
                SubmissionState.REJECTED_UNAUTHORIZED_SOURCE,
                "Submission source is outside the session scope",
            )

    def _load_index(self, assessment_id: str) -> list[dict[str, Any]]:
        """Load the accepted submission index."""

        path = self.storage.path(
            assessment_id, "submissions", "index.json"
        )
        if not path.exists():
            return []
        data = self.storage.read_json(
            assessment_id, "submissions", "index.json"
        )
        return [
            item for item in data.get("items", []) if isinstance(item, dict)
        ]

    def _reject(
        self,
        assessment_id: str,
        submission_id: str,
        state: SubmissionState,
        digest: str,
    ) -> None:
        """Persist only safe rejection metadata and audit state."""

        metadata = {
            "submissionId": submission_id,
            "state": state.value,
            "digest": digest,
            "rejectedAt": utc_text(),
        }
        write_canonical_json(
            self.storage.path(
                assessment_id,
                "submissions",
                "rejected",
                f"{submission_id}.json",
            ),
            metadata,
        )
        self._audit(assessment_id).append(
            "submission_rejected",
            {
                "submissionId": submission_id,
                "state": state.value,
                "digest": digest,
            },
        )

    def _audit(self, assessment_id: str) -> ConsoleAuditLog:
        """Return the assessment audit log."""

        return ConsoleAuditLog(
            self.storage.path(assessment_id, "audit", "audit.jsonl")
        )


def _submission_state(value: str) -> SubmissionState:
    """Convert validator state text to a known rejection state."""

    try:
        return SubmissionState(value)
    except ValueError:
        return SubmissionState.REJECTED_SCHEMA


def _parse_utc(value: str) -> datetime:
    """Parse a UTC timestamp."""

    return datetime.fromisoformat(value.replace("Z", "+00:00"))
