"""Shared CSA Lab application service used by GUI and automation adapters."""

from __future__ import annotations

import hashlib
import hmac
import ipaddress
import json
import logging
import os
import re
import secrets
import shutil
import subprocess
import sys
import threading
import time
import zipfile
from collections.abc import Callable
from dataclasses import fields
from pathlib import Path
from typing import Any

from csa_lab.secrets import NvdSecretStore
from cve.exceptions import CveScanCancelled
from cve.status import normalize_metadata, aggregate_statuses

from csa_console.audit import ConsoleAuditLog
from csa_console.distribution import DistributionPolicy, DistributionState
from csa_console.canonical import path_lock, read_json, write_canonical_json
from csa_console.archive import export_assessment_archive
from csa_console.collector_package import (
    create_collector_package,
    verify_collector_package,
)
from csa_console.enums import SessionStatus
from csa_console.fleet import FleetAnalyzer, submission_progress
from csa_console.endpoint_names import endpoint_labels, short_computer_name
from csa_console.identifiers import utc_text
from csa_console.offline import OfflineImportService
from csa_console.portal import (
    JOIN_CODE_ALPHABET,
    JOIN_CODE_LENGTH,
    PortalBinding,
    normalize_join_code,
)
from csa_console.pipeline import ConsoleAnalysisPipeline
from csa_console.serde import model_to_dict
from evidence.ntlm import ntlm_audit
from csa_console.server import ConsoleHttpsServer
from csa_console.sessions import AssessmentSessionService
from csa_console.storage import AssessmentStorage
from csa_console.submission import SubmissionService
from csa_lab.collector_executable import build_bound_collector, build_script_collector
from csa_lab.collector_executable import read_bound_collector_payload
from csa_lab.collector_launcher import build_powershell_launcher
from csa_lab.firewall import (
    FirewallManager,
    NullFirewallManager,
    WindowsFirewallManager,
)
from csa_lab.models import (
    AssessmentWizardRequest,
    EndpointDashboardItem,
    EndpointUiStatus,
    FirewallRuleSpec,
    LabAssessmentState,
    LabAssessmentStatus,
)

LOGGER = logging.getLogger(__name__)


class LabApplicationService:
    """Orchestrate assessments without exposing security credentials to the UI."""

    def __init__(
        self,
        data_root: str | Path | None = None,
        *,
        firewall: FirewallManager | None = None,
        collector_bootstrap: str | Path | None = None,
        executable_path: str | Path | None = None,
    ) -> None:
        """Create the shared application service and scan for orphaned state."""

        root = Path(data_root) if data_root else default_data_root() / "assessments"
        self.storage = AssessmentStorage(root)
        self.sessions = AssessmentSessionService(self.storage)
        self.submissions = SubmissionService(self.storage)
        self.firewall = firewall or (
            WindowsFirewallManager() if os.name == "nt" else NullFirewallManager()
        )
        self.collector_bootstrap = Path(
            collector_bootstrap or _default_collector_bootstrap()
        ).resolve()
        self.executable_path = str(
            Path(executable_path or sys.executable).resolve()
        )
        self._servers: dict[str, ConsoleHttpsServer] = {}
        self._threads: dict[str, threading.Thread] = {}
        self._cve_jobs: dict[str, dict[str, Any]] = {}
        self._cve_cancel_events: dict[str, threading.Event] = {}
        self._cve_started: dict[str, float] = {}
        self._cve_lock = threading.RLock()
        self._cve_persisted = {}
        from cve.intelligence_refresh import IntelligenceRefresh
        self.intelligence = IntelligenceRefresh(root.parent / "intelligence")
        self.automatic_intelligence = False
        self._lock = threading.RLock()
        self._secret = self._load_or_create_join_secret()
        self._application_audit().append(
            "application_started",
            {"version": "5.7.2", "processId": os.getpid()},
        )
        self.detect_recovery_items()
        self._recover_cve_jobs()

    def nvd_settings(self) -> dict:
        """Return configuration presence, never the stored credential."""
        return NvdSecretStore(self.storage.root.parent).status()

    def intelligence_status(self) -> dict:
        return self.intelligence.status()

    def configure_intelligence(self, action, interval=None) -> dict:
        if action == "refresh":
            self.intelligence.start(force=True)
        elif action == "save":
            self.intelligence.configure(interval)
        elif action == "cancel":
            self.intelligence.stop()
        else:
            raise ValueError("Unknown intelligence settings action")
        return self.intelligence_status()

    def configure_nvd(self, action: str, key: str | None = None) -> dict:
        store = NvdSecretStore(self.storage.root.parent)
        if action == "save":
            store.save(key)
        elif action == "remove":
            store.remove()
        elif action == "test":
            from cve.client import NvdClient, NVD_CVE_ENDPOINT

            class ProbeCache:
                def get(self, cache_key):
                    return None

                def set(self, *args):
                    pass

            try:
                client = NvdClient(api_key=store.load(), cache=ProbeCache(), timeout=10, max_retries=0)
                try:
                    client._get_json(NVD_CVE_ENDPOINT, {"resultsPerPage": 1})
                finally:
                    client.session.close()
            except Exception:
                return {**store.status(), "connection": "FAILED", "message": "NVD connection failed. Check the key activation, network and provider availability."}
            return {**store.status(), "connection": "SUCCESS", "message": "NVD connection succeeded."}
        else:
            raise ValueError("Unknown NVD settings action")
        self._application_audit().append("nvd_key_configuration_changed", {"savedKey": store.status()["savedKey"]})
        return store.status()

    def load_ui_preferences(self) -> dict[str, str]:
        """Load validated local UI preferences outside assessment evidence."""

        path = self.storage.root.parent / "config" / "ui-preferences.json"
        if not path.is_file():
            return {"theme": "system"}
        try:
            theme = str(read_json(path).get("theme", "system")).lower()
        except (OSError, ValueError, json.JSONDecodeError):
            LOGGER.warning("CSA Lab UI preferences are invalid; using defaults")
            return {"theme": "system"}
        if theme not in {"system", "light", "dark"}:
            theme = "system"
        return {"theme": theme}

    def save_ui_preferences(self, theme: str) -> dict[str, str]:
        """Persist an allowlisted local UI theme preference atomically."""

        normalized = str(theme).lower()
        if normalized not in {"system", "light", "dark"}:
            raise ValueError("Theme must be System, Light, or Dark")
        preferences = {"theme": normalized}
        write_canonical_json(
            self.storage.root.parent / "config" / "ui-preferences.json",
            preferences,
        )
        return preferences

    def create_assessment(
        self, request: AssessmentWizardRequest
    ) -> LabAssessmentState:
        """Create an assessment, bounded session and ready Collector executable."""

        request.validate()
        reference = request.reference_number or request.organization or "UNSPECIFIED"
        assessment = self.sessions.create_assessment(
            request.name,
            reference,
            created_by="CSA Lab",
        )
        try:
            session, token = self.sessions.open_session(
                assessment.assessment_id,
                expected_devices=request.expected_endpoints,
                allowed_submissions=int(request.allowed_submissions or 0),
                expires_in_hours=request.session_expiry_hours,
                allowed_source_networks=(
                    [request.source_subnet] if request.source_subnet else []
                ),
                listen_address=request.listener_address,
                listen_port=request.listener_port,
                created_by="CSA Lab",
            )
            package_directory = self.storage.path(
                assessment.assessment_id,
                "downloads",
                session.session_id,
                "package",
            )
            package_directory.mkdir(parents=True, exist_ok=True)
            create_collector_package(
                session,
                token,
                package_directory,
                server_url=(
                    f"https://{request.listener_address}:"
                    f"{request.listener_port}"
                ),
            )
            manifest = verify_collector_package(package_directory)
            self.sessions.trust_collector_build(
                session, str(manifest["collectorBuildDigest"])
            )
            collector_path = self.storage.path(
                assessment.assessment_id,
                "downloads",
                session.session_id,
                "CSA-Collector.exe",
            )
            build_bound_collector(
                self.collector_bootstrap,
                package_directory,
                collector_path,
            )
            build_script_collector(
                package_directory, collector_path.with_name("CSA-PowerShell-Collector.zip")
            )
            state = LabAssessmentState(
                assessment_id=assessment.assessment_id,
                session_id=session.session_id,
                name=request.name,
                organization=request.organization,
                reference_number=request.reference_number,
                assessor_notes=request.assessor_notes,
                description=request.description,
                created_at=assessment.created_at,
                expected_endpoints=request.expected_endpoints,
                listener_address=request.listener_address,
                listener_port=request.listener_port,
                source_subnet=request.source_subnet,
                network_profile=request.network_profile,
                interface_id=request.interface_id,
                status=LabAssessmentStatus.DRAFT,
                expires_at=session.expires_at,
                offline_collection=request.offline_collection,
                firewall_rule_name=(
                    f"{WindowsFirewallManager.RULE_PREFIX}"
                    f"{assessment.assessment_id} {session.session_id[-8:]}"
                ),
                collector_path=str(collector_path),
                settings={
                    "collectionProfile": request.collection_profile,
                    "activeValidation": False,
                    "privacyMode": "strict",
                    "includeTechnicalEvidence": True,
                    "includeAudit": True,
                    "includeEndpointDetails": True,
                },
            )
            self._write_state(state)
            self._audit(assessment.assessment_id).append(
                "assessment_configuration_created",
                {
                    "sessionId": session.session_id,
                    "expectedEndpoints": request.expected_endpoints,
                    "offlineEnabled": request.offline_collection,
                },
            )
            self._audit(assessment.assessment_id).append(
                "certificate_created",
                {
                    "sessionId": session.session_id,
                    "certificateMode": "GENERATED",
                    "expiresAt": session.expires_at,
                },
            )
            return state
        except Exception:
            self._audit(assessment.assessment_id).append(
                "assessment_creation_failed", {"stage": "SESSION_OR_COLLECTOR"}
            )
            raise
        finally:
            token = ""

    def list_assessments(self) -> list[dict[str, Any]]:
        """Return newest-first GUI summaries without secret material."""

        values: list[dict[str, Any]] = []
        states = [
            self.load_state(path.parent.name)
            for path in self.storage.root.glob("*/lab-state.json")
        ]
        for state in sorted(
            states,
            key=lambda item: (item.created_at, item.assessment_id),
            reverse=True,
        ):
            fleet_data = FleetAnalyzer(
                self.storage
            ).load_latest_endpoint_data(state.assessment_id)
            progress = submission_progress(*fleet_data)
            values.append(
                {
                    "assessmentId": state.assessment_id,
                    "name": state.name,
                    "createdAt": state.created_at,
                    "status": state.status.value,
                    "expectedEndpoints": state.expected_endpoints,
                    "uniqueEndpoints": progress["acceptedEndpointCount"],
                    "acceptedSubmissions": progress["acceptedSubmissionCount"],
                    "duplicateSubmissions": progress["acceptedSubmissionCount"] - progress["acceptedEndpointCount"],
                    **progress,
                    "reportStatus": (
                        "GENERATED" if state.report_path else "NOT_GENERATED"
                    ),
                }
            )
        return values

    def delete_draft_assessment(self, assessment_id: str) -> None:
        """Delete an empty draft after closing its unused session."""

        state = self.load_state(assessment_id)
        if state.status != LabAssessmentStatus.DRAFT:
            raise ValueError("Only an empty draft assessment can be deleted")
        self.delete_assessment(assessment_id)

    def delete_assessment(self, assessment_id: str) -> None:
        """Permanently delete a draft or terminal local assessment."""

        with self._lock:
            state = self.load_state(assessment_id)
            allowed_statuses = {
                LabAssessmentStatus.DRAFT,
                LabAssessmentStatus.CLOSED,
                LabAssessmentStatus.COMPLETED,
            }
            if state.status not in allowed_statuses:
                raise ValueError(
                    "Only a draft, closed, or completed assessment can be "
                    "deleted"
                )
            if assessment_id in self._servers:
                raise ValueError("Stop collection before deleting an assessment")
            if (
                state.status == LabAssessmentStatus.DRAFT
                and (
                    state.download_count
                    or state.report_path
                    or self.submissions.list_submissions(assessment_id)
                    or self.dashboard(assessment_id)
                )
            ):
                raise ValueError(
                    "This assessment contains activity or evidence and cannot "
                    "be deleted as a draft"
                )
            if self.firewall.exists(state.firewall_rule_name):
                raise ValueError(
                    "Temporary network access must be cleaned up before "
                    "deleting this assessment"
                )
            session = self.sessions.load_session(
                assessment_id, state.session_id
            )
            if session.status in {SessionStatus.OPEN, SessionStatus.PAUSED}:
                self.sessions.set_session_status(
                    assessment_id,
                    state.session_id,
                    SessionStatus.CLOSED,
                )
            self.sessions.close_assessment(assessment_id)
            assessment_audit = self._audit(assessment_id)
            assessment_audit.append(
                "assessment_deletion_requested",
                {
                    "assessmentId": assessment_id,
                    "sessionId": state.session_id,
                    "status": state.status.value,
                },
            )
            final_hash = assessment_audit.final_hash()
            self._application_audit().append(
                "assessment_deletion_started",
                {
                    "assessmentId": assessment_id,
                    "assessmentAuditFinalHash": final_hash,
                    "status": state.status.value,
                },
            )
            shutil.rmtree(self.storage.assessment_path(assessment_id))
            self._application_audit().append(
                "assessment_deleted",
                {
                    "assessmentId": assessment_id,
                    "assessmentAuditFinalHash": final_hash,
                    "status": state.status.value,
                },
            )

    def load_state(self, assessment_id: str) -> LabAssessmentState:
        """Load one persisted Lab assessment state."""

        data = self.storage.read_json(assessment_id, "lab-state.json")
        known = {item.name for item in fields(LabAssessmentState)}
        values: dict[str, Any] = {}
        for name in known:
            camel = name.split("_")[0] + "".join(
                part[:1].upper() + part[1:] for part in name.split("_")[1:]
            )
            if camel in data:
                values[name] = data[camel]
        values["status"] = LabAssessmentStatus(values["status"])
        state = LabAssessmentState(**values)
        portal_path = self.storage.path(
            assessment_id,
            "sessions",
            f"{state.session_id}.portal.json",
        )
        if portal_path.exists():
            portal = self.storage.read_json(
                assessment_id,
                "sessions",
                f"{state.session_id}.portal.json",
            )
            state.download_count = int(portal.get("downloadCount", 0))
        return state

    def configure_development_distribution(self, assessment_id: str, *, enabled: bool, allowed_sources: list[str]) -> dict:
        """Explicit localhost-assessor opt-in; never a pilot/release approval."""
        import ipaddress
        if (type(enabled) is not bool or not isinstance(allowed_sources, list) or len(allowed_sources) > 32
                or not all(isinstance(item, str) for item in allowed_sources)):
            raise ValueError("Invalid development distribution configuration")
        sources = sorted({str(ipaddress.ip_address(item)) for item in allowed_sources})
        if enabled and (not sources or len(sources) > 32):
            raise ValueError("Restricted development requires 1 to 32 explicit assessor endpoint addresses")
        state = self.load_state(assessment_id)
        from csa_console.trusted_grants import TrustedGrantStore
        session_path = self.storage.path(assessment_id, "sessions", state.session_id + ".json")
        with self._lock, path_lock(session_path):
            session = self.sessions.load_session(assessment_id, state.session_id)
            if enabled and TrustedGrantStore(self.storage).required(session):
                raise ValueError("A trusted session cannot downgrade to unsigned development; create a separate development assessment")
            if enabled and assessment_id in self._servers:
                raise ValueError("Pause collection before enabling restricted development distribution")
            session.report_configuration["distribution"] = {
                "mode": "DEVELOPMENT_UNSIGNED" if enabled else "TRUST_ENROLLMENT_PENDING",
                "assessorOnly": enabled, "allowedSources": sources if enabled else [],
            }
            self.sessions._write_session(session)
            policy = DistributionPolicy.from_session(session)
            server = self._servers.get(assessment_id)
            if server is not None and server.portal is not None:
                server.portal.distribution_policy = policy
        self._audit(assessment_id).append("distribution_policy_changed", {
            "sessionId": state.session_id, "state": policy.state.value,
            "allowedSourceDigests": ["sha256:" + hashlib.sha256(item.encode()).hexdigest() for item in sources],
        })
        return {"state": policy.state.value, "assessorOnly": bool(enabled)}

    def start_collection(self, assessment_id: str) -> LabAssessmentState:
        """Start the scoped HTTPS portal and temporary firewall lifecycle."""

        with self._lock:
            if assessment_id in self._servers:
                return self.load_state(assessment_id)
            state = self.load_state(assessment_id)
            session = self.sessions.load_session(
                assessment_id, state.session_id
            )
            if session.status == SessionStatus.PAUSED:
                session = self.sessions.set_session_status(
                    assessment_id, state.session_id, SessionStatus.OPEN
                )
            if session.status != SessionStatus.OPEN:
                raise ValueError("Collection session is no longer active")
            distribution = DistributionPolicy.from_session(session)
            simple_delivery = None
            if distribution.state != DistributionState.DEVELOPMENT_UNSIGNED:
                from csa_lab.simple_delivery import SimpleDelivery, prepare_start
                authorization = prepare_start(self, state, session)
                if authorization is not None:
                    simple_delivery = SimpleDelivery(self, assessment_id, authorization)
            script_path, launcher, credential_hash = None, b"", ""
            if distribution.state == DistributionState.DEVELOPMENT_UNSIGNED:
                script_path = Path(state.collector_path).with_name("CSA-PowerShell-Collector.zip")
                if not script_path.is_file():
                    build_script_collector(Path(state.collector_path).parent / "package", script_path)
                if not hmac.compare_digest(script_path.read_bytes(), read_bound_collector_payload(state.collector_path)):
                    raise ValueError("Collector transport package mismatch")
                credential = secrets.token_urlsafe(32)
                launcher = build_powershell_launcher(
                    script_path, session,
                    f"https://{state.listener_address}:{state.listener_port}", credential,
                    self.storage.path(assessment_id, "downloads", state.session_id, "signing"),
                )
                credential_hash = hashlib.sha256(credential.encode("utf-8")).hexdigest()
            code = self.join_code(assessment_id)
            portal = PortalBinding(
                assessment_id=assessment_id,
                session_id=state.session_id,
                join_code_hash=hashlib.sha256(
                    normalize_join_code(code).encode("utf-8")
                ).hexdigest(),
                collector_path=Path(state.collector_path),
                script_collector_path=script_path,
                launcher_bytes=launcher,
                launcher_token_hash=credential_hash,
                expires_at=state.expires_at,
                maximum_downloads=max(
                    state.expected_endpoints + 10,
                    session.allowed_submission_count + 5,
                ),
                storage=self.storage,
                download_count=state.download_count,
                distribution_policy=distribution,
            )
            server = ConsoleHttpsServer(
                assessment_id,
                state.session_id,
                self.storage,
                portal=portal,
                analyze_automatically=True,
                simple_delivery=simple_delivery,
            )
            spec = FirewallRuleSpec(
                rule_name=state.firewall_rule_name,
                program_path=self.executable_path,
                local_address=state.listener_address,
                local_port=state.listener_port,
                remote_subnet=state.source_subnet,
                profile=state.network_profile,
            )
            try:
                self.firewall.create(spec)
                self._audit(assessment_id).append(
                    "firewall_not_required_loopback" if isinstance(self.firewall,WindowsFirewallManager)
                        and ipaddress.ip_address(state.listener_address).is_loopback else "firewall_rule_created",
                    {
                        "sessionId": state.session_id,
                        "ruleName": state.firewall_rule_name,
                        "localPort": state.listener_port,
                        "remoteSubnet": state.source_subnet,
                    },
                )
                thread = threading.Thread(
                    target=server.serve_forever,
                    name=f"CSA-{state.session_id[-8:]}",
                    daemon=True,
                )
                thread.start()
                self._servers[assessment_id] = server
                self._threads[assessment_id] = thread
                self._write_portal_status(state, active=True)
                self._audit(assessment_id).append(
                    "download_portal_activated",
                    {
                        "sessionId": state.session_id,
                        "expiresAt": state.expires_at,
                    },
                )
            except Exception:
                server.shutdown()
                self.firewall.remove(state.firewall_rule_name)
                raise
            state.status = LabAssessmentStatus.COLLECTING
            state.recovery_details = []
            self._write_state(state)
            self._audit(assessment_id).append(
                "collection_started",
                {
                    "sessionId": state.session_id,
                    "listenAddress": state.listener_address,
                    "listenPort": state.listener_port,
                },
            )
            return state

    def pause_collection(self, assessment_id: str) -> LabAssessmentState:
        """Pause new activity while preserving all received evidence."""

        with self._lock:
            state = self.load_state(assessment_id)
            self._stop_runtime(state)
            self.sessions.set_session_status(
                assessment_id, state.session_id, SessionStatus.PAUSED
            )
            state.status = LabAssessmentStatus.PAUSED
            self._write_state(state)
            self._audit(assessment_id).append(
                "collection_paused", {"sessionId": state.session_id}
            )
            return state

    def resume_collection(self, assessment_id: str) -> LabAssessmentState:
        """Resume a paused session with the same scoped security controls."""

        state = self.load_state(assessment_id)
        if state.status not in {
            LabAssessmentStatus.PAUSED,
            LabAssessmentStatus.RECOVERY_REQUIRED,
        }:
            raise ValueError("Only a paused assessment can be resumed")
        self.sessions.set_session_status(
            assessment_id, state.session_id, SessionStatus.OPEN
        )
        self._audit(assessment_id).append(
            "collection_resumed", {"sessionId": state.session_id}
        )
        return self.start_collection(assessment_id)

    def stop_collection(self, assessment_id: str) -> LabAssessmentState:
        """Close credentials, listener, portal and temporary firewall access."""

        with self._lock:
            state = self.load_state(assessment_id)
            self._stop_runtime(state)
            session = self.sessions.load_session(
                assessment_id, state.session_id
            )
            if session.status != SessionStatus.CLOSED:
                self.sessions.set_session_status(
                    assessment_id, state.session_id, SessionStatus.CLOSED
                )
            endpoint_count = len(self.dashboard(assessment_id))
            state.status = (
                LabAssessmentStatus.READY_FOR_REPORT
                if endpoint_count
                else LabAssessmentStatus.CLOSED
            )
            state.recovery_details = []
            self._write_state(state)
            self._audit(assessment_id).append(
                "collection_stopped", {"sessionId": state.session_id}
            )
            return state

    def join_code(self, assessment_id: str) -> str:
        """Derive a short, assessment-bound, non-persisted join code."""

        state = self.load_state(assessment_id)
        context = (
            f"CSA-JOIN-V1|{state.assessment_id}|{state.session_id}|"
            f"{state.expires_at}"
        ).encode("utf-8")
        characters: list[str] = []
        counter = 0
        while len(characters) < JOIN_CODE_LENGTH:
            digest = hmac.digest(
                self._secret, context + counter.to_bytes(2, "big"), "sha256"
            )
            counter += 1
            for value in digest:
                if value >= 248:
                    continue
                characters.append(JOIN_CODE_ALPHABET[value % 31])
                if len(characters) == JOIN_CODE_LENGTH:
                    break
        compact = "".join(characters)
        return normalize_join_code(compact)

    def portal_url(self, assessment_id: str) -> str:
        """Return the user-facing portal address for one assessment."""

        state = self.load_state(assessment_id)
        return (
            f"https://{state.listener_address}:{state.listener_port}/join/"
            f"{self.join_code(assessment_id)}/"
        )

    def dashboard(self, assessment_id: str, *, fleet_data=None, include_pending=True) -> list[EndpointDashboardItem]:
        """Build a latest-submission endpoint dashboard."""

        latest, _all, index = fleet_data if fleet_data is not None else FleetAnalyzer(
            self.storage
        ).load_latest_endpoint_data(assessment_id)
        metadata = {
            str(item.get("submissionId")): item
            for item in index
            if isinstance(item, dict)
        }
        result: list[EndpointDashboardItem] = []
        names = {}
        analyzed_submissions: set[str] = set()
        for endpoint in latest:
            submission_id = str(endpoint["submissionId"])
            analyzed_submissions.add(submission_id)
            item = metadata.get(submission_id, {})
            evidence_path = self.storage.path(
                assessment_id, "normalized", f"{submission_id}.json"
            )
            evidence = (
                self.storage.read_json(
                    assessment_id, "normalized", f"{submission_id}.json"
                )
                if evidence_path.exists()
                else {}
            )
            privilege = evidence.get("privilegeContext", {})
            names[endpoint["deviceId"]] = short_computer_name(evidence.get("identity", evidence.get("device", {})))
            severity_counts: dict[str, int] = {}
            for finding in endpoint.get("findings", []):
                value = finding.get("finding", {})
                if value.get("status") not in {"FAIL", "WARNING"}:
                    continue
                severity = str(value.get("severity", "INFO"))
                severity_counts[severity] = severity_counts.get(severity, 0) + 1
            limitations = endpoint.get("coverage", {}).get("limitations", [])
            receipt_path = self.storage.path(
                assessment_id,
                "submissions",
                "accepted",
                f"{submission_id}.receipt.json",
            )
            receipt_status = "RECORDED" if receipt_path.exists() else "MISSING"
            result.append(
                EndpointDashboardItem(
                    device_id=str(endpoint.get("deviceId", "UNKNOWN")),
                    submission_id=submission_id,
                    status=EndpointUiStatus.COMPLETE,
                    transport=_transport_label(
                        str(item.get("transport", "UNKNOWN"))
                    ),
                    coverage_percent=float(
                        endpoint.get("coverage", {}).get(
                            "overallCoveragePercent", 0.0
                        )
                    ),
                    finding_count=len(endpoint.get("findings", [])),
                    received_at=str(item.get("receivedAt", "")),
                    collector_version=str(
                        evidence.get("collectorVersion", "UNKNOWN")
                    ),
                    execution_mode=str(
                        privilege.get("executionMode", "UNKNOWN")
                    ),
                    integrity_level=str(
                        privilege.get("integrityLevel", "UNKNOWN")
                    ),
                    is_elevated=bool(privilege.get("isElevated", False)),
                    local_administrator_member=privilege.get(
                        "isLocalAdministratorMember"
                    ),
                    receipt_status=receipt_status,
                    evidence_digest=str(endpoint.get("evidenceSetDigest", "")),
                    severity_counts=dict(sorted(severity_counts.items())),
                    ntlm_audit=ntlm_audit(evidence),
                    capability_gaps=[
                        value for value in limitations if isinstance(value, dict)
                    ],
                    cve_analysis_status=normalize_metadata(endpoint.get("cveSummary", {}),
                        evidence.get("softwareCollection", {}).get("status", "NOT_EVALUATED"), endpoint.get("cveAnalysisStatus", "NOT_PERFORMED"))["status"],
                    cve_summary=normalize_metadata(endpoint.get("cveSummary", {}),
                        evidence.get("softwareCollection", {}).get("status", "NOT_EVALUATED"), endpoint.get("cveAnalysisStatus", "NOT_PERFORMED")),
                )
            )
        labels = endpoint_labels(index, names)
        for item in result:
            item.display_name = labels[item.device_id]
        if not include_pending:
            return result
        pending_states = {
            "RECEIVED": EndpointUiStatus.RECEIVED,
            "VALIDATING": EndpointUiStatus.VALIDATING,
            "NORMALIZING": EndpointUiStatus.NORMALIZING,
            "ANALYZING": EndpointUiStatus.ANALYZING,
            "ERROR": EndpointUiStatus.ERROR,
        }
        for item in index:
            submission_id = str(item.get("submissionId", ""))
            if not submission_id or submission_id in analyzed_submissions:
                continue
            processing = str(
                item.get("processingState", "RECEIVED")
            )
            result.append(
                EndpointDashboardItem(
                    device_id=str(item.get("deviceId", "UNKNOWN")),
                    display_name=labels.get(item.get("deviceId"), "Endpoint"),
                    submission_id=submission_id,
                    status=pending_states.get(
                        processing, EndpointUiStatus.RECEIVED
                    ),
                    transport=_transport_label(
                        str(item.get("transport", "UNKNOWN"))
                    ),
                    coverage_percent=None,
                    finding_count=None,
                    received_at=str(item.get("receivedAt", "")),
                    collector_version="PENDING",
                    execution_mode="PENDING",
                    integrity_level="PENDING",
                    is_elevated=False,
                    local_administrator_member=None,
                    receipt_status=("RECORDED" if self.storage.path(assessment_id, "submissions", "accepted",
                        f"{submission_id}.receipt.json").is_file() else "MISSING"),
                    evidence_digest=str(item.get("packageDigest", "")),
                    cve_analysis_status="NOT_PERFORMED",
                    analysis_error=item.get("analysisError", {}),
                )
            )
        latest_by_device: dict[str, EndpointDashboardItem] = {}
        for item in sorted(
            result, key=lambda value: (value.received_at, value.submission_id)
        ):
            latest_by_device[item.device_id] = item
        return [
            latest_by_device[key] for key in sorted(latest_by_device)
        ]

    def retry_endpoint_analysis(self, assessment_id: str, submission_id: str) -> None:
        """Recover one committed endpoint on the local assessor console."""
        from csa_console.submission import AcceptedEvidenceError

        with self._lock, self._cve_lock:
            state = self.load_state(assessment_id)
            if self._cve_jobs.get(assessment_id, {}).get("state") in {"RUNNING", "CANCELLING"}:
                raise ValueError("Wait for the running CVE analysis before retrying endpoint analysis.")
            pipeline = ConsoleAnalysisPipeline(self.storage)
            try:
                recovered = pipeline.recover_accepted_analysis(assessment_id, submission_id)
            except AcceptedEvidenceError:
                raise
            except Exception:
                raise ValueError("CSA-ENDPOINT-ANALYSIS-FAILED") from None
            if recovered and state.report_path:
                state.report_path = ""
                state.report_generated_at = ""
                if state.status == LabAssessmentStatus.COMPLETED:
                    state.status = LabAssessmentStatus.READY_FOR_REPORT
                self._write_state(state)

    def import_offline(
        self, assessment_id: str, package_path: str | Path
    ) -> EndpointDashboardItem:
        """Import and analyze one authenticated encrypted offline package."""

        with self._lock:
            state = self.load_state(assessment_id)
            if not state.offline_collection:
                raise ValueError("Offline collection is disabled")
            allowed_statuses = {
                LabAssessmentStatus.COLLECTING,
                LabAssessmentStatus.CLOSED,
                LabAssessmentStatus.READY_FOR_REPORT,
                LabAssessmentStatus.COMPLETED,
            }
            if state.status not in allowed_statuses:
                raise ValueError(
                    "Offline packages can be imported while collecting or "
                    "after collection has been stopped"
                )
            previous_status = state.status
            package = OfflineImportService(self.storage).import_file(
                assessment_id, package_path, analyze=True
            )
            report_invalidated = bool(state.report_path)
            if report_invalidated:
                state.report_path = ""
                state.report_generated_at = ""
            if state.status != LabAssessmentStatus.COLLECTING:
                state.status = LabAssessmentStatus.READY_FOR_REPORT
            self._write_state(state)
            self._audit(assessment_id).append(
                "offline_import_completed",
                {
                    "submissionId": str(package.manifest["submissionId"]),
                    "previousStatus": previous_status.value,
                    "resultingStatus": state.status.value,
                    "reportInvalidated": report_invalidated,
                },
            )
            item = next(
                value
                for value in self.dashboard(assessment_id)
                if value.submission_id == package.manifest["submissionId"]
            )
            return item

    def run_cve_analysis(
        self,
        assessment_id: str,
        progress_callback: Callable[[dict[str, Any]], None] | None = None,
        cancel_event: threading.Event | None = None,
    ) -> list[EndpointDashboardItem]:
        """Run CVE analysis for every latest completed endpoint."""

        state = self.load_state(assessment_id)
        if state.status == LabAssessmentStatus.DRAFT:
            raise ValueError(
                "At least one completed endpoint analysis is required"
            )
        latest, _all, _index = FleetAnalyzer(
            self.storage
        ).load_latest_endpoint_data(assessment_id)
        if not latest:
            raise ValueError(
                "At least one completed endpoint analysis is required"
            )
        audit = self._audit(assessment_id)
        audit.append(
            "assessment_cve_analysis_started",
            {"endpointCount": len(latest)},
        )
        pipeline = ConsoleAnalysisPipeline(self.storage)
        completed = 0
        partial = 0
        failed = 0
        not_evaluated = 0
        endpoint_total = len(latest)
        from analyzer import AssessmentIntelligence
        from cve.intelligence_refresh import KEV_FILE, LIFECYCLE_FILE

        directory = self.intelligence.snapshot_directory()
        if self.automatic_intelligence:
            self.intelligence.start()
        api_key = NvdSecretStore(self.storage.root.parent).load()
        timers: dict[str, float] = {}
        started = time.perf_counter()
        with AssessmentIntelligence(directory, lifecycle_snapshot=directory / LIFECYCLE_FILE,
                                    kev_snapshot=directory / KEV_FILE) as scan_resources:
            for endpoint_index, endpoint in enumerate(latest, start=1):
                if cancel_event is not None and cancel_event.is_set():
                    raise CveScanCancelled("CVE scan cancelled")
                submission_id = str(endpoint["submissionId"])

                def endpoint_progress(
                    details: dict[str, Any],
                    *,
                    current_index: int = endpoint_index,
                    current_submission: str = submission_id,
                ) -> None:
                    products_total = int(details.get("products_total", 0) or 0)
                    products_processed = int(
                        details.get("products_processed", 0) or 0
                    )
                    product_fraction = (
                        min(products_processed / products_total, 1.0)
                        if products_total
                        else 0.0
                    )
                    phase = str(details.get("phase", "SCANNING"))
                    cves_total = int(details.get("cves_total", 0) or 0)
                    cves_processed = int(
                        details.get("cves_processed", 0) or 0
                    )
                    if phase == "ENRICHING":
                        enrichment_fraction = (
                            min(cves_processed / cves_total, 1.0)
                            if cves_total
                            else 1.0
                        )
                        endpoint_fraction = 0.7 + 0.29 * enrichment_fraction
                    elif phase == "FINALIZING":
                        endpoint_fraction = 0.99
                    else:
                        endpoint_fraction = 0.7 * product_fraction
                    overall = min(
                        99,
                        int(
                            (
                                (current_index - 1 + endpoint_fraction)
                                / endpoint_total
                            )
                            * 100
                        ),
                    )
                    _emit_progress(
                        progress_callback,
                        {
                            "state": "RUNNING",
                            "phase": phase,
                            "percent": overall,
                            "endpointIndex": current_index,
                            "endpointTotal": endpoint_total,
                            "submissionId": current_submission,
                            "productsProcessed": products_processed,
                            "productsTotal": products_total,
                            "currentProduct": str(
                                details.get("current_product", "")
                            ),
                            "currentVersion": str(
                                details.get("current_version", "")
                            ),
                            "cvesProcessed": cves_processed,
                            "cvesTotal": cves_total,
                            "currentCve": str(
                                details.get("current_cve", "")
                            ),
                            "provider": str(details.get("provider", "")),
                            "waitSeconds": float(details.get("wait_seconds", 0) or 0),
                            "retryAttempt": int(details.get("retry_attempt", 0) or 0),
                            "productRemainingSeconds": float(details.get("product_remaining_seconds",0) or 0),
                        },
                    )

                _emit_progress(
                    progress_callback,
                    {
                        "state": "RUNNING",
                        "phase": "PREPARING_ENDPOINT",
                        "percent": int(((endpoint_index - 1) / endpoint_total) * 100),
                        "endpointIndex": endpoint_index,
                        "endpointTotal": endpoint_total,
                        "submissionId": submission_id,
                        "productsProcessed": 0,
                        "productsTotal": 0,
                        "currentProduct": "",
                        "currentVersion": "",
                    },
                )
                result = pipeline.retry_analysis(
                    assessment_id,
                    submission_id,
                    run_cve=True,
                    cve_progress_callback=endpoint_progress,
                    nvd_api_key=api_key,
                    cve_session=scan_resources,
                    cve_cancel_event=cancel_event,
                )
                for key, value in result.cve_summary.get("telemetry", {}).items():
                    if type(value) in {int, float} and (key.endswith("Seconds") or key.startswith(
                            ("nvd", "cpeCache", "cveCache", "publicQuery", "remoteCve", "remoteCpe", "providerErrors",
                             "cveProgramRequests", "cisaKevRequests"))):
                        timers[key] = timers.get(key, 0) + value
                if result.cve_analysis_status == "COMPLETE":
                    completed += 1
                elif result.cve_analysis_status == "PARTIAL":
                    partial += 1
                elif result.cve_analysis_status == "NOT_EVALUATED":
                    not_evaluated += 1
                else:
                    failed += 1
        audit.append(
            "assessment_cve_analysis_completed",
            {
                "endpointCount": len(latest),
                "complete": completed,
                "partial": partial,
                "failed": failed,
                "notEvaluated": not_evaluated,
                "telemetry": {**timers, "totalSeconds": round(time.perf_counter() - started, 3)},
            },
        )
        if state.report_path:
            state.report_path = ""
            state.report_generated_at = ""
            if state.status == LabAssessmentStatus.COMPLETED:
                state.status = LabAssessmentStatus.READY_FOR_REPORT
            self._write_state(state)
        return self.dashboard(assessment_id, include_pending=False)

    def start_cve_analysis(self, assessment_id: str) -> dict[str, Any]:
        """Start one auditable CVE analysis job in the background."""

        with self._cve_lock:
            current = self._cve_jobs.get(assessment_id)
            if current and current.get("state") in {"RUNNING", "CANCELLING"}:
                return dict(current)
            latest, _all, _index = FleetAnalyzer(
                self.storage
            ).load_latest_endpoint_data(assessment_id)
            if not latest:
                raise ValueError(
                    "At least one completed endpoint analysis is required"
                )
            state = self.load_state(assessment_id)
            if state.report_path:
                state.report_path = ""
                state.report_generated_at = ""
                if state.status == LabAssessmentStatus.COMPLETED:
                    state.status = LabAssessmentStatus.READY_FOR_REPORT
                self._write_state(state)
            progress = {
                "jobId":secrets.token_hex(12),
                "state": "RUNNING",
                "result": "PENDING",
                "phase": "PREPARING",
                "percent": 0,
                "endpointIndex": 0,
                "endpointTotal": len(latest),
                "submissionId": "",
                "productsProcessed": 0,
                "productsTotal": 0,
                "currentProduct": "",
                "currentVersion": "",
                "message": "Preparing CVE analysis",
            }
            self._cve_jobs[assessment_id] = progress
            self._cve_cancel_events[assessment_id] = threading.Event()
            self._cve_started[assessment_id] = time.monotonic()
            self.storage.write_json(assessment_id,("cve","job.json"),dict(progress))
            worker = threading.Thread(
                target=self._run_cve_job,
                args=(assessment_id,progress["jobId"]),
                name=f"CSA-CVE-{assessment_id}",
                daemon=True,
            )
            initial = dict(progress)
            worker.start()
            return initial

    def cve_analysis_progress(self, assessment_id: str) -> dict[str, Any]:
        """Return the current in-memory CVE job state for an assessment."""

        self.load_state(assessment_id)
        with self._cve_lock:
            result = dict(
                self._cve_jobs.get(
                    assessment_id,
                    {
                        "state": "IDLE",
                        "result": "NOT_STARTED",
                        "phase": "IDLE",
                        "percent": 0,
                    },
                )
            )
            if assessment_id in self._cve_started:
                result["elapsedSeconds"] = int(time.monotonic() - self._cve_started[assessment_id])
            return result

    def _recover_cve_jobs(self):
        for path in self.storage.root.glob("*/cve/job.json"):
            try:
                progress=read_json(path)
                if progress.get("state") in {"RUNNING","CANCELLING"}:
                    progress.update(state="INTERRUPTED",result="PARTIAL",phase="INTERRUPTED",
                        message="CSA-CVE-INTERRUPTED: Completed products are checkpointed. Run CVE Analysis to retry incomplete products.")
                    write_canonical_json(path,progress)
                    assessment_id=path.parent.parent.name
                    for finding in self.storage.path(assessment_id,"findings").glob("*.json"):
                        document=read_json(finding)
                        if document.get("cveAnalysisStatus")=="RUNNING":
                            document["cveAnalysisStatus"]="PARTIAL"
                            document["cveSummary"]={**document.get("cveSummary",{}),"status":"PARTIAL",
                                "scanCompleted":False,"scanComplete":False,"coverageComplete":False,"incompleteReason":"APPLICATION_INTERRUPTED"}
                            write_canonical_json(finding,document)
                self._cve_jobs[path.parent.parent.name]=progress
            except (OSError,ValueError,KeyError):
                LOGGER.warning("CSA-CVE-RECOVERY: Invalid job marker; accepted evidence remains available.")
        # 5.6.8.4 did not persist a job marker. Recover its RUNNING findings as
        # incomplete too, without inventing user cancellation or provider success.
        for path in self.storage.root.glob("*/findings/*.json"):
            try:
                value=read_json(path)
                if value.get("cveAnalysisStatus")!="RUNNING": continue
                value["cveAnalysisStatus"]="PARTIAL"
                value["cveSummary"]={**value.get("cveSummary",{}),"status":"PARTIAL","scanCompleted":False,
                    "coverageComplete":False,"incompleteReason":"APPLICATION_INTERRUPTED"}
                write_canonical_json(path,value)
                self._cve_jobs.setdefault(path.parent.parent.name,{"state":"INTERRUPTED","result":"PARTIAL",
                    "phase":"INTERRUPTED","percent":0,"message":"CSA-CVE-INTERRUPTED: Restart analysis to retry incomplete products; existing evidence is retained."})
            except (OSError,ValueError,KeyError):
                LOGGER.warning("CSA-CVE-RECOVERY: Finding recovery remains incomplete.")

    def cancel_cve_analysis(self, assessment_id: str) -> dict[str, Any]:
        """Request an interruptible stop of the active scan."""

        self.load_state(assessment_id)
        with self._cve_lock:
            current = self._cve_jobs.get(assessment_id)
            if current and current.get("state")=="CANCELLED": return dict(current)
            if current is None or current.get("state") not in {"RUNNING", "CANCELLING"}:
                raise ValueError("No CVE analysis is running")
            self._cve_cancel_events[assessment_id].set()
            current["state"] = "CANCELLING"
            current["message"] = "Cancelling CVE analysis"
            return dict(current)

    def _run_cve_job(self, assessment_id: str,job_id=None) -> None:
        """Execute a background CVE job and publish a terminal state."""

        with self._cve_lock:
            job_id=job_id or self._cve_jobs[assessment_id].get("jobId")
            cancel_event=self._cve_cancel_events[assessment_id]
        def update(details: dict[str, Any]) -> None:
            with self._cve_lock:
                current = self._cve_jobs.setdefault(assessment_id, {})
                if current.get("jobId")!=job_id:return
                if current.get("state") in {"CANCELLED","COMPLETED","FAILED","INTERRUPTED"} and details.get("state")=="RUNNING":return
                current.update(details)
                if self._cve_cancel_events.get(assessment_id) and self._cve_cancel_events[assessment_id].is_set() and current.get("state") == "RUNNING":
                    current["state"] = "CANCELLING"
                current["message"] = _cve_progress_message(current)
                if assessment_id in self._cve_started:
                    current["elapsedSeconds"]=int(time.monotonic()-self._cve_started[assessment_id])
                snapshot=dict(current)
                now=time.monotonic()
                persist=(now-self._cve_persisted.get(assessment_id,0)>.5 or current.get("state") not in {"RUNNING","CANCELLING"})
                if persist: self._cve_persisted[assessment_id]=now
            if persist: self.storage.write_json(assessment_id,("cve","job.json"),snapshot)

        try:
            endpoints = self.run_cve_analysis(
                assessment_id,
                progress_callback=update,
                cancel_event=cancel_event,
            )
            if cancel_event.is_set():
                raise CveScanCancelled("CVE scan cancelled")
            statuses = {
                item.cve_analysis_status
                for item in endpoints
                if item.status == EndpointUiStatus.COMPLETE
            }
            result = aggregate_statuses(statuses)

            update(
                {
                    "state": "COMPLETED",
                    "result": result,
                    "phase": "COMPLETED",
                    "percent": 100,
                    "currentProduct": "",
                    "currentVersion": "",
                }
            )
        except CveScanCancelled:
            LOGGER.info("CVE analysis cancelled: assessment=%s", assessment_id)
            self._audit(assessment_id).append("assessment_cve_analysis_cancelled", {})
            update({"state": "CANCELLED", "result": "CANCELLED", "phase": "CANCELLED",
                    "message": "CVE analysis cancelled; endpoint results are incomplete"})
        except Exception as error:
            with self._cve_lock:
                failed_phase = str(
                    self._cve_jobs.get(assessment_id, {}).get(
                        "phase", "UNKNOWN"
                    )
                )
            LOGGER.exception(
                "CVE analysis job failed: assessment=%s phase=%s",
                assessment_id,
                failed_phase,
            )
            update(
                {
                    "state": "FAILED",
                    "result": "FAILED",
                    "phase": "FAILED",
                    "message": (
                        "CVE analysis failed during "
                        f"{failed_phase} ({type(error).__name__})"
                    ),
                }
            )
        finally:
            with self._cve_lock:
                if self._cve_jobs.get(assessment_id,{}).get('jobId')==job_id:
                    started=self._cve_started.pop(assessment_id,None)
                    if started is not None:self._cve_jobs[assessment_id]["elapsedSeconds"]=int(time.monotonic()-started)
                    self._cve_cancel_events.pop(assessment_id, None)

    def has_active_analysis(self):
        with self._cve_lock:
            return any(job.get("state") in {"RUNNING","CANCELLING"} for job in self._cve_jobs.values())

    def generate_unified_report(
        self,
        assessment_id: str,
        *,
        include_technical_evidence: bool = True,
        include_audit: bool = True,
        include_endpoint_details: bool = True,
        allow_without_cve: bool = False,
    ) -> Path:
        """Generate the one primary self-contained assessment report."""

        from csa_lab.unified_report import UnifiedReportGenerator

        state = self.load_state(assessment_id)
        if state.status not in {
            LabAssessmentStatus.READY_FOR_REPORT,
            LabAssessmentStatus.COMPLETED,
        }:
            raise ValueError(
                "Stop collection before generating the final report"
            )
        endpoints = self.dashboard(assessment_id, include_pending=False)
        if not any(
            item.status == EndpointUiStatus.COMPLETE for item in endpoints
        ):
            raise ValueError(
                "At least one completed endpoint analysis is required"
            )
        incomplete_cve = [
            item
            for item in endpoints
            if item.status == EndpointUiStatus.COMPLETE
            and item.cve_analysis_status != "COMPLETE"
        ]
        if incomplete_cve and not allow_without_cve:
            raise ValueError("CVE analysis is not complete")
        if incomplete_cve:
            self._audit(assessment_id).append(
                "report_without_complete_cve_acknowledged",
                {
                    "endpointCount": len(incomplete_cve),
                    "statuses": sorted(
                        {
                            item.cve_analysis_status
                            for item in incomplete_cve
                        }
                    ),
                },
            )
        output = UnifiedReportGenerator(self.storage).generate(
            assessment_id,
            include_technical_evidence=include_technical_evidence,
            include_audit=include_audit,
            include_endpoint_details=include_endpoint_details,
        )
        state.report_path = str(output)
        state.report_generated_at = utc_text()
        state.status = LabAssessmentStatus.COMPLETED
        self._write_state(state)
        return output

    def audit_status(self, assessment_id: str) -> dict[str, Any]:
        """Verify and return the assessment audit chain summary."""

        return self._audit(assessment_id).verify()

    def export_archive(
        self,
        assessment_id: str,
        passphrase: str,
    ) -> Path:
        """Export one assessment as an encrypted, verifiable archive."""

        self.load_state(assessment_id)
        export_root = self.storage.root.parent / "exports"
        export_root.mkdir(parents=True, exist_ok=True)
        stamp = utc_text().replace(":", "").replace("-", "")
        output = export_root / f"{assessment_id}-{stamp}.csa-archive"
        return export_assessment_archive(
            self.storage,
            assessment_id,
            output,
            passphrase,
        )

    def export_diagnostic_bundle(self) -> Path:
        """Export sanitized logs and aggregate health metadata for support."""

        application_root = self.storage.root.parent
        diagnostics_root = application_root / "diagnostics"
        diagnostics_root.mkdir(parents=True, exist_ok=True)
        stamp = utc_text().replace(":", "").replace("-", "")
        output = diagnostics_root / f"CSA-Diagnostics-{stamp}.zip"
        assessments: list[dict[str, Any]] = []
        for item in self.list_assessments():
            assessment_id = str(item["assessmentId"])
            try:
                audit = self.audit_status(assessment_id)
            except Exception:
                audit = {"auditVerificationStatus": "FAILED"}
            assessments.append(
                {
                    "assessmentReference": hashlib.sha256(
                        assessment_id.encode("utf-8")
                    ).hexdigest()[:16],
                    "status": item["status"],
                    "auditStatus": audit.get(
                        "auditVerificationStatus", "FAILED"
                    ),
                }
            )
        summary = {
            "schemaVersion": "5.2",
            "generatedAt": utc_text(),
            "applicationVersion": "5.7.2",
            "assessmentCount": len(assessments),
            "assessments": assessments,
            "containsEvidence": False,
            "containsCredentials": False,
            "applicationControlGuidance": (
                "Do not disable Windows application control as the default "
                "remediation. Use a trusted signed CSA build."
            ),
            "applicationControl": _application_control_metadata(),
            "artifactSignatures": [
                _authenticode_metadata(Path(sys.executable), "CSA Lab"),
                _authenticode_metadata(
                    _default_collector_bootstrap(), "CSA Collector"
                ),
            ],
        }
        with zipfile.ZipFile(
            output,
            "w",
            zipfile.ZIP_DEFLATED,
            compresslevel=9,
        ) as archive:
            archive.writestr(
                "diagnostic-summary.json",
                json.dumps(
                    summary,
                    ensure_ascii=False,
                    indent=2,
                    sort_keys=True,
                ),
            )
            log_root = application_root / "logs"
            for path in sorted(log_root.glob("csa-lab.log*")):
                if not path.is_file():
                    continue
                content = path.read_text(
                    encoding="utf-8", errors="replace"
                )
                archive.writestr(
                    f"logs/{path.name}",
                    _sanitize_diagnostic_log(content),
                )
        self._application_audit().append(
            "diagnostic_bundle_exported",
            {"bundleDigest": hashlib.sha256(output.read_bytes()).hexdigest()},
        )
        return output

    def detect_recovery_items(self) -> list[LabAssessmentState]:
        """Mark orphaned active state without deleting evidence."""

        recovered: list[LabAssessmentState] = []
        for path in self.storage.root.glob("*/lab-state.json"):
            state = self.load_state(path.parent.name)
            details: list[str] = []
            if state.status == LabAssessmentStatus.COLLECTING:
                details.append("Collection was active when CSA Lab stopped")
            if self.firewall.exists(state.firewall_rule_name):
                details.append("Temporary firewall rule remains active")
            stop_marker = self.storage.path(
                state.assessment_id,
                "sessions",
                f"{state.session_id}.stop.json",
            )
            if stop_marker.exists():
                details.append("Stale listener stop marker exists")
            if details:
                state.status = LabAssessmentStatus.RECOVERY_REQUIRED
                state.recovery_details = details
                self._write_state(state)
                self._audit(state.assessment_id).append(
                    "crash_recovery_detected",
                    {
                        "sessionId": state.session_id,
                        "conditionCount": len(details),
                    },
                )
                recovered.append(state)
        return recovered

    def cleanup_recovery(self, assessment_id: str) -> LabAssessmentState:
        """Close orphaned access while retaining assessment evidence."""

        state = self.load_state(assessment_id)
        self._stop_runtime(state)
        marker = self.storage.path(
            assessment_id,
            "sessions",
            f"{state.session_id}.stop.json",
        )
        marker.unlink(missing_ok=True)
        session = self.sessions.load_session(assessment_id, state.session_id)
        if session.status != SessionStatus.CLOSED:
            self.sessions.set_session_status(
                assessment_id, state.session_id, SessionStatus.CLOSED
            )
        state.status = (
            LabAssessmentStatus.READY_FOR_REPORT
            if self.dashboard(assessment_id)
            else LabAssessmentStatus.CLOSED
        )
        state.recovery_details = []
        self._write_state(state)
        self._audit(assessment_id).append(
            "crash_recovery_cleaned",
            {"sessionId": state.session_id, "evidenceRetained": True},
        )
        return state

    def shutdown(self) -> None:
        """Stop all in-process listeners and remove temporary firewall rules."""

        self.intelligence.close()
        with self._lock:
            for assessment_id in list(self._servers):
                state = self.load_state(assessment_id)
                self._stop_runtime(state)
                self.sessions.set_session_status(
                    assessment_id, state.session_id, SessionStatus.PAUSED
                )
                state.status = LabAssessmentStatus.PAUSED
                self._write_state(state)
                self._audit(assessment_id).append(
                    "application_collection_shutdown",
                    {"sessionId": state.session_id},
                )
            self._application_audit().append(
                "application_shutdown", {"processId": os.getpid()}
            )

    def _stop_runtime(self, state: LabAssessmentState) -> None:
        server = self._servers.pop(state.assessment_id, None)
        thread = self._threads.pop(state.assessment_id, None)
        if server is not None:
            server.shutdown()
        if thread is not None:
            thread.join(timeout=10)
        rule_existed = self.firewall.exists(state.firewall_rule_name)
        self.firewall.remove(state.firewall_rule_name)
        self._write_portal_status(state, active=False)
        audit = self._audit(state.assessment_id)
        audit.append(
            "download_portal_deactivated",
            {"sessionId": state.session_id},
        )
        if rule_existed:
            audit.append(
                "firewall_rule_removed",
                {
                    "sessionId": state.session_id,
                    "ruleName": state.firewall_rule_name,
                },
            )

    def _write_state(self, state: LabAssessmentState) -> Path:
        return self.storage.write_json(
            state.assessment_id, ("lab-state.json",), model_to_dict(state)
        )

    def _write_portal_status(
        self, state: LabAssessmentState, *, active: bool
    ) -> Path:
        """Persist non-secret portal lifecycle metadata."""

        existing_path = self.storage.path(
            state.assessment_id,
            "sessions",
            f"{state.session_id}.portal.json",
        )
        download_count = state.download_count
        maximum_downloads = state.expected_endpoints + 10
        if existing_path.exists():
            existing = self.storage.read_json(
                state.assessment_id,
                "sessions",
                f"{state.session_id}.portal.json",
            )
            download_count = int(existing.get("downloadCount", download_count))
            maximum_downloads = int(
                existing.get("maximumDownloads", maximum_downloads)
            )
        return self.storage.write_json(
            state.assessment_id,
            ("sessions", f"{state.session_id}.portal.json"),
            {
                "assessmentId": state.assessment_id,
                "sessionId": state.session_id,
                "expiresAt": state.expires_at,
                "maximumDownloads": maximum_downloads,
                "downloadCount": download_count,
                "active": active,
            },
        )

    def _audit(self, assessment_id: str) -> ConsoleAuditLog:
        return ConsoleAuditLog(
            self.storage.path(assessment_id, "audit", "audit.jsonl")
        )

    def _application_audit(self) -> ConsoleAuditLog:
        return ConsoleAuditLog(
            self.storage.root.parent / "audit" / "application.jsonl"
        )

    def _load_or_create_join_secret(self) -> bytes:
        config = self.storage.root.parent / "config"
        config.mkdir(parents=True, exist_ok=True)
        path = config / "join-secret.bin"
        if not path.exists():
            temporary = path.with_suffix(".tmp")
            temporary.write_bytes(secrets.token_bytes(32))
            temporary.replace(path)
            path.chmod(0o600)
        secret = path.read_bytes()
        if len(secret) != 32:
            raise ValueError("CSA Lab join secret is invalid")
        return secret


def default_data_root() -> Path:
    """Return the Windows application data root used by packaged CSA Lab."""

    local_app_data = os.environ.get("LOCALAPPDATA")
    if local_app_data:
        return Path(local_app_data) / "CSA"
    return Path.home() / ".csa-lab"


def _transport_label(value: str) -> str:
    """Return a precise user-facing transport label."""

    labels = {
        "HTTPS": "HTTPS submission",
        "OFFLINE_ENCRYPTED": "Encrypted offline import",
    }
    return labels.get(value, value.replace("_", " ").title())


def _emit_progress(
    callback: Callable[[dict[str, Any]], None] | None,
    details: dict[str, Any],
) -> None:
    """Send optional CVE progress without coupling analysis to the UI."""

    if callback is not None:
        callback(details)


def _cve_progress_message(progress: dict[str, Any]) -> str:
    """Build a concise user-facing message from structured progress."""

    state = str(progress.get("state", "RUNNING"))
    if state == "FAILED":
        return str(progress.get("message", "CVE analysis failed"))
    if state == "CANCELLED":
        return "CVE analysis cancelled; endpoint results are incomplete"
    if state == "CANCELLING":
        return "Cancelling CVE analysis"
    if state == "COMPLETED":
        result = str(progress.get("result", "NOT_EVALUATED"))
        return f"CVE analysis completed with status {result}"
    phase = str(progress.get("phase", ""))
    if phase in {"RATE_LIMIT_WAIT", "RETRY_WAIT"}:
        provider = str(progress.get("provider") or "NVD")
        seconds = float(progress.get("waitSeconds", 0) or 0)
        attempt = int(progress.get("retryAttempt", 1) or 1)
        label = "rate limit" if phase == "RATE_LIMIT_WAIT" else "transient error"
        return f"{provider}: {label} wait {seconds:.0f}s, attempt {attempt}"
    endpoint_index = int(progress.get("endpointIndex", 0) or 0)
    endpoint_total = int(progress.get("endpointTotal", 0) or 0)
    products_processed = int(progress.get("productsProcessed", 0) or 0)
    products_total = int(progress.get("productsTotal", 0) or 0)
    product = str(progress.get("currentProduct", "") or "")
    cves_processed = int(progress.get("cvesProcessed", 0) or 0)
    cves_total = int(progress.get("cvesTotal", 0) or 0)
    current_cve = str(progress.get("currentCve", "") or "")
    endpoint_text = (
        f"Endpoint {endpoint_index}/{endpoint_total}"
        if endpoint_index and endpoint_total
        else "Preparing endpoints"
    )
    product_text = (
        f", product {min(products_processed + 1, products_total)}/"
        f"{products_total}: {product}"
        if products_total and product
        else ""
    )
    cve_text = (
        f", CVE {min(cves_processed + 1, cves_total)}/{cves_total}: "
        f"{current_cve}"
        if cves_total and current_cve and state == "RUNNING"
        else ""
    )
    return f"{endpoint_text}{product_text}{cve_text}"


def _default_collector_bootstrap() -> Path:
    override = os.environ.get("CSA_COLLECTOR_BOOTSTRAP")
    if override:
        return Path(override)
    packaged = Path(getattr(sys, "_MEIPASS", Path(__file__).resolve().parents[1]))
    candidates = (
        packaged / "collector-bootstrapper" / "CSA-Collector.exe",
        Path(__file__).resolve().parents[1]
        / "build"
        / "collector"
        / "CSA-Collector.exe",
    )
    return next((item for item in candidates if item.exists()), candidates[-1])


def _sanitize_diagnostic_log(value: str) -> str:
    """Remove credentials, network identities and local paths from logs."""

    sanitized = re.sub(
        r"(?i)\b(token|password|secret|private[_ ]?key|(?:nvd[_ ]?)?api[_ ]?key)"
        r"\s*[=:]\s*[^\s,;]+",
        r"\1=[REDACTED]",
        value,
    )
    sanitized = re.sub(
        r"(?<![0-9a-fA-F])(?:\d{1,3}\.){3}\d{1,3}(?![0-9a-fA-F])",
        "[REDACTED_IP]",
        sanitized,
    )
    return re.sub(
        r"(?i)\b[A-Z]:\\(?:[^\\\r\n]+\\)*[^\\\r\n]*",
        "[REDACTED_PATH]",
        sanitized,
    )


def _authenticode_metadata(path: Path, label: str) -> dict[str, Any]:
    """Return safe Authenticode status without exposing local paths."""

    if not path.exists():
        return {"artifact": label, "status": "NOT_AVAILABLE", "publisher": None}
    script = (
        "$s=Get-AuthenticodeSignature -LiteralPath $args[0];"
        "[ordered]@{status=[string]$s.Status;publisher="
        "$(if($s.SignerCertificate){$s.SignerCertificate.Subject}else{$null})}"
        "|ConvertTo-Json -Compress"
    )
    try:
        completed = subprocess.run(
            ["powershell.exe", "-NoProfile", "-Command", script, str(path)],
            check=True,
            capture_output=True,
            text=True,
            timeout=10,
        )
        value = json.loads(completed.stdout)
        return {
            "artifact": label,
            "status": str(value.get("status", "UNKNOWN")),
            "publisher": value.get("publisher"),
        }
    except (OSError, subprocess.SubprocessError, json.JSONDecodeError):
        return {"artifact": label, "status": "UNKNOWN", "publisher": None}


def _application_control_metadata() -> dict[str, Any]:
    """Return safe Windows application-control state for diagnostics."""

    if os.name != "nt":
        return {"detectionStatus": "NOT_SUPPORTED"}
    script = (
        "$ErrorActionPreference='SilentlyContinue';"
        "$ci=Get-ItemProperty 'HKLM:\\SYSTEM\\CurrentControlSet\\Control\\CI\\Policy';"
        "$explorer=Get-ItemProperty "
        "'HKLM:\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Explorer';"
        "$appId=Get-Service -Name AppIDSvc;"
        "$deviceGuard=Get-CimInstance -Namespace "
        "'root\\Microsoft\\Windows\\DeviceGuard' -ClassName Win32_DeviceGuard;"
        "[ordered]@{detectionStatus='COMPLETE';"
        "smartAppControl=$ci.VerifiedAndReputablePolicyState;"
        "smartScreen=$explorer.SmartScreenEnabled;"
        "appLockerService=$(if($appId){[string]$appId.Status}else{$null});"
        "wdacSecurityServicesConfigured=$deviceGuard.SecurityServicesConfigured;"
        "wdacSecurityServicesRunning=$deviceGuard.SecurityServicesRunning}"
        "|ConvertTo-Json -Compress"
    )
    try:
        completed = subprocess.run(
            ["powershell.exe", "-NoProfile", "-Command", script],
            check=True,
            capture_output=True,
            text=True,
            timeout=10,
        )
        value = json.loads(completed.stdout)
        return value if isinstance(value, dict) else {"detectionStatus": "UNKNOWN"}
    except (OSError, subprocess.SubprocessError, json.JSONDecodeError):
        return {"detectionStatus": "UNKNOWN"}
