(() => {
  "use strict";
  const csrf = document.querySelector('meta[name="csa-csrf"]').content;
  const state = { assessments: [], currentId: "", current: null, interfaces: [], timer: null, cveTimer: null, cveRunning: false };
  let endpointRetryInProgress = false;
  let pilotHandoff = null;
  const $ = (id) => document.getElementById(id);
  const themeMedia = window.matchMedia("(prefers-color-scheme: dark)");

  function applyTheme(preference) {
    const normalized = ["system", "light", "dark"].includes(preference) ? preference : "system";
    const resolved = normalized === "system" ? (themeMedia.matches ? "dark" : "light") : normalized;
    document.documentElement.dataset.themePreference = normalized;
    document.documentElement.dataset.theme = resolved;
    document.documentElement.style.colorScheme = resolved;
    document.querySelectorAll('input[name="theme"]').forEach((input) => {
      input.checked = input.value === normalized;
    });
  }

  async function saveTheme(preference) {
    applyTheme(preference);
    try {
      await request("/api/v1/preferences", { method: "POST", body: { theme: preference } });
    } catch (error) {
      showMessage(error.message, true);
    }
  }

  themeMedia.addEventListener?.("change", () => {
    if (document.documentElement.dataset.themePreference === "system") applyTheme("system");
  });

  async function request(path, options = {}, timeoutMs = 15000) {
    const settings = { cache: "no-store", ...options };
    settings.headers = { ...(settings.headers || {}) };
    if (settings.method && settings.method !== "GET") {
      settings.headers["X-CSA-Lab-CSRF"] = csrf;
    }
    if (settings.body && typeof settings.body === "object" && !(settings.body instanceof ArrayBuffer)) {
      settings.headers["Content-Type"] = "application/json";
      settings.body = JSON.stringify(settings.body);
    }
    const controller = new AbortController();
    const timeout = window.setTimeout(() => controller.abort(), timeoutMs);
    let response, data;
    try {
      response = await fetch(path, { ...settings, signal: controller.signal });
      data = await response.json();
    } catch (error) {
      throw new Error(error.name === "AbortError"
        ? `CSA-LAB-TIMEOUT: Lab did not respond within ${timeoutMs / 1000} seconds. Refresh the assessment to check the current status. Collected evidence is retained.`
        : "CSA-LAB-CONNECTION: Connection to the local Lab was lost. Reopen Collector Security Analyzer (CSA) to recover completed results and retry incomplete analysis.");
    } finally { window.clearTimeout(timeout); }
    if (!response.ok) throw new Error(data.message || data.error || "Assessment request failed");
    return data;
  }

  function showMessage(message, error = false) {
    const target = error ? $("error-banner") : $("success-banner");
    const other = error ? $("success-banner") : $("error-banner");
    other.classList.add("hidden");
    target.textContent = message;
    target.classList.remove("hidden");
    window.setTimeout(() => target.classList.add("hidden"), 8000);
  }

  async function loadAssessments() {
    const data = await request("/api/v1/assessments");
    state.assessments = data.assessments;
    renderAssessmentList();
  }

  function renderAssessmentList() {
    const root = $("recent-assessments");
    root.replaceChildren();
    if (!state.assessments.length) {
      const p = document.createElement("p");
      p.className = "muted";
      p.textContent = "No assessments yet.";
      root.append(p);
      return;
    }
    state.assessments.forEach((item) => {
      const button = document.createElement("button");
      button.type = "button";
      button.className = `assessment-item${item.assessmentId === state.currentId ? " active" : ""}`;
      const name = document.createElement("strong");
      name.textContent = item.name;
      const status = document.createElement("span");
      status.textContent = `${assessmentStatus(item.status)}  |  ${item.uniqueEndpoints} / ${item.expectedEndpoints} accepted`;
      const date = document.createElement("span");
      date.textContent = item.createdAt;
      button.append(name, status, date);
      button.addEventListener("click", () => openAssessment(item.assessmentId));
      root.append(button);
    });
  }

  async function openAssessment(assessmentId) {
    if (state.currentId !== assessmentId) {
      pilotHandoff = null;
      for (const id of ["pilot-exe-command", "pilot-standard-command", "pilot-quick-command", "pilot-verification-script", "assessor-pilot-result"]) $(id).textContent = "";
      for (const id of ["download-assessor-pilot", "build-pilot-commands", "copy-pilot-quick"]) $(id).disabled = true;
      $("pilot-delivery-code").value="";
      $("verify-pilot-handoff").disabled=true;$("authorize-pilot-launch").disabled=true;
      $("pilot-status").textContent = "SETUP_REQUIRED — inspect this assessment";
      $("pilot-checks").replaceChildren();
      $("pilot-recipient").value = "";
    }
    if (state.currentId !== assessmentId && state.cveTimer) {
      window.clearTimeout(state.cveTimer);
      state.cveTimer = null;
    }
    state.currentId = assessmentId;
    state.current = await request(`/api/v1/assessments/${encodeURIComponent(assessmentId)}`);
    $("home-view").classList.add("hidden");
    $("assessment-view").classList.remove("hidden");
    renderAssessment();
    renderAssessmentList();
    syncCveProgress().catch(() => {});
  }

  function assessmentStatus(status) {
    return status === "COMPLETED" ? "Report generated" : status.replaceAll("_", " ");
  }

  function renderAssessment() {
    const payload = state.current;
    const assessment = payload.assessment;
    const status = assessment.status;
    const assessedCount = payload.assessedEndpointCount;
    $("assessment-name").textContent = assessment.name;
    $("assessment-reference").textContent = assessment.organization || assessment.referenceNumber || "CSA assessment";
    const ready=payload.collectorReadiness;
    $("collector-readiness").textContent = ready && ready.state === "READY"
      ? "Ready: EXE and Quick Run. Share the Join URL with the authorized customer."
      : ready ? `${ready.state}: ${ready.diagnosticCode || ""} ${ready.instruction}` : "Press Start Collector to prepare EXE and Quick Run.";
    if(ready && ready.diagnostics && ready.diagnostics.length) {
      const last=ready.diagnostics[ready.diagnostics.length-1];
      $("collector-readiness").textContent+=` Last diagnostic (${last.eventClass}): ${last.stage}; ${last.code}; correlation ${last.correlationId || "unavailable"}.`;
    }
    $("distribution-status").textContent = ready ? `${ready.state}: ${ready.diagnosticCode || ""} ${ready.instruction}` : payload.distributionState;
    renderPilotLaunches(payload.pilotLaunches || []);
    $("assessment-status").textContent = assessmentStatus(status);
    $("assessment-status").className = `status status-${status.toLowerCase()}`;
    $("endpoint-count").textContent = `${payload.acceptedEndpointCount} / ${assessment.expectedEndpoints}`;
    $("assessed-endpoint-count").textContent = `${payload.assessedEndpointCount} / ${assessment.expectedEndpoints}`;
    $("failed-analysis-count").textContent = String(payload.failedAnalysisCount);
    $("pending-analysis-count").textContent = String(payload.pendingAnalysisCount);
    $("submission-count").textContent = String(payload.acceptedSubmissionCount);
    $("audit-status").textContent = payload.audit.auditVerificationStatus || "FAILED";
    $("report-status").textContent = assessment.reportPath ? "Generated" : "Not generated";
    $("listener-status").textContent = status === "COLLECTING"
      ? `Collection Server: Running | Listener: ${assessment.listenerAddress}:${assessment.listenerPort} | Firewall: scoped to ${assessment.sourceSubnet}`
      : "Collection server is stopped.";
    const portalVisible = status === "COLLECTING" && payload.portalUrl;
    $("portal-panel").classList.toggle("hidden", !portalVisible);
    $("portal-server").textContent = payload.portalServer || "";
    $("join-code").textContent = payload.joinCode || "";
    $("portal-url").textContent = payload.portalUrl || "";
    $("start-collection").disabled = status !== "DRAFT";
    $("pause-collection").disabled = status !== "COLLECTING";
    $("resume-collection").disabled = !["PAUSED", "RECOVERY_REQUIRED"].includes(status);
    $("stop-collection").disabled = !["COLLECTING", "PAUSED", "RECOVERY_REQUIRED"].includes(status);
    const deletable = ["DRAFT", "CLOSED", "COMPLETED"].includes(status);
    $("delete-assessment").classList.toggle("hidden", !deletable);
    $("delete-assessment").textContent = status === "DRAFT"
      ? "Delete Draft"
      : "Delete Assessment";
    $("generate-report").disabled = !["READY_FOR_REPORT", "COMPLETED"].includes(status)
      || assessedCount === 0 || endpointRetryInProgress;
    $("run-cve-analysis").disabled = assessedCount === 0 || state.cveRunning || endpointRetryInProgress;
    $("open-report").disabled = !assessment.reportPath;
    $("show-report").disabled = !assessment.reportPath;
    if (status === "COLLECTING") {
      $("report-preview").textContent = "Stop collection after endpoint analysis completes to enable the final report.";
    } else if (!assessedCount && payload.acceptedSubmissionCount) {
      $("report-preview").textContent = "Retry an endpoint analysis from its accepted evidence to enable reporting.";
    } else if (assessedCount) {
      $("report-preview").textContent = `Endpoints included ${assessedCount}. CVE analysis ${payload.assessedCveStatuses.join(", ")}. Failed analyses ${payload.failedAnalysisCount}. Awaiting analysis ${payload.pendingAnalysisCount}.`;
    } else {
      $("report-preview").textContent = "A report can be generated after at least one endpoint is analyzed.";
    }
    const recovery = status === "RECOVERY_REQUIRED";
    $("recovery-panel").classList.toggle("hidden", !recovery);
    $("recovery-details").textContent = (assessment.recoveryDetails || []).join(" ");
    renderEndpoints(payload.endpoints);
    renderAdvanced(payload);
  }

  function renderEndpoints(endpoints) {
    const body = $("endpoint-table");
    body.replaceChildren();
    if (!endpoints.length) {
      const row = document.createElement("tr");
      const cell = document.createElement("td");
      cell.colSpan = 9;
      cell.textContent = "No endpoints received.";
      row.append(cell);
      body.append(row);
      return;
    }
    endpoints.forEach((item, index) => {
      const row = document.createElement("tr");
      row.dataset.index = String(index);
      const values = [
        item.displayName,
        item.status === "ERROR" ? "Analysis failed" : item.status === "COMPLETE" ? "Assessed" : item.status,
        item.transport,
        item.coveragePercent === null ? "-" : `${item.coveragePercent}%`,
        item.findingCount === null ? "-" : String(item.findingCount),
        item.cveAnalysisStatus,
        `${item.executionMode} / ${item.integrityLevel}`,
        item.receivedAt,
      ];
      values.forEach((value) => {
        const cell = document.createElement("td");
        cell.textContent = value;
        row.append(cell);
      });
      const action = document.createElement("td");
      if (item.status !== "COMPLETE") {
        const retry = document.createElement("button");
        retry.type = "button";
        retry.textContent = "Retry analysis";
        retry.disabled = endpointRetryInProgress || state.cveRunning;
        retry.addEventListener("click", (event) => {
          event.stopPropagation();
          retryEndpointAnalysis(item.submissionId);
        });
        action.append(retry);
      }
      row.append(action);
      row.addEventListener("click", () => showEndpoint(item));
      body.append(row);
    });
  }

  async function retryEndpointAnalysis(submissionId) {
    if (endpointRetryInProgress || state.cveRunning) return;
    const assessmentId = state.currentId;
    endpointRetryInProgress = true;
    renderAssessment();
    try {
      await request(`/api/v1/assessments/${encodeURIComponent(assessmentId)}/retry-endpoint-analysis`,
        { method: "POST", body: { submissionId } }, 90000);
      showMessage("Endpoint analysis completed from the accepted evidence.");
    } catch (error) {
      showMessage(error.message, true);
    } finally {
      endpointRetryInProgress = false;
      if (state.currentId === assessmentId) {
        $("endpoint-detail").classList.add("hidden");
        await openAssessment(assessmentId);
      }
    }
  }

  function showEndpoint(item) {
    const root = $("endpoint-detail");
    root.replaceChildren();
    const heading = document.createElement("h3");
    heading.textContent = item.displayName;
    const list = document.createElement("dl");
    const ntlm = item.ntlmAudit;
    const values = {
      "Submission ID": item.submissionId,
      "Transport": item.transport,
      "Collector": item.collectorVersion,
      "Execution mode": item.executionMode,
      "Integrity level": item.integrityLevel,
      "Elevated": item.isElevated ? "YES" : "NO",
      "Local admin member": item.localAdministratorMember === null ? "UNKNOWN" : item.localAdministratorMember ? "YES" : "NO",
      "Coverage": `${item.coveragePercent}%`,
      "Receipt": item.receiptStatus,
      ...(ntlm?.state ? {
        "NTLM Operational": ntlm.state.replaceAll("_", " "),
        "NTLM observation window": ntlm.window || "Not collected",
        "NTLM audit policy": ntlm.auditStatus,
        "NTLM policy evidence": ntlm.policies.map(policy => `${policy.label} · ${policy.value} (${policy.source})`).join(" / "),
        "NTLM events": ntlm.auditCount === null ? "Unavailable" : `Audit ${ntlm.auditCount} · Blocked ${ntlm.blockedCount}`,
        "NTLM event types": ntlm.events.map(event => `${event.id} · ${event.direction} · ${event.count}`).join(" / ") || "—",
        "NTLM audit result": ntlm.message + " " + ntlm.scope,
      } : {}),
      ...(item.analysisError?.code ? { "Analysis error": [item.analysisError.code, item.analysisError.stage,
        item.analysisError.errorType, item.analysisError.osCode].filter(Boolean).join(" · ") } : {}),
      "Evidence digest": item.evidenceDigest,
      "Capability gaps": String(item.capabilityGaps.length),
      "CVE analysis": item.cveAnalysisStatus,
      "Identified CVEs for review": String(item.cveSummary?.identifiedCvesForReview ?? item.cveSummary?.uniqueCves ?? 0),
      "Severity counts": Object.entries(item.severityCounts).map(([key, value]) => `${key}: ${value}`).join(", ") || "None",
    };
    Object.entries(values).forEach(([label, value]) => {
      const wrapper = document.createElement("div");
      const term = document.createElement("dt");
      const description = document.createElement("dd");
      term.textContent = label;
      description.textContent = value;
      wrapper.append(term, description);
      list.append(wrapper);
    });
    root.append(heading, list);
    const evaluations = item.cveSummary?.productEvaluations || [];
    appendCvePipeline(root, evaluations);
    appendCveTelemetry(root, item.cveSummary?.telemetry);
    root.classList.remove("hidden");
  }

  function appendCvePipeline(root, evaluations, endpoint = "") {
    if (!evaluations.length) return;
    const pipelineHeading = document.createElement("h4");
    pipelineHeading.textContent = endpoint
      ? `${endpoint} CVE product evaluation pipeline`
      : "CVE product evaluation pipeline";
    const wrapper = document.createElement("div");
    wrapper.className = "table-scroll";
    const table = document.createElement("table");
    const head = document.createElement("thead");
    const headerRow = document.createElement("tr");
    ["Product", "Installed version", "Normalization", "Mapping / CPE", "Provider", "Failure stage", "Failure reason", "Retryable", "Terminal state"].forEach((label) => {
      const cell = document.createElement("th");
      cell.textContent = label;
      headerRow.append(cell);
    });
    head.append(headerRow);
    const body = document.createElement("tbody");
    evaluations.forEach((evaluation) => {
      const row = document.createElement("tr");
      const values = [
        evaluation.displayName || "Unknown",
        evaluation.version || "Unknown",
        `${evaluation.normalizationStatus} (${evaluation.normalizationConfidence}%)`,
        `${evaluation.productMappingStatus}; ${evaluation.cpe || `${evaluation.cpeCandidateCount || 0} candidate(s)`}`,
        evaluation.discoveryTrace?.productDiscovery?.lookups?.map(lookup => `${lookup.provider}: ${lookup.status}`).join("; ")
          || `${evaluation.provider || "NVD"}: ${evaluation.providerQueryStatus}`,
        evaluation.failureStage || "-",
        evaluation.failureReason || evaluation.reason || evaluation.providerReason || "-",
        evaluation.retryable ? "YES" : "NO",
        `${evaluation.terminalStatus || evaluation.cveResultStatus} (${(evaluation.confirmedCves || 0) + (evaluation.possibleCves || 0)} for review)`,
      ];
      values.forEach((value) => {
        const cell = document.createElement("td");
        cell.textContent = value;
        row.append(cell);
      });
      body.append(row);
      if (evaluation.discoveryTrace?.queries?.length) {
        const traceRow = document.createElement("tr");
        const traceCell = document.createElement("td");
        traceCell.colSpan = values.length;
        const details = document.createElement("details");
        const summary = document.createElement("summary");
        summary.textContent = `${evaluation.displayName}: CPE discovery trace`;
        const trace = document.createElement("pre");
        trace.textContent = JSON.stringify(evaluation.discoveryTrace, null, 2);
        details.append(summary, trace);
        traceCell.append(details);
        traceRow.append(traceCell);
        body.append(traceRow);
      }
    });
    table.append(head, body);
    wrapper.append(table);
    root.append(pipelineHeading, wrapper);
  }

  function renderAdvanced(payload) {
    const assessment = payload.assessment;
    const root = $("advanced-values");
    root.replaceChildren();
    const values = {
      "Assessment ID": assessment.assessmentId,
      "Session ID": assessment.sessionId,
      "Listener": `${assessment.listenerAddress}:${assessment.listenerPort}`,
      "Source subnet": assessment.sourceSubnet,
      "Network profile": assessment.networkProfile,
      "Session expiry": assessment.expiresAt,
      "Firewall rule": assessment.firewallRuleName,
      "Collector downloads": String(assessment.downloadCount),
      "Offline collection": assessment.offlineCollection ? "Enabled" : "Disabled",
    };
    Object.entries(values).forEach(([label, value]) => {
      const div = document.createElement("div");
      const dt = document.createElement("dt");
      const dd = document.createElement("dd");
      dt.textContent = label;
      dd.textContent = value;
      div.append(dt, dd);
      root.append(div);
    });
    const pipelineRoot = $("advanced-cve-pipeline");
    pipelineRoot.replaceChildren();
    payload.endpoints.forEach((endpoint) => {
      appendCveTelemetry(pipelineRoot, endpoint.cveSummary?.telemetry);
      appendCvePipeline(
        pipelineRoot,
        endpoint.cveSummary?.productEvaluations || [],
        endpoint.displayName,
      );
    });
  }

  async function loadInterfaces() {
    const data = await request("/api/v1/interfaces");
    state.interfaces = data.interfaces;
    const select = $("network-interface");
    select.replaceChildren();
    data.interfaces.forEach((item, index) => {
      const option = document.createElement("option");
      option.value = String(index);
      option.textContent = `${item.name} | ${item.address} | ${item.subnet} | ${item.profile}${item.recommended ? " | Recommended" : ""}`;
      select.append(option);
    });
    if (!data.interfaces.length) {
      const option = document.createElement("option");
      option.value = "";
      option.textContent = "No suitable connected network found";
      select.append(option);
    }
    updateNetworkWarning();
  }

  function updateNetworkWarning() {
    const item = state.interfaces[Number($("network-interface").value)];
    const warning = $("network-warning");
    warning.textContent = item && item.warning ? item.warning : "";
    warning.classList.toggle("hidden", !item || !item.warning);
  }

  async function createAssessment(event) {
    event.preventDefault();
    const formElement = event.currentTarget;
    const form = new FormData(formElement);
    const network = state.interfaces[Number(form.get("networkInterface"))];
    if (!network) return showMessage("Select a connected collection network.", true);
    const button = $("create-assessment");
    button.disabled = true;
    button.textContent = "Creating...";
    try {
      const data = await request("/api/v1/assessments", {
        method: "POST",
        body: {
          name: form.get("name"),
          expectedEndpoints: Number(form.get("expectedEndpoints")),
          organization: form.get("organization"),
          referenceNumber: form.get("referenceNumber"),
          description: form.get("description"),
          assessorNotes: form.get("assessorNotes"),
          listenerAddress: network.address,
          sourceSubnet: network.subnet,
          networkProfile: network.profile,
          interfaceId: network.interfaceId,
          listenerPort: Number(form.get("listenerPort")),
          sessionExpiryHours: Number(form.get("sessionExpiryHours")),
          allowedSubmissions: form.get("allowedSubmissions") || null,
          collectionProfile: form.get("collectionProfile"),
          offlineCollection: form.get("offlineCollection") === "on",
        },
      });
      $("wizard-dialog").close();
      formElement.reset();
      await loadAssessments();
      await openAssessment(data.assessment.assessmentId);
      showMessage("Assessment created. Collection remains closed until you start it.");
    } catch (error) {
      showMessage(error.message, true);
    } finally {
      button.disabled = false;
      button.textContent = "Create Assessment";
    }
  }

  async function action(name, confirmation = "") {
    if (!state.currentId) return;
    if (confirmation && !window.confirm(confirmation)) return;
    try {
      await request(`/api/v1/assessments/${encodeURIComponent(state.currentId)}/${name}`, { method: "POST" });
      await loadAssessments();
      await openAssessment(state.currentId);
      showMessage(`Assessment ${name.replaceAll("-", " ")} completed.`);
    } catch (error) {
      showMessage(error.message, true);
    }
  }

  async function configureDevelopmentDistribution(enabled) {
    if (!state.currentId) { showMessage("Select an assessment first.", true); return; }
    const allowedSources = $("development-sources").value.split(",").map(value => value.trim()).filter(Boolean);
    try {
      await request(`/api/v1/assessments/${encodeURIComponent(state.currentId)}/distribution`, {
        method: "POST", body: JSON.stringify({ developmentAssessorOnly: enabled, allowedSources })
      });
      await openAssessment(state.currentId);
      showMessage(enabled ? "Restricted assessor development downloads enabled. Customer use remains HOLD." : "Legacy downloads blocked.");
    } catch (error) { showMessage(error.message, true); }
  }
  $("enable-development-distribution").addEventListener("click", () => configureDevelopmentDistribution(true));
  $("disable-development-distribution").addEventListener("click", () => configureDevelopmentDistribution(false));
  async function inspectPilot(exportChecklist = false) {
    if (!state.currentId) { showMessage("Select an assessment first.", true); return; }
    const assessmentId = state.currentId;
    try {
      if (exportChecklist) {
        const response = await fetch(`/api/v1/assessments/${encodeURIComponent(assessmentId)}/pilot-handoff`, {
          method: "POST", headers: {"Content-Type": "application/json", "X-CSA-Lab-CSRF": csrf},
          body: JSON.stringify({recipientId: $("pilot-recipient").value.trim()})
        });
        if (!response.ok) throw new Error("Pilot checklist export failed");
        const url = URL.createObjectURL(await response.blob());
        const link = document.createElement("a"); link.href = url; link.download = "PILOT_GO_NO_GO.md";
        link.click(); setTimeout(() => URL.revokeObjectURL(url), 1000);
        return;
      }
      const data = await request(`/api/v1/assessments/${encodeURIComponent(assessmentId)}/pilot-readiness`, {
        method: "POST", body: {recipientId: $("pilot-recipient").value.trim()}
      });
      if (state.currentId !== assessmentId) return;
      $("pilot-status").textContent = `${data.state}: EXE ${data.exe}; Quick Run ${data.quickRun}; ${data.diagnosticCode}. ${(data.missingComponents || []).join(", ")}. Public release HOLD.`;
      $("pilot-setup").textContent = data.oneTimeSetup;
      $("pilot-checks").replaceChildren(...data.checks.map(check => {
        const item = document.createElement("li"); item.textContent = `${check.id}: ${check.status}. ${check.remediation}`; return item;
      }));
    } catch (error) { showMessage(error.message, true); }
  }
  $("inspect-pilot").addEventListener("click", () => inspectPilot());
  $("export-pilot-handoff").addEventListener("click", () => inspectPilot(true));
  $("prepare-assessor-pilot").addEventListener("click", async () => {
    if (!state.currentId) { showMessage("Select an assessment first.", true); return; }
    const assessmentId = state.currentId;
    const button = $("prepare-assessor-pilot"); button.disabled = true;
    pilotHandoff = null;
    for (const id of ["download-assessor-pilot", "build-pilot-commands", "copy-pilot-quick"]) $(id).disabled = true;
    try {
      const data = await request(`/api/v1/assessments/${encodeURIComponent(assessmentId)}/assessor-pilot-issue`, {
        method:"POST", body:{recipientId:$("pilot-recipient").value.trim(),
          endpointBinding:$("pilot-endpoint-binding").value.trim(), sourceAddress:$("pilot-source").value.trim(),
          approvedBy:$("pilot-approver").value.trim(), customerApprovalReference:$("pilot-customer-reference").value.trim(),
          assessorApprovalReference:$("pilot-assessor-reference").value.trim(),
          independentChannelReference:$("pilot-channel-reference").value.trim(), riskAccepted:$("pilot-risk-accepted").checked}
      });
      if (state.currentId !== assessmentId) return;
      pilotHandoff = data;
      $("assessor-pilot-result").textContent = `${data.assurance}. Approval: ${data.approvalSha256}. EXE: ${data.exeSha256}. Expires: ${new Date(data.expiresAt*1000).toLocaleString()}. ${data.instruction}`;
      $("download-assessor-pilot").disabled = false; $("build-pilot-commands").disabled = false;
      $("verify-pilot-handoff").disabled=false;
      $("authorize-pilot-launch").disabled=true;
      $("pilot-delivery-code").value="";
      $("pilot-launch-progress").textContent="Pakett koostatud. Sõltumatu kontroll ja käivitusluba on veel kinnitamata.";
    } catch (error) { showMessage(error.message, true); }
    finally { button.disabled = false; }
  });
  $("download-assessor-pilot").addEventListener("click", async () => {
    if (!pilotHandoff) return;
    try {
      const response = await fetch(`/api/v1/assessments/${encodeURIComponent(state.currentId)}/assessor-pilot-package`, {
        method:"POST", headers:{"Content-Type":"application/json","X-CSA-Lab-CSRF":csrf},
        body:JSON.stringify({handoffId:pilotHandoff.handoffId})
      });
      if (!response.ok) throw new Error("Private handoff unavailable; inspect session expiry and audit.");
      const url=URL.createObjectURL(await response.blob()); const link=document.createElement("a");
      link.href=url; link.download="CSA-Private-Pilot.zip"; link.click(); setTimeout(()=>URL.revokeObjectURL(url),1000);
    } catch (error) { showMessage(error.message,true); }
  });
  $("build-pilot-commands").addEventListener("click", async () => {
    if (!pilotHandoff) return;
    try {
      const data=await request(`/api/v1/assessments/${encodeURIComponent(state.currentId)}/assessor-pilot-commands`, {
        method:"POST",body:{folder:$("pilot-local-folder").value.trim(),
          approvalSha256:pilotHandoff.approvalSha256,exeSha256:pilotHandoff.exeSha256}
      });
      $("pilot-exe-command").textContent=data.exe;
      $("pilot-standard-command").textContent=data.standard;
      $("pilot-quick-command").textContent=data.quick;
      $("pilot-verification-script").textContent=data.verificationScript;
      $("copy-pilot-quick").disabled=false;
    } catch(error) { showMessage(error.message,true); }
  });
  $("copy-pilot-quick").addEventListener("click", async () => {
    const code=$("pilot-quick-command");
    try { await navigator.clipboard.writeText(code.textContent); showMessage("Quick Run copied."); }
    catch { const range=document.createRange(); range.selectNodeContents(code); const selection=window.getSelection();
      selection.removeAllRanges();selection.addRange(range);showMessage("Vali ja kopeeri märgitud käsk."); }
  });
  async function pilotStage(action) {
    if (!pilotHandoff || !state.currentId) return;
    const assessmentId=state.currentId, handoff=pilotHandoff;
    try {
      const body={handoffId:handoff.handoffId,reference:$("pilot-launch-reference").value.trim()};
      if(action==="verify") {
        body.approvalSha256=$("pilot-verified-approval").value.trim();
        body.exeSha256=$("pilot-verified-exe").value.trim();
      }
      const data=await request(`/api/v1/assessments/${encodeURIComponent(assessmentId)}/pilot-launch-${action}`,{method:"POST",body});
      if(state.currentId!==assessmentId || pilotHandoff!==handoff) return;
      $("pilot-launch-progress").textContent=data.state;
      $("authorize-pilot-launch").disabled=!data.independentHandoffVerified || data.authorizedForExecution;
      if(data.deliveryCode) $("pilot-delivery-code").value=data.deliveryCode;
      await loadAssessments();
    } catch(error) { showMessage(error.message,true); }
  }
  $("verify-pilot-handoff").addEventListener("click",()=>pilotStage("verify"));
  $("authorize-pilot-launch").addEventListener("click",()=>pilotStage("authorize"));
  $("show-pilot-delivery-code").addEventListener("click",()=>{
    $("pilot-delivery-code").type=$("pilot-delivery-code").type==="password"?"text":"password";
  });
  function renderPilotLaunches(rows) {
    $("pilot-launch-ledger").replaceChildren(...rows.map(row=>{
      const card=document.createElement("div"),text=document.createElement("p");
      text.textContent=`${row.handoffId}: ${row.state}; ${row.executionTransport}; aegub ${new Date(row.expiresAt*1000).toLocaleString()}`;
      card.append(text);
      for(const [action,label] of [["status","Värskenda"],["revoke","Tühista luba"],["accept","Kinnita live-vastuvõtt"]]) {
        const button=document.createElement("button");button.type="button";button.textContent=label;
        button.disabled=action==="accept" && (!row.evidenceReceived || row.acceptanceCompleted);
        button.addEventListener("click",async()=>{
          const reference=action==="status"?"":window.prompt("Projektijuhi live-katse või tühistamise viide:");
          if(reference===null) return;
          try{
            await request(`/api/v1/assessments/${encodeURIComponent(state.currentId)}/pilot-launch-${action}`,
              {method:"POST",body:{handoffId:row.handoffId,reference}});
            await openAssessment(state.currentId);
          }catch(error){showMessage(error.message,true);}
        });card.append(button);
      }
      return card;
    }));
  }

  async function runCveAnalysis() {
    if (!state.currentId) return;
    try {
      const data = await request(`/api/v1/assessments/${encodeURIComponent(state.currentId)}/cve-analysis`, {
        method: "POST",
      });
      renderCveProgress(data.progress);
      scheduleCveProgressPoll();
    } catch (error) {
      await openAssessment(state.currentId);
      showMessage(error.message, true);
    }
  }

  async function cancelCveAnalysis() {
    if (!state.currentId) return;
    try {
      const data = await request(`/api/v1/assessments/${encodeURIComponent(state.currentId)}/cve-analysis-cancel`, { method: "POST" });
      renderCveProgress(data.progress);
      scheduleCveProgressPoll();
    } catch (error) {
      showMessage(error.message, true);
    }
  }

  function renderCveProgress(progress) {
    const running = ["RUNNING", "CANCELLING"].includes(progress.state);
    state.cveRunning = running;
    $("cve-progress").classList.toggle("hidden", progress.state === "IDLE");
    $("cve-progress-bar").value = Number(progress.percent || 0);
    $("cve-progress-message").textContent = progress.message || progress.phase.replaceAll("_", " ");
    const endpoint = progress.endpointTotal
      ? `Endpoint ${progress.endpointIndex || 0}/${progress.endpointTotal}`
      : "";
    const products = progress.productsTotal
      ? `Products ${progress.productsProcessed || 0}/${progress.productsTotal}`
      : "";
    const current = progress.currentProduct
      ? `${progress.currentProduct} ${progress.currentVersion || ""}`.trim()
      : "";
    const cves = progress.cvesTotal
      ? `CVEs ${progress.cvesProcessed || 0}/${progress.cvesTotal}`
      : "";
    const currentCve = progress.currentCve || "";
    const elapsed = running ? `Elapsed ${progress.elapsedSeconds || 0}s; product budget remaining ${Math.ceil(progress.productRemainingSeconds || 0)}s` : "";
    const provider = progress.provider || "";
    const wait = progress.waitSeconds > 0 ? `Wait ${Math.ceil(progress.waitSeconds)}s` : "";
    const retry = progress.retryAttempt > 1 ? `Attempt ${progress.retryAttempt}` : "";
    $("cve-progress-details").textContent = [endpoint, products, current, cves, currentCve, provider, elapsed, wait, retry].filter(Boolean).join(" | ");
    const completed = state.current?.assessedEndpointCount || 0;
    $("run-cve-analysis").disabled = running || completed === 0 || endpointRetryInProgress;
    $("endpoint-table").querySelectorAll("button").forEach((button) => {
      button.disabled = running || endpointRetryInProgress;
    });
    $("cancel-cve-analysis").classList.toggle("hidden", !running);
    $("cancel-cve-analysis").disabled = progress.state === "CANCELLING";
  }

  async function syncCveProgress() {
    if (!state.currentId) return;
    const assessmentId = state.currentId;
    const data = await request(`/api/v1/assessments/${encodeURIComponent(assessmentId)}/cve-analysis-status`);
    if (assessmentId !== state.currentId) return;
    renderCveProgress(data.progress);
    if (["RUNNING", "CANCELLING"].includes(data.progress.state)) scheduleCveProgressPoll();
  }

  function scheduleCveProgressPoll() {
    if (state.cveTimer) window.clearTimeout(state.cveTimer);
    state.cveTimer = window.setTimeout(pollCveProgress, 700);
  }

  async function pollCveProgress() {
    const assessmentId = state.currentId;
    if (!assessmentId) return;
    try {
      const data = await request(`/api/v1/assessments/${encodeURIComponent(assessmentId)}/cve-analysis-status`);
      if (assessmentId !== state.currentId) return;
      renderCveProgress(data.progress);
      if (["RUNNING", "CANCELLING"].includes(data.progress.state)) {
        scheduleCveProgressPoll();
        return;
      }
      await loadAssessments();
      await openAssessment(assessmentId);
      const result = data.progress.result || data.progress.state;
      showMessage(
        result === "COMPLETE"
          ? "CVE analysis completed with full coverage."
          : `CVE analysis finished with status ${result}. Review product pipeline details before generating the report.`,
        data.progress.state === "FAILED",
      );
    } catch (error) {
      state.cveRunning = false;
      showMessage(error.message, true);
    }
  }

  async function generateReport(allowWithoutCve = false) {
    const incomplete = state.current?.assessedCveStatuses.some((status) => status !== "COMPLETE");
    if (incomplete && !allowWithoutCve) {
      $("cve-report-dialog").showModal();
      return;
    }
    try {
      const data = await request(`/api/v1/assessments/${encodeURIComponent(state.currentId)}/report`, {
        method: "POST",
        body: {
          includeTechnicalEvidence: $("include-evidence").checked,
          includeAudit: $("include-audit").checked,
          includeEndpointDetails: $("include-endpoints").checked,
          allowWithoutCve,
        },
      });
      await loadAssessments();
      await openAssessment(state.currentId);
      showMessage(`Report generated: ${data.reportName}`);
    } catch (error) {
      showMessage(error.message, true);
    }
  }

  async function deleteAssessment() {
    const status = state.current?.assessment?.status;
    if (!state.currentId || !["DRAFT", "CLOSED", "COMPLETED"].includes(status)) return;
    const confirmation = status === "DRAFT"
      ? "Permanently delete this empty draft assessment? This action cannot be undone."
      : "Permanently delete this assessment, its evidence, reports, and local audit history? A deletion receipt remains in the application audit. This action cannot be undone.";
    if (!window.confirm(confirmation)) return;
    try {
      await request(`/api/v1/assessments/${encodeURIComponent(state.currentId)}/delete`, { method: "POST" });
      state.currentId = "";
      state.current = null;
      await loadAssessments();
      $("assessment-view").classList.add("hidden");
      $("home-view").classList.remove("hidden");
      showMessage("Assessment deleted.");
    } catch (error) {
      showMessage(error.message, true);
    }
  }

  async function exportArchive() {
    const passphrase = window.prompt("Archive passphrase (minimum 12 characters):");
    if (passphrase === null) return;
    if (passphrase.length < 12) {
      showMessage("Archive passphrase must be at least 12 characters.", true);
      return;
    }
    const confirmation = window.prompt("Enter the archive passphrase again:");
    if (confirmation !== passphrase) {
      showMessage("Archive passphrases do not match.", true);
      return;
    }
    try {
      const data = await request(`/api/v1/assessments/${encodeURIComponent(state.currentId)}/export`, {
        method: "POST",
        body: { passphrase },
      });
      showMessage(`Encrypted assessment archive created: ${data.archiveName}`);
    } catch (error) {
      showMessage(error.message, true);
    }
  }

  async function importOffline(event) {
    const file = event.target.files[0];
    if (!file) return;
    try {
      const body = await file.arrayBuffer();
      await request(`/api/v1/assessments/${encodeURIComponent(state.currentId)}/offline`, {
        method: "POST",
        headers: { "Content-Type": "application/vnd.csa.offline+json" },
        body,
      });
      await openAssessment(state.currentId);
      showMessage("Encrypted offline package imported and analyzed.");
    } catch (error) {
      showMessage(error.message, true);
    } finally {
      event.target.value = "";
    }
  }

  function openWizard() {
    $("wizard-dialog").showModal();
    loadInterfaces().catch((error) => showMessage(error.message, true));
  }

  $("new-assessment").addEventListener("click", openWizard);
  $("home-new-assessment").addEventListener("click", openWizard);
  document.querySelectorAll(".close-dialog").forEach((button) => button.addEventListener("click", () => $("wizard-dialog").close()));
  $("network-interface").addEventListener("change", updateNetworkWarning);
  $("wizard-form").addEventListener("submit", createAssessment);
  $("start-collection").addEventListener("click", () => action("start"));
  $("pause-collection").addEventListener("click", () => action("pause"));
  $("resume-collection").addEventListener("click", () => action("resume"));
  $("stop-collection").addEventListener("click", () => action("stop", "Stop collection and invalidate unused session credentials? Received evidence will be retained."));
  $("delete-assessment").addEventListener("click", deleteAssessment);
  $("resume-recovery").addEventListener("click", () => action("resume"));
  $("cleanup-recovery").addEventListener("click", () => action("recovery-cleanup", "Close orphaned collection access and retain all evidence?"));
  $("refresh-assessment").addEventListener("click", () => openAssessment(state.currentId).catch((error) => showMessage(error.message, true)));
  $("copy-portal").addEventListener("click", async () => {
    await navigator.clipboard.writeText(state.current.portalUrl);
    showMessage("Collector page address copied.");
  });
  $("copy-join-code").addEventListener("click", async () => {
    await navigator.clipboard.writeText(state.current.joinCode);
    showMessage("Assessment join code copied.");
  });
  $("open-portal").addEventListener("click", () => window.open(state.current.portalUrl, "_blank", "noopener"));
  $("run-cve-analysis").addEventListener("click", runCveAnalysis);
  $("cancel-cve-analysis").addEventListener("click", cancelCveAnalysis);
  $("generate-report").addEventListener("click", () => generateReport());
  $("cancel-cve-report").addEventListener("click", () => $("cve-report-dialog").close());
  $("generate-without-cve").addEventListener("click", () => {
    $("cve-report-dialog").close();
    generateReport(true);
  });
  $("dialog-run-cve").addEventListener("click", () => {
    $("cve-report-dialog").close();
    runCveAnalysis();
  });
  $("open-report").addEventListener("click", () => window.open(`/reports/${encodeURIComponent(state.currentId)}`, "_blank", "noopener"));
  $("show-report").addEventListener("click", () => action("show-report"));
  $("export-archive").addEventListener("click", exportArchive);
  $("offline-file").addEventListener("change", importOffline);
  function appendCveTelemetry(root, telemetry) {
    if (!telemetry) return;
    const details = document.createElement("details");
    const summary = document.createElement("summary");
    summary.textContent = `CVE diagnostics — ${Number(telemetry.totalAnalysisSeconds || telemetry.cveScanSeconds || 0).toFixed(2)} s`;
    const pre = document.createElement("pre");
    pre.textContent = JSON.stringify(telemetry, null, 2);
    details.append(summary, pre);
    root.append(details);
  }

  function showNvdStatus(data) {
    $("nvd-key-status").textContent = `NVD API key: ${data.configured ? "configured" : "not configured"}. Source: ${data.source}.`;
    $("nvd-remove").disabled = !data.savedKey;
  }

  async function loadIntelligence(action) {
    try {
      const intervalHours = Number($("intelligence-hours").value);
      const data = await request("/api/v1/intelligence", action ? { method: "POST", body: { action, intervalHours } } : {});
      if (document.activeElement !== $("intelligence-hours")) $("intelligence-hours").value = data.intervalHours;
      $("intelligence-status").textContent = data.running ? "Refreshing public sources. Scans use the last published revision." : "Public sources checked locally.";
      $("intelligence-refresh").disabled = data.running;
      $("intelligence-cancel").disabled = !data.running;
      $("intelligence-sources").replaceChildren(...data.sources.map(source => {
        const row = document.createElement("tr");
        const scope = Object.entries(source.scope || {}).map(([key, value]) => `${key} ${Array.isArray(value) ? value.join(", ") : value}`).join(" · ");
        for (const value of [source.name, [source.state, source.lastAttempt && `refresh ${source.lastAttempt}`].filter(Boolean).join(" · "),
          source.updatedAt || "—", [source.revision, scope].filter(Boolean).join(" · ") || "—"]) {
          const cell = document.createElement("td");
          cell.textContent = value;
          row.append(cell);
        }
        return row;
      }));
    } catch (error) {
      $("intelligence-status").textContent = error.message;
    }
  }
  $("intelligence-refresh").addEventListener("click", () => loadIntelligence("refresh"));
  $("intelligence-save").addEventListener("click", () => loadIntelligence("save"));
  $("intelligence-cancel").addEventListener("click", () => loadIntelligence("cancel"));

  async function nvdAction(action) {
    const key = action === "save" ? $("nvd-api-key").value : undefined;
    $("nvd-api-key").value = "";
    ["nvd-save", "nvd-remove", "nvd-test"].forEach((id) => { $(id).disabled = true; });
    $("nvd-connection-status").textContent = action === "test" ? "Testing NVD connection…" : "Saving configuration…";
    try {
      const data = await request("/api/v1/nvd-settings", { method: "POST", body: { action, key } });
      showNvdStatus(data);
      $("nvd-connection-status").textContent = data.message || "Configuration updated.";
    } catch (error) {
      $("nvd-connection-status").textContent = error.message;
    } finally {
      $("nvd-save").disabled = false;
      $("nvd-test").disabled = false;
      try { showNvdStatus(await request("/api/v1/nvd-settings")); } catch (_) { /* Keep last safe status. */ }
    }
  }
  $("nvd-save").addEventListener("click", () => nvdAction("save"));
  $("nvd-remove").addEventListener("click", () => nvdAction("remove"));
  $("nvd-test").addEventListener("click", () => nvdAction("test"));
  $("settings-button").addEventListener("click", async () => {
    $("settings-dialog").showModal();
    try { showNvdStatus(await request("/api/v1/nvd-settings")); } catch (error) { $("nvd-key-status").textContent = error.message; }
  });
  document.querySelectorAll('input[name="theme"]').forEach((input) => {
    input.addEventListener("change", () => saveTheme(input.value));
  });
  $("export-diagnostics").addEventListener("click", async () => {
    try {
      const data = await request("/api/v1/diagnostics", { method: "POST" });
      showMessage(`Sanitized diagnostic bundle created: ${data.bundleName}`);
    } catch (error) {
      showMessage(error.message, true);
    }
  });
  document.querySelectorAll(".settings-tab").forEach((button) => button.addEventListener("click", () => {
    document.querySelectorAll(".settings-tab").forEach((item) => item.classList.toggle("active", item === button));
    document.querySelectorAll("[data-panel]").forEach((panel) => panel.classList.toggle("hidden", panel.dataset.panel !== button.dataset.tab));
    if (button.dataset.tab === "nvd") loadIntelligence();
  }));
  $("exit-button").addEventListener("click", async () => {
    if (!window.confirm("Exit Collector Security Analyzer (CSA) and close active collection access?")) return;
    await request("/api/v1/shutdown", { method: "POST" });
    document.body.textContent = "Collector Security Analyzer (CSA) has closed. You may close this browser tab.";
  });

  window.setInterval(() => {
    request("/api/v1/heartbeat").catch(() => $("connection-state").textContent = "Console disconnected");
    if (state.currentId) openAssessment(state.currentId).catch(() => {});
    if ($("settings-dialog").open && !document.querySelector('[data-panel="nvd"]').classList.contains("hidden") && $("intelligence-refresh").disabled) loadIntelligence();
  }, 5000);
  document.addEventListener("visibilitychange", () => {
    if (!document.hidden) request("/api/v1/heartbeat").catch(error => showMessage(error.message, true));
  });

  applyTheme(document.documentElement.dataset.themePreference || "system");
  loadAssessments().catch((error) => showMessage(error.message, true));
})();
