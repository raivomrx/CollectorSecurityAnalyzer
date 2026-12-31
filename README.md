# Collector Security Analyzer (CSA)

## Download Collector Security Analyzer (CSA) for Windows

### Latest verified pilot installer, version 5.7.2

**[Download the Windows 5.7.2 installer (.zip)](https://github.com/raivomrx/CollectorSecurityAnalyzer/actions/runs/52944087862/artifacts/18321601344)**

1. **Sign in to GitHub**, then open the download link above. On the
   [verified build page](https://github.com/raivomrx/CollectorSecurityAnalyzer/actions/runs/52944087862),
   the same download is under **Artifacts → CSA-Lab-Setup**.
2. Extract the downloaded ZIP and run **CSA-Lab-Setup.exe**.
3. Open an existing assessment and select **Retry analysis** to recover a failed
   endpoint from accepted evidence. For visible Windows computer names, create a
   **new assessment** and collect with the updated Collector. Older pseudonyms
   receive stable endpoint labels.

The [5.7.2 passive NTLM audit and remediation workbook](docs/sprint-5.7.2-ntlm-audit-and-remediation.md)
shows local policy, log visibility and seven days of NTLM event counts per device.
Collect with 5.7.2 for the new audit. Older assessments show missing log evidence.
Generate a report from accepted results and select **Download remediation plan (.xlsx)**
in section 07. Devices sharing a finding and an applicable fix appear in one row.
Use **Run CVE Analysis** to refresh vulnerability results.

The ZIP also contains `SHA256SUMS.txt` and `BUILD-INFO.md`. The customer Join
page offers a Collector `.exe` and one-paste PowerShell/CMD Quick Run.

Installer **5.7.2** was built on **2026-12-31 at 12:01:16 Europe/Tallinn**.
It uses [source commit 6304673](https://github.com/raivomrx/CollectorSecurityAnalyzer/commit/6304673d15ae58384a5ff71997493e47dee85ed8).
The SHA-256 below is for `CSA-Lab-Setup.exe`.

```text
98411f83e546dff2fae581b4402c61b31f134cf14051e863da94807000451f2f
```

**UNSIGNED LAB ONLY — authorized private pilot candidate.** Public release remains
**HOLD** pending Architect review and project-manager HOME/LAB acceptance.
Actions downloads require GitHub sign-in and are retained for a limited time.

<details>
<summary>Previous public release: CSA Lab 5.6.0</summary>

The older public installer does not contain the 5.6.8.5 reliability correction.

[Download the previous public installer](https://github.com/raivomrx/CollectorSecurityAnalyzer/releases/latest/download/CSA-Lab-Setup.exe)
· [Release notes](https://github.com/raivomrx/CollectorSecurityAnalyzer/releases/latest)
· [SHA-256 checksums](https://github.com/raivomrx/CollectorSecurityAnalyzer/releases/latest/download/SHA256SUMS.txt)
· [Build information](https://github.com/raivomrx/CollectorSecurityAnalyzer/releases/latest/download/BUILD-INFO.md)

</details>

### Pilot candidate history

The [31 December 5.7.1.5 corrected pilot installer](https://github.com/raivomrx/CollectorSecurityAnalyzer/actions/runs/52917310249/artifacts/18309323452)
and [installation guidance notes](docs/sprint-5.7.1.5-installation-guidance.md) cover the previous pilot.

The [30 December 5.7.1.5 pilot installer](https://github.com/raivomrx/CollectorSecurityAnalyzer/actions/runs/52746053181/artifacts/18237379546)
and [Defender and report notes](docs/sprint-5.7.1.5-defender-and-report.md) cover the initial 5.7.1.5 build.

The [5.7.1.4 corrected pilot installer](https://github.com/raivomrx/CollectorSecurityAnalyzer/actions/runs/52701574097/artifacts/18218979948)
and [antivirus correction notes](docs/sprint-5.7.1.4-av-correction.md) cover the 30 December maintenance build.

The [earlier 5.7.1.4 pilot installer](https://github.com/raivomrx/CollectorSecurityAnalyzer/actions/runs/52513391620/artifacts/18141042154)
and [customer report notes](docs/sprint-5.7.1.4-customer-report.md) cover the 29 December build.

The [5.7.1.3 pilot installer](https://github.com/raivomrx/CollectorSecurityAnalyzer/actions/runs/52482585954/artifacts/18128123323)
and [report and coverage notes](docs/sprint-5.7.1.3-customer-report.md) cover the previous pilot.

The [corrected 5.7.1.2 pilot installer](https://github.com/raivomrx/CollectorSecurityAnalyzer/actions/runs/52313582174/artifacts/18058136654)
and [zero-result correction notes](docs/sprint-5.7.1.2-zero-correction.md) document the previous pilot.

The [5.7.1.1 pilot installer](https://github.com/raivomrx/CollectorSecurityAnalyzer/actions/runs/51314355904/artifacts/17654548658)
is available while its Actions artifact is retained.

The [5.7.1.1 LAB-TEST recovery notes](docs/sprint-5.7.1.1-lab-analysis-recovery.md)
record the two-device recovery and the dashboard and report corrections.
The [previous 5.7.1 pilot installer](https://github.com/raivomrx/CollectorSecurityAnalyzer/actions/runs/51073906928/artifacts/17553941814)
is available for rollback while the Actions artifact is retained.

The [5.7.1 audit corrections and validation](docs/sprint-5.7.1-audit3.md)
cover retained KEV evidence, incomplete checks, P1 applicability disputes and Collector evidence states.
The [previous 5.7.0.6 pilot installer](https://github.com/raivomrx/CollectorSecurityAnalyzer/actions/runs/50249031415/artifacts/17204569839)
is available for rollback while the Actions artifact is retained.

The [5.7.0.6 validation notes](docs/sprint-5.7.0.6-intelligence-performance.md)
cover Lab intelligence refresh, controlled performance, source coverage, Chrome applicability and the report.
The [previous 5.7.0.5.1 pilot installer](https://github.com/raivomrx/CollectorSecurityAnalyzer/actions/runs/50004286621/artifacts/17093255526)
is available for rollback while the Actions artifact is retained.

The [5.7.0.5.1 report and Chrome validation notes](docs/sprint-5.7.0.5.1-report-and-chrome.md)
cover compact software rows, remediation disclosures, Chrome platform scope and the frozen update comparison.
The [previous 5.7.0.5 pilot installer](https://github.com/raivomrx/CollectorSecurityAnalyzer/actions/runs/49989777987/artifacts/17086307076)
is available for rollback while the Actions artifact is retained.

The [5.7.0.5 provider and report validation notes](docs/sprint-5.7.0.5-provider-expansion.md)
cover the ENISA, Dell and NVIDIA sources, .NET release evidence, consolidated reporting and the frozen LAB comparison.
The [previous 5.7.0.4 pilot installer](https://github.com/raivomrx/CollectorSecurityAnalyzer/actions/runs/49751055041/artifacts/16977055340)
is available for rollback while the Actions artifact is retained.

The [5.7.0.4 discovery and validation notes](docs/sprint-5.7.0.4-provider-expansion.md)
cover MSRC, OSV, GitHub Advisory Database and the frozen LAB comparison.
The [previous 5.7.0.3 pilot installer](https://github.com/raivomrx/CollectorSecurityAnalyzer/actions/runs/49543344894/artifacts/16880708078)
is available for rollback while the Actions artifact is retained.

The [5.7.0.3 reporting notes](docs/sprint-5.7.0.3-executive-summary.md) describe
the simplified executive summary, vendor support evidence and CVE upgrade paths.
The [previous 5.7.0.2 pilot installer](https://github.com/raivomrx/CollectorSecurityAnalyzer/actions/runs/47822425218/artifacts/16061820327)
is available for rollback while the Actions artifact is retained.

The [5.7.0.2 validation notes](docs/sprint-5.7.0.2-validation.md) describe
the independent CVE discovery sources, frozen LAB comparison and migration.
The [previous 5.7.0.1 pilot installer](https://github.com/raivomrx/CollectorSecurityAnalyzer/actions/runs/47798704968/artifacts/16049997681)
is available for rollback while the Actions artifact is retained.

The [5.7.0.1 software identity notes](docs/sprint-5.7.0.1-software-identity.md)
document the installation-level fix, replay results and coverage backlog.
The [previous 5.7.0 pilot installer](https://github.com/raivomrx/CollectorSecurityAnalyzer/actions/runs/47783581968/artifacts/16044395207)
is available while the Actions artifact is retained.

The [5.7.0 coverage candidate notes](docs/sprint-5.7.0-coverage.md) describe
package identity, source-backed CVE applicability and the frozen LAB comparison.
The [previous 5.6.8.5 pilot installer](https://github.com/raivomrx/CollectorSecurityAnalyzer/actions/runs/43432657030/artifacts/14039979173)
remains available under its original build. The
[CSA Lab Build workflow](https://github.com/raivomrx/CollectorSecurityAnalyzer/actions/workflows/csa-lab-build.yml)
lists builds with their source commits and test results.
The [reliability correction and acceptance guide](docs/sprint-5.6.8.5-reliability.md)
documents renewable download limits, readable verified Quick Run, staged
diagnostics, CVE product deadlines, cancellation and recovery checkpoints.
The [P0 live correction](docs/sprint-5.6.8.3-p0-live-fix.md) makes **Start Collector**
prepare the customer Join page: one direct `.exe` download or one-paste Quick Run
in PowerShell/CMD. No client code, manual unpacking or extra configuration.
It uses the approved private assessor pilot and the same Collector engine.

Historical 5.6.8.3 behavior, replaced by that correction:
The [5.6.8.3 Join journey](docs/sprint-5.6.8.3-join-portal.md) connects the
private pilot to a short customer launch page, with separately verified
handoff and execution authorization, protected EXE package download and
automatic PowerShell Quick Run. Real HOME/LAB acceptance remains pending.
The approved [5.6.8.2 private assessor pilot](docs/sprint-5.6.8.2-client-pilot.md)
supports portable EXE and one-paste process-only PowerShell Quick Run with
independently checked package identities and endpoint/session scope, without
production signing enrollment. It remains separate from public network Copy
and production Authenticode trust. Public release stays HOLD.
The [Audit2 correction](docs/sprint-5.6.6-audit2.md) tightens CVE applicability
and preserves UTF-8 in new Collector submissions.
The [Teams follow-up](docs/sprint-5.6.6.1-teams-applicability.md) documents
the desktop applicability correction and the remaining version limitations.
The [5.6.7 report clarity gate](docs/sprint-5.6.7-report-clarity.md) explains
reported BitLocker ON, verified protection, counting units and action traceability.
The [5.6.8 trusted distribution handoff](docs/sprint-5.6.8-trusted-distribution.md)
adds immutable launchers, independent publisher/Lab signature verification,
one-use signed session handoffs and a fail-closed release signing lane.
The [5.6.8.1 correction](docs/sprint-5.6.8.1-correction.md) adds authenticated
**PowerShell Copy & Paste** and **Quick Run – ExecutionPolicy Bypass** for the
Collector process only. The production-enrollment path requires independent
publisher enrollment; the private Join path above uses its separate approved
assessor handoff and execution authorization.
The public release and production-network trust gates remain **HOLD**.
The separately approved private assessor pilot uses ADR 5682.
See the [English and Estonian operator guide](docs/sprint-5.6.5-quick-start.md).
The [5.6.4 acceptance guide](docs/sprint-5.6.4-live-stability.md) covers the
HOME privacy crash fix, BitLocker Shell labels and PowerShell Quick Start.
The [independent audit correction](docs/sprint-5.6.2-audit-correction-a.md) enforces
profile privacy and corrects CVE completeness, prerequisite and integrity assertions.
The [final REP-1 boundary correction](docs/sprint-5.6.2-rep1-boundary.md) also rejects
empty or unfinished CVE assessments as COMPLETE and prevents ungrounded clean PASS results.
The [BitLocker evidence correction](docs/sprint-5.6.3-bitlocker.md) separates Shell
indications from confirmed OS-volume conversion and includes LAB/HOME checklists.
**Release HOLD: architecture acceptance is required before public release or
production-client deployment.** The [COL-1 boundary analysis](docs/COL-1-trust-anchor-design.md)
and [approved ADR](docs/ADR-565-col1-copy-paste.md) distinguish integrity from
independent publisher and Lab trust.
The [one-file PowerShell bootstrap](docs/sprint-5.6.2-powershell-bootstrap.md) and
prior [reporting corrections](docs/sprint-5.6.1-reporting.md), including the
[ACC-011 inherited membership fix](docs/sprint-5.6.1-effective-administrator-membership.md), await live acceptance;
the published release above remains unchanged.

Collector Security Analyzer (CSA) is an evidence-first Windows endpoint
assessment toolkit. CSA Lab turns the secure collection, analysis, fleet
aggregation, and reporting pipeline into one assessor-facing Windows
application.

Sprint 5.3.1 clarifies BitLocker evidence states and software vulnerability
evaluation scope. See [semantics and live acceptance](docs/sprint-5.3.1-semantics.md).

## Normal Assessment Flow

1. Install `CSA-Lab-Setup.exe`.
2. Open **CSA Lab** from the Start menu.
3. Select **New Assessment**.
4. Enter the assessment name and expected endpoint count.
5. Confirm the collection network and select **Start Collection**.
6. Open the displayed Collector page on each Windows endpoint.
7. Download and run `CSA-Collector.exe` as the current standard user.
8. Wait until each endpoint appears as **Complete**.
9. Select **Generate Assessment Report**.
10. Open the single self-contained HTML report and stop collection.

With the recommended EXE, the endpoint user does not install Python, unpack a
ZIP, enter a token, change PowerShell policy, or run a command. CSA Collector
does not require administrator rights, request UAC, install an agent, modify the endpoint
firewall or registry, or run Active Validation.

The Lab Collector page also offers **PowerShell Quick Start (.ps1)**: save
`Start-CSACollector.ps1`, open a standard-user Windows PowerShell window in its
download folder and run the Lab command below. Group Policy and
application control still apply.

```powershell
powershell.exe -NoProfile -File .\Start-CSACollector.ps1
```

The launcher downloads and verifies the existing session
package automatically. **PowerShell Offline Package (.zip)** remains the
manual/offline fallback. All three transports use the same Collector engine
and security controls. Existing execution restrictions apply; an unsigned
candidate may require an IT-approved signed build. These legacy session downloads
remain development transports with the documented first-contact COL-1 boundary.
They do not establish publisher trust. The trusted handoff uses the separately
installed immutable verifier and refuses missing, expired or unverified trust;
it never falls back to these legacy downloads.
See [one-file bootstrap and signing](docs/sprint-5.6.2-powershell-bootstrap.md).

## Security Boundaries

The simpler workflow preserves the existing security controls:

- HTTPS evidence submission with exact certificate pinning;
- assessment and session binding;
- short-lived enrollment credentials;
- one-use nonce and replay protection;
- package, profile, and collector build digests;
- canonical schema and strict privacy validation;
- signed receipt and tamper-evident audit chain;
- authenticated encrypted offline fallback;
- coverage-aware evaluation and latest-device fleet deduplication;
- localhost-only administration and source-scoped remote collection access.

The generated download certificate can cause a browser warning. The endpoint
must verify that the displayed address belongs to the CSA Lab computer.
Collector TLS validation remains pinned and has no silent bypass.

## Reports

The primary customer output is one file:

```text
<Assessment-Name>-CSA-Assessment-Report.html
```

It contains the executive summary, fleet dashboard, findings, remediation,
endpoint details, evidence, framework mappings, methodology, and audit
integrity information. CSS and JavaScript are embedded, so the report opens
offline and can be archived or printed to PDF.

## Documentation

- [Paigaldamine](docs/installation-et.md)
- [Kiirjuhend](docs/quick-start-et.md)
- [Kahe arvuti hindamine](docs/two-computer-assessment-et.md)
- [Offline-hindamine](docs/offline-assessment-et.md)
- [Unified raport](docs/unified-report-et.md)
- [Tõrkeotsing](docs/troubleshooting-et.md)
- [TLS ja sertifikaadid](docs/tls-and-certificates-et.md)
- [Sprint 5.2 live acceptance](docs/sprint-5.2-acceptance.md)
- [Security model](docs/security-model.md)
- [Architecture](docs/architecture.md)

## Advanced and Developer CLI

The existing CLI remains supported for automation, CI, diagnostics, and
backward compatibility. It uses the same domain and service layers as CSA Lab:

```powershell
python -m pip install -r requirements.txt
python -m csa_console.cli --help
python -m csa_console.cli report unified --assessment CSA-...
```

Developer builds additionally use `requirements-build.txt`,
`scripts/Build-CSACollector.ps1`, and `scripts/Build-CSALab.ps1`.

## Release Trust

The build is Authenticode-ready and emits SHA-256 digests. CI can sign the Lab,
Collector, and installer when signing secrets are configured. Until a trusted
production code-signing certificate is configured, Windows SmartScreen may
warn about locally built or CI-produced executables.
