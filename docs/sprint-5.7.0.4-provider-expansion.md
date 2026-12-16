# Collector Security Analyzer (CSA) 5.7.0.4

## Discovery sources

CSA evaluates MSRC, OSV and GitHub Advisory Database as product discovery
sources alongside NVD, CVE List CNA and the Node.js vendor database. An exact
product and a supported applicable range can establish a finding independently
of NVD and CPE. The assessment reads public indexes locally. Refresh traffic
contains public feed URLs and a fixed list of published NuGet package names.
It carries no endpoint identity, installed version, registry path or inventory.

| Source | Evidence used | Scope and limitations |
| --- | --- | --- |
| [MSRC CVRF v3](https://github.com/microsoft/MSRC-Microsoft-Security-Updates-API/tree/main/docs) | Known affected product IDs, Windows release branch, security-update fixed build and product-scoped CVSS. | The bundled index covers the January–December 2026 monthly bulletins. For Edge, VS Code and OneDrive, a fixed build without an affected lower bound supplies a review on the indicated release line. Records with no usable release scope remain technical candidates. WebView2, VS Code Insiders and Visual C++ v14 have distinct mappings. The captured bulletins did not publish standalone matches for those names. |
| [OSV.dev data](https://google.github.io/osv.dev/data/) | Exact NuGet package and optional PURL, OSV affected versions and ordered range events, affected conditions, vector and published rating. | Covers the Microsoft Core, Windows Desktop and ASP.NET Core runtime packs for Windows x86, x64 and ARM64. Git-only and unsupported ranges require review. Advisory IDs without a linked CVE are outside the CVE count. |
| [GitHub Advisory Database API](https://docs.github.com/en/rest/security-advisories/global-advisories) | Reviewed, nonwithdrawn advisories for the same fixed package scope, structured affected ranges, first patched release and published CVSS. | Function prerequisites require verification. A GitHub advisory re-exported by OSV is counted once per installation and CVE. Agreement from these two feeds can represent the same original advisory. |

Windows registrations must support exact publisher, installed release, runtime
role and architecture. The approved bindings use Microsoft's documented runtime
framework and installer identities. .NET Framework, the ASP.NET Core hosting
module, Visual C++ generations, Edge and WebView2 remain separate. Matching a
desktop name to an npm, PyPI or NuGet name is insufficient. [Microsoft .NET runtime
components](https://learn.microsoft.com/dotnet/core/build/distribution-packaging)
· [Microsoft Windows installers](https://learn.microsoft.com/dotnet/core/install/windows)

The indexes contain structured advisory facts, links, provider IDs, data
retrieval times and upstream SHA-256 digests. The GitHub data projection is a
transformation of GitHub-reviewed advisories licensed under CC BY 4.0. The OSV
NuGet data carries source references back to the advisories. [GitHub Advisory
Database license](https://github.com/github/advisory-database/blob/main/LICENSE.md)

Each provider has its own validated index. Requests and decode sizes are bounded,
GitHub pagination has a fixed limit, and updates replace a validated snapshot
atomically. Frozen public responses can be reused by SHA-256. A malformed or
missing index does not prevent other sources from returning results. After 14
days, stale discovery can support a review. The analysis uses the existing
local deadline and cancellation checks and binds checkpoints to each index
digest and freshness. A successful lookup on one source can establish evaluation
where the declared product scope and relevant conditions are resolved.

Run the refresh commands from the project root with that root on `PYTHONPATH`.

```powershell
$env:PYTHONPATH = '.'
python scripts/Refresh-AdvisorySnapshots.py --provider MSRC --cache test-artifacts/public-advisories
python scripts/Refresh-AdvisorySnapshots.py --provider OSV --cache test-artifacts/public-advisories
python scripts/Refresh-AdvisorySnapshots.py --provider GITHUB_ADVISORY --cache test-artifacts/public-advisories
```

Use `--offline --as-of <timestamp-with-offset>` with the same frozen public cache
to reproduce a snapshot. Refresh scheduling belongs to Sprint 5.7.0.6. For a live
pilot use a fresh analysis after installing the candidate or updating its indexes.

## Frozen LAB comparison

The baseline replay reproduced the signed-off 5.7.0.3 report using its original
accepted endpoint evidence, verified report archive and frozen NVD responses.
Both engine versions used the same evidence and NVD cache. No NVD pages were
missing and the replay made no upstream requests. The values below are aggregate
counts from the private comparison.

| Metric | 5.7.0.3 | 5.7.0.4 |
| --- | ---: | ---: |
| Endpoints / installations / CVE-eligible installations | 1 / 116 / 112 | 1 / 116 / 112 |
| Unique CVEs for review / in remediation | 215 / 215 | 279 / 279 |
| Installation–CVE relationships | 305 | 628 |
| Affected / review required | 271 / 34 | 522 / 106 |
| Remediation actions | 32 | 89 |
| Unsupported / support status established | 6 / 9 | 6 / 9 |
| Strict assessment completion | 14/112 (12.5%) | 13/112 (11.6%) |

All 305 prior relationships retain their disposition. The 323 new relationships
cover 89 CVE IDs, 64 of which were absent from the baseline customer count. MSRC
supplied evidence on 177 of the new relationships and 26 of the new IDs. OSV and
GitHub Advisory each supplied evidence on the same 132 new relationships and 24
new IDs. Their coverage overlaps with MSRC and existing sources. The CNA fix
retained 18 additional review relationships. Unsupported schemes, platform
conditions and unproven release scope remain visible in technical candidate
accounting. Three previously complete installations now need an applicability
review. Two previously unevaluated installations attained strict completion.

The frozen replay took about 3–4 seconds per run. It excludes upstream latency
and live enrichment. The Architect's original live run took approximately 354
seconds. The frozen measurement makes no live-performance comparison.

## Report and deployment

The vulnerability and software overviews and the lifecycle and remediation
actions display the interpreted installed release when evidence supports it.
The original registry version remains available as technical evidence. The
remediation plan combines Node.js updates only if the release branch is supported
and the same proposed release falls within every applicable vendor fix range.
Unknown CVSS remains unknown. Antivirus attention counts each affected or
unresolved endpoint once, with a specific action and a link to endpoint evidence.
The accepted BitLocker card and executive layout are retained.

The installer source commit passed all seven push-triggered GitHub Actions
workflows, including 711 Python tests and 116 Pester tests on Windows. The
Linux evidence job skipped seven platform-specific tests. Edge layout checks
passed with 1, 2, 10 and 100 endpoints at 390, 540 and 1440 pixels. The
verified packaged application accepted EXE, PowerShell and CMD evidence in an
isolated standard-user test and returned signed receipts and an HTML report.
Collection profile and privacy policy matched across all three transports.
The persistent PowerShell execution policy was unchanged. [Installer build and
provenance](https://github.com/raivomrx/CollectorSecurityAnalyzer/actions/runs/49751055041)

Pilot acceptance uses two standard-user endpoints, one HOME and one LAB. Create a
fresh assessment, use the direct EXE and PowerShell or CMD Quick Run, check both
signed receipts and generate the unified report. Verify BitLocker, antivirus and
actual installed versions against each endpoint, reconcile the unique CVE count
with the plan and record scope gaps separately. Keep the existing trust and
privacy policy in force and store the results only in authorized local storage.

**Public release remains HOLD.** Architecture review and two-endpoint HOME/LAB
acceptance of this candidate are pending.

## Remaining roadmap

1. **5.7.0.5** integrates ENISA EUVD, Dell and NVIDIA. CVEDetails requires authorized API access.
2. **5.7.0.6** covers automated intelligence refresh, performance, lifecycle expansion and coverage optimization.
3. **AUDIT 3** is the independent Claude audit.
4. **5.7.1** implements audit corrections, privacy and final hardening.
5. **AUDIT 4** verifies final release readiness.
