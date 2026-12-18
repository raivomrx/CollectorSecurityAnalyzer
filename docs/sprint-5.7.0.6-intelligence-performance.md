# CSA 5.7.0.6 — Intelligence, applicability and reports

The scope is the authorized private Windows pilot. Public release and tagging remain **HOLD** pending Architect review and Product Owner HOME/LAB acceptance.

## Baseline and compatibility

The clean starting point was `3ac2d9a11342d6617b3ac69ac154e866ccbc58e8` on `main`. Its only difference from the 5.7.0.5.1 installer source `abe3655f86f1fe6b82ad983cdf35afd8e1be7570` is README. The Lab, assessment engine, report, Collector and Windows installer identify this candidate as 5.7.0.6. Authoritative versions and installer provenance are in the linked CI build and its `BUILD-INFO.md`.

The same standard-user Collector engine serves EXE and Quick Run. The evidence schema, collection profile, privacy enforcement, risk computation, signed receipts and independent pilot authorization remain compatible. Optional package lookups require explicit package-manifest identity, version and scope. CVE decision details add optional `versionConstraints`. Old result JSON and reports render without that field. The checkpoint format is versioned to rerun incomplete older decisions with the new applicability rules.

## Scope and evidence

| ID | Status | Implementation and evidence |
| --- | --- | --- |
| PERF-01 | PARTIAL | One assessment reuses immutable public advisory indexes and unexpired, complete NVD candidates. Every installation still evaluates its own version, OS, architecture and prerequisites. A bounded cache retains the original response expiry. Cancellation and per-product deadlines apply to hits as well as requests. Lab audit includes phase timings and aggregate request, page, hit, retry and partial-response counts. See the controlled performance and live acceptance sections. |
| INT-01 | PARTIAL | One Lab background worker, default 24 hours, configurable from 1 to 168 hours, with manual refresh, cancel and source status. Analysis pins the last published revision at start. Fixed HTTPS sources, no redirects, bounded network and archive reads, structural checks and an atomic revision pointer preserve the prior snapshot on invalid data. The live public run succeeded for MSRC, OSV, GitHub Advisory Database, ENISA, NVIDIA, lifecycle and CISA KEV. NVD retains its on-demand cache and appeared PARTIAL in the local status. CVE List CNA, Node.js security advisories and Dell are presented with their actual bundled revision and require a separate snapshot build. |
| COV-01 | PARTIAL | Published 24 monthly MSRC CVRF documents, selected PyPI packages through OSV and GitHub, selected npm packages through GitHub, and scoped Dell and ENISA expansion. NVIDIA PSIRT is included at its current pinned revision. FrameView had no exact independent affected package record in the queried sources. The end-of-support pack adds exact Windows PowerShell 7 release lines and CPython 3.9 installer evidence. Full assessment increased from 19 to 23 of 112 eligible installations. |
| CVE-01 | DONE | Google CNA descriptions consider all recognized Chrome platform clauses and each clause's bound. Structured evidence takes priority and contradictions or incomplete scope can produce review. Linux Toolkit Theming, both clause orders, the installed/fix boundary, known/unknown OS and a structured-source conflict are exercised. |
| CVE-02 | DONE | NVD evidence retains the compared version, scheme, source, raw CPE, exact version, branch operators, per-branch bounds and reason. Details render separate human-readable bounds. Vendor fixes retain their scope, and NVD's exclusive bound alone does not establish a supported or group-compatible fix. The action falls back to updating to a supported version and verifying applicability when the vendor evidence is insufficient. |
| REP-01 | DONE | The report uses 13 px/400 for body and table text, 13 px/500 for table headers, 600 for headings and 700 for executive metrics. Large headers, risk badges, digest text and print/phone layout have controlled exceptions. A frozen real report with 127 software rows and 3,308 unique CVEs retained the 46 px median at 1440 px, 64 px maximum and zero height for collapsed detail rows. Its offline HTML SHA-256 verified. |
| REP-02 | DONE | The dashboard shows unique completed devices against the recorded plan. A legacy assessment without a recorded plan shows the assessed count. A 2/3 report keeps the duplicate separate from the assessed count. BitLocker, AV and password-policy denominators retain their own evidence scope. |
| TLS-01 | DONE | Quick Run and the trusted EXE network client distinguish future and expired pinned TLS certificates from pin mismatch and connection failure. The accepted validity interval uses UTC. Pester exercises before, during and after validity, mismatch and changed-file rejection. |
| QA-01 | DONE | Registry discovery is limited to rule classes exported by their installed modules. Dynamically defined Windows rules register with their owning module. Deterministic ordering and duplicate-ID warnings remain. A test keeps an unrelated subclass alive across two registry loads. |
| DEP-01 | BLOCKED | The CVEDetails adapter is present. Licensed export entitlement, permissions for local assessment use and a real authorized format sample are pending. Fixture coverage establishes adapter behavior only. |

## Frozen LAB coverage

The replays use the same local inventory with 116 observations and 112 eligible installations, the same frozen NVD cache and the same replay as-of timestamp of 2026-12-18 07:25 UTC. The recovered NVD pages are selected as of 2026-12-16 07:09 UTC in all arms. There was one missing NVD page in all three. No endpoint data was sent during the comparison.

| Measure | 5.7.0.5.1 | 5.7.0.6, same sources | 5.7.0.6, expanded sources |
| --- | ---: | ---: | ---: |
| Completed discovery lookups | 46 / 112 | 46 / 112 | 48 / 112 |
| Fully assessed installations | 19 / 112 (17.0%) | 19 / 112 (17.0%) | 23 / 112 (20.5%) |
| Candidate relationships | 10,872 | 10,872 | 10,891 |
| Identified CVEs for review, unique | 365 | 365 | 368 |
| Reportable installation–CVE relationships | 714 | 714 | 730 |
| Confirmed / review required | 575 / 139 | 575 / 139 | 591 / 139 |
| Historical KEV IDs used consistently in replay | 3 | 3 | 3 |
| Remediation actions / P1 actions | 54 / 17 | 54 / 17 | 60 / 17 |
| Unique CVEs with linked action | 365 | 365 | 368 |
| Lifecycle assessed / out of support | 9 / 6 | 9 / 6 | 9 / 6 |

The same-source comparison retained every disposition. With expanded sources, 16 new confirmed relationships came from Dell DSA-2026-486 and MSRC. Each of CVE-2026-45447, CVE-2026-6732, CVE-2026-85091 and CVE-2025-55248 gained four relationships. The MSRC CVE was already present elsewhere in the report. Each existing confirmed relationship remained confirmed. Dell scopes each listed registration independently while using Dell's published 5.5.17 remediation. [Dell DSA-2026-486](https://www.dell.com/support/kbdoc/en-us/000529221/dsa-2026-486-security-update-for-dell-supportassist-os-recovery-for-multiple-third-party-component-vulnerabilities)

The 50% target remains open. The terminal reasons in the expanded run were 63 missing authoritative mappings, 11 unsupported version schemes, 5 inapplicable CPE version fields, 4 without CVE rows, 3 unverified .NET fix publications, 2 unresolved conditions and 1 provider error. Prioritize observed Microsoft host/runtime separation, unconfirmed Dell and NVIDIA components, vendor installer version semantics, and retriable NVD cache misses. The internal discovery metric stays outside the Executive Summary.

The separate frozen Chrome test reused the same 8,236 records at all three versions. CVE-2026-141700 retained the confirmed Windows platform exclusion at 149.0.7827.197 and fell outside the version bounds at 159.0.8154.59 and 159.0.8154.108. At the two updated versions there were zero confirmed Chrome matches and 13 unresolved records in that cache. The architectural synthetic multi-platform regression is separate from those live historical facts.

At 149.0.7827.197, 8,169 dispositions were identical. The Windows test could exclude 65 former review cases using the explicit mobile scope, including the iPhone OS CPE family. CVE-2026-147970 moved from affected to excluded because Google's advisory scopes it to Android. CVE-2026-13777 moved from excluded to review because Google's iOS description conflicts with NVD's structured Windows scope. The 2,616 other formerly confirmed findings retained confirmation. The parser accepts the repeated “on” found in published Chrome descriptions and retains specific structured evidence when a text clause is incomplete. [CVE-2026-147970](https://nvd.nist.gov/vuln/detail/CVE-2026-147970) · [CVE-2026-13777](https://nvd.nist.gov/vuln/detail/CVE-2026-13777)

## Controlled performance

The offline A/B used the same Windows machine, the full frozen inventory, the same source files and captured NVD pages, and three repetitions of each arm and cache condition. Multi-endpoint workloads repeated inventory and alternated collected OS evidence with missing OS evidence so applicability decisions could differ by endpoint. Cold began with an empty SQLite response cache and served misses from the frozen capture. Warm populated SQLite with the valid captured pages before timing. Each repetition started a fresh Python process and built one actual offline endpoint report after scanning all scheduled endpoints. Fleet report rendering was measured separately. Decision distributions for each endpoint matched across all A/B runs.

| Endpoints | Cache | Baseline median | Candidate median | Reduction | Peak working set baseline / candidate |
| ---: | --- | ---: | ---: | ---: | ---: |
| 1 | Cold | 11.70 s | 10.72 s | 8.4% | 331.5 / 414.5 MiB |
| 1 | Warm | 10.14 s | 9.36 s | 7.7% | 332.4 / 405.6 MiB |
| 2 | Cold | 15.66 s | 12.93 s | 17.4% | 408.6 / 412.8 MiB |
| 2 | Warm | 13.24 s | 11.14 s | 15.9% | 408.6 / 404.7 MiB |
| 10 | Cold | 44.18 s | 25.67 s | 41.9% | 417.6 / 413.1 MiB |
| 10 | Warm | 45.04 s | 24.40 s | 45.8% | 416.6 / 404.6 MiB |

| Warm workload | Snapshot load B → C | Scan B → C | NVD CVE retrieval B → C | Applicability B → C | HTML build B → C | Candidate mapping / independent discovery |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| 1 | 0.081 → 0.072 s | 3.346 → 2.646 s | 0.369 → 0.431 s | 1.966 → 1.540 s | 5.890 → 6.019 s | 0.327 / 0.117 s |
| 2 | 0.163 → 0.070 s | 6.368 → 4.360 s | 0.721 → 0.461 s | 3.434 → 2.745 s | 5.807 → 5.856 s | 0.642 / 0.126 s |
| 10 | 0.898 → 0.074 s | 35.520 → 15.993 s | 3.617 → 0.441 s | 18.043 → 12.630 s | 5.987 → 6.174 s | 0.646 / 0.719 s |

The warm runs for 1, 2 and 10 endpoints had 3/30, 24/60 and 224/300 in-memory query hits respectively. Valid SQLite CVE page reads fell from 33/58/290 to 30/30/30. Frozen request attempts were unchanged in each arm at 106/115/155 cold and 1/10/50 warm. The missing responses retained their errors and were eligible for retry. The simulator used no live network delay and fixed the historical KEV labels for coverage comparison. The production Lab separately records enrichment timing.

The warm two-endpoint test missed the 30% end-to-end target. Report generation took 5.86 seconds, compared with 4.36 seconds for the CVE scan. Follow-up work should profile duplicate report construction and serialization on small assessments together with single-endpoint memory. Ten-device warm throughput met the target. Times from the earlier customer observation and the live run below refer to different inventory and cache conditions.

## Public source revisions

| Provider | Evidence |
| --- | --- |
| MSRC | 4,919 projected records, January 2025 through December 2026. SHA starts `053fab9576fb`. Product ID and version/architecture relationships originate from monthly CVRF. Scope is selected Windows families. |
| OSV | 502 indexed NuGet and PyPI records. SHA starts `d1037473288d`. The npm bulk archive exceeded the bounded 48 MiB download. The npm lane uses scoped GitHub records. |
| GitHub Advisory Database | 474 records. SHA starts `e88db71d`. Scope is selected PyPI and npm identities and nine NuGet runtime/architecture combinations. |
| ENISA EUVD | 226 records for eight fixed public searches, zero truncated searches. SHA starts `e7dd378e6fd6`. |
| Dell PSIRT | 48 indexed records from pinned CNA archive `9071207743ea6c2948d3fbecc8ff9fe21e53572a` plus reviewed vendor bulletin fields. SHA starts `05645c31dfe4`. |
| NVIDIA PSIRT | 149 records at `dcd65738be248a6d670492e48fe7921f3e869883`. SHA starts `3743930ec3af`. Branch and GPU constraints remain subject to evidence. |
| CISA KEV and lifecycle | Live refresh validated 1,853 KEV records together with 26 official Node.js and 14 .NET lifecycle tracks. PowerShell and CPython lifecycle additions have release-specific manufacturer references. |

The full revisions and upstream response digests are recorded in the indexes. Public transport is authenticated by HTTPS to fixed origins. Local projection digests verify the retrieved data and expose revisions. The npm and PyPI integration starts from explicit evidence, so the existing Windows registry collector does not infer a dependency from a desktop product or runtime. [MSRC CVRF API](https://github.com/Microsoft/MSRC-Microsoft-Security-Updates-API/blob/main/docs/swagger.yaml) · [OSV bulk data](https://google.github.io/osv.dev/data/) · [PowerShell lifecycle](https://learn.microsoft.com/lifecycle/products/powershell) · [CPython 3.9 final release](https://www.python.org/downloads/release/python-3925/)

## CVEDetails for assessors

1. Confirm the account licence permits the required export, local processing, retention and use in assessments. Request an authorized NVD 2.0-compatible JSON export with `vulnerabilities[].cve` and structured `configurations`.
2. Compute the export SHA-256 locally. Use `scripts/Refresh-AdvisorySnapshots.py --provider CVEDETAILS --authorized-export --archive <export> --sha256 <digest> --cache <local-cache> --output <authorized-snapshots>`. Keep these paths outside the repository and installer.
3. Set `CSA_CVEDETAILS_SNAPSHOT_DIR` to that assessor-managed directory for Lab and restart. In Settings / Intelligence verify the revision, timestamp and scoped status. Test one authorized affected and one unaffected version plus missing or invalid data. Keep API credentials in the organization's approved secret store.
4. Save aggregate test results and licence scope in the assessment record. Real integration acceptance follows an authorized export test. [CVEDetails API documentation](https://www.cvedetails.com/documentation/apis)

## Installer and test evidence

- Installer source on `main` is `c8830f7cb0e84fc9246fd6a3076c70a6ed780a00`. The archive contains `CSA-Lab-Setup.exe`, `SHA256SUMS.txt` and `BUILD-INFO.md`. The archive digest, installer hash, commit and product/file version 5.7.0.6 were checked independently. The installer was built at 09:34:28 Tallinn time on 18 December 2026 and Windows reported Authenticode `NotSigned`. The setup hash is `3f73276d53a4095c8c10c050aa11779842469f996e7c389800bdb487e65764e7`. [Installer ZIP](https://github.com/raivomrx/CollectorSecurityAnalyzer/actions/runs/50249031415/artifacts/17204569839) · [Installer build](https://github.com/raivomrx/CollectorSecurityAnalyzer/actions/runs/50249031415)
- All seven applicable workflows passed on the installer source commit. The installer was run in the clean CI Windows runner and its installed executable was compared with the build SHA-256. The installed Lab exercised the Start Collector and browser Copy workflow. EXE, PowerShell and CMD each refused the runner's elevated context. [Lab build](https://github.com/raivomrx/CollectorSecurityAnalyzer/actions/runs/50249031415) · [Collector build](https://github.com/raivomrx/CollectorSecurityAnalyzer/actions/runs/50249031566) · [Assessment Console](https://github.com/raivomrx/CollectorSecurityAnalyzer/actions/runs/50249031436) · [Windows Collector](https://github.com/raivomrx/CollectorSecurityAnalyzer/actions/runs/50249031402) · [Windows Live Smoke](https://github.com/raivomrx/CollectorSecurityAnalyzer/actions/runs/50249031551) · [Active Validation Contract](https://github.com/raivomrx/CollectorSecurityAnalyzer/actions/runs/50249031433) · [Unified Report](https://github.com/raivomrx/CollectorSecurityAnalyzer/actions/runs/50249031432)
- Windows Python 3.12 CI passed 736/736 in each full-suite job, with zero failures and skips. The local Windows run before the last two Chrome tests passed 734/734. Linux Python 3.12 reported 659 passed, 77 skipped and zero failures. The Linux skips were Windows Collector and PowerShell integration, Windows filesystem/locking, CMS/Authenticode, enrollment, DPAPI, Windows serialization and process-tree tests. The full-suite logs had zero ResourceWarning or workflow warning records. Expected diagnostic logs accompany negative trust and timeout fixtures.
- Windows PowerShell 5.1 passed all 119 Pester checks in CI and locally, plus 11/11 in the dedicated standard-user contract job. The exact registry sequence from the audit also passed three tests locally with garbage collection explicitly disabled. Evidence includes rejected hash and TLS pin mismatches, UTC certificate boundaries and interruption/retry checkpoints.
- Synthetic reports with 1, 2, 10 and 100 endpoints were exercised in Edge at 1280, 1440, 1920 and 390 px and in print. The computed weights were 400/400/500/600/700 for body, sampled table cells, column headings, section headings and executive figures. Keyboard sorting, search, filters, stable row heights after expansion and remediation links passed. A separate generated report was checked for 1/1 and the duplicate-submission regression checked 2/3.
- The exact portable Lab from the same CI build was used with a standard Windows user for three independent loopback assessments. The standalone EXE, PowerShell and CMD each produced an accepted, verified signed receipt and an offline HTML report with a valid SHA-256 integrity record. Verified manifests matched across all three for the Collector and profile/privacy policy. Changing a byte in the embedded EXE package was refused before collection. The subsequent original EXE succeeded. CI also covered expired invitation and changed download rejection.
- The repository homepage README was verified against the exact installer link, SHA-256 and source revision after [README commit 2c0dbea](https://github.com/raivomrx/CollectorSecurityAnalyzer/commit/2c0dbea0e7d624345fab2117898fb7ed604e33d4).

### Fresh one-endpoint LAB measurement

The verified portable Lab completed a new local standard-user EXE submission and ran a live CVE job on the actual endpoint. The job reached its terminal state after **302.3 seconds wall time** with result **PARTIAL**. The aggregate audit recorded 231.19 seconds for scanning, 98.69 seconds for NVD CVE retrieval, 75.44 seconds waiting on the NVD rate limiter, 31 NVD requests, 30 response pages, one retry, three hits in the in-memory query cache and zero NVD provider errors. The enrichment stage reached its existing 60-second deadline. The result retained the partial state and coverage limits. All seven managed public feed refreshes succeeded in this packaged Lab session. The earlier approximately 186-second observation used a different inventory and cache state.

The local loopback test requested cancellation during a second run and observed the `CANCELLED` state. Starting the assessment again reached `COMPLETED / PARTIAL` in 206 seconds and produced the verified HTML report while retaining its signed receipt. Checkpoint persistence during an interrupted product scan and retry selection were checked separately with deterministic provider fixtures. The two-device HOME/LAB test and Architect acceptance remain pending.

The live bottlenecks are provider pacing and bounded enrichment. The next performance step is to profile NVD requests that still require public retrieval and preserve per-provider enrichment results on the deadline, then repeat the same fresh assessment conditions. This evidence leaves PERF-01 partial for the missed two-device target and the live enrichment limit.

## HOME/LAB live acceptance

1. Verify the exact CI installer against `BUILD-INFO.md` and `SHA256SUMS.txt`. Use a new assessment planned for two unique endpoints. Use **Start Collector** once and confirm it presents standalone EXE and Copy Quick Run.
2. Run the EXE on LAB and paste Quick Run into PowerShell on HOME under standard user. Confirm two accepted submissions, signed receipts, shared profile and the expected device scopes. Use a separate assessment or invitation for the optional CMD test.
3. Run CVE Analysis and record source revision, wall time and whether pages were cached. Exercise cancel and restart in a separate run. Check the update to Chrome against the frozen replay and inspect the specific TLS diagnostic if relevant.
4. Generate the offline report after stopping collection. Check **2 / 2**, one unique CVE count and a linked action or verification step for every reportable CVE, the software row layout, HTML digest, and unchanged BitLocker/AV/password-policy interpretation.
5. The Product Owner records HOME/LAB acceptance and the Architect reviews the implementation. AUDIT 3 precedes the next sprint. The acceptance record, raw evidence and secrets remain local.
