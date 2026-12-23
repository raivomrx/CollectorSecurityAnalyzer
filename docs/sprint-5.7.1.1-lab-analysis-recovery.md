# CSA 5.7.1.1 · LAB-TEST analysis recovery

## What happened on 23 December

The local record confirmed two HTTPS acceptances from distinct devices. The first reached `COMPLETE`. The second reached `ERROR` after package and receipt storage. Its ZIP, signed receipt and signed trust record were present. There was no normalization-start event, normalized document, extracted evidence document or finding. That places the failure at entry to initial analysis, around the processing-state transition or the opening audit write. Version 5.7.1 retained only `CSA-ANALYSIS-ERROR` for this incident. The original exception and any Windows error number are unknown. The retained package passed verification and normalized successfully during recovery.

The CVE job selected endpoint findings that already existed. It therefore processed one device. The old report also counted analyzed files as submissions and folded failed analysis into pending.

## Recovery and report behavior

Use **Retry analysis** beside the affected endpoint. The local assessor API checks the committed index entry, its exact stored archive digest, assessment and session binding, the pinned session certificate and signed receipt, and the original Collector allowlist and profile. It also checks the consumed grant binding and signed provenance for sessions that require them. The original archive parser, schema and privacy validation run again. For accepted evidence, the signed receipt authenticates the already admitted package digest. New submissions still require the original live credential and nonce checks.

Recovery can start from the archive when both the extracted evidence and normalized documents are missing. It runs the existing passive analysis and builds the endpoint report. A successful recovery invalidates the displayed fleet report pointer so a new report can include both devices. The old report files remain available locally. Retries avoid concurrent work on the same initial analysis and leave existing successful results in place. Analysis-stage and exception fields are recorded without exception messages or evidence. The report separates accepted endpoints, accepted submissions, completed endpoints, failed analyses and analyses still pending.

The report explains the CISA catalogue comparison and total software coverage separately. Its leading KEV display remains concise. Remediation actions keep separate deterministic anchors for distinct installation identities and update paths. Software-to-source mapping improvements and the A3-05 vendor exclusion follow-up remain in the existing backlog.

## Acceptance evidence

| Verification | Before retry | After retry |
| --- | --- | --- |
| Original local LAB-TEST | 2 accepted devices, 1 assessed, 1 failed, 0 pending | 2 accepted devices, 2 assessed, 0 failed, 0 pending |
| Two-device HTTPS and local admin regression | Same counts after injected failure before normalization, with a successful signed intake for each device | Same two archives and receipts, same enrollment uses, two verified evidence/receipt bindings and a rendered 2-of-2 report |

The real LAB-TEST recovery was run locally against the closed session. Both original archive and receipt pairs, signed provenance records, session file, nonces, first finding, and previous report files passed byte comparisons. The report model verified both evidence and receipt bindings. The recovered device has its initial analysis. Its CVE analysis requires the separate CVE action. No raw live evidence was committed or uploaded.

The regression rejects a modified archive and an invalid receipt through the local API, verifies CSRF enforcement and checks idempotent retry. Separate tests check the encrypted offline format, pilot provenance after a session closes, and distinct remediation anchors for identical action text.

The standard-user Edge test clicked **Retry analysis** and observed the Lab change from one assessed endpoint and one failure to two assessed endpoints and zero failures. The same test ran against the verified portable Lab and served a new two-endpoint HTML report using the original synthetic packages.

All seven workflows passed for the installer source commit. The hosted Windows Python suites ran 756 tests with zero failures or skips. Linux reported 756 cases with 77 platform skips and zero failures. Windows PowerShell 5.1 Pester passed all 121 tests with zero failures or skips. [Windows Collector and Pester](https://github.com/raivomrx/CollectorSecurityAnalyzer/actions/runs/51314355711) · [Linux and report validation](https://github.com/raivomrx/CollectorSecurityAnalyzer/actions/runs/51314355947)

```powershell
python -W error::ResourceWarning -m unittest tests.test_sprint5711_recovery -v
python -W error::ResourceWarning -m unittest discover -s tests -v
powershell.exe -NoProfile -File scripts/Invoke-CollectorTests.ps1 -Path tests/powershell -ResultPath test-artifacts/sprint5711/pester.xml
```

## Installer

The 5.7.1.1 installer was built from `9210ce439795f71eb6235bdac5b3a327bc61f51e` on 23 December 2026 at 12:55:18 Europe/Tallinn. The archive digest, included provenance and SHA-256 file matched the downloaded installer. The clean hosted Windows install check passed. The Authenticode status is `NotSigned`. [GitHub Actions build](https://github.com/raivomrx/CollectorSecurityAnalyzer/actions/runs/51314355904) · [Verified installer ZIP](https://github.com/raivomrx/CollectorSecurityAnalyzer/actions/runs/51314355904/artifacts/17654548658)

The SHA-256 of `CSA-Lab-Setup.exe` is `4f32a48e5b50dd26b40f98350eaa3308767ddd4d3327ea595c22ddc129b69692`.

The public release remains **HOLD** pending the existing architecture and customer acceptance decisions.
