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

The public release remains **HOLD** pending the existing architecture and customer acceptance decisions.
