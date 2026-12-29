# CSA 5.7.1.3 · Customer report and CVE coverage

The [pilot source](https://github.com/raivomrx/CollectorSecurityAnalyzer/commit/943ca9ff960ae67952d3c99b35144aadc7c82c1d) is on `main`. Public release remains **HOLD** pending Architect review and physical HOME/LAB acceptance. The [5.7.1.2 correction](sprint-5.7.1.2-zero-correction.md) is the comparison baseline.

## What the customer sees

The Executive Summary starts with the number of assessed computers and up to five actions. Each software action identifies the computer, installed release, next step and priority basis. The computer link opens its details or the comparison row when endpoint details are excluded. A shared update lists each computer with its own installed version. The full plan retains all P1 actions. Known exploitation breaks ties within a priority level.

CSA owns applicability and source reviews. Customer actions cover remediation and required device information. The coverage sentence links to the technical counts, limitations and source history. The software table shows `X confirmed` or `No known vulnerabilities found`. The inventory and technical worklist retain unresolved installations. The finding detail links to the CVE record and available advisory evidence.

The Lab header, empty workspace and self-contained report use the supplied transparent CSA logos as 256 px application assets. Light mode uses `logo_tume.png`, dark mode uses `logo_hele.png` and printing uses the dark lettering. The browser selects the logo locally when the theme changes.

## Finding and release evidence

A single reliable source can establish an affected product, release and applicable conditions. A whole installation requires a successful exact NVD lookup with current catalogue and platform evidence or a complete alternate source for that scope. A family query may still confirm an individual CVE. A missing scope, stale data, outage or conflict can leave the check open. An unsupported zero requires further investigation.

| Audacity 3.7.7 with one synthetic confirmed CVE | Previous coverage | 5.7.1.3 coverage | Customer result | Worklist |
|---|---|---|---|---|
| Family query | Completed | Partial, 0 of 1 | 1 confirmed | CSA |
| Exact release on Windows | Completed | Completed, 1 of 1 | 1 confirmed | Closed |

Both cases retain the same CVE and NVD link. Regeneration checks historical family results against stored release evidence. When the evidence is insufficient, it keeps the finding and corrects the displayed coverage. The analysis checkpoint schema advances to 8 to invalidate cached completion decisions. Existing submissions can be reanalysed in place. The evidence schema, Collector transport, trust and privacy controls and risk rules are unchanged. No CVEDetails integration was added.

## Fixed LAB-TEST comparison

The two retained inventories were reanalysed locally with the same archived 2026-12-23 source scope as the earlier correction. The baseline was `0d71da8`. The cold run started with an empty isolated NVD cache. The warm run reused that cache. All runs used offline responses and made zero external requests. The two inventories retain pseudonymous labels.

| Measure | 5.7.1.2 correction | 5.7.1.3 |
|---|---:|---:|
| First inventory, fully checked | 10 / 112 | 3 / 112 |
| First inventory, partial / not evaluated / failed | 32 / 67 / 3 | 39 / 67 / 3 |
| First inventory, worklist including four noneligible entries | 106 | 113 |
| First inventory, confirmed / proven zero / unresolved product groups | 20 / 1 / 89 | 20 / 1 / 89 |
| Second inventory, fully checked | 1 / 16 | 0 / 16 |
| Second inventory, partial / not evaluated / failed | 4 / 5 / 6 | 5 / 5 / 6 |
| Combined fully checked | 11 / 128 | 3 / 128 |
| Combined worklist including five noneligible entries | 122 | 130 |
| Confirmed CVEs, first / second / unique combined | 185 / 59 / 244 | 185 / 59 / 244 |
| KEV IDs with P1 actions | 3 | 3 |
| Distinct software actions | 60 | 60 |

Eight installations changed from completed to partial. Seven came from the first inventory and one from the second. The first inventory retains complete release checks for Notepad++, LibreOffice and Nmap. All confirmed IDs matched per device and across the fleet. The local ID list stays in acceptance storage. The SHA-256 of the sorted combined IDs joined with LF without a final newline is `fdf7e7b58c6c1e5785b40ace60414488953790a2a53beccedcc3beb7c6b298f1`.

All three KEV IDs retained P1 actions. The report verified the affected device and version for each relationship. Examples include .NET Runtime 6.0.9 for `CVE-2023-38180` and `CVE-2023-44487`, and Node.js 24.15.0 for `CVE-2026-111497`. The latter was the first action in the two-inventory report. The HTML contained all 244 CVE record links and 130 worklist entries. Both endpoint-detail settings passed duplicate ID and internal link checks.

| Fixed run | First inventory | Second inventory | Replayed NVD requests | External requests |
|---|---:|---:|---:|---:|
| Baseline cold | 5.16 s | 2.77 s | 113 | 0 |
| Baseline warm | 4.10 s | 3.31 s | 10 | 0 |
| 5.7.1.3 cold | 5.15 s | 2.85 s | 113 | 0 |
| 5.7.1.3 warm | 4.09 s | 3.39 s | 10 | 0 |

These times include inventory processing, CVE checks and KEV enrichment. Rendering the two results inside a synthetic report fixture took 3.93 s with endpoint detail and 3.80 s without it. The comparison measures local processing.

## Separate public provider check

Three synthetic Windows registrations ran twice against the public services. The cold run took 30.98 s with six NVD requests, one CISA KEV request and zero CVE Program requests. The warm run took 0.33 s with zero external requests. Both runs produced the same decisions.

- PuTTY 0.83 had four confirmed matches and individual NVD links. [CVE-2026-4115](https://nvd.nist.gov/vuln/detail/CVE-2026-4115) · [CVE-2026-48850](https://nvd.nist.gov/vuln/detail/CVE-2026-48850) · [CVE-2026-48851](https://nvd.nist.gov/vuln/detail/CVE-2026-48851) · [CVE-2026-48852](https://nvd.nist.gov/vuln/detail/CVE-2026-48852)
- LibreOffice 25.2.5.2 returned a successful exact-version zero. The customer table showed `No known vulnerabilities found`.
- Wireshark 4.6.9 remained partial after a family query. The worklist assigned the missing release evidence to CSA.

The Lab records provider request deltas per scan, including CISA KEV and CVE Program. This avoids counting requests made by a reused provider for another endpoint.

## Windows validation and outstanding acceptance

The Windows fixture ran the EXE and Quick Run transports with two simulated device identities. Collection through receipt took 4.36 s and 5.36 s respectively. Both submissions were accepted. An injected permission failure during the second normalization left one assessed device. Retry from accepted evidence took 0.59 s and restored both assessments without recollection. Report generation took 0.32 s. The report included both names and linked the actions to the corresponding devices.

Edge verified the Lab header and empty workspace at widths of 390 and 1440 px, and the offline report at 390, 1280, 1440 and 1920 px. Light, dark and print assets matched the packaged PNGs. The device link opened the correct endpoint. Search, filters, source links, disclosure controls and print layout passed.

Physical acceptance remains with the project manager. Start a new assessment on the verified build and collect from two physical Windows computers as standard users, one with EXE and one with Quick Run. Verify both receipts, both analyses, short Windows names and installation links in one HTML report. Compare cold and warm runs with the same inventory and source revisions and record actual requests by provider, collection, analysis, rendering and recovery timings. The next acceptance decision concerns this two-computer run. Git contains code, synthetic regressions and aggregate results only.

## Build and verification

Windows Python 3.12 passed all 780 tests with no skips. All 121 Pester tests passed. Four strict-source framework packs validated. The earlier test run exposed positive-only completion assumptions in the Adobe and .NET fixtures. The Adobe test now expects partial coverage and the checkpoint and installation fixtures supply explicit catalogue evidence wherever completion is required.

All seven GitHub Actions workflows passed for the source commit. The [Windows console run](https://github.com/raivomrx/CollectorSecurityAnalyzer/actions/runs/52482586089) passed 780 Python tests. The [Windows Collector run](https://github.com/raivomrx/CollectorSecurityAnalyzer/actions/runs/52482586023) passed 121 Pester tests. The [report workflow](https://github.com/raivomrx/CollectorSecurityAnalyzer/actions/runs/52482586150) ran 780 tests on Linux with 78 platform skips.

The [5.7.1.3 pilot installer ZIP](https://github.com/raivomrx/CollectorSecurityAnalyzer/actions/runs/52482585954/artifacts/18128123323) matched the GitHub archive digest. The Windows application package contained both verified logo assets and the updated report template. The executable's product and file versions are 5.7.1.3. Windows reported `NotSigned`. The SHA-256 of `CSA-Lab-Setup.exe` matched both the checksum list and build metadata.

```text
9ca4429ed8038476287903428e633a3b2fb7dcb062ca74c03079404137d5af93
```
