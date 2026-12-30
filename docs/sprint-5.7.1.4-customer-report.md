# CSA 5.7.1.4 · Customer report

The [pilot source](https://github.com/raivomrx/CollectorSecurityAnalyzer/commit/27614a7f4fc37ad4caa6848a4a88f8671b2b2a93) is on `main`. Public release remains **HOLD** pending release approval and verification.

## Customer report

The Executive Summary now opens with the assessment description and the cards. The report menu and finding links lead to the full Remediation Plan. Critical and High cards activate their severity filters. Each card counts endpoint findings. The linked view groups shared findings and lists affected computers. Filters leave the remediation plan available.

The executive and Software Security sections use the same unique CVE count and installation count. The customer table shows confirmed counts or a proven zero. Individual findings retain source links and version evidence. Unresolved installations remain in the inventory. The vendor support card links directly to the affected installations, including products without a confirmed CVE.

The KEV count includes observed listings. A verified comparison can establish zero. A missing or unsuccessful comparison without observed listings leaves the card hidden. The technical worklist records the catalogue and provider states.

The antivirus card counts devices once and summarizes the recorded reasons. Its detail shows the computer, program, engine and security intelligence versions, the update time, the source observations and the next step. Outdated Defender intelligence prompts an update. Conflicting observations identify Microsoft Defender and Windows Security Center. Missing evidence calls for verification.

## LAB-TEST, 29 December 2026

The report was regenerated in a restricted local copy of the two accepted submissions using their stored CVE analyses. Both signed receipts and evidence packages verified. The regenerated HTML matched its integrity sidecar. The isolated copy used the original assessment records. No customer files, computer names or credentials were committed.

| Check | Result |
|---|---|
| Assessed and accepted computers | 2 / 2 in each count, zero failed analyses |
| Critical and High findings | 11 and 13 endpoint findings. The High filter showed 10 groups with 13 device links. |
| Identified CVEs for review | 654 unique IDs, 34 associated installations in both sections |
| Confirmed evidence | 304 unique confirmed IDs with source links. The customer table had 23 positive product/version rows and two proven zero rows. |
| Known exploitation | 3 found. All three KEV IDs retained their P1 associations with the affected computers and versions. |
| Remediation | 65 actions, including 20 P1, 29 P2 and 16 P3 |
| Vendor support | 6 installations outside support. All six were reachable from the card. |
| Antivirus | 2 / 2. One device had outdated Defender intelligence last updated on 17 December. Another had a direct Defender observation from 28 December that disagreed with Windows Security Center. |
| Navigation | Both Windows names were present. All fragment links resolved and IDs were unique. |

The three KEV IDs were `CVE-2023-38180`, `CVE-2023-44487` and `CVE-2026-111497`. The current report uses the 29 December assessment. The [5.7.1.3 comparison](sprint-5.7.1.3-customer-report.md) used the earlier fixed inventories.

## Technical output

The local `reports/unified/intelligence-worklist.json` retains unresolved cases, source outcomes and coverage by endpoint. The 29 December data contained 127 open installations. Of 128 eligible installations, six had complete results, 45 were partial and 77 were unevaluated. The CISA catalogue comparison checked 19,588 of 19,588 candidates. Support evidence covered nine of 124 independent installations. One CVE Program result was stale. The provider-failure regression also checked that missing provider results stay in the technical worklist.

The HTML and print view exclude the software coverage metrics, repeated completion notices, candidate counts and technical queue. The report uses the existing evidence schema, identity rules, collection privacy controls, source trust, risk rules and analysis decisions. The pilot version identifiers were updated together.

## Verification

A separate synthetic two-device test exercised the 654-ID workload, 34 installation links, six unsupported installations and three KEV associations. The antivirus tests included outdated intelligence, source disagreement, missing evidence and a healthy endpoint. The Windows Edge checks covered light and dark modes at 390 and 1440 px, severity filters, the action links, both AV details and printing. The printed view retained all 65 actions. The synthetic browser fixture also checked the intermediate and wide desktop layouts.

Windows passed 781 Python tests with zero skips, 121 Pester tests and the focused 276-test suite. All seven workflows passed on the pilot source. The [Windows console run](https://github.com/raivomrx/CollectorSecurityAnalyzer/actions/runs/52513391622) and [Windows Collector run](https://github.com/raivomrx/CollectorSecurityAnalyzer/actions/runs/52513391792) both passed the full Python suite. The [report workflow](https://github.com/raivomrx/CollectorSecurityAnalyzer/actions/runs/52513391691) ran 781 tests on Linux with 78 platform skips.

Two previous assertions expected provider diagnostics in the customer template and an older media query. The updated regressions check the Lab-only diagnostics and screen layout. The first Edge run on the final source timed out opening the 100-endpoint report. The same test passed locally and in the GitHub retry. The retry covered 1, 2, 10 and 100 endpoints.

The [5.7.1.4 pilot installer](https://github.com/raivomrx/CollectorSecurityAnalyzer/actions/runs/52513391620/artifacts/18141042154) matched the GitHub archive digest, build metadata and checksum list. The Windows application package contained the updated report template and both theme assets. Product and file versions are 5.7.1.4. Windows reports `NotSigned`. The SHA-256 for `CSA-Lab-Setup.exe` is

```text
0448afe4e0b1bc79dff3a8d4526acc0f91166f3355186d82f09ba23a68271703
```

The remaining acceptance decision is the owner's review of the regenerated HTML and the signed release process. The comparison used accepted evidence and required no new collection.
