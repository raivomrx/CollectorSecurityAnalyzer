# CSA 5.7.1.4 · Defender real-time protection correction

The [corrected pilot source](https://github.com/raivomrx/CollectorSecurityAnalyzer/commit/e03b62cb19c2736ea04aada1b2dd743afbeea9d8) is on `main`. This build supersedes the [earlier 5.7.1.4 pilot](sprint-5.7.1.4-customer-report.md). The source commit and installer SHA-256 distinguish the two builds. Public release remains **HOLD** pending approval and release signing.

## Customer report behavior

The production `AV-001` rule already returned `FAIL` when Defender real-time protection was confirmed off and no other antivirus was active. The report replaced that reason with the security intelligence finding. The corrected report uses the recorded failure, explicit real-time state and third-party status to put **Restore Microsoft Defender real-time protection.** first. The same device detail then shows the freshness finding and its next step. The card counts each device once.

| Synthetic Windows evidence | AV-001 | Previous detail | Corrected detail |
|---|---|---|---|
| Real-time protection off, outdated intelligence | FAIL | Update intelligence | Restore real-time protection, then update intelligence |
| Real-time protection off, Defender current and Windows Security Center outdated | FAIL | Verify freshness | Restore real-time protection, then verify both sources |
| Real-time protection on, outdated intelligence | PARTIAL | Update intelligence | Update intelligence |
| Active third-party antivirus, passive Defender | PASS | No follow-up | No follow-up |

The regression uses accepted synthetic packages, the normal analysis pipeline and the generated HTML. It checks the device links, reason and action order, both freshness sources, the attention count and the active third-party case. The three devices requiring attention yielded three detail rows, including two protection failures. The correction only affects report presentation. The evidence schema, collection, identity, privacy, source trust, risk rules and CVE analysis use the existing implementation.

## LAB-TEST replay

The two accepted 29 December 2026 packages were regenerated locally using the stored analysis. The signed receipts, package integrity and HTML digest verified. Both devices had active Defender protection. The outdated intelligence and freshness disagreement still appeared on the correct devices. The synthetic packages exercised the two combined failures separately.

The replay retained 2/2 assessed, zero failed analyses, 11 critical and 13 high findings, 654 CVEs for review across 34 installations, source links for 304 confirmed CVEs, three KEV IDs with P1 actions, six unsupported installations and all 65 actions including 20 P1. The technical worklist retained 127 entries. Edge verified the severity filters, device links, both themes at 390 and 1440 px and print output. Customer data and credentials remain in local storage.

## Verification and delivery

The 59 focused Python tests and all 121 Pester tests passed on Windows. The full Windows Python suite passed 782 tests. All seven GitHub Actions workflows passed for the corrected source. The [report workflow](https://github.com/raivomrx/CollectorSecurityAnalyzer/actions/runs/52701574011) ran 782 tests on Linux with 78 platform skips and passed the Edge checks through 100 endpoints. The [Windows console tests](https://github.com/raivomrx/CollectorSecurityAnalyzer/actions/runs/52701573960) and [Windows Collector tests](https://github.com/raivomrx/CollectorSecurityAnalyzer/actions/runs/52701573874) covered the full suite. GitHub emitted its Node.js 20 deprecation notice for the actions runtime.

The [corrected 5.7.1.4 pilot installer](https://github.com/raivomrx/CollectorSecurityAnalyzer/actions/runs/52701574097/artifacts/18218979948) matched the GitHub archive digest, build metadata and checksum list. The Windows application package contained the updated AV template. Product and file versions are 5.7.1.4. Windows reports `NotSigned`. The SHA-256 for `CSA-Lab-Setup.exe` is

```text
4051d400d13a79dc8383a5760e53d3e191ebc07b85b001b3a4264da7d007b564
```

The next check is the project owner's two-computer live test using this verified build.
