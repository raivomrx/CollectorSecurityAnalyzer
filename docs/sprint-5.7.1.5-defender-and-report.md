# CSA 5.7.1.5 · Defender freshness and the customer report

The [pilot source](https://github.com/raivomrx/CollectorSecurityAnalyzer/commit/bd122f2ca9a238f73954bd3a8164fd366321ff16) covers the Windows Collector, CSA Lab, analysis, offline report and installer. Public release remains **HOLD** pending acceptance on two physical Windows computers.

## Antivirus protection

The Collector reads Windows Security Center signature status for every registered product through the same COM decoder. It now maps `0` to `OUT_OF_DATE`, `1` to `UP_TO_DATE` and every unrecognized value to `UNKNOWN`. Product activity and signature freshness are separate observations. [Microsoft's WSC_SECURITY_SIGNATURE_STATUS definition](https://learn.microsoft.com/en-us/windows/win32/api/iwscapi/ne-iwscapi-wsc_security_signature_status)

| Evidence | Customer guidance |
| --- | --- |
| Active protection and current intelligence | Show the active protection status and the available version and timestamp. |
| Active Defender with confirmed outdated intelligence | Update Microsoft Defender security intelligence. |
| Active Defender with conflicting update evidence | Defender protection is active. Windows reports different antivirus update statuses. Check Protection updates in Windows Security. |
| Confirmed real-time protection off with no other active antivirus | Restore Microsoft Defender real-time protection first. Show any stale intelligence or disagreement as a second step. |
| Active third-party protection and passive Defender | Show the active provider and its health. |

The attention card counts each device once. The endpoint detail shows the available signature version and last update time. The Windows Update screen concerns operating system and driver updates. The Intel driver restart and KB5143899 download alone leave the installed security patch level unresolved. KB5143899 is an out-of-band non-security update that includes the improvements from the 8 December KB5135566 update. Check **Windows Update → Update history → Quality updates** for KB5135566 or a newer applicable cumulative update. [Microsoft's KB5143899 release notes](https://support.microsoft.com/en-us/servicing/os/windows-11/2026/12/kb5143899-windows-11-24h2-25h2-26h2-update)

## Offline report

The summary links to administrator membership and filtered findings. Sections 02 and 03 cover administrative privileges and identity and authentication separately. Endpoint Overview includes antivirus inventory. Security Findings groups control and software findings by severity, with Critical and High visible first. When neither exists, the initial view includes all findings in descending severity order. Search covers device names, software, CVE identifiers and controls. The severity buttons and search work together.

Each device risk link opens its findings. Software findings use the stable device identity for the installed version, applicable CVEs, severity and remediation links. The Windows name is a display label. A regression with two identical Windows names and different CVEs for the same software version checks the separation. Summary counts represent device observations. A grouped finding can apply to multiple devices.

Assessment Limitations is the final chapter and opens on demand. It lists checks that affect a customer decision and the next step. Collection coverage, provider diagnostics and the detailed worklist are in `intelligence-worklist.json`. The existing evidence rules still govern confirmed counts and the wording `No known vulnerabilities found`.

## 30 December LAB-TEST replay

The two original 5.7.1.4 submissions and stored analysis were replayed in an isolated local copy. Both signed receipts and evidence packages verified. The regenerated report passed its integrity check. No customer data or credentials were committed or uploaded to CI.

| Check | Before | 5.7.1.5 replay |
| --- | ---: | ---: |
| Assessed devices | 2/2 | 2/2 |
| Failed analyses | 0 | 0 |
| Critical and High findings | 11 and 13 | 11 and 13 |
| Critical software findings by device | 10 + 1 | 10 + 1 |
| CVE IDs for review and related installations | 433 on 33 | 433 on 33 |
| Confirmed CVE IDs with source links | 304 | 304 |
| KEV IDs linked to P1 actions | 3 | 3 |
| Installations outside vendor support | 6 | 6 |
| Actions and P1 actions | 64 and 19 | 64 and 19 |

The customer software table contained 23 rows with confirmed counts and two evidence-backed zero-result rows. Both critical risk links led to the correct device and its installed versions, CVE links and next actions. Both Collector accounts belonged to the Administrators group. Both processes used UAC-filtered tokens and neither was elevated. The offline checks covered all 15 chapters, fragment targets, search, severity filters, the closed limitations section and print. Edge passed in both themes at 390 and 1440 pixels.

**Antivirus difference.** Both stored records showed active Defender, one-day-old intelligence reported as current by Defender and a stored Security Center status of `OUT_OF_DATE`. Both therefore still require a freshness check in the replay. The revised wording explains that protection is active and directs the customer to Protection updates. The original COM integers were unavailable in the saved records. Only fresh collection can establish the corrected status for each device.

## Validation and live acceptance

All seven GitHub Actions workflows passed for the exact source commit. The Windows suite completed 785 Python tests, 122 Pester tests and 11 standard-user contract checks. The Linux suite ran 785 tests with 78 platform-specific skips. The report workflow verified Edge rendering for 1, 2, 10 and 100 synthetic endpoints. The production decoder test covered 0, 1, 2 and −1. The AV regressions exercised active current and stale intelligence, source disagreement, real-time protection failure and third-party protection through the customer HTML. [Windows Collector](https://github.com/raivomrx/CollectorSecurityAnalyzer/actions/runs/52746053149) · [Assessment Console](https://github.com/raivomrx/CollectorSecurityAnalyzer/actions/runs/52746053132) · [Unified Report](https://github.com/raivomrx/CollectorSecurityAnalyzer/actions/runs/52746053117)

The Windows integration fixture exercised the EXE and Quick Run transports on a single test host using two simulated device identities. Both submissions were accepted. An injected analysis failure was recovered from the accepted package and both devices appeared in the report. On the development computer, the production Defender module returned active real-time protection, zero-day-old intelligence and `ON / UP_TO_DATE` from Security Center. Passing those fresh AV readings through an isolated report fixture produced `PASS` and zero devices requiring antivirus follow-up. This was an AV module check. Full physical two-device acceptance is pending.

Keep the original assessment and create a new two-device assessment with the verified pilot. Use EXE on one computer and Quick Run on the other. Compare the active product, real-time state, signature version, last update time, Defender age, Security Center status and report guidance for each device. Check each risk link and the assigned actions. Fresh software inventories and source updates can change the counts.

## Verified pilot installer

The [5.7.1.5 Windows installer ZIP](https://github.com/raivomrx/CollectorSecurityAnalyzer/actions/runs/52746053181/artifacts/18237379546) was built on 30 December 2026 at 14:05:31 Europe/Tallinn. The [build](https://github.com/raivomrx/CollectorSecurityAnalyzer/actions/runs/52746053181) passed the clean Windows installation check. The downloaded archive matched the GitHub artifact digest. The installer version, source commit, build information and SHA-256 matched the manifest. The packaged Security Center module, report templates, styles, JavaScript and both logos matched the source.

The installer is for the authorized private pilot. Authenticode status is `NotSigned`. The SHA-256 of `CSA-Lab-Setup.exe` is

```text
a2c37d3134241b7d5958668430a4dc0a5b6edffc8ec0f9b363f8610de253d572
```

The evidence schema, privacy controls, submission checks, trust model, risk calculation and CVE applicability rules retain their existing contracts. The corrected decoder affects new observations. The presentation uses each device's own severity and CVEs.
