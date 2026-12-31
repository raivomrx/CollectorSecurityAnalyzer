# CSA 5.7.1.6 · Remediation workbook and customer report

The [pilot source](https://github.com/raivomrx/CollectorSecurityAnalyzer/commit/09a8651486e8201fa86503896c908c6b3e50fa4e) covers the Collector, CSA Lab, report and installer. Public release remains **HOLD** pending live acceptance.

## Offline report

Section 06 uses the displayed highest severity for each software row. A mixed Critical and High row appears under Critical. Searching within a severity filter narrows the rows. Changing filters closes the details of excluded rows. Each confirmed CVE links to the action for its installation. Section 05 retains its independent finding filters.

Section 07 offers **Download remediation plan (.xlsx)**. The application builds the workbook from the report's remediation plan and embeds it in the HTML. One click downloads the file offline. The priority cell contains only P1, P2 or P3. The Why cell includes the priority basis.

Section 09 displays filters for the actual mappings. The report hides the section and renumbers subsequent chapters when no mappings exist. A NIS2 test uses a matching rule and control from the existing pack. ISO/IEC 27001:2022 requires a validated mapping and a source reference. This sprint introduced no new ISO mappings.

The report has 13 chapters with mappings and 12 without them. Endpoint Details contains the device evidence. Assessment Scope summarizes the assessment. Audit and Integrity retains the receipt and audit checks. Assessment Limitations is last and closed by default.

## Remediation workbook

The worksheet contains one row per action and endpoint anchor. The same action ID can appear on multiple devices. The Windows label identifies the computer to the user and includes an assessment-local suffix when names collide. A hardware identifier is unnecessary in the workbook. Multiple installations appear on corresponding lines in the software and version columns. Related IDs and vendor references follow the installation's own scope. Control actions can have blank software and version cells.

The header is frozen, all 15 columns are filterable and P1 appears first. Source text, IDs and versions use explicit text cells, including formula-like prefixes. The workbook contains no formulas or external workbook connections. The Owner column carries Customer or CSA from the plan. The user can fill in Vastutaja, Tähtaeg, Staatus and Märkused for each device.

The offline Edge download was opened and saved by LibreOffice Calc 25.2.7.2. Comparing the reopened file with the download confirmed every cell value, the filter range A1:O73, the frozen header and text wrapping. Microsoft Open XML validation reported zero issues. The desktop Excel application was unavailable on the development computer. Opening the downloaded workbook in Excel remains part of live acceptance.

## Version evidence

The report uses the same evidence checks for endpoint findings, grouped findings, software details, the remediation plan and the exported action. A specific update requires an applicable fix for the affected CVEs, with the appropriate release branch, architecture and freshness. A fix covering some CVEs stays linked to that subset. If the evidence is insufficient, the action directs the user to vendor guidance and mitigation. A shared action with mixed evidence uses guidance applicable to every target.

A regression used a fresh NVD applicability result and a stale vendor fix of 2.7.0. All views retained the confirmed CVE, the P1 KEV action and its vendor reference. The numeric recommendation disappeared. The test also covered a fresh fix, a different release branch and a mismatched architecture.

## 31 December LAB-TEST replay

The two original 5.7.1.5 submissions and their saved analysis were replayed in an isolated local copy. The packages, signed receipts and HTML digest verified. The report had 2,266 internal links with valid targets and no duplicate HTML IDs. No raw customer evidence or credentials were committed.

| Check | Source | 5.7.1.6 replay |
| --- | ---: | ---: |
| Assessed devices | 2/2 | 2/2 |
| AV-001 PASS | 2/2 | 2/2 |
| Critical and high findings | 11 and 13 | 11 and 13 |
| CVE IDs for review and related installations | 433 on 33 | 433 on 33 |
| Confirmed CVE IDs with source links | 304 | 304 |
| KEV IDs linked to P1 | 3 | 3 |
| Installations outside vendor support | 6 | 6 |
| Plan actions and P1 actions | 64 and 19 | 64 and 19 |
| Action and device pairs, including P1 | 72 and 19 | 72 and 19 |
| Software Security High filter | 18 | 7 |
| Software Security Critical filter | 11 | 11 |
| Microsoft, CIS and E-ITS mappings | 8, 6 and 1 | 8, 6 and 1 |

All 72 exported action and device pairs matched the plan. The workbook contained 19 P1, 32 P2 and 21 P3 work rows. The offline checks exercised both themes at 390 and 1440 pixels, combined search and filtering, detail transitions, empty results, chapter navigation and print. The original plan contained 27 update actions with a numeric vendor fix. The replay retained 5 such recommendations after checking the evidence. The other actions retained their CVEs, priority and applicable sources.

## Verification and delivery

All seven GitHub Actions workflows passed for the pilot source commit. The full local Windows suite and Windows CI passed 791 Python tests. All 122 Pester tests and 11 standard-user contract checks passed. Linux discovered 791 tests and skipped 78 platform-specific tests. The report workflow verified Edge with 1, 2, 10 and 100 synthetic devices. [Windows Collector](https://github.com/raivomrx/CollectorSecurityAnalyzer/actions/runs/52929152641) · [Assessment Console](https://github.com/raivomrx/CollectorSecurityAnalyzer/actions/runs/52929152645) · [Unified Report](https://github.com/raivomrx/CollectorSecurityAnalyzer/actions/runs/52929152551)

The [Windows installer ZIP](https://github.com/raivomrx/CollectorSecurityAnalyzer/actions/runs/52929152578/artifacts/18314644097) was built on 31 December 2026 at 10:12:23 Europe/Tallinn. The downloaded archive matched the GitHub artifact digest. The installer version, source commit, SHA-256 and packaged HTML, CSS and JavaScript matched the build records and source. Authenticode status is `NotSigned` for the private pilot.

SHA-256 of `CSA-Lab-Setup.exe`

```text
3126a8e3e22dd1521fce4455e50a55b88dbb70a54f30cc20c46d1fcd536b8e2d
```

The change preserves the evidence schema, collection profile, privacy controls, trust model, submission validation, CVE applicability and risk calculation. For live acceptance, run the two-device pilot, generate the report, download the workbook and open it in desktop Excel. Check the filter, frozen header, device rows and editable tracking fields.
