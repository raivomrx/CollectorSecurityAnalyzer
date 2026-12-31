# CSA 5.7.2 · Passive NTLM audit and remediation workbook

The private pilot builds on 5.7.1.6. The [tested source commit](https://github.com/raivomrx/CollectorSecurityAnalyzer/commit/6304673d15ae58384a5ff71997493e47dee85ed8) is `6304673d15ae58384a5ff71997493e47dee85ed8` on `main`.

## Remediation plan

Section 07 and the offline workbook use the same action text. The four software cases start with UPDATE for an applicable vendor-listed fix, CHECK vendor guidance and UPDATE when the fix needs confirmation, REPLACE or UPGRADE for unsupported releases, and CHECK CVE applicability for a review. The control actions also start with a verb. The copy action carries the same instruction.

The old workbook expanded every action into one row per device. The new workbook groups devices sharing a finding and an applicable fix. Different fixes have separate rows. The first four columns are Prioriteet, Leid, Mõjutatud arvutid and Parandustegevus. The client can edit Vastutaja, Tähtaeg, Staatus and Märkused. The customer workbook omits the internal action ID and owner.

The report retains installation anchors, device anchors and their associated CVE IDs. Summary-only CVEs use the device anchor directly. The workbook labels differing versions, advisory links and IDs with the corresponding device name, including the existing duplicate-name suffix. Shared controls retain their title and ID. Synthetic tests covered both summary-only devices, mixed installation and summary evidence, a common fix, different fixes, a missing fix and a shared control.

## Passive NTLM audit

Both transports use the existing standard-user profile and protocol module. The local read covers the previous seven days in UTC. The worker asks for up to 1,001 matching events in reverse chronological order and counts at most 1,000. The extra event detects truncation. The query has a three-second wait limit, with process startup and cleanup outside that limit. At timeout the worker is removed, partial counts are discarded and the report shows TIMEOUT with limited visibility.

The collector reads only event ID, version and timestamp for filtering. It returns window boundaries, status, counts by event ID and the number of unrecognized versions. It excludes event payloads, free text, account and server identities, addresses and authentication secrets. The collector leaves policies and logging unchanged and generates no authentication traffic.

| Traffic | Audit, version 0 | Blocked, version 0 |
| --- | ---: | ---: |
| Outgoing | 8001 | 4001 |
| Incoming | 8002 | 4002 |
| Domain | 8003 | 4003 |

These mappings were checked against the installed Microsoft-Windows-NTLM provider. A recorded audit event and a blocked attempt remain separate from the observed policy. Lab and the offline report show the local outbound restriction, incoming audit level, LAN Manager authentication level and source. Domain or MDM enforcement requires separate evidence. [Microsoft incoming audit policy](https://learn.microsoft.com/en-us/windows/security/threat-protection/security-policy-settings/network-security-restrict-ntlm-audit-incoming-ntlm-traffic) · [Microsoft outgoing NTLM policy](https://learn.microsoft.com/en-us/previous-versions/windows/security/threat-protection/security-policy-settings/network-security-restrict-ntlm-outgoing-ntlm-traffic-to-remote-servers)

An empty readable window supports a no-matching-events message only when auditing is evidenced for the indicated traffic. Unknown or disabled audit settings show limited visibility. A missing or disabled channel, denied access, query failure, time limit, event cap and unsupported versions have distinct messages. Older assessments show that the summary was unavailable. The observed window depends on local retention and policy coverage.

The first local submission exposed a schema mismatch when the privacy pass replaced an empty diagnostic with its fixed redaction marker. Validation now accepts that exact marker and rejects arbitrary diagnostic content, unexpected metadata, invalid IDs, inconsistent counts and invalid windows. The regression covers both the marker and an attempted free-text value.

## 31 December LAB-TEST-2 replay

Both original 5.7.1.6 submissions came from Quick Run under standard privileges. The isolated replay reused accepted evidence and saved analysis. Both packages and signed receipts verified. Both endpoints correctly showed missing NTLM log summaries.

| Check | 5.7.1.6 | 5.7.2 |
| --- | ---: | ---: |
| Accepted, assessed, analysis errors | 2, 2, 0 | 2, 2, 0 |
| AV-001 PASS, AV follow-up actions | 2, 0 | 2, 0 |
| Critical and high findings | 11, 13 | 11, 13 |
| CVE IDs and related installations | 433, 33 | 433, 33 |
| Confirmed CVE IDs | 304 | 304 |
| KEV IDs with applicable P1 actions | 3 | 3 |
| Unsupported installations | 6 | 6 |
| Plan actions and P1 actions | 64, 19 | 64, 19 |
| Action and device pairs | 72 | 72 |
| Workbook rows and columns | 72, 15 | 64, 12 |
| Verified installation guidance entries | 28 | 28 |

All 72 pairs were compared with the HTML plan, including priorities, device labels, CVEs, versions, references and verification steps. The report retained 13 sections, the Critical 11 and High 7 software filters and the Microsoft 8, CIS 6 and E-ITS 1 framework filters. The HTML digest matched its manifest. All 2,266 internal links resolved, with zero duplicate IDs.

Edge passed light and dark views at 390 and 1,440 pixels and print checks. The downloaded workbook matched the embedded bytes. Microsoft Open XML validation reported zero issues. LibreOffice Calc reopened and saved the file with identical cell values, filter A1:L65 and frozen header A2. A separate OpenPyXL edit persisted the status Tehtud after saving and reopening. Desktop Excel was unavailable on the development computer.

## Local Windows pilot and timing

A single standard-user Windows host ran the real Start Collector, Join, EXE and PowerShell Quick Run paths against an isolated local Lab. Both submissions were accepted with the same profile and protocol settings, verified receipts and an NTLM section in the report. The local channel was readable with zero matching events. Synthetic tests covered nonzero counts, stale and unknown-version events, disabled or unknown audit, missing and inaccessible channels, the event cap and timeout.

Elapsed time from Join through accepted submission was 40.06 seconds for EXE and 41.14 seconds for Quick Run. These are individual runs on one host. The protocol module was also timed on the same host and policy inputs with the original 8bdecfc module and the 5.7.2 module. The first calls took 668 and 576 ms respectively. Three subsequent calls took 98, 90 and 89 ms before the change and 617, 419 and 386 ms after it. Warm medians were 90 and 419 ms, a 329 ms increase including the log worker. These measurements describe this host and log only.

## Regression and delivery checks

All seven GitHub Actions workflows passed for the source commit. Windows CI passed 794 Python tests, 127 Pester tests and 11 standard-user contract checks. Linux discovered 794 tests, passed 716 and skipped 78 platform-specific tests. The report workflow also checked Edge with 1, 2, 10 and 100 synthetic endpoints. The installed Lab smoke test verified startup and Join. The elevated runner exercised the required refusal for all three launch modes. [Windows Collector](https://github.com/raivomrx/CollectorSecurityAnalyzer/actions/runs/52944087814) · [Assessment Console](https://github.com/raivomrx/CollectorSecurityAnalyzer/actions/runs/52944087913) · [Unified Report](https://github.com/raivomrx/CollectorSecurityAnalyzer/actions/runs/52944087871) · [Lab build](https://github.com/raivomrx/CollectorSecurityAnalyzer/actions/runs/52944087862)

The local Windows run passed all 50 targeted Python tests and 127 Pester tests. The first full run completed 793 tests successfully. One HTTPS test received HTTP 201 and then encountered a Windows sharing violation during temporary session-file cleanup. The individual retry passed. The full rerun passed all 794 tests in 557.842 seconds with no skips or Python warnings.

## Pilot installer

The [Windows installer ZIP](https://github.com/raivomrx/CollectorSecurityAnalyzer/actions/runs/52944087862/artifacts/18321601344) was built on 31 December 2026 at 12:01:16 Europe/Tallinn. The downloaded ZIP and the packaged application matched their GitHub artifact digests. The installer version, SHA-256, source commit, NTLM collector module, evidence manifest and packaged templates matched the build records and tested source.

The SHA-256 of `CSA-Lab-Setup.exe` is `98411f83e546dff2fae581b4402c61b31f134cf14051e863da94807000451f2f`. Authenticode status is `NotSigned`. The build is for the authorized private Lab pilot.

The evidence schema version, collection profile, privacy enforcement, session and trust checks, CVE applicability and risk calculation remain compatible. The two new protocol settings are optional for earlier evidence. No customer datasets, credentials or session material were committed.

Public release remains **HOLD**. Live acceptance still requires opening the workbook in desktop Excel and running the 5.7.2 pilot on both physical devices, including EXE. Publisher signing and the public EXE and Quick Run origin decision belong to release preparation.
