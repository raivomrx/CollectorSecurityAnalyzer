# CSA 5.7.0.3 executive summary

The BitLocker card shows how many assessed endpoints report protection ON.
The label preserves the distinction between an indication and verification.
Endpoint evidence, provider conflicts and limitations remain in the report.
The four CVE coverage cards were removed from the executive view. The CVE
section still contains scope, lookup and confidence limitations and both
coverage ratios. The existing NVD, CNA and vendor CVE discovery paths and
Collector delivery behavior remain in use.

## Lifecycle coverage

The report counts assessed software installations once per endpoint.
It hides the support card when no installation has an evidence-backed support
decision. A displayed zero means no unsupported installations were found
within the shown assessed scope. Verified packaging registrations are outside
that scope. Each identified unsupported installation is covered by a
replacement, upgrade or retirement action in the remediation plan.

The offline snapshot adds the Node.js project release schedule and Microsoft
.NET release metadata. The existing pack still provides other reviewed
policies, including Adobe's release channels. Node.js and .NET records require
an exact publisher and a supported installed-version interpretation. .NET
Framework and runtime registration roles have different lifecycle evidence.
An unresolved MSI version cannot establish a lifecycle result.

The endoflife.date v1 data was evaluated against the vendor dates. On the
15 December 2026 snapshot, it corroborated 22 of 26 Node.js tracks and 7 of
14 .NET tracks. Node.js 11 had a date discrepancy. CSA retains the vendor's
1 June 2019 date and records the alternative 30 June date in the rationale.
Missing supplemental dates leave the authoritative assessment usable. The
live report uses a bounded-age snapshot and makes no lifecycle network
requests. [Node.js release schedule](https://github.com/nodejs/Release#release-schedule)
· [.NET support policy](https://dotnet.microsoft.com/platform/support/policy/dotnet-core)
· [endoflife.date API](https://endoflife.date/docs/api/v1/)

Run `python scripts/Refresh-LifecycleSnapshot.py` from the repository root
to refresh the versioned snapshot. It compares fixed public product feeds,
records their SHA-256 digests and replaces the local snapshot only after
successful processing. Regenerate the assessment analysis and report to use
the updated snapshot. Existing stored reports continue to open.

## CVE remediation

The report counts distinct CVE identifiers across affected and
review-required installations. Confirmed findings sharing the same software
families and vendor-documented fixes are grouped into one update action.
Different fix paths and applicability reviews remain separate. The plan
retains each action's CVE identifiers and affected endpoints, links to the
installation evidence, and keeps confirmed affected KEV actions at P1.
Unattributed legacy CVE summaries receive an analysis-review action.
Vulnerability applicability, risk logic and evidence schemas are unchanged.

## Validation

Report regressions check the dynamic BitLocker counts, hidden unassessed
lifecycle card, assessed zero, unique CVE count and per-installation remediation
for review and update. Synthetic reports for 1, 2, 10 and 100 endpoints were
opened in Edge at 390, 540 and 1440 pixels. All summary cards fit their container.
The Windows packaging workflow checks the packaged Join page, the EXE download,
Quick Run copying and elevated-process refusal for EXE, PowerShell and CMD.

Public release remains **HOLD** pending Architect review and product-owner
HOME/LAB acceptance.
