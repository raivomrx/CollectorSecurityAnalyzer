# CSA 5.7.0.1 software identity and coverage

The CVE scanner keeps an evidence-backed .NET Runtime installation and a
same-version instance with an unrecognized package code separate. Inventory
order no longer determines which assessment survives. Exact duplicate
observations contribute to the raw observation count and share one assessment.
The installed software summary, CVE details, analyst worklist and report
links use the same installation identifier within each endpoint.

An installation key includes the observed source, scope, package reference,
location, date, architecture and version evidence. The report carries an
opaque key and existing privacy-filtered fields. Family and fleet-unique
product/version statistics still group canonical identities. NVD response
pages are reused by endpoint and complete query parameters, including the
page. Each installation runs its own applicability evaluation against those
records. The original CPE, version, platform, source and risk rules apply.
The Collector evidence and submission schemas are unchanged.

Checkpoint schema 2 persists completed and incomplete installations
independently. A checkpoint from an older analysis requires a fresh scan
because its merged entries cannot reliably be assigned to installations.
Existing stored reports still open. Reanalyse their submissions to apply
the new attribution.

## Frozen LAB replay

The 5.7.0 baseline was commit `c27607d4f97c98c9819cf01b7643fc8703631e24`.
Both revisions read the same private LAB evidence and read-only NVD snapshots
at 2026-11-27 13:00 UTC and 2026-12-07 08:00 UTC (supplement). The numbers
below show the before and after results for each endpoint.

| Metric | LAB-2 | LAB-3 |
|---|---:|---:|
| Raw observations / reported installations | 116 / 116 → 116 / 116 | 116 / 116 → 116 / 116 |
| Eligible / mapped / fully evaluated | 112 / 29 / 15 → 112 / 29 / 15 | 112 / 29 / 15 → 112 / 29 / 15 |
| KPI A · fully evaluated / eligible | 15 / 112 → 15 / 112 | 15 / 112 → 15 / 112 |
| KPI B · fully evaluated / independent scope | 15 / 112 → 15 / 112 | 15 / 112 → 15 / 112 |
| Distinct confirmed CVEs | 112 → 112 | 112 → 112 |
| Confirmed installation–CVE relationships | 166 → 166 | 166 → 166 |
| Missing frozen query pages | 5 → 5 | 5 → 5 |

KPI A covers eligible installations. KPI B includes unresolved candidates
and excludes four verified packaging registrations on each endpoint. Both
ratios are 13.4%. Neither endpoint gained or lost a confirmed CVE ID or
relationship. The snapshots had no legacy identity collisions. The 50%
coverage target remains open.

The synthetic regression has four observations, three installations and
two completed evaluations. One CVE applies to two installations. The
unverified installation remains unresolved, and the two verified
installations reuse a single HTTP response. The historical grouping would
have attributed the first row's result to the other two observations in the
report. The regression verifies the corrected report anchors, both coverage
ratios, the worklist gap, and independent checkpoint recovery.

A separate two-installation replay reproduced the order dependence on 5.7.0.
The verified-first scan produced one confirmed relationship and the
unverified-first scan produced zero. On 5.7.0.1, either order produced one
confirmed relationship, one completed installation and one incomplete
installation.

To reproduce the replay, follow the [frozen replay procedure](sprint-5.7.0-coverage.md#reproduce-the-comparison)
and use the current `scripts/Replay-CveCoverage.py` for both source revisions.
Schema 2 matches raw observations across revisions, records installations
skipped by historical coalescing, and counts relationship deltas separately
from unique CVE ID deltas. Replay outputs containing endpoint data stay local.

## Coverage backlog

| Priority | Family | Next evidence and acceptance criterion |
|---:|---|---|
| 1 | WebView2 Runtime | Verify Runtime identity and Evergreen versus Fixed Version evidence. Test the Runtime alongside Edge to prevent shared applicability based on the version alone. |
| 2 | Visual Studio Code | Resolve the NA CPE version with publisher or CNA affected ranges. Test Stable and Insiders separately with range boundaries. |
| 3 | OneDrive | Separate the sync client and per-machine installer registration. Validate affected builds and test that an unresolved installer cannot inherit the client's CVEs. |
| 4 | Wazuh Agent | Verify Windows agent identifiers and platform-scoped ranges. Add agent/manager negatives. |
| 5 | Python | Validate release version evidence for the interpreter and MSI component roles. Count verified packaging and separately vulnerable components according to their evidence. |
| 6 | Visual C++ | Resolve the missing provider pages and validate redistributable generations, architectures and component identities separately. |
| 7 | OEM agents and drivers | Prioritize network-facing or privileged components. Bind each advisory to exact OEM product, model, component and version evidence before adding a mapping. |

Controlled HOME/LAB live testing may proceed with the pilot candidate.
Public release remains **HOLD** pending acceptance.
