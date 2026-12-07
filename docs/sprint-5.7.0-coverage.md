# CSA 5.7.0 software vulnerability coverage

The 5.7.0 candidate improves discovery and version assessment while keeping
uncertain applicability visible. Public release remains **HOLD** pending
architecture review and new LAB/HOME acceptance. The 5.6.8.5 LAB EXE and Quick
Run observations do not constitute acceptance of 5.7.0.

## Measured result on the frozen LAB evidence

The historical 27 November reports recorded 106 normalized instances out of
116 accepted installation observations. In both historical assessments, 14 of
102 eligible instances were fully assessed, 88 were incomplete, 26 were mapped,
and 32 unique confirmed CVEs matched across 32 relationships.

The comparison ran the two engine revisions on the same captured evidence
per assessment. Both consumed the same private read-only NVD SQLite snapshot
as of 2026-11-27 13:00 UTC. Both also had access to a separate freeze of the
public Dell, Signal Desktop and Node.js family query responses as of
2026-12-07 08:00 UTC. The supplement fills new lookup paths and is not a
claim that those exact provider pages were present on 27 November. No live
endpoint evidence was sent during replay. Missing pages remain provider gaps.

Both LAB replays produced the same aggregate table:

| Metric | 5.6.8.5 replay | 5.7.0 replay |
| --- | ---: | ---: |
| Raw installed observations | 116 | 116 |
| Reportable instances | 106 | 116 |
| Eligible / noneligible instances | 102 / 4 | 112 / 4 |
| Identified by successful CPE mapping | 26 | 29 |
| Fully evaluated on each revision's scope | 14 | 15 |
| Partial / not evaluated / failed, eligible only | 20 / 67 / 1 | 22 / 59 / 16 |
| KPI A, frozen 102 eligible rows | 14 / 102 (13.7%) | 13 / 102 (12.7%) |
| KPI A, revised eligibility shown separately | 14 / 102 (13.7%) | 15 / 112 (13.4%) |
| KPI B, same 112 independent-scope candidates in both versions | 14 / 112 (12.5%) | 15 / 112 (13.4%) |
| Unique confirmed CVEs | 32 | 112 |
| Confirmed installation-version/CVE relationships | 32 | 166 |

No previously confirmed relationship was removed. Comparing the related rows
by their raw observations accommodates the corrected architecture aliases. The
new confirmed relationships were 125 across four verified .NET Core Runtime
releases, six for Node.js, and three for Dell Power Manager Service. Signal
Desktop was evaluated with the exact desktop CPE and returned no applicable
matches in the evaluated NVD response. That conclusion used seven CVE rows and
explicit version decisions. An empty query always remains incomplete.

The two newly distinct fully evaluated .NET Core Runtime instances are absent
from the old coalesced roster. Two legacy host/host-resolver rows lost the
completion that they had borrowed from a generic .NET family, and one empty
exact-version query now reports `NO_CVE_ROWS`. Dell and Signal added completed
legacy rows. The new eligible scope exposes separate runtime hosts, Visual C++
payloads, and other distinct inventory observations. Sixteen rows hit one of
five missing replay query shapes, mostly host and packaging/component families.
These are frozen-source gaps; they are not sixteen observed network outages.
The 50% objective was missed. Corrected scope and new confirmed evidence are
the delivered improvement.

The independent candidate roster retains unresolved components and unknowns.
Four verified Desktop Runtime bundle registration records are reported
separately. Their installed payloads, including hosts and runtimes, remain in
scope with their individual decisions. No CVE evaluation is inherited across
parents/components. Neither KPI is a confidence or security score.

## Reproduce the comparison

Run `scripts/Replay-CveCoverage.py` with `PYTHONPATH` set to the older source
tree and then to 5.7.0. Supply the same `--evidence`, `--cache`, `--as-of`,
`--supplement` and `--supplement-as-of` to both runs, separate `--output`
paths, and `--compare` pointing to the baseline on the second run. Keep both
outputs private when the input is private. The replay compares input hashes,
records query misses and retrieved source digests, and generates a row delta
with explicit prior/revised evaluation and added/removed confirmed IDs. The
replay uses a fixed simulated keyed mode without upstream calls or a real key.

The same-revision cold/warm runs compare a fresh and reused resolver over
identical frozen inputs. LAB-3 measured approximately 3.4 / 2.7 s for 5.6.8.5
and 2.8 / 2.6 s for 5.7.0. This measures local replay including source reads and
evaluation, with zero upstream requests. The historical 362 and 280 second
wall times included different live cache and network conditions.

Historical worklist counts are separate from the replay. LAB-3 grouped its 92
incomplete reported rows into 85 families. It recorded 67 missing mappings,
10 unsupported version schemes, six NA CPE versions, three empty CVE results,
two unsupported components, two unavailable versions, one unknown platform and
one product deadline. Of those 92 rows, 88 were eligible. Replaying a missing
Node.js page yields a missing-page provider result, while the timed live run
recorded a product deadline. The original broad Node.js keyword query in the
frozen cache had reached an offset of 54,000. The reviewed family mapping skips
that discovery walk and retains the product deadline and query limits.

## Evidence and implementation

- `software/dotnet_package_metadata.json` contains product codes, MSI/build
  versions and roles from the Microsoft x64 Windows Desktop Runtime bundles for
  6.0.9, 8.0.19, 9.0.7 and 10.0.11. The source lists the official release
  metadata URL, the verified bundle SHA-512 and extracted Burn manifest SHA-256.
  Packaging codes, exact publisher/title, installed version, architecture and
  machine scope must agree. A corroborated bundle product code can distinguish
  x64 from the x86 registry view. Generic MSI values and conflicting titles
  remain unresolved. The separate .NET Core Runtime mapping requires the
  matching CORE_RUNTIME role. The catalog does not map .NET Framework,
  ASP.NET, SDKs, Desktop Runtime or host payloads to the Core Runtime.
  [Microsoft release metadata format](https://github.com/dotnet/core/blob/main/release-notes/schemas/README.md)
  [NVD .NET CPE](https://nvd.nist.gov/products/cpe/detail/db357e39-f820-41ef-8ecb-ba940971c8e0)
- The curated Node.js, Signal Desktop and Dell mappings use exact observed
  product or publisher scope. Dell's own installer record ties the service
  package to the Dell Power Manager advisories. The CVE engine still evaluates
  version ranges and operating-system requirements on the returned records.
  [Node.js CPE](https://nvd.nist.gov/products/cpe/detail/1826731)
  [Signal Desktop CPE](https://nvd.nist.gov/products/cpe/detail/466532)
  [Dell service package](https://www.dell.com/support/home/en-us/drivers/driversdetails?driverid=YX9MN)
- A matching NVD criterion with NA or unbounded ANY can use explicit,
  identity-matched affected versions from the assigning CNA in the NVD record.
  Supported typed bounds, installed version and collected platform evidence
  remain mandatory. The same NVD configuration still enforces AND and
  environmental prerequisites. ADP data, symbolic versions and prose cannot
  fill these gaps. No prior positive is suppressed by an empty source. The
  LAB data still has unresolved NA records where the source lacks supported
  bounds. Synthetic tests cover both resolved and unresolved cases.
- NVD validates page totals, offsets and duplicate identities. A provider
  failure after a usable prefix keeps that prefix available for positive findings
  and prevents a complete result. Checkpoints retain fresh previously completed
  rows not yet revisited when a resumed scan is cancelled. Original completion
  timestamps survive. The checkpoint scope includes mapping, alias and package
  data digests. CVE risk rules, KEV priority, evidence collection and privacy
  boundaries are unchanged.
- After receipt of the expected unique endpoints, Start-only Join shows
  collection complete. The assessor's Lab directs a repeat test to a new
  assessment and fresh scope. Each previous launch remains one-use.

## Recovered audit requirements

The following summaries correspond to the original Audit 2 entries in
`audit2_41126.md`. These entries are reviewed individually.

| ID | Original finding | 5.7.0 implementation and tests | Remaining |
| --- | --- | --- | --- |
| CVE-13 | Independent-instance denominator includes components; Collector lacks component/package evidence fields | Verified Burn metadata and exact product-code graph in `software/package_identity.py`, `inventory.py`, `scope.py`. Coverage bridge and role tests in `test_sprint570_coverage.py`. | No broad inventory schema expansion. Python, VC++, Dell plugins, NVIDIA helpers and other uncertain relationships remain candidates. |
| CVE-14 | Display-name keyword queries miss products and conflate zero versus rejected candidates | Reviewed family mappings, explicit zero/rejected diagnostics in `cve/cpe_resolver.py`. Node.js, Signal Desktop and Dell verified in replay. | WebView2, Wazuh Agent versus manager, Dell plugins and driver families need authoritative component-level scope. |
| CVE-15 | .NET Desktop Runtime title and installer build values describe different version axes | Verified four x64 bundle manifests and exact code/version matching. Four-release and conflict tests. | Other architectures/releases need verified metadata. Desktop Runtime requires its own applicable advisories. |
| CVE-16 | HKCU AMD64 versus x64 splits instance identity | Canonical architecture aliases with raw observed value and source preserved. Reconciliation and x86/x64 scope tests. | A registry view alone does not certify binary architecture. |
| CVE-17 | Relevance marks VirtualCloneDrive via substring and misses runtimes/security utilities | Word-bounded worklist rules and explicit Node.js, Python, PuTTY, Nessus and Wazuh patterns, covered by the bridge test. | Relevance is a worklist sorting aid. |

Next live acceptance uses separate authorized LAB EXE and Quick Run
assessments, then HOME where available. Confirm report counts, a live
cancellation/retry, and the finished Join state. Public release remains on
HOLD and Privacy & Final Hardening remains a separate sprint.
