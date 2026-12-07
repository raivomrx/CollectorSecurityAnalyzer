# CSA 5.7.0.2 validation and source maintenance

The [source and applicability decision](ADR-5702-multi-source-discovery.md)
defines the three product discovery paths, CVE-ID enrichment and the review
threshold. The actual CVE List record CVE-2026-81381 produces an affected
result for the supported VS Code 1.120.0 Windows fixture with no CPE available.
The same test runs the real Node.js vendor data against a Windows Node.js
fixture. [CVE-2026-81381](https://www.cve.org/CVERecord?id=CVE-2026-81381)

## Frozen LAB replay

The same LAB-2 and LAB-3 installation rosters were used against 5.7.0.1
(`a0fffe19c71d455f64a8c23d8555cfb3d7f978aa`) and 5.7.0.2. The NVD-only
comparison uses the 2026-11-27 13:00 UTC NVD snapshot and the 2026-12-07 08:00
UTC supplement in both versions. All figures below are per endpoint and
matched between LAB-2 and LAB-3.

| Metric | 5.7.0.1 NVD | 5.7.0.2 NVD | 5.7.0.2 with both independent snapshots |
|---|---:|---:|---:|
| Raw observations / installations | 116 / 116 | 116 / 116 | 116 / 116 |
| Eligible / CPE-mapped | 112 / 29 | 112 / 29 | 112 / 29 |
| Strict eligible coverage (KPI A) | 15 / 112 | 15 / 112 | 14 / 112 |
| Strict independent scope coverage (KPI B) | 15 / 112 | 15 / 112 | 14 / 112 |
| Confirmed distinct CVEs / installation–CVE relationships | 112 / 166 | 112 / 166 | 163 / 217 |
| Eligible installations with a completed product lookup | 29 / 112 | 29 / 112 | 30 / 112 |
| Missing frozen NVD query pages | 5 | 5 | 5 |

The independent stage uses public snapshots captured on 2026-12-07 at
12:01 UTC and evaluates them as of 12:15 UTC. The stage added 51 confirmed
CVEs and 51 confirmed relationships per endpoint. All 112 prior confirmed
IDs and 166 prior confirmed relationships are preserved. The customer count
is 197 distinct CVEs for review per endpoint. The newer snapshots cover a
different publication interval from the archived NVD data, so these deltas
describe the frozen comparison.

Source detail per endpoint:

| Product lookup source | Completed lookups | Source records read | Additional distinct review CVEs / relationships¹ | Newly searchable installations |
|---|---:|---:|---:|---:|
| Frozen NVD | 29, including 4 empty | 10,341 | Baseline | Baseline |
| CVE List V5 assigning CNA | 5 | 223 | 45 / 45 | 1 |
| Node.js Security WG | 1 | 220 | 40 / 40 | 0 |

¹ Affected or review-required matches supported by that source without a
prior NVD action on the same installation. Provider columns describe source
contributions and can overlap. The customer count deduplicates canonical IDs.

The combined replay has 31/112 identified eligible installations, 30/112 with a
completed product lookup, and 9,572/9,705 resolved product-scoped
installation–CVE candidates. Of the eligible installations, 26 had a complete
nonempty lookup, four completed empty, 16 had failed lookups, and 66 had no
attempted product lookup. A completed empty lookup counts for lookup coverage.
It supplies no conclusive vulnerability assessment by itself.

Strict completion drops from 13.4% to 12.5% because the CPython installation
has additional assigning-CNA records with unresolved module conditions. The
new path keeps those as review actions. A POSSIBLY_AFFECTED relationship
counts as unresolved even if every record parsed successfully. The 50%
strict coverage target remains open.

Across the two local runs, NVD-only 5.7.0.2 replay took about 3.2–3.5 seconds
cold and 2.7–2.9 seconds warm. The combined replay took about 3.3–3.4 seconds
cold and 3.9–4.2 seconds warm, including the independent source queries and
local applicability evaluation. The runs made zero upstream requests.

## Reproduce and refresh

Use the current `scripts/Replay-CveCoverage.py` against each source tree
on `PYTHONPATH` as described in the [5.7.0 procedure](sprint-5.7.0-coverage.md#reproduce-the-comparison).
Use matching evidence, cache, `--as-of`, supplement and supplement time.
First compare the two NVD-only runs with `--compare`. Then run 5.7.0.2
again with `--discovery-dir software/vulnerability_sources --discovery-as-of
2026-12-07T12:15:00+00:00` and compare against its NVD-only output.
The private replay reports source dates, candidate and relationship counts,
missing query pages, timings and row-level differences.

| Index | Upstream revision | Public archive size / SHA-256 | Packaged index size / SHA-256 |
|---|---|---|---|
| CVE List V5 | [88ec873b](https://github.com/CVEProject/cvelistV5/tree/88ec873b717956ff1205322c1d84f400518cbcd2) | 224,242,488 B · `adbd54cd97f8f04f6d710d5e144343b3b1152501a98a1b89e75b28efd095bd60` | 60,468 B · `c6dd15b81c81a60a383943d762894a8b38a4495b292767083f742f67c273c31b` |
| Node.js Core | [68282783](https://github.com/nodejs/security-wg/tree/68282783c9fc1dca6daae088b638cde688129923) | 915,429 B · `b02e4d8658f1377cf30d1de54bcce96506e9c70457401633ed1805fdbc313865` | 4,469 B · `84a81f7fe9f3e9e482802858d56091ea992bfbec22e58119c5bdb3036fc90c85` |

The data projection processed 439,993 CVE files and 219 Node.js Core
advisories. It retains structured applicability facts, references and
provenance. CVE is a trademark of The MITRE Corporation. The Node.js license
is packaged alongside the index. [CVE Terms of Use](https://www.cve.org/Legal/TermsOfUse)

Refresh by obtaining an official pinned archive over HTTPS, recording its
SHA-256 and running `scripts/Build-DiscoverySnapshot.py` from the repository
root with that root on `PYTHONPATH`. Supply `--provider CVE_LIST_CNA` or
`NODEJS_VENDOR` with `--archive`, `--sha256`, `--revision`, `--as-of` and
`--output`. The builder verifies the archive digest, reads only advisory
data entries and atomically writes a validated index. Use a fresh CVE List
baseline for full refresh or apply official covered deltas in order with
`--base`; fill gaps with a fresh baseline. Rebuild the smaller Node.js Core
index from the pinned archive. The optional
`CSA_DISCOVERY_SNAPSHOT_DIRECTORY` points Lab to assessor-managed indexes.
Run a fresh analysis once an index is exchanged.

## Remaining gaps

1. WebView2 Runtime has no exact affected entry in the bundled CNA projection.
   Verify the runtime product and channel against Microsoft advisory scope.
2. OneDrive has completed lookups, but some legacy records use release
   publication markers with no comparable build. Validate build or fix data
   independently and retain the installer as a different role.
3. VS Code Stable has a scoped lookup. Insiders needs independent scope and a
   supported version range before a finding can be assigned.
4. Wazuh Agent requires exact Windows package provenance for shared-repository
   advisories. Keep the manager separate.
5. CPython needs module and platform evidence. Interpret separate MSI build
   registrations with package-specific rules.
6. Visual C++ and OEM agents/drivers require release-generation, architecture,
   model or advisory mapping. Validate the missing frozen NVD pages separately.

MSRC product data, OSV, GitHub Advisory Database, ENISA EUVD and additional
vendor discovery remain backlog. CVEDetails requires an authorized access
plan and terms review. CSA 5.7.1 Privacy & Final Hardening remains a separate
milestone. Public release remains **HOLD** pending trust, privacy and actual
HOME/LAB acceptance.
