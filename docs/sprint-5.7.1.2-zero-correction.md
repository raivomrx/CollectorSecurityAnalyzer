# CSA 5.7.1.2 · Correction to the CVE zero result

The revised 5.7.1.2 build supersedes the [initial pilot](sprint-5.7.1.2-cve-status.md). The source commit and installer SHA-256 distinguish these builds. Public release remains **HOLD** pending coverage review and physical acceptance.

## What changed

The first build could turn two unrelated or excluded family records into a fully assessed installation. This occurred even when none of the records described the product. The corrected engine requires release-specific evidence for a zero result. This applies with and without independent discovery. The checkpoint schema changed to prevent reusing completed results from the earlier logic.

The NVD route requires an active exact CPE for the interpreted release, a current NVD catalogue entry, a matching observed Windows platform, compatible hardware constraints and a successful complete `cpeName` lookup. The comparison must leave no affected or unresolved records. The alternative route requires a fresh local index with explicit coverage of the Windows product, version, architecture and package. A family query can still establish a positive finding through an applicable version match.

The report checks the stored proof independently. It includes the release and source in the detailed zero result. A regenerated report downgrades unsupported historical zero results to partial for display, coverage and worklist purposes. The original evidence and analysis remain available. A new CVE analysis can establish current coverage using the accepted package.

## Regression results

The regression reproduced the earlier failure in the customer HTML. The corrected service and report were tested with 1, 2 and 8 exclusions for each of two reasons, `PRODUCT_MISMATCH_CONFIRMED` and `VERSION_OUTSIDE_RANGE`. All six cases were partial, stayed in the CSA worklist and had no zero label. The same analysis checks passed with independent discovery disabled. A successful exact Windows release query with no applicable CVEs produced the zero label. A provider failure, missing platform, and a legacy family result with a previously stored clean label did not. A confirmed CVE alongside an unresolved candidate retained its source link and the separate worklist entry.

## Fixed LAB-TEST comparison

The local repeat used the same first inventory from 23 December 2026, the eight original snapshot digests, the cached NVD responses and CISA catalogue `2026.12.22`. The inputs were read-only and the cache isolated. The original and corrected versions were evaluated with the same historical source cutoff. The comparison includes the customer table and technical worklist rendered in memory with the production templates.

| Measure | Initial 5.7.1.2 | Correction |
|---|---:|---:|
| Product/version groups in inventory | 110 | 110 |
| Confirmed / zero / unresolved groups | 20 / 5 / 85 | 20 / 1 / 89 |
| Fully assessed eligible installations | 14 / 112 (12.5%) | 10 / 112 (8.9%) |
| Partial / not evaluated / failed eligible installations | 28 / 67 / 3 | 32 / 67 / 3 |
| Unresolved installations including four noneligible entries | 102 | 106 |
| Unique confirmed CVEs | 185 | 185 |
| Confirmed IDs lost | 0 | 0 |
| KEV IDs with P1 actions | 3 | 3 |
| Cold elapsed / replayed NVD requests | 5.88 s / 104 | 6.30 s / 105 |
| Warm elapsed / replayed NVD requests | 4.17 s / 3 | 5.05 s / 4 |
| External requests in the fixed comparison | 0 | 0 |

The original comparison included three failed lookups absent from the frozen source. The corrected lookup also attempts to verify PuTTY's version against the catalogue. The archived response is unavailable, so that request recurs in the warm run. The updated timings include local parsing and analysis, without external network latency.

| Previous zero | Corrected decision | Evidence |
|---|---|---|
| LibreOffice 25.2.5.2 | No known vulnerabilities found | The active CPE `cpe:2.3:a:libreoffice:libreoffice:25.2.5.2:*:*:*:*:*:*:*` matched the machine installation on Windows 11 Pro x64. A complete exact-version response contained zero records. The cold run synchronized the catalogue and the warm run reused it. |
| Audacity 3.7.7 | Partial | Six version exclusions in a family query. The installed release lacked a catalogue match. |
| Dell SupportAssist 5.3.0.3997 | Partial | Two version exclusions in a family query. The installed release lacked a catalogue match. |
| Signal 8.39.3 | Partial | Six version exclusions and one product mismatch. Only the family mapping was established. |
| Wireshark 4.6.9 | Partial | 745 version exclusions and 50 product mismatches. The release was absent from the catalogue. The x64 product label and x86 registry view also require verification. |

All 185 confirmed IDs have customer report links. The 106 open installations are in the worklist. The three KEV IDs `CVE-2023-38180`, `CVE-2023-44487` and `CVE-2026-111497` remain in the P1 software plan. The 57 software actions have distinct anchors. The coverage goal remains open.

### Both retained inventories

An additional isolated run read both accepted packages using the same fixed sources. The second inventory had 17 installations, 16 eligible, one fully assessed and 59 confirmed CVEs. Six products lacked an archived provider response. The combined result was 244 unique confirmed CVEs and 11 of 128 eligible installations fully assessed. The cold and warm runs both retained all three P1 KEV links and 60 distinct software actions. These counts describe the two stored packages and use a separate denominator from the first-device comparison.

## Separate current public-source check

Three synthetic Windows registrations reproduced the target product versions with an isolated cache and the current Node.js Security WG snapshot, revision `451e6e32d136e7e3871179ba62bb38c9a28771c4`. Two public requests prepared the snapshot before timing. The cold run took 2.81 s with five NVD and 17 CVE Program requests. The warm run took 0.27 s with zero external requests. Both gave the same 66 unique confirmed CVEs and one fully assessed installation. These figures apply only to the three-product test.

- PuTTY 0.83 used the active exact CPE from the NVD catalogue. Four CVEs matched the version. [CVE-2026-4115](https://nvd.nist.gov/vuln/detail/CVE-2026-4115) · [CVE-2026-48850](https://nvd.nist.gov/vuln/detail/CVE-2026-48850) · [CVE-2026-48851](https://nvd.nist.gov/vuln/detail/CVE-2026-48851) · [CVE-2026-48852](https://nvd.nist.gov/vuln/detail/CVE-2026-48852)
- Node.js 24.15.0 retained 62 vendor-supported matches. Three additional NVD records need prerequisite or product identity evidence. [Node.js core advisory revision](https://github.com/nodejs/security-wg/tree/451e6e32d136e7e3871179ba62bb38c9a28771c4/vuln/core)
- Visual Studio Code 1.151.0 retained 14 open NVD candidates. The current CNA records included symbolic ranges, unknown platform conditions and component-specific entries. Microsoft numeric custom ranges are supported for the reviewed product identities. An unknown bound or an extension-only record cannot establish a full result. [Microsoft CNA example](https://www.cve.org/CVERecord?id=CVE-2021-26437)
- The fixed inventory contained OEM manufacturer and model evidence. The three Realtek driver registrations remain distinct. The CSA worklist calls for the device-specific identifier and the corresponding OEM driver branch. The system model alone did not establish the affected driver scope.

[NVD API documentation](https://nvd.nist.gov/developers/vulnerabilities) describes the exact CPE and family search parameters.

## Acceptance boundary

All seven GitHub Actions workflows passed for build commit `9123395049bbd09b5edc604836a559ae463db396`. The [Windows Collector run](https://github.com/raivomrx/CollectorSecurityAnalyzer/actions/runs/52313582242) passed 775 Python and 121 Pester tests. The local Windows suite passed the same counts with zero skips. The [Linux report run](https://github.com/raivomrx/CollectorSecurityAnalyzer/actions/runs/52313582284) ran 775 tests with 78 platform skips. The earlier 86-product request-budget fixture lacked an operating system. The corrected test supplies Windows 11 evidence and verifies that all 86 requests use exact CPEs.

The [corrected pilot ZIP](https://github.com/raivomrx/CollectorSecurityAnalyzer/actions/runs/52313582174/artifacts/18058136654) matched the GitHub archive digest. The executable's product and file versions are 5.7.1.2. Windows reports `NotSigned`. The verified SHA-256 of `CSA-Lab-Setup.exe` is `2cd9471c15d4ad9c82da9eeaba29fa165419375c1bf86fddfd6e659142632b3a`.

The original two-device LAB-TEST packets have pseudonyms. The project manager's physical acceptance requires fresh submissions in a new assessment, one EXE and one Quick Run, and CVE analysis of both. The controlled source checks above cover the regression and public lookup behavior. The full two-device timing comparison remains open. The change preserves the evidence schema, Collector transport and trust controls. Only code, synthetic tests and aggregate evidence are included in Git.
