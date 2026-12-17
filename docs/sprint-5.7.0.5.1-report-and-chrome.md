# CSA 5.7.0.5.1 report and Chrome follow-up

Public release is **HOLD** pending the project-manager live acceptance and Architect review. Use the Windows pilot installer and provenance linked in the [repository README](../README.md).

## FIX-06 and FIX-07 report layout

The original Section 06 table had eight columns, but the fixed-layout CSS assigned 100% of the width to its first six. In Edge the last two columns were 0 px and text wrapping inflated the minimum collapsed row to 517 px. The separately hidden CVE detail rows measured 0 px before and after the change.

The table now budgets width for all eight columns. Desktop rows have a 42 px minimum and can wrap when needed. A software row with multiple recommended actions uses an expandable action list with links to each existing plan entry. Section 07 uses native keyboard-operable disclosures for `View 2625 related identifiers` and other identifier lists, with a compact text treatment and visible focus. Normal text and cell text use weight 400, table headers 500, section headings 600 and executive metric values 700.

Edge measured the archived two-endpoint report and a re-render of its preserved findings. Both views contained 127 software rows and 3,308 unique CVEs. The archived and re-rendered HTML integrity digests passed. For the isolated layout comparison, the existing CVE decisions stayed in the report model.

| Desktop viewport | Original median / maximum | Candidate median / maximum | Candidate rows over 50 px |
| --- | ---: | ---: | ---: |
| 1280 px | 542 / 3269 px | 46 / 81 px | 9 / 127 |
| 1440 px | 542 / 3269 px | 46 / 64 px | 4 / 127 |
| 1920 px | 542 / 3269 px | 42 / 50 px | 0 / 127 |

The 390 px check preserved the card layout. Opening a CVE detail row kept the other software row heights unchanged. The Edge regression also verifies keyboard sorting with paired details, CVE search, filtering, remediation cross-references, identifier disclosure, font weights and print expansion. CI uses a synthetic report. The live archive, accepted evidence and cache copies stay in local assessor storage.

## FIX-08 Chrome applicability and update verification

Google shipped Chrome 149.0.7827.196/197 for Windows and Mac on 23 June 2026. Its December advisory and CNA description identify CVE-2026-141700 as Linux Toolkit Theming, with an exclusive upper version bound of 158.0.8127.107. The frozen NVD entry had the same bound on a platform-wildcard Chrome CPE. CSA combines its NVD version evaluation with the explicit Google CNA platform clause or the reviewed Linux Toolkit Theming component label. This requires an exact installed Google Chrome identity, the Google assigning source and an official Chrome release reference. Unrecognized component names remain governed by the existing NVD rules. Missing required OS evidence remains unresolved. [Google June release](https://chromereleases.googleblog.com/2026/06/stable-channel-update-for-desktop_0482630350.html), [Google December advisory](https://chromereleases.googleblog.com/2026/12/stable-channel-update-for-desktop.html), [CVE Program record](https://raw.githubusercontent.com/CVEProject/cvelistV5/main/cves/2026/141xxx/CVE-2026-141700.json), [NVD record](https://nvd.nist.gov/vuln/detail/CVE-2026-141700).

The Windows Chrome registration was replayed against the same 8,236 frozen candidate records for each version, with zero missing provider pages and matching page digests. The replay substituted only the browser version on a copy. The archived endpoint evidence and its report were preserved. Google lists 159.0.8154.107/.108 as the 15 December desktop stable update for Windows and Mac. [Google December stable update](https://chromereleases.googleblog.com/2026/12/stable-channel-update-for-desktop_0515809033.html?hl=en).

| Windows Chrome replay | Affected | Possibly affected | Not affected | Not evaluated |
| --- | ---: | ---: | ---: | ---: |
| 149.0.7827.197 with 5.7.0.5 | 2,625 | 149 | 5,449 | 13 |
| 149.0.7827.197 with 5.7.0.5.1 | 2,617 | 65 | 5,541 | 13 |
| 159.0.8154.108 with 5.7.0.5.1 | 0 | 0 | 8,223 | 13 |

The 92 changed decisions at the original version have the reason `PLATFORM_MISMATCH_CONFIRMED`. The Linux component regression also covers Linux just below and exactly at the fixed version, unresolved OS evidence and unrelated or untrusted descriptions. The update replay retains the 13 unevaluated records and a `PARTIAL` verdict. It establishes outcomes for the frozen input set. A fresh live scan may contain additional vendor records.

### Prepared live before-and-after assessment

1. Keep the archived report, accepted evidence and frozen provider cache. Start a private CSA assessment using this build and collect the Windows endpoint before updating Chrome, when the old registration still exists. Save the browser product, actual installed version, channel, OS, accepted receipt, evaluation status and software references.
2. Update the same browser installation through Google's normal managed or Stable update path. Relaunch the browser and verify the installed version on the same endpoint. Collect and analyze a fresh submission with the same profile. Preserve its receipt and report. If the old version is already gone, use the captured original for replay and collect the new version without downgrading the endpoint.
3. Compare affected and possibly affected Chrome IDs and their reason codes. Reconcile any provider data drift separately. Verify that CVE-2026-141700 is excluded by Windows scope at the old version, that fixed CVEs leave the applicable list, and that unresolved results retain their limitations. Confirm the software table, plan links and printable evidence on HOME and LAB.

CVEDetails remains an optional assessor-managed export adapter. The live account and licensed data access are pending. CSA's bundled sources and test cases run without those credentials. [Provider and optional adapter details](sprint-5.7.0.5-provider-expansion.md).

The logical CSA version is `5.7.0.5.1`. Windows numeric PE and .NET assembly version fields use `5.7.0.501` to represent the five-part release in four fields. The installer display, analysis and Collector package use the logical release value. The evidence schema, Collector profile and approval flow retain their existing contracts.
