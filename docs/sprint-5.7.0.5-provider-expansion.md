# CSA 5.7.0.5 provider expansion and report consolidation

Public release is **HOLD** pending Architect review and project-manager acceptance on HOME and LAB. Use the dated Windows pilot installer and provenance linked in the [repository README](../README.md).

## Provider scope and provenance

The seven prior integrations remain in use. NVD, CVE List CNA, Node.js security releases, MSRC, OSV and GitHub Advisory Database supply discovery or applicability data. CISA KEV supplies exploitation evidence. CSA reconciles products and CVE IDs after lookup and retains source relationships, ranges, publication and update times, snapshot timestamps, digests and advisory links. An independently authoritative result can establish applicability for an exact local identity when NVD is unavailable or has no CPE match. Stale data and unverified prerequisites retain review status.

| Source | Shipped data and decision boundary | Independent replay fixture |
| --- | --- | --- |
| ENISA EUVD | 224 projected records from five fixed public catalog queries. Scope covers Node.js, Dell Command Update and Dell Pair, NVIDIA App, and GeForce Experience. EUVD supplies product and affected-version records. Node.js platform, module and configuration prerequisites may require verification. | Dell Pair 1.1.0, CVE-2023-44281 |
| Dell Security Advisories | 26 records from Dell PSIRT's published machine-readable CVE List V5 CNA records that link to a DSA. The importer validates Dell's CNA identity and DSA reference. Separate registration mappings preserve classic, Universal and other product identities. The subscription-based Dell Open Vulnerability API documents a different catalog of supported enterprise product lines. | Dell Command \| Update 4.4.0, CVE-2022-24426 |
| NVIDIA Security Bulletins | 149 records from NVIDIA PSIRT's official CSAF and CVE JSON. Windows App and GeForce Experience fixtures use exact application versions. Driver records retain branch, edition and affected/fixed builds. An uninstall entry alone leaves GPU edition and branch unresolved, so these rows require verification. | NVIDIA App 11.0.1.0, CVE-2025-23253 |
| CVEDetails | Optional adapter for a licensed, NVD 2.0-compatible JSON export with structured configurations. A check of the public API documentation returned HTTP 403, and no entitled credentials or export were available. Synthetic tests validate bounded matching and compound prerequisites. Live API and commercial entitlement remain unverified. | Local deterministic export fixture |

Official sources for ENISA, Dell and NVIDIA. [EUVD machine-readable search](https://euvdservices.enisa.europa.eu/api/search), [Dell Open Vulnerability API](https://developer.dell.com/apis/2f1c0783-f764-474f-8247-0f3b832007d0/versions/1.0.0/docs/Introduction-to-the-Open-Vuln-Api.md), [Dell's pinned CVE List dataset](https://github.com/CVEProject/cvelistV5/tree/9071207743ea6c2948d3fbecc8ff9fe21e53572a), [NVIDIA's pinned PSIRT dataset](https://github.com/NVIDIA/product-security/tree/dcd65738be248a6c670492e48fe7921f3e869883), [CVEDetails API access](https://www.cvedetails.com/documentation/apis).

`scripts/Refresh-AdvisorySnapshots.py` projects public source data into bounded local indexes. It records upstream revisions and digests, verifies the pinned archive digest before reading vendor archives and supports replay with frozen public responses. Source refresh uses a fixed public catalog and has no access to endpoint inventories. Assessment-time advisory lookups read local files. Missing, invalid, stale, truncated and out-of-scope sources remain distinguishable in the trace.

For a licensed local CVEDetails trial, use `--provider CVEDETAILS --authorized-export --archive <export> --sha256 <digest> --output <assessor-directory> --cache <cache-directory>` only when the provider has authorized the supplied format and local processing. Point the Lab process at that directory with `CSA_CVEDETAILS_SNAPSHOT_DIR`. Keep the licensed export and its index in assessor-managed storage. No CVEDetails dataset is distributed with the candidate.

## Report and remediation

- **Security Findings** covers configuration and security controls. **Software Security** contains the complete software inventory and consolidated vulnerability evidence. **Remediation Plan** carries distinct update, migration and verification actions with links to the software or control evidence.
- The software overview shows installed releases, installation and affected-endpoint counts, known exploitation, severity, lifecycle, evaluation gaps and linked actions. Version-specific rows expand to show installations, advisories and applicability evidence. Report search, software filters, sorting, endpoint comparison, offline navigation and printing remain available. Body text is weight 400, table headings, subheadings and status indicators are 600, and primary headings and metric values are 700.
- The priority policy assigns P1 to KEV and Critical, P2 to High and at least P2 to unsupported software, and P3 to Medium or Low. Review actions retain priority based on potential severity and KEV. A grouped action inherits the highest justified priority. The executive shortlist shows five actions from the ranked full plan.
- The local password policy card counts affected endpoints once. It links to each endpoint's evidence-backed password posture and selected minimum-length baseline. Effective domain policy and unresolved evidence stay separate from the local result. The Collector does not test actual passwords.
- SDK, .NET Runtime, Windows Desktop Runtime, ASP.NET Core Runtime and exact runtime packages use separate identities. Microsoft CVRF product scope and CVE-listed release metadata establish translations from SDK builds to corresponding Windows component patches. An unresolved link retains the advisory and a verification action. Verified compatible patch actions can share a target within a component, architecture and release line. Unsupported releases retain dependency-aware migration actions. Access to a newer major version alone cannot establish that an older application's dependency is remediated. [Microsoft .NET release metadata schema](https://github.com/dotnet/core/blob/main/release-notes/schemas/README.md).

## Frozen LAB replay

The authoritatively supplied 16 December LAB report archive passed the archived HTML integrity check. Both replays used the same locally frozen accepted evidence and NVD responses, the original three known-exploited IDs, and a common index evaluation time. One NVD page was unavailable in both replays. The 5.7.0.4 replay reproduced the archived finding and relationship counts. These wall-clock times are offline scan measurements and exclude the original live run's network latency.

| Metric | 5.7.0.4 baseline | 5.7.0.5 candidate |
| --- | ---: | ---: |
| Inventory / CVE-eligible installations | 116 / 112 | 116 / 112 |
| Complete CVE evaluations | 13 / 112 | 19 / 112 |
| Candidate relationships evaluated | 10,788 | 10,872 |
| Distinct CVEs for review and present in the plan | 279 | 365 |
| Confirmed installation–CVE relationships | 522 | 575 |
| Installation–CVE relationships requiring review | 106 | 139 |
| All reported installation–CVE relationships | 628 | 714 |
| CISA KEV IDs from the frozen assessment | 3 | 3 |
| Remediation actions | 89 | 54 |
| Actions by priority P1 / P2 / P3 | 8 / 6 / 75 | 17 / 29 / 8 |
| Unsupported / lifecycle-assessed installations | 6 / 9 | 6 / 9 |
| Self-contained re-rendered report, bytes | 6,165,727 | 5,227,132 |
| First / repeat offline scan, seconds | 3.938 / 3.749 | 3.276 / 3.065 |

The candidate retains all 628 previous relationships. MSRC establishes 51 of the previous review relationships as affected. ENISA adds evidence for two newly confirmed relationships and 16 review relationships. NVIDIA adds 68 driver relationships for verification. A separate set of unsupported ENISA version expressions was narrowed by recognizing explicit inclusive and release-major bounds before the final comparison. Evidence reports carry remaining unknown bounds or prerequisites as review. Raw endpoint evidence, logs, caches and replay reports were kept locally.

The corrected Windows release metadata links SDK 8.0.427, 9.0.320 and 10.0.403 to Runtime 8.0.33, 9.0.22 and 10.0.14 for the applicable advisories. The corrected report keeps the latest verified compatible patch or a dependency-aware action where support has ended. The password card independently reproduced **1 / 1**, with a configured local minimum of 0 against the 15-character assessment baseline.

## Acceptance and next sprint

1. Use the exact CI candidate, verify `CSA-Lab-Setup.exe` against `SHA256SUMS.txt` and match `BUILD-INFO.md` to the source commit. Follow the established private pilot trust path and Windows policy.
2. Create a fresh assessment covering HOME and LAB. Confirm standard-user EXE submission and PowerShell and CMD Quick Run using separate permitted launches. Compare profile, receipts, evidence acceptance and per-endpoint analysis. Confirm the Join portal and offline recovery under the existing trust controls.
3. Generate and open the unified report. Check that the local password card links to the evidence, every reported CVE has a plan action, supported Runtime patches use the correct release line, and grouped migrations retain dependency checks. Check filters, details, cross-references and printed output. Compare coverage and review counts with the frozen baseline and record any unavailable sources.
4. Record the Architect decision and both live results before changing the public release state.

5.7.0.6 covers automatic intelligence refresh, historical MSRC, expansion of OSV and GitHub Advisory package ecosystems, product mappings, performance, lifecycle coverage and coverage optimization. AUDIT 3 is the independent Claude audit. 5.7.1 covers audit corrections, privacy and final hardening. AUDIT 4 assesses release readiness. Credential Exposure Assessment remains a separate backlog item with its own scope. The standard Collector remains passive.
