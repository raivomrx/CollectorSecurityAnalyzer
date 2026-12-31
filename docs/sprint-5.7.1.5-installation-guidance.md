# CSA 5.7.1.5 · Installation-specific update guidance

The [correction](https://github.com/raivomrx/CollectorSecurityAnalyzer/commit/4db8e29f0f69d02c23e5181292aa10448906501e) keeps the 5.7.1.5 pilot version. The build timestamp and source commit identify this corrected installer. Public release remains **HOLD** pending physical two-device acceptance with EXE and Quick Run.

## Customer report

A shared software finding previously combined the fixed versions from every device into one recommendation. Each device could therefore receive a version documented only for another device.

Endpoint Details and the expanded Security Findings card now use the same guidance for each installation. The report uses the stable device ID and installation anchor to associate its confirmed CVEs, vendor advisories and remediation actions. Each observation in the shared card identifies the affected computer. The report recommends a specific update when a common fix is supported by the installation's evidence. Otherwise it directs the customer to vendor guidance and the linked actions. Existing Node.js ranges and validated Windows .NET runtime patches are evaluated within each installation.

The regression uses two computers with the same Windows name and the same installed version, 2.4.2. The first has a critical CVE with a fix in 2.5.0. The second has a different high-severity CVE with a fix in 2.7.0. Each view shows the corresponding release, advisory and action. The second case removes the second computer's fix evidence. Its recommendation then points to its own vendor guidance and action without borrowing 2.5.0. Additional checks cover a shared fix for multiple CVEs, incompatible branches, unsupported architectures, stale evidence and missing fix data.

## 30 December acceptance

The one-device physical test reported active Defender, current security intelligence, AV-001 PASS and zero antivirus follow-ups. The two-device reference used older accepted evidence. I regenerated both reports in isolated local copies using the saved analysis. Each assessment retained its own original results.

| Check | One-device LAB | Two-device LAB-TEST |
| --- | ---: | ---: |
| Assessed computers | 1/1 | 2/2 |
| Critical and high findings | 10 and 10 | 11 and 13 |
| CVE IDs for review and related installations | 374 on 30 | 433 on 33 |
| Confirmed CVE IDs with source links | 245 | 304 |
| KEV IDs | 3 | 3 |
| Installations outside vendor support | 6 | 6 |
| Actions and P1 actions | 60 and 18 | 64 and 19 |
| Installation-specific guidance checked in both views | 26 | 28 |
| Internal links with valid targets | 1,399 | 1,600 |

The original one-device report had 1,397 internal links. The corrected report includes two additional links. Both regenerated reports passed the HTML digest and signed receipt checks, with unique HTML IDs. Edge verified the offline reports in both themes at 390 and 1440 pixels and in print. The original evidence stayed local. The change preserves the evidence schema, collection, privacy, submission validation, trust model, risk calculation and CVE applicability rules.

## Verification and delivery

The previous installer used [source commit bd122f2](https://github.com/raivomrx/CollectorSecurityAnalyzer/commit/bd122f2ca9a238f73954bd3a8164fd366321ff16). The subsequent [commit 416ef87](https://github.com/raivomrx/CollectorSecurityAnalyzer/commit/416ef877d0c818c02639c5d0d38e6a8d7e216035) changed the README and handoff only. The locally verified previous installer had Authenticode status `NotSigned` and SHA-256 `a2c37d3134241b7d5958668430a4dc0a5b6edffc8ec0f9b363f8610de253d572`.

All seven GitHub Actions workflows passed for the corrected source commit. The full local Windows suite and Windows CI passed 787 Python tests. All 122 Pester tests and 11 standard-user contract checks passed. Linux discovered 787 tests and skipped 78 platform-specific tests. [Windows Collector](https://github.com/raivomrx/CollectorSecurityAnalyzer/actions/runs/52917310487) · [Assessment Console](https://github.com/raivomrx/CollectorSecurityAnalyzer/actions/runs/52917310422) · [Unified Report](https://github.com/raivomrx/CollectorSecurityAnalyzer/actions/runs/52917310372)

The [corrected installer ZIP](https://github.com/raivomrx/CollectorSecurityAnalyzer/actions/runs/52917310249/artifacts/18309323452) was built on 31 December 2026 at 08:40:27 Europe/Tallinn. The downloaded archive matched the GitHub artifact digest. The installer version, source commit, SHA-256 and packaged report components matched the build records and project source. Authenticode status is `NotSigned` for the authorized private pilot.

SHA-256 of `CSA-Lab-Setup.exe`

```text
747e30edd35a5bb5698c40c3db0e2c16b87e80adee0a6e810d96c417e2ea2bd4
```

Generate a fresh report from the accepted results to check the revised guidance. For the physical acceptance test, collect from one computer with EXE and the other with Quick Run, then verify both devices' risk links, vendor guidance, update actions and AV status.
