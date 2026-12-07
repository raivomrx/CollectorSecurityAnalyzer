# ADR 5702 · Product discovery and remediation-first reporting

CSA evaluates evidence collected from installed software and public advisory
data. The unit of applicability is the installation on one endpoint. An
installation receives an action when reliable product evidence and a matching
version and scope support it. An unresolved prerequisite with a matching
product and plausible version produces a review action. A missing product
identity or unsupported version belongs in the software review worklist.

## Sources

| Source | Role and input | Provenance, limits and coverage |
|---|---|---|
| NVD | CPE discovery and CVE lookup by catalogued version or CPE family. | Existing API quotas, pagination, bounded retries, response cache and optional DPAPI-managed key. CPE configuration and corroborated assigning-CNA ranges retain their current version, platform and prerequisite checks. [NVD API documentation](https://nvd.nist.gov/developers/vulnerabilities) |
| CVE List V5 | Independent index of assigning-CNA affected records, keyed by reviewed authority, vendor and product aliases. | Public bulk data under CVE Program terms. This snapshot contains VS Code, OneDrive for Windows, CPython, Node.js and Wazuh Agent records. Exact web runtime and Insiders aliases need source records before lookup. [CVE List V5](https://github.com/CVEProject/cvelistV5) · [CVE Terms of Use](https://www.cve.org/Legal/TermsOfUse) |
| Node.js Security WG | Independent index of Node.js Core advisories using explicit Windows or all-platform applicability, vendor vulnerable ranges and patched release lines. | Public MIT-licensed database. The importer keeps original advisory identifiers and CVE links. It supports a bounded subset of stable Node SemVer and excludes npm modules from this query path. [Node.js database specification](https://github.com/nodejs/security-wg/blob/main/processes/vuln_db.md) |
| CVE Program record API | Enrichment on an already discovered CVE ID. | Supplies source context and metadata. No extra product discovery coverage is attributed to it. |
| CISA KEV | Enrichment and remediation priority on an already discovered CVE ID. | A known exploited entry applies to the published CVE. Local exposure still depends on installation applicability. [CISA KEV](https://www.cisa.gov/known-exploited-vulnerabilities-catalog) |

The approved registry publisher, exact title, scope and uninstall registration
are required for an independent product query. These are passive installation
observations. CPython uses version evidence consistent with its release title
and MSI encoding. MSI components, the OneDrive installer, Edge/WebView2,
VS Code/Insiders and Wazuh Agent/manager stay distinct. The explicitly scoped
VulnCheck CNA agent findings with a shared repository package identifier remain
review items when package provenance cannot be established.

The installation key owns applicability and report attribution. The canonical
family owns aggregation. NVD responses are cached by complete query and page.
The local source indexes share public candidate rows by family across multiple
installations. Each installation is evaluated against its own evidence. The
new discovery sources receive zero runtime network requests or endpoint data.
NVD receives its existing public product query fields and the enrichment path
receives CVE IDs. No inventory dump or registry path is transmitted by the new
paths.

## Applicability resolution

1. Apply version and platform conditions independently per source, including
   explicit exclusions and supported version changes. Use reviewed source
   version types. CNA module, package and unresolved CPE dimensions require
   verification when the version evidence matches.
2. Retain one assessment per canonical CVE and installation. Store original
   identifiers, source, timestamp, ranges, outcome and references alongside it.
   The assigning CNA index includes active rejection records. Advisory IDs
   without verified CVE links do not enter the CVE count.
3. Give fresh, exactly scoped CNA or vendor determinations precedence over an
   NVD aggregate. Contradictions between fresh authoritative determinations
   require review. Missing, stale or failed secondary data never substitutes
   for a contradiction, and stale exclusions cannot suppress a current result.
4. Customer views count the union of affected and review-required CVE IDs.
   The prioritized list groups software and installed version and retains
   every endpoint and installation relation in its details. Fixed versions
   require explicit vendor evidence on the relevant release line. Confirmed
   affected KEV remediation remains P1. Existing endpoint risk rules consume
   established applicability separately from review candidates.

## Reliability and migration

The indexes are bounded read-only gzip JSON projections with family indexes.
The loader checks provider identity, schema, revision, timestamps and size.
Budgets are 16 MiB per loaded index, 1,500 records per queried family, two
seconds per installation for the local lookups, 60 seconds by default per NVD
installation and 900 seconds by default per scan. Missing, malformed, partial,
empty, stale and unattempted lookups have separate outcomes. After 14 days,
independent results may support review until refreshed.

Checkpoint schema 3 binds recovery to the input, engine and source index
digests and freshness. Existing reports open using their stored metadata.
Start a fresh CVE analysis after switching versions or snapshots. The Lab
data and Collector evidence schemas remain compatible with existing
submissions. `CSA_PRODUCT_DISCOVERY=0` runs the 5.7.0.2 NVD-only path for
comparison. Retain the verified 5.7.0.1 installer and an assessment export
for pilot rollback.
