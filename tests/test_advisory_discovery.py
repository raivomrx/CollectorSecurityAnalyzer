"""Deterministic independent discovery and conservative source boundaries."""

from datetime import datetime, timezone
import gzip
import json
from pathlib import Path
import tempfile
import unittest

from cve.advisory_import import github_records, msrc_records, osv_records
from cve.discovery import ProductDiscovery
from cve.discovery_snapshot import SOURCE_FILES
from cve.enrichment_service import VulnerabilityEnrichmentService
from cve.models import ApplicabilityStatus as Status
from cve.service import CveService
from software.inventory import build_inventory


_PACKAGE = "Microsoft.NETCore.App.Runtime.win-x64"
_REGISTRATION = dict(displayName="Microsoft .NET Runtime - 10.0.4 (x64)", publisher="Microsoft Corporation",
                     displayVersion="10.0.4", architecture="x64", scope="MACHINE", source="HKLM_UNINSTALL",
                     uninstallKey="{10000000-0000-0000-0000-000000000001}")
_NOW = datetime(2026, 12, 16, tzinfo=timezone.utc)
_CVE_MSRC, _CVE_OSV, _CVE_GITHUB = ("CVE-2099-5401", "CVE-2099-5402", "CVE-2099-5403")


class _NoCpe:
    def resolve(self, software):
        return None


def _msrc():
    return {"ProductTree": {"FullProductName": [
        {"ProductID": "windows", "Value": ".NET 10.0 installed on Windows"},
        {"ProductID": "linux", "Value": ".NET 10.0 installed on Linux"},
    ]}, "DocumentTracking": {"CurrentReleaseDate": "2026-12-10T09:00:00"}, "Vulnerability": [
        {"CVE": _CVE_MSRC, "ProductStatuses": [{"Type": 3, "ProductID": ["windows", "linux"]}],
         "Remediations": [{"Type": 2, "ProductID": ["windows"], "FixedBuild": "10.0.5"},
                          {"Type": 2, "ProductID": ["linux"], "FixedBuild": "10.0.8"}],
         "CVSSScoreSets": [{"BaseScore": 8.8, "ProductID": ["windows"], "Vector": "CVSS:3.1/AV:N"}]},
    ]}


def _osv(package=_PACKAGE):
    return {"id": "OSV-FIXTURE", "aliases": [_CVE_OSV], "modified": "2026-12-12T19:00:00Z", "affected": [
        {"package": {"name": package, "ecosystem": "NuGet", "purl": "pkg:nuget/" + package},
         "ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "10.0.0"}, {"fixed": "10.0.6"}]}]},
    ]}


def _github():
    return {"ghsa_id": "GHSA-2222-2222-2222", "type": "reviewed", "cve_id": _CVE_GITHUB,
            "updated_at": "2026-12-13T21:00:00Z", "severity": "high",
            "cvss": {"score": 7.5, "vector_string": "CVSS:3.1/AV:N"}, "vulnerabilities": [
                {"package": {"name": _PACKAGE, "ecosystem": "nuget"},
                 "vulnerable_version_range": ">= 10.0.1, <= 10.0.4", "first_patched_version": "10.0.7"},
            ]}


class AdvisoryDiscoveryTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)

    def publish(self, provider, rows):
        products = {}
        for key, row in rows:
            products.setdefault(key, []).append(row)
        body = dict(schema=1, provider=provider, products=products, snapshotAt="2026-12-15T12:00:00Z",
                    revision="a" * 40, archiveSha256="b" * 64)
        (self.root / SOURCE_FILES[provider]).write_bytes(gzip.compress(json.dumps(body).encode("utf-8")))

    def scan(self, *registrations):
        inventory = build_inventory(registrations, self.root / "unknown.log")
        discovery = ProductDiscovery(self.root, now=_NOW)
        return CveService(client=object(), resolver=_NoCpe(), discovery=discovery).scan_inventory(inventory, {"OS": "Windows 11"})

    def test_each_provider_discovers_its_own_cve_without_nvd_or_cpe(self):
        for provider, expected, importer, fix, severity in (
            ("MSRC", _CVE_MSRC, msrc_records(_msrc(), "fixture-2026-Dec"), "10.0.5", "HIGH"),
            ("OSV", _CVE_OSV, osv_records(_osv()), "10.0.6", "UNKNOWN"),
            ("GITHUB_ADVISORY", _CVE_GITHUB, github_records(_github()), "10.0.7", "HIGH"),
        ):
            with self.subTest(provider=provider):
                self.publish(provider, importer)
                summary = self.scan(_REGISTRATION)
                row, = summary.assessments
                self.assertEqual((row.cve.cve_id, row.applicability, row.cve.severity), (expected, Status.AFFECTED, severity))
                self.assertEqual(summary.evaluated_products, 0)
                self.assertEqual(summary.product_evaluations[0].cve_result_status, "CONFIRMED")
                self.assertIsNone(row.cpe)
                evidence, = row.discovery_evidence
                self.assertEqual((evidence["provider"], evidence["fixedVersion"]), (provider, fix))
                self.assertEqual(evidence["snapshotAt"], "2026-12-15T12:00:00Z")
                enriched, = VulnerabilityEnrichmentService([]).enrich_summary(summary).assessments
                self.assertTrue(all(item.source.value == provider for item in enriched.merged_references))
                self.assertFalse(any(item.source.value == "NVD" for item in enriched.provenance))
                (self.root / SOURCE_FILES[provider]).unlink()

    def test_package_identity_version_and_architecture_boundaries(self):
        self.publish("OSV", osv_records(_osv()))
        wrong_publisher = dict(_REGISTRATION, publisher="Other Vendor")
        wrong_architecture = dict(_REGISTRATION, architecture="x86")
        lookalike = dict(_REGISTRATION, displayName="Microsoft.NETCore.App.Runtime.win-x64")
        unrelated = dict(_REGISTRATION, displayName="Microsoft Visual Studio Code", displayVersion="10.0.4")
        fixed = dict(_REGISTRATION, displayName="Microsoft .NET Runtime - 10.0.6 (x64)", displayVersion="10.0.6")
        self.assertEqual(self.scan(wrong_publisher, wrong_architecture, lookalike, unrelated, fixed).assessments, [])
        old_cpe_independent, = self.scan(_REGISTRATION).assessments
        self.assertEqual(old_cpe_independent.cve.cve_id, _CVE_OSV)
        self.assertEqual(list(osv_records({**_osv(), "withdrawn": "2026-12-14T12:00:00Z"})), [])
        self.assertEqual(list(github_records({**_github(), "type": "unreviewed"})), [])

    def test_same_cve_deduplicates_and_corrupt_provider_is_isolated(self):
        self.publish("OSV", osv_records({**_osv(), "aliases": [_CVE_GITHUB]}))
        self.publish("GITHUB_ADVISORY", github_records(_github()))
        (self.root / SOURCE_FILES["MSRC"]).write_bytes(b"corrupt")
        summary = self.scan(_REGISTRATION)
        row, = summary.assessments
        self.assertEqual({entry["provider"] for entry in row.discovery_evidence}, {"OSV", "GITHUB_ADVISORY"})
        self.assertEqual(row.cve.cvss_score, 7.5)
        states = {item["provider"]: item["status"] for item in summary.product_evaluations[0].discovery_trace["productDiscovery"]["lookups"]}
        self.assertEqual((states["MSRC"], states["OSV"], states["GITHUB_ADVISORY"]), ("FAILED", "COMPLETE", "COMPLETE"))

    def test_cna_mixed_schemes_remain_counted_and_require_review(self):
        supported = {"version": "1.0.0", "lessThan": "2.0.0", "versionType": "semver", "status": "affected"}
        unknown = {**supported, "versionType": "vendor-display-calendar"}
        def advisory(cve, versions):
            return {"id": cve, "authority": "microsoft", "affected": [
                {"vendor": "Microsoft", "product": "Visual Studio Code", "versions": versions, "defaultStatus": "unaffected"},
            ]}
        self.publish("CVE_LIST_CNA", [("vscode", advisory(_CVE_MSRC, [supported])),
                                     ("vscode", advisory(_CVE_OSV, [unknown])),
                                     ("vscode", advisory(_CVE_GITHUB, [supported, unknown]))])
        summary = self.scan(dict(_REGISTRATION, displayName="Microsoft Visual Studio Code", displayVersion="1.3.0"))
        actions = {row.cve.cve_id: (row.applicability, row.reason_code) for row in summary.assessments}
        self.assertEqual(actions[_CVE_MSRC][0], Status.AFFECTED)
        self.assertEqual(actions[_CVE_OSV], (Status.POSSIBLY_AFFECTED, "VERSION_SCHEME_UNSUPPORTED"))
        self.assertEqual(actions[_CVE_GITHUB], (Status.POSSIBLY_AFFECTED, "VERSION_SCHEME_UNSUPPORTED"))
        trace = summary.product_evaluations[0].discovery_trace["productDiscovery"]
        self.assertEqual((trace["candidateRelationships"], trace["resolvedRelationships"], summary.evaluated_products), (3, 1, 0))
