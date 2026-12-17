"""Vendor discovery, version boundaries and report consolidation regressions."""

from datetime import timedelta
import gzip
import json
from pathlib import Path
import shutil
import tempfile
import unittest

from csa_lab.unified_report import _password_policy_summary, _priority_actions, _remediation_plan, _software_remediation
from cve.discovery import ProductDiscovery
from cve.discovery_advisories import advisory_outcome
from cve.discovery_identity import discovery_identity
from cve.discovery_snapshot import SNAPSHOT_DIRECTORY, SOURCE_FILES, load_snapshot, utc_date
from cve.models import ApplicabilityStatus as Status
from cve.service import CveService
from cve.vendor_advisory_import import cvedetails_records, euvd_records
from software.dotnet_releases import windows_fixed_release
from software.inventory import build_inventory


class _NoCpe:
    def resolve(self, software):
        return None


def _registration(name, publisher, version):
    return dict(displayName=name, publisher=publisher, displayVersion=version,
                architecture="x64", scope="MACHINE", source="HKLM_UNINSTALL", uninstallKey="fixture")


class VendorDiscoveryTests(unittest.TestCase):
    def test_bundled_sources_confirm_independently_without_nvd_or_a_cpe(self):
        cases = (
            ("ENISA_EUVD", "Dell Pair", "Dell Inc.", "1.1.0", "CVE-2023-44281", "1.2.1", "euvd.enisa.europa.eu"),
            ("DELL_DSA", "Dell Command | Update", "Dell Inc.", "4.4.0", "CVE-2022-24426", "99.0.0", "www.dell.com"),
            ("NVIDIA_BULLETINS", "NVIDIA App", "NVIDIA Corporation", "11.0.1.0", "CVE-2025-23253", "11.0.3.0", "nvidia.custhelp.com"),
        )
        for provider, name, vendor, installed, cve, outside, reference in cases:
            with self.subTest(provider=provider), tempfile.TemporaryDirectory() as folder:
                root = Path(folder)
                snapshot = SNAPSHOT_DIRECTORY / SOURCE_FILES[provider]
                source, digest = load_snapshot(snapshot, provider)
                shutil.copyfile(snapshot, root / snapshot.name)
                discovery = ProductDiscovery(root, now=utc_date(source["snapshotAt"]) + timedelta(seconds=1))
                service = CveService(client=object(), resolver=_NoCpe(), discovery=discovery)

                def scan(registration):
                    inventory = build_inventory([registration], root / "unmapped.log")
                    return {row.cve.cve_id: row for row in service.scan_inventory(inventory, {"OS": "Windows 11"}).assessments}

                hit = scan(_registration(name, vendor, installed))[cve]
                self.assertEqual(hit.applicability, Status.AFFECTED)
                self.assertIsNone(hit.cpe)
                evidence, = hit.discovery_evidence
                self.assertEqual((evidence["provider"], evidence["indexSha256"]), (provider, digest))
                self.assertTrue(any(reference in link for link in evidence["references"]))
                self.assertNotIn(cve, scan(_registration(name, vendor, outside)))
                self.assertNotIn(cve, scan(_registration(name, "Different vendor", installed)))

    def test_euvd_bounded_major_and_inclusive_range(self):
        inventory = build_inventory([_registration("Node.js", "OpenJS Foundation", "22.2.0")])
        identity = discovery_identity(inventory.products[0], "Windows 11")
        record = {"id": "EUVD-2099-1234", "aliases": "CVE-2099-1234", "enisaIdProduct": [
            {"product": {"name": "Node.js", "vendor": {"name": "Node.js"}}, "product_version": "10.0 <10.*"},
            {"product": {"name": "Node.js", "vendor": {"name": "Node.js"}}, "product_version": "22.1.0 ≤22.2.0"},
        ]}
        (_, advisory), = euvd_records(record)
        self.assertEqual(advisory_outcome(identity, advisory)[0:3:2],
                         (Status.POSSIBLY_AFFECTED, "ADVISORY_CONDITIONS_UNRESOLVED"))
        self.assertIsNone(advisory_outcome(identity, {**advisory, "targets": advisory["targets"][:1]}))

    def test_optional_export_enforces_bounds_and_retains_platform_prerequisites(self):
        export_record = {"id": "CVE-2099-1234", "configurations": [{"nodes": [{"operator": "OR", "cpeMatch": [
            {"vulnerable": True, "criteria": "cpe:2.3:a:microsoft:visual_studio_code:*:*:*:*:*:windows:*:*",
             "versionStartIncluding": "1.8.0", "versionEndExcluding": "1.9.0"},
        ]}]}]}
        (_, advisory), = cvedetails_records({"vulnerabilities": [{"cve": export_record}]})
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            snapshot = {"schema": 1, "provider": "CVEDETAILS", "revision": "a" * 40, "archiveSha256": "b" * 64,
                        "products": {"vscode": [advisory]}, "snapshotAt": "2026-12-16T08:00:00Z"}
            now = utc_date(snapshot["snapshotAt"])

            def lookup(version):
                inventory = build_inventory([_registration("Microsoft Visual Studio Code", "Microsoft Corporation", version)],
                                            root / "unmapped.log")
                service = CveService(client=object(), resolver=_NoCpe(), discovery=ProductDiscovery(root, now=now))
                return service.scan_inventory(inventory, {"OS": "Windows 11"})

            missing = lookup("1.8.1").product_evaluations[0].discovery_trace["productDiscovery"]["lookups"]
            self.assertTrue(any(row["provider"] == "CVEDETAILS" and row.get("reason") == "AUTHORIZED_SNAPSHOT_UNAVAILABLE"
                                for row in missing))
            path = root / SOURCE_FILES["CVEDETAILS"]
            path.write_bytes(gzip.compress(json.dumps(snapshot).encode()))
            hit, = lookup("1.8.1").assessments
            self.assertEqual(hit.applicability, Status.AFFECTED)
            self.assertEqual(lookup("1.9.0").assessments, [])
            node = export_record["configurations"][0]["nodes"][0]
            node["operator"] = "AND"
            node["cpeMatch"].append({"vulnerable": False, "criteria": "cpe:2.3:o:microsoft:windows_11:*:*:*:*:*:*:*:*"})
            (_, conditional), = cvedetails_records({"vulnerabilities": [{"cve": export_record}]})
            snapshot["products"]["vscode"] = [conditional]
            path.write_bytes(gzip.compress(json.dumps(snapshot).encode()))
            hit, = lookup("1.8.1").assessments
            self.assertEqual(hit.applicability, Status.POSSIBLY_AFFECTED)


class ReportPolicyTests(unittest.TestCase):
    def test_microsoft_cve_and_architecture_bound_sdk_to_runtime_translation(self):
        for sdk, runtime in (("8.0.427", "8.0.33"), ("9.0.320", "9.0.22"), ("10.0.403", "10.0.14")):
            fixed, source = windows_fixed_release("dotnet-runtime", sdk, "CVE-2026-111497", "x64")
            self.assertEqual(fixed, runtime)
            self.assertIn("dotnet/release-metadata", source)
            self.assertEqual(windows_fixed_release("dotnet-runtime", sdk, "CVE-2099-1234", "x64"), (None, None))
            self.assertEqual(windows_fixed_release("dotnet-runtime", sdk, "CVE-2026-111497", "fixture"), (None, None))
            self.assertEqual(windows_fixed_release("dotnet-sdk", sdk, "CVE-2026-111497", "x64"), (sdk, None))
        for title, version, expected in (
            (".NET SDK 10.0.403", "10.0.403.0", "dotnet-sdk"),
            (".NET Runtime - 10.0.13", "10.0.13", "dotnet-runtime"),
            ("Windows Desktop Runtime - 10.0.13", "10.0.13", "dotnet-desktop"),
            ("ASP.NET Core 10.0.13 - Shared Framework", "10.0.13", "dotnet-aspnet"),
            (".NET Runtime - 10.0.13 - x64", "10.0.13", None),
        ):
            with self.subTest(title=title):
                inventory = build_inventory([_registration(f"Microsoft {title} (x64)", "Microsoft Corporation", version)])
                identity = discovery_identity(inventory.products[0], "Windows 11")
                self.assertEqual(identity.family if identity else None, expected)
                if expected == "dotnet-runtime":
                    legacy = {"targets": [{"branch": "10.0", "maximum": "10.0.403", "scheme": "numeric"}]}
                    status, _, reason, fixed, _ = advisory_outcome(identity, legacy)
                    self.assertEqual((status, reason, fixed), (Status.POSSIBLY_AFFECTED, "DOTNET_FIXED_RELEASE_UNVERIFIED", None))

    def test_priorities_follow_evidence_and_survive_reverse_order(self):
        relationships = []
        for index in range(26):
            severity = "CRITICAL" if index < 11 else "HIGH" if index < 22 else "MEDIUM"
            relationships.append(dict(normalizedVendor="Fixture", normalizedProduct=f"App {index}", software=f"App {index}",
                evaluatedVersion="1.0", reviewState="REVIEW_REQUIRED" if index in {2, 22} else "AFFECTED",
                severity=severity, knownExploited=index in {22, 23}, fixedVersions=["1.1"], endpoint="Fixture",
                softwareAnchor=f"app-{index}", cveId=f"CVE-2099-{4000 + index}", recordUrl="https://example.invalid/advisory",
                vendorAdvisoryUrls=[]))
        relationships.append({**relationships[24], "cveId": "CVE-2099-4999", "severity": "HIGH"})

        def plan(rows):
            actions = _software_remediation([], rows)
            return _remediation_plan(_priority_actions([], [], actions, limit=None), [], actions)

        first = plan(relationships)
        self.assertEqual(first, plan(list(reversed(relationships))))
        self.assertEqual([sum(row["priority"] == priority for row in first) for priority in ("P1", "P2", "P3")], [13, 12, 1])
        grouped, = [row for row in first if "CVE-2099-4999" in row["relatedFindings"]]
        self.assertEqual((grouped["priority"], len(grouped["relatedFindings"])), ("P2", 2))
        review, = [row for row in first if "CVE-2099-4022" in row["relatedFindings"]]
        self.assertEqual((review["kind"], review["priority"]), ("CVE_REVIEW", "P1"))
        self.assertTrue(review["action"].startswith("Verify CVE applicability"))

    def test_password_card_counts_distinct_local_failures_and_unresolved_endpoints(self):
        def endpoint(key, scope, status, minimum):
            return {"deviceId": key, "findings": [{"finding": {"rule_id": "ACC-006", "status": status}}],
                    "identityPosture": {"passwordPolicy": dict(scope=scope, state=status, minimumLength=minimum,
                                                               baselineMinimumLength=15)}}
        failure = endpoint("local", "LOCAL_POLICY", "FAIL", 8)
        summary = _password_policy_summary([failure, failure, endpoint("domain", "DOMAIN_POLICY", "FAIL", 8),
            endpoint("unknown", "LOCAL_POLICY", "NOT_EVALUATED", None), endpoint("pass", "LOCAL_POLICY", "PASS", 15)])
        self.assertEqual(summary, {"failedEndpoints": 1, "unresolvedEndpoints": 2,
                                   "observations": [{"minimum": 8, "baseline": 15}]})

    def test_runtime_remediation_uses_verified_patch_and_keeps_major_dependencies_separate(self):
        def relation(branch, installed, fixed, cve, lifecycle="SUPPORTED"):
            name, anchor = "Microsoft .NET Runtime", f"runtime-{installed}"
            return dict(normalizedVendor="Microsoft", normalizedProduct=name, software=name, runtimeFamily="dotnet-runtime",
                architecture="x64", lifecycleStatus=lifecycle, evaluatedVersion=installed, reviewState="AFFECTED",
                severity="HIGH", knownExploited=False, fixedVersions=[fixed], endpoint="Fixture", softwareAnchor=anchor,
                cveId=cve, recordUrl="https://example.invalid/advisory", vendorAdvisoryUrls=[],
                discoveryEvidence=[dict(provider="MSRC", state="AFFECTED", fixedVersion=fixed,
                                        ranges=[dict(branch=branch)])])
        relationships = [relation("10.0", "10.0.12", "10.0.13", "CVE-2099-5401"),
                         relation("10.0", "10.0.12", "10.0.14", "CVE-2099-5402"),
                         relation("9.0", "9.0.21", "9.0.22", "CVE-2099-5403", "OUT_OF_SUPPORT")]
        endpoints = [{"displayName": "Fixture", "softwareResults": [dict(normalizedVendor="Microsoft",
            normalizedProduct="Microsoft .NET Runtime", displayName="Microsoft .NET Runtime", displayVersion="9.0.21",
            architecture="x64", lifecycleStatus="OUT_OF_SUPPORT", anchorId="runtime-9.0.21")]}]
        rows = _software_remediation(endpoints, relationships)
        self.assertEqual(len(rows), 2)
        patched, = [row for row in rows if row["kind"] == "CVE_UPDATE"]
        self.assertIn("10.0.14", patched["action"])
        self.assertNotIn("10.0.13", patched["action"])
        self.assertEqual(patched["relatedFindings"], ["CVE-2099-5401", "CVE-2099-5402"])
        migration, = [row for row in rows if row["kind"] == "LIFECYCLE"]
        self.assertIn("Verify application dependencies", migration["action"])
        self.assertEqual(migration["relatedFindings"], ["CVE-2099-5403"])
