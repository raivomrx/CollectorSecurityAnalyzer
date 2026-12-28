"""Windows display identity, release scope and bounded source selection."""

from dataclasses import replace
from hashlib import sha256
from io import BytesIO
import json
from pathlib import Path
import tarfile
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import Mock, patch

from csa_console.endpoint_names import endpoint_labels, short_computer_name
from cve.applicability import evaluate_applicability_result
from cve.cpe_resolver import CpeResolver
from cve.discovery import ProductDiscovery
from cve.enrichment_service import VulnerabilityEnrichmentService
from cve.intelligence_refresh import _sync_provider
from cve.models import ApplicabilityStatus as Status
from cve.providers.cve_program import CveProgramCache, CveProgramProvider
from cve.models import CveProductEvaluation
from cve.service import CveService, _reconcile_discovery
from software.inventory import build_inventory
from software.version import installed_version_evidence
from tests.test_cve_engine import _configuration_for_criteria, _cpe, _cve_record
from tests.test_cve_enrichment import _assessment, _summary
from tests.test_product_discovery import _NOW, _OS, _affected, _registration


class EndpointNameTests(unittest.TestCase):
    def test_same_name_and_legacy_ordinals_survive_reordering_and_retry(self):
        first = {"deviceId": "A", "submissionId": "1", "computerName": "LAB-PC"}
        legacy = {"deviceId": "B", "submissionId": "2", "hostname": "id-abcd1234"}
        second = {"deviceId": "C", "submissionId": "3", "computerName": "lab-pc"}
        expected = {"A": "LAB-PC (Endpoint 01)", "B": "Endpoint 02", "C": "lab-pc (Endpoint 03)"}
        self.assertEqual(endpoint_labels([second, first, legacy]), expected)
        self.assertEqual(endpoint_labels([second, legacy, first, {**first, "submissionId": "4"}]), expected)
        for value in ("id-abcd1234", "PC.example", "10.1.1.1", "LAB\\User", "1234567890123456", ""):
            self.assertEqual(short_computer_name({"computerName": value, "fqdn": "PRIVATE"}), "")


class ReleaseScopeTests(unittest.TestCase):
    def setUp(self):
        folder = TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.root = Path(folder.name)

    def inventory(self, *rows):
        return build_inventory(rows, self.root / "unknown.log")

    def test_putty_title_requires_publisher_and_matching_release(self):
        putty = _registration("PuTTY release 0.83 (64-bit)", "Simon Tatham", "0.83.0.0")
        resolver = CpeResolver(client=None)
        product, = self.inventory(putty).products
        self.assertEqual(installed_version_evidence(product).interpreted, "0.83")
        self.assertIn("putty:putty", resolver.resolve_with_trace(product, _OS).candidate.cpe_name)
        for changed in ({"publisher": "Other"}, {"displayVersion": "0.82.0.0"}):
            product, = self.inventory({**putty, **changed}).products
            self.assertIsNone(resolver.resolve_with_trace(product, _OS).candidate)

    def test_python_components_require_one_machine_core_and_matching_registration(self):
        def registration(role, key, **options):
            return _registration(f"Python 3.14.2 {role} (64-bit)", "Python Software Foundation",
                                 "3.14.2150.0", uninstallKey=key, installDate="20261201", **options)

        rows = [registration("Core Interpreter", "core"), registration("Documentation", "docs"),
                registration("pip Bootstrap", "pip"), registration("Tcl/Tk Support", "tk"),
                registration("Test Suite", "user", source="HKCU_UNINSTALL", scope="USER")]
        products = self.inventory(*rows).products
        linked = [item for item in products if item.component_scope.get("relation") == "CPYTHON_MSI_RELEASE_SET"]
        self.assertEqual([item.component_scope["role"] for item in linked], ["Documentation"])
        self.assertFalse(linked[0].component_scope["inheritsApplicability"])
        different = self.inventory(rows[0], {**rows[1], "installDate": "20261202"})
        self.assertFalse(any(item.component_scope.get("parentInstallationKey") for item in different.products))

    def test_putty_uses_only_the_matching_active_catalogue_release(self):
        products = self.inventory(_registration("PuTTY release 0.83 (64-bit)", "Simon Tatham", "0.83.0.0"))
        name = "cpe:2.3:a:putty:putty:0.83:*:*:*:*:*:*:*"
        for deprecated in (False, True):
            provider = Mock(metrics={})
            provider.get_cpes.return_value = [{"cpe": {"cpeName": name, "deprecated": deprecated}}]
            provider.get_cves.return_value = []
            scan = CveService(client=provider, resolver=CpeResolver(provider)).scan_inventory(products, _OS)
            provider.get_cpes.assert_called_once_with({"keywordSearch": "PuTTY"})
            if deprecated:
                self.assertEqual(scan.evaluated_products, 0)
                self.assertIn("virtualMatchString", provider.get_cves.call_args.args[0])
            else:
                provider.get_cves.assert_called_once_with({"cpeName": name})
                self.assertEqual(scan.evaluated_products, 1)

    def test_oem_drivers_are_independent_and_missing_branch_is_not_clean(self):
        products = self.inventory(*[
            _registration("Realtek " + title, "Realtek Semiconductor Corp.", "1.0", uninstallKey=title)
            for title in ("Card Reader", "Audio Driver", "USB Ethernet Controller All-In-One Windows Driver")
        ])
        resolver = Mock(metrics={})
        scan = CveService(client=object(), resolver=resolver, discovery=ProductDiscovery(self.root)).scan_inventory(products, _OS)
        resolver.resolve_with_trace.assert_not_called()
        self.assertEqual((scan.eligible_products, scan.evaluated_products), (3, 0))
        self.assertEqual(len({entry.product_key for entry in scan.product_evaluations}), 3)

    def test_microsoft_cna_version_requires_real_bounds(self):
        for name, family, advisory in (("Microsoft Visual Studio Code (User)", "visual_studio_code", "Visual Studio Code"),
                                       ("Microsoft OneDrive", "onedrive", "OneDrive for Windows")):
            product, = self.inventory(_registration(name)).products
            criteria = f"cpe:2.3:a:microsoft:{family}:-:*:*:*:*:*:*:*"
            cpe = replace(_cpe(), vendor="microsoft", product=family, cpe_name=criteria)
            for upper, expected in (("1.121.0", Status.AFFECTED), ("publication", Status.NOT_EVALUATED)):
                entry = _affected(advisory, platforms=["Windows"])
                entry["versions"][0]["lessThan"] = upper
                record = replace(_cve_record([_configuration_for_criteria(criteria)]),
                                 source_identifier="secure@microsoft.com",
                                 affected=[{"source": "secure@microsoft.com", "affectedData": [entry]}])
                self.assertEqual(evaluate_applicability_result(product, cpe, record, _OS).status, expected)

    def test_only_microsoft_cna_can_interpret_its_custom_numeric_release(self):
        from cve.enrichment_models import SourceEnrichment, SourceType
        from cve.providers.cve_program import parse_cna_affected

        product, = self.inventory(_registration()).products
        base = replace(_assessment(), software=product, operating_system="Windows 11",
                       applicability=Status.NOT_EVALUATED, reason_code="CPE_VERSION_NA")
        for issuer, bound, expected in (("microsoft", "1.121.0", Status.AFFECTED),
                                        ("other", "1.121.0", Status.NOT_EVALUATED),
                                        ("microsoft", "publication", Status.NOT_EVALUATED)):
            advisory = _affected(platforms=["Windows"])
            advisory["versions"][0].update(versionType="custom", lessThan=bound)
            source = SourceEnrichment(cve_id=base.cve.cve_id, source=SourceType.CVE_PROGRAM,
                                      provider_short_name=issuer, affected=parse_cna_affected([advisory]))
            result = VulnerabilityEnrichmentService([])._enrich_assessment(base, [source])
            self.assertEqual(result.cna_applicability, expected)

    def test_historical_releases_exclude_disjoint_versions_only(self):
        for vendor, product, title, issuer, suffix in (
                ("vmware", "workstation", "VMware Workstation", "VMware, Inc.", "_build_123"),
                ("wireshark", "wireshark", "Wireshark 4.6.9 x64", "The Wireshark developer community", "a")):
            software, = self.inventory(_registration(title, issuer, "4.6.9")).products
            for version, expected in (("2.0.1", Status.NOT_AFFECTED), ("4.6.9", Status.NOT_EVALUATED)):
                criteria = f"cpe:2.3:a:{vendor}:{product}:{version}{suffix}:*:*:*:*:*:*:*"
                cpe = replace(_cpe(), vendor=vendor, product=product, cpe_name=criteria)
                record = _cve_record([_configuration_for_criteria(criteria)])
                self.assertEqual(evaluate_applicability_result(software, cpe, record, _OS).status, expected)

    def test_no_extra_cna_request_for_a_proven_hit(self):
        provider = CveProgramProvider(cache=CveProgramCache(self.root / "cna.sqlite"))
        confirmed = replace(_assessment(), reason_code="VERSION_MATCH", applicability=Status.AFFECTED)
        with patch.object(provider, "enrich") as query:
            VulnerabilityEnrichmentService([provider]).enrich_summary(_summary([confirmed]))
            query.assert_not_called()
            unresolved = replace(confirmed, reason_code="CPE_VERSION_NA", applicability=Status.POSSIBLY_AFFECTED)
            query.return_value = None
            VulnerabilityEnrichmentService([provider]).enrich_summary(_summary([unresolved]))
            query.assert_called_once()

    def test_isolated_exclusion_and_unverified_empty_queries_do_not_prove_zero(self):
        excluded = replace(_assessment(), applicability=Status.NOT_AFFECTED, reason_code="VERSION_OUTSIDE_RANGE")
        for rows, scope, expected in (([excluded], "FAMILY_RANGE", "NOT_EVALUATED"),
                                      ([], "FAMILY_RANGE", "NOT_EVALUATED"),
                                      ([], "INSTALLED_VERSION", "NOT_EVALUATED")):
            evaluation = CveProductEvaluation(
                product_key="test", display_name="Test", version="1.0", normalization_status="NORMALIZED",
                normalization_confidence=100, eligibility_status="ELIGIBLE", product_mapping_status="SUCCESS",
                provider_query_status="SUCCESS", discovery_trace={"providerQueryMode": scope,
                    "installedVersionCatalogued": True, "catalogState": "FRESH"},
            )
            _reconcile_discovery(evaluation, rows, None, set(), [], cancelled=False)
            self.assertEqual(evaluation.cve_result_status, expected)

    def test_node_refresh_pins_revision_and_applies_exact_windows_range(self):
        body = json.dumps({"cve": ["CVE-2099-17001"], "vulnerable": "24.x", "patched": "^24.16.0",
                           "affectedEnvironments": ["win32"]}).encode()
        archive = BytesIO()
        with tarfile.open(fileobj=archive, mode="w:gz") as source:
            member = tarfile.TarInfo("security-wg/vuln/core/1.json")
            member.size = len(body)
            source.addfile(member, BytesIO(body))
        revision = "f" * 40
        data = archive.getvalue()
        inputs = Mock()
        inputs.get.side_effect = [(json.dumps([{"sha": revision}]).encode(), {}), (data, {"sha256": sha256(data).hexdigest()})]
        _sync_provider("NODEJS_VENDOR", inputs, self.root, _NOW)
        self.assertIn(revision, inputs.get.call_args.args[0])
        discovery = ProductDiscovery(self.root, now=_NOW)
        inventory = self.inventory(_registration("Node.js", "Node.js Foundation", "24.15.0"))
        row, = CveService(client=object(), resolver=Mock(metrics={}, resolve_with_trace=None, resolve=Mock(return_value=None)),
                          discovery=discovery).scan_inventory(inventory, _OS).assessments
        self.assertEqual(row.applicability, Status.AFFECTED)
        self.assertEqual(row.discovery_evidence[0]["revision"], revision)
        self.assertEqual(row.discovery_evidence[0]["snapshotAt"], _NOW.isoformat())
