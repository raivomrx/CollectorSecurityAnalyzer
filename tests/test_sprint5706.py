"""Independent regressions for CSA 5.7.0.6."""

from datetime import date, datetime, timedelta, timezone
import gzip
import json
from pathlib import Path
from tempfile import TemporaryDirectory
from threading import Event
import time
import unittest
from unittest.mock import MagicMock, patch

import requests

from csa_lab.unified_report import planned_endpoint_count
from cve.advisory_import import github_records, osv_records
from cve.advisory_refresh import PublicInputs
from cve.applicability import evaluate_applicability_result
from cve.cache import NvdCache
from cve.client import NVD_CVE_ENDPOINT, NvdClient
from cve.discovery import ProductDiscovery
from cve.discovery_advisories import advisory_outcome
from cve.discovery_identity import discovery_identity
from cve.discovery_snapshot import SOURCE_FILES
from cve.exceptions import CveScanCancelled
from cve.intelligence_refresh import IntelligenceRefresh
from cve.models import ApplicabilityStatus as Status
from cve.parser import parse_cve_record
from rules.base import BaseRule
from rules.loader import load_registry
from software.inventory import build_inventory
from software.lifecycle import LifecycleRepository
from software.models import LifecycleStatus
from software.normalizer import normalize_software
from tests.test_rule_registry import _metadata
from tests.test_sprint57051 import _CANDIDATE, _FIX, _LINUX, _WINDOWS, _nvd_record

_NOW = datetime(2026, 12, 19, tzinfo=timezone.utc)
_LINUX_CLAUSE = "in Google Chrome on Linux prior to 158.0.8127.100"
_WINDOWS_CLAUSE = "in Google Chrome on Windows prior to 158.0.8127.107"


class ChromeEvidenceTests(unittest.TestCase):
    def evaluate(self, text, os, version="158.0.8127.104", scope=None):
        software = normalize_software("Google LLC", "Google Chrome", version)
        raw = _nvd_record(text=text)
        if scope:
            raw["configurations"][0]["nodes"][0]["cpeMatch"][0]["criteria"] = scope
        return evaluate_applicability_result(software, _CANDIDATE, parse_cve_record(raw), os)

    def test_all_clauses_in_both_orders_and_platform_boundaries(self):
        for first, last in ((_LINUX_CLAUSE, _WINDOWS_CLAUSE), (_WINDOWS_CLAUSE, _LINUX_CLAUSE)):
            text = f"Issue {first} and {last}."
            self.assertEqual(self.evaluate(text, _WINDOWS).status, Status.AFFECTED)
            self.assertEqual(self.evaluate(text, _LINUX).status, Status.NOT_AFFECTED)
            self.assertEqual(self.evaluate(text, _WINDOWS, _FIX).reason_code, "VERSION_OUTSIDE_RANGE")
            self.assertEqual(self.evaluate(text, _WINDOWS, "158.0.8127.108").status, Status.NOT_AFFECTED)
            self.assertEqual(self.evaluate(text, {}).reason_code, "PLATFORM_UNKNOWN")

    def test_windows_only_incomplete_and_conflicting_scope(self):
        self.assertEqual(self.evaluate(_WINDOWS_CLAUSE, _LINUX).status, Status.NOT_AFFECTED)
        ambiguous = self.evaluate(f"{_LINUX_CLAUSE} and on Windows before a later patch", _WINDOWS)
        self.assertEqual(ambiguous.reason_code, "CHROME_SCOPE_UNRESOLVED")
        conflict = self.evaluate(_WINDOWS_CLAUSE, _WINDOWS,
                                 scope="cpe:2.3:a:google:chrome:*:*:*:*:*:linux:*:*")
        self.assertEqual((conflict.status, conflict.reason_code), (Status.NOT_EVALUATED, "CHROME_SOURCE_SCOPE_CONFLICT"))

    def test_publisher_stutter_and_incomplete_text_keep_structured_windows_match(self):
        windows_cpe = "cpe:2.3:a:google:chrome:*:*:*:*:*:windows:*:*"
        clause = _WINDOWS_CLAUSE.replace("Chrome on", "Chrome on on")
        for text in (clause, "Issue in Google Chrome on Windows and macOS before the update"):
            result = self.evaluate(text, _WINDOWS, scope=windows_cpe)
            self.assertEqual((result.status, result.reason_code), (Status.AFFECTED, "VERSION_MATCH"))
        self.assertEqual(self.evaluate(clause, _LINUX).status, Status.NOT_AFFECTED)

    def test_mobile_prerequisite_agrees_with_vendor_scope(self):
        software = normalize_software("Google LLC", "Google Chrome", "158.0.8127.104")
        raw = _nvd_record(text="Synthetic finding in Chrome for iOS in Google Chrome on on iOS prior to 158.0.8127.107.")
        node = raw["configurations"][0]["nodes"][0]
        node["operator"] = "AND"
        node["cpeMatch"].append({"vulnerable": False, "criteria": "cpe:2.3:o:apple:iphone_os:-:*:*:*:*:*:*:*"})
        for system, status in ((_WINDOWS, Status.NOT_AFFECTED), ({"OS": "iOS"}, Status.AFFECTED)):
            result = evaluate_applicability_result(software, _CANDIDATE, parse_cve_record(raw), system)
            self.assertEqual(result.status, status)

    def test_bounds_and_paths_are_preserved_without_conflating_branches(self):
        raw = _nvd_record(text="Synthetic advisory")
        leaf = raw["configurations"][0]["nodes"][0]["cpeMatch"][0]
        leaf["versionStartIncluding"] = "158.0.8127.101"
        exact = {**leaf, "criteria": leaf["criteria"].replace(":chrome:*", ":chrome:159.0.0.0")}
        exact.pop("versionStartIncluding")
        exact.pop("versionEndExcluding")
        raw["configurations"][0]["nodes"].append({"operator": "AND", "cpeMatch": [exact]})
        software = normalize_software("Google LLC", "Google Chrome", "158.0.8127.101")
        first, second = evaluate_applicability_result(software, _CANDIDATE, parse_cve_record(raw), _WINDOWS).version_constraints
        self.assertEqual(first["bounds"], {"versionStartIncluding": "158.0.8127.101", "versionEndExcluding": _FIX})
        self.assertEqual(first["installedVersion"], "158.0.8127.101")
        self.assertEqual(first["versionScheme"], "numeric")
        self.assertEqual(second["exactVersion"], "159.0.0.0")
        self.assertEqual(second["bounds"], {})
        self.assertNotEqual(first["path"], second["path"])


class PackageAndLifecycleTests(unittest.TestCase):
    def test_explicit_package_identity_with_independent_sources_and_fixed_bound(self):
        for ecosystem, name, alias in (("pypi", "urllib3", "pip"), ("npm", "lodash", "npm")):
            advisory_id = "CVE-2099-5710"
            osv = {"id": "GHSA-1234-5678-abcd", "aliases": [advisory_id], "affected": [
                {"package": {"ecosystem": ecosystem, "name": name}, "ranges": [
                    {"type": "ECOSYSTEM", "events": [{"introduced": "0"}, {"fixed": "2.0.0"}]}]}]}
            gh = {"ghsa_id": osv["id"], "type": "reviewed", "cve_id": advisory_id, "vulnerabilities": [
                {"package": {"ecosystem": alias, "name": name}, "vulnerable_version_range": "< 2.0.0",
                 "first_patched_version": "2.0.0"}]}
            for importer, data in ((osv_records, osv), (github_records, gh)):
                with self.subTest(ecosystem=ecosystem, importer=importer.__name__), TemporaryDirectory() as folder:
                    (key, advisory), = importer(data)
                    self.assertEqual((key, advisory["id"]), (f"{ecosystem}:{name}", advisory_id))
                    for version, state in (("1.9.9", Status.AFFECTED), ("2.0.0", Status.NOT_AFFECTED)):
                        item = {"displayName": name, "displayVersion": version, "publisher": "Fixture",
                                "source": "PACKAGE_MANIFEST", "scope": "USER", "packageUrl": f"pkg:{ecosystem}/{name}@{version}"}
                        path = Path(folder) / "unknown"
                        product, = build_inventory([item], path).products
                        identity = discovery_identity(product, "Windows 11")
                        self.assertEqual(identity.package, key)
                        outcome = advisory_outcome(identity, advisory)
                        self.assertEqual(outcome[0] if outcome else Status.NOT_AFFECTED, state)
                        for wrong in ({**item, "source": "HKLM_UNINSTALL"}, {**item, "packageUrl": item["packageUrl"] + ".1"}):
                            other, = build_inventory([wrong], path).products
                            self.assertIsNone(discovery_identity(other, "Windows 11"))

    def test_exact_runtime_lifecycle_scope(self):
        repo = LifecycleRepository()
        for vendor, name, version, status in (
            ("Microsoft Corporation", "PowerShell 7-x64", "7.4.10.0", LifecycleStatus.OUT_OF_SUPPORT),
            ("Microsoft Corporation", "PowerShell 7-preview-x64", "7.4.10.0", LifecycleStatus.NOT_EVALUATED),
            ("Microsoft Corporation", "PowerShell 7 x64", "7.4.10.0", LifecycleStatus.OUT_OF_SUPPORT),
            ("Microsoft Corporation", "Windows PowerShell", "5.1.0", LifecycleStatus.NOT_EVALUATED),
            ("Python Software Foundation", "Python 3.9.13 (64-bit)", "3.9.13150.0", LifecycleStatus.OUT_OF_SUPPORT),
            ("Python Software Foundation", "Python 3.9.13 Core Interpreter (64-bit)", "3.9.13150.0", LifecycleStatus.NOT_EVALUATED),
        ):
            with self.subTest(name=name), TemporaryDirectory() as folder:
                product = normalize_software(vendor, name, version, unknown_products_path=Path(folder) / "unknown")
                self.assertEqual(repo.assess(product, assessed_on=date(2026, 12, 19)).status, status)


class RefreshAndPublicCacheTests(unittest.TestCase):
    def test_refresh_publishes_atomically_one_worker_and_keeps_old_on_bad_data_or_cancel(self):
        staged, advance = Event(), Event()
        response = ["valid"]
        name = "MSRC"
        file = SOURCE_FILES[name]
        document = {"schema": 1, "provider": name, "snapshotAt": _NOW.isoformat(),
                    "revision": "b" * 40, "archiveSha256": "c" * 64, "products": {"edge": [
                        {"id": "CVE-2099-5760", "targets": [{"scheme": "numeric", "maximum": "150.0.0.0"}]}]}}
        with TemporaryDirectory() as folder:
            root = Path(folder)
            bundled = root / "bundled"
            bundled.mkdir()
            (bundled / file).write_bytes(gzip.compress(json.dumps({**document, "revision": "a" * 40,
                "snapshotAt": (_NOW - timedelta(days=30)).isoformat()}).encode()))

            def provider(name, inputs, out, now):
                (out / file).write_bytes(gzip.compress(json.dumps(document).encode()) if response[0] == "valid" else b"broken")
                staged.set()
                advance.wait(5)
                inputs.check()

            refresh = IntelligenceRefresh(root / "refresh", bundled=bundled, providers=(name,),
                                          now=lambda: _NOW, refresh_provider=provider)
            self.assertTrue(refresh.start())
            self.assertTrue(staged.wait(5))
            self.assertFalse(refresh.start(force=True))
            self.assertEqual(refresh.snapshot_directory(), bundled)
            self.assertEqual(next(row for row in refresh.status()["sources"] if row["provider"] == name)["state"], "STALE")
            already_running = ProductDiscovery(refresh.snapshot_directory(), now=_NOW)
            advance.set()
            refresh._worker.join(5)
            revision = refresh.snapshot_directory()
            self.assertNotEqual(revision, bundled)
            self.assertEqual(already_running.snapshots[name]["revision"], "a" * 40)
            self.assertFalse(refresh.start())
            self.assertEqual(next(row for row in refresh.status()["sources"] if row["provider"] == name)["state"], "FRESH")
            response[0] = "invalid"
            self.assertTrue(refresh.start(force=True))
            refresh._worker.join(5)
            self.assertEqual(next(row for row in refresh.status()["sources"] if row["provider"] == name)["lastAttempt"], "FAILED")
            self.assertEqual(refresh.snapshot_directory(), revision)
            advance.clear()
            staged.clear()
            self.assertTrue(refresh.start(force=True))
            self.assertTrue(staged.wait(5))
            refresh.stop()
            advance.set()
            refresh._worker.join(5)
            self.assertEqual(refresh.snapshot_directory(), revision)
            self.assertEqual(next(row for row in refresh.status()["sources"] if row["provider"] == name)["lastAttempt"], "CANCELLED")

    def test_bounded_http_retry_offline_digest_timeout_and_fixed_origins(self):
        def response(status, data=b'{"public":true}'):
            result = MagicMock(status_code=status, headers={}, links={})
            result.__enter__.return_value = result
            result.iter_content.return_value = [data]
            if status >= 400:
                result.raise_for_status.side_effect = requests.HTTPError(str(status))
            return result

        url = "https://api.github.com/advisories"
        with TemporaryDirectory() as folder:
            path = Path(folder)
            for transient in (429, 503):
                with patch("cve.advisory_refresh.requests.get", side_effect=[response(transient), response(200)]) as get, patch("cve.advisory_refresh.time.sleep"):
                    raw, _ = PublicInputs(path, False).get(url, "public")
                    self.assertEqual(get.call_count, 2)
                    self.assertFalse(get.call_args.kwargs["allow_redirects"])
            self.assertEqual(PublicInputs(path, True).get(url, "public")[0], raw)
            (path / "public.body").write_bytes(b"modified")
            with self.assertRaises(ValueError):
                PublicInputs(path, True).get(url, "public")
            with self.assertRaises(ValueError):
                PublicInputs(path, False).get("https://api.github.com.example.invalid/advisories", "public")
            with patch("cve.advisory_refresh.requests.get", side_effect=requests.Timeout):
                with self.assertRaises(requests.Timeout):
                    PublicInputs(path, False).get(url, "public")
            with patch("cve.advisory_refresh.requests.get", return_value=response(404)) as get:
                with self.assertRaises(requests.HTTPError):
                    PublicInputs(path, False).get(url, "public")
                self.assertEqual(get.call_count, 1)

    def test_public_page_reuse_keeps_platform_decision_and_ttl_local(self):
        with TemporaryDirectory() as folder:
            cancel = Event()
            cache = NvdCache(Path(folder) / "nvd.sqlite3")
            query = {"cpeName": _CANDIDATE.cpe_name}
            key = cache.make_key(NVD_CVE_ENDPOINT, {**query, "startIndex": 0, "resultsPerPage": 2000})
            data = {"totalResults": 1, "startIndex": 0, "vulnerabilities": [{"cve": _nvd_record()}]}
            cache.set(key, NVD_CVE_ENDPOINT, query, data, 1)
            with requests.Session() as session:
                client = NvdClient(cache=cache, session=session, reuse_public_candidates=True, cancel_event=cancel)
                software = normalize_software("Google LLC", "Google Chrome", "149.0.7827.197")
                for env, state in ((_WINDOWS, Status.NOT_AFFECTED), (_LINUX, Status.AFFECTED)):
                    (record,), _ = client.get_cve_records(query)
                    self.assertEqual(evaluate_applicability_result(software, _CANDIDATE, record, env).status, state)
                self.assertEqual(client.metrics["publicQueryHits"], 1)
                self.assertEqual(client.metrics["nvdPages"], 1)
                cancel.set()
                with self.assertRaises(CveScanCancelled):
                    client.get_cve_records(query)
                cancel.clear()
                with patch("cve.client.time.time", return_value=time.time() + 7200):
                    client.get_cve_records(query)
                self.assertEqual(client.metrics["publicQueryMisses"], 2)


class ReportAndRegistryTests(unittest.TestCase):
    def test_temp_subclass_with_strong_reference_is_excluded(self):
        class TemporaryRule(BaseRule):
            metadata = _metadata("TEST-5706")
            def check(self, data, context):
                return []

        retained = [TemporaryRule]
        before = [rule.metadata.id for rule in load_registry().get_all()]
        self.assertNotIn(retained[0].metadata.id, before)
        self.assertGreaterEqual(len(before), 62)
        self.assertEqual(before, [rule.metadata.id for rule in load_registry().get_all()])

    def test_explicit_planned_count_only(self):
        self.assertEqual(planned_endpoint_count(3), 3)
        self.assertEqual(planned_endpoint_count("1"), 1)
        for value in (0, None, False, 2.9, "-2", " 3", "1.0", []):
            self.assertIsNone(planned_endpoint_count(value))
