"""Chrome advisory scope and patch-boundary regressions."""

from dataclasses import replace
from pathlib import Path
import tempfile
import unittest

from cve.applicability import evaluate_applicability_result
from cve.models import ApplicabilityStatus as Status, CpeCandidate, CpeMatchStatus
from cve.parser import parse_cve_record
from cve.service import CveService
from software.inventory import build_inventory
from software.normalizer import normalize_software


_CPE = "cpe:2.3:a:google:chrome:*:*:*:*:*:*:*:*"
_FIX = "158.0.8127.107"
_CANDIDATE = CpeCandidate(_CPE, "Google Chrome", "google", "chrome", None, False, 100, CpeMatchStatus.EXACT, "LOCAL")
_ADVISORY = "https://chromereleases.googleblog.com/2026/12/stable-channel-update-for-desktop.html"
_WINDOWS = {"OS": "Windows 11"}
_LINUX = {"OS": "Linux"}


def _nvd_record(cve="CVE-2026-141700", text="Issue in Linux Toolkit Theming in Google Chrome prior to 158.0.8127.107."):
    # Minimal applicability projection of the public record. The NVD CPE omits OS scope.
    return {"id": cve, "sourceIdentifier": "chrome-cve-admin@google.com", "vulnStatus": "Analyzed",
            "references": [{"url": _ADVISORY}], "descriptions": [{"lang": "en", "value": text}],
            "configurations": [{"nodes": [{"operator": "OR", "negate": False, "cpeMatch": [
                {"vulnerable": True, "criteria": _CPE, "versionEndExcluding": _FIX},
            ]}]}]}


class ChromeScopeTests(unittest.TestCase):
    def test_linux_toolkit_on_windows_linux_and_unknown_os(self):
        record = parse_cve_record(_nvd_record())
        product = normalize_software("Google LLC", "Google Chrome", "149.0.7827.197")
        for os, expected, code in ((_WINDOWS, Status.NOT_AFFECTED, "PLATFORM_MISMATCH_CONFIRMED"),
                (_LINUX, Status.AFFECTED, "VERSION_MATCH"), ({}, Status.NOT_EVALUATED, "PLATFORM_UNKNOWN")):
            with self.subTest(os=os):
                result = evaluate_applicability_result(product, _CANDIDATE, record, os)
                self.assertEqual((result.status, result.reason_code), (expected, code))
                self.assertIn("Chrome CNA", result.reason)
        unknown = evaluate_applicability_result(product, _CANDIDATE, record, {})
        self.assertTrue(unknown.has_vulnerable_match)

    def test_fixed_version_is_exclusive_and_os_alone_does_not_confirm(self):
        record = parse_cve_record(_nvd_record())
        for version, expected in (("158.0.8127.106", Status.AFFECTED), (_FIX, Status.NOT_AFFECTED),
                                  ("158.0.8127.108", Status.NOT_AFFECTED), ("159.0.8154.108", Status.NOT_AFFECTED)):
            product = normalize_software("Google LLC", "Google Chrome", version)
            with self.subTest(version=version):
                result = evaluate_applicability_result(product, _CANDIDATE, record, _LINUX)
                self.assertEqual(result.status, expected)
                if expected == Status.NOT_AFFECTED:
                    self.assertEqual(result.reason_code, "VERSION_OUTSIDE_RANGE")

    def test_trusted_explicit_platform_and_no_exclusion_from_unscoped_or_untrusted_text(self):
        with tempfile.TemporaryDirectory() as folder:
            product = normalize_software("Google LLC", "Google Chrome", "149.0.7827.197",
                                         unknown_products_path=Path(folder) / "unmapped.log")
            explicit = parse_cve_record(_nvd_record(text="Issue in Google Chrome on Linux prior to 158.0.8127.107."))
            unrelated = parse_cve_record(_nvd_record(text="Issue in V8 in Google Chrome prior to 158.0.8127.107. Linux was used for testing."))
            self.assertEqual(evaluate_applicability_result(product, _CANDIDATE, explicit, _WINDOWS).status, Status.NOT_AFFECTED)
            for record in (unrelated, replace(explicit, source_identifier="untrusted@example.invalid"),
                           replace(explicit, references=["https://chromereleases.googleblog.com.example.invalid/2026/12/update.html"])):
                self.assertEqual(evaluate_applicability_result(product, _CANDIDATE, record, _WINDOWS).status, Status.AFFECTED)

    def test_structured_platform_prerequisite_still_has_to_match(self):
        raw = _nvd_record()
        raw["configurations"][0]["nodes"][0]["cpeMatch"][0]["criteria"] = "cpe:2.3:a:google:chrome:*:*:*:*:*:linux:*:*"
        product = normalize_software("Google LLC", "Google Chrome", "149.0.7827.197")
        result = evaluate_applicability_result(product, _CANDIDATE, parse_cve_record(raw), _WINDOWS)
        self.assertEqual((result.status, result.reason_code), (Status.NOT_AFFECTED, "PLATFORM_MISMATCH_CONFIRMED"))

    def test_same_frozen_candidates_before_and_after_update(self):
        class FrozenNvd:
            def get_cves(self, params):
                return [{"cve": _nvd_record()}, {"cve": _nvd_record("CVE-2099-5401", "Issue in Google Chrome before the fixed release.")}]

        class ChromeResolver:
            def resolve(self, software):
                return _CANDIDATE

        with tempfile.TemporaryDirectory() as folder:
            service = CveService(client=FrozenNvd(), resolver=ChromeResolver())
            for version, expected in (("149.0.7827.197", ["CVE-2099-5401"]), ("159.0.8154.108", [])):
                inventory = build_inventory([{"displayName": "Google Chrome", "publisher": "Google LLC", "displayVersion": version}],
                                            Path(folder) / "unmapped.log")
                result = service.scan_inventory(inventory, _WINDOWS)
                applicable = [item.cve.cve_id for item in result.assessments if item.applicability == Status.AFFECTED]
                self.assertEqual(applicable, expected)
                self.assertEqual(result.product_evaluations[0].records_received, 2)
