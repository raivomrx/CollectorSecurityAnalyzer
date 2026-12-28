"""Version parsing and comparison helpers."""

from __future__ import annotations

import re
from dataclasses import dataclass
from functools import lru_cache
from typing import Any

from software.models import ParsedVersion
from software.dotnet_releases import SDK_TITLE, sdk_band
from software.package_identity import DOTNET_TITLE, dotnet_package_identity

_VERSION_PART_RE = re.compile(r"\d+")
_NUMERIC = re.compile(r"[0-9]{1,12}(?:\.[0-9]{1,12}){0,3}")
_CPYTHON = re.compile(r"(3\.[0-9]{1,2}\.[0-9]{1,2})(?:(a|b|rc)([0-9]{1,2}))?")
_MSI = re.compile(r"(3\.[0-9]{1,2})\.([0-9]{3,5})(?:\.0)?")
_PYTHON_TITLE = re.compile(
    r"Python (3\.[0-9]{1,2}\.[0-9]{1,2}(?:(?:a|b|rc)[0-9]{1,2})?)"
    r"(?: (Core Interpreter|Documentation|Executables|Development Libraries|Standard Library|Test Suite|Tcl/Tk Support|pip Bootstrap))?"
    r"(?: \((32-bit|64-bit|ARM64)\))?", re.I)
_PUTTY_TITLE = re.compile(r"PuTTY release (0\.\d{2,3})(?: \((?:32|64)-bit\))?", re.I)
_SEMVER = re.compile(r"((?:0|[1-9][0-9]{0,11})(?:\.(?:0|[1-9][0-9]{0,11})){2})(?:-([0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*))?(?:\+[0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*)?")
_OPENSSL = re.compile(r"(1\.[0-9]{1,3}\.[0-9]{1,3})([a-z]{0,4})")
_JAVA8_TITLE = re.compile(r"Java 8(?: Update ([1-9][0-9]{0,4}))?(?: \((?:32|64)-bit\))?", re.I)
_JAVA8_MSI = re.compile(r"8\.0\.([1-9][0-9]{0,4})0\.[0-9]{1,4}")
_JAVA8_RELEASE = re.compile(r"(?:1\.8\.0_|8u)([1-9][0-9]{0,4})(?:-b[0-9]{1,4})?", re.I)


@dataclass(frozen=True, slots=True)
class VersionComparison:
    order: int | None
    reason: str | None = None


@dataclass(frozen=True, slots=True)
class VersionEvidence:
    raw: str
    interpreted: str | None
    scheme: str
    source: str
    reason: str | None = None


def version_evidence(vendor: str, product: str, version: str) -> VersionEvidence:
    """Use raw publisher/title evidence for product-specific version schemes."""

    if not version:
        return VersionEvidence(version, None, "numeric", "DISPLAY_VERSION", "VERSION_UNAVAILABLE")
    if vendor.casefold() == "simon tatham" and (putty := _PUTTY_TITLE.fullmatch(product)):
        release = putty[1]
        if version in {release, release + ".0", release + ".0.0"}:
            return VersionEvidence(version, release, "numeric", "PUTTY_WINDOWS_RELEASE")
        return VersionEvidence(version, None, "numeric", "PUTTY_WINDOWS_RELEASE", "VERSION_SOURCE_CONFLICT")
    if title := SDK_TITLE.fullmatch(product):
        release = title["release"]
        if vendor.casefold() in {"microsoft", "microsoft corporation"} and sdk_band(release) and version in {release, release + ".0"}:
            return VersionEvidence(version, release, "dotnet-release", "DOTNET_SDK_DISPLAY_VERSION")
        return VersionEvidence(version, None, "dotnet-release", "DOTNET_SDK_DISPLAY_VERSION", "VERSION_SOURCE_CONFLICT")
    if title := DOTNET_TITLE.fullmatch(product):
        release = title["release"]
        if vendor.casefold() not in {"microsoft", "microsoft corporation"}:
            return VersionEvidence(version, None, "numeric", "DOTNET_DESKTOP_RUNTIME", "VERSION_SOURCE_CONFLICT")
        if _NUMERIC.fullmatch(version) and (
            version == release or (version.count(".") == 3 and version.rsplit(".", 1)[0] == release)
        ):
            return VersionEvidence(version, release, "semver", "DOTNET_DESKTOP_RELEASE_DISPLAY_VERSION")
        # A three-field MSI product version may have a different major from
        # the runtime. No numeric ordering or title-only inference is valid.
        return VersionEvidence(version, None, "semver", "DOTNET_DESKTOP_PACKAGE_UNVERIFIED",
                               "VERSION_SOURCE_CONFLICT")
    if vendor.casefold() in {"node.js foundation", "node.js contributors", "openjs foundation"} and product.casefold() == "node.js":
        return VersionEvidence(version, version, "node-release", "NODEJS_RELEASE_VERSION")
    if vendor.casefold() == "python software foundation" and re.match(r"python(?:\s|$)", product, re.I):
        title = _PYTHON_TITLE.fullmatch(product)
        named = title[1].lower() if title else None
        msi = _MSI.fullmatch(version)
        if msi:
            micro, release = divmod(int(msi[2]), 1000)
            # CPython PCbuild/python.props and Tools/msi/msi.props at v3.12.4/v3.14.2.
            level, serial = divmod(release, 10)
            suffix = {10: "a", 11: "b", 12: "rc"}.get(level)
            decoded = f"{msi[1]}.{micro}"
            if suffix:
                decoded += f"{suffix}{serial}"
            if not named or not (suffix or release == 150) or not _CPYTHON.fullmatch(decoded):
                return VersionEvidence(version, None, "cpython", "CPYTHON_WINDOWS_MSI", "VERSION_SCHEME_UNSUPPORTED")
            if decoded != named:
                return VersionEvidence(version, None, "cpython", "CPYTHON_WINDOWS_MSI", "VERSION_SOURCE_CONFLICT")
            return VersionEvidence(version, decoded, "cpython", "CPYTHON_WINDOWS_MSI")
        if title:
            if not _CPYTHON.fullmatch(version):
                return VersionEvidence(version, None, "cpython", "DISPLAY_VERSION", "VERSION_SCHEME_UNSUPPORTED")
            if version != named:
                return VersionEvidence(version, None, "cpython", "DISPLAY_VERSION", "VERSION_SOURCE_CONFLICT")
            return VersionEvidence(version, version, "cpython", "DISPLAY_VERSION")
    if vendor.casefold() in {"openssl", "openssl software foundation"} and product.casefold() == "openssl" and _OPENSSL.fullmatch(version):
        return VersionEvidence(version, version, "openssl", "OPENSSL_LEGACY_RELEASE")
    if vendor.casefold() in {"oracle", "oracle corporation", "oracle america, inc."} and (title := _JAVA8_TITLE.fullmatch(product)):
        registration = _JAVA8_MSI.fullmatch(version)
        release = _JAVA8_RELEASE.fullmatch(version)
        if registration and title[1] == registration[1]:
            return VersionEvidence(version, f"8u{registration[1]}", "java8-update", "ORACLE_JRE8_REGISTRATION")
        if release and title[1] in {None, release[1]}:
            return VersionEvidence(version, f"8u{release[1]}", "java8-update", "ORACLE_JRE8_RELEASE")
        return VersionEvidence(version, None, "java8-update", "ORACLE_JRE8_REGISTRATION",
                               "VERSION_SOURCE_CONFLICT" if title[1] and (registration or release) else "VERSION_SCHEME_UNSUPPORTED")
    return VersionEvidence(version, version, "numeric", "DISPLAY_VERSION")


def python_registration(software):
    """Return the identified CPython MSI role, never infer an installation from a title alone."""
    title = _PYTHON_TITLE.fullmatch(software.product)
    if (not title or software.vendor.casefold() != "python software foundation"
            or not software.uninstall_key or software.source not in {"HKLM_UNINSTALL", "HKCU_UNINSTALL", "HKLM_WOW6432_UNINSTALL"}):
        return None
    version = installed_version_evidence(software)
    arch = {"32-bit": "x86", "64-bit": "x64", "arm64": "arm64"}.get((title[3] or "").casefold())
    if version.reason or not arch or arch != software.architecture:
        return None
    return title[2] or "Distribution"


def installed_version_evidence(software) -> VersionEvidence:
    if package := dotnet_package_identity(software):
        return VersionEvidence(software.version, package["release"], "dotnet-release", package["method"])
    return version_evidence(software.vendor, software.product, software.version)


def compare_applicability_versions(left: Any, right: Any, scheme: str = "numeric") -> VersionComparison:
    """Return an order only within a supported, explicitly selected scheme."""

    if not isinstance(left, str) or not isinstance(right, str) or not left or not right:
        return VersionComparison(None, "VERSION_INCOMPARABLE")
    if scheme == "numeric":
        lhs, rhs = _numeric_parts(left), _numeric_parts(right)
        if lhs is None or rhs is None:
            return VersionComparison(None, "VERSION_SCHEME_UNSUPPORTED")
        mixed_build_width = (len(lhs) == 4) != (len(rhs) == 4)
        lhs, rhs = (parts + (0,) * (4 - len(parts)) for parts in (lhs, rhs))
        if mixed_build_width and lhs[:3] == rhs[:3] and lhs[3] != rhs[3]:
            return VersionComparison(None, "VERSION_INCOMPARABLE")
    else:
        lhs, rhs = (_scheme_key(value, scheme) for value in (left, right))
        if lhs is None or rhs is None:
            return VersionComparison(None, "VERSION_SCHEME_UNSUPPORTED")
    return VersionComparison((lhs > rhs) - (lhs < rhs))


@lru_cache(maxsize=16384)
def _numeric_parts(value: str) -> tuple[int, ...] | None:
    return tuple(map(int, value.split("."))) if _NUMERIC.fullmatch(value) else None


@lru_cache(maxsize=4096)
def _scheme_key(value: str, scheme: str) -> tuple | None:
    if scheme == "java8-update":
        match = _JAVA8_RELEASE.fullmatch(value)
        return (int(match[1]),) if match else None
    if scheme == "pep440" and len(value) <= 128:
        from software.ecosystem import pep440_version
        return pep440_version(value)
    if scheme == "cpython" and (match := _CPYTHON.fullmatch(value)):
        return tuple(map(int, match[1].split("."))), {"a": 0, "b": 1, "rc": 2, None: 3}[match[2]], int(match[3] or 0)
    if scheme == "openssl" and (match := _OPENSSL.fullmatch(value)):
        return tuple(map(int, match[1].split("."))), len(match[2]), match[2]
    if scheme in {"dotnet-release", "node-release"} and re.fullmatch(r"[0-9]{1,6}\.[0-9]{1,6}", value):
        value += ".0"
    if scheme in {"semver", "dotnet-release", "node-release"} and len(value) <= 128 and (match := _SEMVER.fullmatch(value)):
        pre = match[2].split(".") if match[2] else []
        if any(token.isdigit() and len(token) > 1 and token.startswith("0") for token in pre):
            return None
        return tuple(map(int, match[1].split("."))), not pre, tuple(
            (0, int(token)) if token.isdigit() else (1, token) for token in pre
        )
    return None


def parse_version(value: Any) -> ParsedVersion:
    """Parse a software version into a comparable normalized form."""

    original = "" if value is None else str(value).strip()
    parts = tuple(int(part) for part in _VERSION_PART_RE.findall(original))
    normalized = ".".join(str(part) for part in parts)
    return ParsedVersion(original=original, parts=parts, normalized=normalized)


def normalize_version(value: Any) -> str:
    """Return the normalized software version string."""

    return parse_version(value).normalized


def compare_versions(left: Any, right: Any) -> int:
    """Compare two versions and return -1, 0, or 1."""

    parsed_left = parse_version(left)
    parsed_right = parse_version(right)
    if parsed_left < parsed_right:
        return -1
    if parsed_left > parsed_right:
        return 1
    return 0
