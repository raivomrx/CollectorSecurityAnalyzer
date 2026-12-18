"""Reviewed product aliases for independent advisory discovery on Windows."""

from dataclasses import dataclass
import re

from cve.environment import architecture_identity, os_identity
from cve.vendor_identity import registration_family
from software.dotnet_releases import SDK_TITLE
from software.ecosystem import CATALOG, VERSION_SCHEMES, exact_package_url
from software.models import SoftwareProduct
from software.package_identity import DOTNET_TITLE
from software.version import VersionEvidence, installed_version_evidence


@dataclass(frozen=True, slots=True)
class DiscoveryIdentity:
    family: str
    version: VersionEvidence
    architecture: str | None
    operating_system: str
    package: str | None = None


_MICROSOFT_NAMES = {
    "visual studio code": "vscode",
    "visual studio code insiders": "vscode-insiders",
    "visual studio code - insiders": "vscode-insiders",
    "edge webview2 runtime": "webview2",
    "edge": "edge",
    "onedrive": "onedrive",
}
_DOTNET_PACKAGES = {
    "dotnet-runtime": "Microsoft.NETCore.App.Runtime",
    "dotnet-desktop": "Microsoft.WindowsDesktop.App.Runtime",
    "dotnet-aspnet": "Microsoft.AspNetCore.App.Runtime",
}
NUGET_RUNTIME_PACKAGES = {
    f"{name}.win-{arch}".casefold(): (family, arch)
    for family, name in _DOTNET_PACKAGES.items() for arch in ("x86", "x64", "arm64")
}
PACKAGE_KEYS = frozenset({*NUGET_RUNTIME_PACKAGES, *(f"{ecosystem}:{name}" for ecosystem, names in CATALOG.items() for name in names)})
_ASPNET = re.compile(r"microsoft asp\.net core (?P<release>[0-9]+\.[0-9]+\.[0-9]+) - shared framework \((?P<arch>x64|x86|arm64)\)", re.I)
_VC_REDIST = re.compile(r"microsoft visual c\+\+ (?P<years>20[0-9]{2}(?:-20[0-9]{2})?) redistributable \((?P<arch>x86|x64|arm64)\)(?: - [0-9.]+)?", re.I)
_VC_UNIFIED = frozenset({"2015", "2017", "2019", "2022", "2015-2019", "2015-2022", "2015-2026"})
MSRC_FAMILIES = frozenset({"vscode", "vscode-insiders", "edge", "webview2", "onedrive", "vc-redist-14", "dotnet-sdk", *_DOTNET_PACKAGES})
_CNA_FAMILIES = {
    ("microsoft", "microsoft", "visual studio code"): "vscode",
    ("microsoft", "microsoft", "visual studio code - insiders"): "vscode-insiders",
    ("microsoft", "microsoft", "microsoft edge webview2 runtime"): "webview2",
    ("microsoft", "microsoft", "microsoft onedrive"): "onedrive",
    ("microsoft", "microsoft", "onedrive for windows"): "onedrive",
    ("wazuh", "wazuh", "wazuh agent"): "wazuh-agent",
    ("wazuh", "wazuh, inc.", "wazuh agent"): "wazuh-agent",
    ("vulncheck", "wazuh", "wazuh-agent"): "wazuh-agent",
    ("psf", "python software foundation", "cpython"): "cpython",
    ("psf", "python software foundation", "python"): "cpython",
    ("nodejs", "node.js", "node.js"): "nodejs",
    ("nodejs", "node.js foundation", "node.js"): "nodejs",
    ("nodejs", "openjs foundation", "node.js"): "nodejs",
    ("nodejs", "the node.js project", "node.js"): "nodejs",
}
CNA_FAMILIES = frozenset(_CNA_FAMILIES.values())


def cna_family(authority: str, vendor: str, product: str) -> str | None:
    """Look up an exact advisory publisher, vendor and product combination."""
    return _CNA_FAMILIES.get((authority.strip().casefold(), vendor.strip().casefold(), product.strip().casefold()))


def discovery_identity(software: SoftwareProduct, operating_system: str | None) -> DiscoveryIdentity | None:
    """Recognize a Windows installation from its publisher and exact registration."""
    os = os_identity(operating_system)
    if not os or os[0] != "windows" or not operating_system:
        return None
    if software.source == "PACKAGE_MANIFEST" and software.scope in {"MACHINE", "USER"}:
        observation = software.normalization_trace.get("packageObservation", {})
        if package := exact_package_url(observation.get("url"), software.version, software.product):
            key, ecosystem = package
            return DiscoveryIdentity(ecosystem, VersionEvidence(software.version, software.version,
                VERSION_SCHEMES[ecosystem], "PACKAGE_MANIFEST_PURL"), architecture_identity(software.architecture), operating_system, key)
        return None
    if (software.source, software.scope) not in {
        ("HKLM_UNINSTALL", "MACHINE"), ("HKLM_WOW6432_UNINSTALL", "MACHINE"),
        ("HKCU_UNINSTALL", "USER"),
    }:
        return None
    if not software.uninstall_key or software.scope not in {"MACHINE", "USER"}:
        return None
    vendor = software.vendor.casefold()
    name = software.product.casefold()
    evidence = installed_version_evidence(software)
    family = None
    arch = architecture_identity(software.architecture)
    package = None
    if vendor in {"microsoft", "microsoft corporation", "microsoft corp."}:
        label = re.sub(r" \((?:user|system)\)$", "", name.removeprefix("microsoft "))
        family = _MICROSOFT_NAMES.get(label)
        if match := DOTNET_TITLE.fullmatch(name):
            runtime = match["family"].casefold()
            if runtime in {"windows desktop runtime", ".net windows desktop runtime", ".net runtime"}:
                family = "dotnet-runtime" if runtime == ".net runtime" else "dotnet-desktop"
        elif match := _ASPNET.fullmatch(name):
            family = "dotnet-aspnet"
        elif match := SDK_TITLE.fullmatch(name):
            family = "dotnet-sdk"
        elif (match := _VC_REDIST.fullmatch(name)) and match["years"] in _VC_UNIFIED:
            family = "vc-redist-14"
        if match and family in _DOTNET_PACKAGES:
            if not evidence.reason and evidence.interpreted == match["release"] and arch in {None, match["arch"]}:
                arch = match["arch"]
                package = f"{_DOTNET_PACKAGES[family]}.win-{arch}".casefold()
        elif match and family == "vc-redist-14" and arch in {None, match["arch"]}:
            arch = match["arch"]
    elif vendor in {"node.js foundation", "node.js contributors", "openjs foundation"} and name == "node.js":
        family = "nodejs"
    elif vendor in {"wazuh", "wazuh, inc.", "wazuh inc."} and name == "wazuh agent":
        family = "wazuh-agent"
    elif vendor == "python software foundation" and re.fullmatch(
        r"python 3\.\d{1,2}\.\d{1,2}(?:(?:a|b|rc)\d{1,2})?(?: \((?:32-bit|64-bit|arm64)\))?",
        name,
    ):
        family = "cpython"
    if not family:
        family = registration_family(vendor, name, software.version)
    if not family:
        return None
    return DiscoveryIdentity(family, evidence, arch, operating_system, package)
