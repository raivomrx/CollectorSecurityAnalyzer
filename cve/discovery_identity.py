"""Reviewed product aliases for independent advisory discovery on Windows."""

from dataclasses import dataclass
import re

from cve.environment import architecture_identity, os_identity
from software.models import SoftwareProduct
from software.version import VersionEvidence, installed_version_evidence


@dataclass(frozen=True, slots=True)
class DiscoveryIdentity:
    family: str
    version: VersionEvidence
    architecture: str | None
    operating_system: str


_MICROSOFT_NAMES = {
    "visual studio code": "vscode",
    "visual studio code insiders": "vscode-insiders",
    "visual studio code - insiders": "vscode-insiders",
    "edge webview2 runtime": "webview2",
    "onedrive": "onedrive",
}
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
    if vendor in {"microsoft", "microsoft corporation", "microsoft corp."}:
        label = re.sub(r" \((?:user|system)\)$", "", name.removeprefix("microsoft "))
        family = _MICROSOFT_NAMES.get(label)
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
        return None
    return DiscoveryIdentity(family, evidence, architecture_identity(software.architecture), operating_system)
