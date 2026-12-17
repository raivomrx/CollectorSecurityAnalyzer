"""Use Microsoft release metadata to keep .NET version schemes distinct."""

from functools import lru_cache
import json
from pathlib import Path
import re


RELEASE_CATALOG = Path(__file__).with_name("dotnet_release_security.json")
SDK_TITLE = re.compile(r"Microsoft \.NET (?:Core )?SDK\s*(?:-\s*)?(?P<release>\d+\.\d+\.\d+) \((?P<arch>x86|x64|arm64)\)", re.I)
RUNTIME_COMPONENTS = {
    "dotnet-runtime": "runtime", "dotnet-desktop": "windowsdesktop", "dotnet-aspnet": "aspnetcore-runtime",
}
_VERSION = re.compile(r"([0-9]{1,4})\.([0-9]{1,4})\.([0-9]{1,5})")


@lru_cache(maxsize=1)
def release_catalog():
    try:
        document = json.loads(RELEASE_CATALOG.read_bytes())
        return document["channels"] if document.get("schema") == 1 else {}
    except (OSError, ValueError, KeyError):
        return {}


def stable_parts(version):
    match = _VERSION.fullmatch(version) if isinstance(version, str) else None
    return tuple(map(int, match.groups())) if match else None


def sdk_band(version):
    parts = stable_parts(version)
    return parts[2] // 100 if parts and parts[2] >= 100 else None


def runtime_family(name):
    label = name.strip().casefold()
    if re.match(r"microsoft (?:\.net )?windows desktop runtime(?:\s|$)", label):
        return "dotnet-desktop"
    if re.match(r"microsoft \.net runtime(?:\s|$)", label):
        return "dotnet-runtime"
    if re.match(r"microsoft asp\.net core(?:\s|$)", label) and ("shared framework" in label or "runtime" in label):
        return "dotnet-aspnet"
    return None


def is_published_windows_runtime(family, version, architecture):
    parts = stable_parts(version)
    if not parts or family not in RUNTIME_COMPONENTS:
        return False
    branch = f"{parts[0]}.{parts[1]}"
    return any(component.get("version") == version and (not architecture or architecture in component["windows"])
               for release in release_catalog().get(branch, {}).get("releases", [])
               if (component := release["components"].get(RUNTIME_COMPONENTS[family])))


def windows_fixed_release(family, build, cve, architecture):
    """An SDK build can name a Runtime fix only via a CVE-listed Windows release."""
    parts = stable_parts(build)
    if not parts:
        return None, None
    branch = f"{parts[0]}.{parts[1]}"
    sdk = sdk_band(build)
    if family == "dotnet-sdk":
        return (build, None) if sdk else (None, None)
    if not sdk:
        return build, None
    releases = release_catalog().get(branch, {}).get("releases", [])
    for release in releases:
        if build not in release["sdks"] or cve not in release["cves"]:
            continue
        component = release["components"].get(RUNTIME_COMPONENTS[family], {})
        if component.get("version") and (architecture is None or architecture in component["windows"]):
            return component["version"], release["source"]
    return None, None
