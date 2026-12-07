"""Verify Windows Desktop Runtime packages against Microsoft installer metadata."""

import json
import re
from functools import lru_cache
from pathlib import Path

CATALOG = Path(__file__).with_name("dotnet_package_metadata.json")
DOTNET_TITLE = re.compile(
    r"Microsoft (?P<family>(?:\.NET )?Windows Desktop Runtime|\.NET Host FX Resolver|\.NET Host|\.NET Runtime)"
    r"\s*(?:-\s*)?(?P<release>\d+\.\d+\.\d+) \((?P<arch>x86|x64|arm64)\)", re.I,
)
_PRODUCT_CODE = re.compile(r"(?:^|\\)(\{[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}\})$", re.I)
ROLE_BY_FAMILY = {
    "windows desktop runtime": {"DESKTOP_BUNDLE", "DESKTOP_RUNTIME"},
    ".net runtime": {"CORE_RUNTIME"},
    ".net host": {"HOST"},
    ".net host fx resolver": {"HOST_RESOLVER"},
}


@lru_cache(maxsize=1)
def _catalog():
    return json.loads(CATALOG.read_bytes())


def dotnet_package_identity(software):
    """Use a stable product code plus exact publisher, release, role and build."""
    title = DOTNET_TITLE.fullmatch(software.product)
    if not title or software.vendor.casefold() != "microsoft corporation":
        return None
    code = _PRODUCT_CODE.search(software.uninstall_key or "")
    if not code or software.scope.upper() != "MACHINE":
        return None
    release, arch = title["release"], title["arch"].lower()
    catalog = _catalog().get(release, {})
    package = catalog.get("packages", {}).get(code[1].lower())
    family = title["family"].casefold().replace(".net windows", "windows")
    if (not package or package["version"] != software.version
            or package["role"] not in ROLE_BY_FAMILY[family] or catalog["architecture"] != arch):
        return None
    return {"role": package["role"], "release": release, "architecture": arch,
            "source": catalog["source"], "method": "MICROSOFT_BURN_PACKAGE_PRODUCT_CODE"}
