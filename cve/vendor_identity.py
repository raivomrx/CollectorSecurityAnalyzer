"""Reviewed Windows registration and advisory identities for vendor discovery."""

import re


DELL_PRODUCTS = {
    "dell command update (dcu)": "dell-command-update",
    "dell command | update": "dell-command-update",
    "dell command update": "dell-command-update",
    "dell command | update for windows universal": "dell-command-update-universal",
    "dell command update for windows universal": "dell-command-update-universal",
    "dell supportassist": "dell-supportassist",
    "dell supportassist for home pcs": "dell-supportassist-home",
    "dell supportassist for business pcs": "dell-supportassist-business",
    "dell supportassist remediation": "dell-supportassist-remediation",
    "dell supportassist os recovery": "dell-supportassist-os-recovery",
    "supportassist os recovery": "dell-supportassist-os-recovery",
    "dell supportassist os recovery plugin": "dell-supportassist-os-recovery-plugin",
    "dell supportassist os recovery plugin for dell update": "dell-supportassist-os-recovery-plugin",
    "dell pair": "dell-pair",
    "dell power manager service": "dell-power-manager-service",
    "dell digital delivery services": "dell-digital-delivery-services",
    "dell core services": "dell-core-services",
    "dell trusted device": "dell-trusted-device",
    "dell optimizer": "dell-optimizer",
    "dell inventory collector client": "dell-inventory-collector",
    "inventory collector client": "dell-inventory-collector",
}
NVIDIA_PRODUCTS = {
    "nvidia app": "nvidia-app",
    "nvidia geforce experience": "nvidia-geforce-experience",
    "geforce experience": "nvidia-geforce-experience",
    "nvidia graphics driver": "nvidia-display-driver",
    "nvidia gpu display driver": "nvidia-display-driver",
    "gpu display driver": "nvidia-display-driver",
    "nvidia frameview sdk": "nvidia-frameview-sdk",
}
DELL_VENDORS = frozenset({"dell", "dell inc.", "dell inc", "dell technologies", "dell computer corporation"})
NVIDIA_VENDORS = frozenset({"nvidia", "nvidia corporation", "nvidia corp."})

# These are public catalog queries shared by every refresh. Keep the scope small
# enough to finish paging without sending any observed software to ENISA.
EUVD_QUERIES = (("Node.js", "Node.js"), ("Dell Command Update", ""),
                ("Dell Pair", ""), ("NVIDIA App", ""), ("GeForce Experience", ""),
                ("Dell SupportAssist OS Recovery", ""), ("Dell SupportAssist Remediation", ""), ("NVIDIA FrameView SDK", ""))
EUVD_FAMILIES = frozenset({"nodejs", "dell-command-update", "dell-command-update-universal", "dell-pair",
                           "nvidia-app", "nvidia-geforce-experience", "nvidia-frameview-sdk",
                           "dell-supportassist-remediation", "dell-supportassist-os-recovery", "dell-supportassist-os-recovery-plugin"})


def advisory_family(vendor, product):
    vendor, product = vendor.strip().casefold(), product.strip().casefold()
    if vendor in DELL_VENDORS:
        return DELL_PRODUCTS.get(product)
    if vendor in NVIDIA_VENDORS:
        return NVIDIA_PRODUCTS.get(product)
    if vendor in {"nodejs", "node.js", "node.js foundation", "openjs foundation"} and product in {"node", "node.js"}:
        return "nodejs"
    return None


def registration_family(vendor, product, version):
    if vendor not in DELL_VENDORS | NVIDIA_VENDORS:
        return None
    name = product.removesuffix(" " + version.casefold()) if re.fullmatch(r"\d+(?:\.\d+){1,3}", version) else product
    return advisory_family(vendor, name)
