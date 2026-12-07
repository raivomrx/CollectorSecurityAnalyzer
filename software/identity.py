"""Identity of reconciled installation evidence within one endpoint."""

import hashlib
import json

from software.models import SoftwareProduct


def canonical_family(vendor: str, product: str) -> tuple[str, str]:
    """Group product families without borrowing version or installation evidence."""

    return vendor.casefold(), product.casefold()


def installation_key(software: SoftwareProduct) -> str:
    """Identify an installation and its version/identity evidence, independent of order."""

    trace = software.normalization_trace
    identity = (
        software.vendor.casefold(),
        software.product.casefold(),
        software.version,
        software.scope,
        software.source,
        software.uninstall_key,
        software.install_location,
        software.install_date.isoformat() if software.install_date else None,
        software.architecture,
        trace.get("rawArchitecture", software.architecture),
        trace.get("architectureSource"),
        trace.get("packageIdentity"),
        trace.get("version"),
        canonical_family(software.normalized_vendor, software.normalized_product),
        software.normalized_version,
        software.identity_source,
        software.normalization_status,
        software.confidence,
        software.discovery_eligible,
    )
    encoded = json.dumps(identity, sort_keys=True, ensure_ascii=False, separators=(",", ":"))
    # Report anchors must not expose the underlying uninstall key or path.
    return "instance-" + hashlib.sha256(encoded.encode("utf-8")).hexdigest()
