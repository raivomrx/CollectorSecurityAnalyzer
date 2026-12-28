"""Software inventory builder."""

from __future__ import annotations

from dataclasses import replace
from collections.abc import Iterable, Mapping
from pathlib import Path
from typing import Any

from software.identity import installation_key
from software.ecosystem import exact_package_url
from software.models import SoftwareInventory, SoftwareProduct
from software.normalizer import DEFAULT_UNKNOWN_PRODUCTS_PATH, normalize_software
from software.scope import classify_components


def build_inventory(
    items: Iterable[Mapping[str, Any] | SoftwareProduct],
    unknown_products_path: str | Path = DEFAULT_UNKNOWN_PRODUCTS_PATH,
    collection_status: str = "SUCCESS",
    collection_errors: Iterable[str] = (),
) -> SoftwareInventory:
    """Build a normalized software inventory from raw items."""

    collected = [
        item
        if isinstance(item, SoftwareProduct)
        else _from_mapping(item, unknown_products_path)
        for item in items
    ]
    products, duplicate_entries = _reconcile(collected)
    classify_components(products)
    vendor_count = len(
        {
            product.normalized_vendor
            for product in products
            if product.normalized_vendor
        }
    )
    unknown_products = [product for product in products if product.confidence < 95]

    return SoftwareInventory(
        products=products,
        product_count=len(products),
        vendor_count=vendor_count,
        duplicate_entries=duplicate_entries,
        outdated_versions=[],
        unknown_products=unknown_products,
        collection_status=collection_status,
        collection_errors=[str(item) for item in collection_errors],
        raw_record_count=len(collected),
        observations=collected,
    )


def _from_mapping(
    item: Mapping[str, Any],
    unknown_products_path: str | Path,
) -> SoftwareProduct:
    """Create a normalized software product from a mapping."""

    product = normalize_software(
        vendor=item.get(
            "publisher",
            item.get(
                "Publisher",
                item.get("vendor", item.get("Vendor", "")),
            ),
        ),
        product=item.get(
            "displayName",
            item.get(
                "DisplayName",
                item.get(
                    "product",
                    item.get("Product", item.get("name", "")),
                ),
            ),
        ),
        version=item.get(
            "displayVersion",
            item.get(
                "DisplayVersion",
                item.get("version", item.get("Version", "")),
            ),
        ),
        architecture=item.get("architecture", item.get("Architecture")),
        install_date=item.get("installDate", item.get("install_date", item.get("InstallDate"))),
        install_location=item.get("installLocation", item.get("InstallLocation")),
        scope=str(item.get("scope", item.get("Scope", "UNKNOWN"))),
        source=str(item.get("source", item.get("Source", "UNKNOWN"))),
        uninstall_key=item.get("uninstallKey", item.get("UninstallKey")),
        unknown_products_path=unknown_products_path,
    )
    if product.source == "PACKAGE_MANIFEST" and product.scope in {"MACHINE", "USER"}:
        identity = exact_package_url(item.get("packageUrl"), product.version, product.product)
        if identity:
            key, ecosystem = identity
            product.normalization_trace["packageObservation"] = {"url": item["packageUrl"], "key": key, "ecosystem": ecosystem}
            product.normalized_vendor = ecosystem
            product.normalized_product = key.split(":", 1)[1]
            product.discovery_eligible = True
            product.confidence = 100
            product.identity_source = "PACKAGE_MANIFEST_PURL"
    return product


def _reconcile(observations):
    """Collapse identical uninstall observations and retain their multiplicity."""
    groups = {}
    for product in observations:
        groups.setdefault(installation_key(product), []).append(product)
    return (
        [replace(items[0], observation_count=sum(item.observation_count for item in items))
         for items in groups.values()],
        [item for items in groups.values() if len(items) > 1 for item in items],
    )
