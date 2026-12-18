"""Exact evidence and a fixed public catalog for optional package advisories."""

import re

from packaging.version import InvalidVersion, Version


CATALOG = {"pypi": frozenset({"pip", "setuptools", "requests", "urllib3"}),
           "npm": frozenset({"express", "lodash", "npm"})}
VERSION_SCHEMES = {"pypi": "pep440", "npm": "semver"}


def canonical_package(ecosystem: str, name: str) -> str | None:
    scheme = ecosystem.casefold()
    key = re.sub(r"[-_.]+", "-", name).casefold() if scheme == "pypi" else name
    return f"{scheme}:{key}" if key in CATALOG.get(scheme, ()) else None


def exact_package_url(value, version, name=None):
    """Recognize an explicit installed package identity, never a desktop alias."""
    if not isinstance(value, str) or not isinstance(version, str) or len(value) > 200:
        return None
    match = re.fullmatch(r"pkg:(pypi|npm)/([a-z0-9._-]+)@([a-zA-Z0-9.+!_-]+)", value)
    if not match or match[3] != version:
        return None
    ecosystem, supplied_name = match.group(1, 2)
    package = canonical_package(ecosystem, supplied_name)
    if package and (name is None or canonical_package(ecosystem, name) == package):
        return package, ecosystem
    return None


def pep440_version(value):
    try:
        parsed = Version(value)
    except InvalidVersion:
        return None
    # Local labels may describe a vendor rebuild with its own patch scope.
    return (parsed,) if parsed.local is None else None
