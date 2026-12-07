"""Project pinned public CVE List or Node.js Core data into a product index."""

import argparse
from collections import defaultdict
from datetime import datetime, timezone
import gzip
import hashlib
import json
import os
from pathlib import Path, PurePosixPath
import re
import tarfile
from tempfile import NamedTemporaryFile
from urllib.parse import urlsplit
import zipfile

from cve.discovery_identity import cna_family
from cve.discovery_snapshot import CVE_ID, MAX_INDEX_BYTES, SCHEMA, SOURCE_FILES, load_snapshot, safe_https, utc_date


MAX_RECORD = 32 * 1024 * 1024
MAX_ARCHIVE = 512 * 1024 * 1024
MAX_RECORDS = 600_000
UPSTREAM = {
    "CVE_LIST_CNA": "https://github.com/CVEProject/cvelistV5",
    "NODEJS_VENDOR": "https://github.com/nodejs/security-wg",
}


def archive_records(archive, provider):
    """Read regular data entries directly from the archive and never extract paths."""
    is_zip = zipfile.is_zipfile(archive)
    if is_zip:
        with zipfile.ZipFile(archive) as source:
            for entry in source.infolist():
                if not entry.is_dir() and wanted(entry.filename, provider):
                    if entry.file_size > MAX_RECORD:
                        raise ValueError("Advisory record exceeds its size limit")
                    yield entry.filename, json.loads(source.read(entry))
    else:
        with tarfile.open(archive, "r|*") as source:
            for entry in source:
                if entry.isfile() and wanted(entry.name, provider):
                    if entry.size > MAX_RECORD:
                        raise ValueError("Advisory record exceeds its size limit")
                    with source.extractfile(entry) as record:
                        yield entry.name, json.load(record)


def wanted(name, provider):
    path = PurePosixPath(name)
    if path.suffix != ".json":
        return False
    if provider == "CVE_LIST_CNA":
        return bool(CVE_ID.fullmatch(path.stem))
    return bool(path.stem.isascii() and path.stem.isdecimal() and path.parts[-3:-1] == ("vuln", "core"))


def curated_references(references):
    urls = []
    for entry in references if isinstance(references, list) else ():
        link = safe_https(entry.get("url")) if isinstance(entry, dict) else None
        if not link:
            continue
        host = urlsplit(link).hostname
        if host in {"msrc.microsoft.com", "www.python.org", "mail.python.org", "nodejs.org", "wazuh.com"}:
            urls.append(link)
    return sorted(set(urls))[:12]


def cna_records(record, name):
    meta = record.get("cveMetadata") or {}
    cve = meta.get("cveId")
    if cve != PurePosixPath(name).stem:
        raise ValueError("CVE record identifier does not match its file")
    if meta.get("state") != "PUBLISHED":
        return cve, meta.get("state") == "REJECTED", {}
    container = (record.get("containers") or {}).get("cna") or {}
    issuer = container.get("providerMetadata") or {}
    issuer_name = issuer.get("shortName", "")
    if not issuer.get("orgId") or issuer["orgId"] != meta.get("assignerOrgId"):
        return cve, False, {}
    targets = defaultdict(list)
    for item in container.get("affected", []) or []:
        family = cna_family(issuer_name, str(item.get("vendor", "")), str(item.get("product", "")))
        if not family:
            continue
        keys = ("vendor", "product", "versions", "defaultStatus", "platforms", "cpes",
                "modules", "programFiles", "programRoutines", "packageName", "packageURL", "collectionURL")
        targets[family].append({key: item[key] for key in keys if key in item})
    record_format = str(record.get("dataVersion", ""))
    if targets and record_format not in {"5.0", "5.1", "5.1.1", "5.2", "5.2.0"}:
        raise ValueError("Unsupported CVE format in a supported product family")
    cvss = {}
    for metric in container.get("metrics", []) or []:
        if metric.get("scenarios"):
            continue
        for field in ("cvssV4_0", "cvssV3_1", "cvssV3_0"):
            value = metric.get(field)
            if value and not cvss:
                cvss = {key: value.get(key) for key in ("baseScore", "baseSeverity", "version")}
    projected = {
        family: {
            "id": cve, "authority": issuer_name, "recordFormat": record_format,
            "published": meta.get("datePublished"), "modified": meta.get("dateUpdated"),
            "affected": items, "cvss": cvss,
            "references": curated_references(container.get("references")),
        }
        for family, items in targets.items()
    }
    return cve, False, projected


def node_records(record, name, revision):
    if not isinstance(record.get("cve"), list):
        raise ValueError("Malformed Node.js advisory identifiers")
    links = curated_references([{"url": record.get("ref")}])
    links.append(f"{UPSTREAM['NODEJS_VENDOR']}/blob/{revision}/vuln/core/{PurePosixPath(name).name}")
    for cve in record["cve"]:
        if isinstance(cve, str) and CVE_ID.fullmatch(cve):
            yield cve, {
                "id": cve, "originalId": f"Node.js Core advisory {PurePosixPath(name).stem}",
                "affected": record.get("vulnerable"), "fixed": record.get("patched"),
                "platforms": record.get("affectedEnvironments"), "severity": record.get("severity"),
                "published": record.get("publish_date"), "references": links,
            }


def build(archive, provider, archive_sha256, revision, at, base=None):
    if archive.stat().st_size > MAX_ARCHIVE:
        raise ValueError("Advisory archive exceeds its size limit")
    with archive.open("rb") as file:
        if hashlib.file_digest(file, "sha256").hexdigest() != archive_sha256:
            raise ValueError("Advisory archive SHA-256 mismatch")
    source = defaultdict(dict)
    rejected = set()
    if base:
        old, _ = load_snapshot(base, provider)
        if utc_date(old["snapshotAt"]) >= utc_date(at):
            raise ValueError("Delta must be newer than its base snapshot")
        for family, rows in old["products"].items():
            source[family].update((row["id"], row) for row in rows)
        rejected.update(old["rejected"])
    count = 0
    for count, (name, record) in enumerate(archive_records(archive, provider), start=1):
        if count > MAX_RECORDS or not isinstance(record, dict):
            raise ValueError("Invalid advisory archive")
        if provider == "CVE_LIST_CNA":
            cve, withdrawn, rows = cna_records(record, name)
            for family in source.values():
                family.pop(cve, None)
            rejected.discard(cve)
            if withdrawn:
                rejected.add(cve)
            for family, row in rows.items():
                source[family][cve] = row
        else:
            for cve, row in node_records(record, name, revision):
                source["nodejs"][cve, row["originalId"]] = row
    if not count or not any(source.values()):
        raise ValueError("Archive contains no supported advisory data")
    return {
        "schema": SCHEMA, "provider": provider, "revision": revision, "snapshotAt": at,
        "archiveSha256": archive_sha256, "upstream": UPSTREAM[provider], "recordsRead": count,
        "baseRevision": old["revision"] if base else None,
        "rejected": sorted(rejected),
        "products": {family: sorted(rows.values(), key=lambda row: row["id"]) for family, rows in source.items()},
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--provider", choices=SOURCE_FILES, required=True)
    parser.add_argument("--archive", type=Path, required=True)
    parser.add_argument("--sha256", required=True)
    parser.add_argument("--revision", required=True)
    parser.add_argument("--as-of", required=True)
    parser.add_argument("--base", type=Path, help="Prior CVE List index when applying an official delta")
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    at = utc_date(args.as_of)
    if (not at or at > datetime.now(timezone.utc) or not re.fullmatch(r"[a-f0-9]{64}", args.sha256)
            or not re.fullmatch(r"[a-f0-9]{40}", args.revision) or (args.base and args.provider != "CVE_LIST_CNA")):
        parser.error("Use a UTC snapshot time, pinned commit, verified SHA-256 and a matching CVE List base")
    snapshot = build(args.archive, args.provider, args.sha256, args.revision, at.isoformat(), args.base)
    raw = json.dumps(snapshot, ensure_ascii=False, sort_keys=True, separators=(",", ":")).encode("utf-8")
    if len(raw) > MAX_INDEX_BYTES:
        raise ValueError("Projected index exceeds its size limit")
    args.output.parent.mkdir(exist_ok=True, parents=True)
    with NamedTemporaryFile(dir=args.output.parent, delete=False) as file:
        temporary = Path(file.name)
    try:
        temporary.write_bytes(gzip.compress(raw, mtime=0))
        load_snapshot(temporary, args.provider)
        os.replace(temporary, args.output)
    finally:
        temporary.unlink(missing_ok=True)
    print(json.dumps({"provider": args.provider, "recordsRead": snapshot["recordsRead"],
                      "products": {key: len(rows) for key, rows in snapshot["products"].items()},
                      "sha256": hashlib.sha256(args.output.read_bytes()).hexdigest()}))


if __name__ == "__main__":
    main()
