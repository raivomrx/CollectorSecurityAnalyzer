"""Refresh one CSA public advisory index without any endpoint input."""

import argparse
from collections import defaultdict
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
import gzip
import hashlib
from io import BytesIO
import json
import os
from pathlib import Path
import re
from tempfile import NamedTemporaryFile
import time
from urllib.parse import urlsplit
import zipfile

import requests

from cve.advisory_import import github_records, msrc_records, osv_records
from cve.discovery_identity import MSRC_FAMILIES, NUGET_RUNTIME_PACKAGES
from cve.discovery_snapshot import MAX_INDEX_BYTES, SCHEMA, SNAPSHOT_DIRECTORY, SOURCE_FILES, load_snapshot


_MSRC = "https://api.msrc.microsoft.com/cvrf/v3.0/"
_OSV = "https://storage.googleapis.com/osv-vulnerabilities/NuGet/all.zip"
_GITHUB = "https://api.github.com/advisories"
_MONTH = re.compile(r"20[0-9]{2}-(Jan|Feb|Mar|Apr|May|Jun|Jul|Aug|Sep|Oct|Nov|Dec)")
_BODY_LIMIT = 48 * 1024 * 1024
_ADVISORY_LIMIT = 512 * 1024
_DOWNLOAD_SECONDS = 75


def _json_bytes(document):
    return json.dumps(document, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


def _atomic(path, content, *, validate=None):
    with NamedTemporaryFile(dir=path.parent, delete=False) as file:
        pending = Path(file.name)
        file.write(content)
    try:
        if validate is not None:
            validate(pending)
        os.replace(pending, path)
    finally:
        pending.unlink(missing_ok=True)


class PublicInputs:
    def __init__(self, path, offline):
        self.path = path
        self.offline = offline
        self.path.mkdir(parents=True, exist_ok=True)

    def get(self, url, key, *, params=None):
        body = self.path / (key + ".body")
        metadata = self.path / (key + ".json")
        cached = json.loads(metadata.read_bytes()) if metadata.is_file() else {}
        if cached and (cached.get("url") != url or cached.get("params") != params):
            cached = {}
        if self.offline:
            return self._cached(body, cached)
        headers = {"User-Agent": "CSA-public-advisory-index", "Accept": "application/json"}
        if cached.get("etag") and body.is_file():
            headers["If-None-Match"] = cached["etag"]
        deadline = time.monotonic() + _DOWNLOAD_SECONDS
        for attempt in range(2):
            with requests.get(url, params=params, headers=headers, timeout=(6, 12), stream=True,
                              allow_redirects=False) as response:
                if response.status_code == 304:
                    return self._cached(body, cached)
                if response.status_code in {429, 502, 503, 504} and attempt == 0:
                    time.sleep(1)
                    continue
                response.raise_for_status()
                if response.status_code != 200:
                    raise ValueError(f"Unexpected HTTP response for fixed public feed {key}")
                data = bytearray()
                for block in response.iter_content(chunk_size=65536):
                    data.extend(block)
                    if len(data) > _BODY_LIMIT or time.monotonic() > deadline:
                        raise ValueError(f"Public feed limit exceeded for {key}")
                record = dict(url=url, params=params, etag=response.headers.get("ETag"),
                              next=response.links.get("next", {}).get("url"), sha256=hashlib.sha256(data).hexdigest(),
                              retrievedAt=datetime.now(timezone.utc).isoformat())
            _atomic(body, data)
            _atomic(metadata, _json_bytes(record))
            return bytes(data), record

    @staticmethod
    def _cached(path, record):
        with path.open("rb") as file:
            data = file.read(_BODY_LIMIT + 1)
        if len(data) > _BODY_LIMIT or hashlib.sha256(data).hexdigest() != record.get("sha256"):
            raise ValueError("Invalid frozen public response")
        return data, {**record, "retrievedAt": record.get("retrievedAt") or datetime.fromtimestamp(path.stat().st_mtime, timezone.utc).isoformat()}


def _msrc(inputs, as_of, months):
    listing, manifest = inputs.get(_MSRC + "updates", "msrc-index")
    date_codes = {item["ID"] for item in json.loads(listing)["value"] if _MONTH.fullmatch(item["ID"])}
    selected = sorted((datetime.strptime(code, "%Y-%b").date(), code) for code in date_codes)
    eligible = [(on, code) for on, code in selected if on <= as_of.date()]
    selected = [code for _, code in eligible[-months:]]
    if not selected:
        raise ValueError("No MSRC monthly documents available")

    def one(code):
        body, evidence = inputs.get(_MSRC + "cvrf/" + code, "msrc-" + code)
        return list(msrc_records(json.loads(body), code)), evidence

    with ThreadPoolExecutor(max_workers=3) as pool:
        projected = list(pool.map(one, selected))
    rows = {}
    for records, _ in projected:
        for family, row in records:
            # Later bulletin revisions supply the current claims for the same product and CVE.
            key = family, row["id"]
            previous = rows.get(key)
            if not previous or (row["modified"] or "") >= (previous["modified"] or ""):
                rows[key] = row
    return rows.items(), [manifest, *(entry for _, entry in projected)], {"documents": selected}


def _osv(inputs):
    body, manifest = inputs.get(_OSV, "osv-nuget")
    rows = {}
    with zipfile.ZipFile(BytesIO(body)) as archive:
        entries = archive.infolist()
        if len(entries) > 25000 or sum(item.file_size for item in entries) > 128 * 1024 * 1024:
            raise ValueError("OSV archive exceeds its total size or record limit")
        for entry in entries:
            if entry.is_dir() or not entry.filename.endswith(".json"):
                continue
            if entry.file_size > _ADVISORY_LIMIT:
                raise ValueError("OSV advisory exceeds its record limit")
            for package, row in osv_records(json.loads(archive.read(entry))):
                rows[(package, row["id"], row["originalId"])] = row
    return rows.items(), [manifest], {"ecosystem": "NuGet", "packages": sorted(NUGET_RUNTIME_PACKAGES)}


def _github(inputs):
    rows = {}
    manifests = []
    for package in sorted(NUGET_RUNTIME_PACKAGES):
        url = _GITHUB
        params = {"ecosystem": "nuget", "type": "reviewed", "is_withdrawn": "false", "per_page": 100, "affects": package}
        for page in range(1, 4):
            body, manifest = inputs.get(url, f"github-{package}-{page}", params=params)
            manifests.append(manifest)
            for advisory in json.loads(body):
                for affected, row in github_records(advisory):
                    if affected == package:
                        rows[(package, row["id"], row["originalId"])] = row
            url = manifest.get("next")
            if not url:
                break
            if urlsplit(url)._replace(query="").geturl() != _GITHUB:
                raise ValueError("Invalid public GitHub pagination URL")
            params = None
        else:
            raise ValueError("Reviewed GitHub Advisory page budget exceeded")
    return rows.items(), manifests, {"ecosystem": "NuGet", "packages": sorted(NUGET_RUNTIME_PACKAGES), "reviewed": True}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--provider", required=True, choices=("MSRC", "OSV", "GITHUB_ADVISORY"))
    parser.add_argument("--cache", type=Path, required=True)
    parser.add_argument("--output", type=Path, default=SNAPSHOT_DIRECTORY)
    parser.add_argument("--offline", action="store_true", help="Use previously frozen public responses")
    parser.add_argument("--as-of", type=datetime.fromisoformat)
    parser.add_argument("--months", type=int, choices=range(1, 13), default=12)
    args = parser.parse_args()
    if args.offline and not args.as_of:
        parser.error("--offline requires the original snapshot time in --as-of")
    as_of = args.as_of or datetime.now(timezone.utc)
    if not as_of.tzinfo:
        parser.error("--as-of must include the UTC offset")
    inputs = PublicInputs(args.cache, args.offline)
    provider = args.provider
    if provider == "MSRC":
        rows, manifest, scope = _msrc(inputs, as_of, args.months)
        keys = MSRC_FAMILIES
    else:
        rows, manifest, scope = (_osv if provider == "OSV" else _github)(inputs)
        keys = NUGET_RUNTIME_PACKAGES
    products = {key: [] for key in sorted(keys)}
    for key, row in sorted(rows):
        products[key[0]].append(row)
    upstream = [{key: row[key] for key in ("url", "params", "sha256", "retrievedAt")} for row in manifest]
    digest = hashlib.sha256(_json_bytes([{key: row[key] for key in ("url", "params", "sha256")} for row in upstream])).hexdigest()
    snapshot = dict(schema=SCHEMA, provider=provider, products=products, datasetScope=scope, upstream=upstream,
                    revision=digest[:40], archiveSha256=digest, snapshotAt=as_of.isoformat(), rejected=[])
    content = _json_bytes(snapshot)
    if len(content) > MAX_INDEX_BYTES or not any(products.values()):
        raise ValueError("Public input has no indexed records or exceeds the runtime snapshot limit")
    args.output.mkdir(parents=True, exist_ok=True)
    destination = args.output / SOURCE_FILES[provider]
    _atomic(destination, gzip.compress(content, mtime=0), validate=lambda path: load_snapshot(path, provider))
    print(json.dumps({"provider": provider, "records": sum(map(len, products.values())), "scope": scope, "sha256": digest}))


if __name__ == "__main__":
    main()
