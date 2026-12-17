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
import tarfile
from tempfile import NamedTemporaryFile
import time
from urllib.parse import urlsplit
import zipfile

import requests

from cve.advisory_import import github_records, msrc_records, osv_records
from cve.discovery_identity import MSRC_FAMILIES, NUGET_RUNTIME_PACKAGES
from cve.discovery_snapshot import MAX_INDEX_BYTES, SCHEMA, SNAPSHOT_DIRECTORY, SOURCE_FILES, load_snapshot
from cve.vendor_advisory_import import cvedetails_records, euvd_records, nvidia_csaf_records, vendor_cna_records
from cve.vendor_identity import DELL_PRODUCTS, EUVD_FAMILIES, EUVD_QUERIES, NVIDIA_PRODUCTS
from software.dotnet_releases import RUNTIME_COMPONENTS, stable_parts


_MSRC = "https://api.msrc.microsoft.com/cvrf/v3.0/"
_OSV = "https://storage.googleapis.com/osv-vulnerabilities/NuGet/all.zip"
_GITHUB = "https://api.github.com/advisories"
_EUVD = "https://euvdservices.enisa.europa.eu/api/search"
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


def _dotnet_releases(inputs, as_of, destination):
    channels = {}
    for branch in ("6.0", "7.0", "8.0", "9.0", "10.0", "11.0"):
        url = f"https://builds.dotnet.microsoft.com/dotnet/release-metadata/{branch}/releases.json"
        data, manifest = inputs.get(url, f"dotnet-{branch}")
        document = json.loads(data)
        if document["channel-version"] != branch:
            raise ValueError("Microsoft release metadata has a different channel")
        releases = []
        for release in document["releases"]:
            if not stable_parts(release["release-version"]) or release["release-date"] > as_of.date().isoformat():
                continue
            components = {}
            for name in RUNTIME_COMPONENTS.values():
                row = release.get(name) or {}
                arches = {item["rid"].removeprefix("win-") for item in row.get("files", [])
                          if item.get("rid") in {"win-x64", "win-x86", "win-arm64"}}
                if arches and stable_parts(row.get("version")):
                    components[name] = dict(version=row["version"], windows=sorted(arches))
            sdks = [row["version"] for row in release.get("sdks", []) if stable_parts(row.get("version"))]
            releases.append(dict(source=url, components=components, sdks=sorted(sdks),
                                 cves=sorted(row["cve-id"] for row in release.get("cve-list", []))))
        channels[branch] = dict(releases=releases, upstreamSha256=manifest["sha256"], retrievedAt=manifest["retrievedAt"])
    _atomic(destination, _json_bytes(dict(schema=1, snapshotAt=as_of.isoformat(), channels=channels)) + b"\n")
    print(json.dumps({"provider": "DOTNET_RELEASES", "channels": {branch: len(row["releases"]) for branch, row in channels.items()}}))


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


def _euvd(inputs):
    rows, manifests, truncated = {}, [], []
    for number, (product, vendor) in enumerate(EUVD_QUERIES):
        for page in range(6):
            params = {"product": product, "vendor": vendor, "size": 100, "page": page}
            body, manifest = inputs.get(_EUVD, f"euvd-{number}-{page}", params=params)
            manifests.append(manifest)
            result = json.loads(body)
            for advisory in result["items"]:
                for family, row in euvd_records(advisory):
                    rows[(family, row["id"], row["originalId"])] = row
            if (page + 1) * 100 >= result["total"] and (result["items"] or result["total"] == 0):
                break
            if not result["items"]:
                raise ValueError("EUVD omitted a declared page")
        else:
            truncated.append(product)
    return rows.items(), manifests, {"publicProducts": [product for product, _ in EUVD_QUERIES], "truncatedProducts": truncated}


def _archive_rows(args, as_of):
    path = args.archive
    if not path or not args.sha256 or path.stat().st_size > 512 * 1024 * 1024:
        raise ValueError("Provide a bounded authorized source archive and its SHA-256")
    with path.open("rb") as file:
        if hashlib.file_digest(file, "sha256").hexdigest() != args.sha256.lower():
            raise ValueError("Source archive digest mismatch")
    if args.provider == "CVEDETAILS":
        if not args.authorized_export or path.stat().st_size > _BODY_LIMIT:
            raise ValueError("An authorized CVEDetails export is required")
        rows = list(cvedetails_records(json.loads(path.read_bytes())))
        source = "https://www.cvedetails.com/documentation/apis"
    else:
        if not args.revision or not re.fullmatch(r"[a-f0-9]{40}", args.revision):
            raise ValueError("A pinned upstream archive revision is required")
        dell = args.provider == "DELL_DSA"
        project = "CVEProject/cvelistV5" if dell else "NVIDIA/product-security"
        source = f"https://github.com/{project}/tree/{args.revision}"
        rows = []
        total_bytes, count = 0, 0
        with tarfile.open(path, "r|gz") as archive:
            for member in archive:
                total_bytes += member.size
                count += 1
                if total_bytes > 5 * 1024**3 or count > 680000:
                    raise ValueError("Source archive exceeds member limits")
                relative = member.name.partition("/")[2]
                matched = (re.fullmatch(r"cves/20[0-9]{2}/[^/]+/CVE-[0-9-]+\.json", relative) if dell else
                           re.fullmatch(r"20[0-9]{2}/[0-9]+/(?:CVE-[0-9-]+|[0-9]+)\.json", relative))
                if not member.isfile() or not matched:
                    continue
                if member.size > 32 * 1024 * 1024:
                    raise ValueError("Vendor advisory exceeds member limit")
                with archive.extractfile(member) as file:
                    raw = file.read()
                if dell and b"c550e75a-17ff-4988-97f0-544cde3820fe" not in raw:
                    continue
                document = json.loads(raw)
                link = f"https://github.com/{project}/blob/{args.revision}/{relative}"
                if "cveMetadata" in document:
                    rows.extend(vendor_cna_records(document, args.provider, link))
                elif not dell:
                    rows.extend(nvidia_csaf_records(document, link))
    projected = {(family, row["id"], row["originalId"]): row for family, row in rows}
    return projected.items(), [{"url": source, "sha256": args.sha256.lower(), "params": None,
                                "retrievedAt": datetime.fromtimestamp(path.stat().st_mtime, timezone.utc).isoformat()}], {"source": source}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--provider", required=True, choices=("MSRC", "OSV", "GITHUB_ADVISORY", "DOTNET_RELEASES",
        "ENISA_EUVD", "DELL_DSA", "NVIDIA_BULLETINS", "CVEDETAILS"))
    parser.add_argument("--cache", type=Path, required=True)
    parser.add_argument("--output", type=Path, default=SNAPSHOT_DIRECTORY)
    parser.add_argument("--offline", action="store_true", help="Use previously frozen public responses")
    parser.add_argument("--as-of", type=datetime.fromisoformat)
    parser.add_argument("--months", type=int, choices=range(1, 13), default=12)
    parser.add_argument("--archive", type=Path)
    parser.add_argument("--revision")
    parser.add_argument("--sha256")
    parser.add_argument("--authorized-export", action="store_true", help="Confirm the CVEDetails data licence permits this local use")
    args = parser.parse_args()
    if args.offline and not args.as_of:
        parser.error("--offline requires the original snapshot time in --as-of")
    as_of = args.as_of or datetime.now(timezone.utc)
    if not as_of.tzinfo:
        parser.error("--as-of must include the UTC offset")
    inputs = PublicInputs(args.cache, args.offline)
    provider = args.provider
    if provider == "DOTNET_RELEASES":
        args.output.parent.mkdir(parents=True, exist_ok=True)
        _dotnet_releases(inputs, as_of, args.output.parent / "dotnet_release_security.json")
        return
    if provider == "MSRC":
        rows, manifest, scope = _msrc(inputs, as_of, args.months)
        keys = MSRC_FAMILIES
    elif provider == "ENISA_EUVD":
        rows, manifest, scope = _euvd(inputs)
        keys = EUVD_FAMILIES
    elif provider in {"DELL_DSA", "NVIDIA_BULLETINS", "CVEDETAILS"}:
        if provider == "CVEDETAILS" and args.output.resolve() == SNAPSHOT_DIRECTORY.resolve():
            parser.error("CVEDetails exports require a separate assessor-managed snapshot directory")
        rows, manifest, scope = _archive_rows(args, as_of)
        keys = (DELL_PRODUCTS.values() if provider == "DELL_DSA" else NVIDIA_PRODUCTS.values() if provider == "NVIDIA_BULLETINS" else {"nodejs", "vscode", "edge"})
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
