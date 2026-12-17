"""Bounded read-only product index for public advisories."""

from datetime import datetime, timezone
import gzip
import hashlib
import json
from pathlib import Path
import re
from urllib.parse import urlsplit


CVE_ID = re.compile(r"CVE-[0-9]{4}-[0-9]{4,19}")
SCHEMA = 1
MAX_INDEX_BYTES = 16 * 1024 * 1024
MAX_FAMILY_ROWS = 1500
SNAPSHOT_DIRECTORY = Path(__file__).resolve().parents[1] / "software" / "vulnerability_sources"
SOURCE_FILES = {
    "CVE_LIST_CNA": "cve-list.json.gz", "NODEJS_VENDOR": "node-core.json.gz",
    "MSRC": "msrc.json.gz", "OSV": "osv-nuget.json.gz", "GITHUB_ADVISORY": "github-advisory.json.gz",
    "ENISA_EUVD": "enisa-euvd.json.gz", "DELL_DSA": "dell-dsa.json.gz",
    "NVIDIA_BULLETINS": "nvidia-bulletins.json.gz", "CVEDETAILS": "cvedetails.json.gz",
}


def utc_date(value):
    if not isinstance(value, str) or len(value) > 40:
        return None
    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
        return parsed.astimezone(timezone.utc) if parsed.tzinfo else None
    except (ValueError, OverflowError):
        return None


def safe_https(value):
    """Keep only explicit HTTPS reference URLs with no credentials or controls."""
    if not isinstance(value, str) or len(value) > 1024 or any(c.isspace() or c in "\\<>\"'" for c in value):
        return None
    try:
        url = urlsplit(value)
        if url.scheme == "https" and url.hostname and not url.username and not url.password:
            return value
    except ValueError:
        pass
    return None


def load_snapshot(path, provider):
    with Path(path).open("rb") as file:
        compressed = file.read(MAX_INDEX_BYTES + 1)
    if len(compressed) > MAX_INDEX_BYTES:
        raise ValueError("Compressed advisory index exceeds its size limit")
    from io import BytesIO
    with gzip.GzipFile(fileobj=BytesIO(compressed)) as data:
        contents = data.read(MAX_INDEX_BYTES + 1)
    if len(contents) > MAX_INDEX_BYTES:
        raise ValueError("Advisory index exceeds its decompression limit")
    document = json.loads(contents)
    if not isinstance(document, dict) or document.get("schema") != SCHEMA or document.get("provider") != provider:
        raise ValueError("Unsupported advisory index")
    if not utc_date(document.get("snapshotAt")) or not re.fullmatch(r"[a-f0-9]{40}", str(document.get("revision"))):
        raise ValueError("Invalid advisory snapshot provenance")
    if not re.fullmatch(r"[a-f0-9]{64}", str(document.get("archiveSha256"))):
        raise ValueError("Invalid advisory archive digest")
    rows = document.get("products")
    rejected = document.get("rejected", [])
    scope = document.get("datasetScope", {})
    if (not isinstance(rows, dict) or len(rows) > 50
            or any(not isinstance(value, list) or not all(isinstance(item, dict) for item in value)
                   for value in rows.values())
            or not isinstance(scope, dict)
            or not isinstance(rejected, list) or not all(isinstance(value, str) and CVE_ID.fullmatch(value) for value in rejected)):
        raise ValueError("Malformed product index")
    return document, hashlib.sha256(compressed).hexdigest()
