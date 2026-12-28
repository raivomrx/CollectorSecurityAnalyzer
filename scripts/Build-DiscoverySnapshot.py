"""Project pinned public CVE List or Node.js Core data into a product index."""

import argparse
from datetime import datetime, timezone
import gzip
import hashlib
import json
import os
from pathlib import Path
import re
from tempfile import NamedTemporaryFile

from cve.discovery_import import UPSTREAM, build
from cve.discovery_snapshot import MAX_INDEX_BYTES, load_snapshot, utc_date


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--provider", choices=UPSTREAM, required=True)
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
