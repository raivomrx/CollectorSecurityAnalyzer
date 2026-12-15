"""Refresh CSA's offline lifecycle evidence from public product schedules."""

import argparse
from datetime import datetime, timezone
import hashlib
import json
from pathlib import Path
import re
from tempfile import NamedTemporaryFile
from urllib.request import urlopen


FEEDS = {
    "nodejs": "https://raw.githubusercontent.com/nodejs/Release/main/schedule.json",
    "dotnet": "https://builds.dotnet.microsoft.com/dotnet/release-metadata/releases-index.json",
    "nodejsSupplement": "https://endoflife.date/api/v1/products/nodejs/",
    "dotnetSupplement": "https://endoflife.date/api/v1/products/dotnet/",
}
MAX_BYTES = 512 * 1024


def fetch(url):
    with urlopen(url, timeout=15) as response:
        content = response.read(MAX_BYTES + 1)
    if len(content) > MAX_BYTES:
        raise ValueError(f"Oversized lifecycle feed: {url}")
    return json.loads(content), hashlib.sha256(content).hexdigest()


def supplement_dates(document):
    if document["schema_version"] != "1.0.0" and not str(document["schema_version"]).startswith("1."):
        raise ValueError("Unsupported endoflife.date API schema")
    return {row["name"]: row["eolFrom"] for row in document["result"]["releases"] if row.get("eolFrom")}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path, default=Path("software/vendor_lifecycle_snapshot.json"))
    args = parser.parse_args()
    payloads, hashes = {}, {}
    for key, url in FEEDS.items():
        payloads[key], hashes[key] = fetch(url)
    checked = datetime.now(timezone.utc).date()
    result = {"schema": 1, "checkedOn": checked.isoformat(), "feeds": {
        key: {"url": url, "sha256": hashes[key]} for key, url in FEEDS.items()
    }, "products": {}}
    for product, rows in (
        ("nodejs", ((key.removeprefix("v"), row.get("start"), row.get("end")) for key, row in payloads["nodejs"].items())),
        ("dotnet", ((row["channel-version"], row.get("latest-release-date"), row.get("eol-date"))
                    for row in payloads["dotnet"]["releases-index"])),
    ):
        supplemental = supplement_dates(payloads[product + "Supplement"])
        tracks = {}
        for branch, release, end in rows:
            if not release or not end or not re.fullmatch(r"[0-9]+(?:\.[0-9]+)?", branch):
                continue
            start_date = datetime.strptime(release, "%Y-%m-%d").date()
            end_date = datetime.strptime(end, "%Y-%m-%d").date()
            if start_date > checked:
                continue
            if (product == "nodejs" and start_date > end_date) or branch in tracks:
                raise ValueError(f"Invalid lifecycle schedule for {product} {branch}")
            tracks[branch] = {"publishedBy": release, "endsOn": end, "supplementEndsOn": supplemental.get(branch)}
        if not tracks:
            raise ValueError(f"No valid vendor tracks for {product}")
        result["products"][product] = tracks
    with NamedTemporaryFile(dir=args.output.parent, delete=False) as handle:
        temporary = Path(handle.name)
    try:
        temporary.write_text(json.dumps(result, indent=2, sort_keys=True) + "\n", encoding="utf-8")
        temporary.replace(args.output)
    finally:
        temporary.unlink(missing_ok=True)
    print({name: len(tracks) for name, tracks in result["products"].items()})


if __name__ == "__main__":
    main()
