"""Local Lab refresh of fixed public feeds and atomic publication of validated snapshots."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
from functools import lru_cache
import gzip
import hashlib
import json
import logging
from pathlib import Path
import re
import shutil
from tempfile import TemporaryDirectory
from threading import Event, Lock, Thread
import time
from types import SimpleNamespace
from uuid import uuid4
from zlib import error as CompressionError

import requests

from cve.advisory_refresh import PublicInputs, _atomic, _json_bytes, build_index
from cve.cache import DEFAULT_CACHE_PATH
from cve.discovery_advisories import valid_target
from cve.discovery_import import build as build_discovery_index
from cve.discovery_snapshot import CVE_ID, SNAPSHOT_DIRECTORY, SOURCE_FILES, load_snapshot, utc_date
from cve.exceptions import CveScanCancelled
from cve.providers.cisa_kev import DEFAULT_KEV_CACHE_PATH, DEFAULT_KEV_FEED_URL, validate_kev_catalog
from software.lifecycle import VENDOR_SNAPSHOT
from software.lifecycle_refresh import refresh_lifecycle


LOG = logging.getLogger(__name__)
LIFECYCLE_FILE = "vendor_lifecycle_snapshot.json"
KEV_FILE = "cisa-kev.json"
AUTOMATIC = ("CISA_KEV", "NODEJS_VENDOR", "MSRC", "ENISA_EUVD", "OSV", "GITHUB_ADVISORY", "NVIDIA_BULLETINS", "LIFECYCLE")
KEV_MAX_AGE = timedelta(hours=6)
NAMES = {"MSRC": "Microsoft MSRC", "ENISA_EUVD": "ENISA EUVD", "OSV": "OSV", "GITHUB_ADVISORY": "GitHub Advisory Database",
         "NVIDIA_BULLETINS": "NVIDIA PSIRT", "DELL_DSA": "Dell Security Advisories", "CVE_LIST_CNA": "CVE List CNA",
         "NODEJS_VENDOR": "Node.js Security WG", "LIFECYCLE": "Vendor lifecycle",
         "CISA_KEV": "CISA KEV", "NVD": "NVD API and response cache"}


def _read_json(path: Path, limit=1024 * 1024):
    try:
        with path.open("rb") as file:
            data = file.read(limit + 1)
        value = json.loads(data) if len(data) <= limit else None
        return value if isinstance(value, dict) else {}
    except (OSError, ValueError, RecursionError):
        return {}


@lru_cache(maxsize=40)
def _snapshot_status(path, provider, modified, size):
    document, _ = load_snapshot(path, provider)
    return document["snapshotAt"], document["revision"], document.get("datasetScope", {})


def _sync_provider(name, inputs, destination, now):
    """Project one allowlisted source using the same builder as offline maintenance."""
    if name == "LIFECYCLE":
        return refresh_lifecycle(destination / LIFECYCLE_FILE, inputs, checked=now.date())
    if name == "CISA_KEV":
        raw, meta = inputs.get(DEFAULT_KEV_FEED_URL, "cisa-kev", limit=8 * 1024 * 1024)
        catalog = json.loads(raw)
        validate_kev_catalog(catalog)
        if utc_date(catalog["dateReleased"]) > now:
            raise ValueError("Invalid CISA KEV catalog")
        _atomic(destination / KEV_FILE, _json_bytes(dict(cached_at=now.isoformat(), data=catalog, sha256=meta["sha256"])))
        return {"records": catalog["count"]}
    options = dict(provider=name, output=destination, months=24)
    if name in {"NVIDIA_BULLETINS", "NODEJS_VENDOR"}:
        repo, key = ("nodejs/security-wg", "nodejs") if name == "NODEJS_VENDOR" else ("NVIDIA/product-security", "nvidia")
        raw, _ = inputs.get(f"https://api.github.com/repos/{repo}/commits", f"{key}-revision",
                            params={"per_page": 1}, limit=128 * 1024)
        commit = json.loads(raw)[0]["sha"]
        if not re.fullmatch(r"[a-f0-9]{40}", commit):
            raise ValueError("Invalid upstream revision")
        raw, metadata = inputs.get(f"https://codeload.github.com/{repo}/tar.gz/{commit}",
                                   f"{key}-pinned-archive", limit=16 * 1024 * 1024)
        archive = destination / "vendor.tar.gz"
        _atomic(archive, raw)
        if name == "NODEJS_VENDOR":
            snapshot = build_discovery_index(archive, name, metadata["sha256"], commit, now.isoformat())
            _atomic(destination / SOURCE_FILES[name], gzip.compress(_json_bytes(snapshot), mtime=0))
            return {"records": len(snapshot["products"]["nodejs"])}
        options.update(archive=archive, sha256=metadata["sha256"], revision=commit)
    result = build_index(SimpleNamespace(**options), inputs, now)
    if result["scope"].get("truncatedProducts"):
        raise IncompleteFeed("Public feed exceeded its bounded page budget")
    return result


def _valid_refresh_row(name, row):
    if not CVE_ID.fullmatch(str(row.get("id", ""))):
        return False
    if name == "NODEJS_VENDOR":
        return all(isinstance(row.get(key), str) and row[key] for key in ("affected", "fixed"))
    targets = row.get("targets")
    return isinstance(targets, list) and bool(targets) and all(map(valid_target, targets))


class IncompleteFeed(ValueError):
    """Upstream advertised more data than its validated response covered."""


class IntelligenceRefresh:
    """One worker per Lab and immutable published directories for running assessments."""

    def __init__(self, root, *, bundled=SNAPSHOT_DIRECTORY, refresh_provider=_sync_provider,
                 providers=AUTOMATIC, now=lambda: datetime.now(timezone.utc)):
        self.root = Path(root)
        self.bundled = Path(bundled)
        self.refresh_provider = refresh_provider
        self.providers = providers
        self.now = now
        self._lock = Lock()
        self._worker = None
        self._cancel = Event()
        self._closed = Event()
        self._state = _read_json(self.root / "status.json")
        self._last_attempt = utc_date(self._state.get("lastAttempt"))
        self._last_kev_attempt = utc_date(self._state.get("lastKevAttempt"))

    @property
    def interval_hours(self):
        value = _read_json(self.root / "settings.json").get("intervalHours", 24)
        return value if type(value) is int and 1 <= value <= 168 else 24

    def configure(self, hours):
        if type(hours) is not int or not 1 <= hours <= 168:
            raise ValueError("Refresh interval must be between 1 and 168 hours")
        self.root.mkdir(parents=True, exist_ok=True)
        _atomic(self.root / "settings.json", _json_bytes({"intervalHours": hours}))

    def snapshot_directory(self):
        revision = _read_json(self.root / "active.json").get("revision", "")
        path = self.root / revision if isinstance(revision, str) and re.fullmatch(r"[a-f0-9]{32}", revision) else None
        return path if path and path.is_dir() else self.bundled

    def start(self, *, force=False):
        with self._lock:
            if self._closed.is_set() or self._worker and self._worker.is_alive():
                return False
            now = self.now()
            full = force or self._last_attempt is None or now - self._last_attempt >= timedelta(hours=self.interval_hours)
            lane = self.providers
            if not full:
                if "CISA_KEV" not in lane or self._last_kev_attempt and now - self._last_kev_attempt < timedelta(minutes=30):
                    return False
                stored = _read_json(self.snapshot_directory() / KEV_FILE, 8 * 1024 * 1024)
                retrieved = utc_date(stored.get("cached_at"))
                if retrieved and timedelta(0) <= now - retrieved < KEV_MAX_AGE:
                    return False
                lane = ("CISA_KEV",)
            self._cancel = Event()
            if full:
                self._last_attempt = now
            if "CISA_KEV" in lane:
                self._last_kev_attempt = now
            self._worker = Thread(target=self._refresh, args=(lane, now), name="csa-intelligence-refresh", daemon=True)
            self._worker.start()
            return True

    def stop(self):
        self._cancel.set()

    def run_while_open(self):
        """Check configured schedules while the Lab application is open."""
        self.start()

        def check_schedule():
            while not self._closed.wait(60):
                self.start()

        Thread(target=check_schedule, name="csa-intelligence-schedule", daemon=True).start()

    def close(self):
        self._closed.set()
        self.stop()

    def _refresh(self, providers, now):
        self.root.mkdir(parents=True, exist_ok=True)
        outcomes = {}
        try:
            with TemporaryDirectory(prefix="refresh-", dir=self.root) as working:
                staged = Path(working) / "validated"
                staged.mkdir()
                current = self.snapshot_directory()
                for file in (*SOURCE_FILES.values(), LIFECYCLE_FILE, KEV_FILE):
                    source = current / file
                    if file == LIFECYCLE_FILE and not source.is_file():
                        source = VENDOR_SNAPSHOT
                    if source.is_file() and source.stat().st_size <= 16 * 1024 * 1024:
                        shutil.copyfile(source, staged / file)
                inputs = PublicInputs(self.root / "public-inputs", False, cancel=self._cancel,
                                      deadline=time.monotonic() + 240, request_limit=150)
                for name in providers:
                    inputs.check()
                    if name == "NODEJS_VENDOR":
                        try:
                            current_node, _ = load_snapshot(staged / SOURCE_FILES[name], name)
                            if timedelta(0) <= now - utc_date(current_node["snapshotAt"]) < timedelta(days=14):
                                continue
                        except (OSError, ValueError, EOFError, CompressionError, RecursionError):
                            pass
                    output = Path(working) / name
                    output.mkdir()
                    try:
                        self.refresh_provider(name, inputs, output, now)
                        filename = SOURCE_FILES.get(name) or (LIFECYCLE_FILE if name == "LIFECYCLE" else KEV_FILE)
                        candidate = output / filename
                        if name in SOURCE_FILES:
                            document, _ = load_snapshot(candidate, name)
                            rows = [row for family in document["products"].values() for row in family]
                            if utc_date(document["snapshotAt"]) > now or not rows or not all(
                                _valid_refresh_row(name, row) for row in rows
                            ):
                                raise ValueError("Malformed, empty or future advisory snapshot")
                        elif not _read_json(candidate, 8 * 1024 * 1024):
                            raise ValueError("Missing validated snapshot")
                        candidate.replace(staged / filename)
                        outcomes[name] = "SUCCESS"
                    except CveScanCancelled:
                        raise
                    except IncompleteFeed:
                        outcomes[name] = "PARTIAL"
                    except (OSError, ValueError, TypeError, KeyError, IndexError, EOFError, CompressionError, requests.RequestException) as error:
                        outcomes[name] = "FAILED"
                        LOG.warning("Public intelligence refresh failed: source=%s class=%s", name, type(error).__name__)
                inputs.check()
                if "SUCCESS" in outcomes.values():
                    revision = uuid4().hex
                    staged.replace(self.root / revision)
                    _atomic(self.root / "active.json", _json_bytes({"revision": revision}))
        except CveScanCancelled:
            outcomes = dict.fromkeys(providers, "CANCELLED")
        except (OSError, ValueError):
            outcomes = dict.fromkeys(providers, "FAILED")
            LOG.warning("Public intelligence refresh could not publish a revision")
        finally:
            state = {"lastAttempt": self._last_attempt.isoformat() if self._last_attempt else None,
                     "lastKevAttempt": self._last_kev_attempt.isoformat() if self._last_kev_attempt else None,
                     "outcomes": {**self._state.get("outcomes", {}), **outcomes}}
            with self._lock:
                self._state = state
                try:
                    _atomic(self.root / "status.json", _json_bytes(state))
                except OSError:
                    LOG.warning("Public intelligence status could not be saved")

    def status(self):
        now = self.now()
        directory = self.snapshot_directory()
        rows = []
        for provider, file in SOURCE_FILES.items():
            path = directory / file
            try:
                info = path.stat()
                updated, revision, scope = _snapshot_status(path, provider, info.st_mtime_ns, info.st_size)
                state = "FRESH"
                if now > utc_date(updated) + timedelta(days=14):
                    state = "STALE"
                elif scope.get("truncatedProducts"):
                    state = "PARTIAL"
                rows.append(dict(provider=provider, updatedAt=updated, revision=revision, scope=scope,
                                 automated=provider in self.providers, state=state))
            except FileNotFoundError:
                rows.append(dict(provider=provider, state="MISSING"))
            except (OSError, ValueError, EOFError, CompressionError, RecursionError):
                rows.append(dict(provider=provider, state="FAILED"))
        lifecycle = directory / LIFECYCLE_FILE
        kev = directory / KEV_FILE
        for provider, path, date_field, max_age in (
            ("LIFECYCLE", lifecycle if lifecycle.exists() else VENDOR_SNAPSHOT, "checkedOn", 90 * 86400),
            ("CISA_KEV", kev if kev.exists() else DEFAULT_KEV_CACHE_PATH, "cached_at", 6 * 3600),
        ):
            record = _read_json(path, 8 * 1024 * 1024)
            updated = record.get(date_field)
            parsed = utc_date(updated) or (utc_date(str(updated) + "T00:00:00+00:00") if updated else None)
            rows.append(dict(provider=provider, updatedAt=updated, automated=True,
                             revision=hashlib.sha256(_json_bytes(record)).hexdigest()[:16] if parsed else None,
                             state="MISSING" if parsed is None else "STALE" if (now - parsed).total_seconds() > max_age else "FRESH"))
        from cve.cache import cache_inventory_status
        rows.append(dict(provider="NVD", **cache_inventory_status(DEFAULT_CACHE_PATH, now)))
        outcomes = self._state.get("outcomes", {})
        for row in rows:
            row["name"] = NAMES[row["provider"]]
            row["lastAttempt"] = outcomes.get(row["provider"])
        return {"running": bool(self._worker and self._worker.is_alive()), "intervalHours": self.interval_hours,
                "lastAttemptAt": self._state.get("lastAttempt"), "sources": rows}
