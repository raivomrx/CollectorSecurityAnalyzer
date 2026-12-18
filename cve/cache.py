"""SQLite cache for NVD API responses."""

from __future__ import annotations

import hashlib
import json
import logging
import os
import sqlite3
from contextlib import contextmanager
from datetime import datetime, timedelta, timezone
from pathlib import Path
from sqlite3 import Connection
from typing import Any

LOGGER = logging.getLogger(__name__)
DEFAULT_CACHE_PATH = (
    Path(os.environ["LOCALAPPDATA"]) / "CSA" / "cache" / "nvd_cache.sqlite3"
    if os.environ.get("LOCALAPPDATA")
    else Path.home() / ".csa-lab" / "cache" / "nvd_cache.sqlite3"
)
SCHEMA_VERSION = "nvd-api-2.1"
CPE_CATALOG_SCHEMA_VERSION = "cpe-intelligence-2.0"


def cache_inventory_status(path: Path, now: datetime) -> dict:
    """Result metadata for Lab settings. Only counts and timestamps leave SQLite."""
    if not path.is_file():
        return {"state": "MISSING", "automated": True}
    try:
        from contextlib import closing
        with closing(sqlite3.connect(path.resolve().as_uri() + "?mode=ro", uri=True, timeout=1)) as db:
            count, fresh, timestamp = db.execute(
                "SELECT COUNT(*), COUNT(CASE WHEN expires_at > ? THEN 1 END), MAX(created_at) FROM nvd_cache",
                (now.isoformat(),),
            ).fetchone()
        return {"state": "FRESH" if fresh == count and fresh else "PARTIAL" if fresh else "STALE" if count else "MISSING",
                "updatedAt": timestamp, "scope": {"freshPages": fresh, "storedPages": count},
                "revision": SCHEMA_VERSION, "automated": True}
    except sqlite3.Error:
        return {"state": "FAILED", "automated": True}


class NvdCache:
    """Persist NVD API responses in SQLite."""

    def __init__(self, path: str | Path = DEFAULT_CACHE_PATH) -> None:
        """Create the cache and ensure its table exists."""

        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self._ensure_schema()

    @staticmethod
    def make_key(endpoint: str, params: dict[str, Any]) -> str:
        """Build a deterministic cache key."""

        payload = {
            "schema": SCHEMA_VERSION,
            "endpoint": endpoint,
            "params": {key: params[key] for key in sorted(params)},
        }
        raw = json.dumps(payload, sort_keys=True, separators=(",", ":"), default=str)
        return hashlib.sha256(raw.encode("utf-8")).hexdigest()

    def get(self, key: str) -> dict[str, Any] | None:
        """Return a cached response when present and not expired."""
        entry = self.get_with_expiry(key)
        return entry[0] if entry else None

    def get_with_expiry(self, key: str) -> tuple[dict[str, Any], float] | None:
        """Return a fresh page and its original deadline for session reuse."""
        now = _utc_now().isoformat()
        try:
            with self._connect() as connection:
                row = connection.execute(
                    "SELECT response_json, expires_at FROM nvd_cache WHERE cache_key = ? AND expires_at > ?",
                    (key, now),
                ).fetchone()
        except sqlite3.Error:
            LOGGER.exception("CVE cache database error")
            return None
        if row is None:
            return None
        try:
            data = json.loads(row[0])
            if isinstance(data, dict):
                return data, datetime.fromisoformat(row[1]).timestamp()
        except (ValueError, TypeError, OverflowError):
            LOGGER.warning("Corrupted NVD cache page ignored")
        return None

    def set(
        self,
        key: str,
        endpoint: str,
        params: dict[str, Any],
        value: dict[str, Any],
        ttl_hours: int,
    ) -> None:
        """Store a response in cache."""

        created_at = _utc_now()
        expires_at = created_at + timedelta(hours=ttl_hours)
        try:
            with self._connect() as connection:
                connection.execute(
                    """
                    INSERT OR REPLACE INTO nvd_cache
                    (cache_key, endpoint, request_params_json, response_json, created_at, expires_at)
                    VALUES (?, ?, ?, ?, ?, ?)
                    """,
                    (
                        key,
                        endpoint,
                        json.dumps(params, sort_keys=True, default=str),
                        json.dumps(value, default=str),
                        created_at.isoformat(),
                        expires_at.isoformat(),
                    ),
                )
        except sqlite3.Error:
            LOGGER.exception("CVE cache database error")

    def clear_expired(self) -> int:
        """Clear expired cache entries and return the number removed."""

        try:
            with self._connect() as connection:
                cursor = connection.execute(
                    "DELETE FROM nvd_cache WHERE expires_at <= ?",
                    (_utc_now().isoformat(),),
                )
                connection.execute(
                    "DELETE FROM cpe_catalog WHERE expires_at <= ?",
                    (_utc_now().isoformat(),),
                )
                connection.execute(
                    "DELETE FROM cpe_catalog_v2 WHERE expires_at <= ?",
                    (_utc_now().isoformat(),),
                )
                return cursor.rowcount
        except sqlite3.Error:
            LOGGER.exception("CVE cache database error")
            return 0

    def clear_all(self) -> None:
        """Clear all cache entries."""

        try:
            with self._connect() as connection:
                connection.execute("DELETE FROM nvd_cache")
                connection.execute("DELETE FROM cpe_catalog")
                connection.execute("DELETE FROM cpe_catalog_v2")
        except sqlite3.Error:
            LOGGER.exception("CVE cache database error")

    def get_cpe_catalog(self, identity: str) -> list[dict[str, Any]] | None:
        """Read a synchronized CPE discovery result for one product family."""

        record = self.get_cpe_catalog_record(identity)
        return record["products"] if record and record["state"] == "FRESH" else None

    def get_cpe_catalog_record(
        self,
        identity: str,
    ) -> dict[str, Any] | None:
        """Read versioned CPE intelligence with provenance and freshness."""

        try:
            with self._connect() as connection:
                row = connection.execute(
                    """SELECT products_json, source, source_version,
                              created_at, expires_at
                       FROM cpe_catalog_v2
                       WHERE identity = ? AND schema_version = ?""",
                    (identity, CPE_CATALOG_SCHEMA_VERSION),
                ).fetchone()
            if row is None:
                return None
            products = json.loads(row[0])
            if not isinstance(products, list) or any(
                not isinstance(product, dict) for product in products
            ):
                LOGGER.warning("Invalid CPE catalog entry ignored")
                return None
            now = _utc_now()
            expires_at = datetime.fromisoformat(row[4])
            return {
                "schemaVersion": CPE_CATALOG_SCHEMA_VERSION,
                "state": "FRESH" if expires_at > now else "STALE",
                "products": products,
                "negative": not products,
                "source": row[1],
                "sourceVersion": row[2],
                "createdAt": row[3],
                "expiresAt": row[4],
            }
        except (sqlite3.Error, ValueError, TypeError):
            LOGGER.exception("CPE catalog read failed; live discovery will be attempted")
            return None

    def set_cpe_catalog(
        self,
        identity: str,
        products: list[dict[str, Any]],
        *,
        source: str = "NVD_CPE_API",
        source_version: str = "2.0",
    ) -> None:
        """Persist a bounded NVD discovery snapshot, including negative results."""

        now = _utc_now()
        ttl = timedelta(hours=72 if not products else 24 * 14)
        try:
            with self._connect() as connection:
                connection.execute(
                    """INSERT OR REPLACE INTO cpe_catalog_v2
                       (identity, schema_version, source, source_version,
                        products_json, created_at, expires_at)
                       VALUES (?, ?, ?, ?, ?, ?, ?)""",
                    (
                        identity,
                        CPE_CATALOG_SCHEMA_VERSION,
                        source,
                        source_version,
                        json.dumps(products),
                        now.isoformat(),
                        (now + ttl).isoformat(),
                    ),
                )
        except sqlite3.Error:
            LOGGER.exception("CPE catalog write failed")

    def _ensure_schema(self) -> None:
        """Create the cache table."""

        with self._connect() as connection:
            connection.execute(
                """
                CREATE TABLE IF NOT EXISTS nvd_cache (
                    cache_key TEXT PRIMARY KEY,
                    endpoint TEXT NOT NULL,
                    request_params_json TEXT NOT NULL,
                    response_json TEXT NOT NULL,
                    created_at TEXT NOT NULL,
                    expires_at TEXT NOT NULL
                )
                """
            )
            connection.execute(
                """CREATE TABLE IF NOT EXISTS cpe_catalog (
                    identity TEXT PRIMARY KEY,
                    products_json TEXT NOT NULL,
                    expires_at TEXT NOT NULL
                )"""
            )
            connection.execute(
                """CREATE TABLE IF NOT EXISTS cpe_catalog_v2 (
                    identity TEXT NOT NULL,
                    schema_version TEXT NOT NULL,
                    source TEXT NOT NULL,
                    source_version TEXT NOT NULL,
                    products_json TEXT NOT NULL,
                    created_at TEXT NOT NULL,
                    expires_at TEXT NOT NULL,
                    PRIMARY KEY (identity, schema_version)
                )"""
            )

    @contextmanager
    def _connect(self) -> Connection:
        """Open a SQLite connection and always close it."""

        connection = sqlite3.connect(self.path)
        try:
            yield connection
            connection.commit()
        finally:
            connection.close()


def _utc_now() -> datetime:
    """Return the current UTC time."""

    return datetime.now(timezone.utc)
