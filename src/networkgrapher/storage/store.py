"""SQLite store for per-site topology snapshots, layouts, hidden nodes, and config backups."""

from __future__ import annotations

import hashlib
import json
import sqlite3
from datetime import datetime, timezone
from pathlib import Path

from networkgrapher.models.history import (
    ConfigBackupDetail,
    ConfigBackupSummary,
    SnapshotSummary,
)
from networkgrapher.models.topology import NodePosition, TopologySnapshot


class TopologyStore:
    """Lightweight SQLite persistence keeping each site's snapshots and layout isolated."""

    def __init__(self, db_path: Path) -> None:
        self.db_path = db_path
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self._init_schema()

    def _connect(self) -> sqlite3.Connection:
        conn = sqlite3.connect(self.db_path)
        conn.row_factory = sqlite3.Row
        return conn

    def _init_schema(self) -> None:
        with self._connect() as conn:
            conn.executescript(
                """
                CREATE TABLE IF NOT EXISTS snapshots (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    site_id TEXT NOT NULL,
                    collected_at TEXT NOT NULL,
                    payload_json TEXT NOT NULL
                );
                CREATE INDEX IF NOT EXISTS idx_snapshots_site_time
                    ON snapshots (site_id, id DESC);

                CREATE TABLE IF NOT EXISTS site_layouts (
                    site_id TEXT PRIMARY KEY,
                    positions_json TEXT NOT NULL
                );

                CREATE TABLE IF NOT EXISTS site_hidden_nodes (
                    site_id TEXT PRIMARY KEY,
                    hidden_ids_json TEXT NOT NULL
                );

                CREATE TABLE IF NOT EXISTS config_backups (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    site_id TEXT NOT NULL,
                    device_id TEXT NOT NULL,
                    hostname TEXT NOT NULL,
                    driver_used TEXT NOT NULL,
                    collected_at TEXT NOT NULL,
                    sha256 TEXT NOT NULL,
                    line_count INTEGER NOT NULL,
                    byte_size INTEGER NOT NULL,
                    changed INTEGER NOT NULL DEFAULT 1,
                    has_unsaved_changes INTEGER,
                    format TEXT NOT NULL DEFAULT 'text',
                    config_text TEXT NOT NULL DEFAULT '',
                    startup_config_text TEXT NOT NULL DEFAULT '',
                    error TEXT
                );
                CREATE INDEX IF NOT EXISTS idx_config_backups_site_dev
                    ON config_backups (site_id, device_id, id DESC);
                """
            )
            # Safe schema migration for existing DBs created before unsaved-config columns
            existing_cols = {
                str(r["name"]) for r in conn.execute("PRAGMA table_info(config_backups)").fetchall()
            }
            if "has_unsaved_changes" not in existing_cols:
                conn.execute("ALTER TABLE config_backups ADD COLUMN has_unsaved_changes INTEGER")
            if "startup_config_text" not in existing_cols:
                conn.execute(
                    "ALTER TABLE config_backups ADD COLUMN startup_config_text TEXT NOT NULL DEFAULT ''"
                )

    def save_snapshot(self, snapshot: TopologySnapshot) -> int:
        with self._connect() as conn:
            cur = conn.execute(
                "INSERT INTO snapshots (site_id, collected_at, payload_json) VALUES (?, ?, ?)",
                (snapshot.site_id, snapshot.collected_at.isoformat(), snapshot.model_dump_json()),
            )
            return int(cur.lastrowid or 0)

    def list_snapshots(self, site_id: str, limit: int = 30) -> list[SnapshotSummary]:
        with self._connect() as conn:
            rows = conn.execute(
                "SELECT id, site_id, collected_at, payload_json FROM snapshots "
                "WHERE site_id = ? ORDER BY id DESC LIMIT ?",
                (site_id, limit),
            ).fetchall()
        summaries: list[SnapshotSummary] = []
        for row in rows:
            try:
                payload = json.loads(row["payload_json"])
            except json.JSONDecodeError:
                payload = {}
            summaries.append(
                SnapshotSummary(
                    id=int(row["id"]),
                    site_id=str(row["site_id"]),
                    collected_at=str(row["collected_at"]),
                    device_count=len(payload.get("devices") or []),
                    link_count=len(payload.get("links") or []),
                    vlan_count=len(payload.get("vlans") or []),
                    warning_count=len(payload.get("warnings") or []),
                )
            )
        return summaries

    def get_snapshot_by_id(self, site_id: str, snapshot_id: int) -> TopologySnapshot | None:
        with self._connect() as conn:
            row = conn.execute(
                "SELECT payload_json FROM snapshots WHERE site_id = ? AND id = ?",
                (site_id, snapshot_id),
            ).fetchone()
        if not row:
            return None
        snapshot = TopologySnapshot.model_validate_json(row["payload_json"])
        snapshot.positions = self.get_layout(site_id)
        snapshot.hidden_node_ids = self.get_hidden_nodes(site_id)
        self._attach_unsaved_warnings(site_id, snapshot)
        return snapshot

    def _attach_unsaved_warnings(self, site_id: str, snapshot: TopologySnapshot) -> TopologySnapshot:
        """Reconcile unsaved-config warnings between snapshot discovery and latest config backups."""
        latest_backups = self.get_latest_backup_unsaved_status(site_id)
        if not latest_backups:
            return snapshot

        snap_ts = snapshot.collected_at.isoformat()
        for dev in snapshot.devices:
            hit = latest_backups.get(dev.id)
            if not hit:
                continue
            backup_id, backup_unsaved, backup_ts = hit
            backup_is_newer = backup_ts >= snap_ts

            if dev.has_unsaved_config is not None and not backup_is_newer:
                # Discovery ran more recently than the last backup; trust discovery's live result
                continue

            if backup_unsaved is True:
                dev.has_unsaved_config = True
                if not any("Unsaved running configuration" in w for w in dev.warnings):
                    dev.warnings.append(
                        f"Unsaved running configuration differs from startup/flash config (backup #{backup_id})"
                    )
                if not any(f"Unsaved config on {dev.hostname}" in w for w in snapshot.warnings):
                    snapshot.warnings.append(
                        f"Unsaved config on {dev.hostname} — running config differs from startup/flash (backup #{backup_id})"
                    )
            elif backup_unsaved is False and backup_is_newer:
                # Newer backup confirmed the config was saved to flash; clear any stale discovery warning
                dev.has_unsaved_config = False
                dev.warnings = [w for w in dev.warnings if "Unsaved running configuration" not in w]
                snapshot.warnings = [
                    w for w in snapshot.warnings if f"Unsaved config on {dev.hostname}" not in w
                ]
        return snapshot

    def get_latest_snapshot_with_id(self, site_id: str) -> tuple[int, TopologySnapshot] | None:
        with self._connect() as conn:
            row = conn.execute(
                "SELECT id, payload_json FROM snapshots WHERE site_id = ? ORDER BY id DESC LIMIT 1",
                (site_id,),
            ).fetchone()
        if not row:
            return None
        snapshot = TopologySnapshot.model_validate_json(row["payload_json"])
        snapshot.positions = self.get_layout(site_id)
        snapshot.hidden_node_ids = self.get_hidden_nodes(site_id)
        self._attach_unsaved_warnings(site_id, snapshot)
        return int(row["id"]), snapshot

    def get_previous_snapshot_with_id(
        self, site_id: str, before_id: int
    ) -> tuple[int, TopologySnapshot] | None:
        with self._connect() as conn:
            row = conn.execute(
                "SELECT id, payload_json FROM snapshots WHERE site_id = ? AND id < ? ORDER BY id DESC LIMIT 1",
                (site_id, before_id),
            ).fetchone()
        if not row:
            return None
        snapshot = TopologySnapshot.model_validate_json(row["payload_json"])
        return int(row["id"]), snapshot

    def get_latest_snapshot(self, site_id: str) -> TopologySnapshot | None:
        with self._connect() as conn:
            row = conn.execute(
                "SELECT payload_json FROM snapshots WHERE site_id = ? ORDER BY id DESC LIMIT 1",
                (site_id,),
            ).fetchone()
        if not row:
            return None
        snapshot = TopologySnapshot.model_validate_json(row["payload_json"])
        snapshot.positions = self.get_layout(site_id)
        snapshot.hidden_node_ids = self.get_hidden_nodes(site_id)
        self._attach_unsaved_warnings(site_id, snapshot)
        return snapshot

    def get_last_discovered_at(self, site_id: str) -> str | None:
        with self._connect() as conn:
            row = conn.execute(
                "SELECT collected_at FROM snapshots WHERE site_id = ? ORDER BY id DESC LIMIT 1",
                (site_id,),
            ).fetchone()
        return str(row["collected_at"]) if row else None

    def save_layout(self, site_id: str, positions: dict[str, NodePosition]) -> None:
        payload = json.dumps({k: v.model_dump() for k, v in positions.items()})
        with self._connect() as conn:
            conn.execute(
                """
                INSERT INTO site_layouts (site_id, positions_json)
                VALUES (?, ?)
                ON CONFLICT(site_id) DO UPDATE SET positions_json = excluded.positions_json
                """,
                (site_id, payload),
            )

    def get_layout(self, site_id: str) -> dict[str, NodePosition]:
        with self._connect() as conn:
            row = conn.execute(
                "SELECT positions_json FROM site_layouts WHERE site_id = ?",
                (site_id,),
            ).fetchone()
        if not row:
            return {}
        raw = json.loads(row["positions_json"])
        return {k: NodePosition.model_validate(v) for k, v in raw.items()}

    def save_hidden_nodes(self, site_id: str, hidden_ids: list[str]) -> None:
        payload = json.dumps(sorted(set(hidden_ids)))
        with self._connect() as conn:
            conn.execute(
                """
                INSERT INTO site_hidden_nodes (site_id, hidden_ids_json)
                VALUES (?, ?)
                ON CONFLICT(site_id) DO UPDATE SET hidden_ids_json = excluded.hidden_ids_json
                """,
                (site_id, payload),
            )

    def get_hidden_nodes(self, site_id: str) -> list[str]:
        with self._connect() as conn:
            row = conn.execute(
                "SELECT hidden_ids_json FROM site_hidden_nodes WHERE site_id = ?",
                (site_id,),
            ).fetchone()
        if not row:
            return []
        return [str(x) for x in json.loads(row["hidden_ids_json"])]

    # ------------------------------------------------------------------
    # Read-only Running-Config Backups (Phase 2B)
    # ------------------------------------------------------------------

    def save_config_backup(
        self,
        *,
        site_id: str,
        device_id: str,
        hostname: str,
        driver_used: str,
        config_text: str,
        startup_config_text: str = "",
        has_unsaved_changes: bool | None = None,
        fmt: str = "text",
        error: str | None = None,
        collected_at: datetime | None = None,
    ) -> ConfigBackupSummary:
        ts = (collected_at or datetime.now(timezone.utc)).isoformat()
        raw_bytes = config_text.encode("utf-8")
        digest = hashlib.sha256(raw_bytes).hexdigest() if config_text else ""
        line_count = len(config_text.splitlines()) if config_text else 0
        byte_size = len(raw_bytes)
        unsaved_db = None if has_unsaved_changes is None else (1 if has_unsaved_changes else 0)

        with self._connect() as conn:
            prev = conn.execute(
                "SELECT id, sha256 FROM config_backups "
                "WHERE site_id = ? AND device_id = ? AND error IS NULL "
                "ORDER BY id DESC LIMIT 1",
                (site_id, device_id),
            ).fetchone()
            changed = True
            if error is None and prev is not None and str(prev["sha256"]) == digest:
                changed = False

            cur = conn.execute(
                """
                INSERT INTO config_backups (
                    site_id, device_id, hostname, driver_used, collected_at,
                    sha256, line_count, byte_size, changed, has_unsaved_changes,
                    format, config_text, startup_config_text, error
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    site_id,
                    device_id,
                    hostname,
                    driver_used,
                    ts,
                    digest,
                    line_count,
                    byte_size,
                    1 if changed else 0,
                    unsaved_db,
                    fmt,
                    config_text,
                    startup_config_text,
                    error,
                ),
            )
            new_id = int(cur.lastrowid or 0)

        return ConfigBackupSummary(
            id=new_id,
            site_id=site_id,
            device_id=device_id,
            hostname=hostname,
            driver_used=driver_used,
            collected_at=ts,
            sha256=digest,
            line_count=line_count,
            byte_size=byte_size,
            changed=changed,
            has_unsaved_changes=has_unsaved_changes,
            format=fmt,
            error=error,
        )

    def get_latest_backup_unsaved_status(
        self, site_id: str
    ) -> dict[str, tuple[int, bool | None, str]]:
        """Return `{device_id: (backup_id, has_unsaved_changes, collected_at)}` for latest valid backups."""
        with self._connect() as conn:
            rows = conn.execute(
                """
                SELECT b.device_id, b.id, b.has_unsaved_changes, b.collected_at
                FROM config_backups b
                INNER JOIN (
                    SELECT device_id, MAX(id) AS max_id
                    FROM config_backups
                    WHERE site_id = ? AND error IS NULL
                    GROUP BY device_id
                ) latest ON b.id = latest.max_id
                WHERE b.has_unsaved_changes IS NOT NULL
                """,
                (site_id,),
            ).fetchall()
        return {
            str(r["device_id"]): (
                int(r["id"]),
                bool(r["has_unsaved_changes"]),
                str(r["collected_at"]),
            )
            for r in rows
        }

    def get_latest_unsaved_devices(self, site_id: str) -> dict[str, tuple[int, str]]:
        """Return `{device_id: (backup_id, hostname)}` for devices whose latest backup has unsaved config."""
        with self._connect() as conn:
            rows = conn.execute(
                """
                SELECT b.device_id, b.id, b.hostname, b.has_unsaved_changes
                FROM config_backups b
                INNER JOIN (
                    SELECT device_id, MAX(id) AS max_id
                    FROM config_backups
                    WHERE site_id = ? AND error IS NULL
                    GROUP BY device_id
                ) latest ON b.id = latest.max_id
                WHERE b.has_unsaved_changes = 1
                """,
                (site_id,),
            ).fetchall()
        return {str(r["device_id"]): (int(r["id"]), str(r["hostname"])) for r in rows}

    def list_config_backups(
        self, site_id: str, device_id: str | None = None, limit: int = 100
    ) -> list[ConfigBackupSummary]:
        with self._connect() as conn:
            if device_id:
                rows = conn.execute(
                    "SELECT id, site_id, device_id, hostname, driver_used, collected_at, "
                    "sha256, line_count, byte_size, changed, has_unsaved_changes, format, error "
                    "FROM config_backups WHERE site_id = ? AND device_id = ? "
                    "ORDER BY id DESC LIMIT ?",
                    (site_id, device_id, limit),
                ).fetchall()
            else:
                rows = conn.execute(
                    "SELECT id, site_id, device_id, hostname, driver_used, collected_at, "
                    "sha256, line_count, byte_size, changed, has_unsaved_changes, format, error "
                    "FROM config_backups WHERE site_id = ? "
                    "ORDER BY id DESC LIMIT ?",
                    (site_id, limit),
                ).fetchall()
        return [
            ConfigBackupSummary(
                id=int(r["id"]),
                site_id=str(r["site_id"]),
                device_id=str(r["device_id"]),
                hostname=str(r["hostname"]),
                driver_used=str(r["driver_used"]),
                collected_at=str(r["collected_at"]),
                sha256=str(r["sha256"]),
                line_count=int(r["line_count"]),
                byte_size=int(r["byte_size"]),
                changed=bool(r["changed"]),
                has_unsaved_changes=(
                    None if r["has_unsaved_changes"] is None else bool(r["has_unsaved_changes"])
                ),
                format=str(r["format"]),
                error=r["error"],
            )
            for r in rows
        ]

    def get_config_backup(self, site_id: str, backup_id: int) -> ConfigBackupDetail | None:
        with self._connect() as conn:
            r = conn.execute(
                "SELECT id, site_id, device_id, hostname, driver_used, collected_at, "
                "sha256, line_count, byte_size, changed, has_unsaved_changes, format, "
                "config_text, startup_config_text, error "
                "FROM config_backups WHERE site_id = ? AND id = ?",
                (site_id, backup_id),
            ).fetchone()
        if not r:
            return None
        return ConfigBackupDetail(
            id=int(r["id"]),
            site_id=str(r["site_id"]),
            device_id=str(r["device_id"]),
            hostname=str(r["hostname"]),
            driver_used=str(r["driver_used"]),
            collected_at=str(r["collected_at"]),
            sha256=str(r["sha256"]),
            line_count=int(r["line_count"]),
            byte_size=int(r["byte_size"]),
            changed=bool(r["changed"]),
            has_unsaved_changes=(
                None if r["has_unsaved_changes"] is None else bool(r["has_unsaved_changes"])
            ),
            format=str(r["format"]),
            config_text=str(r["config_text"]),
            startup_config_text=str(r["startup_config_text"] or ""),
            error=r["error"],
        )
