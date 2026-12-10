"""SQLite store for per-site topology snapshots and saved node layouts."""

from __future__ import annotations

import json
import sqlite3
from pathlib import Path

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
                """
            )

    def save_snapshot(self, snapshot: TopologySnapshot) -> None:
        with self._connect() as conn:
            conn.execute(
                "INSERT INTO snapshots (site_id, collected_at, payload_json) VALUES (?, ?, ?)",
                (snapshot.site_id, snapshot.collected_at.isoformat(), snapshot.model_dump_json()),
            )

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
