"""Optional read-only background scheduler for periodic discovery, config backups, and local Git export."""

from __future__ import annotations

import asyncio
import logging
import subprocess
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path

from networkgrapher.backup.collector import run_site_config_backups
from networkgrapher.config import settings
from networkgrapher.discovery.collector import collect_site
from networkgrapher.discovery.enrichment import resolve_site_client_ptr_hostnames
from networkgrapher.discovery.stitcher import build_topology_snapshot
from networkgrapher.models.history import ConfigBackupSummary
from networkgrapher.models.site import SiteConfig, load_all_sites
from networkgrapher.storage.store import TopologyStore

logger = logging.getLogger("networkgrapher.scheduler")

_FORMAT_EXT: dict[str, str] = {
    "text": "cfg",
    "xml": "xml",
    "json": "json",
}


def select_target_site_ids(all_sites: dict[str, SiteConfig], configured_csv: str) -> list[str]:
    """Resolve which site IDs should be included in scheduled runs.

    When `configured_csv` is empty, targets all loaded sites except the built-in `demo` site.
    """
    requested = [s.strip() for s in configured_csv.split(",") if s.strip()]
    if requested:
        return [sid for sid in requested if sid in all_sites]
    return [sid for sid in sorted(all_sites.keys()) if sid != "demo"]


def export_backups_to_dir(
    site_id: str,
    store: TopologyStore,
    backups: list[ConfigBackupSummary],
    export_dir: Path,
) -> int:
    """Write latest running configs for a site to `<export_dir>/<site_id>/<device_id>.<ext>`.

    If `<export_dir>/.git` exists and files changed, creates a local Git commit (never pushes).
    """
    site_dir = export_dir / site_id
    site_dir.mkdir(parents=True, exist_ok=True)
    written = 0

    for summary in backups:
        if summary.error:
            continue
        detail = store.get_config_backup(site_id, summary.id)
        if detail is None or not detail.config_text:
            continue
        ext = _FORMAT_EXT.get(detail.format, "cfg")
        safe_id = "".join(ch if ch.isalnum() or ch in ("-", "_", ".") else "_" for ch in detail.device_id)
        dest = site_dir / f"{safe_id}.{ext}"
        existing = dest.read_text(encoding="utf-8") if dest.exists() else None
        if existing != detail.config_text:
            dest.write_text(detail.config_text, encoding="utf-8")
            written += 1

    if written > 0 and (export_dir / ".git").exists():
        try:
            subprocess.run(
                ["git", "-C", str(export_dir), "add", site_id],
                check=True,
                capture_output=True,
                timeout=15,
            )
            diff_check = subprocess.run(
                ["git", "-C", str(export_dir), "diff", "--cached", "--quiet"],
                capture_output=True,
                timeout=15,
            )
            if diff_check.returncode != 0:
                ts = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
                subprocess.run(
                    [
                        "git",
                        "-C",
                        str(export_dir),
                        "commit",
                        "-m",
                        f"Backup {site_id}: {written} config(s) updated ({ts})",
                    ],
                    check=True,
                    capture_output=True,
                    timeout=15,
                )
        except Exception as exc:  # noqa: BLE001
            logger.warning("Local git commit in %s failed: %s", export_dir, exc)

    return written


@dataclass
class SchedulerState:
    """Observable status snapshot for `GET /api/scheduler/status`."""

    discover_interval_minutes: int = 0
    backup_interval_minutes: int = 0
    last_discover_at: str | None = None
    last_backup_at: str | None = None
    discover_runs: int = 0
    backup_runs: int = 0
    last_errors: list[str] = field(default_factory=list)


class BackgroundScheduler:
    """Lightweight read-only asyncio scheduler for periodic site discovery and config backups."""

    def __init__(self, store: TopologyStore) -> None:
        self._store = store
        self._tasks: list[asyncio.Task[None]] = []
        self._stop_event = asyncio.Event()
        self.state = SchedulerState(
            discover_interval_minutes=max(0, settings.auto_discover_interval_minutes),
            backup_interval_minutes=max(0, settings.auto_backup_interval_minutes),
        )

    @property
    def enabled(self) -> bool:
        return self.state.discover_interval_minutes > 0 or self.state.backup_interval_minutes > 0

    def status_dict(self) -> dict[str, object]:
        sites = load_all_sites(settings.sites_dir)
        targets = select_target_site_ids(sites, settings.scheduled_sites)
        return {
            "enabled": self.enabled,
            "read_only": True,
            "target_sites": targets,
            "discover_interval_minutes": self.state.discover_interval_minutes,
            "backup_interval_minutes": self.state.backup_interval_minutes,
            "backup_export_enabled": settings.backup_export_dir is not None,
            "last_discover_at": self.state.last_discover_at,
            "last_backup_at": self.state.last_backup_at,
            "discover_runs": self.state.discover_runs,
            "backup_runs": self.state.backup_runs,
            "last_errors": list(self.state.last_errors),
        }

    async def run_discover_cycle(self) -> int:
        """Run one strictly read-only discovery pass across scheduled sites."""
        sites = load_all_sites(settings.sites_dir)
        targets = select_target_site_ids(sites, settings.scheduled_sites)
        errors: list[str] = []
        succeeded = 0

        for site_id in targets:
            site = sites[site_id]
            try:
                devices = await collect_site(site)
                ptrs = await resolve_site_client_ptr_hostnames(devices)
                snap = build_topology_snapshot(
                    site,
                    devices,
                    self._store.get_layout(site_id),
                    ptr_hostnames=ptrs,
                )
                snap.hidden_node_ids = self._store.get_hidden_nodes(site_id)
                self._store.save_snapshot(snap)
                succeeded += 1
            except Exception as exc:  # noqa: BLE001
                msg = f"Scheduled discover failed for '{site_id}': {exc}"
                logger.warning(msg)
                errors.append(msg)

        self.state.discover_runs += 1
        self.state.last_discover_at = datetime.now(timezone.utc).isoformat()
        if errors:
            self.state.last_errors = errors[-10:]
        return succeeded

    async def run_backup_cycle(self) -> int:
        """Run one strictly read-only config backup pass across scheduled sites."""
        sites = load_all_sites(settings.sites_dir)
        targets = select_target_site_ids(sites, settings.scheduled_sites)
        errors: list[str] = []
        succeeded = 0

        for site_id in targets:
            site = sites[site_id]
            try:
                result = await run_site_config_backups(site, self._store)
                if settings.backup_export_dir is not None:
                    export_backups_to_dir(
                        site_id, self._store, result.backups, settings.backup_export_dir
                    )
                succeeded += 1
            except Exception as exc:  # noqa: BLE001
                msg = f"Scheduled backup failed for '{site_id}': {exc}"
                logger.warning(msg)
                errors.append(msg)

        self.state.backup_runs += 1
        self.state.last_backup_at = datetime.now(timezone.utc).isoformat()
        if errors:
            self.state.last_errors = errors[-10:]
        return succeeded

    async def _loop(self, interval_minutes: int, kind: str) -> None:
        wait_seconds = max(60, interval_minutes * 60)
        while not self._stop_event.is_set():
            try:
                await asyncio.wait_for(self._stop_event.wait(), timeout=wait_seconds)
                break
            except TimeoutError:
                pass
            if kind == "discover":
                await self.run_discover_cycle()
            else:
                await self.run_backup_cycle()

    def start(self) -> None:
        self._stop_event.clear()
        if self.state.discover_interval_minutes > 0:
            self._tasks.append(
                asyncio.create_task(
                    self._loop(self.state.discover_interval_minutes, "discover"),
                    name="ng-scheduled-discover",
                )
            )
        if self.state.backup_interval_minutes > 0:
            self._tasks.append(
                asyncio.create_task(
                    self._loop(self.state.backup_interval_minutes, "backup"),
                    name="ng-scheduled-backup",
                )
            )

    async def stop(self) -> None:
        self._stop_event.set()
        for task in self._tasks:
            task.cancel()
        if self._tasks:
            await asyncio.gather(*self._tasks, return_exceptions=True)
        self._tasks.clear()
