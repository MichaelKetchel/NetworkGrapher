"""FastAPI backend providing read-only per-site discovery, topology, and layout endpoints."""

from __future__ import annotations

import hashlib
from contextlib import asynccontextmanager

from fastapi import FastAPI, HTTPException
from fastapi.middleware.cors import CORSMiddleware
from fastapi.staticfiles import StaticFiles

from networkgrapher.backup.collector import (
    backup_device_config,
    run_site_config_backups,
    strip_volatile_diff_headers,
)
from networkgrapher.backup.differ import compute_config_diff
from networkgrapher.config import settings
from networkgrapher.discovery.collector import collect_site
from networkgrapher.discovery.drift import diff_snapshots
from networkgrapher.discovery.enrichment import resolve_site_client_ptr_hostnames
from networkgrapher.discovery.stitcher import build_topology_snapshot
from networkgrapher.integrations.netbox_client import fetch_netbox_dataset
from networkgrapher.integrations.netbox_diff import reconcile_snapshot_with_netbox
from networkgrapher.models.history import (
    ConfigBackupDetail,
    ConfigBackupRunResult,
    ConfigBackupSummary,
    ConfigDiffReport,
    SnapshotSummary,
    TopologyDriftReport,
)
from networkgrapher.models.netbox import NetBoxAuditReport
from networkgrapher.models.site import SiteSummary, load_all_sites
from networkgrapher.models.topology import NodePosition, TopologySnapshot
from networkgrapher.scheduler import BackgroundScheduler, export_backups_to_dir
from networkgrapher.storage.store import TopologyStore

store = TopologyStore(settings.db_path)
scheduler = BackgroundScheduler(store)


@asynccontextmanager
async def _lifespan(_app: FastAPI):
    scheduler.start()
    try:
        yield
    finally:
        await scheduler.stop()


app = FastAPI(
    title="NetworkGrapher API",
    version="0.1.0",
    description="Read-only multi-vendor network topology discovery isolated by site/project.",
    lifespan=_lifespan,
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=["http://localhost:5173", "http://127.0.0.1:5173"],
    allow_credentials=True,
    allow_methods=["GET", "POST", "PUT"],
    allow_headers=["*"],
)


def _get_site_or_404(site_id: str):
    sites = load_all_sites(settings.sites_dir)
    if site_id not in sites:
        raise HTTPException(status_code=404, detail=f"Site '{site_id}' not found in {settings.sites_dir}")
    return sites[site_id]


@app.get("/api/health")
def health() -> dict[str, object]:
    return {
        "status": "ok",
        "read_only": settings.read_only,
        "sites_dir": str(settings.sites_dir),
        "scheduler_enabled": scheduler.enabled,
    }


@app.get("/api/scheduler/status")
def scheduler_status() -> dict[str, object]:
    """Report optional background discovery/backup scheduler configuration and last run state."""
    return scheduler.status_dict()


@app.get("/api/sites", response_model=list[SiteSummary])
def list_sites() -> list[SiteSummary]:
    sites = load_all_sites(settings.sites_dir)
    return [
        SiteSummary(
            id=site.id,
            name=site.name,
            description=site.description,
            read_only=settings.read_only or site.read_only,
            device_count=len(site.devices),
            last_discovered_at=store.get_last_discovered_at(site.id),
            has_netbox=bool(site.netbox and site.netbox.url and site.netbox.token),
        )
        for site in sites.values()
    ]


@app.get("/api/sites/{site_id}/topology", response_model=TopologySnapshot)
async def get_site_topology(site_id: str) -> TopologySnapshot:
    site = _get_site_or_404(site_id)
    snapshot = store.get_latest_snapshot(site_id)
    if snapshot is not None:
        return snapshot

    # Auto-populate the built-in demo site on first view; for real sites wait for explicit discover
    if site_id == "demo":
        devices = await collect_site(site)
        snapshot = build_topology_snapshot(site, devices, store.get_layout(site_id))
        snapshot.hidden_node_ids = store.get_hidden_nodes(site_id)
        store.save_snapshot(snapshot)
        return snapshot

    return TopologySnapshot(
        site_id=site.id,
        site_name=site.name,
        read_only=True,
        positions=store.get_layout(site_id),
        hidden_node_ids=store.get_hidden_nodes(site_id),
        warnings=["No discovery snapshot yet for this site. Click 'Discover (Read-Only)' to poll devices."],
    )


@app.post("/api/sites/{site_id}/discover", response_model=TopologySnapshot)
async def discover_site(site_id: str) -> TopologySnapshot:
    """Trigger strictly read-only discovery for a single site and persist the snapshot."""
    site = _get_site_or_404(site_id)
    devices = await collect_site(site)
    ptr_hostnames = await resolve_site_client_ptr_hostnames(devices)
    snapshot = build_topology_snapshot(
        site,
        devices,
        store.get_layout(site_id),
        ptr_hostnames=ptr_hostnames,
    )
    snapshot.hidden_node_ids = store.get_hidden_nodes(site_id)
    store.save_snapshot(snapshot)
    return snapshot


@app.put("/api/sites/{site_id}/layout")
def save_site_layout(site_id: str, positions: dict[str, NodePosition]) -> dict[str, object]:
    """Persist custom canvas coordinates for a site."""
    _get_site_or_404(site_id)
    store.save_layout(site_id, positions)
    return {"saved": len(positions), "site_id": site_id}


@app.put("/api/sites/{site_id}/hidden-nodes")
def save_site_hidden_nodes(site_id: str, hidden_node_ids: list[str]) -> dict[str, object]:
    """Persist per-site hidden/ignored node IDs."""
    _get_site_or_404(site_id)
    store.save_hidden_nodes(site_id, hidden_node_ids)
    return {"hidden_count": len(set(hidden_node_ids)), "site_id": site_id}


@app.get("/api/sites/{site_id}/netbox/audit", response_model=NetBoxAuditReport)
async def audit_site_netbox(site_id: str) -> NetBoxAuditReport:
    """Run a strictly read-only reconciliation diff comparing live topology vs. NetBox."""
    site = _get_site_or_404(site_id)
    if not site.netbox or not site.netbox.url or not site.netbox.token:
        raise HTTPException(
            status_code=400,
            detail=f"Site '{site_id}' does not have a NetBox URL and token configured.",
        )
    snapshot = store.get_latest_snapshot(site_id)
    if snapshot is None:
        raise HTTPException(
            status_code=404,
            detail=f"No topology snapshot found for site '{site_id}'. Run discovery first.",
        )
    try:
        nb_dataset = await fetch_netbox_dataset(site.netbox)
    except Exception as exc:  # noqa: BLE001
        raise HTTPException(status_code=502, detail=f"NetBox API error: {exc}") from exc
    return reconcile_snapshot_with_netbox(
        snapshot,
        nb_dataset,
        site_filter=site.netbox.site_slug,
    )


# ----------------------------------------------------------------------
# Phase 2A: Historical Snapshots & Topology Drift
# ----------------------------------------------------------------------


@app.get("/api/sites/{site_id}/snapshots", response_model=list[SnapshotSummary])
def list_site_snapshots(site_id: str, limit: int = 30) -> list[SnapshotSummary]:
    """List persisted discovery snapshots for a site (newest first)."""
    _get_site_or_404(site_id)
    return store.list_snapshots(site_id, limit=min(max(limit, 1), 100))


@app.get("/api/sites/{site_id}/drift", response_model=TopologyDriftReport)
def get_site_drift(
    site_id: str,
    from_id: int | None = None,
    to_id: int | None = None,
) -> TopologyDriftReport:
    """Compare two persisted snapshots (defaults to latest vs. previous)."""
    site = _get_site_or_404(site_id)
    if to_id is not None:
        curr_snap = store.get_snapshot_by_id(site_id, to_id)
        if curr_snap is None:
            raise HTTPException(status_code=404, detail=f"Snapshot #{to_id} not found for '{site_id}'")
        curr_id = to_id
    else:
        latest = store.get_latest_snapshot_with_id(site_id)
        if latest is None:
            return TopologyDriftReport(site_id=site.id, site_name=site.name, has_baseline=False)
        curr_id, curr_snap = latest

    if from_id is not None:
        prev_snap = store.get_snapshot_by_id(site_id, from_id)
        if prev_snap is None:
            raise HTTPException(status_code=404, detail=f"Snapshot #{from_id} not found for '{site_id}'")
        prev_id = from_id
    else:
        prev = store.get_previous_snapshot_with_id(site_id, curr_id)
        if prev is None:
            return TopologyDriftReport(
                site_id=site.id,
                site_name=site.name,
                to_snapshot_id=curr_id,
                to_collected_at=curr_snap.collected_at.isoformat(),
                has_baseline=False,
            )
        prev_id, prev_snap = prev

    return diff_snapshots(prev_snap, curr_snap, from_snapshot_id=prev_id, to_snapshot_id=curr_id)


# ----------------------------------------------------------------------
# Phase 2B: Read-Only Running-Config Backups & Diff Viewer
# ----------------------------------------------------------------------


@app.post("/api/sites/{site_id}/backups/run", response_model=ConfigBackupRunResult)
async def backup_site_configs(site_id: str) -> ConfigBackupRunResult:
    """Capture strictly read-only running configs across all devices in a site."""
    site = _get_site_or_404(site_id)
    result = await run_site_config_backups(site, store)
    if settings.backup_export_dir is not None:
        export_backups_to_dir(site_id, store, result.backups, settings.backup_export_dir)
    return result


@app.get("/api/sites/{site_id}/backups", response_model=list[ConfigBackupSummary])
def list_site_backups(
    site_id: str,
    device_id: str | None = None,
    limit: int = 100,
) -> list[ConfigBackupSummary]:
    """List stored read-only config backups for a site (optionally filtered by device_id)."""
    _get_site_or_404(site_id)
    return store.list_config_backups(site_id, device_id=device_id, limit=min(max(limit, 1), 250))


@app.get("/api/sites/{site_id}/backups/diff", response_model=ConfigDiffReport)
def diff_site_backups(site_id: str, from_id: int, to_id: int) -> ConfigDiffReport:
    """Compute side-by-side and unified diff between two stored config backups."""
    _get_site_or_404(site_id)
    left = store.get_config_backup(site_id, from_id)
    right = store.get_config_backup(site_id, to_id)
    if left is None or right is None:
        raise HTTPException(status_code=404, detail="One or both config backup IDs were not found")
    return compute_config_diff(left, right)


def _build_unsaved_diff_report(detail: ConfigBackupDetail) -> ConfigDiffReport:
    """Compute a Startup/Flash vs. Running ConfigDiffReport from a backup detail."""
    if not detail.startup_config_text:
        raise HTTPException(
            status_code=400,
            detail=f"Backup #{detail.id} does not include a startup/flash config snapshot.",
        )
    startup_text = strip_volatile_diff_headers(detail.startup_config_text)
    running_text = strip_volatile_diff_headers(detail.config_text)
    startup_view = detail.model_copy(
        update={
            "driver_used": f"{detail.driver_used} (startup/flash)",
            "config_text": startup_text,
            "sha256": hashlib.sha256(startup_text.encode("utf-8")).hexdigest(),
        }
    )
    running_view = detail.model_copy(
        update={
            "config_text": running_text,
            "sha256": hashlib.sha256(running_text.encode("utf-8")).hexdigest(),
        }
    )
    return compute_config_diff(startup_view, running_view)


@app.get("/api/sites/{site_id}/backups/{backup_id}/unsaved-diff", response_model=ConfigDiffReport)
def diff_backup_unsaved(site_id: str, backup_id: int) -> ConfigDiffReport:
    """Compute side-by-side diff comparing saved startup/flash config against live running config."""
    _get_site_or_404(site_id)
    detail = store.get_config_backup(site_id, backup_id)
    if detail is None:
        raise HTTPException(status_code=404, detail=f"Config backup #{backup_id} not found")
    return _build_unsaved_diff_report(detail)


@app.get("/api/sites/{site_id}/devices/{device_id}/unsaved-diff", response_model=ConfigDiffReport)
async def diff_device_unsaved(
    site_id: str,
    device_id: str,
    refresh: bool = False,
) -> ConfigDiffReport:
    """Compare saved startup/flash config against running config for a single device.

    Reuses the latest stored unsaved backup when available (fast path), or performs a
    strictly read-only single-device config capture when the unsaved-config alert came
    from discovery (no matching backup yet) or when `refresh=true`.
    """
    site = _get_site_or_404(site_id)

    if not refresh:
        recent = store.list_config_backups(site_id, device_id=device_id, limit=5)
        latest_valid = next((b for b in recent if not b.error), None)
        if latest_valid is not None:
            detail = store.get_config_backup(site_id, latest_valid.id)
            if detail is not None and detail.startup_config_text:
                snap = store.get_latest_snapshot(site_id)
                snap_dev = (
                    next((d for d in snap.devices if d.id == device_id), None)
                    if snap is not None
                    else None
                )
                discovery_flagged = bool(snap_dev and snap_dev.has_unsaved_config is True)
                if detail.has_unsaved_changes is True or not discovery_flagged:
                    return _build_unsaved_diff_report(detail)

    fresh = await backup_device_config(site, device_id, store)
    if fresh is None:
        raise HTTPException(
            status_code=404,
            detail=f"Device '{device_id}' was not found in site '{site_id}' inventory.",
        )
    if fresh.error:
        raise HTTPException(
            status_code=502,
            detail=f"Read-only config capture failed for '{fresh.hostname}': {fresh.error}",
        )
    return _build_unsaved_diff_report(fresh)


@app.get("/api/sites/{site_id}/backups/{backup_id}", response_model=ConfigBackupDetail)
def get_site_backup_detail(site_id: str, backup_id: int) -> ConfigBackupDetail:
    """Fetch full stored configuration text for a single backup revision."""
    _get_site_or_404(site_id)
    detail = store.get_config_backup(site_id, backup_id)
    if detail is None:
        raise HTTPException(status_code=404, detail=f"Config backup #{backup_id} not found")
    return detail


# In production (after `npm run build`), serve the compiled Vue app directly
if settings.frontend_dist_dir.exists():
    app.mount("/", StaticFiles(directory=settings.frontend_dist_dir, html=True), name="frontend")
