"""FastAPI backend providing read-only per-site discovery, topology, and layout endpoints."""

from __future__ import annotations

from fastapi import FastAPI, HTTPException
from fastapi.middleware.cors import CORSMiddleware
from fastapi.staticfiles import StaticFiles

from networkgrapher.config import settings
from networkgrapher.discovery.collector import collect_site
from networkgrapher.discovery.stitcher import build_topology_snapshot
from networkgrapher.models.site import SiteSummary, load_all_sites
from networkgrapher.models.topology import NodePosition, TopologySnapshot
from networkgrapher.storage.store import TopologyStore

app = FastAPI(
    title="NetworkGrapher API",
    version="0.1.0",
    description="Read-only multi-vendor network topology discovery isolated by site/project.",
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=["http://localhost:5173", "http://127.0.0.1:5173"],
    allow_credentials=True,
    allow_methods=["GET", "POST", "PUT"],
    allow_headers=["*"],
)

store = TopologyStore(settings.db_path)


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
    }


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
    snapshot = build_topology_snapshot(site, devices, store.get_layout(site_id))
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


# In production (after `npm run build`), serve the compiled Vue app directly
if settings.frontend_dist_dir.exists():
    app.mount("/", StaticFiles(directory=settings.frontend_dist_dir, html=True), name="frontend")
