"""Command-line interface for NetworkGrapher (site listing, read-only discovery, API server)."""

from __future__ import annotations

import asyncio

import typer
import uvicorn
from rich.console import Console
from rich.table import Table

from networkgrapher.config import settings
from networkgrapher.discovery.collector import collect_site
from networkgrapher.discovery.stitcher import build_topology_snapshot
from networkgrapher.integrations.netbox_client import fetch_netbox_dataset
from networkgrapher.integrations.netbox_diff import reconcile_snapshot_with_netbox
from networkgrapher.models.site import load_all_sites
from networkgrapher.storage.store import TopologyStore

app = typer.Typer(help="NetworkGrapher — multi-vendor read-only network topology mapper.")
console = Console()


@app.command()
def sites() -> None:
    """List all configured sites/projects in sites/."""
    loaded = load_all_sites(settings.sites_dir)
    if not loaded:
        console.print(f"[yellow]No site files found in {settings.sites_dir}[/yellow]")
        raise typer.Exit(1)

    table = Table(title="Configured Sites")
    table.add_column("ID", style="cyan")
    table.add_column("Name")
    table.add_column("Devices", justify="right")
    table.add_column("Mode")
    for site in loaded.values():
        table.add_row(
            site.id,
            site.name,
            str(len(site.devices)),
            "READ-ONLY" if (settings.read_only or site.read_only) else "READ-WRITE",
        )
    console.print(table)


@app.command()
def discover(site_id: str = typer.Argument("demo", help="Site ID from sites/<id>.yaml")) -> None:
    """Run strictly read-only discovery for a site and save the snapshot."""
    loaded = load_all_sites(settings.sites_dir)
    if site_id not in loaded:
        console.print(f"[red]Unknown site '{site_id}'. Available: {', '.join(loaded.keys())}[/red]")
        raise typer.Exit(1)

    site = loaded[site_id]
    store = TopologyStore(settings.db_path)

    console.print(f"[bold cyan]Discovering site '{site.name}' ({len(site.devices)} devices, READ-ONLY)...[/bold cyan]")
    devices = asyncio.run(collect_site(site))
    snapshot = build_topology_snapshot(site, devices, store.get_layout(site.id))
    store.save_snapshot(snapshot)

    table = Table(title=f"Discovered Devices — {site.name}")
    table.add_column("Device", style="cyan")
    table.add_column("IP")
    table.add_column("Driver")
    table.add_column("Status")
    table.add_column("Interfaces", justify="right")
    table.add_column("LLDP", justify="right")
    for dev in snapshot.devices:
        status_style = "green" if dev.status == "online" else ("yellow" if dev.status == "discovered_neighbor" else "red")
        table.add_row(
            dev.hostname,
            dev.management_ip,
            dev.driver_used,
            f"[{status_style}]{dev.status}[/{status_style}]",
            str(len(dev.interfaces)),
            str(len(dev.lldp_neighbors)),
        )
    console.print(table)
    console.print(
        f"[green]Stitched {len(snapshot.links)} links, "
        f"{len(snapshot.vlans)} VLANs, and {len(snapshot.subnets)} subnets.[/green]"
    )
    for warn in snapshot.warnings:
        console.print(f"[yellow]Warning:[/yellow] {warn}")


@app.command(name="netbox-audit")
def netbox_audit(site_id: str = typer.Argument(..., help="Site ID from sites/<id>.yaml")) -> None:
    """Run a strictly read-only reconciliation diff comparing latest snapshot against NetBox."""
    loaded = load_all_sites(settings.sites_dir)
    if site_id not in loaded:
        console.print(f"[red]Unknown site '{site_id}'. Available: {', '.join(loaded.keys())}[/red]")
        raise typer.Exit(1)

    site = loaded[site_id]
    if not site.netbox or not site.netbox.url or not site.netbox.token:
        console.print(f"[red]Site '{site_id}' has no netbox.url / netbox.token configured.[/red]")
        raise typer.Exit(1)

    store = TopologyStore(settings.db_path)
    snapshot = store.get_latest_snapshot(site_id)
    if snapshot is None:
        console.print(f"[red]No snapshot found for '{site_id}'. Run `networkgrapher discover {site_id}` first.[/red]")
        raise typer.Exit(1)

    console.print(f"[bold cyan]Auditing '{site.name}' against NetBox (READ-ONLY)...[/bold cyan]")
    nb_data = asyncio.run(fetch_netbox_dataset(site.netbox))
    report = reconcile_snapshot_with_netbox(snapshot, nb_data, site_filter=site.netbox.site_slug)

    summary_tbl = Table(title=f"NetBox Reconciliation Summary — {site.name} (NetBox {report.netbox_version})")
    summary_tbl.add_column("Category", style="cyan")
    summary_tbl.add_column("Matched", justify="right", style="green")
    summary_tbl.add_column("Drifted", justify="right", style="yellow")
    summary_tbl.add_column("Live Only", justify="right", style="blue")
    summary_tbl.add_column("NetBox Only", justify="right", style="dim")
    for label, counts in (
        ("Devices (DCIM)", report.summary.devices),
        ("VMs / LXCs", report.summary.vms),
        ("Cables", report.summary.cables),
        ("VLANs", report.summary.vlans),
        ("Prefixes", report.summary.prefixes),
    ):
        summary_tbl.add_row(
            label,
            str(counts.matched),
            str(counts.drifted),
            str(counts.live_only),
            str(counts.netbox_only),
        )
    console.print(summary_tbl)

    for dev in report.devices:
        if dev.status != "matched":
            detail = "; ".join(f"{d.field}: live={d.live_value} vs nb={d.netbox_value}" for d in dev.diffs)
            if dev.missing_interfaces_in_netbox:
                missing_str = f"{len(dev.missing_interfaces_in_netbox)} ports missing in NetBox"
                detail = f"{detail}; {missing_str}" if detail else missing_str
            name = dev.live_hostname or dev.netbox_name or "?"
            console.print(f"  [yellow][Device/{dev.status}][/yellow] {name} {f'— {detail}' if detail else ''}")

    for warn in report.warnings:
        console.print(f"[yellow]Warning:[/yellow] {warn}")


@app.command()
def serve(
    host: str = typer.Option("127.0.0.1", help="Bind address"),
    port: int = typer.Option(8000, help="Port"),
    reload: bool = typer.Option(True, help="Enable auto-reload for development"),
) -> None:
    """Start the FastAPI backend server."""
    uvicorn.run("networkgrapher.api.app:app", host=host, port=port, reload=reload)


if __name__ == "__main__":
    app()
