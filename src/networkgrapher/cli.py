"""Command-line interface for NetworkGrapher (site listing, read-only discovery, API server)."""

from __future__ import annotations

import asyncio

import typer
import uvicorn
from rich.console import Console
from rich.table import Table

from networkgrapher.backup.collector import run_site_config_backups
from networkgrapher.config import settings
from networkgrapher.discovery.collector import collect_site
from networkgrapher.discovery.drift import diff_snapshots
from networkgrapher.discovery.enrichment import resolve_site_client_ptr_hostnames
from networkgrapher.discovery.stitcher import build_topology_snapshot
from networkgrapher.integrations.netbox_client import fetch_netbox_dataset
from networkgrapher.integrations.netbox_diff import reconcile_snapshot_with_netbox
from networkgrapher.models.site import load_all_sites
from networkgrapher.models.topology import DeviceRole, LinkType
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

    async def _run() -> tuple[list, dict[str, str]]:
        collected = await collect_site(site)
        ptrs = await resolve_site_client_ptr_hostnames(collected)
        return collected, ptrs

    devices, ptr_hostnames = asyncio.run(_run())
    snapshot = build_topology_snapshot(
        site,
        devices,
        store.get_layout(site.id),
        ptr_hostnames=ptr_hostnames,
    )
    store.save_snapshot(snapshot)

    infra_and_guests = [d for d in snapshot.devices if d.role != DeviceRole.CLIENT]
    clients = [d for d in snapshot.devices if d.role == DeviceRole.CLIENT]
    infra_links = [l for l in snapshot.links if l.link_type != LinkType.CLIENT]

    table = Table(title=f"Discovered Devices — {site.name}")
    table.add_column("Device", style="cyan")
    table.add_column("IP")
    table.add_column("Driver")
    table.add_column("Status")
    table.add_column("Interfaces", justify="right")
    table.add_column("LLDP", justify="right")
    for dev in infra_and_guests:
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
    client_suffix = f", and {len(clients)} clients" if clients else ""
    console.print(
        f"[green]Stitched {len(infra_links)} links, "
        f"{len(snapshot.vlans)} VLANs, {len(snapshot.subnets)} subnets{client_suffix}.[/green]"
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
def drift(site_id: str = typer.Argument(..., help="Site ID from sites/<id>.yaml")) -> None:
    """Compare the latest topology snapshot against the previous snapshot for a site."""
    loaded = load_all_sites(settings.sites_dir)
    if site_id not in loaded:
        console.print(f"[red]Unknown site '{site_id}'. Available: {', '.join(loaded.keys())}[/red]")
        raise typer.Exit(1)

    store = TopologyStore(settings.db_path)
    latest = store.get_latest_snapshot_with_id(site_id)
    if latest is None:
        console.print(f"[yellow]No snapshots found for '{site_id}'.[/yellow]")
        raise typer.Exit(1)
    curr_id, curr_snap = latest
    prev = store.get_previous_snapshot_with_id(site_id, curr_id)
    if prev is None:
        console.print(f"[yellow]Only 1 snapshot (#{curr_id}) exists for '{site_id}' — run discover again to detect drift.[/yellow]")
        return
    prev_id, prev_snap = prev
    report = diff_snapshots(prev_snap, curr_snap, from_snapshot_id=prev_id, to_snapshot_id=curr_id)

    console.print(
        f"[bold cyan]Topology Drift — {report.site_name} (#{prev_id} → #{curr_id}): "
        f"{report.counts.total} change(s) "
        f"({report.counts.critical} critical, {report.counts.warning} warning, {report.counts.info} info)[/bold cyan]"
    )
    if not report.events:
        console.print("[green]No topology drift detected between snapshots.[/green]")
        return

    tbl = Table()
    tbl.add_column("Severity")
    tbl.add_column("Category", style="cyan")
    tbl.add_column("Change")
    tbl.add_column("Details")
    for ev in report.events:
        color = "red" if ev.severity == "critical" else ("yellow" if ev.severity == "warning" else "blue")
        tbl.add_row(f"[{color}]{ev.severity.upper()}[/{color}]", ev.category, ev.title, ev.detail)
    console.print(tbl)


@app.command()
def backup(site_id: str = typer.Argument(..., help="Site ID from sites/<id>.yaml")) -> None:
    """Capture strictly read-only running-config backups for all devices in a site."""
    loaded = load_all_sites(settings.sites_dir)
    if site_id not in loaded:
        console.print(f"[red]Unknown site '{site_id}'. Available: {', '.join(loaded.keys())}[/red]")
        raise typer.Exit(1)

    site = loaded[site_id]
    store = TopologyStore(settings.db_path)
    console.print(f"[bold cyan]Backing up running configs for '{site.name}' (READ-ONLY)...[/bold cyan]")
    result = asyncio.run(run_site_config_backups(site, store))

    tbl = Table(title=f"Config Backups — {site.name}")
    tbl.add_column("Device", style="cyan")
    tbl.add_column("Driver")
    tbl.add_column("Format")
    tbl.add_column("Lines", justify="right")
    tbl.add_column("SHA-256")
    tbl.add_column("Status")
    for b in result.backups:
        if b.error:
            st = f"[red]ERROR: {b.error}[/red]"
        else:
            st = "[yellow]CHANGED[/yellow]" if b.changed else "[green]UNCHANGED[/green]"
            if b.has_unsaved_changes is True:
                st += " [bold red](UNSAVED IN FLASH!)[/bold red]"
            elif b.has_unsaved_changes is False:
                st += " [dim](saved)[/dim]"
        tbl.add_row(
            b.hostname,
            b.driver_used,
            b.format,
            str(b.line_count),
            b.sha256[:10] if b.sha256 else "—",
            st,
        )
    console.print(tbl)
    console.print(
        f"[green]Completed: {result.succeeded}/{result.total_devices} succeeded "
        f"({result.changed} changed, {result.unchanged} unchanged, "
        f"{result.unsaved} unsaved in flash, {result.failed} failed).[/green]"
    )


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
