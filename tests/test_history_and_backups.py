"""Unit tests for Phase 2A topology drift detection and Phase 2B config backups & diffing."""

from __future__ import annotations

from pathlib import Path

import pytest

from networkgrapher.backup.collector import (
    _clean_cli_config,
    _strip_volatile_json,
    compare_running_vs_startup,
    normalize_for_unsaved_compare,
    run_site_config_backups,
    strip_volatile_diff_headers,
)
from networkgrapher.backup.differ import compute_config_diff
from networkgrapher.discovery.drift import diff_snapshots
from networkgrapher.models.site import load_site
from networkgrapher.models.topology import (
    DeviceFactSheet,
    DeviceRole,
    DeviceStatus,
    LinkType,
    SubnetInfo,
    TopologyLink,
    TopologySnapshot,
    VlanSummary,
)
from networkgrapher.storage.store import TopologyStore


def test_topology_drift_detects_speed_downgrade_vm_migration_and_vlan_changes():
    prev = TopologySnapshot(
        site_id="lab",
        site_name="Lab",
        devices=[
            DeviceFactSheet(
                id="sw-1",
                hostname="sw-1",
                management_ip="10.0.10.2",
                driver_used="arista_ssh:json",
                role=DeviceRole.CORE_SWITCH,
                status=DeviceStatus.ONLINE,
                os_version="4.22.1F",
                ha_group_id="mlag:core",
                ha_state="active",
            ),
            DeviceFactSheet(
                id="sw-2",
                hostname="sw-2",
                management_ip="10.0.10.3",
                driver_used="arista_ssh:json",
                role=DeviceRole.ACCESS_SWITCH,
                status=DeviceStatus.ONLINE,
            ),
            DeviceFactSheet(
                id="pve-1",
                hostname="pve-1",
                management_ip="10.0.10.21",
                driver_used="proxmox:api_ro",
                role=DeviceRole.HYPERVISOR,
            ),
            DeviceFactSheet(
                id="pve-2",
                hostname="pve-2",
                management_ip="10.0.10.22",
                driver_used="proxmox:api_ro",
                role=DeviceRole.HYPERVISOR,
            ),
            DeviceFactSheet(
                id="pve-1-qemu-101",
                hostname="app-vm",
                management_ip="10.0.20.5",
                driver_used="proxmox:api_ro",
                role=DeviceRole.VM,
                status=DeviceStatus.ONLINE,
                parent_device_id="pve-1",
            ),
        ],
        links=[
            TopologyLink(
                id="sw-1:Et1--sw-2:Et1",
                source_id="sw-1",
                source_interface="Ethernet1",
                target_id="sw-2",
                target_interface="Ethernet1",
                link_type=LinkType.LAG,
                speed_mbps=20_000,
                member_links=2,
                vlan_mismatch=[99],
            )
        ],
        vlans=[VlanSummary(vlan_id=10, name="Mgmt", device_ids=["sw-1", "sw-2"])],
        subnets=[SubnetInfo(cidr="10.0.10.0/24", vlan_id=10, device_ids=["sw-1"])],
    )

    curr = TopologySnapshot(
        site_id="lab",
        site_name="Lab",
        devices=[
            DeviceFactSheet(
                id="sw-1",
                hostname="sw-1",
                management_ip="10.0.10.2",
                driver_used="arista_ssh:json",
                role=DeviceRole.CORE_SWITCH,
                status=DeviceStatus.ONLINE,
                os_version="4.29.0F",  # upgraded
                ha_group_id="mlag:core",
                ha_state="degraded",  # critical!
            ),
            DeviceFactSheet(
                id="sw-2",
                hostname="sw-2",
                management_ip="10.0.10.3",
                driver_used="arista_ssh:json",
                role=DeviceRole.ACCESS_SWITCH,
                status=DeviceStatus.UNREACHABLE,  # critical!
            ),
            DeviceFactSheet(
                id="pve-1",
                hostname="pve-1",
                management_ip="10.0.10.21",
                driver_used="proxmox:api_ro",
                role=DeviceRole.HYPERVISOR,
            ),
            DeviceFactSheet(
                id="pve-2",
                hostname="pve-2",
                management_ip="10.0.10.22",
                driver_used="proxmox:api_ro",
                role=DeviceRole.HYPERVISOR,
            ),
            DeviceFactSheet(
                id="pve-1-qemu-101",
                hostname="app-vm",
                management_ip="10.0.20.5",
                driver_used="proxmox:api_ro",
                role=DeviceRole.VM,
                status=DeviceStatus.ONLINE,
                parent_device_id="pve-2",  # migrated!
            ),
        ],
        links=[
            TopologyLink(
                id="sw-1:Et1--sw-2:Et1",
                source_id="sw-1",
                source_interface="Ethernet1",
                target_id="sw-2",
                target_interface="Ethernet1",
                link_type=LinkType.LAG,
                speed_mbps=10_000,  # downgraded!
                member_links=1,  # dropped member!
                vlan_mismatch=[40],  # 99 resolved, 40 added!
            )
        ],
        vlans=[
            VlanSummary(vlan_id=10, name="Mgmt", device_ids=["sw-1", "sw-2"]),
            VlanSummary(vlan_id=40, name="IoT", device_ids=["sw-1"]),
        ],
        subnets=[SubnetInfo(cidr="10.0.10.0/24", vlan_id=10, device_ids=["sw-1"])],
    )

    report = diff_snapshots(prev, curr, from_snapshot_id=1, to_snapshot_id=2)
    kinds = {e.kind for e in report.events}
    assert "speed_downgrade" in kinds
    assert "lag_members_changed" in kinds
    assert "device_unreachable" in kinds
    assert "ha_state_changed" in kinds
    assert "vm_migrated" in kinds
    assert "os_version_changed" in kinds
    assert "vlan_mismatch_added" in kinds
    assert "vlan_mismatch_resolved" in kinds
    assert "vlan_added" in kinds
    assert report.counts.critical >= 4


def test_config_backup_deduplication_and_side_by_side_diff(tmp_path: Path):
    store = TopologyStore(tmp_path / "backups.db")

    b1 = store.save_config_backup(
        site_id="lab",
        device_id="sw-1",
        hostname="sw-1",
        driver_used="arista_ssh:backup_ro",
        config_text="hostname sw-1\nvlan 10\n   name Mgmt\n!\n",
    )
    assert b1.changed is True

    # Identical backup marks changed=False
    b2 = store.save_config_backup(
        site_id="lab",
        device_id="sw-1",
        hostname="sw-1",
        driver_used="arista_ssh:backup_ro",
        config_text="hostname sw-1\nvlan 10\n   name Mgmt\n!\n",
    )
    assert b2.changed is False
    assert b2.sha256 == b1.sha256

    # Modified config marks changed=True and produces aligned side-by-side diff
    b3 = store.save_config_backup(
        site_id="lab",
        device_id="sw-1",
        hostname="sw-1",
        driver_used="arista_ssh:backup_ro",
        config_text="hostname sw-1\nvlan 10\n   name Management\nvlan 20\n   name Servers\n!\n",
    )
    assert b3.changed is True

    d1 = store.get_config_backup("lab", b1.id)
    d3 = store.get_config_backup("lab", b3.id)
    assert d1 is not None and d3 is not None

    diff = compute_config_diff(d1, d3)
    assert diff.identical is False
    assert diff.added_lines == 3
    assert diff.removed_lines == 1
    assert any(r.tag == "replace" for r in diff.rows)
    assert any(r.tag == "insert" for r in diff.rows)
    assert "+vlan 20" in diff.unified_diff

    # Per-site isolation check
    assert store.list_config_backups("other") == []


@pytest.mark.asyncio
async def test_demo_site_config_backup_run_end_to_end(tmp_path: Path):
    demo_path = Path(__file__).resolve().parents[1] / "sites" / "demo.yaml"
    site = load_site(demo_path)
    store = TopologyStore(tmp_path / "demo.db")

    first = await run_site_config_backups(site, store)
    assert first.succeeded == len(site.devices)
    assert first.changed == len(site.devices)
    assert first.failed == 0

    second = await run_site_config_backups(site, store)
    assert second.unchanged == len(site.devices)
    assert second.changed == 0


def test_unsaved_config_normalization_and_snapshot_warning_overlay(tmp_path: Path):
    running = (
        "Current configuration:\n"
        "!\n"
        "ver 08.0.95\n"
        "vlan 10\n"
        "!\n"
        "end\n"
    )
    startup_same = (
        "!\n"
        "Startup-config data location is flash memory\n"
        "Startup configuration:\n"
        "!\n"
        "ver 08.0.95\n"
        "vlan 10\n"
        "end\n"
    )
    startup_older = "ver 08.0.95\n"

    assert normalize_for_unsaved_compare(running) == normalize_for_unsaved_compare(startup_same)
    assert normalize_for_unsaved_compare(running) != normalize_for_unsaved_compare(startup_older)

    store = TopologyStore(tmp_path / "unsaved.db")
    snap = TopologySnapshot(
        site_id="lab",
        site_name="Lab",
        devices=[
            DeviceFactSheet(
                id="sw-1",
                hostname="sw-1",
                management_ip="10.0.10.2",
                driver_used="ruckus_icx:ssh",
                role=DeviceRole.CORE_SWITCH,
            )
        ],
    )
    store.save_snapshot(snap)

    # Save backup with unsaved changes -> warning appears on device and snapshot
    b1 = store.save_config_backup(
        site_id="lab",
        device_id="sw-1",
        hostname="sw-1",
        driver_used="ruckus_icx:backup_ro",
        config_text=running,
        startup_config_text=startup_older,
        has_unsaved_changes=True,
    )
    loaded = store.get_latest_snapshot("lab")
    assert loaded is not None
    assert any("Unsaved running configuration" in w for w in loaded.devices[0].warnings)
    assert any(f"backup #{b1.id}" in w for w in loaded.warnings)

    # Once saved to flash and backed up again -> warning clears automatically
    store.save_config_backup(
        site_id="lab",
        device_id="sw-1",
        hostname="sw-1",
        driver_used="ruckus_icx:backup_ro",
        config_text=running,
        startup_config_text=startup_same,
        has_unsaved_changes=False,
    )
    loaded_clean = store.get_latest_snapshot("lab")
    assert loaded_clean is not None
    assert loaded_clean.devices[0].warnings == []
    assert loaded_clean.warnings == []


def test_volatile_clock_and_opnsense_statistics_stripped_from_backups():
    cfg_a = _clean_cli_config("hostname sw-01\nclock set 02:09:31 10 december 2026\nvlan 10\n")
    cfg_b = _clean_cli_config("hostname sw-01\nclock set 02:15:44 10 december 2026\nvlan 10\n")
    assert cfg_a == cfg_b
    assert "clock set" not in cfg_a

    ov_a = _strip_volatile_json(
        [{"device": "igb0", "ipv4": [{"ipaddr": "10.0.10.1/24"}], "statistics": {"bytes received": "100"}}]
    )
    ov_b = _strip_volatile_json(
        [{"device": "igb0", "ipv4": [{"ipaddr": "10.0.10.1/24"}], "statistics": {"bytes received": "999999"}}]
    )
    assert ov_a == ov_b
    assert "statistics" not in ov_a[0]


def test_arista_startup_last_modified_line_ignored_in_unsaved_compare():
    running = (
        "! Command: show running-config\n"
        "! device: sw-spine-01 (DCS-7050SX3, EOS-4.29.0F)\n"
        "!\n"
        "hostname sw-spine-01\n"
        "!\n"
        "vlan 10\n"
        "   name Mgmt\n"
        "!\n"
        "interface Management1\n"
        "   ip address 10.0.10.2/24\n"
        "!\n"
        "end\n"
    )
    startup_same = (
        "! Command: show startup-config\n"
        "! Startup-config last modified at  Thu Nov 26 01:56:15 2026 by admin\n"
        "! device: sw-spine-01 (DCS-7050SX3, EOS-4.29.0F)\n"
        "!\n"
        "hostname sw-spine-01\n"
        "!\n"
        "vlan 10\n"
        "   name Mgmt\n"
        "!\n"
        "interface Management1\n"
        "   ip address 10.0.10.2/24\n"
        "!\n"
        "end\n"
    )
    running_changed = running.replace(
        "   name Mgmt\n",
        "   name Mgmt\n!\nvlan 20\n   name Servers\n",
    )

    assert normalize_for_unsaved_compare(running) == normalize_for_unsaved_compare(startup_same)
    assert compare_running_vs_startup(running, startup_same) is False
    assert compare_running_vs_startup(running_changed, startup_same) is True


def test_discovery_unsaved_config_warning_and_fresher_discovery_clears_stale_backup(tmp_path: Path):
    from datetime import datetime, timedelta, timezone
    from networkgrapher.discovery.stitcher import build_topology_snapshot
    from networkgrapher.models.site import SiteConfig

    store = TopologyStore(tmp_path / "discover_unsaved.db")
    t0 = datetime(2026, 1, 1, 12, 0, 0, tzinfo=timezone.utc)
    t1 = t0 + timedelta(minutes=5)

    # 1. Older backup recorded unsaved changes at t0
    store.save_config_backup(
        site_id="lab",
        device_id="sw-1",
        hostname="sw-1",
        driver_used="ruckus_icx:backup_ro",
        config_text="ver 1\nvlan 10\nend\n",
        startup_config_text="ver 1\nend\n",
        has_unsaved_changes=True,
        collected_at=t0,
    )

    # 2. Fresher discovery at t1 detects unsaved=True directly -> emits warning
    snap_unsaved = build_topology_snapshot(
        SiteConfig(id="lab", name="Lab"),
        [
            DeviceFactSheet(
                id="sw-1",
                hostname="sw-1",
                management_ip="10.0.10.2",
                driver_used="ruckus_icx:ssh",
                role=DeviceRole.CORE_SWITCH,
                has_unsaved_config=True,
            )
        ],
    )
    assert any("Unsaved running configuration" in w for w in snap_unsaved.devices[0].warnings)
    assert any("Unsaved config on sw-1" in w for w in snap_unsaved.warnings)

    # 3. Fresher discovery at t1 confirms config is now saved (has_unsaved_config=False) -> clears warning even without a new backup
    snap_saved = build_topology_snapshot(
        SiteConfig(id="lab", name="Lab"),
        [
            DeviceFactSheet(
                id="sw-1",
                hostname="sw-1",
                management_ip="10.0.10.2",
                driver_used="ruckus_icx:ssh",
                role=DeviceRole.CORE_SWITCH,
                has_unsaved_config=False,
            )
        ],
    )
    snap_saved.collected_at = t1
    store.save_snapshot(snap_saved)
    loaded = store.get_latest_snapshot("lab")
    assert loaded is not None
    assert loaded.devices[0].warnings == []
    assert loaded.warnings == []


@pytest.mark.asyncio
async def test_scheduler_site_selection_and_backup_directory_export(tmp_path: Path):
    from networkgrapher.models.site import SiteConfig
    from networkgrapher.scheduler import export_backups_to_dir, select_target_site_ids

    sites = {
        "demo": SiteConfig(id="demo", name="Demo"),
        "lab": SiteConfig(id="lab", name="Lab"),
        "campus": SiteConfig(id="campus", name="Campus"),
    }
    # Blank CSV targets all non-demo sites; explicit CSV respects exact selection
    assert select_target_site_ids(sites, "") == ["campus", "lab"]
    assert select_target_site_ids(sites, "lab, demo, nonexistent") == ["lab", "demo"]

    demo_path = Path(__file__).resolve().parents[1] / "sites" / "demo.yaml"
    demo_site = load_site(demo_path)
    store = TopologyStore(tmp_path / "sched.db")
    run_res = await run_site_config_backups(demo_site, store)

    export_dir = tmp_path / "exported_configs"
    written_first = export_backups_to_dir("demo", store, run_res.backups, export_dir)
    assert written_first == 6
    assert (export_dir / "demo" / "sw-core-01.cfg").is_file()
    assert (export_dir / "demo" / "fw-edge-01.cfg").is_file()

    # Second export with identical configs writes 0 files (idempotent)
    written_second = export_backups_to_dir("demo", store, run_res.backups, export_dir)
    assert written_second == 0


@pytest.mark.asyncio
async def test_device_unsaved_diff_endpoint_uses_cached_backup_and_fetches_on_demand(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
):
    import importlib

    api_module = importlib.import_module("networkgrapher.api.app")
    from networkgrapher.backup.collector import RawConfigCapture
    from networkgrapher.discovery.stitcher import build_topology_snapshot
    from networkgrapher.models.site import DeviceTarget, SiteConfig

    temp_store = TopologyStore(tmp_path / "device_unsaved_diff.db")
    site = SiteConfig(
        id="lab",
        name="Lab",
        devices=[
            DeviceTarget(
                id="sw-1",
                hostname="sw-1",
                host="198.51.100.10",
                driver="ruckus_icx",
                role=DeviceRole.CORE_SWITCH,
            )
        ],
    )
    monkeypatch.setattr(api_module, "store", temp_store)
    monkeypatch.setattr(api_module, "_get_site_or_404", lambda site_id: site)

    # Discovery flagged unsaved config on sw-1 before any config backup exists
    snap = build_topology_snapshot(
        site,
        [
            DeviceFactSheet(
                id="sw-1",
                hostname="sw-1",
                management_ip="198.51.100.10",
                driver_used="ruckus_icx:ssh",
                role=DeviceRole.CORE_SWITCH,
                has_unsaved_config=True,
            )
        ],
    )
    temp_store.save_snapshot(snap)

    fetch_calls = 0

    async def fake_backup_target(target, sem):
        nonlocal fetch_calls
        fetch_calls += 1
        return [
            RawConfigCapture(
                device_id=target.id,
                hostname=target.hostname,
                driver_used="ruckus_icx:backup_ro",
                config_text="ver 08.0.95\nvlan 10\nvlan 20\nend\n",
                startup_config_text="ver 08.0.95\nvlan 10\nend\n",
                has_unsaved_changes=True,
            )
        ]

    from networkgrapher.backup import collector as backup_collector

    monkeypatch.setattr(backup_collector, "_backup_target", fake_backup_target)

    # First call fetches live on demand and caches the backup
    diff1 = await api_module.diff_device_unsaved("lab", "sw-1")
    assert fetch_calls == 1
    assert not diff1.identical
    assert diff1.added_lines == 1
    assert "+vlan 20" in diff1.unified_diff

    # Second call (refresh=False) serves directly from the cached unsaved backup without re-polling
    diff2 = await api_module.diff_device_unsaved("lab", "sw-1")
    assert fetch_calls == 1
    assert diff2.unified_diff == diff1.unified_diff

    # Explicit refresh=True re-polls live
    diff3 = await api_module.diff_device_unsaved("lab", "sw-1", refresh=True)
    assert fetch_calls == 2
    assert diff3.added_lines == 1


def test_volatile_diff_headers_and_saved_cli_cleanup():
    startup_raw = (
        "! Command: show startup-config\n"
        "! Startup-config last modified at  Wed Dec  9 19:25:33 2026 by admin\n"
        "! device: sw-edge-01 (DCS-7050SX3, EOS-4.29.0F)\n"
        "!\n"
        "hostname sw-edge-01\n"
        "!\n"
        "interface Ethernet1\n"
        "   switchport access vlan 20\n"
        "!\n"
        "end\n"
    )
    running_raw = (
        "! Command: show running-config\n"
        "! Running-config last modified at  Wed Dec  9 19:26:00 2026 by admin\n"
        "! Last configuration change at 19:25:30 UTC Wed Dec 9 2026 by admin\n"
        "! NVRAM config last updated at 19:25:33 UTC Wed Dec 9 2026 by admin\n"
        "! device: sw-edge-01 (DCS-7050SX3, EOS-4.29.0F)\n"
        "!\n"
        "hostname sw-edge-01\n"
        "!\n"
        "interface Ethernet1\n"
        "   switchport access vlan 20\n"
        "!\n"
        "end\n"
    )

    stripped_startup = strip_volatile_diff_headers(startup_raw)
    stripped_running = strip_volatile_diff_headers(running_raw)
    assert stripped_startup == stripped_running
    assert "! Command:" not in stripped_startup
    assert "Startup-config last modified" not in stripped_startup
    assert "Running-config last modified" not in stripped_running
    assert "Last configuration change" not in stripped_running
    assert "NVRAM config last updated" not in stripped_running
    assert stripped_startup.startswith("! device: sw-edge-01")
    assert "\n!\n" in stripped_startup
    assert stripped_startup.endswith("!\nend\n")

    # _clean_cli_config strips these volatile lines before persisting new backups too
    cleaned_startup = _clean_cli_config(startup_raw)
    cleaned_running = _clean_cli_config(running_raw)
    assert cleaned_startup == cleaned_running
    assert "! Command:" not in cleaned_startup
    assert "Startup-config last modified" not in cleaned_startup
    assert "Last configuration change" not in cleaned_running
    assert cleaned_startup.endswith("!\nend\n")

    # Legacy switch banner/prompt/clock headers are also stripped by strip_volatile_diff_headers
    legacy_raw = (
        "sw-edge-01# show running-config\r\n"
        "Current configuration:\r\n"
        "clock set 02:09:31 10 december 2026\r\n"
        "!\r\n"
        "vlan 10\r\n"
        "end\r\n"
    )
    assert strip_volatile_diff_headers(legacy_raw) == "!\nvlan 10\nend\n"


def test_unsaved_diff_report_strips_volatile_headers_and_isolates_real_changes():
    import hashlib
    from networkgrapher.api.app import _build_unsaved_diff_report
    from networkgrapher.models.history import ConfigBackupDetail

    startup_stored = (
        "! Command: show startup-config\n"
        "! Startup-config last modified at  Wed Dec  9 19:25:33 2026 by admin\n"
        "! device: sw-edge-01 (DCS-7050SX3, EOS-4.29.0F)\n"
        "!\n"
        "hostname sw-edge-01\n"
        "!\n"
        "interface Ethernet1\n"
        "   switchport access vlan 20\n"
        "!\n"
        "end\n"
    )
    running_same_stored = (
        "! Command: show running-config\n"
        "! device: sw-edge-01 (DCS-7050SX3, EOS-4.29.0F)\n"
        "!\n"
        "hostname sw-edge-01\n"
        "!\n"
        "interface Ethernet1\n"
        "   switchport access vlan 20\n"
        "!\n"
        "end\n"
    )

    detail_same = ConfigBackupDetail(
        id=42,
        site_id="lab",
        device_id="sw-edge-01",
        hostname="sw-edge-01",
        driver_used="arista_ssh:backup_ro",
        collected_at="2026-12-09T19:30:00Z",
        sha256=hashlib.sha256(running_same_stored.encode("utf-8")).hexdigest(),
        line_count=len(running_same_stored.splitlines()),
        byte_size=len(running_same_stored.encode("utf-8")),
        config_text=running_same_stored,
        startup_config_text=startup_stored,
    )
    report_same = _build_unsaved_diff_report(detail_same)
    assert report_same.identical is True
    assert report_same.added_lines == 0
    assert report_same.removed_lines == 0
    assert report_same.unified_diff == ""
    assert all(row.tag == "equal" for row in report_same.rows)

    running_changed_stored = running_same_stored.replace(
        "   switchport access vlan 20\n",
        "   switchport access vlan 30\n",
    )
    detail_changed = detail_same.model_copy(
        update={
            "config_text": running_changed_stored,
            "sha256": hashlib.sha256(running_changed_stored.encode("utf-8")).hexdigest(),
        }
    )
    report_changed = _build_unsaved_diff_report(detail_changed)
    assert report_changed.identical is False
    assert report_changed.removed_lines == 1
    assert report_changed.added_lines == 1
    assert "-   switchport access vlan 20" in report_changed.unified_diff
    assert "+   switchport access vlan 30" in report_changed.unified_diff
    assert "! Command:" not in report_changed.unified_diff
    assert "Startup-config last modified" not in report_changed.unified_diff

    changed_rows = [row for row in report_changed.rows if row.tag != "equal"]
    assert len(changed_rows) == 1
    assert changed_rows[0].left_text == "   switchport access vlan 20"
    assert changed_rows[0].right_text == "   switchport access vlan 30"
    assert all(
        "! Command:" not in row.left_text and "Startup-config last modified" not in row.left_text
        for row in report_changed.rows
    )
