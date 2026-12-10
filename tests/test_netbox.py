"""Sanitized offline unit tests for read-only NetBox client and reconciliation diff engine."""

from __future__ import annotations

from unittest.mock import patch

import httpx
import pytest

from networkgrapher.integrations import netbox_client
from networkgrapher.integrations.netbox_client import NetBoxDataset, build_netbox_auth_header
from networkgrapher.integrations.netbox_diff import reconcile_snapshot_with_netbox
from networkgrapher.models.site import NetBoxConfig
from networkgrapher.models.topology import (
    DeviceFactSheet,
    DeviceRole,
    DeviceStatus,
    InterfaceInfo,
    LinkType,
    SubnetInfo,
    TopologyLink,
    TopologySnapshot,
    VlanSummary,
)


def test_netbox_auth_header_handles_v1_v2_and_prefixed_tokens():
    assert build_netbox_auth_header("abcdef1234567890") == "Token abcdef1234567890"
    assert build_netbox_auth_header("nbt_key.secret123") == "Bearer nbt_key.secret123"
    assert build_netbox_auth_header("key123.secret456") == "Bearer key123.secret456"
    assert build_netbox_auth_header("Bearer nbt_key.secret123") == "Bearer nbt_key.secret123"
    assert build_netbox_auth_header("Token abcdef1234567890") == "Token abcdef1234567890"
    with pytest.raises(RuntimeError):
        build_netbox_auth_header("   ")


@pytest.mark.asyncio
async def test_fetch_netbox_dataset_is_strictly_get_only_and_paginates():
    def handler(request: httpx.Request) -> httpx.Response:
        assert request.method == "GET"
        path = request.url.path
        if path == "/api/status/":
            return httpx.Response(200, json={"netbox-version": "4.6.8"})
        if path == "/api/dcim/devices/":
            if request.url.params.get("offset") == "1":
                return httpx.Response(200, json={"count": 2, "next": None, "results": [{"id": 2, "name": "sw-02"}]})
            return httpx.Response(
                200,
                json={
                    "count": 2,
                    "next": "https://netbox.example.com/api/dcim/devices/?limit=500&offset=1",
                    "results": [{"id": 1, "name": "sw-01"}],
                },
            )
        return httpx.Response(200, json={"count": 0, "next": None, "results": []})

    transport = httpx.MockTransport(handler)
    real_client = httpx.AsyncClient

    def _mock_client(*args, **kwargs):
        kwargs["transport"] = transport
        kwargs.pop("verify", None)
        return real_client(*args, **kwargs)

    cfg = NetBoxConfig(
        url="https://netbox.example.com",
        token="Bearer nbt_demo.0000000000000000",
        verify_ssl=False,
    )
    with patch.object(netbox_client.httpx, "AsyncClient", side_effect=_mock_client):
        ds = await netbox_client.fetch_netbox_dataset(cfg)

    assert ds.version == "4.6.8"
    assert [d["name"] for d in ds.devices] == ["sw-01", "sw-02"]


def test_reconcile_snapshot_with_netbox_matches_by_ip_slug_and_detects_drift():
    snapshot = TopologySnapshot(
        site_id="lab",
        site_name="Lab",
        devices=[
            DeviceFactSheet(
                id="core-backbone",
                hostname="TL2-F7080",
                management_ip="10.0.10.2",
                driver_used="trendnet_ssh:cli",
                role=DeviceRole.CORE_SWITCH,
                serial_number="SN-111",
                interfaces=[
                    InterfaceInfo(name="Gi0/1", is_up=True, speed_mbps=10_000),
                    InterfaceInfo(name="Gi0/2", is_up=True, speed_mbps=10_000),
                ],
            ),
            DeviceFactSheet(
                id="access-01",
                hostname="sw-access-01",
                management_ip="10.0.10.3",
                driver_used="tplink_ssh:jetstream",
                role=DeviceRole.ACCESS_SWITCH,
                interfaces=[InterfaceInfo(name="Te1/0/6", is_up=True, speed_mbps=10_000)],
            ),
            DeviceFactSheet(
                id="pve1-qemu-101",
                hostname="app-vm",
                management_ip="10.0.20.10",
                driver_used="proxmox:api_ro",
                role=DeviceRole.VM,
                status=DeviceStatus.ONLINE,
                parent_device_id="pve1",
                vmid=101,
                guest_type="qemu",
            ),
        ],
        links=[
            TopologyLink(
                id="core-backbone:Gi0/2--access-01:Te1/0/6",
                source_id="core-backbone",
                source_interface="Gi0/2",
                target_id="access-01",
                target_interface="Te1/0/6",
                link_type=LinkType.PHYSICAL,
                speed_mbps=10_000,
                discovery_source="lldp",
            ),
            TopologyLink(
                id="core-backbone:Gi0/1--access-01:Te1/0/1",
                source_id="core-backbone",
                source_interface="Gi0/1",
                target_id="access-01",
                target_interface="Te1/0/1",
                link_type=LinkType.PHYSICAL,
                speed_mbps=10_000,
                discovery_source="lldp",
            ),
        ],
        vlans=[
            VlanSummary(vlan_id=10, name="Mgmt", device_ids=["core-backbone", "access-01"]),
            VlanSummary(vlan_id=20, name="Legacy", device_ids=["core-backbone"]),
        ],
        subnets=[
            SubnetInfo(cidr="10.0.10.0/24", vlan_id=10, device_ids=["core-backbone"]),
            SubnetInfo(cidr="10.0.20.0/24", vlan_id=20, device_ids=["pve1-qemu-101"]),
        ],
    )

    nb = NetBoxDataset(
        base_url="https://netbox.example.com",
        version="4.6.8",
        devices=[
            {
                "id": 1,
                "name": "Core Backbone",  # matches live_id slug "core-backbone" AND IP 10.0.10.2
                "primary_ip4": {"address": "10.0.10.2/24"},
                "serial": "",  # missing serial -> drifted
                "status": {"value": "active"},
                "site": {"name": "Lab"},
                "rack": {"name": "Rack-A"},
                "role": {"name": "Switch"},
            },
            {
                "id": 2,
                "name": "sw-access-01",
                "primary_ip4": {"address": "10.0.10.3/24"},
                "serial": "",
                "status": {"value": "active"},
            },
            {
                "id": 3,
                "name": "old-switch",
                "primary_ip4": {"address": "10.0.10.99/24"},
                "status": {"value": "active"},
            },
        ],
        interfaces=[
            {"id": 10, "name": "Gi0/1", "device": {"id": 1, "name": "Core Backbone"}},
            {"id": 11, "name": "Gi0/2", "device": {"id": 1, "name": "Core Backbone"}},
            {"id": 20, "name": "Te1/0/6", "device": {"id": 2, "name": "sw-access-01"}},
        ],
        cables=[
            {
                "id": 50,
                "a_terminations": [{"object": {"name": "Gi0/2", "device": {"id": 1, "name": "Core Backbone"}}}],
                "b_terminations": [{"object": {"name": "TenGigabitEthernet1/0/6", "device": {"id": 2, "name": "sw-access-01"}}}],
            }
        ],
        vlans=[
            {"id": 100, "vid": 10, "name": "Management"},  # name differs from "Mgmt" -> drifted
            {"id": 101, "vid": 99, "name": "Storage"},  # netbox_only
        ],
        prefixes=[
            {"id": 200, "prefix": "10.0.10.0/24", "vlan": {"vid": 10}, "description": "Mgmt"},
        ],
        virtual_machines=[
            {
                "id": 300,
                "name": "app-vm",
                "status": {"value": "offline"},  # live is online -> drifted
                "primary_ip4": {"address": "10.0.20.10/24"},
            }
        ],
    )

    report = reconcile_snapshot_with_netbox(snapshot, nb)

    # Devices: core-backbone drifted (missing serial), sw-access-01 matched, old-switch netbox_only
    assert report.summary.devices.matched == 1
    assert report.summary.devices.drifted == 1
    assert report.summary.devices.netbox_only == 1
    core_audit = next(d for d in report.devices if d.live_id == "core-backbone")
    assert core_audit.netbox_name == "Core Backbone"
    assert core_audit.netbox_rack == "Rack-A"
    assert any(f.field == "serial" for f in core_audit.diffs)

    # VMs: app-vm status drifted (online vs offline)
    assert report.summary.vms.drifted == 1
    assert report.vms[0].diffs[0].field == "status"

    # Cables: 1 matched (with Te1/0/6 <-> TenGigabitEthernet1/0/6 normalization!), 1 live_only
    assert report.summary.cables.matched == 1
    assert report.summary.cables.live_only == 1

    # VLANs: 10 drifted (Mgmt vs Management), 20 live_only, 99 netbox_only
    assert report.summary.vlans.drifted == 1
    assert report.summary.vlans.live_only == 1
    assert report.summary.vlans.netbox_only == 1

    # Prefixes: 10.0.10.0/24 matched, 10.0.20.0/24 live_only
    assert report.summary.prefixes.matched == 1
    assert report.summary.prefixes.live_only == 1
