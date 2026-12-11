"""Sanitized offline unit tests for read-only vendor drivers and parsers."""

from __future__ import annotations

from unittest.mock import MagicMock, patch

import httpx
import pytest

from networkgrapher.discovery.drift import diff_snapshots
from networkgrapher.discovery.media import classify_media_type
from networkgrapher.drivers import arista_ssh_driver as arista
from networkgrapher.drivers import opnsense_driver as opnsense
from networkgrapher.drivers import proxmox_driver as proxmox
from networkgrapher.drivers import ruckus_icx_driver as ruckus
from networkgrapher.drivers import snmp_driver as snmp
from networkgrapher.drivers import tplink_ssh_driver as tplink
from networkgrapher.drivers import trendnet_ssh_driver as trendnet
from networkgrapher.models.site import DeviceTarget, SiteConfig
from networkgrapher.models.topology import DeviceFactSheet, DeviceRole, DeviceStatus, InterfaceInfo, TopologySnapshot


# ---------------------------------------------------------------------------
# Arista EOS SSH helpers
# ---------------------------------------------------------------------------


def test_arista_helpers():
    assert arista._normalize_mac("0000.5e00.5301") == "00:00:5e:00:53:01"
    assert arista._normalize_mac("00:00:00:00:00:00") is None
    assert arista._parse_vlan_list("10,20-22,40", [10, 20, 21, 22, 40]) == [10, 20, 21, 22, 40]
    assert arista._parse_vlan_list("ALL", [1, 10, 20]) == [1, 10, 20]
    assert arista._parse_vlan_list("NONE", [1, 10]) == []


# ---------------------------------------------------------------------------
# Ruckus / Brocade ICX helpers
# ---------------------------------------------------------------------------


def test_ruckus_icx_helpers():
    assert ruckus._norm_mac("0000.5e00.53aa") == "00:00:5e:00:53:aa"
    assert ruckus._parse_speed_mbps("10G") == 10_000
    assert ruckus._parse_speed_mbps("2.5G") == 2_500
    assert ruckus._parse_speed_mbps("1000M") == 1_000
    assert ruckus._normalize_icx_port("10GigabitEthernet1/3/1") == "1/3/1"
    assert ruckus._normalize_icx_port("GigabitEthernet1/1/4") == "1/1/4"
    assert ruckus._expand_icx_port_tokens("1", "1", "1 to 3 5") == [
        "1/1/1",
        "1/1/2",
        "1/1/3",
        "1/1/5",
    ]
    assert ruckus._parse_uptime_seconds(
        "The system : started=warm start  uptime is 2 day(s) 3 hour(s) 10 minute(s) 5 second(s)"
    ) == float(2 * 86400 + 3 * 3600 + 10 * 60 + 5)


# ---------------------------------------------------------------------------
# TRENDnet SSH helpers
# ---------------------------------------------------------------------------


def test_trendnet_helpers():
    assert trendnet._norm_mac("00-00-5E-00-53-10") == "00:00:5e:00:53:10"
    assert trendnet._parse_speed_mbps("10G") == 10_000
    assert trendnet._parse_speed_mbps("1000M") == 1_000
    assert trendnet._normalize_remote_port("10GigabitEthernet1/3/3") == "1/3/3"


# ---------------------------------------------------------------------------
# SNMP safe port decoding
# ---------------------------------------------------------------------------


def test_snmp_safe_port_name_avoids_binary_mac_garbage():
    # Binary MAC-encoded lldpLocPortId should fall back to readable lldpLocPortDesc
    binary_mac = bytes.fromhex("00005e005301")
    assert snmp._format_mac(binary_mac) == "00:00:5e:00:53:01"
    assert snmp._safe_snmp_port_name(binary_mac, b"Ethernet1/1") == "Ethernet1/1"
    assert snmp._safe_snmp_port_name(b"Gi0/1", b"") == "Gi0/1"


def test_snmp_qbridge_bitmaps_fdb_and_poe_parsers():
    # RFC 4363 MSB-first PortList decoding: 0xC0 = bits 7,6 = bridge ports 1 & 2; 0x01 = port 8
    assert snmp.decode_port_list(bytes([0xC0, 0x80])) == {1, 2, 9}
    assert snmp.decode_port_list("0x80") == {1}

    # Non-1:1 dot1dBasePort -> ifIndex mapping (typical of managed switches)
    bp_to_if = {1: "10001", 2: "10002", 9: "10009"}
    idx_to_name = {"10001": "Gi1/0/1", "10002": "Gi1/0/2", "10009": "Te1/0/1"}

    # VLAN 10: egress on ports 1, 2, 9; untagged on port 1 only -> tagged on ports 2 & 9
    # VLAN 20: egress on ports 2, 9; untagged on port 2 -> tagged on port 9
    vlans, tagged_by_if, untagged_by_if = snmp.parse_snmp_vlan_bitmaps(
        vlan_names={"10": "Mgmt", "20": "Users"},
        egress_current={"0.10": bytes([0xC0, 0x80]), "0.20": bytes([0x40, 0x80])},
        untagged_current={"0.10": bytes([0x80, 0x00]), "0.20": bytes([0x40, 0x00])},
        egress_static={},
        untagged_static={},
        bridge_port_to_ifidx=bp_to_if,
        idx_to_name=idx_to_name,
    )
    by_vid = {v.vlan_id: v for v in vlans}
    assert by_vid[10].untagged_interfaces == ["Gi1/0/1"]
    assert by_vid[10].tagged_interfaces == ["Gi1/0/2", "Te1/0/1"]
    assert by_vid[20].untagged_interfaces == ["Gi1/0/2"]
    assert by_vid[20].tagged_interfaces == ["Te1/0/1"]
    assert tagged_by_if["10009"] == {10, 20}
    assert untagged_by_if["10001"] == {10}

    # Q-BRIDGE-MIB FDB table (suffix: <fdbId>.<m1>.<m2>.<m3>.<m4>.<m5>.<m6> -> bridgePort)
    macs_q = snmp.parse_snmp_fdb_table(
        dot1q_fdb={
            "20.0.0.94.0.83.17": 2,  # 00:00:5e:00:53:11 on bridgePort 2 (Gi1/0/2), FDB 20
            "10.0.0.94.0.83.1": 0,   # CPU/self port 0 -> skipped
        },
        dot1d_fdb={},
        vlan_fdb_ids={"0.20": 20},
        bridge_port_to_ifidx=bp_to_if,
        idx_to_name=idx_to_name,
        iface_access_vlan={"10001": 10, "10002": 20},
    )
    assert len(macs_q) == 1
    assert macs_q[0].mac == "00:00:5e:00:53:11"
    assert macs_q[0].interface == "Gi1/0/2"
    assert macs_q[0].vlan_id == 20

    # BRIDGE-MIB fallback FDB (VLAN-agnostic -> inherits port access_vlan)
    macs_d = snmp.parse_snmp_fdb_table(
        dot1q_fdb={},
        dot1d_fdb={"0.0.94.0.83.18": 1},
        vlan_fdb_ids={},
        bridge_port_to_ifidx=bp_to_if,
        idx_to_name=idx_to_name,
        iface_access_vlan={"10001": 10},
    )
    assert len(macs_d) == 1
    assert macs_d[0].mac == "00:00:5e:00:53:12"
    assert macs_d[0].interface == "Gi1/0/1"
    assert macs_d[0].vlan_id == 10

    # POWER-ETHERNET-MIB PoE status & milliwatt draw
    poe = snmp.parse_snmp_poe_ports(
        peth_admin={"1.1": 1, "1.2": 2},
        peth_status={"1.1": 3, "1.2": 1},
        peth_mw={"1.1": 12450, "1.2": 0},
        bridge_port_to_ifidx=bp_to_if,
        idx_to_name=idx_to_name,
    )
    assert poe["10001"] == (True, 12.45)
    assert poe["10002"] == (False, None)


# ---------------------------------------------------------------------------
# TP-Link JetStream SSH driver (mocked ConnectHandler, strictly read-only)
# ---------------------------------------------------------------------------


def test_tplink_ssh_collect_parses_interfaces_vlans_poe_and_6col_lldp():
    sample_outputs = {
        "show system-info": (
            "System Name         - sw-access-01\n"
            "Hardware Version    - SX3206HPP 1.0\n"
            "Software Version    - 1.0.10 Build 20250101\n"
            "Mac Address         - 00-00-5E-00-53-40\n"
            "Serial Number       - SN00000001\n"
            "Running Time        - 5 day - 2 hour - 30 min - 10 sec\n"
        ),
        "show interface status": (
            " Port      Status      Speed     Duplex    FlowCtrl    Active-Medium   Description\n"
            " ----      ------      -----     ------    --------    -------------   -----------\n"
            " Te1/0/1   LinkUp      5G        Full      Disable     Copper          AP-North\n"
            " Te1/0/2   LinkDown    N/A       N/A       N/A         Copper\n"
            " Te1/0/6   LinkUp      10G       Full      Disable     Fiber           Core-Uplink\n"
        ),
        "show interface switchport": (
            " Port      LAG   Type     PVID  Acceptable Frame Type\n"
            " Te1/0/1   N/A   Trunk    1     All\n"
            " Te1/0/6   N/A   Trunk    1     All\n"
        ),
        "show vlan brief": (
            " VLAN  Name             Status    Ports\n"
            " 1     System-VLAN      active    Te1/0/1, Te1/0/6\n"
            " 100   Guest-WiFi       active    Te1/0/1, Te1/0/6\n"
        ),
        "show ip interface brief": (
            " Interface  Admin  Link  IP-Mode  IP-Address\n"
            " VLAN1      up     up    Static   192.168.1.3/24\n"
        ),
        "show power inline information interface": (
            " Port     Power(W)  Current(mA)  Voltage(V)  Class   Power-Status\n"
            " Te1/0/1  10.5      195          53.8        4       ON\n"
        ),
        "show lldp neighbor-information": (
            " Port      Device ID               Port ID                 management address      Port Description              System Name                   \n"
            " ----      ------------            ------------            ------------            --------------                --------------                \n"
            " Te1/0/6   00:00:5E:00:53:02       Gi0/3                                                                                                       \n"
            " Te1/0/1   00:00:5E:00:53:99       eth0                    192.168.1.50            LAN                           ap-north                      \n"
        ),
        "show mac address-table dynamic": (
            " MAC                VLAN  Port     Type\n"
            " 00-00-5E-00-53-02  1     Te1/0/6  dynamic\n"
        ),
    }

    fake_conn = MagicMock()
    fake_conn.base_prompt = "sw-access-01"
    fake_conn.find_prompt.return_value = "sw-access-01#"
    fake_conn.send_command.side_effect = lambda cmd, **kwargs: sample_outputs.get(cmd, "")
    fake_conn.__enter__.return_value = fake_conn
    fake_conn.__exit__.return_value = False

    target = DeviceTarget(
        id="sw-access-01",
        hostname="sw-access-01",
        host="192.168.1.3",
        driver="tplink_ssh",
        role=DeviceRole.ACCESS_SWITCH,
        username="admin",
        password="secret",
    )

    with patch.object(tplink, "ConnectHandler", return_value=fake_conn):
        fact = tplink._collect_tplink_ssh_sync(target)

    assert fact.status == DeviceStatus.ONLINE
    assert fact.model == "SX3206HPP"
    assert fact.uptime_seconds == float(5 * 86400 + 2 * 3600 + 30 * 60 + 10)
    ifaces = {i.name: i for i in fact.interfaces}
    assert ifaces["Te1/0/1"].poe_watts == 10.5
    assert ifaces["Te1/0/1"].speed_mbps == 5_000
    assert ifaces["Te1/0/6"].speed_mbps == 10_000
    assert ifaces["Te1/0/6"].mac_address == "00:00:5e:00:53:40"
    assert ifaces["Te1/0/6"].tagged_vlans == [100]

    # Both 3-column (blank trailing fields) and full 6-column LLDP rows parsed cleanly
    assert len(fact.lldp_neighbors) == 2
    by_local = {n.local_interface: n for n in fact.lldp_neighbors}
    assert by_local["Te1/0/6"].remote_chassis_id == "00:00:5e:00:53:02"
    assert by_local["Te1/0/6"].remote_interface == "Gi0/3"
    assert by_local["Te1/0/1"].remote_hostname == "ap-north"
    assert by_local["Te1/0/1"].remote_management_ip == "192.168.1.50"


# ---------------------------------------------------------------------------
# OPNsense REST API driver (mocked httpx GET-only transport)
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_opnsense_driver_rest_get_only():
    def handler(request: httpx.Request) -> httpx.Response:
        assert request.method == "GET"
        path = request.url.path
        if path == "/api/interfaces/overview/export":
            return httpx.Response(
                200,
                json=[
                    {
                        "device": "igb0",
                        "description": "LAN",
                        "status": "up",
                        "media": "10Gbase-SR",
                        "macaddr": "00:00:5e:00:53:01",
                        "ipv4": [{"ipaddr": "10.0.10.1/24"}],
                    },
                    {
                        "device": "vlan0.100",
                        "description": "Guest",
                        "status": "up",
                        "macaddr": "00:00:5e:00:53:01",
                        "ipv4": [{"ipaddr": "10.0.100.1/24"}],
                        "vlan": {"tag": "100", "parent": "igb0"},
                    },
                ],
            )
        if path == "/api/core/firmware/status":
            return httpx.Response(200, json={"product": {"product_version": "25.1", "product_arch": "amd64"}})
        if path == "/api/diagnostics/interface/getArp":
            return httpx.Response(
                200,
                json=[{"ip": "10.0.10.20", "mac": "00:00:5e:00:53:20", "intf": "igb0"}],
            )
        return httpx.Response(404)

    transport = httpx.MockTransport(handler)
    real_client = httpx.AsyncClient

    def _mock_client(*args, **kwargs):
        kwargs["transport"] = transport
        kwargs.pop("verify", None)
        return real_client(*args, **kwargs)

    target = DeviceTarget(
        id="fw-01",
        hostname="fw-01",
        host="198.51.100.1",
        driver="opnsense",
        role=DeviceRole.FIREWALL,
        api_key="key",
        api_secret="secret",
        optional_args={"port": 8443, "verify_ssl": False},
    )

    with patch.object(opnsense.httpx, "AsyncClient", side_effect=_mock_client):
        fact = await opnsense.OpnsenseDriver().discover(target)

    assert fact.status == DeviceStatus.ONLINE
    assert fact.os_version == "25.1"
    ifaces = {i.name: i for i in fact.interfaces}
    assert ifaces["igb0"].is_trunk is True
    assert ifaces["igb0"].tagged_vlans == [100]
    assert ifaces["igb0"].speed_mbps == 10_000
    assert len(fact.arp_table) == 1


# ---------------------------------------------------------------------------
# Proxmox VE REST API driver (parser helpers + mocked async discovery)
# ---------------------------------------------------------------------------


def test_proxmox_auth_and_network_parsers():
    target = DeviceTarget(
        id="pve",
        hostname="pve-cluster",
        host="198.51.100.10",
        driver="proxmox",
        api_key="auditor@pve!ng",
        api_secret="00000000-0000-0000-0000-000000000000",
    )
    assert proxmox._build_auth_header(target) == "PVEAPIToken=auditor@pve!ng=00000000-0000-0000-0000-000000000000"

    vids, allows_all = proxmox._parse_vlan_list("2-4094")
    assert allows_all is True and vids == []
    vids2, allows_all2 = proxmox._parse_vlan_list("10;20;30-32")
    assert allows_all2 is False and vids2 == [10, 20, 30, 31, 32]

    ifaces, _vlans, routes, _children = proxmox._parse_node_network(
        [
            {"iface": "eno1", "type": "eth", "active": 1},
            {"iface": "eno2", "type": "eth", "active": 1},
            {"iface": "bond0", "type": "bond", "slaves": "eno1 eno2", "bond_mode": "802.3ad", "active": 1},
            {
                "iface": "vmbr0",
                "type": "bridge",
                "bridge_ports": "bond0",
                "bridge_vlan_aware": 1,
                "bridge_vids": "2-4094",
                "cidr": "10.0.10.20/24",
                "gateway": "10.0.10.1",
                "active": 1,
            },
        ]
    )
    assert ifaces["eno1"].lag_member_of == "bond0"
    assert ifaces["vmbr0"].trunk_allows_all is True
    assert ifaces["bond0"].trunk_allows_all is True
    assert ifaces["eno1"].trunk_allows_all is True
    assert len(routes) == 1 and routes[0].next_hop == "10.0.10.1"


@pytest.mark.asyncio
async def test_proxmox_driver_discovers_cluster_and_warns_on_empty_permissions():
    def handler(request: httpx.Request) -> httpx.Response:
        assert request.method == "GET"
        path = request.url.path.removeprefix("/api2/json")
        if path == "/version":
            return httpx.Response(200, json={"data": {"version": "8.3.1"}})
        if path == "/access/permissions":
            return httpx.Response(200, json={"data": {"/": {"Sys.Audit": 1, "VM.Audit": 1}}})
        if path == "/cluster/status":
            return httpx.Response(
                200,
                json={
                    "data": [
                        {"type": "cluster", "name": "lab-cluster", "quorate": 1},
                        {"type": "node", "name": "pve1", "ip": "10.0.10.21", "online": 1},
                        {"type": "node", "name": "pve2", "ip": "10.0.10.22", "online": 0},
                    ]
                },
            )
        if path == "/nodes":
            return httpx.Response(
                200,
                json={
                    "data": [
                        {"node": "pve1", "status": "online", "maxcpu": 16, "maxmem": 64 * 1024**3, "uptime": 3600},
                        {"node": "pve2", "status": "offline"},
                    ]
                },
            )
        if path == "/nodes/pve1/version":
            return httpx.Response(200, json={"data": {"version": "8.3.1"}})
        if path == "/nodes/pve1/network":
            return httpx.Response(
                200,
                json={
                    "data": [
                        {"iface": "eno1", "type": "eth", "active": 1},
                        {"iface": "vmbr0", "type": "bridge", "bridge_ports": "eno1", "cidr": "10.0.10.21/24", "active": 1},
                    ]
                },
            )
        if path == "/nodes/pve1/qemu":
            return httpx.Response(
                200,
                json={"data": [{"vmid": 101, "name": "web-01", "status": "running", "cpus": 2, "maxmem": 4 * 1024**3}]},
            )
        if path == "/nodes/pve1/lxc":
            return httpx.Response(
                200,
                json={"data": [{"vmid": 201, "name": "dns-01", "status": "stopped"}]},
            )
        if path == "/nodes/pve1/qemu/101/config":
            return httpx.Response(
                200,
                json={"data": {"net0": "virtio=00:00:5e:00:53:61,bridge=vmbr0,tag=120"}},
            )
        if path == "/nodes/pve1/qemu/101/agent/network-get-interfaces":
            return httpx.Response(
                200,
                json={
                    "data": {
                        "result": [
                            {
                                "hardware-address": "00:00:5e:00:53:61",
                                "ip-addresses": [{"ip-address": "10.0.120.5", "prefix": 24}],
                            }
                        ]
                    }
                },
            )
        if path == "/nodes/pve1/lxc/201/config":
            return httpx.Response(
                200,
                json={"data": {"net0": "name=eth0,bridge=vmbr0,hwaddr=00:00:5e:00:53:62,ip=10.0.10.53/24"}},
            )
        return httpx.Response(404)

    transport = httpx.MockTransport(handler)
    real_client = httpx.AsyncClient

    def _mock_client(*args, **kwargs):
        kwargs["transport"] = transport
        kwargs.pop("verify", None)
        return real_client(*args, **kwargs)

    target = DeviceTarget(
        id="pve",
        hostname="pve-cluster",
        host="198.51.100.10",
        driver="proxmox",
        role=DeviceRole.HYPERVISOR,
        api_key="auditor@pve!ng",
        api_secret="00000000-0000-0000-0000-000000000000",
    )

    with patch.object(proxmox.httpx, "AsyncClient", side_effect=_mock_client):
        sheets = await proxmox.ProxmoxDriver().discover(target)

    by_id = {d.id: d for d in sheets}
    assert set(by_id.keys()) == {"pve1", "pve2", "pve-qemu-101", "pve-lxc-201"}
    assert by_id["pve1"].ha_group_id == "pve:lab-cluster"
    assert by_id["pve2"].status == DeviceStatus.UNREACHABLE
    assert by_id["pve-qemu-101"].parent_device_id == "pve1"
    assert by_id["pve-qemu-101"].management_ip == "10.0.120.5"
    assert by_id["pve-lxc-201"].parent_device_id == "pve1"
    assert by_id["pve-lxc-201"].status == DeviceStatus.STOPPED
    # Guest VLAN 120 rolled up onto pve1's bridge and physical uplink
    pve1_ifaces = {i.name: i for i in by_id["pve1"].interfaces}
    assert pve1_ifaces["vmbr0"].media_type == "vmbr"
    assert 120 in pve1_ifaces["vmbr0"].tagged_vlans
    assert 120 in pve1_ifaces["eno1"].tagged_vlans


def test_arista_running_diffs_parser_ignores_volatile_headers():
    header_only = "\n".join(
        [
            "--- flash:startup-config",
            "+++ system:running-config",
            "@@ -1,4 +1,3 @@",
            "-! Command: show startup-config",
            "-! Startup-config last modified at  Wed Dec  9 19:25:33 2026 by admin",
            "+! Command: show running-config",
            " ! device: sw-01 (EOS-4.22)",
        ]
    )
    assert arista._parse_arista_running_diffs_has_changes(header_only) is False
    assert arista._parse_arista_running_diffs_has_changes("") is False
    assert arista._parse_arista_running_diffs_has_changes("% Invalid input") is None

    real_change = "\n".join(
        [
            "--- flash:startup-config",
            "+++ system:running-config",
            "@@ -1,4 +1,5 @@",
            "-! Startup-config last modified at  Wed Dec  9 19:25:33 2026 by admin",
            " interface Ethernet16",
            "-   switchport access vlan 20",
        ]
    )
    assert arista._parse_arista_running_diffs_has_changes(real_change) is True


def test_classify_media_type_covers_physical_and_logical_interfaces():
    assert classify_media_type("100GBASE-CR4", interface_name="Ethernet49/1") == ("dac", "100GBASE-CR4")
    assert classify_media_type("25GBASE-CR", interface_name="Ethernet1") == ("dac", "25GBASE-CR")
    assert classify_media_type("100GBASE-LR4", interface_name="Ethernet50/1") == ("fiber", "100GBASE-LR4")
    assert classify_media_type("10Gbase-SR", interface_name="ix0") == ("fiber", "10Gbase-SR")
    assert classify_media_type("10/100/1000", interface_name="Ethernet2") == ("rj45", "10/100/1000")
    assert classify_media_type("autoselect (1000baseT <full-duplex>)", interface_name="igb0") == (
        "rj45",
        "autoselect (1000baseT <full-duplex>)",
    )
    assert classify_media_type("SFP+", interface_name="Ethernet3") == ("sfp", "SFP+")
    assert classify_media_type("Not Present", interface_name="Port-Channel10", is_lag=True) == (
        "port_channel",
        "Port-Channel",
    )
    assert classify_media_type("N/A", interface_name="vmbr0") == ("vmbr", "vmbr0")
    assert classify_media_type("N/A", interface_name="Vlan10") == ("virtual", "Virtual")
    assert classify_media_type(interface_name="wlan0", is_wireless=True) == ("wifi", "Wi-Fi")


def test_proxmox_vm_migration_drift_handles_stable_and_legacy_guest_ids():
    pve1 = DeviceFactSheet(
        id="pve1",
        hostname="pve1",
        management_ip="10.0.10.21",
        driver_used="proxmox:api_ro",
        role=DeviceRole.HYPERVISOR,
    )
    pve2 = DeviceFactSheet(
        id="pve2",
        hostname="pve2",
        management_ip="10.0.10.22",
        driver_used="proxmox:api_ro",
        role=DeviceRole.HYPERVISOR,
    )
    # Legacy node-scoped guest ID moving to cluster-scoped ID on pve2, plus already-cluster-scoped guest moving
    prev_snap = TopologySnapshot(
        site_id="lab",
        site_name="Lab",
        devices=[
            pve1,
            pve2,
            DeviceFactSheet(
                id="pve-pve1-qemu-101",
                hostname="app-01",
                management_ip="10.0.20.11",
                driver_used="proxmox:api_ro",
                role=DeviceRole.VM,
                parent_device_id="pve1",
                vmid=101,
                guest_type="qemu",
            ),
            DeviceFactSheet(
                id="pve-lxc-201",
                hostname="dns-01",
                management_ip="10.0.20.12",
                driver_used="proxmox:api_ro",
                role=DeviceRole.CONTAINER,
                parent_device_id="pve1",
                vmid=201,
                guest_type="lxc",
            ),
        ],
    )
    curr_snap = TopologySnapshot(
        site_id="lab",
        site_name="Lab",
        devices=[
            pve1,
            pve2,
            DeviceFactSheet(
                id="pve-qemu-101",
                hostname="app-01",
                management_ip="10.0.20.11",
                driver_used="proxmox:api_ro",
                role=DeviceRole.VM,
                parent_device_id="pve2",
                vmid=101,
                guest_type="qemu",
            ),
            DeviceFactSheet(
                id="pve-lxc-201",
                hostname="dns-01",
                management_ip="10.0.20.12",
                driver_used="proxmox:api_ro",
                role=DeviceRole.CONTAINER,
                parent_device_id="pve2",
                vmid=201,
                guest_type="lxc",
            ),
        ],
    )
    report = diff_snapshots(prev_snap, curr_snap)
    assert all(ev.kind == "vm_migrated" for ev in report.events)
    assert len(report.events) == 2
    assert {ev.title for ev in report.events} == {
        "app-01 migrated: pve1 → pve2",
        "dns-01 migrated: pve1 → pve2",
    }
