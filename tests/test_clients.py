"""Offline unit tests for the toggleable Client / End-Device layer (FDB + ARP/DHCP/PTR + OUI)."""

from __future__ import annotations

from networkgrapher.discovery.drift import diff_snapshots
from networkgrapher.discovery.enrichment import (
    is_locally_administered_mac,
    is_unicast_client_mac,
    lookup_oui_vendor,
    normalize_mac,
)
from networkgrapher.discovery.stitcher import build_topology_snapshot
from networkgrapher.drivers.opnsense_driver import _parse_opnsense_dhcp_leases
from networkgrapher.drivers.sonicwall_driver import _extract_sonicwall_arp_entries
from networkgrapher.integrations.netbox_client import NetBoxDataset
from networkgrapher.integrations.netbox_diff import reconcile_snapshot_with_netbox
from networkgrapher.models.site import SiteConfig
from networkgrapher.models.topology import (
    ArpEntry,
    DeviceFactSheet,
    DeviceRole,
    DeviceStatus,
    DhcpLease,
    InterfaceInfo,
    LinkType,
    LldpNeighbor,
    MacEntry,
    VlanInfo,
)


def _site() -> SiteConfig:
    return SiteConfig(id="lab", name="Client Layer Test Site", devices=[])


def test_mac_helpers_and_oui_classification():
    assert normalize_mac("0000.5e00.5301") == "00:00:5e:00:53:01"
    assert normalize_mac("00-00-5E-00-53-02") == "00:00:5e:00:53:02"
    assert normalize_mac("00:00:00:00:00:00") is None
    assert normalize_mac("ff:ff:ff:ff:ff:ff") is None

    # Unicast vs multicast / VRRP / HSRP filtering
    assert is_unicast_client_mac("00:00:5e:00:53:10") is True
    assert is_unicast_client_mac("01:00:5e:00:00:01") is False  # IPv4 multicast
    assert is_unicast_client_mac("33:33:00:00:00:01") is False  # IPv6 multicast
    assert is_unicast_client_mac("00:00:5e:00:01:0a") is False  # VRRP virtual MAC
    assert is_unicast_client_mac("00:00:0c:07:ac:01") is False  # HSRP virtual MAC

    # Locally administered (randomized/private Wi-Fi MAC) bit check
    assert is_locally_administered_mac("02:00:5e:00:53:99") is True
    assert is_locally_administered_mac("00:00:5e:00:53:99") is False
    assert lookup_oui_vendor("02:ab:cd:00:53:99") == "Private MAC"


def test_client_correlation_transit_filtering_static_arp_dhcp_and_ptr():
    """Verify FDB+ARP/DHCP/PTR correlation across DHCP, static-only, and L2-only clients."""
    fw = DeviceFactSheet(
        id="fw-01",
        hostname="fw-01",
        management_ip="10.0.10.1",
        driver_used="sonicwall:rest_ro",
        role=DeviceRole.FIREWALL,
        interfaces=[
            InterfaceInfo(
                name="X0",
                is_up=True,
                speed_mbps=10_000,
                mac_address="00:00:5e:00:53:01",
                ip_addresses=["10.0.10.1/24"],
                tagged_vlans=[10, 20, 30],
                is_trunk=True,
            ),
            InterfaceInfo(
                name="X0:V20",
                is_up=True,
                ip_addresses=["10.0.20.1/24"],
                access_vlan=20,
            ),
        ],
        arp_table=[
            # Known managed switch IP -> must NOT spawn a client
            ArpEntry(interface="X0", ip="10.0.10.2", mac="00:00:5e:00:53:02"),
            # Client 1: DHCP + ARP
            ArpEntry(interface="X0:V20", ip="10.0.20.11", mac="00:00:5e:00:53:11"),
            # Client 2: ARP hostname only (e.g. OPNsense ARP payload)
            ArpEntry(
                interface="X0:V20",
                ip="10.0.20.12",
                mac="00:00:5e:00:53:12",
                hostname="printer-hallway",
                vendor="Example Printer Co",
            ),
            # Client 3: Static IP only (no DHCP, resolved via PTR)
            ArpEntry(interface="X0:V20", ip="10.0.20.13", mac="00:00:5e:00:53:13"),
            # Client 4: Static IP only (no DHCP, no PTR -> falls back to IP)
            ArpEntry(interface="X0:V20", ip="10.0.20.14", mac="00:00:5e:00:53:14"),
        ],
        dhcp_leases=[
            DhcpLease(
                mac="00:00:5e:00:53:11",
                ip="10.0.20.11",
                hostname="laptop-01",
                interface="X0:V20",
                state="active",
            ),
        ],
    )

    sw_core = DeviceFactSheet(
        id="sw-core",
        hostname="sw-core",
        management_ip="10.0.10.2",
        driver_used="arista_ssh:json",
        role=DeviceRole.CORE_SWITCH,
        interfaces=[
            InterfaceInfo(
                name="Ethernet1",
                is_up=True,
                speed_mbps=10_000,
                mac_address="00:00:5e:00:53:02",
                is_trunk=True,
                tagged_vlans=[10, 20, 30],
            ),
            InterfaceInfo(
                name="Ethernet2",
                is_up=True,
                speed_mbps=10_000,
                is_trunk=True,
                tagged_vlans=[10, 20, 30],
                lag_member_of="Port-Channel1",
            ),
        ],
        lldp_neighbors=[
            LldpNeighbor(
                local_interface="Ethernet2",
                remote_hostname="sw-access",
                remote_interface="Ethernet49",
            )
        ],
        mac_table=[
            # Firewall MAC on Ethernet1 -> infers fw-01 <-> sw-core link
            MacEntry(mac="00:00:5e:00:53:01", interface="Ethernet1", vlan_id=10),
            # Transit client MACs seen on core LAG facing sw-access -> MUST NOT attach to sw-core
            MacEntry(mac="00:00:5e:00:53:11", interface="Port-Channel1", vlan_id=20),
            MacEntry(mac="00:00:5e:00:53:12", interface="Port-Channel1", vlan_id=20),
            MacEntry(mac="00:00:5e:00:53:13", interface="Ethernet2", vlan_id=20),
        ],
    )

    sw_access = DeviceFactSheet(
        id="sw-access",
        hostname="sw-access",
        management_ip="10.0.10.3",
        driver_used="arista_ssh:json",
        role=DeviceRole.ACCESS_SWITCH,
        interfaces=[
            InterfaceInfo(
                name="Ethernet49",
                is_up=True,
                speed_mbps=10_000,
                mac_address="00:00:5e:00:53:03",
                is_trunk=True,
                tagged_vlans=[10, 20, 30],
            ),
            InterfaceInfo(name="Ethernet1", is_up=True, speed_mbps=1_000, access_vlan=20),
            InterfaceInfo(name="Ethernet2", is_up=True, speed_mbps=1_000, access_vlan=20),
            InterfaceInfo(name="Ethernet3", is_up=True, speed_mbps=1_000, access_vlan=20),
            InterfaceInfo(name="Ethernet4", is_up=True, speed_mbps=1_000, access_vlan=20),
            InterfaceInfo(name="Ethernet5", is_up=True, speed_mbps=1_000, access_vlan=30),
        ],
        lldp_neighbors=[
            LldpNeighbor(
                local_interface="Ethernet49",
                remote_hostname="sw-core",
                remote_interface="Ethernet2",
            )
        ],
        vlans=[VlanInfo(vlan_id=20, name="Users"), VlanInfo(vlan_id=30, name="IoT")],
        mac_table=[
            MacEntry(mac="00:00:5e:00:53:11", interface="Ethernet1", vlan_id=20),
            MacEntry(mac="00:00:5e:00:53:12", interface="Ethernet2", vlan_id=20),
            MacEntry(mac="00:00:5e:00:53:13", interface="Ethernet3", vlan_id=20),
            MacEntry(mac="00:00:5e:00:53:14", interface="Ethernet4", vlan_id=20),
            # L2-only randomized private MAC (no ARP, no DHCP)
            MacEntry(mac="02:ab:cd:00:53:99", interface="Ethernet5", vlan_id=30),
            # Multicast & VRRP noise -> must be ignored
            MacEntry(mac="01:00:5e:00:00:fb", interface="Ethernet1", vlan_id=20),
            MacEntry(mac="00:00:5e:00:01:14", interface="Ethernet1", vlan_id=20),
            # Managed switch MAC on uplink -> must be ignored
            MacEntry(mac="00:00:5e:00:53:02", interface="Ethernet49", vlan_id=10),
        ],
    )

    snap = build_topology_snapshot(
        _site(),
        [fw, sw_core, sw_access],
        ptr_hostnames={"10.0.20.13": "static-app-01.example.local"},
    )

    clients = {d.model: d for d in snap.devices if d.role == DeviceRole.CLIENT}
    assert len(clients) == 5

    # Every client must attach to sw-access, never sw-core's transit uplink
    for c in clients.values():
        assert c.parent_device_id == "sw-access"

    # Priority checks: DHCP > ARP hostname > PTR > IP > fallback
    assert clients["00:00:5e:00:53:11"].hostname == "laptop-01"
    assert "dhcp" in clients["00:00:5e:00:53:11"].capabilities
    assert clients["00:00:5e:00:53:12"].hostname == "printer-hallway"
    assert clients["00:00:5e:00:53:13"].hostname == "static-app-01.example.local"
    assert "static_ip" in clients["00:00:5e:00:53:13"].capabilities
    assert "ptr" in clients["00:00:5e:00:53:13"].capabilities
    assert clients["00:00:5e:00:53:14"].hostname == "10.0.20.14"
    assert clients["02:ab:cd:00:53:99"].vendor == "Private MAC"
    assert clients["02:ab:cd:00:53:99"].management_ip == "unknown"

    # Client links use LinkType.CLIENT and carry the client's VLAN without mismatch warnings
    client_links = [l for l in snap.links if l.link_type == LinkType.CLIENT]
    assert len(client_links) == 5
    assert all(not l.vlan_mismatch for l in client_links)

    # Client bare IPs must not pollute L3 subnets with /32 entries
    assert all(not s.cidr.endswith("/32") for s in snap.subnets)


def test_clients_excluded_from_drift_and_netbox_audit():
    sw = DeviceFactSheet(
        id="sw-01",
        hostname="sw-01",
        management_ip="10.0.10.2",
        driver_used="arista_ssh:json",
        role=DeviceRole.ACCESS_SWITCH,
        interfaces=[InterfaceInfo(name="Ethernet1", is_up=True, speed_mbps=1_000, access_vlan=20)],
        mac_table=[MacEntry(mac="00:00:5e:00:53:21", interface="Ethernet1", vlan_id=20)],
    )
    sw_later = sw.model_copy(
        update={
            "mac_table": [MacEntry(mac="00:00:5e:00:53:22", interface="Ethernet1", vlan_id=20)]
        }
    )

    snap1 = build_topology_snapshot(_site(), [sw])
    snap2 = build_topology_snapshot(_site(), [sw_later])

    # Ephemeral client churn must not trigger topology drift events
    drift = diff_snapshots(snap1, snap2)
    assert drift.counts.total == 0

    # Clients and client links must be ignored by NetBox DCIM & cable audits
    nb = NetBoxDataset(
        base_url="https://netbox.example.invalid",
        version="4.6.0",
        devices=[
            {
                "id": 1,
                "name": "sw-01",
                "primary_ip4": {"address": "10.0.10.2/24"},
                "serial": "",
                "role": {"name": "Access Switch"},
                "site": {"name": "Lab"},
            }
        ],
        interfaces=[
            {
                "id": 10,
                "device": {"id": 1},
                "name": "Ethernet1",
            }
        ],
    )
    audit = reconcile_snapshot_with_netbox(snap1, nb)
    assert len(audit.devices) == 1
    assert audit.summary.devices.live_only == 0
    assert audit.summary.devices.matched == 1
    assert audit.summary.cables.live_only == 0


def test_opnsense_dhcp_lease_parser_handles_kea_isc_and_dnsmasq():
    kea = {
        "rows": [
            {
                "hwaddr": "00:00:5e:00:53:31",
                "address": "10.0.20.31",
                "hostname": "kea-host.",
                "if_name": "lan",
                "state": "active",
            }
        ]
    }
    isc = {
        "rows": [
            {
                "mac": "00:00:5e:00:53:32",
                "address": "10.0.20.32",
                "hostname": "isc-host",
                "if": "opt1",
                "status": "online",
            },
            # Duplicate of Kea lease should deduplicate
            {
                "mac": "00:00:5e:00:53:31",
                "address": "10.0.20.31",
                "hostname": "kea-host",
            },
        ]
    }
    dnsmasq = [
        {
            "hwaddr": "00:00:5e:00:53:33",
            "ip": "10.0.20.33",
            "hostname": "?",
            "interface": "vlan20",
        }
    ]
    leases = _parse_opnsense_dhcp_leases([kea, isc, dnsmasq, None])
    assert len(leases) == 3
    by_mac = {l.mac: l for l in leases}
    assert by_mac["00:00:5e:00:53:31"].hostname == "kea-host"
    assert by_mac["00:00:5e:00:53:32"].hostname == "isc-host"
    assert by_mac["00:00:5e:00:53:33"].hostname == ""


def test_sonicwall_arp_parser_merges_dynamic_cache_and_static_entries():
    dynamic_cache = [
        {
            "ip_address": "10.0.20.41",
            "mac_address": "00:00:5E:00:53:41",
            "interface": "X0:V20",
            "type": "Dynamic",
            "vendor": "Example Server Vendor",
            "expires_in_minutes": 10,
        },
        {"ip": "10.0.20.42", "mac": "00:00:5e:00:53:42", "interface": "X0:V20", "vendor": "Unknown"},
    ]
    static_entries = {
        "arp": {
            "entries": [
                {"ip": "10.0.20.41", "mac": "00:00:5e:00:53:41", "interface": "X0:V20"},
                {"ip": "10.0.20.43", "mac": "00:00:5e:00:53:43", "interface": "X0:V20"},
            ]
        }
    }
    parsed = _extract_sonicwall_arp_entries([dynamic_cache, static_entries])
    assert len(parsed) == 3
    by_ip = {e.ip: e for e in parsed}
    assert set(by_ip) == {"10.0.20.41", "10.0.20.42", "10.0.20.43"}
    assert all(e.mac == e.mac.lower() for e in parsed)
    assert by_ip["10.0.20.41"].vendor == "Example Server Vendor"
    assert by_ip["10.0.20.42"].vendor is None
