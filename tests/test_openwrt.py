"""Offline unit tests for the read-only OpenWrt AP driver, MLO dedup, LLDP parsing, and AP stitching."""

from __future__ import annotations

from networkgrapher.backup.collector import _sanitize_openwrt_uci
from networkgrapher.discovery.stitcher import build_topology_snapshot
from networkgrapher.drivers.openwrt_driver import (
    _parse_lldp_neighbors,
    parse_openwrt_collector_payload,
)
from networkgrapher.models.site import DeviceTarget, SiteConfig
from networkgrapher.models.topology import (
    ArpEntry,
    DeviceFactSheet,
    DeviceRole,
    InterfaceInfo,
    LinkType,
    LldpNeighbor,
    MacEntry,
)


def _ap_target(dev_id: str = "ap-01", hostname: str = "ap-01", ip: str = "10.0.10.50") -> DeviceTarget:
    return DeviceTarget(
        id=dev_id,
        hostname=hostname,
        host=ip,
        driver="openwrt",
        role=DeviceRole.AP,
    )


def _sample_collector_payload(hostname: str = "ap-01", remote_port: str = "Te1/0/1") -> dict:
    return {
        "schema_version": 1,
        "system": {
            "hostname": hostname,
            "model": "Example Wi-Fi 7 AP",
            "board_name": "example,ap7",
            "release": {
                "distribution": "OpenWrt",
                "version": "23.05-SNAPSHOT",
                "revision": "r23485",
            },
            "uptime_seconds": 86400,
        },
        "interfaces": [
            {
                "name": "eth0",
                "is_up": True,
                "speed_mbps": 5000,
                "mac_address": "00:00:5e:00:53:50",
                "ip_addresses": [],
                "bridge_ports": [],
                "rx_bytes": 120_000_000,
                "tx_bytes": 480_000_000,
                "rx_errors": 0,
                "tx_errors": 0,
            },
            {
                "name": "br-lan",
                "is_up": True,
                "mac_address": "00:00:5e:00:53:50",
                "ip_addresses": [],
                "bridge_ports": ["eth0", "eth1", "wlan0", "wlan1"],
            },
            {
                "name": "br-lan.1",
                "is_up": True,
                "mac_address": "00:00:5e:00:53:50",
                "ip_addresses": ["10.0.10.50/24"],
                "bridge_ports": [],
            },
            {
                "name": "wlan0",
                "is_up": True,
                "mac_address": "02:00:5e:00:53:01",
                "ip_addresses": [],
                "bridge_ports": [],
            },
            {
                "name": "wlan1",
                "is_up": True,
                "mac_address": "02:00:5e:00:53:02",
                "ip_addresses": [],
                "bridge_ports": [],
            },
        ],
        "bridge_vlans": [
            {
                "ifname": "eth0",
                "vlans": [
                    {"vlan": 1, "flags": ["PVID", "Egress Untagged"]},
                    {"vlan": 60, "flags": []},
                    {"vlan": 100, "flags": []},
                ],
            }
        ],
        "bridge_fdb": [
            # Upstream switch MAC on eth0 -> must be skipped from AP mac_table
            {"mac": "00:00:5e:00:53:02", "interface": "eth0", "vlan_id": 1},
            # Wired client on eth1 -> kept
            {"mac": "00:00:5e:00:53:77", "interface": "eth1", "vlan_id": 1},
        ],
        "lldp": {
            "neighbors": {
                "lldp": {
                    "interface": {
                        "eth0": {
                            "chassis": {
                                "sw-poe-01": {
                                    "id": {"type": "mac", "value": "00:00:5e:00:53:02"},
                                    "mgmt-ip": "10.0.10.2",
                                }
                            },
                            "port": {
                                "id": {"type": "ifname", "value": remote_port},
                                "descr": remote_port,
                            },
                        }
                    }
                }
            }
        },
        "wireless": {
            "radios": [
                {
                    "name": "radio1",
                    "up": True,
                    "band": "5GHz",
                    "channel": 36,
                    "htmode": "EHT80",
                    "tx_power_dbm": 24,
                    "noise_dbm": -95,
                    "channel_utilization_pct": 14.5,
                    "ssids": ["Corp-MLO"],
                    "client_count": 1,
                },
                {
                    "name": "radio2",
                    "up": True,
                    "band": "6GHz",
                    "channel": 1,
                    "htmode": "EHT160",
                    "tx_power_dbm": 21,
                    "noise_dbm": -96,
                    "channel_utilization_pct": 6.2,
                    "ssids": ["Corp-MLO"],
                    "client_count": 1,
                },
            ],
            "vaps": [
                {
                    "ifname": "wlan0",
                    "radio": "radio1",
                    "ssid": "Corp-MLO",
                    "bssid": "02:00:5e:00:53:01",
                    "band": "5GHz",
                    "channel": 36,
                    "vlan_id": 60,
                    "mld": "mld0",
                },
                {
                    "ifname": "wlan1",
                    "radio": "radio2",
                    "ssid": "Corp-MLO",
                    "bssid": "02:00:5e:00:53:02",
                    "band": "6GHz",
                    "channel": 1,
                    "vlan_id": 60,
                    "mld": "mld0",
                },
            ],
            "clients": [
                # Same Wi-Fi 7 MLO client active on both 5GHz & 6GHz links -> must dedupe into 1 client
                {
                    "mac": "00:00:5e:00:53:61",
                    "mld_mac": "00:00:5e:00:53:61",
                    "is_mlo": True,
                    "ssid": "Corp-MLO",
                    "bssid": "02:00:5e:00:53:01",
                    "interface": "wlan0",
                    "vlan_id": 60,
                    "band": "5GHz",
                    "channel": 36,
                    "wifi_standard": "Wi-Fi 7",
                    "signal_dbm": -62,
                    "noise_dbm": -95,
                    "tx_bitrate_mbps": 1200.0,
                    "rx_bitrate_mbps": 960.0,
                    "inactive_ms": 200,
                    "connected_seconds": 3600,
                },
                {
                    "mac": "00:00:5e:00:53:61",
                    "mld_mac": "00:00:5e:00:53:61",
                    "is_mlo": True,
                    "ssid": "Corp-MLO",
                    "bssid": "02:00:5e:00:53:02",
                    "interface": "wlan1",
                    "vlan_id": 60,
                    "band": "6GHz",
                    "channel": 1,
                    "wifi_standard": "Wi-Fi 7",
                    "signal_dbm": "-56",
                    "noise_dbm": "-96",
                    "tx_bitrate_mbps": "2400.0",
                    "rx_bitrate_mbps": "1920.0",
                    "inactive_ms": "40",
                    "connected_seconds": 3600,
                },
            ],
        },
    }


def test_openwrt_parser_handles_mlo_dedup_vlans_and_lldp_json_variants():
    ap = parse_openwrt_collector_payload(_ap_target(), _sample_collector_payload())

    assert ap.role == DeviceRole.AP
    assert ap.hostname == "ap-01"
    assert ap.management_ip == "10.0.10.50"
    assert "OpenWrt 23.05-SNAPSHOT" in ap.os_version

    eth0 = next(i for i in ap.interfaces if i.name == "eth0")
    assert eth0.is_trunk is True
    assert eth0.access_vlan == 1
    assert eth0.tagged_vlans == [60, 100]
    assert eth0.rx_bytes == 120_000_000

    # LLDP neighbor parsed cleanly
    assert len(ap.lldp_neighbors) == 1
    assert ap.lldp_neighbors[0].local_interface == "eth0"
    assert ap.lldp_neighbors[0].remote_hostname == "sw-poe-01"
    assert ap.lldp_neighbors[0].remote_interface == "Te1/0/1"

    # Also test lldpcli -f json0 list-style payload format
    json0_neighbors = _parse_lldp_neighbors(
        {
            "neighbors": {
                "lldp": [
                    {
                        "interface": [
                            {
                                "name": "eth0",
                                "chassis": [
                                    {
                                        "name": [{"value": "sw-poe-01"}],
                                        "id": [{"type": "mac", "value": "00:00:5e:00:53:02"}],
                                        "mgmt-ip": [{"value": "10.0.10.2"}],
                                    }
                                ],
                                "port": [{"id": [{"type": "ifname", "value": "Te1/0/4"}]}],
                            }
                        ]
                    }
                ]
            }
        }
    )
    assert len(json0_neighbors) == 1
    assert json0_neighbors[0].remote_hostname == "sw-poe-01"
    assert json0_neighbors[0].remote_interface == "Te1/0/4"

    # MLO client deduplicated into 1 record with merged band & best RF metrics
    assert len(ap.wireless_clients) == 1
    wc = ap.wireless_clients[0]
    assert wc.mac == "00:00:5e:00:53:61"
    assert wc.is_mlo is True
    assert wc.band == "5+6GHz (MLO)"
    assert wc.signal_dbm == -56
    assert wc.tx_bitrate_mbps == 2400.0
    assert wc.inactive_ms == 40
    assert wc.wifi_standard == "Wi-Fi 7"

    # Upstream eth0 MAC excluded from AP mac_table; wired eth1 + wireless client kept
    fdb_macs = {m.mac for m in ap.mac_table}
    assert "00:00:5e:00:53:02" not in fdb_macs
    assert "00:00:5e:00:53:77" in fdb_macs
    assert "00:00:5e:00:53:61" in fdb_macs


def test_openwrt_ap_stitching_prunes_extra_switch_vlans_and_reparents_roaming_clients():
    sw = DeviceFactSheet(
        id="sw-poe-01",
        hostname="sw-poe-01",
        management_ip="10.0.10.2",
        driver_used="tplink_ssh:jetstream",
        role=DeviceRole.ACCESS_SWITCH,
        interfaces=[
            InterfaceInfo(
                name="Te1/0/1",
                is_up=True,
                speed_mbps=5000,
                mac_address="00:00:5e:00:53:02",
                access_vlan=1,
                tagged_vlans=[40, 60, 100, 120],  # 40 & 120 unused on AP -> pruned, not mismatch!
                is_trunk=True,
            ),
            InterfaceInfo(
                name="Te1/0/4",
                is_up=True,
                speed_mbps=5000,
                access_vlan=1,
                tagged_vlans=[40, 60, 100, 120],
                is_trunk=True,
            ),
        ],
        lldp_neighbors=[
            LldpNeighbor(local_interface="Te1/0/1", remote_hostname="ap-01", remote_interface="eth0"),
            LldpNeighbor(local_interface="Te1/0/4", remote_hostname="ap-02", remote_interface="eth0"),
        ],
        mac_table=[
            # Transit wireless client MAC seen on switch AP trunk port -> must attach to AP, NOT switch
            MacEntry(mac="00:00:5e:00:53:61", interface="Te1/0/1", vlan_id=60),
        ],
        arp_table=[
            ArpEntry(interface="Vlan60", ip="10.0.60.15", mac="00:00:5e:00:53:61", hostname="phone-01"),
        ],
    )

    ap1_payload = _sample_collector_payload(hostname="ap-01", remote_port="Te1/0/1")
    ap2_payload = _sample_collector_payload(hostname="ap-02", remote_port="Te1/0/4")
    # Make ap-02 have a STALE roaming association (inactive_ms=9000 vs 40 on ap-01)
    ap2_payload["interfaces"][0]["mac_address"] = "00:00:5e:00:53:51"
    ap2_payload["interfaces"][1]["mac_address"] = "00:00:5e:00:53:51"
    ap2_payload["interfaces"][2]["ip_addresses"] = ["10.0.10.51/24"]
    ap2_payload["bridge_fdb"] = []
    for c in ap2_payload["wireless"]["clients"]:
        c["inactive_ms"] = 9000
        c["signal_dbm"] = -82

    ap1 = parse_openwrt_collector_payload(_ap_target("ap-01", "ap-01", "10.0.10.50"), ap1_payload)
    ap2 = parse_openwrt_collector_payload(_ap_target("ap-02", "ap-02", "10.0.10.51"), ap2_payload)

    snap = build_topology_snapshot(SiteConfig(id="lab", name="Lab"), [sw, ap1, ap2])

    # Switch <-> AP trunk link should prune unused VLANs (40, 120) without raising a mismatch error
    sw_ap1_link = next(l for l in snap.links if {l.source_id, l.target_id} == {"sw-poe-01", "ap-01"})
    assert sw_ap1_link.link_type == LinkType.PHYSICAL
    assert sw_ap1_link.vlan_mismatch == []
    assert sw_ap1_link.pruned_vlans == [40, 120]

    # Wireless client must attach to ap-01 (lowest inactive_ms), carrying SSID + RF metrics + ARP hostname
    wifi_client = next(d for d in snap.devices if d.role == DeviceRole.CLIENT and d.model == "00:00:5e:00:53:61")
    assert wifi_client.parent_device_id == "ap-01"
    assert wifi_client.hostname == "phone-01"
    assert wifi_client.management_ip == "10.0.60.15"
    assert wifi_client.wireless is not None
    assert wifi_client.wireless.ssid == "Corp-MLO"
    assert wifi_client.wireless.band == "5+6GHz (MLO)"
    assert wifi_client.wireless.signal_dbm == -56
    assert "wifi" in wifi_client.capabilities
    assert "mlo" in wifi_client.capabilities


def test_sanitize_openwrt_uci_redacts_secrets():
    raw = (
        "package wireless\n"
        "config wifi-iface 'default_radio0'\n"
        "\toption ssid 'Example-WiFi'\n"
        "\toption key 'SuperSecretPSK123'\n"
        "\toption auth_secret 'RadiusSecret456'\n"
        "\toption encryption 'sae'\n"
    )
    sanitized = _sanitize_openwrt_uci(raw)
    assert "SuperSecretPSK123" not in sanitized
    assert "RadiusSecret456" not in sanitized
    assert "option key '<redacted>'" in sanitized
    assert "option auth_secret '<redacted>'" in sanitized
    assert "option ssid 'Example-WiFi'" in sanitized
