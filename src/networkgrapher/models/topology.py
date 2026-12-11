"""Vendor-agnostic canonical data models for discovered network topology."""

from __future__ import annotations

from datetime import datetime, timezone
from enum import StrEnum

from pydantic import BaseModel, Field


class DeviceRole(StrEnum):
    FIREWALL = "firewall"
    ROUTER = "router"
    CORE_SWITCH = "core_switch"
    ACCESS_SWITCH = "access_switch"
    AP = "ap"
    HYPERVISOR = "hypervisor"
    VM = "vm"
    CONTAINER = "container"
    CLIENT = "client"
    UNKNOWN = "unknown"


class DeviceStatus(StrEnum):
    ONLINE = "online"
    DEGRADED = "degraded"
    UNREACHABLE = "unreachable"
    STOPPED = "stopped"
    DISCOVERED_NEIGHBOR = "discovered_neighbor"


class LinkType(StrEnum):
    PHYSICAL = "physical"
    LAG = "lag"
    INFERRED_MAC = "inferred_mac"
    L3_GATEWAY = "l3_gateway"
    VIRTUAL = "virtual"
    CLIENT = "client"


class InterfaceInfo(BaseModel):
    """Normalized switch/router interface."""

    name: str
    description: str = ""
    is_up: bool = False
    is_enabled: bool = True
    speed_mbps: int | None = None
    media_type: str | None = None
    media_detail: str | None = None
    mac_address: str | None = None
    ip_addresses: list[str] = Field(default_factory=list)  # CIDR notation, e.g. 10.0.10.2/24
    access_vlan: int | None = None
    tagged_vlans: list[int] = Field(default_factory=list)
    is_trunk: bool = False
    trunk_allows_all: bool = False
    lag_member_of: str | None = None
    bridge_ports: list[str] = Field(default_factory=list)
    parent_bridge: str | None = None
    poe_enabled: bool | None = None
    poe_watts: float | None = None
    rx_bytes: int | None = None
    tx_bytes: int | None = None
    rx_packets: int | None = None
    tx_packets: int | None = None
    rx_errors: int | None = None
    tx_errors: int | None = None
    rx_drops: int | None = None
    tx_drops: int | None = None


class LldpNeighbor(BaseModel):
    """LLDP / CDP physical adjacency reported by a device."""

    local_interface: str
    remote_hostname: str
    remote_interface: str = ""
    remote_chassis_id: str | None = None
    remote_management_ip: str | None = None


class VlanInfo(BaseModel):
    """VLAN definition observed on a specific device."""

    vlan_id: int
    name: str = ""
    interfaces: list[str] = Field(default_factory=list)
    tagged_interfaces: list[str] = Field(default_factory=list)
    untagged_interfaces: list[str] = Field(default_factory=list)


class ArpEntry(BaseModel):
    """IP-to-MAC mapping from a router/L3 switch ARP table."""

    interface: str
    ip: str
    mac: str
    hostname: str | None = None
    vendor: str | None = None


class DhcpLease(BaseModel):
    """Optional DHCP lease mapping IP/MAC to a client hostname."""

    mac: str
    ip: str
    hostname: str = ""
    interface: str = ""
    state: str = ""


class MacEntry(BaseModel):
    """L2 forwarding database (FDB) entry on a switch."""

    mac: str
    interface: str
    vlan_id: int | None = None


class RouteEntry(BaseModel):
    """L3 routing table entry."""

    destination: str  # CIDR
    next_hop: str | None = None
    interface: str | None = None
    protocol: str = ""


class WirelessRadioInfo(BaseModel):
    """Per-radio RF configuration and health telemetry reported by an Access Point."""

    name: str
    up: bool = True
    band: str | None = None  # e.g. "2.4GHz", "5GHz", "6GHz"
    channel: int | None = None
    htmode: str | None = None  # e.g. "EHT20", "EHT80", "EHT160"
    tx_power_dbm: int | None = None
    noise_dbm: int | None = None
    channel_utilization_pct: float | None = None
    ssids: list[str] = Field(default_factory=list)
    client_count: int = 0


class WirelessClientInfo(BaseModel):
    """Per-client Wi-Fi association & RF link metrics reported by an Access Point."""

    mac: str
    ssid: str = ""
    bssid: str | None = None
    interface: str = ""
    vlan_id: int | None = None
    band: str | None = None  # e.g. "5GHz", "6GHz", "5+6GHz (MLO)"
    channel: int | None = None
    wifi_standard: str | None = None  # e.g. "Wi-Fi 7", "Wi-Fi 6", "Wi-Fi 5", "Wi-Fi 4"
    signal_dbm: int | None = None
    noise_dbm: int | None = None
    snr_db: int | None = None
    tx_bitrate_mbps: float | None = None
    rx_bitrate_mbps: float | None = None
    inactive_ms: int | None = None
    connected_seconds: int | None = None
    is_mlo: bool = False


class DeviceFactSheet(BaseModel):
    """Normalized read-only discovery output for a single device."""

    id: str
    hostname: str
    management_ip: str
    driver_used: str
    role: DeviceRole = DeviceRole.UNKNOWN
    status: DeviceStatus = DeviceStatus.ONLINE
    vendor: str = "Unknown"
    model: str = "Unknown"
    os_version: str = ""
    serial_number: str = ""
    uptime_seconds: float | None = None
    ha_group_id: str | None = None
    ha_state: str | None = None
    ha_peer_link: str | None = None
    ha_system_id: str | None = None
    parent_device_id: str | None = None
    vmid: int | None = None
    guest_type: str | None = None
    has_unsaved_config: bool | None = None
    capabilities: list[str] = Field(default_factory=lambda: ["read_only_discovery"])
    interfaces: list[InterfaceInfo] = Field(default_factory=list)
    lldp_neighbors: list[LldpNeighbor] = Field(default_factory=list)
    vlans: list[VlanInfo] = Field(default_factory=list)
    arp_table: list[ArpEntry] = Field(default_factory=list)
    dhcp_leases: list[DhcpLease] = Field(default_factory=list)
    mac_table: list[MacEntry] = Field(default_factory=list)
    routes: list[RouteEntry] = Field(default_factory=list)
    wireless_radios: list[WirelessRadioInfo] = Field(default_factory=list)
    wireless_clients: list[WirelessClientInfo] = Field(default_factory=list)
    wireless: WirelessClientInfo | None = None
    warnings: list[str] = Field(default_factory=list)
    error: str | None = None
    collected_at: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))


class TopologyLink(BaseModel):
    """Stitched connection between two nodes in the topology graph."""

    id: str
    source_id: str
    source_interface: str
    target_id: str
    target_interface: str
    link_type: LinkType = LinkType.PHYSICAL
    speed_mbps: int | None = None
    media_type: str | None = None
    media_detail: str | None = None
    member_links: int = 1
    vlans: list[int] = Field(default_factory=list)
    vlan_mismatch: list[int] = Field(default_factory=list)
    source_only_vlans: list[int] = Field(default_factory=list)
    target_only_vlans: list[int] = Field(default_factory=list)
    pruned_vlans: list[int] = Field(default_factory=list)
    is_trunk: bool = False
    is_up: bool = True
    discovery_source: str = "lldp"


class HaGroupInfo(BaseModel):
    """Paired HA / MLAG / Stack cluster of 2+ switches or firewalls."""

    id: str
    name: str
    protocol: str = "mlag"
    state: str = "active"
    device_ids: list[str] = Field(default_factory=list)
    peer_link_ids: list[str] = Field(default_factory=list)


class SubnetInfo(BaseModel):
    """L3 subnet correlated across device interfaces and gateways."""

    cidr: str
    vlan_id: int | None = None
    vlan_name: str = ""
    gateway_device_ids: list[str] = Field(default_factory=list)
    device_ids: list[str] = Field(default_factory=list)
    arp_host_count: int = 0


class VlanSummary(BaseModel):
    """Site-wide view of a VLAN spanning devices and links."""

    vlan_id: int
    name: str
    device_ids: list[str] = Field(default_factory=list)
    link_ids: list[str] = Field(default_factory=list)
    subnets: list[str] = Field(default_factory=list)


class NodePosition(BaseModel):
    """Saved canvas coordinates for a node within a specific site."""

    x: float
    y: float


class TopologySnapshot(BaseModel):
    """Complete stitched multi-layer topology for a single site/project."""

    site_id: str
    site_name: str
    read_only: bool = True
    collected_at: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))
    devices: list[DeviceFactSheet] = Field(default_factory=list)
    links: list[TopologyLink] = Field(default_factory=list)
    ha_groups: list[HaGroupInfo] = Field(default_factory=list)
    vlans: list[VlanSummary] = Field(default_factory=list)
    subnets: list[SubnetInfo] = Field(default_factory=list)
    positions: dict[str, NodePosition] = Field(default_factory=dict)
    hidden_node_ids: list[str] = Field(default_factory=list)
    warnings: list[str] = Field(default_factory=list)
