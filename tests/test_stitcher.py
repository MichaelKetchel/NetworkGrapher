"""Unit tests for the NetworkX topology stitcher (LLDP, LAGs, MAC inference, VLANs, HA/PVE)."""

from __future__ import annotations

from networkgrapher.discovery.stitcher import _norm_if, build_topology_snapshot
from networkgrapher.models.site import DeviceTarget, SiteConfig
from networkgrapher.models.topology import (
    ArpEntry,
    DeviceFactSheet,
    DeviceRole,
    DeviceStatus,
    InterfaceInfo,
    LinkType,
    LldpNeighbor,
    MacEntry,
    VlanInfo,
)


def _site(site_id: str = "lab", devices: list[DeviceTarget] | None = None) -> SiteConfig:
    return SiteConfig(id=site_id, name="Test Site", devices=devices or [])


def test_interface_normalization_handles_vendor_variants():
    assert _norm_if('"Ethernet1"') == "eth1"
    assert _norm_if("Et1") == "eth1"
    assert _norm_if("TenGigabitEthernet1/0/6") == "te1/0/6"
    assert _norm_if("ten-gigabitEthernet 1/0/6") == "te1/0/6"
    assert _norm_if("GigabitEthernet0/3") == "gi0/3"
    assert _norm_if("gigabit-ethernet 0/3") == "gi0/3"
    assert _norm_if("FastEthernet0/1") == "fa0/1"


def test_lldp_bidirectional_deduplication_and_stub_creation():
    sw_core = DeviceFactSheet(
        id="sw-core",
        hostname="sw-core",
        management_ip="10.0.10.2",
        driver_used="trendnet_ssh:cli",
        role=DeviceRole.CORE_SWITCH,
        interfaces=[
            InterfaceInfo(name="Gi0/3", is_up=True, speed_mbps=10_000),
            InterfaceInfo(name="Gi0/4", is_up=True, speed_mbps=1_000),
        ],
        lldp_neighbors=[
            LldpNeighbor(
                local_interface="Gi0/3",
                remote_hostname="sw-access",
                remote_interface="ten-gigabitEthernet 1/0/6",
            ),
            LldpNeighbor(
                local_interface="Gi0/4",
                remote_hostname="ap-hallway",
                remote_interface="eth0",
                remote_management_ip="10.0.10.50",
            ),
        ],
    )
    sw_access = DeviceFactSheet(
        id="sw-access",
        hostname="sw-access",
        management_ip="10.0.10.3",
        driver_used="tplink_ssh:jetstream",
        role=DeviceRole.ACCESS_SWITCH,
        interfaces=[
            InterfaceInfo(
                name="Te1/0/6",
                is_up=True,
                speed_mbps=10_000,
                mac_address="00:00:5e:00:53:03",
            ),
        ],
        lldp_neighbors=[
            LldpNeighbor(
                local_interface="Te1/0/6",
                remote_hostname="sw-core",
                remote_interface="Gi0/3",
            ),
        ],
    )

    snap = build_topology_snapshot(_site(), [sw_core, sw_access])

    # Bidirectional LLDP across ten-gigabitEthernet 1/0/6 <-> Te1/0/6 collapses to 1 physical link
    core_access_links = [
        l for l in snap.links if {l.source_id, l.target_id} == {"sw-core", "sw-access"}
    ]
    assert len(core_access_links) == 1
    assert core_access_links[0].link_type == LinkType.PHYSICAL
    assert core_access_links[0].speed_mbps == 10_000

    # Uninventoried LLDP neighbor creates a discovered_neighbor stub
    stubs = [d for d in snap.devices if d.status == DeviceStatus.DISCOVERED_NEIGHBOR]
    assert len(stubs) == 1
    assert stubs[0].hostname == "ap-hallway"
    assert stubs[0].management_ip == "10.0.10.50"


def test_lag_collapsing_aggregates_speed_and_members():
    sw_a = DeviceFactSheet(
        id="sw-a",
        hostname="sw-a",
        management_ip="10.0.10.10",
        driver_used="arista_ssh:json",
        role=DeviceRole.CORE_SWITCH,
        interfaces=[
            InterfaceInfo(
                name="Ethernet1",
                is_up=True,
                speed_mbps=10_000,
                is_trunk=True,
                tagged_vlans=[10, 20],
                lag_member_of="Port-Channel1",
            ),
            InterfaceInfo(
                name="Ethernet2",
                is_up=True,
                speed_mbps=10_000,
                is_trunk=True,
                tagged_vlans=[10, 20],
                lag_member_of="Port-Channel1",
            ),
        ],
        lldp_neighbors=[
            LldpNeighbor(local_interface="Ethernet1", remote_hostname="sw-b", remote_interface="Ethernet1"),
            LldpNeighbor(local_interface="Ethernet2", remote_hostname="sw-b", remote_interface="Ethernet2"),
        ],
    )
    sw_b = DeviceFactSheet(
        id="sw-b",
        hostname="sw-b",
        management_ip="10.0.10.11",
        driver_used="arista_ssh:json",
        role=DeviceRole.ACCESS_SWITCH,
        interfaces=[
            InterfaceInfo(
                name="Ethernet1",
                is_up=True,
                speed_mbps=10_000,
                is_trunk=True,
                tagged_vlans=[10, 20],
                lag_member_of="Port-Channel10",
            ),
            InterfaceInfo(
                name="Ethernet2",
                is_up=True,
                speed_mbps=10_000,
                is_trunk=True,
                tagged_vlans=[10, 20],
                lag_member_of="Port-Channel10",
            ),
        ],
    )

    snap = build_topology_snapshot(_site(), [sw_a, sw_b])
    assert len(snap.links) == 1
    lag = snap.links[0]
    assert lag.link_type == LinkType.LAG
    assert lag.member_links == 2
    assert lag.speed_mbps == 20_000
    assert lag.vlans == [10, 20]
    assert lag.vlan_mismatch == []


def test_directional_vlan_mismatch_and_trunk_all_pruning():
    # sw-core allows ALL VLANs (defines 10, 20, 30, 99); sw-leaf only defines 10, 20, 40
    sw_core = DeviceFactSheet(
        id="sw-core",
        hostname="sw-core",
        management_ip="10.0.10.2",
        driver_used="arista_ssh:json",
        role=DeviceRole.CORE_SWITCH,
        vlans=[VlanInfo(vlan_id=v) for v in (10, 20, 30, 99)],
        interfaces=[
            InterfaceInfo(
                name="Ethernet1",
                is_up=True,
                speed_mbps=10_000,
                is_trunk=True,
                trunk_allows_all=True,
                tagged_vlans=[10, 20, 30, 99],
            )
        ],
        lldp_neighbors=[
            LldpNeighbor(local_interface="Ethernet1", remote_hostname="sw-leaf", remote_interface="Ethernet49")
        ],
    )
    sw_leaf = DeviceFactSheet(
        id="sw-leaf",
        hostname="sw-leaf",
        management_ip="10.0.10.3",
        driver_used="arista_ssh:json",
        role=DeviceRole.ACCESS_SWITCH,
        vlans=[VlanInfo(vlan_id=v) for v in (10, 20, 30, 40)],  # defines 30 (so missing 30 on trunk IS a mismatch), doesn't define 99 (so 99 is pruned)
        interfaces=[
            InterfaceInfo(
                name="Ethernet49",
                is_up=True,
                speed_mbps=10_000,
                is_trunk=True,
                tagged_vlans=[10, 20, 40],
            )
        ],
    )

    snap = build_topology_snapshot(_site(), [sw_core, sw_leaf])
    link = snap.links[0]
    assert link.pruned_vlans == [99]
    assert link.vlan_mismatch == [30, 40]
    assert link.source_only_vlans == [30]
    assert link.target_only_vlans == [40]
    assert len(snap.warnings) == 1
    assert "only on sw-core: [30]" in snap.warnings[0]
    assert "only on sw-leaf: [40]" in snap.warnings[0]


def test_untagged_native_vlan1_on_router_trunk_is_not_false_mismatch():
    fw = DeviceFactSheet(
        id="fw-edge",
        hostname="fw-edge",
        management_ip="10.0.10.1",
        driver_used="opnsense:rest_ro",
        role=DeviceRole.FIREWALL,
        interfaces=[
            InterfaceInfo(
                name="igb0",
                is_up=True,
                speed_mbps=10_000,
                mac_address="00:00:5e:00:53:01",
                ip_addresses=["10.0.10.1/24"],
                access_vlan=None,
                tagged_vlans=[40, 100],
                is_trunk=True,
            ),
        ],
    )
    sw = DeviceFactSheet(
        id="sw-core",
        hostname="sw-core",
        management_ip="10.0.10.2",
        driver_used="trendnet_ssh:cli",
        role=DeviceRole.CORE_SWITCH,
        interfaces=[
            InterfaceInfo(
                name="Gi0/1",
                is_up=True,
                speed_mbps=10_000,
                access_vlan=1,
                tagged_vlans=[20, 40, 100],  # 20 is a real mismatch; 1 is untagged native
                is_trunk=True,
            ),
        ],
        mac_table=[MacEntry(mac="00:00:5e:00:53:01", interface="Gi0/1", vlan_id=1)],
    )

    snap = build_topology_snapshot(_site(), [fw, sw])
    assert len(snap.links) == 1
    link = snap.links[0]
    assert link.link_type == LinkType.INFERRED_MAC
    # VLAN 1 is NOT flagged; legacy VLAN 20 IS still flagged
    assert link.vlan_mismatch == [20]
    assert link.target_only_vlans == [20]


def test_switch_to_hypervisor_vlan_pruning_preserves_missing_vm_vlan_error():
    sw = DeviceFactSheet(
        id="sw-rack",
        hostname="sw-rack",
        management_ip="10.0.10.5",
        driver_used="ruckus_icx:ssh",
        role=DeviceRole.ACCESS_SWITCH,
        interfaces=[
            InterfaceInfo(
                name="1/2/1",
                is_up=True,
                speed_mbps=10_000,
                access_vlan=70,
                tagged_vlans=[40, 60, 100],
                is_trunk=True,
            )
        ],
        mac_table=[MacEntry(mac="00:00:5e:00:53:20", interface="1/2/1", vlan_id=100)],
    )
    pve = DeviceFactSheet(
        id="pve-1",
        hostname="pve-1",
        management_ip="10.0.70.10",
        driver_used="proxmox:api_ro",
        role=DeviceRole.HYPERVISOR,
        interfaces=[
            InterfaceInfo(name="nic0", is_up=True, tagged_vlans=[99, 100], is_trunk=True),
            InterfaceInfo(
                name="vmbr0",
                is_up=True,
                ip_addresses=["10.0.70.10/24"],
                bridge_ports=["nic0"],
                tagged_vlans=[99, 100],
                is_trunk=True,
            ),
        ],
    )
    vm = DeviceFactSheet(
        id="pve-1-qemu-101",
        hostname="app-vm",
        management_ip="10.0.100.5",
        driver_used="proxmox:api_ro",
        role=DeviceRole.VM,
        parent_device_id="pve-1",
        vmid=101,
        guest_type="qemu",
        interfaces=[
            InterfaceInfo(
                name="net0",
                is_up=True,
                mac_address="00:00:5e:00:53:20",
                access_vlan=100,
                parent_bridge="vmbr0",
            )
        ],
    )

    snap = build_topology_snapshot(_site(), [sw, pve, vm])
    uplink = next(l for l in snap.links if {l.source_id, l.target_id} == {"sw-rack", "pve-1"})
    # Extra switch VLANs (40, 60, 70) unused by guests are pruned, NOT flagged as errors
    assert uplink.pruned_vlans == [40, 60, 70]
    # VLAN 99 required by hypervisor/guest but missing on switch IS flagged!
    assert uplink.vlan_mismatch == [99]


def test_arp_assisted_mac_inference_picks_nearest_port_and_dedups_virtualized_firewall():
    fw = DeviceFactSheet(
        id="fw-01",
        hostname="fw-01",
        management_ip="10.0.10.1",
        driver_used="opnsense:rest_ro",
        role=DeviceRole.FIREWALL,
        interfaces=[
            InterfaceInfo(
                name="vtnet0",
                is_up=True,
                speed_mbps=10_000,
                mac_address="00:00:5e:00:53:01",
                ip_addresses=["10.0.10.1/24"],
            )
        ],
        arp_table=[ArpEntry(interface="vtnet0", ip="10.0.10.20", mac="00:00:5e:00:53:20")],
    )
    sw_core = DeviceFactSheet(
        id="sw-core",
        hostname="sw-core",
        management_ip="10.0.10.2",
        driver_used="arista_ssh:json",
        role=DeviceRole.CORE_SWITCH,
        interfaces=[
            InterfaceInfo(name="Ethernet1", is_up=True, speed_mbps=10_000),
            InterfaceInfo(name="Ethernet2", is_up=True, speed_mbps=10_000),
        ],
        # Ethernet1 sees both fw-01 and its hosting hypervisor pve-1 (co-located on same cable)
        # Ethernet2 sees pve-1 plus 3 other MACs (transit port)
        mac_table=[
            MacEntry(mac="00:00:5e:00:53:01", interface="Ethernet1", vlan_id=10),
            MacEntry(mac="00:00:5e:00:53:20", interface="Ethernet1", vlan_id=10),
            MacEntry(mac="00:00:5e:00:53:20", interface="Ethernet2", vlan_id=10),
            MacEntry(mac="00:00:5e:00:53:aa", interface="Ethernet2", vlan_id=10),
            MacEntry(mac="00:00:5e:00:53:bb", interface="Ethernet2", vlan_id=10),
        ],
    )
    pve = DeviceFactSheet(
        id="pve-1",
        hostname="pve-1",
        management_ip="10.0.10.20",
        driver_used="proxmox:api_ro",
        role=DeviceRole.HYPERVISOR,
        interfaces=[
            InterfaceInfo(name="eno1", is_up=True),
            InterfaceInfo(
                name="vmbr0",
                is_up=True,
                ip_addresses=["10.0.10.20/24"],
                bridge_ports=["eno1"],
            ),
        ],
    )
    fw_vm = DeviceFactSheet(
        id="pve-1-qemu-100",
        hostname="fw-01-vm",
        management_ip="10.0.10.1",
        driver_used="proxmox:api_ro",
        role=DeviceRole.VM,
        parent_device_id="pve-1",
        vmid=100,
        guest_type="qemu",
        interfaces=[
            InterfaceInfo(
                name="net0",
                is_up=True,
                mac_address="00:00:5e:00:53:01",
                parent_bridge="vmbr0",
            )
        ],
    )

    snap = build_topology_snapshot(_site(), [fw, sw_core, pve, fw_vm])

    # Virtualized firewall deduplicates into fw-01 with hosting metadata preserved
    assert "pve-1-qemu-100" not in {d.id for d in snap.devices}
    fw_out = next(d for d in snap.devices if d.id == "fw-01")
    assert fw_out.parent_device_id == "pve-1"
    assert fw_out.vmid == 100

    # Nearest-port heuristic picks Ethernet1 (fewest MACs) and collapses hosted fw-01 onto pve-1
    inferred = [l for l in snap.links if l.link_type == LinkType.INFERRED_MAC]
    assert len(inferred) == 1
    assert {inferred[0].source_id, inferred[0].target_id} == {"sw-core", "pve-1"}
    assert "Ethernet1" in (inferred[0].source_interface, inferred[0].target_interface)

    # Virtual link connects pve-1 (vmbr0) <-> fw-01 (vtnet0)
    virtuals = [l for l in snap.links if l.link_type == LinkType.VIRTUAL]
    assert len(virtuals) == 1
    assert {virtuals[0].source_id, virtuals[0].target_id} == {"pve-1", "fw-01"}


def test_ha_mlag_pve_cluster_grouping_and_subnet_correlation():
    d1 = DeviceFactSheet(
        id="core-1",
        hostname="core-1",
        management_ip="10.0.10.2",
        driver_used="arista_ssh:json",
        role=DeviceRole.CORE_SWITCH,
        ha_group_id="mlag:campus-core",
        ha_state="active",
        interfaces=[
            InterfaceInfo(name="Vlan10", is_up=True, ip_addresses=["10.0.10.2/24"], access_vlan=10),
        ],
    )
    d2 = DeviceFactSheet(
        id="core-2",
        hostname="core-2",
        management_ip="10.0.10.3",
        driver_used="arista_ssh:json",
        role=DeviceRole.CORE_SWITCH,
        ha_group_id="mlag:campus-core",
        ha_state="degraded",
        interfaces=[
            InterfaceInfo(name="Vlan10", is_up=True, ip_addresses=["10.0.10.3/24"], access_vlan=10),
        ],
    )
    pve1 = DeviceFactSheet(
        id="pve-1",
        hostname="pve-1",
        management_ip="10.0.10.21",
        driver_used="proxmox:api_ro",
        role=DeviceRole.HYPERVISOR,
        ha_group_id="pve:lab-cluster",
        ha_state="active",
    )
    pve2 = DeviceFactSheet(
        id="pve-2",
        hostname="pve-2",
        management_ip="10.0.10.22",
        driver_used="proxmox:api_ro",
        role=DeviceRole.HYPERVISOR,
        ha_group_id="pve:lab-cluster",
        ha_state="active",
    )
    lone = DeviceFactSheet(
        id="lone-fw",
        hostname="lone-fw",
        management_ip="10.0.10.1",
        driver_used="opnsense:rest_ro",
        role=DeviceRole.FIREWALL,
        ha_group_id="ha:single-member",
        interfaces=[
            InterfaceInfo(name="igb0.10", is_up=True, ip_addresses=["10.0.10.1/24"], access_vlan=10),
        ],
        arp_table=[
            ArpEntry(interface="igb0.10", ip="10.0.10.50", mac="00:00:5e:00:53:50"),
            ArpEntry(interface="igb0.10", ip="10.0.10.51", mac="00:00:5e:00:53:51"),
        ],
    )

    snap = build_topology_snapshot(_site(), [d1, d2, pve1, pve2, lone])

    groups_by_id = {g.id: g for g in snap.ha_groups}
    assert "ha:single-member" not in groups_by_id
    assert groups_by_id["mlag:campus-core"].protocol == "mlag"
    assert groups_by_id["mlag:campus-core"].state == "degraded"
    assert groups_by_id["pve:lab-cluster"].protocol == "pve"
    assert groups_by_id["pve:lab-cluster"].state == "active"

    sub = next(s for s in snap.subnets if s.cidr == "10.0.10.0/24")
    assert sub.vlan_id == 10
    assert sub.gateway_device_ids == ["lone-fw"]
    assert sub.arp_host_count == 2


def test_stitcher_propagates_media_types_to_physical_lag_virtual_and_client_links():
    sw1 = DeviceFactSheet(
        id="sw1",
        hostname="sw1",
        management_ip="10.0.10.2",
        driver_used="arista_ssh:json",
        role=DeviceRole.CORE_SWITCH,
        interfaces=[
            InterfaceInfo(
                name="Ethernet1",
                is_up=True,
                speed_mbps=25000,
                media_type="dac",
                media_detail="25GBASE-CR",
                lag_member_of="Port-Channel1",
            ),
            InterfaceInfo(
                name="Ethernet2",
                is_up=True,
                speed_mbps=25000,
                media_type="dac",
                media_detail="25GBASE-CR",
                lag_member_of="Port-Channel1",
            ),
            InterfaceInfo(
                name="Ethernet3",
                is_up=True,
                speed_mbps=10000,
                media_type="fiber",
                media_detail="10GBASE-SR",
            ),
            InterfaceInfo(
                name="Ethernet4",
                is_up=True,
                speed_mbps=1000,
                media_type="rj45",
                media_detail="10/100/1000",
                access_vlan=20,
            ),
        ],
        lldp_neighbors=[
            LldpNeighbor(local_interface="Ethernet1", remote_hostname="sw2", remote_interface="Ethernet1"),
            LldpNeighbor(local_interface="Ethernet2", remote_hostname="sw2", remote_interface="Ethernet2"),
            LldpNeighbor(local_interface="Ethernet3", remote_hostname="pve1", remote_interface="eno1"),
        ],
        mac_table=[MacEntry(mac="00:00:5e:00:53:88", interface="Ethernet4", vlan_id=20)],
    )
    sw2 = DeviceFactSheet(
        id="sw2",
        hostname="sw2",
        management_ip="10.0.10.3",
        driver_used="arista_ssh:json",
        role=DeviceRole.ACCESS_SWITCH,
        interfaces=[
            InterfaceInfo(name="Ethernet1", is_up=True, speed_mbps=25000, lag_member_of="Port-Channel1"),
            InterfaceInfo(name="Ethernet2", is_up=True, speed_mbps=25000, lag_member_of="Port-Channel1"),
        ],
    )
    pve1 = DeviceFactSheet(
        id="pve1",
        hostname="pve1",
        management_ip="10.0.10.21",
        driver_used="proxmox:api_ro",
        role=DeviceRole.HYPERVISOR,
        interfaces=[
            InterfaceInfo(name="eno1", is_up=True, speed_mbps=10000),
            InterfaceInfo(name="vmbr0", is_up=True, media_type="vmbr", media_detail="vmbr0", is_trunk=True),
        ],
    )
    vm1 = DeviceFactSheet(
        id="pve-qemu-101",
        hostname="app-01",
        management_ip="10.0.20.11",
        driver_used="proxmox:api_ro",
        role=DeviceRole.VM,
        parent_device_id="pve1",
        interfaces=[
            InterfaceInfo(name="net0", is_up=True, parent_bridge="vmbr0", access_vlan=20, media_type="vmbr", media_detail="vmbr0")
        ],
    )

    snap = build_topology_snapshot(_site(), [sw1, sw2, pve1, vm1])
    by_type = {l.link_type: l for l in snap.links}
    assert by_type[LinkType.LAG].media_type == "dac"
    assert "25GBASE-CR" in (by_type[LinkType.LAG].media_detail or "")
    assert by_type[LinkType.PHYSICAL].media_type == "fiber"
    assert by_type[LinkType.PHYSICAL].media_detail == "10GBASE-SR"
    assert by_type[LinkType.VIRTUAL].media_type == "vmbr"
    assert by_type[LinkType.VIRTUAL].media_detail == "vmbr0"
    assert by_type[LinkType.CLIENT].media_type == "rj45"
    assert by_type[LinkType.CLIENT].media_detail == "10/100/1000"
