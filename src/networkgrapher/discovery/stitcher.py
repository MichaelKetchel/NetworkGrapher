"""NetworkX topology stitcher: LLDP + MAC inference + LAG collapsing + VLAN & L3 correlation."""

from __future__ import annotations

import ipaddress
import re
from collections import defaultdict
from datetime import datetime, timezone

import networkx as nx

from networkgrapher.discovery.enrichment import (
    is_unicast_client_mac,
    lookup_oui_vendor,
    normalize_mac,
)
from networkgrapher.discovery.media import resolve_link_media
from networkgrapher.models.site import SiteConfig
from networkgrapher.models.topology import (
    DeviceFactSheet,
    DeviceRole,
    DeviceStatus,
    HaGroupInfo,
    InterfaceInfo,
    LinkType,
    NodePosition,
    SubnetInfo,
    TopologyLink,
    TopologySnapshot,
    VlanSummary,
    WirelessClientInfo,
)


def _norm_host(name: str) -> str:
    """Normalize hostnames for matching (strip FQDN domain suffix, lowercase)."""
    return name.strip().lower().split(".")[0]


def _norm_if(name: str) -> str:
    """Normalize common interface abbreviations and strip vendor quotes for matching."""
    cleaned = name.strip().strip("\"'").strip().lower()
    cleaned = re.sub(r"^ethernet\s*", "eth", cleaned)
    cleaned = re.sub(r"^et(?=\d)", "eth", cleaned)
    cleaned = re.sub(r"^ten[- ]?gigabit[- ]?ethernet\s*", "te", cleaned)
    cleaned = re.sub(r"^two[- ]?gigabit[- ]?ethernet\s*", "tw", cleaned)
    cleaned = re.sub(r"^gigabit[- ]?ethernet\s*", "gi", cleaned)
    cleaned = re.sub(r"^fast[- ]?ethernet\s*", "fa", cleaned)
    return cleaned


def _is_virtual_interface(name: str) -> bool:
    """Return True for L3 virtual or CPU pseudo-interfaces that are not physical cables."""
    lower = name.strip().lower()
    return (
        lower.startswith(("vlan", "loopback", "lo", "null", "tunnel", "vxlan", "cpu"))
        or lower in ("self", "router", "drop", "switch", "sup-eth1")
    )


def _iface_vlans(iface: InterfaceInfo | None) -> set[int]:
    if iface is None:
        return set()
    vlans = set(iface.tagged_vlans)
    if iface.access_vlan is not None:
        vlans.add(iface.access_vlan)
    return vlans


def _find_interface(device: DeviceFactSheet, iface_name: str) -> InterfaceInfo | None:
    if not iface_name:
        return None
    target_norm = _norm_if(iface_name)
    for iface in device.interfaces:
        if iface.name == iface_name or _norm_if(iface.name) == target_norm:
            return iface
    return None


def _resolve_uplink_interface(device: DeviceFactSheet, iface_name: str) -> str:
    """Resolve a Proxmox bridge (e.g., vmbr0) to its single physical/bond uplink if unambiguous."""
    cur = iface_name
    visited: set[str] = set()
    while cur and cur not in visited:
        visited.add(cur)
        iface_obj = _find_interface(device, cur)
        if iface_obj is None or not iface_obj.bridge_ports:
            return cur
        # Stop at a bond so bond0 stays the uplink rather than picking an arbitrary slave
        if "bond" in iface_obj.description.lower() or cur.lower().startswith("bond"):
            return cur
        if len(iface_obj.bridge_ports) == 1:
            cur = iface_obj.bridge_ports[0].split(".", 1)[0]
        else:
            return cur
    return cur


def build_topology_snapshot(
    site: SiteConfig,
    collected_devices: list[DeviceFactSheet],
    saved_positions: dict[str, NodePosition] | None = None,
    ptr_hostnames: dict[str, str] | None = None,
) -> TopologySnapshot:
    """Correlate raw device facts into a unified L1/L2/VLAN/L3 TopologySnapshot."""
    # Separate primary devices from discovered virtualization guests so we can deduplicate
    # any guest (e.g., virtualized firewall/router) that is already an inventoried device.
    primary_devices = [
        d for d in collected_devices if d.role not in (DeviceRole.VM, DeviceRole.CONTAINER)
    ]
    guest_devices = [
        d for d in collected_devices if d.role in (DeviceRole.VM, DeviceRole.CONTAINER)
    ]

    primary_by_mac: dict[str, DeviceFactSheet] = {}
    primary_by_ip: dict[str, DeviceFactSheet] = {}
    for d in primary_devices:
        if d.management_ip and d.management_ip != "unknown":
            primary_by_ip[d.management_ip.strip()] = d
        for iface in d.interfaces:
            if iface.mac_address:
                primary_by_mac[iface.mac_address.lower()] = d
            for cidr in iface.ip_addresses:
                ip_only = cidr.split("/", 1)[0]
                if ip_only:
                    primary_by_ip[ip_only] = d

    # Track virtual bridge attachments for deduplicated managed devices (e.g., virtualized OPNsense)
    hosted_managed_links: list[tuple[str, str, str, str, InterfaceInfo]] = []
    deduped_devices: list[DeviceFactSheet] = list(primary_devices)

    for guest in guest_devices:
        matched_primary: DeviceFactSheet | None = None
        for iface in guest.interfaces:
            if iface.mac_address and iface.mac_address.lower() in primary_by_mac:
                matched_primary = primary_by_mac[iface.mac_address.lower()]
                break
        if matched_primary is None and guest.management_ip and guest.management_ip != "unknown":
            matched_primary = primary_by_ip.get(guest.management_ip.strip())

        if matched_primary is not None:
            # Attach virtualization metadata to the inventoried device without duplicating the node
            if guest.parent_device_id and not matched_primary.parent_device_id:
                matched_primary.parent_device_id = guest.parent_device_id
                matched_primary.vmid = guest.vmid
                matched_primary.guest_type = guest.guest_type
            if guest.parent_device_id:
                for g_if in guest.interfaces:
                    if not g_if.parent_bridge:
                        continue
                    # Match guest vNIC back to the managed device's interface name by MAC if possible
                    target_if_name = g_if.name
                    if g_if.mac_address:
                        for m_if in matched_primary.interfaces:
                            if m_if.mac_address and m_if.mac_address.lower() == g_if.mac_address.lower():
                                target_if_name = m_if.name
                                break
                    hosted_managed_links.append(
                        (guest.parent_device_id, g_if.parent_bridge, matched_primary.id, target_if_name, g_if)
                    )
            continue

        deduped_devices.append(guest)

    collected_devices = deduped_devices
    devices_by_id: dict[str, DeviceFactSheet] = {d.id: d for d in collected_devices}
    # Apply manual ha_group overrides from site YAML if driver didn't detect one
    for target in site.devices:
        if target.ha_group and target.id in devices_by_id and not devices_by_id[target.id].ha_group_id:
            devices_by_id[target.id].ha_group_id = target.ha_group
            devices_by_id[target.id].ha_state = devices_by_id[target.id].ha_state or "configured"

    defined_vlans_by_dev: dict[str, set[int]] = {}
    for d in collected_devices:
        dev_vlans = {v.vlan_id for v in d.vlans}
        for iface in d.interfaces:
            dev_vlans |= _iface_vlans(iface)
        defined_vlans_by_dev[d.id] = dev_vlans

    host_lookup: dict[str, str] = {}
    # Only map non-virtual (physical/port-channel) interface MACs for MAC link inference
    mac_to_device_iface: dict[str, tuple[str, str]] = {}
    # Map every device's L3 IP addresses -> (device_id, parent_physical_interface_name)
    ip_to_device_iface: dict[str, tuple[str, str]] = {}

    def _parent_phys_iface(dev: DeviceFactSheet, iface_name: str) -> str:
        # Convert subinterfaces like "X20:V516" or "igb0.20" to their parent physical port
        if ":V" in iface_name:
            base = iface_name.split(":V", 1)[0]
        elif "." in iface_name and not _is_virtual_interface(iface_name):
            base = iface_name.split(".", 1)[0]
        else:
            base = iface_name
        if dev.role == DeviceRole.HYPERVISOR:
            return _resolve_uplink_interface(dev, base)
        return base

    # Register primary devices first so their MACs/IPs take precedence over guest MAC forwarding
    for dev in primary_devices:
        host_lookup[_norm_host(dev.hostname)] = dev.id
        host_lookup[_norm_host(dev.id)] = dev.id
        for iface in dev.interfaces:
            if iface.mac_address and not _is_virtual_interface(iface.name):
                mac_to_device_iface[iface.mac_address.lower()] = (
                    dev.id,
                    _parent_phys_iface(dev, iface.name),
                )
            for cidr in iface.ip_addresses:
                ip_only = cidr.split("/", 1)[0]
                parent_if = _parent_phys_iface(dev, iface.name)
                if ip_only and not _is_virtual_interface(parent_if):
                    ip_to_device_iface[ip_only] = (dev.id, parent_if)

    # Register guest MACs against their hosting hypervisor's uplink so switch FDB tables
    # infer physical switch <-> hypervisor uplinks (never bypassing the hypervisor to the VM).
    for dev in collected_devices:
        if dev.role not in (DeviceRole.VM, DeviceRole.CONTAINER):
            continue
        host_lookup[_norm_host(dev.hostname)] = dev.id
        host_lookup[_norm_host(dev.id)] = dev.id
        parent_dev = devices_by_id.get(dev.parent_device_id) if dev.parent_device_id else None
        if parent_dev is None:
            continue
        for iface in dev.interfaces:
            if not iface.mac_address:
                continue
            mac_lower = iface.mac_address.lower()
            if mac_lower in mac_to_device_iface:
                continue
            uplink_if = (
                _resolve_uplink_interface(parent_dev, iface.parent_bridge)
                if iface.parent_bridge
                else "vmbr0"
            )
            mac_to_device_iface[mac_lower] = (parent_dev.id, uplink_if)

    # Cross-correlate ARP tables across all devices to learn MACs of non-LLDP firewalls/routers
    # (e.g., if a switch ARP entry resolves firewall IP 10.0.10.1 -> 00:00:5e:00:53:01)
    for dev in collected_devices:
        for arp in dev.arp_table:
            target_hit = ip_to_device_iface.get(arp.ip)
            if target_hit and arp.mac:
                mac_lower = arp.mac.lower()
                if mac_lower not in mac_to_device_iface:
                    mac_to_device_iface[mac_lower] = target_hit

    graph = nx.MultiGraph()
    for dev in collected_devices:
        graph.add_node(dev.id)

    # Track physical edges before LAG collapsing
    raw_edges: dict[tuple[str, str, str, str], dict] = {}
    # Track which (device_id, norm_interface) ports already have LLDP adjacencies
    lldp_ports: set[tuple[str, str]] = set()
    warnings: list[str] = []

    def _add_raw_edge(
        a_id: str,
        a_if: str,
        b_id: str,
        b_if: str,
        discovery_source: str,
        link_type: LinkType = LinkType.PHYSICAL,
    ) -> None:
        if a_id == b_id:
            return
        a_if_clean = a_if.strip().strip("\"'")
        b_if_clean = b_if.strip().strip("\"'")

        # Canonical endpoint ordering so A->B and B->A deduplicate cleanly
        left = (a_id, _norm_if(a_if_clean))
        right = (b_id, _norm_if(b_if_clean))
        if left <= right:
            key = (a_id, _norm_if(a_if_clean), b_id, _norm_if(b_if_clean))
            src_id, src_if, dst_id, dst_if = a_id, a_if_clean, b_id, b_if_clean
        else:
            key = (b_id, _norm_if(b_if_clean), a_id, _norm_if(a_if_clean))
            src_id, src_if, dst_id, dst_if = b_id, b_if_clean, a_id, a_if_clean

        if key in raw_edges:
            return

        src_dev = devices_by_id.get(src_id)
        dst_dev = devices_by_id.get(dst_id)
        src_obj = _find_interface(src_dev, src_if) if src_dev else None
        dst_obj = _find_interface(dst_dev, dst_if) if dst_dev else None

        src_vlans = _iface_vlans(src_obj)
        dst_vlans = _iface_vlans(dst_obj)
        source_only: list[int] = []
        target_only: list[int] = []
        pruned: set[int] = set()

        if link_type == LinkType.VIRTUAL:
            # Virtual bridge -> guest vNIC links carry only the guest's assigned VLAN(s);
            # a subset of the bridge's allowed VLANs is normal, not a trunk mismatch.
            guest_vlans = dst_vlans if (dst_dev and dst_dev.parent_device_id == src_id) else src_vlans
            common_vlans = sorted(guest_vlans or (src_vlans | dst_vlans))
            mismatch = []
        elif src_vlans and dst_vlans:
            common_vlans = sorted(src_vlans | dst_vlans)
            src_only_raw = src_vlans - dst_vlans
            dst_only_raw = dst_vlans - src_vlans
            src_all = bool(src_obj and src_obj.trunk_allows_all)
            dst_all = bool(dst_obj and dst_obj.trunk_allows_all)
            src_defined = defined_vlans_by_dev.get(src_id, set())
            dst_defined = defined_vlans_by_dev.get(dst_id, set())

            src_is_l3_untagged = bool(
                src_dev
                and src_dev.role in (DeviceRole.FIREWALL, DeviceRole.ROUTER, DeviceRole.HYPERVISOR)
                and src_obj
                and src_obj.access_vlan is None
                and bool(src_obj.ip_addresses)
            )
            dst_is_l3_untagged = bool(
                dst_dev
                and dst_dev.role in (DeviceRole.FIREWALL, DeviceRole.ROUTER, DeviceRole.HYPERVISOR)
                and dst_obj
                and dst_obj.access_vlan is None
                and bool(dst_obj.ip_addresses)
            )
            src_is_edge_host = bool(src_dev and src_dev.role in (DeviceRole.HYPERVISOR, DeviceRole.AP))
            dst_is_edge_host = bool(dst_dev and dst_dev.role in (DeviceRole.HYPERVISOR, DeviceRole.AP))

            for vid in sorted(src_only_raw):
                # Untagged native VLAN 1 on a switch trunk connecting to a router/firewall/hypervisor
                # parent interface with an untagged L3 IP (no explicit PVID) is normal, not a mismatch.
                if vid == 1 and src_obj and src_obj.access_vlan == 1 and dst_is_l3_untagged:
                    continue
                # If source allows ALL VLANs and destination doesn't even define this VLAN,
                # or if source is a switch offering extra VLANs to a hypervisor/AP that currently has
                # no guests/SSIDs tagged with them, treat as normal pruning rather than an error.
                if (src_all and vid not in dst_defined) or (dst_is_edge_host and not src_is_edge_host):
                    pruned.add(vid)
                else:
                    source_only.append(vid)

            for vid in sorted(dst_only_raw):
                if vid == 1 and dst_obj and dst_obj.access_vlan == 1 and src_is_l3_untagged:
                    continue
                if (dst_all and vid not in src_defined) or (src_is_edge_host and not dst_is_edge_host):
                    pruned.add(vid)
                else:
                    target_only.append(vid)

            mismatch = sorted(set(source_only) | set(target_only))
        else:
            common_vlans = sorted(src_vlans | dst_vlans)
            mismatch = []

        speed = (src_obj.speed_mbps if src_obj else None) or (dst_obj.speed_mbps if dst_obj else None)
        is_trunk = bool((src_obj and src_obj.is_trunk) or (dst_obj and dst_obj.is_trunk) or len(common_vlans) > 1)
        is_up = (src_obj.is_up if src_obj else True) and (dst_obj.is_up if dst_obj else True)
        src_lag = src_obj.lag_member_of if src_obj else None
        dst_lag = dst_obj.lag_member_of if dst_obj else None

        raw_edges[key] = {
            "source_id": src_id,
            "source_interface": src_obj.name if src_obj else src_if,
            "target_id": dst_id,
            "target_interface": dst_obj.name if dst_obj else dst_if,
            "link_type": link_type,
            "speed_mbps": speed,
            "vlans": common_vlans,
            "vlan_mismatch": mismatch,
            "source_only_vlans": source_only,
            "target_only_vlans": target_only,
            "pruned_vlans": sorted(pruned),
            "is_trunk": is_trunk,
            "is_up": is_up,
            "discovery_source": discovery_source,
            "src_lag": src_lag,
            "dst_lag": dst_lag,
            "src_obj": src_obj,
            "dst_obj": dst_obj,
        }

    # 1. Stitch LLDP neighbors (creating discovered_neighbor stubs for uninventoried devices)
    for dev in collected_devices:
        for nbr in dev.lldp_neighbors:
            local_if_clean = nbr.local_interface.strip().strip("\"'")
            lldp_ports.add((dev.id, _norm_if(local_if_clean)))
            local_obj = _find_interface(dev, local_if_clean)
            if local_obj and local_obj.lag_member_of:
                lldp_ports.add((dev.id, _norm_if(local_obj.lag_member_of)))

            remote_norm = _norm_host(nbr.remote_hostname)
            remote_id = host_lookup.get(remote_norm)
            if remote_id is None and nbr.remote_chassis_id:
                hit = mac_to_device_iface.get(nbr.remote_chassis_id.lower())
                if hit:
                    remote_id = hit[0]

            if remote_id is None:
                stub_id = f"discovered-{remote_norm}"
                if stub_id not in devices_by_id:
                    stub = DeviceFactSheet(
                        id=stub_id,
                        hostname=nbr.remote_hostname,
                        management_ip=nbr.remote_management_ip or "unknown",
                        driver_used="lldp_stub",
                        role=DeviceRole.UNKNOWN,
                        status=DeviceStatus.DISCOVERED_NEIGHBOR,
                        vendor="Discovered via LLDP",
                        model="Not in site inventory",
                        capabilities=[],
                    )
                    devices_by_id[stub_id] = stub
                    host_lookup[remote_norm] = stub_id
                    graph.add_node(stub_id)
                remote_id = stub_id

            _add_raw_edge(
                dev.id,
                local_if_clean,
                remote_id,
                nbr.remote_interface or "unknown",
                discovery_source="lldp",
            )

    # 2. Transit-safe MAC-table link inference (only for non-LLDP direct neighbors like firewalls)
    #    - Never infer on a local port that ALREADY has an LLDP neighbor
    #    - Never infer from virtual SVI/Loopback interfaces
    #    - If a single remote (device, interface) MAC is seen on multiple non-LLDP ports across the
    #      fabric, pick the directly attached port (the one with the fewest total learned MACs)
    connected_pairs = {(e["source_id"], e["target_id"]) for e in raw_edges.values()}
    # (remote_id, remote_if) -> list of (total_macs_on_local_port, dev_id, local_if)
    mac_candidates: dict[tuple[str, str], list[tuple[int, str, str]]] = defaultdict(list)

    for dev in collected_devices:
        port_mac_counts: dict[str, set[str]] = defaultdict(set)
        port_remote_hits: dict[str, dict[str, str]] = defaultdict(dict)
        for mac_entry in dev.mac_table:
            if _is_virtual_interface(mac_entry.interface):
                continue
            port_mac_counts[mac_entry.interface].add(mac_entry.mac.lower())
            if (dev.id, _norm_if(mac_entry.interface)) in lldp_ports:
                continue
            hit = mac_to_device_iface.get(mac_entry.mac.lower())
            if not hit:
                continue
            remote_id, remote_if = hit
            if remote_id == dev.id:
                continue
            port_remote_hits[mac_entry.interface][remote_id] = remote_if

        for local_if, remotes in port_remote_hits.items():
            # If a hypervisor and one or more hosted managed devices (e.g., virtualized firewall)
            # share the same physical switch port, collapse the hosted children onto their hypervisor.
            if len(remotes) > 1:
                reduced = dict(remotes)
                for rid in list(reduced.keys()):
                    rdev = devices_by_id.get(rid)
                    if rdev and rdev.parent_device_id and rdev.parent_device_id in reduced:
                        reduced.pop(rid, None)
                remotes = reduced
            # If multiple independent managed devices are seen on the same port, it's a transit uplink
            if len(remotes) != 1:
                continue
            remote_id, remote_if = next(iter(remotes.items()))
            mac_candidates[(remote_id, remote_if)].append(
                (len(port_mac_counts[local_if]), dev.id, local_if)
            )

    for (remote_id, remote_if), candidates in mac_candidates.items():
        # Directly attached port has the fewest total MACs learned behind it
        candidates.sort(key=lambda item: item[0])
        _, best_dev_id, best_local_if = candidates[0]
        pair = (min(best_dev_id, remote_id), max(best_dev_id, remote_id))
        if pair in connected_pairs:
            continue
        _add_raw_edge(
            best_dev_id,
            best_local_if,
            remote_id,
            remote_if,
            discovery_source="mac_table",
            link_type=LinkType.INFERRED_MAC,
        )
        connected_pairs.add(pair)

    # 2b. Stitch virtual links between Proxmox hypervisor bridges and their VMs / LXCs
    for dev in collected_devices:
        if not dev.parent_device_id or dev.parent_device_id not in devices_by_id:
            continue
        if dev.role not in (DeviceRole.VM, DeviceRole.CONTAINER):
            continue
        emitted_guest_link = False
        for iface in dev.interfaces:
            if not iface.parent_bridge:
                continue
            _add_raw_edge(
                dev.parent_device_id,
                iface.parent_bridge,
                dev.id,
                iface.name,
                discovery_source="proxmox",
                link_type=LinkType.VIRTUAL,
            )
            emitted_guest_link = True
        if not emitted_guest_link:
            _add_raw_edge(
                dev.parent_device_id,
                "virtual",
                dev.id,
                "nic0",
                discovery_source="proxmox",
                link_type=LinkType.VIRTUAL,
            )

    for parent_id, bridge_name, managed_id, managed_if, _g_if in hosted_managed_links:
        if parent_id in devices_by_id and managed_id in devices_by_id:
            _add_raw_edge(
                parent_id,
                bridge_name,
                managed_id,
                managed_if,
                discovery_source="proxmox",
                link_type=LinkType.VIRTUAL,
            )

    # 3. Collapse LAG members between the same pair of devices into clean LAG edges
    lag_buckets: dict[tuple[str, str, str | None, str | None], list[dict]] = defaultdict(list)
    final_links: list[TopologyLink] = []

    for edge in raw_edges.values():
        if edge["src_lag"] or edge["dst_lag"]:
            pair_key = (edge["source_id"], edge["target_id"], edge["src_lag"], edge["dst_lag"])
            lag_buckets[pair_key].append(edge)
        else:
            media_type, media_detail = resolve_link_media(
                link_type=edge["link_type"],
                src_iface=edge.get("src_obj"),
                dst_iface=edge.get("dst_obj"),
                source_interface_name=edge["source_interface"],
                target_interface_name=edge["target_interface"],
            )
            link_id = f"{edge['source_id']}:{edge['source_interface']}--{edge['target_id']}:{edge['target_interface']}"
            final_links.append(
                TopologyLink(
                    id=link_id,
                    source_id=edge["source_id"],
                    source_interface=edge["source_interface"],
                    target_id=edge["target_id"],
                    target_interface=edge["target_interface"],
                    link_type=edge["link_type"],
                    speed_mbps=edge["speed_mbps"],
                    media_type=media_type,
                    media_detail=media_detail,
                    member_links=1,
                    vlans=edge["vlans"],
                    vlan_mismatch=edge["vlan_mismatch"],
                    source_only_vlans=edge["source_only_vlans"],
                    target_only_vlans=edge["target_only_vlans"],
                    pruned_vlans=edge["pruned_vlans"],
                    is_trunk=edge["is_trunk"],
                    is_up=edge["is_up"],
                    discovery_source=edge["discovery_source"],
                )
            )

    for (src_id, dst_id, src_lag, dst_lag), members in lag_buckets.items():
        first = members[0]
        total_speed = sum(m["speed_mbps"] or 0 for m in members) or None
        all_vlans = sorted({v for m in members for v in m["vlans"]})
        all_source_only = sorted({v for m in members for v in m["source_only_vlans"]})
        all_target_only = sorted({v for m in members for v in m["target_only_vlans"]})
        all_pruned = sorted({v for m in members for v in m["pruned_vlans"]})
        all_mismatch = sorted(set(all_source_only) | set(all_target_only))
        src_ports = ", ".join(m["source_interface"] for m in members)
        dst_ports = ", ".join(m["target_interface"] for m in members)
        src_label = f"{src_lag} ({src_ports})" if src_lag else src_ports
        dst_label = f"{dst_lag} ({dst_ports})" if dst_lag else dst_ports
        lag_id_part = src_lag or dst_lag or "lag"
        media_type, media_detail = resolve_link_media(
            link_type=LinkType.LAG,
            src_member_ifaces=[m["src_obj"] for m in members if m.get("src_obj")],
            dst_member_ifaces=[m["dst_obj"] for m in members if m.get("dst_obj")],
            source_interface_name=src_label,
            target_interface_name=dst_label,
        )
        final_links.append(
            TopologyLink(
                id=f"{src_id}:{lag_id_part}--{dst_id}:{dst_lag or dst_ports}",
                source_id=src_id,
                source_interface=src_label,
                target_id=dst_id,
                target_interface=dst_label,
                link_type=LinkType.LAG,
                speed_mbps=total_speed,
                media_type=media_type,
                media_detail=media_detail,
                member_links=len(members),
                vlans=all_vlans,
                vlan_mismatch=all_mismatch,
                source_only_vlans=all_source_only,
                target_only_vlans=all_target_only,
                pruned_vlans=all_pruned,
                is_trunk=any(m["is_trunk"] for m in members),
                is_up=any(m["is_up"] for m in members),
                discovery_source=first["discovery_source"],
            )
        )

    for link in final_links:
        graph.add_edge(link.source_id, link.target_id, key=link.id)
        if link.vlan_mismatch:
            src_name = devices_by_id[link.source_id].hostname if link.source_id in devices_by_id else link.source_id
            dst_name = devices_by_id[link.target_id].hostname if link.target_id in devices_by_id else link.target_id
            parts: list[str] = []
            if link.source_only_vlans:
                parts.append(f"only on {src_name}: {link.source_only_vlans}")
            if link.target_only_vlans:
                parts.append(f"only on {dst_name}: {link.target_only_vlans}")
            detail = "; ".join(parts) if parts else f"VLANs {link.vlan_mismatch}"
            warnings.append(
                f"VLAN mismatch on {src_name} ({link.source_interface}) <-> "
                f"{dst_name} ({link.target_interface}) — {detail}"
            )

    # 3a. Discover End-Device / Client Layer by correlating switch FDB MAC tables
    #     with router/L3-switch ARP tables, optional DHCP leases, optional PTR DNS, and OUI vendors.
    #     Works equally well on DHCP networks and static-IP-only networks (ARP + FDB + OUI/PTR).
    known_device_macs: set[str] = set()
    known_device_ips: set[str] = set()
    for dev in devices_by_id.values():
        if dev.management_ip and dev.management_ip != "unknown":
            known_device_ips.add(dev.management_ip.strip())
        if dev.ha_system_id:
            norm_ha = normalize_mac(dev.ha_system_id)
            if norm_ha:
                known_device_macs.add(norm_ha)
        if dev.status == DeviceStatus.DISCOVERED_NEIGHBOR:
            norm_stub = normalize_mac(dev.hostname)
            if norm_stub:
                known_device_macs.add(norm_stub)
        for iface in dev.interfaces:
            norm_m = normalize_mac(iface.mac_address)
            if norm_m:
                known_device_macs.add(norm_m)
            for cidr in iface.ip_addresses:
                ip_only = cidr.split("/", 1)[0].strip()
                if ip_only:
                    known_device_ips.add(ip_only)
        for nbr in dev.lldp_neighbors:
            norm_ch = normalize_mac(nbr.remote_chassis_id)
            if norm_ch:
                known_device_macs.add(norm_ch)

    for mac_key in mac_to_device_iface:
        norm_m = normalize_mac(mac_key)
        if norm_m:
            known_device_macs.add(norm_m)

    # Index ARP & optional DHCP metadata across all inventoried devices
    mac_ips: dict[str, list[str]] = defaultdict(list)
    mac_dhcp_host: dict[str, str] = {}
    mac_arp_host: dict[str, str] = {}
    mac_arp_vendor: dict[str, str] = {}
    mac_has_arp: set[str] = set()
    mac_has_dhcp: set[str] = set()

    def _record_ip(mac_norm: str, ip_raw: str) -> None:
        ip_clean = ip_raw.strip()
        if not ip_clean:
            return
        if ip_clean not in mac_ips[mac_norm]:
            mac_ips[mac_norm].append(ip_clean)
        if ip_clean in known_device_ips:
            known_device_macs.add(mac_norm)

    for dev in collected_devices:
        for lease in dev.dhcp_leases:
            norm_m = normalize_mac(lease.mac)
            if not norm_m:
                continue
            mac_has_dhcp.add(norm_m)
            _record_ip(norm_m, lease.ip)
            host_clean = lease.hostname.strip().rstrip(".")
            if host_clean and norm_m not in mac_dhcp_host:
                mac_dhcp_host[norm_m] = host_clean
        for arp in dev.arp_table:
            norm_m = normalize_mac(arp.mac)
            if not norm_m:
                continue
            mac_has_arp.add(norm_m)
            _record_ip(norm_m, arp.ip)
            if arp.hostname and arp.hostname.strip() and norm_m not in mac_arp_host:
                mac_arp_host[norm_m] = arp.hostname.strip().rstrip(".")
            if arp.vendor and arp.vendor.strip() and norm_m not in mac_arp_vendor:
                mac_arp_vendor[norm_m] = arp.vendor.strip()

    # Mark all inter-device infrastructure ports (LLDP / MAC-inferred / LAG / HA peer-link)
    # so client MACs seen transiting inter-switch or hypervisor uplinks never attach to transit ports.
    infra_ports: set[tuple[str, str]] = set()
    for edge in raw_edges.values():
        if edge["link_type"] == LinkType.VIRTUAL:
            continue
        src_dev = devices_by_id.get(edge["source_id"])
        dst_dev = devices_by_id.get(edge["target_id"])
        if not src_dev or not dst_dev:
            continue
        if (
            src_dev.status == DeviceStatus.DISCOVERED_NEIGHBOR
            or dst_dev.status == DeviceStatus.DISCOVERED_NEIGHBOR
        ):
            continue
        infra_ports.add((src_dev.id, _norm_if(edge["source_interface"])))
        infra_ports.add((dst_dev.id, _norm_if(edge["target_interface"])))
        if edge["src_lag"]:
            infra_ports.add((src_dev.id, _norm_if(edge["src_lag"])))
        if edge["dst_lag"]:
            infra_ports.add((dst_dev.id, _norm_if(edge["dst_lag"])))

    for dev in collected_devices:
        if dev.ha_peer_link:
            peer_norm = _norm_if(dev.ha_peer_link)
            infra_ports.add((dev.id, peer_norm))
            for iface in dev.interfaces:
                if iface.lag_member_of and _norm_if(iface.lag_member_of) == peer_norm:
                    infra_ports.add((dev.id, _norm_if(iface.name)))

    # Collect per-port MAC counts and candidate non-infra client observations
    fdb_port_macs: dict[tuple[str, str], set[str]] = defaultdict(set)
    # client_mac -> {(dev_id, norm_port): {"raw_iface": str, "vlans": set[int]}}
    client_obs: dict[str, dict[tuple[str, str], dict]] = defaultdict(dict)

    for dev in collected_devices:
        if dev.role in (DeviceRole.VM, DeviceRole.CONTAINER, DeviceRole.CLIENT):
            continue
        if dev.status == DeviceStatus.DISCOVERED_NEIGHBOR or not dev.mac_table:
            continue
        for mac_entry in dev.mac_table:
            if _is_virtual_interface(mac_entry.interface):
                continue
            norm_m = normalize_mac(mac_entry.mac)
            if not norm_m:
                continue
            norm_port = _norm_if(mac_entry.interface)
            fdb_port_macs[(dev.id, norm_port)].add(norm_m)

        for mac_entry in dev.mac_table:
            if _is_virtual_interface(mac_entry.interface):
                continue
            norm_m = normalize_mac(mac_entry.mac)
            if not norm_m or not is_unicast_client_mac(norm_m) or norm_m in known_device_macs:
                continue
            norm_port = _norm_if(mac_entry.interface)
            if (dev.id, norm_port) in infra_ports:
                continue
            iface_obj = _find_interface(dev, mac_entry.interface)
            if iface_obj and iface_obj.lag_member_of:
                if (dev.id, _norm_if(iface_obj.lag_member_of)) in infra_ports:
                    continue
            slot = client_obs[norm_m].get((dev.id, norm_port))
            if slot is None:
                slot = {
                    "raw_iface": iface_obj.name if iface_obj else mac_entry.interface.strip(),
                    "vlans": set(),
                }
                client_obs[norm_m][(dev.id, norm_port)] = slot
            if mac_entry.vlan_id is not None:
                slot["vlans"].add(mac_entry.vlan_id)
            elif iface_obj and iface_obj.access_vlan is not None:
                slot["vlans"].add(iface_obj.access_vlan)

    _client_parent_role_order = {
        DeviceRole.AP: 0,
        DeviceRole.ACCESS_SWITCH: 1,
        DeviceRole.UNKNOWN: 2,
        DeviceRole.CORE_SWITCH: 3,
        DeviceRole.HYPERVISOR: 4,
        DeviceRole.ROUTER: 5,
        DeviceRole.FIREWALL: 6,
    }
    ptr_map = ptr_hostnames or {}

    def _pick_primary_ip(ips: list[str]) -> str:
        ipv4_global: list[str] = []
        ipv6_global: list[str] = []
        fallback: list[str] = []
        for ip_s in ips:
            try:
                addr = ipaddress.ip_address(ip_s)
            except ValueError:
                continue
            if addr.is_link_local or addr.is_loopback:
                fallback.append(ip_s)
            elif addr.version == 4:
                ipv4_global.append(ip_s)
            else:
                ipv6_global.append(ip_s)
        if ipv4_global:
            return ipv4_global[0]
        if ipv6_global:
            return ipv6_global[0]
        return fallback[0] if fallback else "unknown"

    site_has_dhcp_leases = bool(mac_has_dhcp)

    # Index authoritative wireless client associations reported by managed APs.
    # If a roaming client briefly appears on two APs, pick the AP with the smallest inactive_ms.
    wireless_by_mac: dict[str, tuple[str, WirelessClientInfo]] = {}
    for dev in collected_devices:
        if dev.status == DeviceStatus.DISCOVERED_NEIGHBOR or not dev.wireless_clients:
            continue
        for wc in dev.wireless_clients:
            norm_m = normalize_mac(wc.mac)
            if not norm_m or not is_unicast_client_mac(norm_m) or norm_m in known_device_macs:
                continue
            existing = wireless_by_mac.get(norm_m)
            if existing is None:
                wireless_by_mac[norm_m] = (dev.id, wc)
            else:
                _, prev_wc = existing
                cur_inact = wc.inactive_ms if wc.inactive_ms is not None else 10**9
                prev_inact = prev_wc.inactive_ms if prev_wc.inactive_ms is not None else 10**9
                cur_sig = wc.signal_dbm if wc.signal_dbm is not None else -999
                prev_sig = prev_wc.signal_dbm if prev_wc.signal_dbm is not None else -999
                if (cur_inact, -cur_sig) < (prev_inact, -prev_sig):
                    wireless_by_mac[norm_m] = (dev.id, wc)

    all_client_macs = sorted(set(client_obs.keys()) | set(wireless_by_mac.keys()))

    for norm_m in all_client_macs:
        wireless_hit = wireless_by_mac.get(norm_m)
        if wireless_hit is not None:
            parent_id, wc = wireless_hit
            parent_dev = devices_by_id[parent_id]
            parent_if = _find_interface(parent_dev, wc.interface) if wc.interface else None
            parent_port_name = wc.ssid or wc.interface or "wifi"
            link_source_if = (
                f"{wc.ssid} ({wc.band})"
                if (wc.ssid and wc.band)
                else parent_port_name
            )
            observed_vlans: set[int] = set()
            if wc.vlan_id is not None:
                observed_vlans.add(wc.vlan_id)
            else:
                for (dev_id, _), meta in client_obs.get(norm_m, {}).items():
                    if dev_id == parent_id:
                        observed_vlans |= meta["vlans"]
            link_speed = (
                int(round(wc.tx_bitrate_mbps or wc.rx_bitrate_mbps))
                if (wc.tx_bitrate_mbps or wc.rx_bitrate_mbps)
                else (parent_if.speed_mbps if parent_if else None)
            )
            discovery_src = "openwrt_wifi"
        else:
            wc = None
            obs_by_port = client_obs[norm_m]
            ranked_ports: list[tuple[int, int, int, str, str, str, set[int]]] = []
            for (dev_id, norm_port), meta in obs_by_port.items():
                parent_dev = devices_by_id[dev_id]
                parent_if = _find_interface(parent_dev, meta["raw_iface"])
                is_trunk = 1 if (parent_if and parent_if.is_trunk) else 0
                total_macs = len(fdb_port_macs.get((dev_id, norm_port), set()))
                role_rank = _client_parent_role_order.get(parent_dev.role, 3)
                ranked_ports.append(
                    (total_macs, is_trunk, role_rank, dev_id, norm_port, meta["raw_iface"], meta["vlans"])
                )

            ranked_ports.sort(key=lambda item: (item[0], item[1], item[2], item[3], item[4]))
            _, _, _, parent_id, _, parent_port_name, observed_vlans = ranked_ports[0]
            parent_dev = devices_by_id[parent_id]
            parent_if = _find_interface(parent_dev, parent_port_name)
            link_source_if = parent_port_name
            link_speed = parent_if.speed_mbps if parent_if else None
            discovery_src = "fdb_client"

        ips = mac_ips.get(norm_m, [])
        primary_ip = _pick_primary_ip(ips)
        oui_vendor = lookup_oui_vendor(norm_m)
        arp_vendor = mac_arp_vendor.get(norm_m)
        if oui_vendor and oui_vendor != "Private MAC":
            vendor = oui_vendor
        elif arp_vendor:
            vendor = arp_vendor
        elif oui_vendor:
            vendor = oui_vendor
        else:
            vendor = "Unknown Vendor"

        ptr_name = ptr_map.get(primary_ip) if primary_ip != "unknown" else None
        dhcp_name = mac_dhcp_host.get(norm_m)
        arp_name = mac_arp_host.get(norm_m)

        if dhcp_name:
            display_name = dhcp_name
        elif arp_name:
            display_name = arp_name
        elif ptr_name:
            display_name = ptr_name
        elif primary_ip != "unknown":
            display_name = primary_ip
        elif vendor not in ("Unknown Vendor", "Private MAC"):
            short_v = vendor.split()[0]
            display_name = f"{short_v}-{norm_m[-8:].replace(':', '')}"
        else:
            display_name = f"client-{norm_m[-8:].replace(':', '')}"

        caps = ["wifi"] if wc is not None else ["fdb"]
        if wc is not None and wc.is_mlo:
            caps.append("mlo")
        if norm_m in mac_has_arp:
            caps.append("arp")
        if norm_m in mac_has_dhcp:
            caps.append("dhcp")
        elif norm_m in mac_has_arp and site_has_dhcp_leases:
            caps.append("static_ip")
        if ptr_name:
            caps.append("ptr")

        sorted_vlans = sorted(observed_vlans)
        wireless_detail = (
            " · ".join([b for b in (wc.wifi_standard, wc.band) if b]) or "Wi-Fi"
            if wc is not None
            else None
        )
        client_media_type, client_media_detail = resolve_link_media(
            link_type=LinkType.CLIENT,
            src_iface=parent_if,
            source_interface_name=parent_port_name,
            wireless_detail=wireless_detail,
        )
        client_id = f"client-{norm_m.replace(':', '')}"
        client_iface = InterfaceInfo(
            name="nic0",
            description=(
                f"Wi-Fi on {parent_dev.hostname} ({link_source_if})"
                if wc is not None
                else f"Attached to {parent_dev.hostname} ({parent_port_name})"
            ),
            is_up=True,
            speed_mbps=link_speed,
            media_type=client_media_type,
            media_detail=client_media_detail,
            mac_address=norm_m,
            ip_addresses=ips,
            access_vlan=sorted_vlans[0] if len(sorted_vlans) == 1 else None,
            tagged_vlans=sorted_vlans if len(sorted_vlans) > 1 else [],
            is_trunk=len(sorted_vlans) > 1,
            parent_bridge=parent_port_name,
        )
        client_dev = DeviceFactSheet(
            id=client_id,
            hostname=display_name,
            management_ip=primary_ip,
            driver_used=discovery_src,
            role=DeviceRole.CLIENT,
            status=DeviceStatus.ONLINE,
            vendor=vendor,
            model=norm_m,
            parent_device_id=parent_id,
            capabilities=caps,
            interfaces=[client_iface],
            wireless=wc,
        )
        devices_by_id[client_id] = client_dev
        graph.add_node(client_id)

        client_link = TopologyLink(
            id=f"{parent_id}:{parent_port_name}--{client_id}:nic0",
            source_id=parent_id,
            source_interface=link_source_if,
            target_id=client_id,
            target_interface="nic0",
            link_type=LinkType.CLIENT,
            speed_mbps=link_speed,
            media_type=client_media_type,
            media_detail=client_media_detail,
            member_links=1,
            vlans=sorted_vlans,
            is_trunk=len(sorted_vlans) > 1,
            is_up=True,
            discovery_source=discovery_src,
        )
        final_links.append(client_link)
        graph.add_edge(client_link.source_id, client_link.target_id, key=client_link.id)

    # 3b. Assemble HA / MLAG groups (only emit groups with 2+ member devices)
    ha_buckets: dict[str, list[DeviceFactSheet]] = defaultdict(list)
    for dev in devices_by_id.values():
        if dev.ha_group_id:
            ha_buckets[dev.ha_group_id].append(dev)

    ha_groups: list[HaGroupInfo] = []
    for gid, members in sorted(ha_buckets.items()):
        if len(members) < 2:
            continue
        members_sorted = sorted(members, key=lambda d: d.hostname.lower())
        member_ids = [d.id for d in members_sorted]
        member_set = set(member_ids)
        if gid.startswith("mlag:"):
            protocol = "mlag"
        elif gid.startswith("pve:"):
            protocol = "pve"
        else:
            protocol = "ha"
        display_name = gid.split(":", 1)[1] if ":" in gid else gid
        states = [(d.ha_state or "active").lower() for d in members_sorted]
        if all(s in ("active", "configured") for s in states):
            group_state = "active" if any(s == "active" for s in states) else "configured"
        elif any(s == "active" for s in states):
            group_state = "degraded"
        else:
            group_state = states[0]

        peer_link_ids = [
            link.id
            for link in final_links
            if link.source_id in member_set and link.target_id in member_set
        ]
        ha_groups.append(
            HaGroupInfo(
                id=gid,
                name=display_name,
                protocol=protocol,
                state=group_state,
                device_ids=member_ids,
                peer_link_ids=peer_link_ids,
            )
        )

    # 4. Build site-wide VLAN summaries
    vlan_names: dict[int, str] = {}
    vlan_devices: dict[int, set[str]] = defaultdict(set)
    vlan_links: dict[int, set[str]] = defaultdict(set)

    for dev in devices_by_id.values():
        for v in dev.vlans:
            if v.name and v.vlan_id not in vlan_names:
                vlan_names[v.vlan_id] = v.name
            vlan_devices[v.vlan_id].add(dev.id)
        for iface in dev.interfaces:
            for vid in _iface_vlans(iface):
                vlan_devices[vid].add(dev.id)

    for link in final_links:
        for vid in link.vlans:
            vlan_links[vid].add(link.id)

    # 5. Build L3 Subnet summaries & correlate with VLANs + ARP tables
    subnet_devices: dict[str, set[str]] = defaultdict(set)
    subnet_gateways: dict[str, set[str]] = defaultdict(set)
    subnet_vlan: dict[str, int] = {}
    vlan_subnets: dict[int, set[str]] = defaultdict(set)

    all_arp_ips: list[ipaddress.IPv4Address | ipaddress.IPv6Address] = []
    for dev in devices_by_id.values():
        if dev.role == DeviceRole.CLIENT:
            continue
        for arp in dev.arp_table:
            try:
                all_arp_ips.append(ipaddress.ip_address(arp.ip))
            except ValueError:
                pass
        for iface in dev.interfaces:
            for cidr in iface.ip_addresses:
                try:
                    iface_obj = ipaddress.ip_interface(cidr)
                    net = iface_obj.network
                except ValueError:
                    continue
                if net.is_loopback or net.is_link_local:
                    continue
                net_str = str(net)
                subnet_devices[net_str].add(dev.id)
                if dev.role in (DeviceRole.FIREWALL, DeviceRole.ROUTER):
                    subnet_gateways[net_str].add(dev.id)
                if iface.access_vlan is not None:
                    subnet_vlan[net_str] = iface.access_vlan
                    vlan_subnets[iface.access_vlan].add(net_str)

    subnets: list[SubnetInfo] = []
    for net_str in sorted(subnet_devices.keys()):
        net = ipaddress.ip_network(net_str, strict=False)
        arp_count = len({ip for ip in all_arp_ips if ip.version == net.version and ip in net})
        vid = subnet_vlan.get(net_str)
        subnets.append(
            SubnetInfo(
                cidr=net_str,
                vlan_id=vid,
                vlan_name=vlan_names.get(vid, "") if vid is not None else "",
                gateway_device_ids=sorted(subnet_gateways.get(net_str, set())),
                device_ids=sorted(subnet_devices[net_str]),
                arp_host_count=arp_count,
            )
        )

    vlan_summaries = [
        VlanSummary(
            vlan_id=vid,
            name=vlan_names.get(vid, f"VLAN {vid}"),
            device_ids=sorted(vlan_devices[vid]),
            link_ids=sorted(vlan_links.get(vid, set())),
            subnets=sorted(vlan_subnets.get(vid, set())),
        )
        for vid in sorted(vlan_devices.keys())
    ]

    for dev in devices_by_id.values():
        if dev.has_unsaved_config is True:
            dev_msg = "Unsaved running configuration differs from startup/flash config"
            if dev_msg not in dev.warnings:
                dev.warnings.append(dev_msg)
            site_msg = f"Unsaved config on {dev.hostname} — running config differs from startup/flash"
            if site_msg not in warnings:
                warnings.append(site_msg)

    return TopologySnapshot(
        site_id=site.id,
        site_name=site.name,
        read_only=True,
        collected_at=datetime.now(timezone.utc),
        devices=list(devices_by_id.values()),
        links=final_links,
        ha_groups=ha_groups,
        vlans=vlan_summaries,
        subnets=subnets,
        positions=saved_positions or {},
        warnings=warnings,
    )
