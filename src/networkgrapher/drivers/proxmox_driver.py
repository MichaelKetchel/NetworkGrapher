"""Strictly read-only Proxmox VE REST API discovery driver (HTTP GET only)."""

from __future__ import annotations

import asyncio
import ipaddress
import re
from collections import defaultdict
from typing import Any

import httpx

from networkgrapher.config import settings
from networkgrapher.discovery.media import classify_media_type
from networkgrapher.models.site import DeviceTarget
from networkgrapher.models.topology import (
    DeviceFactSheet,
    DeviceRole,
    DeviceStatus,
    InterfaceInfo,
    RouteEntry,
    VlanInfo,
)

_MAC_RE = re.compile(r"^([0-9a-f]{2}:){5}[0-9a-f]{2}$", re.IGNORECASE)
_SLUG_RE = re.compile(r"[^a-z0-9_-]+")
_NET_KEY_RE = re.compile(r"^net(\d+)$")
_IPCONFIG_KEY_RE = re.compile(r"^ipconfig(\d+)$")


def _slug(value: str) -> str:
    return _SLUG_RE.sub("-", value.strip().lower()).strip("-") or "node"


def _normalize_mac(mac: str | None) -> str | None:
    if not mac:
        return None
    cleaned = mac.strip().lower()
    if cleaned in ("", "00:00:00:00:00:00", "ff:ff:ff:ff:ff:ff"):
        return None
    if not _MAC_RE.match(cleaned):
        return None
    return cleaned


def _cidr_from_addr_mask(address: str | None, netmask: str | None) -> str | None:
    if not address:
        return None
    addr = address.strip()
    if "/" in addr:
        return addr
    if netmask:
        try:
            iface = ipaddress.ip_interface(f"{addr}/{netmask.strip()}")
            return str(iface)
        except ValueError:
            pass
    return addr


def _parse_vlan_list(spec: str | None) -> tuple[list[int], bool]:
    """Parse Proxmox VLAN ranges like '2-4094', '10;20;30-32', or '10 20'.

    Returns `(vlans, allows_all)` where `allows_all` is True when the spec spans
    effectively the entire VLAN range (e.g., `2-4094` or `1-4094`).
    """
    if not spec:
        return [], False
    vlans: set[int] = set()
    allows_all = False
    for token in re.split(r"[;,\s]+", str(spec).strip()):
        if not token:
            continue
        if "-" in token:
            parts = token.split("-", 1)
            try:
                start, end = int(parts[0]), int(parts[1])
                if end - start >= 4000:
                    allows_all = True
                elif 1 <= start <= end <= 4094:
                    vlans.update(range(start, end + 1))
            except ValueError:
                continue
        else:
            try:
                vid = int(token)
                if 1 <= vid <= 4094:
                    vlans.add(vid)
            except ValueError:
                continue
    return sorted(vlans), allows_all


def _parse_kv_config(raw: str) -> dict[str, str]:
    """Parse Proxmox comma-separated `k=v` strings (such as net0 / ipconfig0)."""
    out: dict[str, str] = {}
    for part in str(raw).split(","):
        part = part.strip()
        if not part:
            continue
        if "=" in part:
            k, v = part.split("=", 1)
            out[k.strip()] = v.strip()
        else:
            out[part] = "1"
    return out


def _extract_qemu_net_mac(kv: dict[str, str]) -> str | None:
    """Extract MAC from QEMU netN config (e.g. `virtio=BC:24:11:...` or `macaddr=...`)."""
    if "macaddr" in kv:
        return _normalize_mac(kv["macaddr"])
    for key in ("virtio", "e1000", "e1000e", "vmxnet3", "rtl8139", "ne2k_pci"):
        if key in kv:
            mac = _normalize_mac(kv[key])
            if mac:
                return mac
    for val in kv.values():
        mac = _normalize_mac(val)
        if mac:
            return mac
    return None


def _build_auth_header(target: DeviceTarget) -> str:
    """Build `PVEAPIToken=USER@REALM!TOKENID=SECRET` header from target credentials."""
    token_id = (target.api_key or "").strip()
    token_secret = (target.api_secret or "").strip()

    if not token_id and target.username and target.optional_args.get("token_name"):
        token_id = f"{target.username.strip()}!{str(target.optional_args['token_name']).strip()}"
        token_secret = token_secret or (target.password or "").strip()

    if token_id and "=" in token_id and not token_secret:
        # Allow combined `user@pve!tokenid=secret` in api_key
        return f"PVEAPIToken={token_id}"

    if not token_id or not token_secret:
        raise RuntimeError(
            "Proxmox driver requires api_key ('user@realm!tokenid') and api_secret (token UUID)"
        )
    if "!" not in token_id:
        raise RuntimeError(
            "Proxmox api_key must include the token ID in 'user@realm!tokenid' format"
        )
    return f"PVEAPIToken={token_id}={token_secret}"


async def _pve_get(client: httpx.AsyncClient, path: str) -> Any:
    """Strictly read-only HTTP GET helper returning Proxmox's `data` payload."""
    resp = await client.get(path)
    if resp.status_code == 401:
        raise RuntimeError("Proxmox API authentication failed (401 Unauthorized)")
    if resp.status_code == 403:
        raise RuntimeError(
            f"Proxmox API token lacks read privilege for {path} (403 Forbidden — assign PVEAuditor)"
        )
    resp.raise_for_status()
    payload = resp.json()
    if isinstance(payload, dict):
        return payload.get("data")
    return payload


async def _pve_safe_get(client: httpx.AsyncClient, path: str) -> Any | None:
    """Best-effort strictly read-only GET; returns None on 403/404/500/network errors."""
    try:
        resp = await client.get(path)
        if resp.status_code == 200:
            payload = resp.json()
            if isinstance(payload, dict):
                return payload.get("data")
            return payload
    except Exception:  # noqa: BLE001
        return None
    return None


def _parse_node_network(
    raw_net: list[dict[str, Any]],
) -> tuple[
    dict[str, InterfaceInfo],
    dict[str, VlanInfo],
    list[RouteEntry],
    dict[str, list[str]],
]:
    """Parse `/nodes/{node}/network` into interfaces, VLANs, routes, and bridge/bond maps."""
    interfaces_by_name: dict[str, InterfaceInfo] = {}
    vlan_info_map: dict[int, VlanInfo] = {}
    routes: list[RouteEntry] = []
    seen_routes: set[tuple[str, str | None, str | None]] = set()

    # Track bond -> slaves and bridge -> ports so we can resolve uplinks and roll up VLANs
    bond_slaves: dict[str, list[str]] = {}
    bridge_ports_map: dict[str, list[str]] = {}
    parent_tagged_vlans: dict[str, set[int]] = defaultdict(set)
    parent_allows_all: set[str] = set()

    for item in raw_net:
        if not isinstance(item, dict):
            continue
        name = str(item.get("iface") or "").strip()
        if not name or name == "lo":
            continue

        itype = str(item.get("type") or "").strip()
        active = bool(item.get("active", 0))
        autostart = bool(item.get("autostart", 0))
        comments = str(item.get("comments") or "").strip()

        cidrs: list[str] = []
        for c_field, a_field, m_field in (
            ("cidr", "address", "netmask"),
            ("cidr6", "address6", "netmask6"),
        ):
            val = item.get(c_field)
            if val:
                cidrs.append(str(val).strip())
            else:
                built = _cidr_from_addr_mask(item.get(a_field), item.get(m_field))
                if built:
                    cidrs.append(built)

        for gw_field, default_dest in (("gateway", "0.0.0.0/0"), ("gateway6", "::/0")):
            gw = str(item.get(gw_field) or "").strip()
            if gw and (default_dest, gw, name) not in seen_routes:
                seen_routes.add((default_dest, gw, name))
                routes.append(
                    RouteEntry(
                        destination=default_dest,
                        next_hop=gw,
                        interface=name,
                        protocol="gateway",
                    )
                )

        desc_parts: list[str] = []
        if itype:
            desc_parts.append(itype)
        if item.get("bond_mode"):
            desc_parts.append(f"mode={item['bond_mode']}")
        if item.get("bridge_vlan_aware"):
            desc_parts.append("vlan-aware")
        if comments:
            desc_parts.append(comments)
        description = " · ".join(desc_parts)

        ports: list[str] = []
        is_trunk = False
        trunk_allows_all = False
        tagged_vlans: list[int] = []
        access_vlan: int | None = None

        if itype in ("bridge", "OVSBridge"):
            raw_ports = str(item.get("bridge_ports") or item.get("ovs_ports") or "").strip()
            ports = [p for p in raw_ports.split() if p and p.lower() != "none"]
            bridge_ports_map[name] = ports
            if bool(item.get("bridge_vlan_aware")) or itype == "OVSBridge":
                is_trunk = True
                vids, allows_all = _parse_vlan_list(item.get("bridge_vids"))
                if allows_all or not item.get("bridge_vids"):
                    trunk_allows_all = True
                tagged_vlans = vids
                if trunk_allows_all:
                    parent_allows_all.add(name)
                for p in ports:
                    base_p = p.split(".", 1)[0]
                    if trunk_allows_all:
                        parent_allows_all.add(base_p)
                    if "." in p:
                        try:
                            vid = int(p.split(".", 1)[1])
                            parent_tagged_vlans[base_p].add(vid)
                            access_vlan = vid
                        except ValueError:
                            pass
        elif itype in ("bond", "OVSBond"):
            raw_slaves = str(item.get("slaves") or item.get("ovs_bonds") or "").strip()
            ports = [p for p in raw_slaves.split() if p and p.lower() != "none"]
            bond_slaves[name] = ports
        elif itype in ("vlan", "OVSIntPort"):
            vid_raw = item.get("vlan-id") or item.get("ovs_tag")
            raw_parent = str(item.get("vlan-raw-device") or item.get("ovs_bridge") or "").strip()
            if not vid_raw and "." in name:
                maybe_parent, maybe_vid = name.rsplit(".", 1)
                vid_raw = maybe_vid
                raw_parent = raw_parent or maybe_parent
            try:
                if vid_raw is not None:
                    vid = int(vid_raw)
                    access_vlan = vid
                    if raw_parent:
                        parent_tagged_vlans[raw_parent].add(vid)
                    if vid not in vlan_info_map:
                        vlan_info_map[vid] = VlanInfo(
                            vlan_id=vid,
                            name=comments or f"VLAN {vid}",
                            interfaces=[name] + ([raw_parent] if raw_parent else []),
                            tagged_interfaces=[raw_parent] if raw_parent else [],
                        )
            except (ValueError, TypeError):
                pass

        media_type: str | None = None
        media_detail: str | None = None
        if itype in ("bridge", "OVSBridge"):
            media_type, media_detail = "vmbr", name
        elif itype in ("bond", "OVSBond"):
            mode = item.get("bond_mode")
            media_type = "port_channel"
            media_detail = f"Bond ({mode})" if mode else "Bond"
        elif itype in ("vlan", "OVSIntPort"):
            media_type, media_detail = "virtual", "VLAN"
        else:
            media_type, media_detail = classify_media_type(interface_name=name)

        interfaces_by_name[name] = InterfaceInfo(
            name=name,
            description=description,
            is_up=active,
            is_enabled=active or autostart,
            media_type=media_type,
            media_detail=media_detail,
            ip_addresses=cidrs,
            access_vlan=access_vlan,
            tagged_vlans=tagged_vlans,
            is_trunk=is_trunk,
            trunk_allows_all=trunk_allows_all,
            bridge_ports=ports,
        )

    # Mark bond slave NICs with lag_member_of
    for bond_name, slaves in bond_slaves.items():
        for slave in slaves:
            if slave in interfaces_by_name:
                interfaces_by_name[slave].lag_member_of = bond_name

    # Propagate VLAN tags & trunk_allows_all from bridges -> underlying physical NICs/bonds
    def _propagate_to_uplinks(iface_name: str, vids: set[int], allows_all: bool) -> None:
        visited: set[str] = set()
        stack = [iface_name]
        while stack:
            cur = stack.pop()
            if cur in visited:
                continue
            visited.add(cur)
            obj = interfaces_by_name.get(cur)
            if obj is not None:
                if vids:
                    obj.tagged_vlans = sorted(set(obj.tagged_vlans) | vids)
                    obj.is_trunk = True
                if allows_all:
                    obj.is_trunk = True
                    obj.trunk_allows_all = True
            for child in bridge_ports_map.get(cur, []) + bond_slaves.get(cur, []):
                stack.append(child.split(".", 1)[0])

    for iface_name, vids in parent_tagged_vlans.items():
        _propagate_to_uplinks(iface_name, vids, iface_name in parent_allows_all)
    for iface_name in parent_allows_all:
        if iface_name not in parent_tagged_vlans:
            _propagate_to_uplinks(iface_name, set(), True)

    return interfaces_by_name, vlan_info_map, routes, {**bridge_ports_map, **bond_slaves}


def _collect_agent_ips_by_mac(agent_data: Any) -> dict[str, list[str]]:
    """Extract non-loopback/non-link-local CIDRs keyed by lowercase MAC from QEMU guest agent."""
    ips_by_mac: dict[str, list[str]] = defaultdict(list)
    if not isinstance(agent_data, dict):
        return ips_by_mac
    ifaces = agent_data.get("result")
    if not isinstance(ifaces, list):
        return ips_by_mac
    for entry in ifaces:
        if not isinstance(entry, dict):
            continue
        mac = _normalize_mac(entry.get("hardware-address"))
        if not mac:
            continue
        for ip_item in entry.get("ip-addresses") or []:
            if not isinstance(ip_item, dict):
                continue
            addr = str(ip_item.get("ip-address") or "").strip()
            prefix = ip_item.get("prefix")
            if not addr:
                continue
            try:
                ip_obj = ipaddress.ip_address(addr)
                if ip_obj.is_loopback or ip_obj.is_link_local:
                    continue
            except ValueError:
                continue
            cidr = f"{addr}/{prefix}" if prefix is not None else addr
            if cidr not in ips_by_mac[mac]:
                ips_by_mac[mac].append(cidr)
    return ips_by_mac


def _build_guest_factsheet(
    *,
    guest_type: str,
    vmid: int,
    summary: dict[str, Any],
    config: dict[str, Any],
    parent_node_id: str,
    agent_ips_by_mac: dict[str, list[str]],
    guest_id_prefix: str | None = None,
) -> tuple[DeviceFactSheet, dict[str, set[int]]]:
    """Normalize a QEMU VM or LXC container into a DeviceFactSheet + bridge VLAN usage map."""
    name = str(summary.get("name") or config.get("hostname") or config.get("name") or f"{guest_type}-{vmid}").strip()
    raw_status = str(summary.get("status") or "").lower()
    is_running = raw_status == "running"
    status = DeviceStatus.ONLINE if is_running else DeviceStatus.STOPPED
    uptime = float(summary["uptime"]) if summary.get("uptime") is not None and is_running else None

    # Parse cloud-init ipconfigN for QEMU fallback IPs
    ipconfig_map: dict[str, tuple[list[str], str | None]] = {}
    for k, v in config.items():
        m = _IPCONFIG_KEY_RE.match(k)
        if not m or not isinstance(v, str):
            continue
        kv = _parse_kv_config(v)
        ips: list[str] = []
        for ip_k in ("ip", "ip6"):
            raw_ip = kv.get(ip_k, "").strip()
            if raw_ip and raw_ip.lower() not in ("dhcp", "auto", "manual"):
                ips.append(raw_ip)
        gw = kv.get("gw") or kv.get("gw6")
        ipconfig_map[m.group(1)] = (ips, gw)

    interfaces: list[InterfaceInfo] = []
    routes: list[RouteEntry] = []
    vlans_map: dict[int, VlanInfo] = {}
    bridge_vlans: dict[str, set[int]] = defaultdict(set)
    mgmt_ip = "unknown"

    net_entries: list[tuple[int, str, str]] = []
    for k, v in config.items():
        m = _NET_KEY_RE.match(k)
        if m and isinstance(v, str):
            net_entries.append((int(m.group(1)), k, v))
    net_entries.sort(key=lambda x: x[0])

    for net_idx, net_key, net_val in net_entries:
        kv = _parse_kv_config(net_val)
        bridge = kv.get("bridge") or None
        link_down = kv.get("link_down") == "1"

        if guest_type == "qemu":
            mac = _extract_qemu_net_mac(kv)
            if_name = net_key
            cidrs = list(agent_ips_by_mac.get(mac, [])) if mac else []
            if not cidrs and str(net_idx) in ipconfig_map:
                cidrs = list(ipconfig_map[str(net_idx)][0])
                gw = ipconfig_map[str(net_idx)][1]
                if gw:
                    routes.append(
                        RouteEntry(destination="0.0.0.0/0", next_hop=gw, interface=if_name, protocol="static")
                    )
        else:
            mac = _normalize_mac(kv.get("hwaddr"))
            if_name = kv.get("name") or net_key
            cidrs = []
            for ip_k in ("ip", "ip6"):
                raw_ip = kv.get(ip_k, "").strip()
                if raw_ip and raw_ip.lower() not in ("dhcp", "auto", "manual"):
                    cidrs.append(raw_ip)
            gw = kv.get("gw") or kv.get("gw6")
            if gw:
                routes.append(
                    RouteEntry(destination="0.0.0.0/0", next_hop=gw, interface=if_name, protocol="static")
                )

        if mgmt_ip == "unknown" and cidrs:
            mgmt_ip = cidrs[0].split("/", 1)[0]

        access_vlan: int | None = None
        if kv.get("tag"):
            try:
                access_vlan = int(kv["tag"])
            except ValueError:
                pass

        tagged_vlans: list[int] = []
        trunk_allows_all = False
        if kv.get("trunks"):
            tagged_vlans, trunk_allows_all = _parse_vlan_list(kv["trunks"])

        is_trunk = bool(tagged_vlans or trunk_allows_all)
        if bridge:
            if access_vlan is not None:
                bridge_vlans[bridge].add(access_vlan)
            for vid in tagged_vlans:
                bridge_vlans[bridge].add(vid)

        for vid in ([access_vlan] if access_vlan is not None else []) + tagged_vlans:
            if vid not in vlans_map:
                vlans_map[vid] = VlanInfo(
                    vlan_id=vid,
                    name=f"VLAN {vid}",
                    interfaces=[if_name],
                    tagged_interfaces=[if_name] if vid in tagged_vlans else [],
                    untagged_interfaces=[if_name] if vid == access_vlan else [],
                )

        desc_bits: list[str] = []
        if bridge:
            desc_bits.append(f"bridge={bridge}")
        if access_vlan is not None:
            desc_bits.append(f"tag={access_vlan}")
        elif is_trunk:
            desc_bits.append("trunk")

        is_vmbr = bool(bridge and bridge.lower().startswith(("vmbr", "ovs")))
        interfaces.append(
            InterfaceInfo(
                name=if_name,
                description=" · ".join(desc_bits),
                is_up=is_running and not link_down,
                is_enabled=not link_down,
                media_type="vmbr" if is_vmbr else "virtual",
                media_detail=bridge if is_vmbr else (bridge or "Virtual NIC"),
                mac_address=mac,
                ip_addresses=cidrs,
                access_vlan=access_vlan,
                tagged_vlans=tagged_vlans,
                is_trunk=is_trunk,
                trunk_allows_all=trunk_allows_all,
                parent_bridge=bridge,
            )
        )

    cpus = summary.get("cpus") or config.get("cores")
    maxmem = summary.get("maxmem")
    spec_bits: list[str] = []
    if cpus:
        spec_bits.append(f"{cpus} vCPU")
    if isinstance(maxmem, (int, float)) and maxmem > 0:
        gb = maxmem / (1024**3)
        spec_bits.append(f"{gb:.1f} GB" if gb < 10 else f"{int(round(gb))} GB")
    spec_suffix = f" ({', '.join(spec_bits)})" if spec_bits else ""

    model_label = (
        f"QEMU VM #{vmid}{spec_suffix}"
        if guest_type == "qemu"
        else f"LXC Container #{vmid}{spec_suffix}"
    )

    guest_sheet = DeviceFactSheet(
        id=f"{guest_id_prefix or parent_node_id}-{guest_type}-{vmid}",
        hostname=name,
        management_ip=mgmt_ip,
        driver_used="proxmox:api_ro",
        role=DeviceRole.VM if guest_type == "qemu" else DeviceRole.CONTAINER,
        status=status,
        vendor="Proxmox VE",
        model=model_label,
        os_version=str(config.get("ostype") or ""),
        uptime_seconds=uptime,
        parent_device_id=parent_node_id,
        vmid=vmid,
        guest_type=guest_type,
        capabilities=["read_only_discovery", "proxmox_api_get"],
        interfaces=interfaces,
        vlans=sorted(vlans_map.values(), key=lambda v: v.vlan_id),
        routes=routes,
    )
    return guest_sheet, bridge_vlans


class ProxmoxDriver:
    """Strictly read-only Proxmox VE REST API driver (PVEAuditor token, HTTP GET only)."""

    name = "proxmox"

    async def discover(self, target: DeviceTarget) -> list[DeviceFactSheet]:
        auth_header = _build_auth_header(target)
        port = int(target.optional_args.get("port", 8006))
        verify_ssl = bool(target.optional_args.get("verify_ssl", False))
        node_filter = str(target.optional_args.get("node") or "").strip() or None
        include_guests = bool(target.optional_args.get("include_guests", True))
        include_stopped = bool(target.optional_args.get("include_stopped_guests", True))
        include_templates = bool(target.optional_args.get("include_templates", False))
        query_guest_agent = bool(target.optional_args.get("query_guest_agent", True))
        base_url = f"https://{target.host}:{port}/api2/json"

        async with httpx.AsyncClient(
            base_url=base_url,
            headers={"Authorization": auth_header},
            verify=verify_ssl,
            timeout=settings.device_timeout_seconds,
        ) as client:
            version_data = await _pve_safe_get(client, "/version") or {}
            cluster_warnings: list[str] = []
            perms = await _pve_safe_get(client, "/access/permissions")
            if isinstance(perms, dict) and not perms:
                cluster_warnings.append(
                    "Proxmox API token has no effective permissions (if Privilege Separation is "
                    "enabled, assign PVEAuditor to the API token on path '/', or uncheck Privilege Separation)."
                )
            cluster_status = await _pve_safe_get(client, "/cluster/status")
            if cluster_status is None and not cluster_warnings:
                cluster_warnings.append(
                    "Could not read /cluster/status (ensure API token has Sys.Audit / PVEAuditor on '/')."
                )
            nodes_raw = await _pve_get(client, "/nodes")
            if not isinstance(nodes_raw, list) or not nodes_raw:
                raise RuntimeError("Proxmox API returned no cluster nodes from /nodes")

            # Parse cluster metadata & node IPs from /cluster/status
            cluster_name: str | None = None
            cluster_quorate: bool | None = None
            cluster_node_ips: dict[str, str] = {}
            if isinstance(cluster_status, list):
                for entry in cluster_status:
                    if not isinstance(entry, dict):
                        continue
                    etype = entry.get("type")
                    if etype == "cluster" and entry.get("name"):
                        cluster_name = str(entry["name"]).strip()
                        if entry.get("quorate") is not None:
                            cluster_quorate = bool(entry["quorate"])
                    elif etype == "node" and entry.get("name"):
                        n_name = str(entry["name"]).strip()
                        if entry.get("ip"):
                            cluster_node_ips[n_name] = str(entry["ip"]).strip()

            filtered_nodes = [
                n
                for n in nodes_raw
                if isinstance(n, dict)
                and n.get("node")
                and (not node_filter or str(n["node"]).lower() == node_filter.lower())
            ]
            if not filtered_nodes:
                raise RuntimeError(
                    f"Proxmox node filter {node_filter!r} matched no nodes in cluster"
                )

            ha_group_id: str | None = target.ha_group
            if not ha_group_id and len(filtered_nodes) >= 2:
                ha_group_id = f"pve:{cluster_name or target.hostname}"

            pve_version_default = ""
            if isinstance(version_data, dict) and version_data.get("version"):
                pve_version_default = f"PVE {version_data['version']}"

            results: list[DeviceFactSheet] = []
            single_node_mode = len(filtered_nodes) == 1

            for node_entry in filtered_nodes:
                node_name = str(node_entry["node"]).strip()
                node_slug = _slug(node_name)
                if single_node_mode and (
                    node_filter or node_slug == _slug(target.hostname) or node_slug == _slug(target.id)
                ):
                    node_id = target.id
                elif node_slug.startswith(_slug(target.id)):
                    node_id = node_slug
                else:
                    node_id = f"{target.id}-{node_slug}"

                node_online = str(node_entry.get("status") or "").lower() == "online"
                node_ip = cluster_node_ips.get(node_name) or (target.host if single_node_mode else "unknown")
                uptime = float(node_entry["uptime"]) if node_entry.get("uptime") is not None and node_online else None

                ha_state: str | None = None
                if ha_group_id:
                    if not node_online:
                        ha_state = "offline"
                    elif cluster_quorate is False:
                        ha_state = "degraded"
                    else:
                        ha_state = "active"

                if not node_online:
                    results.append(
                        DeviceFactSheet(
                            id=node_id,
                            hostname=node_name,
                            management_ip=node_ip,
                            driver_used="proxmox:api_ro",
                            role=DeviceRole.HYPERVISOR,
                            status=DeviceStatus.UNREACHABLE,
                            vendor="Proxmox VE",
                            model="Proxmox VE Node",
                            os_version=pve_version_default,
                            ha_group_id=ha_group_id,
                            ha_state=ha_state,
                            capabilities=["read_only_discovery", "proxmox_api_get"],
                            error=f"Proxmox node '{node_name}' reported status '{node_entry.get('status')}'",
                        )
                    )
                    continue

                warnings: list[str] = list(cluster_warnings)
                node_ver = await _pve_safe_get(client, f"/nodes/{node_name}/version")
                os_version = (
                    f"PVE {node_ver['version']}"
                    if isinstance(node_ver, dict) and node_ver.get("version")
                    else pve_version_default
                )

                raw_net = await _pve_safe_get(client, f"/nodes/{node_name}/network")
                if not isinstance(raw_net, list):
                    raw_net = []
                    warnings.append(
                        f"Could not read /nodes/{node_name}/network (ensure Sys.Audit privilege)"
                    )

                interfaces_by_name, vlan_info_map, routes, child_ports_map = _parse_node_network(
                    raw_net
                )

                # Fallback management IP from node interfaces if cluster/status didn't supply one
                if node_ip == "unknown":
                    for iface in interfaces_by_name.values():
                        for cidr in iface.ip_addresses:
                            ip_only = cidr.split("/", 1)[0]
                            try:
                                ip_obj = ipaddress.ip_address(ip_only)
                                if not ip_obj.is_loopback and not ip_obj.is_link_local:
                                    node_ip = ip_only
                                    break
                            except ValueError:
                                continue
                        if node_ip != "unknown":
                            break

                # Collect QEMU VMs and LXC containers on this node
                guest_sheets: list[DeviceFactSheet] = []
                guest_bridge_vlans: dict[str, set[int]] = defaultdict(set)

                if include_guests:
                    qemu_list = await _pve_safe_get(client, f"/nodes/{node_name}/qemu") or []
                    lxc_list = await _pve_safe_get(client, f"/nodes/{node_name}/lxc") or []
                    guest_sem = asyncio.Semaphore(8)

                    async def _fetch_guest(gtype: str, summary: dict[str, Any]) -> None:
                        if not isinstance(summary, dict) or summary.get("vmid") is None:
                            return
                        if not include_templates and bool(summary.get("template")):
                            return
                        is_running = str(summary.get("status") or "").lower() == "running"
                        if not include_stopped and not is_running:
                            return
                        vmid = int(summary["vmid"])
                        async with guest_sem:
                            cfg = await _pve_safe_get(
                                client, f"/nodes/{node_name}/{gtype}/{vmid}/config"
                            )
                            if not isinstance(cfg, dict):
                                cfg = {}
                            agent_ips: dict[str, list[str]] = {}
                            if gtype == "qemu" and is_running and query_guest_agent:
                                agent_raw = await _pve_safe_get(
                                    client,
                                    f"/nodes/{node_name}/qemu/{vmid}/agent/network-get-interfaces",
                                )
                                agent_ips = _collect_agent_ips_by_mac(agent_raw)

                        sheet, br_vlans = _build_guest_factsheet(
                            guest_type=gtype,
                            vmid=vmid,
                            summary=summary,
                            config=cfg,
                            parent_node_id=node_id,
                            agent_ips_by_mac=agent_ips,
                            guest_id_prefix=target.id,
                        )
                        guest_sheets.append(sheet)
                        for br, vids in br_vlans.items():
                            guest_bridge_vlans[br].update(vids)

                    guest_tasks = []
                    if isinstance(qemu_list, list):
                        guest_tasks.extend(_fetch_guest("qemu", q) for q in qemu_list)
                    if isinstance(lxc_list, list):
                        guest_tasks.extend(_fetch_guest("lxc", c) for c in lxc_list)
                    if guest_tasks:
                        await asyncio.gather(*guest_tasks)

                    guest_sheets.sort(key=lambda g: (g.vmid or 0, g.hostname.lower()))

                # Roll up guest VLAN tags onto host bridges and their underlying physical NICs/bonds
                for br_name, vids in guest_bridge_vlans.items():
                    if not vids:
                        continue
                    visited: set[str] = set()
                    stack = [br_name]
                    while stack:
                        cur = stack.pop()
                        if cur in visited:
                            continue
                        visited.add(cur)
                        obj = interfaces_by_name.get(cur)
                        if obj is not None:
                            obj.tagged_vlans = sorted(set(obj.tagged_vlans) | vids)
                            obj.is_trunk = True
                        for child in child_ports_map.get(cur, []):
                            stack.append(child.split(".", 1)[0])
                    for vid in vids:
                        if vid not in vlan_info_map:
                            vlan_info_map[vid] = VlanInfo(
                                vlan_id=vid,
                                name=f"VLAN {vid}",
                                interfaces=[br_name],
                                tagged_interfaces=[br_name],
                            )
                        elif br_name not in vlan_info_map[vid].interfaces:
                            vlan_info_map[vid].interfaces.append(br_name)

                # Build descriptive model string (CPU/RAM summary if available)
                model_str = target.model or "Proxmox VE Node"
                if not target.model:
                    maxcpu = node_entry.get("maxcpu")
                    maxmem = node_entry.get("maxmem")
                    hw_bits: list[str] = []
                    if maxcpu:
                        hw_bits.append(f"{maxcpu}c")
                    if isinstance(maxmem, (int, float)) and maxmem > 0:
                        hw_bits.append(f"{int(round(maxmem / (1024**3)))}G RAM")
                    if hw_bits:
                        model_str = f"PVE Host ({', '.join(hw_bits)})"

                node_sheet = DeviceFactSheet(
                    id=node_id,
                    hostname=node_name,
                    management_ip=node_ip,
                    driver_used="proxmox:api_ro",
                    role=DeviceRole.HYPERVISOR,
                    status=DeviceStatus.ONLINE,
                    vendor="Proxmox VE",
                    model=model_str,
                    os_version=os_version,
                    uptime_seconds=uptime,
                    ha_group_id=ha_group_id,
                    ha_state=ha_state,
                    capabilities=["read_only_discovery", "proxmox_api_get"],
                    interfaces=list(interfaces_by_name.values()),
                    vlans=sorted(vlan_info_map.values(), key=lambda v: v.vlan_id),
                    routes=routes,
                    warnings=warnings,
                )
                results.append(node_sheet)
                results.extend(guest_sheets)

        return results
