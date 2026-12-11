"""Strictly read-only Arista EOS SSH driver using native `show ... | json` commands.

Works on all Arista EOS versions (including < 4.23 where NAPALM 5 raises UnsupportedVersion)
and works with unprivileged (`>`) read-only accounts without requiring `enable` mode or eAPI.
"""

from __future__ import annotations

import asyncio
import json
import re
from typing import Any

from netmiko import ConnectHandler

from networkgrapher.backup.collector import _VOLATILE_CONFIG_LINE_RE
from networkgrapher.config import settings
from networkgrapher.discovery.media import classify_media_type
from networkgrapher.models.site import DeviceTarget
from networkgrapher.models.topology import (
    ArpEntry,
    DeviceFactSheet,
    DeviceStatus,
    InterfaceInfo,
    LldpNeighbor,
    MacEntry,
    RouteEntry,
    VlanInfo,
)

_HEX_MAC_DOT = re.compile(r"^([0-9a-fA-F]{4})\.([0-9a-fA-F]{4})\.([0-9a-fA-F]{4})$")


def _normalize_mac(raw: str | None) -> str | None:
    if not raw:
        return None
    s = raw.strip().lower()
    m = _HEX_MAC_DOT.match(s)
    if m:
        joined = "".join(m.groups())
        mac = ":".join(joined[i : i + 2] for i in range(0, 12, 2))
        return None if mac == "00:00:00:00:00:00" else mac
    if re.match(r"^([0-9a-f]{2}:){5}[0-9a-f]{2}$", s):
        return None if s == "00:00:00:00:00:00" else s
    return None


def _parse_vlan_list(spec: str | None, active_vlans: list[int]) -> list[int]:
    if not spec:
        return []
    cleaned = spec.strip().upper()
    if cleaned == "NONE":
        return []
    if cleaned == "ALL":
        return sorted(active_vlans)
    result: set[int] = set()
    for token in cleaned.split(","):
        token = token.strip()
        if not token:
            continue
        if "-" in token:
            parts = token.split("-", 1)
            if parts[0].isdigit() and parts[1].isdigit():
                lo, hi = int(parts[0]), int(parts[1])
                if 1 <= lo <= hi <= 4094:
                    result.update(range(lo, hi + 1))
        elif token.isdigit():
            vid = int(token)
            if 1 <= vid <= 4094:
                result.add(vid)
    return sorted(result)


def _run_json_show(
    conn: Any, command: str, warnings: list[str], read_timeout: int = 25
) -> dict[str, Any]:
    """Execute a strictly read-only `show ... | json` command over SSH."""
    if not command.strip().lower().startswith("show "):
        raise PermissionError(f"Refusing non-show EOS command in read-only mode: {command!r}")
    try:
        output = conn.send_command(command, read_timeout=read_timeout)
        # Strip any leading CLI warning lines before the JSON object
        brace_idx = output.find("{")
        if brace_idx == -1:
            warnings.append(f"`{command}` returned non-JSON output")
            return {}
        return json.loads(output[brace_idx:])
    except Exception as exc:  # noqa: BLE001
        warnings.append(f"`{command}` failed: {exc}")
        return {}


def _parse_arista_running_diffs_has_changes(diff_out: str) -> bool | None:
    """Return True if `show running-config diffs` has non-volatile changes, False if clean, None on CLI error."""
    low_diff = diff_out.lower()
    if "% " in low_diff or "invalid" in low_diff or "unavailable" in low_diff:
        return None
    for raw_line in diff_out.splitlines():
        if not raw_line.startswith(("+", "-")) or raw_line.startswith(("+++", "---")):
            continue
        content = raw_line[1:].strip()
        if not content or content == "!":
            continue
        if _VOLATILE_CONFIG_LINE_RE.match(content):
            continue
        return True
    return False


def _collect_arista_ssh_sync(target: DeviceTarget) -> DeviceFactSheet:
    warnings: list[str] = []
    port = int(target.optional_args.get("port", 22))
    conn_timeout = settings.device_timeout_seconds

    conn = ConnectHandler(
        device_type="arista_eos",
        host=target.host,
        username=target.username or "",
        password=target.password or "",
        port=port,
        conn_timeout=conn_timeout,
        banner_timeout=conn_timeout,
        auth_timeout=conn_timeout,
    )

    try:
        version_data = _run_json_show(conn, "show version | json", warnings)
        hostname_data = _run_json_show(conn, "show hostname | json", warnings)
        ifaces_data = _run_json_show(conn, "show interfaces | json", warnings, read_timeout=35)
        status_data = _run_json_show(conn, "show interfaces status | json", warnings, read_timeout=20)
        switchport_data = _run_json_show(conn, "show interfaces switchport | json", warnings, read_timeout=30)
        pc_data = _run_json_show(conn, "show port-channel summary | json", warnings)
        vlan_data = _run_json_show(conn, "show vlan | json", warnings)
        lldp_data = _run_json_show(conn, "show lldp neighbors detail | json", warnings, read_timeout=30)
        arp_data = _run_json_show(conn, "show ip arp | json", warnings, read_timeout=30)
        mac_data = _run_json_show(conn, "show mac address-table | json", warnings, read_timeout=35)
        route_data = _run_json_show(conn, "show ip route | json", warnings, read_timeout=30)
        mlag_data = _run_json_show(conn, "show mlag | json", warnings, read_timeout=15)

        # Lightweight read-only unsaved-config check (`show running-config diffs` returns empty if saved)
        has_unsaved_config: bool | None = None
        try:
            diff_out = conn.send_command("show running-config diffs", read_timeout=15)
            has_unsaved_config = _parse_arista_running_diffs_has_changes(diff_out)
        except Exception:  # noqa: BLE001
            has_unsaved_config = None
    finally:
        conn.disconnect()

    # 1. VLAN definitions
    vlans: list[VlanInfo] = []
    active_vlan_ids: list[int] = []
    for vid_str, vinfo in (vlan_data.get("vlans") or {}).items():
        if not str(vid_str).isdigit():
            continue
        vid = int(vid_str)
        active_vlan_ids.append(vid)
        v_ifaces = sorted((vinfo.get("interfaces") or {}).keys())
        vlans.append(
            VlanInfo(
                vlan_id=vid,
                name=str(vinfo.get("name") or f"VLAN{vid}"),
                interfaces=v_ifaces,
            )
        )
    active_vlan_ids.sort()

    # 2. Port-channel membership map: Ethernet8 -> Port-Channel8
    member_to_pc: dict[str, str] = {}
    for pc_name, pc_info in (pc_data.get("portChannels") or {}).items():
        for port_name in (pc_info.get("ports") or {}).keys():
            member_to_pc[port_name] = pc_name
    # Fallback: `show interfaces | json` also reports `memberInterfaces` on Port-Channel entries
    for if_name, idata in (ifaces_data.get("interfaces") or {}).items():
        if if_name.startswith("Port-Channel"):
            for member_name in (idata.get("memberInterfaces") or {}).keys():
                if not member_name.startswith("Peer"):
                    member_to_pc.setdefault(member_name, if_name)

    # 3. Switchport mode & VLAN tags
    switchports: dict[str, dict[str, Any]] = switchport_data.get("switchports") or {}
    if_statuses: dict[str, dict[str, Any]] = status_data.get("interfaceStatuses") or {}

    # 4. Interfaces
    interfaces: list[InterfaceInfo] = []
    for if_name, idata in (ifaces_data.get("interfaces") or {}).items():
        status = str(idata.get("interfaceStatus") or "").lower()
        proto = str(idata.get("lineProtocolStatus") or "").lower()
        is_up = status in ("connected", "up") or proto == "up"
        is_enabled = status != "disabled"

        bw = idata.get("bandwidth")
        speed_mbps = int(bw // 1_000_000) if isinstance(bw, (int, float)) and bw >= 1_000_000 else None
        raw_media_type = str((if_statuses.get(if_name) or {}).get("interfaceType") or "").strip()
        media_type, media_detail = classify_media_type(
            raw_media_type,
            interface_name=if_name,
            hardware_type=str(idata.get("hardware") or ""),
            is_lag=if_name.startswith("Port-Channel"),
        )

        mac = _normalize_mac(idata.get("physicalAddress") or idata.get("burnedInAddress"))

        cidrs: list[str] = []
        for addr_block in idata.get("interfaceAddress") or []:
            primary = addr_block.get("primaryIp") or {}
            if primary.get("address") and primary.get("address") != "0.0.0.0" and primary.get("maskLen"):
                cidrs.append(f"{primary['address']}/{primary['maskLen']}")
            for sec in addr_block.get("secondaryIpsOrderedList") or []:
                if sec.get("address") and sec.get("maskLen"):
                    cidrs.append(f"{sec['address']}/{sec['maskLen']}")
            virt = addr_block.get("virtualIp") or {}
            if virt.get("address") and virt.get("address") != "0.0.0.0" and virt.get("maskLen"):
                cidrs.append(f"{virt['address']}/{virt['maskLen']}")

        # Switchport VLANs (also check parent Port-Channel if member doesn't have direct switchport entry)
        sp_entry = switchports.get(if_name) or switchports.get(member_to_pc.get(if_name, ""))
        sp_info = (sp_entry or {}).get("switchportInfo") or {}
        sp_mode = str(sp_info.get("mode") or "").lower()

        access_vlan: int | None = None
        tagged_vlans: list[int] = []
        is_trunk = False
        trunk_allows_all = False

        if sp_mode == "trunk":
            is_trunk = True
            raw_allowed = str(sp_info.get("trunkAllowedVlans") or "").strip()
            trunk_allows_all = raw_allowed.upper() == "ALL"
            tagged_vlans = _parse_vlan_list(raw_allowed, active_vlan_ids)
            native = sp_info.get("trunkNativeVlanId")
            if isinstance(native, int) and native > 0:
                access_vlan = native
        elif sp_mode == "access":
            acc = sp_info.get("accessVlanId")
            if isinstance(acc, int) and acc > 0:
                access_vlan = acc
        elif if_name.startswith("Vlan") and if_name[4:].isdigit():
            access_vlan = int(if_name[4:])

        counters = idata.get("interfaceCounters") if isinstance(idata.get("interfaceCounters"), dict) else {}

        def _ci(key: str) -> int | None:
            v = counters.get(key)
            return int(v) if isinstance(v, (int, float)) and v >= 0 else None

        rx_pkts_parts = [
            _ci(k) for k in ("inUcastPkts", "inMulticastPkts", "inBroadcastPkts") if _ci(k) is not None
        ]
        tx_pkts_parts = [
            _ci(k) for k in ("outUcastPkts", "outMulticastPkts", "outBroadcastPkts") if _ci(k) is not None
        ]

        interfaces.append(
            InterfaceInfo(
                name=if_name,
                description=str(idata.get("description") or ""),
                is_up=is_up,
                is_enabled=is_enabled,
                speed_mbps=speed_mbps,
                media_type=media_type,
                media_detail=media_detail,
                mac_address=mac,
                ip_addresses=cidrs,
                access_vlan=access_vlan,
                tagged_vlans=tagged_vlans,
                is_trunk=is_trunk,
                trunk_allows_all=trunk_allows_all,
                lag_member_of=member_to_pc.get(if_name),
                rx_bytes=_ci("inOctets"),
                tx_bytes=_ci("outOctets"),
                rx_packets=sum(rx_pkts_parts) if rx_pkts_parts else None,
                tx_packets=sum(tx_pkts_parts) if tx_pkts_parts else None,
                rx_errors=_ci("totalInErrors"),
                tx_errors=_ci("totalOutErrors"),
                rx_drops=_ci("inDiscards"),
                tx_drops=_ci("outDiscards"),
            )
        )

    # 5. LLDP neighbors
    lldp_neighbors: list[LldpNeighbor] = []
    for local_if, entry in (lldp_data.get("lldpNeighbors") or {}).items():
        for info in entry.get("lldpNeighborInfo") or []:
            remote_host = str(info.get("systemName") or "").strip()
            chassis = _normalize_mac(info.get("chassisId")) or (str(info.get("chassisId") or "").strip() or None)
            nbr_if_info = info.get("neighborInterfaceInfo") or {}
            remote_if = str(nbr_if_info.get("interfaceId") or "").strip().strip("\"'")
            mgmt_ip: str | None = None
            for maddr in info.get("managementAddresses") or []:
                if maddr.get("addressType") == "ipv4" and maddr.get("address"):
                    mgmt_ip = str(maddr["address"])
                    break
            if remote_host or chassis:
                lldp_neighbors.append(
                    LldpNeighbor(
                        local_interface=local_if,
                        remote_hostname=remote_host or (chassis or "unknown"),
                        remote_interface=remote_if,
                        remote_chassis_id=chassis,
                        remote_management_ip=mgmt_ip,
                    )
                )

    # 6. ARP table
    arp_table: list[ArpEntry] = []
    for entry in arp_data.get("ipV4Neighbors") or []:
        ip = str(entry.get("address") or "").strip()
        mac = _normalize_mac(entry.get("hwAddress"))
        if ip and mac:
            arp_table.append(
                ArpEntry(
                    interface=str(entry.get("interface") or ""),
                    ip=ip,
                    mac=mac,
                )
            )

    # 7. MAC table
    mac_table: list[MacEntry] = []
    for entry in (mac_data.get("unicastTable") or {}).get("tableEntries") or []:
        mac = _normalize_mac(entry.get("macAddress"))
        iface = str(entry.get("interface") or "").strip()
        vid = entry.get("vlanId")
        if mac and iface:
            mac_table.append(
                MacEntry(
                    mac=mac,
                    interface=iface,
                    vlan_id=int(vid) if isinstance(vid, int) else None,
                )
            )

    # 8. IP Routes (default VRF)
    routes: list[RouteEntry] = []
    default_vrf = (route_data.get("vrfs") or {}).get("default") or {}
    for dest, rinfo in (default_vrf.get("routes") or {}).items():
        vias = rinfo.get("vias") or [{}]
        first_via = vias[0] if vias else {}
        routes.append(
            RouteEntry(
                destination=str(dest),
                next_hop=str(first_via.get("nexthopAddr") or "") or None,
                interface=str(first_via.get("interface") or "") or None,
                protocol=str(rinfo.get("routeType") or ""),
            )
        )

    # 9. MLAG / HA pair metadata
    mlag_state = str(mlag_data.get("state") or "").strip().lower()
    mlag_domain = str(mlag_data.get("domainId") or "").strip()
    ha_group_id: str | None = target.ha_group
    ha_state: str | None = None
    ha_peer_link: str | None = None
    ha_system_id: str | None = None
    if mlag_state and mlag_state != "disabled" and mlag_domain:
        ha_group_id = ha_group_id or f"mlag:{mlag_domain}"
        ha_state = mlag_state
        ha_peer_link = str(mlag_data.get("peerLink") or "").strip() or None
        ha_system_id = _normalize_mac(mlag_data.get("systemId"))

    real_hostname = str(hostname_data.get("hostname") or target.hostname).strip() or target.hostname

    return DeviceFactSheet(
        id=target.id,
        hostname=real_hostname,
        management_ip=target.host,
        driver_used="arista_ssh:json",
        role=target.role,
        status=DeviceStatus.ONLINE,
        vendor=str(version_data.get("mfgName") or target.vendor or "Arista"),
        model=str(version_data.get("modelName") or target.model or "Unknown"),
        os_version=str(version_data.get("version") or version_data.get("internalVersion") or ""),
        serial_number=str(version_data.get("serialNumber") or ""),
        uptime_seconds=float(version_data["uptime"]) if version_data.get("uptime") is not None else None,
        ha_group_id=ha_group_id,
        ha_state=ha_state,
        ha_peer_link=ha_peer_link,
        ha_system_id=ha_system_id,
        has_unsaved_config=has_unsaved_config,
        capabilities=["read_only_discovery", "arista_ssh_json"],
        interfaces=interfaces,
        lldp_neighbors=lldp_neighbors,
        vlans=sorted(vlans, key=lambda v: v.vlan_id),
        arp_table=arp_table,
        mac_table=mac_table,
        routes=routes,
        warnings=warnings,
    )


class AristaSshDriver:
    """Async wrapper around strictly read-only Arista EOS SSH `| json` collection."""

    name = "arista_ssh"

    async def discover(self, target: DeviceTarget) -> DeviceFactSheet:
        return await asyncio.to_thread(_collect_arista_ssh_sync, target)
