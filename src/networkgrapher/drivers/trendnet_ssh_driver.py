"""Strictly read-only TRENDnet Managed Switch (Cisco-like CLI) SSH driver."""

from __future__ import annotations

import asyncio
import re
from collections import Counter, defaultdict

from netmiko import ConnectHandler

from networkgrapher.config import settings
from networkgrapher.models.site import DeviceTarget
from networkgrapher.models.topology import (
    DeviceFactSheet,
    DeviceStatus,
    InterfaceInfo,
    LldpNeighbor,
    MacEntry,
    VlanInfo,
)

_IF_STATUS_RE = re.compile(
    r"^\s*(?P<port>(?:Gi|Te|Fa|Ex|po)\d+(?:/\d+)*)\s+"
    r"(?P<status>connected|not connected|disabled|err-disabled)\s+"
    r"(?P<duplex>\S+)\s+"
    r"(?P<speed>\d+(?:\.\d+)?\s*(?:Gbps|Mbps)|-)\s+",
    re.IGNORECASE,
)
_IF_DESC_RE = re.compile(
    r"^\s*(?P<port>(?:Gi|Te|Fa|Ex|po|vlan)\d+(?:/\d+)*)\s+(?:up|down)\s+(?:up|down)(?:\s+(?P<desc>.+))?$",
    re.IGNORECASE,
)
_MAC_LINE_RE = re.compile(
    r"^\s*(\d+)\s+([0-9a-fA-F]{2}(?:[:-][0-9a-fA-F]{2}){5})\s+\S+\s+(?:\S+\s+)?((?:Gi|Te|Fa|Ex|po)\d+(?:/\d+)*)\s*$",
    re.IGNORECASE,
)
_ICX_LONG_IF_RE = re.compile(
    r"^(?:100|40|25|10|5|2\.5)?(?:Multi)?GigabitEthernet(\d+/\d+/\d+)$",
    re.IGNORECASE,
)


def _norm_mac(raw: str | None) -> str | None:
    if not raw:
        return None
    hex_only = re.sub(r"[^0-9a-fA-F]", "", raw).lower()
    if len(hex_only) != 12 or hex_only == "000000000000":
        return None
    return ":".join(hex_only[i : i + 2] for i in range(0, 12, 2))


def _parse_speed_mbps(token: str) -> int | None:
    tok = token.strip().lower()
    if not tok or tok == "-":
        return None
    m = re.match(r"^(\d+(?:\.\d+)?)\s*(gbps|mbps|g|m)$", tok)
    if not m:
        return None
    val = float(m.group(1))
    unit = m.group(2)
    return int(val * 1000) if unit.startswith("g") else int(val)


def _normalize_remote_port(raw: str) -> str:
    cleaned = raw.strip().strip("\"'").strip()
    m = _ICX_LONG_IF_RE.match(cleaned)
    if m:
        return m.group(1)
    return cleaned


def _parse_uptime_seconds(text: str) -> float | None:
    m = re.search(
        r"System Uptime\s*:\s*(?:(\d+)\s+days?,?\s*)?(?:(\d+)\s+hours?,?\s*)?(?:(\d+)\s+mins?)?",
        text,
        re.IGNORECASE,
    )
    if not m or not any(m.groups()):
        return None
    return float(
        int(m.group(1) or 0) * 86400
        + int(m.group(2) or 0) * 3600
        + int(m.group(3) or 0) * 60
    )


def _collect_trendnet_ssh_sync(target: DeviceTarget) -> DeviceFactSheet:
    """Connect over SSH using strictly read-only TRENDnet `show` commands."""
    port = int(target.optional_args.get("port", 22))
    secret = target.enable_password or target.optional_args.get("secret") or target.password or ""
    conn_params = {
        "device_type": "cisco_ios",
        "host": target.host,
        "port": port,
        "username": target.username or "",
        "password": target.password or "",
        "secret": secret,
        "conn_timeout": settings.device_timeout_seconds,
        "banner_timeout": 15,
        "auth_timeout": 15,
    }

    warnings: list[str] = []
    with ConnectHandler(**conn_params) as conn:
        def _show(cmd: str) -> str:
            try:
                return conn.send_command(cmd, read_timeout=20)
            except Exception as exc:  # noqa: BLE001
                warnings.append(f"{cmd}: {exc}")
                return ""

        sys_out = _show("show system information")
        if_out = _show("show interfaces status")
        desc_out = _show("show interfaces description")
        vlan_out = _show("show vlan")
        lldp_out = _show("show lldp neighbors detail")
        mac_out = _show("show mac-address-table")
        ip_out = _show("show ip interface")
        lag_out = _show("show etherchannel summary")

    # 1. System info
    def _sys_field(label: str) -> str:
        m = re.search(rf"{re.escape(label)}\s*:\s*(.+)", sys_out, re.IGNORECASE)
        return m.group(1).strip() if m else ""

    switch_name = _sys_field("Switch Name")
    hostname = switch_name or target.hostname
    model = target.model or switch_name or "TRENDnet Switch"
    os_version = _sys_field("Firmware Version")
    serial_number = _sys_field("Serial Nums")
    chassis_mac = _norm_mac(_sys_field("MAC Address"))
    uptime_seconds = _parse_uptime_seconds(sys_out)

    # 2. Interfaces from `show interfaces status` + `show interfaces description`
    ifaces: dict[str, InterfaceInfo] = {}
    for line in if_out.splitlines():
        m = _IF_STATUS_RE.match(line)
        if not m:
            continue
        pname = m.group("port")
        # Skip unused down port-channels (po1..po8) unless connected
        st = m.group("status").lower()
        if pname.lower().startswith("po") and st != "connected":
            continue
        ifaces[pname] = InterfaceInfo(
            name=pname,
            is_up=st == "connected",
            is_enabled=st not in ("disabled", "err-disabled"),
            speed_mbps=_parse_speed_mbps(m.group("speed")),
        )

    for line in desc_out.splitlines():
        dm = _IF_DESC_RE.match(line)
        if not dm:
            continue
        pname = dm.group("port")
        desc = (dm.group("desc") or "").strip()
        if pname in ifaces and desc:
            ifaces[pname].description = desc

    # 3. VLAN database (`show vlan`)
    vlans: list[VlanInfo] = []
    port_tagged: dict[str, set[int]] = defaultdict(set)
    port_untagged: dict[str, set[int]] = defaultdict(set)

    blocks = re.split(r"-{10,}", vlan_out)
    for block in blocks:
        vid_m = re.search(r"Vlan ID\s*:\s*(\d+)", block, re.IGNORECASE)
        if not vid_m:
            continue
        vid = int(vid_m.group(1))
        name_m = re.search(r"Name\s*:\s*(.+)", block, re.IGNORECASE)
        vname = name_m.group(1).strip() if name_m else f"VLAN {vid}"

        def _extract_port_list(field: str) -> list[str]:
            # Capture the field value and any indented continuation lines until the next `Key :` line
            m = re.search(
                rf"{re.escape(field)}\s*:\s*(.+?)(?=\n[A-Za-z][A-Za-z0-9 ]*\s*:|\Z)",
                block,
                re.IGNORECASE | re.DOTALL,
            )
            if not m:
                return []
            raw = m.group(1)
            if raw.strip().lower() == "none":
                return []
            return re.findall(r"(?:Gi|Te|Fa|Ex|po)\d+(?:/\d+)*", raw, re.IGNORECASE)

        members = _extract_port_list("Member Ports")
        untagged = set(_extract_port_list("Untagged Ports"))
        tagged = [p for p in members if p not in untagged]

        vlans.append(
            VlanInfo(
                vlan_id=vid,
                name=vname,
                interfaces=members,
                tagged_interfaces=tagged,
                untagged_interfaces=sorted(untagged),
            )
        )
        for p in tagged:
            port_tagged[p].add(vid)
        for p in untagged:
            port_untagged[p].add(vid)

    for pname, iface in ifaces.items():
        untagged_set = port_untagged.get(pname, set())
        tagged_set = port_tagged.get(pname, set())
        if untagged_set:
            # Prefer non-1 untagged VLAN if a port has both default VLAN 1 and a specific untagged VLAN
            non_default = sorted(v for v in untagged_set if v != 1)
            iface.access_vlan = non_default[0] if non_default else 1
            # Any additional untagged VLANs (e.g. default VLAN 1 alongside VLAN 60) stay recorded
            if len(untagged_set) > 1:
                tagged_set = tagged_set | (untagged_set - {iface.access_vlan})
        if tagged_set:
            iface.tagged_vlans = sorted(tagged_set)
            iface.is_trunk = True

    # 4. EtherChannel / LAG membership
    for line in lag_out.splitlines():
        lm = re.match(r"^\s*\d+\s+(Po\d+)\([^)]*\)\s+\S+\s+(.+)$", line, re.IGNORECASE)
        if lm:
            lag_name = lm.group(1)
            for member in re.findall(r"(?:Gi|Te|Fa|Ex)\d+(?:/\d+)*", lm.group(2), re.IGNORECASE):
                if member in ifaces:
                    ifaces[member].lag_member_of = lag_name

    # 5. Management SVI from `show ip interface`
    cur_svi: str | None = None
    cur_svi_up = False
    for line in ip_out.splitlines():
        sm = re.match(r"^\s*(vlan\d+)\s+is\s+(up|down),\s+line protocol is\s+(up|down)", line, re.IGNORECASE)
        if sm:
            cur_svi = sm.group(1)
            cur_svi_up = sm.group(2).lower() == "up" and sm.group(3).lower() == "up"
            continue
        im = re.search(r"Internet Address is\s+(\d+\.\d+\.\d+\.\d+/\d+)", line, re.IGNORECASE)
        if im and cur_svi:
            vid = int(cur_svi[4:]) if cur_svi[4:].isdigit() else None
            ifaces[cur_svi] = InterfaceInfo(
                name=cur_svi,
                description="Management SVI",
                is_up=cur_svi_up,
                mac_address=chassis_mac,
                ip_addresses=[im.group(1)],
                access_vlan=vid,
            )

    # 6. LLDP neighbors detail
    lldp_neighbors: list[LldpNeighbor] = []
    # Split blocks at each "Chassis Id SubType"
    lldp_chunks = re.split(r"(?=Chassis Id SubType\s*:)", lldp_out, flags=re.IGNORECASE)
    for chunk in lldp_chunks:
        if "Chassis Id SubType" not in chunk:
            continue
        local_m = re.search(r"Local Intf\s*:\s*(\S+)", chunk, re.IGNORECASE)
        if not local_m:
            continue
        local_if = local_m.group(1).strip()
        chassis_m = re.search(r"Chassis Id\s*:\s*(\S+)", chunk, re.IGNORECASE)
        port_id_m = re.search(r"Port Id\s*:\s*(.+)", chunk, re.IGNORECASE)
        port_desc_m = re.search(r"Port Description\s*:\s*(.+)", chunk, re.IGNORECASE)
        sys_name_m = re.search(r"System Name\s*:\s*(.+)", chunk, re.IGNORECASE)
        mgmt_ip_m = re.search(r"IPv4\s+(\d+\.\d+\.\d+\.\d+)", chunk, re.IGNORECASE)

        chassis = _norm_mac(chassis_m.group(1)) if chassis_m else None
        sys_name = sys_name_m.group(1).strip() if sys_name_m else ""
        if sys_name.lower() in ("not advertised", ""):
            sys_name = ""
        port_id = port_id_m.group(1).strip() if port_id_m else ""
        port_desc = port_desc_m.group(1).strip() if port_desc_m else ""
        if port_desc.lower() in ("not advertised", ""):
            port_desc = ""

        chosen_port = port_id
        if port_desc and (not chosen_port or _norm_mac(chosen_port) or _ICX_LONG_IF_RE.match(port_desc)):
            chosen_port = port_desc

        if sys_name or chassis:
            lldp_neighbors.append(
                LldpNeighbor(
                    local_interface=local_if,
                    remote_hostname=sys_name or (chassis or "unknown"),
                    remote_interface=_normalize_remote_port(chosen_port),
                    remote_chassis_id=chassis,
                    remote_management_ip=mgmt_ip_m.group(1) if mgmt_ip_m else None,
                )
            )

    # 7. MAC forwarding table
    mac_table: list[MacEntry] = []
    port_mac_counts: Counter[str] = Counter()
    for line in mac_out.splitlines():
        mm = _MAC_LINE_RE.match(line)
        if not mm:
            continue
        vid = int(mm.group(1))
        mac = _norm_mac(mm.group(2))
        pname = mm.group(3)
        if mac:
            mac_table.append(MacEntry(mac=mac, interface=pname, vlan_id=vid))
            port_mac_counts[pname] += 1

    # Attach chassis MAC onto an active physical port (preferring an LLDP port or top active port)
    # so neighbors resolving LLDP chassis IDs or MAC tables map directly to this switch.
    if chassis_mac:
        lldp_local = lldp_neighbors[0].local_interface if lldp_neighbors else None
        if lldp_local and lldp_local in ifaces:
            ifaces[lldp_local].mac_address = chassis_mac
        else:
            phys_up = [
                i for i in ifaces.values()
                if i.is_up and not i.name.lower().startswith(("vlan", "po"))
            ]
            if phys_up:
                phys_up.sort(key=lambda i: port_mac_counts.get(i.name, 0), reverse=True)
                phys_up[0].mac_address = chassis_mac

    return DeviceFactSheet(
        id=target.id,
        hostname=hostname,
        management_ip=target.host,
        driver_used="trendnet_ssh:cli",
        role=target.role,
        status=DeviceStatus.ONLINE,
        vendor=target.vendor or "TRENDnet",
        model=model,
        os_version=os_version,
        serial_number=serial_number,
        uptime_seconds=uptime_seconds,
        ha_group_id=target.ha_group,
        capabilities=["read_only_discovery", "trendnet_ssh_cli"],
        interfaces=list(ifaces.values()),
        lldp_neighbors=lldp_neighbors,
        vlans=sorted(vlans, key=lambda v: v.vlan_id),
        mac_table=mac_table,
        warnings=warnings,
    )


class TrendnetSshDriver:
    """Async wrapper around strictly read-only TRENDnet SSH collection."""

    name = "trendnet_ssh"

    async def discover(self, target: DeviceTarget) -> DeviceFactSheet:
        return await asyncio.to_thread(_collect_trendnet_ssh_sync, target)
