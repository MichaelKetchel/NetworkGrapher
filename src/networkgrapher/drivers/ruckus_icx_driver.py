"""Strictly read-only Ruckus / Brocade ICX (IronWare) SSH discovery driver."""

from __future__ import annotations

import asyncio
import ipaddress
import re
from collections import defaultdict

from netmiko import ConnectHandler

from networkgrapher.backup.collector import compare_running_vs_startup
from networkgrapher.config import settings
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

_IF_BRIEF_RE = re.compile(
    r"^(?P<port>\d+/\d+/\d+|mgmt\d+|ve\d+)\s+"
    r"(?P<link>Up|Down|Disabled|ErrDisabled|Dis)\s+"
    r"(?P<state>\S+)\s+"
    r"(?P<duplex>\S+)\s+"
    r"(?P<speed>\S+)\s+"
    r"(?P<trunk>\S+)\s+"
    r"(?P<tag>Yes|No)\s+"
    r"(?P<pvid>\S+)\s+"
    r"(?P<pri>\S+)\s+"
    r"(?P<mac>[0-9a-fA-F]{4}\.[0-9a-fA-F]{4}\.[0-9a-fA-F]{4}|None)"
    r"(?:\s+(?P<desc>.+?))?\s*$"
)
_PORT_VLAN_RE = re.compile(r"^PORT-VLAN\s+(\d+),\s+Name\s+([^,]+),", re.IGNORECASE)
_VLAN_PORTS_RE = re.compile(r"^\s*(Untagged|Tagged)\s+Ports:\s*\(U(\d+)/M(\d+)\)\s*(.+)$", re.IGNORECASE)
_POE_LINE_RE = re.compile(
    r"^\s*(\d+/\d+/\d+)\s+(On|Off)\s+(\S+)\s+(\d+)\s+(\d+)",
    re.IGNORECASE,
)
_MAC_LINE_RE = re.compile(
    r"^\s*([0-9a-fA-F]{4}\.[0-9a-fA-F]{4}\.[0-9a-fA-F]{4})\s+(\S+)\s+(\S+)\s+(\d+)\s*$"
)
_ARP_LINE_RE = re.compile(
    r"^\s*\d+\s+(\d+\.\d+\.\d+\.\d+)\s+([0-9a-fA-F]{4}\.[0-9a-fA-F]{4}\.[0-9a-fA-F]{4})\s+\S+\s+\S+\s+(\S+)"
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
    tok = token.strip().upper()
    if tok in ("NONE", "N/A", "AUTO", ""):
        return None
    m = re.match(r"^(\d+(?:\.\d+)?)(G|M)$", tok)
    if not m:
        return None
    val = float(m.group(1))
    return int(val * 1000) if m.group(2) == "G" else int(val)


def _normalize_icx_port(raw: str) -> str:
    cleaned = raw.strip().strip("\"'").strip()
    m = _ICX_LONG_IF_RE.match(cleaned)
    if m:
        return m.group(1)
    return cleaned


def _expand_icx_port_tokens(unit: str, slot: str, tail: str) -> list[str]:
    """Expand `(U1/M1) 7 8 10 to 12` into `['1/1/7', '1/1/8', '1/1/10', '1/1/11', '1/1/12']`."""
    tokens = tail.strip().split()
    ports: list[str] = []
    i = 0
    while i < len(tokens):
        if i + 2 < len(tokens) and tokens[i + 1].lower() == "to" and tokens[i].isdigit() and tokens[i + 2].isdigit():
            start, end = int(tokens[i]), int(tokens[i + 2])
            for p in range(start, end + 1):
                ports.append(f"{unit}/{slot}/{p}")
            i += 3
        elif tokens[i].isdigit():
            ports.append(f"{unit}/{slot}/{tokens[i]}")
            i += 1
        else:
            i += 1
    return ports


def _parse_uptime_seconds(text: str) -> float | None:
    m = re.search(
        r"uptime is\s+(?:(\d+)\s+day\(s\))?\s*(?:(\d+)\s+hour\(s\))?\s*(?:(\d+)\s+minute\(s\))?\s*(?:(\d+)\s+second\(s\))?",
        text,
        re.IGNORECASE,
    )
    if not m or not any(m.groups()):
        return None
    days = int(m.group(1) or 0)
    hours = int(m.group(2) or 0)
    mins = int(m.group(3) or 0)
    secs = int(m.group(4) or 0)
    return float(days * 86400 + hours * 3600 + mins * 60 + secs)


def _collect_ruckus_icx_sync(target: DeviceTarget) -> DeviceFactSheet:
    """Connect over SSH using strictly read-only IronWare `show` commands."""
    port = int(target.optional_args.get("port", 22))
    secret = target.enable_password or target.optional_args.get("secret") or target.password or ""
    conn_params = {
        "device_type": "ruckus_fastiron",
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
        prompt = conn.find_prompt().strip()
        if prompt.endswith(">") and secret:
            try:
                conn.enable()
                prompt = conn.find_prompt().strip()
            except Exception as exc:  # noqa: BLE001
                warnings.append(f"Could not enter enable mode (continuing unprivileged): {exc}")

        def _show(cmd: str) -> str:
            try:
                return conn.send_command(cmd, read_timeout=20)
            except Exception as exc:  # noqa: BLE001
                warnings.append(f"{cmd}: {exc}")
                return ""

        ver_out = _show("show version")
        if_out = _show("show interfaces brief")
        vlan_out = _show("show vlan")
        lag_out = _show("show lag brief")
        lldp_out = _show("show lldp neighbors detail")
        poe_out = _show("show inline power")
        stats_out = _show("show statistics brief")
        mac_out = _show("show mac-address")
        arp_out = _show("show arp")
        ip_out = _show("show ip")
        run_cfg = _show("show running-config")
        startup_cfg = _show("show configuration")
        has_unsaved_config = compare_running_vs_startup(run_cfg, startup_cfg)

    # 1. Hostname & version facts
    raw_host = re.sub(r"^(?:SSH|telnet)@", "", prompt, flags=re.IGNORECASE).rstrip("#>").strip()
    hostname = raw_host or target.hostname

    model_m = re.search(r"HW:\s*(?:Stackable\s+)?(\S+)", ver_out)
    sw_m = re.search(r"SW:\s*Version\s+(\S+)", ver_out)
    serial_m = re.search(r"Serial\s*#:\s*(\S+)", ver_out)
    model = model_m.group(1) if model_m else (target.model or "ICX Switch")
    os_version = sw_m.group(1) if sw_m else ""
    serial_number = serial_m.group(1) if serial_m else ""
    uptime_seconds = _parse_uptime_seconds(ver_out)

    # 2. Interfaces from `show interfaces brief`
    ifaces: dict[str, InterfaceInfo] = {}
    for line in if_out.splitlines():
        m = _IF_BRIEF_RE.match(line.strip())
        if not m:
            continue
        pname = m.group("port")
        link_state = m.group("link").lower()
        is_up = link_state == "up"
        is_enabled = link_state not in ("disabled", "dis", "errdisabled")
        speed_mbps = _parse_speed_mbps(m.group("speed"))
        is_tagged = m.group("tag").lower() == "yes"
        pvid_str = m.group("pvid")
        pvid = int(pvid_str) if pvid_str.isdigit() else None
        mac = _norm_mac(m.group("mac"))
        desc = (m.group("desc") or "").strip()
        if desc.lower() == "default":
            desc = ""

        ifaces[pname] = InterfaceInfo(
            name=pname,
            description=desc,
            is_up=is_up,
            is_enabled=is_enabled,
            speed_mbps=speed_mbps,
            mac_address=mac,
            access_vlan=pvid,
            is_trunk=is_tagged,
        )

    # 3. VLAN membership from `show vlan`
    vlans: list[VlanInfo] = []
    cur_vlan: VlanInfo | None = None
    port_tagged: dict[str, set[int]] = defaultdict(set)
    port_untagged: dict[str, int] = {}

    for line in vlan_out.splitlines():
        vm = _PORT_VLAN_RE.match(line.strip())
        if vm:
            vid = int(vm.group(1))
            vname = vm.group(2).strip()
            if vname in ("[None]", "None", ""):
                vname = f"VLAN {vid}"
            cur_vlan = VlanInfo(vlan_id=vid, name=vname)
            vlans.append(cur_vlan)
            continue

        if cur_vlan is not None:
            pm = _VLAN_PORTS_RE.match(line)
            if pm:
                kind = pm.group(1).lower()
                unit, slot, tail = pm.group(2), pm.group(3), pm.group(4)
                expanded = _expand_icx_port_tokens(unit, slot, tail)
                for p in expanded:
                    if p not in cur_vlan.interfaces:
                        cur_vlan.interfaces.append(p)
                    if kind == "tagged":
                        if p not in cur_vlan.tagged_interfaces:
                            cur_vlan.tagged_interfaces.append(p)
                        port_tagged[p].add(cur_vlan.vlan_id)
                    else:
                        if p not in cur_vlan.untagged_interfaces:
                            cur_vlan.untagged_interfaces.append(p)
                        port_untagged[p] = cur_vlan.vlan_id

    for pname, iface in ifaces.items():
        if pname in port_untagged:
            iface.access_vlan = port_untagged[pname]
        if pname in port_tagged:
            iface.tagged_vlans = sorted(port_tagged[pname])
            iface.is_trunk = True

    # 4. LAGs (if configured)
    for line in lag_out.splitlines():
        lm = re.match(r"^\s*(\S+)\s+(?:dynamic|static|keep-alive)\s+\S+\s+\S+\s+(\S+)\s+(.+)$", line, re.IGNORECASE)
        if lm:
            lag_name = f"lag-{lm.group(1)}"
            for tok in re.findall(r"\d+/\d+/\d+", lm.group(3)):
                if tok in ifaces:
                    ifaces[tok].lag_member_of = lag_name

    # 5. PoE watts from `show inline power`
    for line in poe_out.splitlines():
        pm = _POE_LINE_RE.match(line)
        if not pm:
            continue
        pname = pm.group(1)
        if pname not in ifaces:
            continue
        admin = pm.group(2).lower()
        consumed_mw = int(pm.group(4))
        ifaces[pname].poe_enabled = admin == "on"
        if consumed_mw > 0:
            ifaces[pname].poe_watts = round(consumed_mw / 1000.0, 2)

    # 5b. Per-port packet & error counters from `show statistics brief`
    # Format: Port  InPackets  OutPackets  InErrors  OutErrors
    for line in stats_out.splitlines():
        sm = re.match(r"^\s*(\d+/\d+/\d+)\s+(\d+)\s+(\d+)\s+(\d+)\s+(\d+)\b", line)
        if not sm:
            continue
        pname = sm.group(1)
        if pname not in ifaces:
            continue
        ifaces[pname].rx_packets = int(sm.group(2))
        ifaces[pname].tx_packets = int(sm.group(3))
        ifaces[pname].rx_errors = int(sm.group(4))
        ifaces[pname].tx_errors = int(sm.group(5))

    # 6. LLDP neighbors from `show lldp neighbors detail`
    lldp_neighbors: list[LldpNeighbor] = []
    cur_local_port: str | None = None
    cur_chassis: str | None = None
    cur_sys_name: str | None = None
    cur_port_id: str | None = None
    cur_port_desc: str | None = None
    cur_mgmt_ip: str | None = None

    def _flush_lldp() -> None:
        if not cur_local_port:
            return
        if not (cur_sys_name or cur_chassis):
            return
        # Prefer Port description when Port ID is a raw MAC address (common on Ruckus ICX)
        chosen_remote_if = cur_port_id or ""
        if cur_port_desc and (not chosen_remote_if or _norm_mac(chosen_remote_if)):
            chosen_remote_if = cur_port_desc
        elif cur_port_desc and _ICX_LONG_IF_RE.match(cur_port_desc.strip("\"' ")):
            chosen_remote_if = cur_port_desc
        lldp_neighbors.append(
            LldpNeighbor(
                local_interface=cur_local_port,
                remote_hostname=(cur_sys_name or cur_chassis or "unknown").strip(),
                remote_interface=_normalize_icx_port(chosen_remote_if),
                remote_chassis_id=_norm_mac(cur_chassis) or cur_chassis,
                remote_management_ip=cur_mgmt_ip,
            )
        )

    for raw_line in lldp_out.splitlines():
        line = raw_line.strip()
        lm = re.match(r"^Local port:\s*(\S+)", line, re.IGNORECASE)
        if lm:
            _flush_lldp()
            cur_local_port = _normalize_icx_port(lm.group(1))
            cur_chassis = cur_sys_name = cur_port_id = cur_port_desc = cur_mgmt_ip = None
            continue
        if not cur_local_port:
            continue
        if line.startswith("+ Chassis ID"):
            val = line.split(":", 1)[1].strip()
            cur_chassis = _norm_mac(val) or val
        elif line.startswith("+ Port ID"):
            cur_port_id = line.split(":", 1)[1].strip().strip("\"'")
        elif line.startswith("+ System name"):
            cur_sys_name = line.split(":", 1)[1].strip().strip("\"'")
        elif line.startswith("+ Port description"):
            cur_port_desc = line.split(":", 1)[1].strip().strip("\"'")
        elif line.startswith("+ Management address"):
            ip_m = re.search(r"(\d+\.\d+\.\d+\.\d+)", line)
            if ip_m:
                cur_mgmt_ip = ip_m.group(1)
    _flush_lldp()

    # 7. MAC forwarding table
    mac_table: list[MacEntry] = []
    for line in mac_out.splitlines():
        mm = _MAC_LINE_RE.match(line)
        if not mm:
            continue
        mac = _norm_mac(mm.group(1))
        if mac:
            mac_table.append(
                MacEntry(mac=mac, interface=_normalize_icx_port(mm.group(2)), vlan_id=int(mm.group(4)))
            )

    # 8. ARP table
    arp_table: list[ArpEntry] = []
    for line in arp_out.splitlines():
        am = _ARP_LINE_RE.match(line)
        if not am:
            continue
        mac = _norm_mac(am.group(2))
        if mac:
            arp_table.append(
                ArpEntry(ip=am.group(1), mac=mac, interface=_normalize_icx_port(am.group(3)))
            )

    # 9. Management IP & default gateway from `show ip`
    routes: list[RouteEntry] = []
    ip_m = re.search(r"Switch IP address:\s*(\d+\.\d+\.\d+\.\d+)", ip_out)
    mask_m = re.search(r"Subnet mask:\s*(\d+\.\d+\.\d+\.\d+)", ip_out)
    gw_m = re.search(r"Default router address:\s*(\d+\.\d+\.\d+\.\d+)", ip_out)
    if ip_m and mask_m:
        try:
            prefix = ipaddress.IPv4Network(f"0.0.0.0/{mask_m.group(1)}").prefixlen
            cidr = f"{ip_m.group(1)}/{prefix}"
            if "mgmt1" in ifaces:
                if cidr not in ifaces["mgmt1"].ip_addresses:
                    ifaces["mgmt1"].ip_addresses.append(cidr)
            else:
                ifaces["Vlan1"] = InterfaceInfo(
                    name="Vlan1",
                    description="Management Interface",
                    is_up=True,
                    ip_addresses=[cidr],
                    access_vlan=1,
                )
        except ValueError:
            pass
    if gw_m:
        routes.append(RouteEntry(destination="0.0.0.0/0", next_hop=gw_m.group(1), protocol="static"))

    return DeviceFactSheet(
        id=target.id,
        hostname=hostname,
        management_ip=target.host,
        driver_used="ruckus_icx:ssh",
        role=target.role,
        status=DeviceStatus.ONLINE,
        vendor=target.vendor or "Ruckus/Brocade",
        model=model,
        os_version=os_version,
        serial_number=serial_number,
        uptime_seconds=uptime_seconds,
        ha_group_id=target.ha_group,
        has_unsaved_config=has_unsaved_config,
        capabilities=["read_only_discovery", "ruckus_icx_ssh"],
        interfaces=list(ifaces.values()),
        lldp_neighbors=lldp_neighbors,
        vlans=sorted(vlans, key=lambda v: v.vlan_id),
        arp_table=arp_table,
        mac_table=mac_table,
        routes=routes,
        warnings=warnings,
    )


class RuckusIcxDriver:
    """Async wrapper around strictly read-only Ruckus/Brocade ICX SSH collection."""

    name = "ruckus_icx"

    async def discover(self, target: DeviceTarget) -> DeviceFactSheet:
        return await asyncio.to_thread(_collect_ruckus_icx_sync, target)
