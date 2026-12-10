"""Strictly read-only TP-Link JetStream / Omada Managed Switch SSH discovery driver."""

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
    r"^\s*(?P<port>(?:Te|Tw|Gi|Fa|Fo|Po)\d+(?:/\d+)*)\s+"
    r"(?P<status>LinkUp|LinkDown|Disabled)\s+"
    r"(?P<speed>\S+)\s+"
    r"(?P<duplex>\S+)\s+"
    r"(?P<flow>\S+)\s+"
    r"(?P<medium>\S+)"
    r"(?:\s+(?P<desc>.+?))?\s*$",
    re.IGNORECASE,
)
_SWITCHPORT_RE = re.compile(
    r"^\s*(?P<port>(?:Te|Tw|Gi|Fa|Fo|Po)\d+(?:/\d+)*)\s+"
    r"(?P<lag>\S+)\s+"
    r"(?P<type>Access|Trunk|General)\s+"
    r"(?P<pvid>\d+)\s+",
    re.IGNORECASE,
)
_POE_INFO_RE = re.compile(
    r"^\s*((?:Te|Tw|Gi|Fa)\d+(?:/\d+)*)\s+(\d+(?:\.\d+)?)\s+\d+\s+\d+(?:\.\d+)?\s+.+?\s+(ON|OFF)\s*$",
    re.IGNORECASE,
)
_MAC_LINE_RE = re.compile(
    r"^\s*([0-9a-fA-F]{2}(?:[:-][0-9a-fA-F]{2}){5})\s+(\d+)\s+(\S+)\s+(\S+)",
)
_IP_IF_RE = re.compile(
    r"^\s*(VLAN\d+|\S+)\s+(up|down)\s+(up|down)\s+\S+\s+(\d+\.\d+\.\d+\.\d+/\d+)",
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
    if tok in ("N/A", "NONE", "AUTO", ""):
        return None
    m = re.match(r"^(\d+(?:\.\d+)?)(G|M)$", tok)
    if not m:
        return None
    val = float(m.group(1))
    return int(val * 1000) if m.group(2) == "G" else int(val)


def _parse_uptime_seconds(text: str) -> float | None:
    m = re.search(
        r"Running Time\s*-\s*(\d+)\s+day\s*-\s*(\d+)\s+hour\s*-\s*(\d+)\s+min\s*-\s*(\d+)\s+sec",
        text,
        re.IGNORECASE,
    )
    if not m:
        return None
    return float(
        int(m.group(1)) * 86400
        + int(m.group(2)) * 3600
        + int(m.group(3)) * 60
        + int(m.group(4))
    )


def _collect_tplink_ssh_sync(target: DeviceTarget) -> DeviceFactSheet:
    """Connect over SSH using strictly read-only TP-Link JetStream `show` commands."""
    port = int(target.optional_args.get("port", 22))
    secret = target.enable_password or target.optional_args.get("secret") or target.password or ""
    conn_params = {
        "device_type": "tplink_jetstream",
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

        sys_out = _show("show system-info")
        if_out = _show("show interface status")
        sp_out = _show("show interface switchport")
        vlan_out = _show("show vlan brief")
        ip_out = _show("show ip interface brief")
        poe_out = _show("show power inline information interface")
        lldp_out = _show("show lldp neighbor-information")
        mac_out = _show("show mac address-table dynamic")

    # 1. System metadata
    def _sys_field(label: str) -> str:
        m = re.search(rf"{re.escape(label)}\s*-\s*(.+)", sys_out, re.IGNORECASE)
        return m.group(1).strip() if m else ""

    sys_name = _sys_field("System Name")
    hostname = sys_name or target.hostname
    hw_ver = _sys_field("Hardware Version")
    model = hw_ver.split()[0] if hw_ver else (target.model or "TP-Link Switch")
    os_version = _sys_field("Software Version")
    serial_number = _sys_field("Serial Number")
    chassis_mac = _norm_mac(_sys_field("Mac Address"))
    uptime_seconds = _parse_uptime_seconds(sys_out)

    # 2. Interfaces from `show interface status`
    ifaces: dict[str, InterfaceInfo] = {}
    for line in if_out.splitlines():
        m = _IF_STATUS_RE.match(line)
        if not m:
            continue
        pname = m.group("port")
        st = m.group("status").lower()
        ifaces[pname] = InterfaceInfo(
            name=pname,
            description=(m.group("desc") or "").strip(),
            is_up=st == "linkup",
            is_enabled=st != "disabled",
            speed_mbps=_parse_speed_mbps(m.group("speed")),
        )

    # 3. Switchport PVID / LAG / mode
    for line in sp_out.splitlines():
        sm = _SWITCHPORT_RE.match(line)
        if not sm:
            continue
        pname = sm.group("port")
        if pname not in ifaces:
            continue
        lag = sm.group("lag")
        if lag.upper() != "N/A":
            ifaces[pname].lag_member_of = lag
        ifaces[pname].access_vlan = int(sm.group("pvid"))
        if sm.group("type").lower() in ("trunk", "general"):
            ifaces[pname].is_trunk = True

    # 4. VLANs from `show vlan brief` (supports wrapped port lists)
    vlans: list[VlanInfo] = []
    port_vlans: dict[str, set[int]] = defaultdict(set)
    cur_vlan: VlanInfo | None = None
    for line in vlan_out.splitlines():
        vm = re.match(r"^\s*(\d+)\s+(\S.*?)\s+(active|suspend|inactive)\s*(.*)$", line, re.IGNORECASE)
        if vm:
            vid = int(vm.group(1))
            vname = vm.group(2).strip()
            ports_tail = vm.group(4)
            cur_vlan = VlanInfo(vlan_id=vid, name=vname)
            vlans.append(cur_vlan)
            for p in re.findall(r"(?:Te|Tw|Gi|Fa|Fo|Po)\d+(?:/\d+)*", ports_tail):
                if p not in cur_vlan.interfaces:
                    cur_vlan.interfaces.append(p)
                port_vlans[p].add(vid)
        elif cur_vlan is not None and re.match(r"^\s{10,}(?:Te|Tw|Gi|Fa|Fo|Po)\d+", line):
            for p in re.findall(r"(?:Te|Tw|Gi|Fa|Fo|Po)\d+(?:/\d+)*", line):
                if p not in cur_vlan.interfaces:
                    cur_vlan.interfaces.append(p)
                port_vlans[p].add(cur_vlan.vlan_id)

    for pname, vids in port_vlans.items():
        iface = ifaces.get(pname)
        if iface is None:
            continue
        pvid = iface.access_vlan
        tagged = sorted(v for v in vids if v != pvid)
        if tagged:
            iface.tagged_vlans = tagged
            iface.is_trunk = True

    # 5. Live PoE watts
    for line in poe_out.splitlines():
        pm = _POE_INFO_RE.match(line)
        if not pm:
            continue
        pname = pm.group(1)
        if pname not in ifaces:
            continue
        watts = float(pm.group(2))
        is_on = pm.group(3).upper() == "ON"
        ifaces[pname].poe_enabled = True
        if is_on and watts > 0:
            ifaces[pname].poe_watts = round(watts, 2)

    # 6. Management SVI from `show ip interface brief`
    for line in ip_out.splitlines():
        im = _IP_IF_RE.match(line)
        if not im:
            continue
        iname = im.group(1)
        is_up = im.group(2).lower() == "up" and im.group(3).lower() == "up"
        cidr = im.group(4)
        vid = int(iname[4:]) if iname.upper().startswith("VLAN") and iname[4:].isdigit() else None
        ifaces[iname] = InterfaceInfo(
            name=iname,
            description="Management SVI",
            is_up=is_up,
            mac_address=chassis_mac,
            ip_addresses=[cidr],
            access_vlan=vid,
        )

    # 7. LLDP neighbors (if enabled)
    lldp_neighbors: list[LldpNeighbor] = []
    if "global status of lldp: disable" not in lldp_out.lower():
        for line in lldp_out.splitlines():
            lm = re.match(
                r"^\s*((?:Te|Tw|Gi|Fa|Fo)\d+(?:/\d+)*)\s+(\S+)\s+(\S+)\s+(\S+)",
                line,
            )
            if lm:
                lldp_neighbors.append(
                    LldpNeighbor(
                        local_interface=lm.group(1),
                        remote_chassis_id=_norm_mac(lm.group(2)) or lm.group(2),
                        remote_interface=lm.group(3),
                        remote_hostname=lm.group(4),
                    )
                )

    # 8. MAC forwarding table
    mac_table: list[MacEntry] = []
    port_mac_counts: Counter[str] = Counter()
    for line in mac_out.splitlines():
        mm = _MAC_LINE_RE.match(line)
        if not mm:
            continue
        mac = _norm_mac(mm.group(1))
        vid = int(mm.group(2))
        pname = mm.group(3)
        if mac:
            mac_table.append(MacEntry(mac=mac, interface=pname, vlan_id=vid))
            port_mac_counts[pname] += 1

    # Assign chassis MAC to the active uplink physical port (preferring non-PoE, highest-speed
    # ports such as 10G SFP+ uplinks over PoE AP ports) so neighbors MAC-stitch cleanly when LLDP is off.
    if chassis_mac:
        phys_up = [
            i for i in ifaces.values()
            if i.is_up and not i.name.upper().startswith("VLAN")
        ]
        if phys_up:
            phys_up.sort(
                key=lambda i: (
                    0 if (i.poe_watts and i.poe_watts > 0) else 1,
                    i.speed_mbps or 0,
                    port_mac_counts.get(i.name, 0),
                ),
                reverse=True,
            )
            phys_up[0].mac_address = chassis_mac

    return DeviceFactSheet(
        id=target.id,
        hostname=hostname,
        management_ip=target.host,
        driver_used="tplink_ssh:jetstream",
        role=target.role,
        status=DeviceStatus.ONLINE,
        vendor=target.vendor or "TP-Link",
        model=model,
        os_version=os_version,
        serial_number=serial_number,
        uptime_seconds=uptime_seconds,
        ha_group_id=target.ha_group,
        capabilities=["read_only_discovery", "tplink_jetstream_ssh"],
        interfaces=list(ifaces.values()),
        lldp_neighbors=lldp_neighbors,
        vlans=sorted(vlans, key=lambda v: v.vlan_id),
        mac_table=mac_table,
        warnings=warnings,
    )


class TpLinkSshDriver:
    """Async wrapper around strictly read-only TP-Link JetStream SSH collection."""

    name = "tplink_ssh"

    async def discover(self, target: DeviceTarget) -> DeviceFactSheet:
        return await asyncio.to_thread(_collect_tplink_ssh_sync, target)
