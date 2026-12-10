"""Universal read-only SNMP v2c discovery driver (IF-MIB, LLDP-MIB, Q-BRIDGE-MIB, IP-MIB)."""

from __future__ import annotations

import ipaddress
from typing import Any

from pysnmp.hlapi.v3arch.asyncio import (
    CommunityData,
    ContextData,
    ObjectIdentity,
    ObjectType,
    SnmpEngine,
    UdpTransportTarget,
    get_cmd,
    walk_cmd,
)

from networkgrapher.config import settings
from networkgrapher.models.site import DeviceTarget
from networkgrapher.models.topology import (
    ArpEntry,
    DeviceFactSheet,
    DeviceStatus,
    InterfaceInfo,
    LldpNeighbor,
    VlanInfo,
)

# Standard IEEE/IETF OIDs (strictly read-only GET / WALK)
OID_SYS_DESCR = "1.3.6.1.2.1.1.1.0"
OID_SYS_UPTIME = "1.3.6.1.2.1.1.3.0"
OID_SYS_NAME = "1.3.6.1.2.1.1.5.0"

OID_IF_DESCR = "1.3.6.1.2.1.2.2.1.2"
OID_IF_SPEED = "1.3.6.1.2.1.2.2.1.5"
OID_IF_PHYS_ADDR = "1.3.6.1.2.1.2.2.1.6"
OID_IF_ADMIN_STATUS = "1.3.6.1.2.1.2.2.1.7"
OID_IF_OPER_STATUS = "1.3.6.1.2.1.2.2.1.8"
OID_IF_NAME = "1.3.6.1.2.1.31.1.1.1.1"
OID_IF_HIGH_SPEED = "1.3.6.1.2.1.31.1.1.1.15"
OID_IF_ALIAS = "1.3.6.1.2.1.31.1.1.1.18"

OID_IP_AD_ENT_IF_INDEX = "1.3.6.1.2.1.4.20.1.2"
OID_IP_AD_ENT_NETMASK = "1.3.6.1.2.1.4.20.1.3"
OID_ARP_PHYS_ADDR = "1.3.6.1.2.1.4.22.1.2"

OID_LLDP_LOC_PORT_ID = "1.0.8802.1.1.2.1.3.7.1.3"
OID_LLDP_LOC_PORT_DESC = "1.0.8802.1.1.2.1.3.7.1.4"
OID_LLDP_REM_CHASSIS_ID = "1.0.8802.1.1.2.1.4.1.1.5"
OID_LLDP_REM_PORT_ID = "1.0.8802.1.1.2.1.4.1.1.7"
OID_LLDP_REM_PORT_DESC = "1.0.8802.1.1.2.1.4.1.1.8"
OID_LLDP_REM_SYS_NAME = "1.0.8802.1.1.2.1.4.1.1.9"

OID_DOT1Q_VLAN_NAME = "1.3.6.1.2.1.17.7.1.4.3.1.1"
OID_DOT1Q_PVID = "1.3.6.1.2.1.17.7.1.4.5.1.1"


def _format_mac(val: Any) -> str | None:
    try:
        raw = bytes(val)
    except Exception:  # noqa: BLE001
        return None
    if len(raw) != 6:
        return None
    return ":".join(f"{b:02x}" for b in raw)


def _safe_snmp_port_name(port_id_val: Any, port_desc_val: Any, fallback: str = "") -> str:
    """Return a clean printable port name, avoiding binary MAC-encoded LLDP port IDs."""
    for candidate in (port_id_val, port_desc_val):
        if candidate is None:
            continue
        try:
            raw = bytes(candidate)
        except Exception:  # noqa: BLE001
            raw = str(candidate).encode("utf-8", errors="ignore")
        if raw and all(32 <= b < 127 for b in raw):
            text = raw.decode("ascii").strip().strip("\"'")
            if text:
                return text
    if port_desc_val is not None:
        text = str(port_desc_val).strip()
        if text and all(32 <= ord(ch) < 127 for ch in text):
            return text
    return fallback or _format_mac(port_id_val) or ""


async def _snmp_get(
    engine: SnmpEngine,
    auth: CommunityData,
    transport: UdpTransportTarget,
    oids: list[str],
) -> dict[str, Any]:
    error_indication, error_status, _, var_binds = await get_cmd(
        engine,
        auth,
        transport,
        ContextData(),
        *(ObjectType(ObjectIdentity(oid)) for oid in oids),
    )
    if error_indication:
        raise RuntimeError(str(error_indication))
    if error_status:
        raise RuntimeError(error_status.prettyPrint())
    return {str(oid): val for oid, val in var_binds}


async def _snmp_walk(
    engine: SnmpEngine,
    auth: CommunityData,
    transport: UdpTransportTarget,
    base_oid: str,
) -> dict[str, Any]:
    results: dict[str, Any] = {}
    prefix = base_oid + "."
    async for error_indication, error_status, _, var_binds in walk_cmd(
        engine,
        auth,
        transport,
        ContextData(),
        ObjectType(ObjectIdentity(base_oid)),
        lexicographicMode=False,
    ):
        if error_indication or error_status:
            break
        for oid, val in var_binds:
            oid_str = str(oid)
            if oid_str.startswith(prefix):
                suffix = oid_str[len(prefix) :]
                results[suffix] = val
    return results


class SnmpDriver:
    """Universal read-only SNMP v2c fallback for switches and firewalls."""

    name = "snmp"

    async def discover(self, target: DeviceTarget) -> DeviceFactSheet:
        community = target.snmp_community or "public"
        engine = SnmpEngine()
        auth = CommunityData(community, mpModel=1)  # SNMPv2c
        transport = await UdpTransportTarget.create(
            (target.host, target.snmp_port),
            timeout=min(settings.device_timeout_seconds, 5),
            retries=1,
        )
        warnings: list[str] = []

        try:
            sys_vals = await _snmp_get(
                engine, auth, transport, [OID_SYS_NAME, OID_SYS_DESCR, OID_SYS_UPTIME]
            )
            sys_name = str(sys_vals.get(OID_SYS_NAME) or target.hostname).strip() or target.hostname
            sys_descr = str(sys_vals.get(OID_SYS_DESCR) or "").strip()
            try:
                uptime_sec = float(int(sys_vals.get(OID_SYS_UPTIME, 0))) / 100.0
            except Exception:  # noqa: BLE001
                uptime_sec = None

            if_descr = await _snmp_walk(engine, auth, transport, OID_IF_DESCR)
            if_name = await _snmp_walk(engine, auth, transport, OID_IF_NAME)
            if_alias = await _snmp_walk(engine, auth, transport, OID_IF_ALIAS)
            if_oper = await _snmp_walk(engine, auth, transport, OID_IF_OPER_STATUS)
            if_admin = await _snmp_walk(engine, auth, transport, OID_IF_ADMIN_STATUS)
            if_speed = await _snmp_walk(engine, auth, transport, OID_IF_SPEED)
            if_high_speed = await _snmp_walk(engine, auth, transport, OID_IF_HIGH_SPEED)
            if_phys = await _snmp_walk(engine, auth, transport, OID_IF_PHYS_ADDR)

            ip_if_idx = await _snmp_walk(engine, auth, transport, OID_IP_AD_ENT_IF_INDEX)
            ip_netmask = await _snmp_walk(engine, auth, transport, OID_IP_AD_ENT_NETMASK)
            arp_phys = await _snmp_walk(engine, auth, transport, OID_ARP_PHYS_ADDR)

            lldp_loc_port = await _snmp_walk(engine, auth, transport, OID_LLDP_LOC_PORT_ID)
            lldp_loc_desc = await _snmp_walk(engine, auth, transport, OID_LLDP_LOC_PORT_DESC)
            lldp_rem_sys = await _snmp_walk(engine, auth, transport, OID_LLDP_REM_SYS_NAME)
            lldp_rem_port = await _snmp_walk(engine, auth, transport, OID_LLDP_REM_PORT_ID)
            lldp_rem_desc = await _snmp_walk(engine, auth, transport, OID_LLDP_REM_PORT_DESC)
            lldp_rem_chassis = await _snmp_walk(engine, auth, transport, OID_LLDP_REM_CHASSIS_ID)

            vlan_names = await _snmp_walk(engine, auth, transport, OID_DOT1Q_VLAN_NAME)
            port_pvids = await _snmp_walk(engine, auth, transport, OID_DOT1Q_PVID)
        finally:
            engine.close_dispatcher()

        # Map IPv4 addresses by ifIndex
        ips_by_ifidx: dict[str, list[str]] = {}
        for ip_addr, idx_val in ip_if_idx.items():
            idx = str(idx_val)
            mask = str(ip_netmask.get(ip_addr) or "255.255.255.0")
            try:
                iface_net = ipaddress.IPv4Interface(f"{ip_addr}/{mask}")
                ips_by_ifidx.setdefault(idx, []).append(str(iface_net))
            except ValueError:
                continue

        # Map interface index -> name
        idx_to_name: dict[str, str] = {}
        interfaces: list[InterfaceInfo] = []
        all_indices = sorted(set(if_name.keys()) | set(if_descr.keys()), key=lambda s: int(s) if s.isdigit() else 0)
        for idx in all_indices:
            name = str(if_name.get(idx) or if_descr.get(idx) or f"if{idx}").strip()
            idx_to_name[idx] = name

            high_spd = int(if_high_speed[idx]) if idx in if_high_speed else 0
            low_spd = int(if_speed[idx]) // 1_000_000 if idx in if_speed else 0
            speed_mbps = high_spd or low_spd or None

            pvid_val = port_pvids.get(idx)
            access_vlan = int(pvid_val) if pvid_val is not None and str(pvid_val).isdigit() else None

            interfaces.append(
                InterfaceInfo(
                    name=name,
                    description=str(if_alias.get(idx) or "").strip(),
                    is_up=str(if_oper.get(idx)) == "1",
                    is_enabled=str(if_admin.get(idx, "1")) == "1",
                    speed_mbps=speed_mbps,
                    mac_address=_format_mac(if_phys.get(idx)),
                    ip_addresses=ips_by_ifidx.get(idx, []),
                    access_vlan=access_vlan,
                )
            )

        # Parse LLDP neighbors (suffix format: <timeMark>.<localPortNum>.<remIndex>)
        lldp_neighbors: list[LldpNeighbor] = []
        for suffix, sys_val in lldp_rem_sys.items():
            parts = suffix.split(".")
            local_port_num = parts[1] if len(parts) >= 2 else ""
            local_name = _safe_snmp_port_name(
                lldp_loc_port.get(local_port_num),
                lldp_loc_desc.get(local_port_num),
                fallback=idx_to_name.get(local_port_num) or f"port-{local_port_num}",
            )
            remote_host = str(sys_val).strip()
            remote_port = _safe_snmp_port_name(
                lldp_rem_port.get(suffix),
                lldp_rem_desc.get(suffix),
            )
            chassis_raw = lldp_rem_chassis.get(suffix)
            chassis = _format_mac(chassis_raw) or (str(chassis_raw).strip() if chassis_raw else None)
            if remote_host or chassis:
                lldp_neighbors.append(
                    LldpNeighbor(
                        local_interface=local_name,
                        remote_hostname=remote_host or (chassis or "unknown"),
                        remote_interface=remote_port,
                        remote_chassis_id=chassis,
                    )
                )

        # Parse VLANs
        vlans: list[VlanInfo] = []
        for vid_str, vname_val in vlan_names.items():
            if vid_str.isdigit():
                vlans.append(VlanInfo(vlan_id=int(vid_str), name=str(vname_val).strip() or f"VLAN{vid_str}"))

        # Parse ARP table (suffix format: <ifIndex>.<a.b.c.d>)
        arp_table: list[ArpEntry] = []
        for suffix, mac_val in arp_phys.items():
            parts = suffix.split(".", 1)
            if len(parts) == 2:
                idx, ip_str = parts
                mac = _format_mac(mac_val)
                if mac:
                    arp_table.append(
                        ArpEntry(interface=idx_to_name.get(idx, f"if{idx}"), ip=ip_str, mac=mac)
                    )

        if not lldp_neighbors:
            warnings.append("No LLDP neighbors returned via SNMP (verify LLDP-MIB is enabled on device).")

        return DeviceFactSheet(
            id=target.id,
            hostname=sys_name,
            management_ip=target.host,
            driver_used="snmp:v2c",
            role=target.role,
            status=DeviceStatus.ONLINE,
            vendor=target.vendor or "SNMP Device",
            model=target.model or (sys_descr[:60] if sys_descr else "Unknown"),
            os_version=sys_descr[:120],
            uptime_seconds=uptime_sec,
            capabilities=["read_only_discovery", "snmp_v2c"],
            interfaces=interfaces,
            lldp_neighbors=lldp_neighbors,
            vlans=sorted(vlans, key=lambda v: v.vlan_id),
            arp_table=arp_table,
            warnings=warnings,
        )
