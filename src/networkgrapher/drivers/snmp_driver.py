"""Universal read-only SNMP v2c discovery driver (IF-MIB, LLDP-MIB, BRIDGE/Q-BRIDGE-MIB, POWER-ETHERNET-MIB, IP-MIB)."""

from __future__ import annotations

import ipaddress
from collections import defaultdict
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
    MacEntry,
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
OID_IF_IN_OCTETS = "1.3.6.1.2.1.2.2.1.10"
OID_IF_IN_DISCARDS = "1.3.6.1.2.1.2.2.1.13"
OID_IF_IN_ERRORS = "1.3.6.1.2.1.2.2.1.14"
OID_IF_OUT_OCTETS = "1.3.6.1.2.1.2.2.1.16"
OID_IF_OUT_DISCARDS = "1.3.6.1.2.1.2.2.1.19"
OID_IF_OUT_ERRORS = "1.3.6.1.2.1.2.2.1.20"
OID_IF_NAME = "1.3.6.1.2.1.31.1.1.1.1"
OID_IF_HC_IN_OCTETS = "1.3.6.1.2.1.31.1.1.1.6"
OID_IF_HC_OUT_OCTETS = "1.3.6.1.2.1.31.1.1.1.10"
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

# BRIDGE-MIB & Q-BRIDGE-MIB (bridge port mapping, FDB MAC table, VLAN bitmaps)
OID_DOT1D_BASE_PORT_IFINDEX = "1.3.6.1.2.1.17.1.4.1.2"
OID_DOT1D_TP_FDB_PORT = "1.3.6.1.2.1.17.4.3.1.2"
OID_DOT1Q_TP_FDB_PORT = "1.3.6.1.2.1.17.7.1.2.2.1.2"
OID_DOT1Q_VLAN_FDB_ID = "1.3.6.1.2.1.17.7.1.4.2.1.3"
OID_DOT1Q_VLAN_CURRENT_EGRESS = "1.3.6.1.2.1.17.7.1.4.2.1.4"
OID_DOT1Q_VLAN_CURRENT_UNTAGGED = "1.3.6.1.2.1.17.7.1.4.2.1.5"
OID_DOT1Q_VLAN_NAME = "1.3.6.1.2.1.17.7.1.4.3.1.1"
OID_DOT1Q_VLAN_STATIC_EGRESS = "1.3.6.1.2.1.17.7.1.4.3.1.2"
OID_DOT1Q_VLAN_STATIC_UNTAGGED = "1.3.6.1.2.1.17.7.1.4.3.1.4"
OID_DOT1Q_PVID = "1.3.6.1.2.1.17.7.1.4.5.1.1"

# POWER-ETHERNET-MIB (RFC 3621) + optional per-port milliwatt extensions
OID_PETH_PSE_PORT_ADMIN = "1.3.6.1.2.1.105.1.1.1.3"
OID_PETH_PSE_PORT_STATUS = "1.3.6.1.2.1.105.1.1.1.6"
OID_CISCO_PSE_PORT_PWR_CONSUMPTION = "1.3.6.1.4.1.9.9.402.1.2.1.7"  # milliwatts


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


def decode_port_list(val: Any) -> set[int]:
    """Decode an RFC 4363 Q-BRIDGE-MIB PortList OCTET STRING into 1-based bridge port numbers.

    Bits are ordered MSB-first within each octet: byte 0 bit 7 = port 1, bit 0 = port 8, etc.
    """
    if val is None:
        return set()
    if isinstance(val, (bytes, bytearray)):
        raw = bytes(val)
    elif hasattr(val, "asOctets"):
        try:
            raw = bytes(val.asOctets())
        except Exception:  # noqa: BLE001
            raw = b""
    elif isinstance(val, str):
        cleaned = val.strip()
        if cleaned.lower().startswith("0x"):
            try:
                raw = bytes.fromhex(cleaned[2:])
            except ValueError:
                raw = cleaned.encode("latin-1", errors="ignore")
        else:
            raw = cleaned.encode("latin-1", errors="ignore")
    else:
        try:
            raw = bytes(val)
        except Exception:  # noqa: BLE001
            raw = b""

    ports: set[int] = set()
    for byte_idx, octet in enumerate(raw):
        if octet == 0:
            continue
        base_port = byte_idx * 8
        for bit_idx in range(8):
            if octet & (0x80 >> bit_idx):
                ports.add(base_port + bit_idx + 1)
    return ports


def _extract_vlan_id_from_suffix(suffix: str) -> int | None:
    """Extract VLAN ID from `<timeMark>.<vlanId>` (current) or `<vlanId>` (static) OID suffixes."""
    parts = suffix.split(".")
    tail = parts[-1] if parts else ""
    if tail.isdigit():
        vid = int(tail)
        if 1 <= vid <= 4094:
            return vid
    return None


def parse_snmp_vlan_bitmaps(
    vlan_names: dict[str, Any],
    egress_current: dict[str, Any],
    untagged_current: dict[str, Any],
    egress_static: dict[str, Any],
    untagged_static: dict[str, Any],
    bridge_port_to_ifidx: dict[int, str],
    idx_to_name: dict[str, str],
) -> tuple[list[VlanInfo], dict[str, set[int]], dict[str, set[int]]]:
    """Parse Q-BRIDGE-MIB egress & untagged PortList bitmaps into VLAN objects and per-ifIndex sets.

    Returns `(vlans, tagged_vlans_by_ifidx, untagged_vlans_by_ifidx)`.
    """
    egress_by_vid: dict[int, set[int]] = defaultdict(set)
    untagged_by_vid: dict[int, set[int]] = defaultdict(set)

    egress_src = egress_current or egress_static
    untagged_src = untagged_current or untagged_static

    for suffix, val in egress_src.items():
        vid = _extract_vlan_id_from_suffix(suffix)
        if vid is not None:
            egress_by_vid[vid] |= decode_port_list(val)

    for suffix, val in untagged_src.items():
        vid = _extract_vlan_id_from_suffix(suffix)
        if vid is not None:
            untagged_by_vid[vid] |= decode_port_list(val)

    name_by_vid: dict[int, str] = {}
    for suffix, vname_val in vlan_names.items():
        vid = _extract_vlan_id_from_suffix(suffix)
        if vid is not None:
            name_by_vid[vid] = str(vname_val).strip() or f"VLAN{vid}"

    all_vids = sorted(set(name_by_vid.keys()) | set(egress_by_vid.keys()) | set(untagged_by_vid.keys()))
    tagged_by_ifidx: dict[str, set[int]] = defaultdict(set)
    untagged_by_ifidx: dict[str, set[int]] = defaultdict(set)
    vlans: list[VlanInfo] = []

    for vid in all_vids:
        egress_bports = egress_by_vid.get(vid, set())
        untagged_bports = untagged_by_vid.get(vid, set())
        tagged_bports = egress_bports - untagged_bports

        tagged_names: list[str] = []
        untagged_names: list[str] = []
        all_names: list[str] = []

        for bp in sorted(egress_bports | untagged_bports):
            ifidx = bridge_port_to_ifidx.get(bp, str(bp))
            ifname = idx_to_name.get(ifidx)
            if not ifname:
                continue
            if ifname not in all_names:
                all_names.append(ifname)
            if bp in untagged_bports:
                untagged_by_ifidx[ifidx].add(vid)
                if ifname not in untagged_names:
                    untagged_names.append(ifname)
            if bp in tagged_bports:
                tagged_by_ifidx[ifidx].add(vid)
                if ifname not in tagged_names:
                    tagged_names.append(ifname)

        vlans.append(
            VlanInfo(
                vlan_id=vid,
                name=name_by_vid.get(vid, f"VLAN{vid}"),
                interfaces=all_names,
                tagged_interfaces=tagged_names,
                untagged_interfaces=untagged_names,
            )
        )

    return vlans, tagged_by_ifidx, untagged_by_ifidx


def parse_snmp_fdb_table(
    dot1q_fdb: dict[str, Any],
    dot1d_fdb: dict[str, Any],
    vlan_fdb_ids: dict[str, Any],
    bridge_port_to_ifidx: dict[int, str],
    idx_to_name: dict[str, str],
    iface_access_vlan: dict[str, int | None],
) -> list[MacEntry]:
    """Parse Q-BRIDGE-MIB (`dot1qTpFdbPort`) or BRIDGE-MIB (`dot1dTpFdbPort`) into MacEntry rows."""
    fdb_to_vlan: dict[int, int] = {}
    for suffix, fdb_val in vlan_fdb_ids.items():
        vid = _extract_vlan_id_from_suffix(suffix)
        if vid is not None and str(fdb_val).isdigit():
            fdb_to_vlan[int(fdb_val)] = vid

    entries: list[MacEntry] = []
    seen: set[tuple[str, str, int | None]] = set()

    if dot1q_fdb:
        # Suffix format: <fdbId>.<o1>.<o2>.<o3>.<o4>.<o5>.<o6>
        for suffix, bp_val in dot1q_fdb.items():
            parts = suffix.split(".")
            if len(parts) != 7 or not all(p.isdigit() for p in parts):
                continue
            if not str(bp_val).isdigit():
                continue
            bp = int(bp_val)
            if bp <= 0:
                continue
            fdb_id = int(parts[0])
            octets = [int(p) for p in parts[1:]]
            if any(o < 0 or o > 255 for o in octets):
                continue
            mac = ":".join(f"{o:02x}" for o in octets)
            ifidx = bridge_port_to_ifidx.get(bp, str(bp))
            ifname = idx_to_name.get(ifidx)
            if not ifname:
                continue
            vid = fdb_to_vlan.get(fdb_id) or (fdb_id if 1 <= fdb_id <= 4094 else iface_access_vlan.get(ifidx))
            key = (mac, ifname, vid)
            if key not in seen:
                seen.add(key)
                entries.append(MacEntry(mac=mac, interface=ifname, vlan_id=vid))
    elif dot1d_fdb:
        # Suffix format: <o1>.<o2>.<o3>.<o4>.<o5>.<o6>
        for suffix, bp_val in dot1d_fdb.items():
            parts = suffix.split(".")
            if len(parts) != 6 or not all(p.isdigit() for p in parts):
                continue
            if not str(bp_val).isdigit():
                continue
            bp = int(bp_val)
            if bp <= 0:
                continue
            octets = [int(p) for p in parts]
            if any(o < 0 or o > 255 for o in octets):
                continue
            mac = ":".join(f"{o:02x}" for o in octets)
            ifidx = bridge_port_to_ifidx.get(bp, str(bp))
            ifname = idx_to_name.get(ifidx)
            if not ifname:
                continue
            vid = iface_access_vlan.get(ifidx)
            key = (mac, ifname, vid)
            if key not in seen:
                seen.add(key)
                entries.append(MacEntry(mac=mac, interface=ifname, vlan_id=vid))

    return entries


def parse_snmp_poe_ports(
    peth_admin: dict[str, Any],
    peth_status: dict[str, Any],
    peth_mw: dict[str, Any],
    bridge_port_to_ifidx: dict[int, str],
    idx_to_name: dict[str, str],
) -> dict[str, tuple[bool | None, float | None]]:
    """Parse POWER-ETHERNET-MIB (RFC 3621) status & optional milliwatt draw keyed by ifIndex."""
    poe_by_ifidx: dict[str, tuple[bool | None, float | None]] = {}
    all_keys = set(peth_admin.keys()) | set(peth_status.keys()) | set(peth_mw.keys())

    for suffix in all_keys:
        # Suffix format: <groupIndex>.<portIndex>
        parts = suffix.split(".")
        if len(parts) < 2 or not parts[-1].isdigit():
            continue
        port_num = int(parts[-1])
        # Resolve PSE port index -> ifIndex via bridgePort map or direct ifIndex match
        ifidx = bridge_port_to_ifidx.get(port_num)
        if ifidx is None and str(port_num) in idx_to_name:
            ifidx = str(port_num)
        if ifidx is None:
            continue

        admin_val = str(peth_admin.get(suffix, "")).strip()
        status_val = str(peth_status.get(suffix, "")).strip()
        mw_raw = peth_mw.get(suffix)

        poe_enabled: bool | None = None
        if admin_val == "1" or status_val == "3":
            poe_enabled = True
        elif admin_val == "2":
            poe_enabled = False

        poe_watts: float | None = None
        if mw_raw is not None and str(mw_raw).isdigit():
            mw = int(mw_raw)
            if mw > 0:
                poe_watts = round(mw / 1000.0, 2)
                poe_enabled = True

        if poe_enabled is not None or poe_watts is not None:
            poe_by_ifidx[ifidx] = (poe_enabled, poe_watts)

    return poe_by_ifidx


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
            if_hc_in_octets = await _snmp_walk(engine, auth, transport, OID_IF_HC_IN_OCTETS)
            if_hc_out_octets = await _snmp_walk(engine, auth, transport, OID_IF_HC_OUT_OCTETS)
            if_in_octets = {} if if_hc_in_octets else await _snmp_walk(engine, auth, transport, OID_IF_IN_OCTETS)
            if_out_octets = {} if if_hc_out_octets else await _snmp_walk(engine, auth, transport, OID_IF_OUT_OCTETS)
            if_in_errors = await _snmp_walk(engine, auth, transport, OID_IF_IN_ERRORS)
            if_out_errors = await _snmp_walk(engine, auth, transport, OID_IF_OUT_ERRORS)
            if_in_discards = await _snmp_walk(engine, auth, transport, OID_IF_IN_DISCARDS)
            if_out_discards = await _snmp_walk(engine, auth, transport, OID_IF_OUT_DISCARDS)

            ip_if_idx = await _snmp_walk(engine, auth, transport, OID_IP_AD_ENT_IF_INDEX)
            ip_netmask = await _snmp_walk(engine, auth, transport, OID_IP_AD_ENT_NETMASK)
            arp_phys = await _snmp_walk(engine, auth, transport, OID_ARP_PHYS_ADDR)

            lldp_loc_port = await _snmp_walk(engine, auth, transport, OID_LLDP_LOC_PORT_ID)
            lldp_loc_desc = await _snmp_walk(engine, auth, transport, OID_LLDP_LOC_PORT_DESC)
            lldp_rem_sys = await _snmp_walk(engine, auth, transport, OID_LLDP_REM_SYS_NAME)
            lldp_rem_port = await _snmp_walk(engine, auth, transport, OID_LLDP_REM_PORT_ID)
            lldp_rem_desc = await _snmp_walk(engine, auth, transport, OID_LLDP_REM_PORT_DESC)
            lldp_rem_chassis = await _snmp_walk(engine, auth, transport, OID_LLDP_REM_CHASSIS_ID)

            bridge_port_ifidx_raw = await _snmp_walk(engine, auth, transport, OID_DOT1D_BASE_PORT_IFINDEX)
            vlan_names = await _snmp_walk(engine, auth, transport, OID_DOT1Q_VLAN_NAME)
            vlan_fdb_ids = await _snmp_walk(engine, auth, transport, OID_DOT1Q_VLAN_FDB_ID)
            vlan_egress_cur = await _snmp_walk(engine, auth, transport, OID_DOT1Q_VLAN_CURRENT_EGRESS)
            vlan_untagged_cur = await _snmp_walk(engine, auth, transport, OID_DOT1Q_VLAN_CURRENT_UNTAGGED)
            vlan_egress_static = (
                {} if vlan_egress_cur else await _snmp_walk(engine, auth, transport, OID_DOT1Q_VLAN_STATIC_EGRESS)
            )
            vlan_untagged_static = (
                {} if vlan_untagged_cur else await _snmp_walk(engine, auth, transport, OID_DOT1Q_VLAN_STATIC_UNTAGGED)
            )
            port_pvids = await _snmp_walk(engine, auth, transport, OID_DOT1Q_PVID)

            dot1q_fdb = await _snmp_walk(engine, auth, transport, OID_DOT1Q_TP_FDB_PORT)
            dot1d_fdb = {} if dot1q_fdb else await _snmp_walk(engine, auth, transport, OID_DOT1D_TP_FDB_PORT)

            peth_admin = await _snmp_walk(engine, auth, transport, OID_PETH_PSE_PORT_ADMIN)
            peth_status = await _snmp_walk(engine, auth, transport, OID_PETH_PSE_PORT_STATUS)
            peth_mw = await _snmp_walk(engine, auth, transport, OID_CISCO_PSE_PORT_PWR_CONSUMPTION)
        finally:
            engine.close_dispatcher()

        # Map dot1dBasePort (bridge port) -> ifIndex (many switches use non-1:1 ifIndex numbering)
        bridge_port_to_ifidx: dict[int, str] = {}
        for bp_str, ifidx_val in bridge_port_ifidx_raw.items():
            if bp_str.isdigit() and str(ifidx_val).isdigit():
                bridge_port_to_ifidx[int(bp_str)] = str(ifidx_val)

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

        # Map interface index -> name first so VLAN bitmaps, FDB, and PoE resolve cleanly
        idx_to_name: dict[str, str] = {}
        all_indices = sorted(set(if_name.keys()) | set(if_descr.keys()), key=lambda s: int(s) if s.isdigit() else 0)
        for idx in all_indices:
            idx_to_name[idx] = str(if_name.get(idx) or if_descr.get(idx) or f"if{idx}").strip()

        # Map PVID by ifIndex (dot1qPvid is keyed by dot1dBasePort)
        pvid_by_ifidx: dict[str, int] = {}
        for bp_str, pvid_val in port_pvids.items():
            if not str(pvid_val).isdigit():
                continue
            vid = int(pvid_val)
            if not (1 <= vid <= 4094):
                continue
            target_idx = bridge_port_to_ifidx.get(int(bp_str), bp_str) if bp_str.isdigit() else bp_str
            pvid_by_ifidx[target_idx] = vid

        vlans, tagged_by_ifidx, untagged_by_ifidx = parse_snmp_vlan_bitmaps(
            vlan_names=vlan_names,
            egress_current=vlan_egress_cur,
            untagged_current=vlan_untagged_cur,
            egress_static=vlan_egress_static,
            untagged_static=vlan_untagged_static,
            bridge_port_to_ifidx=bridge_port_to_ifidx,
            idx_to_name=idx_to_name,
        )

        poe_by_ifidx = parse_snmp_poe_ports(
            peth_admin=peth_admin,
            peth_status=peth_status,
            peth_mw=peth_mw,
            bridge_port_to_ifidx=bridge_port_to_ifidx,
            idx_to_name=idx_to_name,
        )

        interfaces: list[InterfaceInfo] = []
        iface_access_vlan: dict[str, int | None] = {}
        for idx in all_indices:
            name = idx_to_name[idx]

            high_spd = int(if_high_speed[idx]) if idx in if_high_speed else 0
            low_spd = int(if_speed[idx]) // 1_000_000 if idx in if_speed else 0
            speed_mbps = high_spd or low_spd or None

            access_vlan = pvid_by_ifidx.get(idx)
            untagged_set = untagged_by_ifidx.get(idx, set())
            if access_vlan is None and len(untagged_set) == 1:
                access_vlan = next(iter(untagged_set))
            tagged_vlans = sorted(tagged_by_ifidx.get(idx, set()))
            is_trunk = bool(tagged_vlans) or len(untagged_set | set(tagged_vlans)) > 1
            iface_access_vlan[idx] = access_vlan

            poe_enabled, poe_watts = poe_by_ifidx.get(idx, (None, None))

            def _cnt(primary: dict[str, Any], fallback: dict[str, Any] | None = None) -> int | None:
                raw_v = primary.get(idx)
                if raw_v is None and fallback:
                    raw_v = fallback.get(idx)
                if raw_v is None:
                    return None
                try:
                    return int(raw_v)
                except (ValueError, TypeError):
                    return None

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
                    tagged_vlans=tagged_vlans,
                    is_trunk=is_trunk,
                    poe_enabled=poe_enabled,
                    poe_watts=poe_watts,
                    rx_bytes=_cnt(if_hc_in_octets, if_in_octets),
                    tx_bytes=_cnt(if_hc_out_octets, if_out_octets),
                    rx_errors=_cnt(if_in_errors),
                    tx_errors=_cnt(if_out_errors),
                    rx_drops=_cnt(if_in_discards),
                    tx_drops=_cnt(if_out_discards),
                )
            )

        mac_table = parse_snmp_fdb_table(
            dot1q_fdb=dot1q_fdb,
            dot1d_fdb=dot1d_fdb,
            vlan_fdb_ids=vlan_fdb_ids,
            bridge_port_to_ifidx=bridge_port_to_ifidx,
            idx_to_name=idx_to_name,
            iface_access_vlan=iface_access_vlan,
        )

        # Parse LLDP neighbors (suffix format: <timeMark>.<localPortNum>.<remIndex>)
        lldp_neighbors: list[LldpNeighbor] = []
        for suffix, sys_val in lldp_rem_sys.items():
            parts = suffix.split(".")
            local_port_num = parts[1] if len(parts) >= 2 else ""
            fallback_idx = (
                bridge_port_to_ifidx.get(int(local_port_num), local_port_num)
                if local_port_num.isdigit()
                else local_port_num
            )
            local_name = _safe_snmp_port_name(
                lldp_loc_port.get(local_port_num),
                lldp_loc_desc.get(local_port_num),
                fallback=idx_to_name.get(fallback_idx) or f"port-{local_port_num}",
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
            mac_table=mac_table,
            warnings=warnings,
        )
