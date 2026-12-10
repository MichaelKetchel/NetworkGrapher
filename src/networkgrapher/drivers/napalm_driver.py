"""Strictly read-only NAPALM discovery adapter (Arista EOS, IOS, Junos, community drivers)."""

from __future__ import annotations

import asyncio
from typing import Any

from napalm import get_network_driver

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


def _safe_call(conn: Any, method_name: str, warnings: list[str], default: Any) -> Any:
    """Invoke a read-only NAPALM getter safely, recording a warning if unsupported."""
    if not method_name.startswith("get_"):
        raise PermissionError(f"Refusing non-getter NAPALM method {method_name!r} in read-only mode.")
    getter = getattr(conn, method_name, None)
    if getter is None:
        warnings.append(f"NAPALM driver does not expose {method_name}()")
        return default
    try:
        return getter()
    except NotImplementedError:
        warnings.append(f"{method_name}() is not implemented for this NAPALM driver")
        return default
    except Exception as exc:  # noqa: BLE001
        warnings.append(f"{method_name}() failed: {exc}")
        return default


def _collect_napalm_sync(target: DeviceTarget) -> DeviceFactSheet:
    """Run blocking NAPALM read-only getters in a worker thread."""
    napalm_name = target.napalm_driver or "eos"
    driver_cls = get_network_driver(napalm_name)
    warnings: list[str] = []

    optional_args = dict(target.optional_args)
    conn = driver_cls(
        hostname=target.host,
        username=target.username or "",
        password=target.password or "",
        timeout=settings.device_timeout_seconds,
        optional_args=optional_args,
    )

    conn.open()
    try:
        facts: dict[str, Any] = _safe_call(conn, "get_facts", warnings, {})
        raw_ifaces: dict[str, Any] = _safe_call(conn, "get_interfaces", warnings, {})
        raw_ips: dict[str, Any] = _safe_call(conn, "get_interfaces_ip", warnings, {})
        raw_lldp_detail: dict[str, list[dict[str, Any]]] = _safe_call(
            conn, "get_lldp_neighbors_detail", warnings, {}
        )
        raw_lldp_simple: dict[str, list[dict[str, Any]]] = (
            {} if raw_lldp_detail else _safe_call(conn, "get_lldp_neighbors", warnings, {})
        )
        raw_vlans: dict[str, dict[str, Any]] = _safe_call(conn, "get_vlans", warnings, {})
        raw_arp: list[dict[str, Any]] = _safe_call(conn, "get_arp_table", warnings, [])
        raw_mac: list[dict[str, Any]] = _safe_call(conn, "get_mac_address_table", warnings, [])
        raw_counters: dict[str, dict[str, Any]] = _safe_call(
            conn, "get_interfaces_counters", warnings, {}
        )
    finally:
        conn.close()

    # Build VLAN membership map per interface
    vlans: list[VlanInfo] = []
    iface_vlans: dict[str, list[int]] = {}
    for vid_str, vdata in raw_vlans.items():
        try:
            vid = int(vid_str)
        except ValueError:
            continue
        v_ifaces = [str(i) for i in vdata.get("interfaces", [])]
        vlans.append(
            VlanInfo(
                vlan_id=vid,
                name=str(vdata.get("name", f"VLAN{vid}")),
                interfaces=v_ifaces,
            )
        )
        for if_name in v_ifaces:
            iface_vlans.setdefault(if_name, []).append(vid)

    # Normalize interfaces
    interfaces: list[InterfaceInfo] = []
    for if_name, idata in raw_ifaces.items():
        cidrs: list[str] = []
        ip_entry = raw_ips.get(if_name, {})
        for family in ("ipv4", "ipv6"):
            for ip_addr, meta in (ip_entry.get(family) or {}).items():
                prefix = meta.get("prefix_length")
                if prefix is not None:
                    cidrs.append(f"{ip_addr}/{prefix}")

        raw_speed = idata.get("speed")
        speed_mbps = int(raw_speed) if isinstance(raw_speed, (int, float)) and raw_speed > 0 else None

        member_vlans = sorted(set(iface_vlans.get(if_name, [])))
        is_trunk = len(member_vlans) > 1
        access_vlan = member_vlans[0] if len(member_vlans) == 1 else None
        tagged_vlans = member_vlans if is_trunk else []

        mac = str(idata.get("mac_address") or "").strip().lower() or None
        cnt = raw_counters.get(if_name) or {}

        def _nc(key: str) -> int | None:
            v = cnt.get(key)
            return int(v) if isinstance(v, (int, float)) and v >= 0 else None

        rx_p = [v for v in (_nc("rx_unicast_packets"), _nc("rx_multicast_packets"), _nc("rx_broadcast_packets")) if v is not None]
        tx_p = [v for v in (_nc("tx_unicast_packets"), _nc("tx_multicast_packets"), _nc("tx_broadcast_packets")) if v is not None]

        interfaces.append(
            InterfaceInfo(
                name=if_name,
                description=str(idata.get("description") or ""),
                is_up=bool(idata.get("is_up", False)),
                is_enabled=bool(idata.get("is_enabled", True)),
                speed_mbps=speed_mbps,
                mac_address=mac,
                ip_addresses=cidrs,
                access_vlan=access_vlan,
                tagged_vlans=tagged_vlans,
                is_trunk=is_trunk,
                rx_bytes=_nc("rx_octets"),
                tx_bytes=_nc("tx_octets"),
                rx_packets=sum(rx_p) if rx_p else None,
                tx_packets=sum(tx_p) if tx_p else None,
                rx_errors=_nc("rx_errors"),
                tx_errors=_nc("tx_errors"),
                rx_drops=_nc("rx_discards"),
                tx_drops=_nc("tx_discards"),
            )
        )

    # Normalize LLDP neighbors
    lldp_neighbors: list[LldpNeighbor] = []
    if raw_lldp_detail:
        for local_if, entries in raw_lldp_detail.items():
            for entry in entries:
                remote_host = str(entry.get("remote_system_name") or "").strip()
                remote_port = str(entry.get("remote_port") or "").strip()
                chassis = str(entry.get("remote_chassis_id") or "").strip().lower() or None
                if remote_host or chassis:
                    lldp_neighbors.append(
                        LldpNeighbor(
                            local_interface=local_if,
                            remote_hostname=remote_host or (chassis or "unknown"),
                            remote_interface=remote_port,
                            remote_chassis_id=chassis,
                        )
                    )
    elif raw_lldp_simple:
        for local_if, entries in raw_lldp_simple.items():
            for entry in entries:
                lldp_neighbors.append(
                    LldpNeighbor(
                        local_interface=local_if,
                        remote_hostname=str(entry.get("hostname") or "").strip(),
                        remote_interface=str(entry.get("port") or "").strip(),
                    )
                )

    arp_table = [
        ArpEntry(
            interface=str(item.get("interface") or ""),
            ip=str(item.get("ip") or ""),
            mac=str(item.get("mac") or "").lower(),
        )
        for item in raw_arp
        if item.get("ip") and item.get("mac")
    ]

    mac_table = [
        MacEntry(
            mac=str(item.get("mac") or "").lower(),
            interface=str(item.get("interface") or ""),
            vlan_id=int(item["vlan"]) if item.get("vlan") is not None else None,
        )
        for item in raw_mac
        if item.get("mac") and item.get("interface")
    ]

    return DeviceFactSheet(
        id=target.id,
        hostname=str(facts.get("hostname") or target.hostname),
        management_ip=target.host,
        driver_used=f"napalm:{napalm_name}",
        role=target.role,
        status=DeviceStatus.ONLINE,
        vendor=str(facts.get("vendor") or target.vendor or "Unknown"),
        model=str(facts.get("model") or target.model or "Unknown"),
        os_version=str(facts.get("os_version") or ""),
        serial_number=str(facts.get("serial_number") or ""),
        uptime_seconds=float(facts["uptime"]) if facts.get("uptime") is not None else None,
        capabilities=["read_only_discovery", "napalm_getters"],
        interfaces=interfaces,
        lldp_neighbors=lldp_neighbors,
        vlans=sorted(vlans, key=lambda v: v.vlan_id),
        arp_table=arp_table,
        mac_table=mac_table,
        warnings=warnings,
    )


class NapalmDriver:
    """Async wrapper around strictly read-only NAPALM getters.

    For Arista EOS over SSH, automatically falls back to `AristaSshDriver` if NAPALM
    rejects EOS < 4.23 (`UnsupportedVersion`) or cannot enter privileged mode on a
    read-only account.
    """

    name = "napalm"

    async def discover(self, target: DeviceTarget) -> DeviceFactSheet:
        try:
            return await asyncio.to_thread(_collect_napalm_sync, target)
        except Exception as napalm_exc:  # noqa: BLE001
            napalm_name = (target.napalm_driver or "eos").lower()
            transport = str(target.optional_args.get("transport", "")).lower()
            if napalm_name == "eos" and transport == "ssh":
                from networkgrapher.drivers.arista_ssh_driver import AristaSshDriver

                sheet = await AristaSshDriver().discover(target)
                sheet.driver_used = "arista_ssh:json (napalm fallback)"
                sheet.warnings.insert(
                    0,
                    f"NAPALM EOS skipped ({type(napalm_exc).__name__}); collected via read-only EOS SSH JSON.",
                )
                return sheet
            raise
