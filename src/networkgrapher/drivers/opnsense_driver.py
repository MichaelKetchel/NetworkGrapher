"""Strictly read-only OPNsense REST API discovery driver (HTTP GET only)."""

from __future__ import annotations

import re
from collections import defaultdict
from typing import Any

import httpx

from networkgrapher.config import settings
from networkgrapher.discovery.media import classify_media_type
from networkgrapher.models.site import DeviceTarget
from networkgrapher.models.topology import (
    ArpEntry,
    DeviceFactSheet,
    DeviceStatus,
    DhcpLease,
    InterfaceInfo,
    RouteEntry,
    VlanInfo,
)

_SPEED_RE = re.compile(r"(\d+(?:\.\d+)?)\s*(G|M)", re.IGNORECASE)


def _parse_media_speed_mbps(media: str | None) -> int | None:
    if not media:
        return None
    low = media.lower()
    if "100g" in low:
        return 100_000
    if "40g" in low:
        return 40_000
    if "25g" in low:
        return 25_000
    if "10g" in low:
        return 10_000
    if "5g" in low or "5000base" in low:
        return 5_000
    if "2500base" in low or "2.5g" in low:
        return 2_500
    if "1000base" in low or "1g" in low:
        return 1_000
    if "100base" in low:
        return 100
    if "10base" in low:
        return 10
    m = _SPEED_RE.search(media)
    if m:
        val = float(m.group(1))
        unit = m.group(2).upper()
        return int(val * 1000) if unit == "G" else int(val)
    return None


def _normalize_mac(mac: str | None) -> str | None:
    if not mac:
        return None
    cleaned = mac.strip().lower()
    if cleaned in ("", "00:00:00:00:00:00", "ff:ff:ff:ff:ff:ff"):
        return None
    return cleaned


def _clean_hostname(raw: Any) -> str | None:
    if not raw:
        return None
    text = str(raw).strip().rstrip(".")
    if not text or text in ("?", "-", "*", "unknown", "(incomplete)"):
        return None
    return text


def _parse_opnsense_dhcp_leases(payloads: list[Any]) -> list[DhcpLease]:
    """Normalize read-only Kea, ISC DHCPv4, or Dnsmasq lease API payloads into DhcpLease entries."""
    leases: list[DhcpLease] = []
    seen: set[tuple[str, str]] = set()
    for payload in payloads:
        rows = (
            payload.get("rows", [])
            if isinstance(payload, dict)
            else (payload if isinstance(payload, list) else [])
        )
        if not isinstance(rows, list):
            continue
        for row in rows:
            if not isinstance(row, dict):
                continue
            mac = _normalize_mac(row.get("hwaddr") or row.get("mac"))
            ip = str(row.get("address") or row.get("ip") or "").strip()
            if not mac or not ip:
                continue
            key = (mac, ip)
            if key in seen:
                continue
            seen.add(key)
            hostname = _clean_hostname(row.get("hostname") or row.get("client_hostname")) or ""
            iface = str(row.get("if_name") or row.get("if") or row.get("interface") or "").strip()
            state = str(row.get("state") or row.get("status") or row.get("type") or "").strip()
            leases.append(
                DhcpLease(mac=mac, ip=ip, hostname=hostname, interface=iface, state=state)
            )
    return leases


async def _safe_get_json(client: httpx.AsyncClient, path: str) -> Any | None:
    """Strictly read-only HTTP GET helper; returns None on 403/404/network error."""
    try:
        resp = await client.get(path)
        if resp.status_code == 200:
            return resp.json()
    except Exception:  # noqa: BLE001
        return None
    return None


async def _safe_get_first_json(client: httpx.AsyncClient, paths: list[str]) -> Any | None:
    """Try strictly read-only GET endpoints in order (e.g., OPNsense 25.7+ snake_case then camelCase)."""
    for path in paths:
        data = await _safe_get_json(client, path)
        if data is not None:
            return data
    return None


class OpnsenseDriver:
    """Read-only OPNsense REST API discovery driver (enforces HTTP GET only)."""

    name = "opnsense"

    async def discover(self, target: DeviceTarget) -> DeviceFactSheet:
        api_key = target.api_key or target.username or ""
        api_secret = target.api_secret or target.password or ""
        if not api_key or not api_secret:
            raise RuntimeError("OPNsense driver requires api_key and api_secret")

        port = int(target.optional_args.get("port", 443))
        verify_ssl = bool(target.optional_args.get("verify_ssl", False))
        base_url = f"https://{target.host}:{port}"

        warnings: list[str] = []

        async with httpx.AsyncClient(
            base_url=base_url,
            auth=(api_key, api_secret),
            verify=verify_ssl,
            timeout=settings.device_timeout_seconds,
        ) as client:
            overview_resp = await client.get("/api/interfaces/overview/export")
            if overview_resp.status_code == 401:
                raise RuntimeError("OPNsense API authentication failed (401 Unauthorized)")
            if overview_resp.status_code == 403:
                raise RuntimeError(
                    "OPNsense API key lacks 'Interfaces: Overview' privilege (403 Forbidden)"
                )
            overview_resp.raise_for_status()
            overview_items = overview_resp.json()
            if not isinstance(overview_items, list):
                overview_items = []

            # Optional read-only endpoints (gracefully skipped if key doesn't have their privilege).
            # OPNsense 25.7+ enforces snake_case routes in ACLs; fall back to camelCase for older versions.
            firmware = await _safe_get_json(client, "/api/core/firmware/status")
            arp_raw = await _safe_get_first_json(
                client,
                [
                    "/api/diagnostics/interface/get_arp",
                    "/api/diagnostics/interface/search_arp",
                    "/api/diagnostics/interface/getArp",
                    "/api/diagnostics/interface/searchArp",
                ],
            )
            routes_raw = await _safe_get_first_json(
                client,
                [
                    "/api/diagnostics/interface/get_routes",
                    "/api/diagnostics/interface/getRoutes",
                ],
            )
            kea_leases = await _safe_get_json(client, "/api/kea/leases4/search")
            isc_leases = await _safe_get_first_json(
                client,
                [
                    "/api/dhcpv4/leases/search_lease",
                    "/api/dhcpv4/leases/searchLease",
                ],
            )
            dnsmasq_leases = await _safe_get_json(client, "/api/dnsmasq/leases/search")

        # 1. Parse interfaces & VLAN subinterfaces
        interfaces_by_name: dict[str, InterfaceInfo] = {}
        parent_tagged_vlans: dict[str, set[int]] = defaultdict(set)
        vlan_info_map: dict[int, VlanInfo] = {}
        routes: list[RouteEntry] = []
        seen_routes: set[tuple[str, str | None, str | None]] = set()

        for item in overview_items:
            if not isinstance(item, dict):
                continue
            dev_name = str(item.get("device") or "").strip()
            if not dev_name:
                continue

            desc = str(item.get("description") or "").strip()
            if desc.lower() == "unassigned interface":
                desc = ""

            status_str = str(item.get("status") or "").lower()
            flags = [str(f).lower() for f in (item.get("flags") or [])]
            is_up = status_str == "up" or ("up" in flags and "running" in flags)
            is_enabled = bool(item.get("enabled", True)) and status_str != "disabled"

            raw_media = item.get("media") or item.get("media_raw")
            speed_mbps = _parse_media_speed_mbps(raw_media)
            media_type, media_detail = classify_media_type(
                str(raw_media) if raw_media else None,
                interface_name=dev_name,
            )
            mac = _normalize_mac(item.get("macaddr") or item.get("macaddr_hw"))

            cidrs: list[str] = []
            for entry in item.get("ipv4") or []:
                if isinstance(entry, dict) and entry.get("ipaddr"):
                    cidrs.append(str(entry["ipaddr"]))
            if not cidrs and item.get("addr4"):
                cidrs.append(str(item["addr4"]))
            for entry in item.get("ipv6") or []:
                if isinstance(entry, dict) and entry.get("ipaddr"):
                    addr6 = str(entry["ipaddr"])
                    if not addr6.lower().startswith("fe80:"):
                        cidrs.append(addr6)

            access_vlan: int | None = None
            vlan_obj = item.get("vlan")
            if isinstance(vlan_obj, dict) and vlan_obj.get("tag"):
                try:
                    vid = int(vlan_obj["tag"])
                    parent = str(vlan_obj.get("parent") or "").strip()
                    access_vlan = vid
                    if parent:
                        parent_tagged_vlans[parent].add(vid)
                    if vid not in vlan_info_map:
                        vlan_info_map[vid] = VlanInfo(
                            vlan_id=vid,
                            name=desc or f"VLAN {vid}",
                            interfaces=[dev_name] + ([parent] if parent else []),
                            tagged_interfaces=[parent] if parent else [],
                        )
                    else:
                        if desc and vlan_info_map[vid].name.startswith("VLAN "):
                            vlan_info_map[vid].name = desc
                        if dev_name not in vlan_info_map[vid].interfaces:
                            vlan_info_map[vid].interfaces.append(dev_name)
                except (ValueError, TypeError):
                    pass

            # Extract any embedded routes reported on the interface object
            for r_dest in item.get("routes") or []:
                dest_str = str(r_dest).strip()
                if dest_str and (dest_str, None, dev_name) not in seen_routes:
                    seen_routes.add((dest_str, None, dev_name))
                    routes.append(
                        RouteEntry(destination=dest_str, interface=dev_name, protocol="connected")
                    )
            for gw in item.get("gateways") or []:
                gw_str = str(gw).strip()
                if gw_str and ("0.0.0.0/0", gw_str, dev_name) not in seen_routes:
                    seen_routes.add(("0.0.0.0/0", gw_str, dev_name))
                    routes.append(
                        RouteEntry(
                            destination="0.0.0.0/0",
                            next_hop=gw_str,
                            interface=dev_name,
                            protocol="gateway",
                        )
                    )

            stats = item.get("statistics") if isinstance(item.get("statistics"), dict) else {}

            def _stat_int(*keys: str) -> int | None:
                for k in keys:
                    v = stats.get(k)
                    if v is not None and str(v).strip().isdigit():
                        return int(str(v).strip())
                return None

            interfaces_by_name[dev_name] = InterfaceInfo(
                name=dev_name,
                description=desc,
                is_up=is_up,
                is_enabled=is_enabled,
                speed_mbps=speed_mbps,
                media_type=media_type,
                media_detail=media_detail,
                mac_address=mac,
                ip_addresses=cidrs,
                access_vlan=access_vlan,
                rx_bytes=_stat_int("bytes received", "bytes_received", "in_bytes"),
                tx_bytes=_stat_int("bytes transmitted", "bytes_transmitted", "out_bytes"),
                rx_packets=_stat_int("packets received", "packets_received", "in_pkts"),
                tx_packets=_stat_int("packets transmitted", "packets_transmitted", "out_pkts"),
                rx_errors=_stat_int("input errors", "input_errors", "in_errors"),
                tx_errors=_stat_int("output errors", "output_errors", "out_errors"),
                rx_drops=_stat_int("input drops", "input_drops", "in_drops"),
                tx_drops=_stat_int("output drops", "output_drops", "out_drops"),
            )

        # Roll up child VLAN tags onto their parent physical trunk interface (e.g., vtnet2)
        for parent_name, vids in parent_tagged_vlans.items():
            parent_iface = interfaces_by_name.get(parent_name)
            if parent_iface is not None:
                parent_iface.tagged_vlans = sorted(set(parent_iface.tagged_vlans) | vids)
                parent_iface.is_trunk = True

        # 2. Optional ARP table (capture hostname & OUI manufacturer if OPNsense includes them)
        arp_table: list[ArpEntry] = []
        arp_rows = (
            arp_raw.get("rows", [])
            if isinstance(arp_raw, dict)
            else (arp_raw if isinstance(arp_raw, list) else [])
        )
        if isinstance(arp_rows, list):
            for entry in arp_rows:
                if not isinstance(entry, dict):
                    continue
                ip = str(entry.get("ip") or "").strip()
                mac = _normalize_mac(entry.get("mac"))
                iface = str(entry.get("intf") or entry.get("interface") or "").strip()
                hostname = _clean_hostname(entry.get("hostname"))
                vendor = str(entry.get("manufacturer") or "").strip() or None
                if ip and mac:
                    arp_table.append(
                        ArpEntry(interface=iface, ip=ip, mac=mac, hostname=hostname, vendor=vendor)
                    )

        dhcp_leases = _parse_opnsense_dhcp_leases([kea_leases, isc_leases, dnsmasq_leases])

        # 3. Optional full routing table
        if isinstance(routes_raw, list):
            for entry in routes_raw:
                if not isinstance(entry, dict):
                    continue
                dest = str(entry.get("destination") or "").strip()
                gw = str(entry.get("gateway") or "").strip() or None
                iface = str(entry.get("netif") or "").strip() or None
                proto = str(entry.get("proto") or "route")
                if dest and (dest, gw, iface) not in seen_routes:
                    seen_routes.add((dest, gw, iface))
                    routes.append(
                        RouteEntry(destination=dest, next_hop=gw, interface=iface, protocol=proto)
                    )

        # 4. Firmware / OS version metadata if permitted
        os_version = ""
        model = target.model or "OPNsense Firewall"
        if isinstance(firmware, dict):
            prod = firmware.get("product") or {}
            if isinstance(prod, dict):
                os_version = str(prod.get("product_version") or firmware.get("product_version") or "")
                arch = str(prod.get("product_arch") or "")
                if arch and not target.model:
                    model = f"OPNsense ({arch})"
            elif firmware.get("product_version"):
                os_version = str(firmware["product_version"])

        return DeviceFactSheet(
            id=target.id,
            hostname=target.hostname,
            management_ip=target.host,
            driver_used="opnsense:rest_ro",
            role=target.role,
            status=DeviceStatus.ONLINE,
            vendor=target.vendor or "OPNsense",
            model=model,
            os_version=os_version,
            ha_group_id=target.ha_group,
            capabilities=["read_only_discovery", "opnsense_rest_get"],
            interfaces=list(interfaces_by_name.values()),
            vlans=sorted(vlan_info_map.values(), key=lambda v: v.vlan_id),
            arp_table=arp_table,
            dhcp_leases=dhcp_leases,
            routes=routes,
            warnings=warnings,
        )
