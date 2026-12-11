"""Strictly read-only SonicOS REST API driver with automatic SNMP fallback."""

from __future__ import annotations

import ipaddress
from typing import Any

import httpx

from networkgrapher.config import settings
from networkgrapher.drivers.snmp_driver import SnmpDriver
from networkgrapher.models.site import DeviceTarget
from networkgrapher.models.topology import (
    ArpEntry,
    DeviceFactSheet,
    DeviceStatus,
    InterfaceInfo,
    RouteEntry,
    VlanInfo,
)


def _extract_sonicwall_arp_entries(payloads: list[Any]) -> list[ArpEntry]:
    """Normalize SonicOS static (/arp/entries) and dynamic (/reporting/arp/caches) ARP payloads."""
    entries: list[ArpEntry] = []
    seen: set[tuple[str, str]] = set()
    for payload in payloads:
        if isinstance(payload, list):
            raw_list = payload
        elif isinstance(payload, dict):
            raw_list = (
                payload.get("arp_caches")
                or payload.get("arp_cache")
                or payload.get("entries")
                or payload.get("arp", {}).get("entries", [])
                or payload.get("arp", {}).get("caches", [])
                or payload.get("arp", {}).get("cache", [])
            )
        else:
            raw_list = []
        if not isinstance(raw_list, list):
            continue
        for item in raw_list:
            if not isinstance(item, dict):
                continue
            entry = item.get("entry", item) if isinstance(item.get("entry"), dict) else item
            ip = str(entry.get("ip") or entry.get("ip_address") or "").strip()
            mac = str(entry.get("mac") or entry.get("mac_address") or "").strip().lower()
            if not ip or not mac:
                continue
            key = (ip, mac)
            if key in seen:
                continue
            seen.add(key)
            iface = str(entry.get("interface") or entry.get("interface_name") or "").strip()
            hostname = str(entry.get("name") or entry.get("hostname") or "").strip() or None
            raw_vendor = str(entry.get("vendor") or "").strip()
            vendor = raw_vendor if raw_vendor and raw_vendor.lower() != "unknown" else None
            entries.append(ArpEntry(interface=iface, ip=ip, mac=mac, hostname=hostname, vendor=vendor))
    return entries


class SonicWallDriver:
    """Read-only SonicOS REST API collector (uses GET-only endpoints after auth).

    Falls back to SNMP discovery automatically if REST API access fails and
    `snmp_community` is configured on the device target.
    """

    name = "sonicwall"

    async def discover(self, target: DeviceTarget) -> DeviceFactSheet:
        try:
            return await self._discover_rest(target)
        except Exception as rest_exc:  # noqa: BLE001
            if target.snmp_community:
                sheet = await SnmpDriver().discover(target)
                sheet.driver_used = "sonicwall->snmp_fallback"
                sheet.warnings.insert(
                    0,
                    f"SonicOS REST API unavailable ({rest_exc}); fell back to read-only SNMP.",
                )
                return sheet
            raise

    async def _discover_rest(self, target: DeviceTarget) -> DeviceFactSheet:
        port = int(target.optional_args.get("port", 443))
        verify_ssl = bool(target.optional_args.get("verify_ssl", False))
        base_url = f"https://{target.host}:{port}/api/sonicos"
        warnings: list[str] = []

        headers = {"Accept": "application/json", "Content-Type": "application/json"}
        auth = httpx.BasicAuth(target.username or "", target.password or "")

        async with httpx.AsyncClient(
            base_url=base_url,
            verify=verify_ssl,
            timeout=settings.device_timeout_seconds,
            headers=headers,
        ) as client:
            # Authenticate session (SonicOS 7 returns a JWT bearer_token in status.info[0])
            auth_resp = await client.post("/auth", auth=auth)
            auth_resp.raise_for_status()

            auth_json = auth_resp.json() if auth_resp.content else {}
            info_list = (
                auth_json.get("status", {}).get("info", [])
                if isinstance(auth_json, dict)
                else []
            )
            info_entry = info_list[0] if info_list and isinstance(info_list[0], dict) else {}
            auth_code = str(info_entry.get("auth_code") or "")
            bearer_token = str(info_entry.get("bearer_token") or "")

            req_headers = dict(headers)
            if bearer_token:
                req_headers["Authorization"] = f"Bearer {bearer_token}"

            if auth_code == "API_AUTH_USER_CAN_MGMT":
                try:
                    await client.delete("/auth", headers=req_headers)
                except Exception:  # noqa: BLE001
                    pass
                raise PermissionError(
                    "SonicOS logged this account into a User session (API_AUTH_USER_CAN_MGMT) "
                    "instead of Management. Enable 'Members go straight to the management UI on "
                    "web login' on this user's local group in SonicOS."
                )

            try:
                version_data = await self._safe_get(client, "/version", req_headers, warnings)
                ifaces_data = await self._safe_get(client, "/interfaces/ipv4", req_headers, warnings)
                arp_cache_data = await self._safe_get(
                    client, "/reporting/arp/caches", req_headers, warnings, optional=True
                )
                if not arp_cache_data:
                    arp_cache_data = await self._safe_get(
                        client, "/reporting/arp/cache", req_headers, warnings, optional=True
                    )
                arp_data = await self._safe_get(client, "/arp/entries", req_headers, warnings, optional=True)
                routes_data = await self._safe_get(client, "/route-policies/ipv4", req_headers, warnings, optional=True)
            finally:
                # End session cleanly without committing anything
                try:
                    await client.delete("/auth", headers=req_headers)
                except Exception:  # noqa: BLE001
                    pass

        interfaces: list[InterfaceInfo] = []
        iface_by_name: dict[str, InterfaceInfo] = {}
        parent_vlans: dict[str, set[int]] = {}
        vlans: dict[int, VlanInfo] = {}

        raw_ifaces = (
            ifaces_data.get("interfaces", [])
            if isinstance(ifaces_data, dict)
            else (ifaces_data if isinstance(ifaces_data, list) else [])
        )
        for item in raw_ifaces:
            iface = item.get("ipv4", item) if isinstance(item, dict) else {}
            name = str(iface.get("name") or "")
            if not name:
                continue
            vlan_id = iface.get("vlan")
            full_name = f"{name}:V{vlan_id}" if vlan_id else name

            cidrs: list[str] = []
            ip_assign = iface.get("ip_assignment", {})
            static_cfg = ip_assign.get("mode", {}).get("static", {}) if isinstance(ip_assign, dict) else {}
            ip_addr = static_cfg.get("ip")
            netmask = static_cfg.get("netmask")
            if ip_addr and netmask:
                try:
                    cidrs.append(str(ipaddress.IPv4Interface(f"{ip_addr}/{netmask}")))
                except ValueError:
                    pass

            if isinstance(vlan_id, int) and vlan_id > 0:
                vinfo = vlans.setdefault(vlan_id, VlanInfo(vlan_id=vlan_id, name=str(iface.get("comment") or f"VLAN{vlan_id}")))
                vinfo.interfaces.append(full_name)
                parent_vlans.setdefault(name, set()).add(vlan_id)

            info_obj = InterfaceInfo(
                name=full_name,
                description=str(iface.get("comment") or ""),
                is_up=True,
                is_enabled=True,
                ip_addresses=cidrs,
                access_vlan=int(vlan_id) if isinstance(vlan_id, int) else None,
            )
            interfaces.append(info_obj)
            iface_by_name[full_name] = info_obj

        # Roll up subinterface VLAN tags (e.g. X20:V514..V599) onto parent trunk interface (X20)
        for parent_name, vids in parent_vlans.items():
            parent_obj = iface_by_name.get(parent_name)
            if parent_obj is not None:
                parent_obj.tagged_vlans = sorted(set(parent_obj.tagged_vlans) | vids)
                parent_obj.is_trunk = True

        arp_table = _extract_sonicwall_arp_entries([arp_cache_data, arp_data])

        routes: list[RouteEntry] = []
        raw_routes = routes_data.get("route_policies", []) if isinstance(routes_data, dict) else []
        for r in raw_routes:
            pol = r.get("ipv4", r) if isinstance(r, dict) else {}
            dest = str(pol.get("destination") or "")
            if dest:
                routes.append(
                    RouteEntry(
                        destination=dest,
                        next_hop=str(pol.get("gateway") or "") or None,
                        interface=str(pol.get("interface") or "") or None,
                        protocol="static",
                    )
                )

        model = (
            str(version_data.get("model") or target.model or "SonicWall")
            if isinstance(version_data, dict)
            else (target.model or "SonicWall")
        )
        firmware = (
            str(version_data.get("firmware_version") or "")
            if isinstance(version_data, dict)
            else ""
        )

        return DeviceFactSheet(
            id=target.id,
            hostname=target.hostname,
            management_ip=target.host,
            driver_used="sonicwall:rest_ro",
            role=target.role,
            status=DeviceStatus.ONLINE,
            vendor="SonicWall",
            model=model,
            os_version=firmware,
            serial_number=str(version_data.get("serial_number") or "") if isinstance(version_data, dict) else "",
            capabilities=["read_only_discovery", "sonicos_rest_get"],
            interfaces=interfaces,
            vlans=sorted(vlans.values(), key=lambda v: v.vlan_id),
            arp_table=arp_table,
            routes=routes,
            warnings=warnings,
        )

    @staticmethod
    async def _safe_get(
        client: httpx.AsyncClient,
        path: str,
        headers: dict[str, str],
        warnings: list[str],
        optional: bool = False,
    ) -> Any:
        try:
            resp = await client.get(path, headers=headers)
            resp.raise_for_status()
            return resp.json()
        except Exception as exc:  # noqa: BLE001
            if not optional:
                warnings.append(f"SonicOS GET {path} failed: {exc}")
            return {}
