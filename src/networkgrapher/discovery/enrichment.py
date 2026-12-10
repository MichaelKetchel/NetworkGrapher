"""Read-only client enrichment helpers: local OUI vendor lookup & bounded async PTR resolution."""

from __future__ import annotations

import asyncio
import ipaddress
import re
import socket
from collections.abc import Iterable
from functools import lru_cache
from pathlib import Path

from networkgrapher.config import settings
from networkgrapher.models.topology import DeviceFactSheet, DeviceRole

_MAC_HEX_RE = re.compile(r"[^0-9a-fA-F]")
_OUI_TXT_LINE_RE = re.compile(r"^([0-9A-Fa-f]{6})\s+\(base 16\)\s+(.+)$")

# System OUI databases commonly preinstalled on Linux/BSD hosts (checked offline, read-only)
_SYSTEM_OUI_PATHS: tuple[tuple[Path, str], ...] = (
    (Path("/usr/share/nmap/nmap-mac-prefixes"), "nmap"),
    (Path("/usr/share/hwdata/oui.txt"), "ieee"),
    (Path("/usr/share/ieee-data/oui.txt"), "ieee"),
    (Path("/usr/share/misc/oui.txt"), "ieee"),
)

# Compact built-in fallback OUI map for minimal containers / hosts without system OUI files
_FALLBACK_OUIS: dict[str, str] = {
    "00005E": "IANA / Documentation",
    "000393": "Apple",
    "000569": "VMware",
    "000C29": "VMware",
    "00155D": "Microsoft Hyper-V",
    "00163E": "Xen / Virtual",
    "001B21": "Intel",
    "001C14": "VMware",
    "001EC9": "Dell",
    "002590": "Supermicro",
    "005056": "VMware",
    "080027": "Oracle VirtualBox",
    "18E829": "Ubiquiti",
    "24A43C": "Ubiquiti",
    "28CDC1": "Raspberry Pi",
    "3C5AB4": "Google",
    "44D9E7": "Ubiquiti",
    "525400": "QEMU / KVM",
    "68D79A": "Ubiquiti",
    "74ACB9": "Ubiquiti",
    "802AA8": "Ubiquiti",
    "B4FB8E": "Ubiquiti",
    "B827EB": "Raspberry Pi",
    "BC2411": "Proxmox / QEMU",
    "D83ADD": "Raspberry Pi",
    "DC4A3E": "HP",
    "DCA632": "Raspberry Pi",
    "E45F01": "Raspberry Pi",
    "F09FC2": "Ubiquiti",
}


def normalize_mac(mac: str | None) -> str | None:
    """Normalize any valid 48-bit MAC string (colon, dash, or Cisco dot notation) to aa:bb:cc:dd:ee:ff."""
    if not mac:
        return None
    hex_only = _MAC_HEX_RE.sub("", mac.strip()).lower()
    if len(hex_only) != 12:
        return None
    if hex_only in ("000000000000", "ffffffffffff"):
        return None
    return ":".join(hex_only[i : i + 2] for i in range(0, 12, 2))


def is_unicast_client_mac(mac: str) -> bool:
    """Return True if a normalized MAC is a valid unicast host MAC (excludes multicast/VRRP/HSRP)."""
    norm = normalize_mac(mac)
    if not norm:
        return False
    first_octet = int(norm[:2], 16)
    # Bit 0 of first octet = 1 indicates multicast/broadcast (STP, LLDP, IPv4/IPv6 mcast, etc.)
    if first_octet & 1:
        return False
    # Exclude standard virtual gateway MAC ranges (VRRP, HSRP, GLBP, CARP)
    if norm.startswith(("00:00:5e:00:01:", "00:00:5e:00:02:", "00:00:0c:07:ac:", "00:07:b4:00:")):
        return False
    return True


def is_locally_administered_mac(mac: str) -> bool:
    """Return True if the U/L bit (bit 1 of first octet) is set (e.g., randomized/private Wi-Fi MAC)."""
    norm = normalize_mac(mac)
    if not norm:
        return False
    return bool(int(norm[:2], 16) & 0x02)


@lru_cache(maxsize=1)
def _load_oui_table() -> dict[str, str]:
    """Load OUI prefix -> vendor table once from local system files with built-in fallback."""
    table = dict(_FALLBACK_OUIS)
    for path, fmt in _SYSTEM_OUI_PATHS:
        if not path.is_file():
            continue
        try:
            text = path.read_text(encoding="utf-8", errors="ignore")
        except OSError:
            continue
        loaded = 0
        if fmt == "nmap":
            for line in text.splitlines():
                if not line or line.startswith("#"):
                    continue
                parts = line.split(None, 1)
                if len(parts) == 2 and len(parts[0]) == 6:
                    table[parts[0].upper()] = parts[1].strip()
                    loaded += 1
        else:
            for line in text.splitlines():
                m = _OUI_TXT_LINE_RE.match(line.strip())
                if m:
                    table[m.group(1).upper()] = m.group(2).strip()
                    loaded += 1
        if loaded > 0:
            break
    return table


def lookup_oui_vendor(mac: str | None) -> str | None:
    """Resolve an OUI manufacturer name from a MAC address (offline, cached)."""
    norm = normalize_mac(mac)
    if not norm:
        return None
    prefix = norm.replace(":", "")[:6].upper()
    vendor = _load_oui_table().get(prefix)
    if vendor:
        return vendor
    if is_locally_administered_mac(norm):
        return "Private MAC"
    return None


def _is_resolvable_client_ip(ip_str: str) -> bool:
    """Return True for valid unicast non-loopback/non-link-local IP addresses."""
    try:
        addr = ipaddress.ip_address(ip_str.strip())
    except ValueError:
        return False
    return not (addr.is_loopback or addr.is_link_local or addr.is_multicast or addr.is_unspecified)


def _clean_ptr_hostname(raw: str, ip_str: str) -> str | None:
    """Normalize a PTR result, stripping trailing dot and rejecting raw-IP echoes."""
    cleaned = raw.strip().rstrip(".")
    if not cleaned or cleaned == ip_str:
        return None
    return cleaned


async def resolve_ptr_hostnames(
    ips: Iterable[str],
    *,
    timeout_seconds: float | None = None,
    max_concurrency: int = 16,
) -> dict[str, str]:
    """Resolve reverse-DNS PTR records concurrently with strict time bounds (read-only).

    Useful on static-IP networks (without DHCP) where internal DNS holds PTR records.
    Returns `{ip: hostname}` for any IPs that resolved cleanly within the timeout budget.
    """
    unique_ips = sorted({ip.strip() for ip in ips if _is_resolvable_client_ip(ip)})
    if not unique_ips:
        return {}

    budget = settings.ptr_lookup_timeout_seconds if timeout_seconds is None else timeout_seconds
    if budget <= 0:
        return {}

    sem = asyncio.Semaphore(max_concurrency)
    results: dict[str, str] = {}

    async def _lookup_one(ip_str: str) -> None:
        async with sem:
            try:
                host, _, _ = await asyncio.wait_for(
                    asyncio.to_thread(socket.gethostbyaddr, ip_str),
                    timeout=min(budget, 0.75),
                )
            except (TimeoutError, OSError, socket.herror, socket.gaierror):
                return
            cleaned = _clean_ptr_hostname(host, ip_str)
            if cleaned:
                results[ip_str] = cleaned

    tasks = [asyncio.create_task(_lookup_one(ip)) for ip in unique_ips]
    try:
        await asyncio.wait_for(asyncio.gather(*tasks, return_exceptions=True), timeout=budget)
    except TimeoutError:
        for t in tasks:
            if not t.done():
                t.cancel()
    return results


async def resolve_site_client_ptr_hostnames(
    collected_devices: list[DeviceFactSheet],
) -> dict[str, str]:
    """Collect candidate client ARP IPs lacking a hostname and run bounded PTR resolution.

    Automatically skipped for demo fixtures or when `NG_ENABLE_PTR_LOOKUP=false`.
    """
    if not settings.enable_ptr_lookup or not collected_devices:
        return {}
    # Never issue live DNS queries against RFC 1918 / RFC 5737 demo fixtures
    if all(d.driver_used.startswith("demo") for d in collected_devices):
        return {}

    known_ips: set[str] = set()
    named_ips: set[str] = set()
    for dev in collected_devices:
        if dev.management_ip and dev.management_ip != "unknown":
            known_ips.add(dev.management_ip.strip())
        for iface in dev.interfaces:
            for cidr in iface.ip_addresses:
                known_ips.add(cidr.split("/", 1)[0].strip())
        for lease in dev.dhcp_leases:
            if lease.hostname.strip():
                named_ips.add(lease.ip.strip())
        for arp in dev.arp_table:
            if arp.hostname and arp.hostname.strip():
                named_ips.add(arp.ip.strip())

    # Only resolve ARP IPs that belong to unknown/unnamed hosts (not already inventoried or DHCP-named)
    candidate_ips: set[str] = set()
    for dev in collected_devices:
        if dev.role in (DeviceRole.VM, DeviceRole.CONTAINER, DeviceRole.CLIENT):
            continue
        for arp in dev.arp_table:
            ip = arp.ip.strip()
            if ip and ip not in known_ips and ip not in named_ips:
                candidate_ips.add(ip)

    if not candidate_ips:
        return {}
    # Cap lookup volume to keep discovery snappy on very large /16 campuses
    limited_ips = sorted(candidate_ips)[:128]
    return await resolve_ptr_hostnames(limited_ips)
