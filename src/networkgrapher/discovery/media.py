"""Connection media classification (DAC, Fiber, RJ45, SFP, Port-Channel, vmbr, Wi-Fi)."""

from __future__ import annotations

import re

from networkgrapher.models.topology import InterfaceInfo, LinkType

_PLACEHOLDER_RE = re.compile(r"^(?:n/?a|not\s+present|unknown|none|-+)$", re.IGNORECASE)
_DAC_RE = re.compile(
    r"(?:-cr\d*\b|twinax|\bdac\b|direct[- ]?attach|passive[- ]?copper|copper[- ]?sfp)",
    re.IGNORECASE,
)
_FIBER_RE = re.compile(
    r"(?:-(?:sr|lr|er|zr|sx|lx|bx|dr|fr|cwdm|dwdm)\d*\b|\baoc\b|fiber|optical|\bmmf\b|\bsmf\b|1000base-?x)",
    re.IGNORECASE,
)
_RJ45_RE = re.compile(
    r"(?:10/100/1000|\b\d*(?:\.\d+)?g?base-?tx?\b|rj-?45|\butp\b|twisted|copper)",
    re.IGNORECASE,
)
_SFP_RE = re.compile(r"(?:qsfp|sfp|xfp)", re.IGNORECASE)
_PORT_CHANNEL_RE = re.compile(
    r"^(?:port-?channel|po\d+|lag\d*|bond\d*|ae\d+|lagg\d*)",
    re.IGNORECASE,
)
_VMBR_RE = re.compile(r"^(?:vmbr|ovs[-_]?br)\d*", re.IGNORECASE)
_VIRTUAL_RE = re.compile(
    r"^(?:vlan\d*|loopback\d*|lo\d*|tunnel\d*|vxlan\d*|vtnet\d*|wg\d*)",
    re.IGNORECASE,
)
_WIFI_IF_RE = re.compile(r"^(?:wlan\d*|phy\d+-ap\d*|ath\d*|wifi\d*)", re.IGNORECASE)

_MEDIA_PRIORITY: dict[str, int] = {
    "dac": 6,
    "fiber": 5,
    "rj45": 4,
    "sfp": 3,
    "wifi": 3,
    "port_channel": 2,
    "vmbr": 2,
    "virtual": 1,
}
_PHYSICAL_MEDIA = frozenset({"dac", "fiber", "rj45", "sfp", "wifi"})


def classify_media_type(
    raw_media: str | None = None,
    *,
    interface_name: str = "",
    hardware_type: str = "",
    is_lag: bool = False,
    is_wireless: bool = False,
) -> tuple[str | None, str | None]:
    """Classify an interface's media into `(media_type, media_detail)`."""
    cleaned_raw = (raw_media or "").strip()
    detail = None if (not cleaned_raw or _PLACEHOLDER_RE.match(cleaned_raw)) else cleaned_raw

    if detail:
        if _DAC_RE.search(detail):
            return "dac", detail
        if _FIBER_RE.search(detail):
            return "fiber", detail
        if _RJ45_RE.search(detail):
            return "rj45", detail
        if _SFP_RE.search(detail):
            return "sfp", detail

    if is_wireless or _WIFI_IF_RE.match(interface_name.strip()):
        return "wifi", detail or "Wi-Fi"

    hw = hardware_type.strip().lower()
    if is_lag or hw == "portchannel" or _PORT_CHANNEL_RE.match(interface_name.strip()):
        return "port_channel", detail or "Port-Channel"

    if _VMBR_RE.match(interface_name.strip()):
        return "vmbr", detail or interface_name.strip()

    if _VIRTUAL_RE.match(interface_name.strip()):
        return "virtual", detail or "Virtual"

    return None, detail


def _best_interface_media(
    ifaces: list[InterfaceInfo | None],
    *,
    physical_only: bool = False,
) -> tuple[str | None, str | None]:
    candidates: list[tuple[int, str, str | None]] = []
    for iface in ifaces:
        if iface is None or not iface.media_type:
            continue
        if physical_only and iface.media_type not in _PHYSICAL_MEDIA:
            continue
        prio = _MEDIA_PRIORITY.get(iface.media_type, 0)
        detail_bonus = 1 if iface.media_detail else 0
        candidates.append((prio * 10 + detail_bonus, iface.media_type, iface.media_detail))
    if not candidates:
        return None, None
    candidates.sort(key=lambda item: item[0], reverse=True)
    _, best_type, best_detail = candidates[0]
    return best_type, best_detail


def resolve_link_media(
    *,
    link_type: LinkType,
    src_iface: InterfaceInfo | None = None,
    dst_iface: InterfaceInfo | None = None,
    src_member_ifaces: list[InterfaceInfo] | None = None,
    dst_member_ifaces: list[InterfaceInfo] | None = None,
    source_interface_name: str = "",
    target_interface_name: str = "",
    wireless_detail: str | None = None,
) -> tuple[str | None, str | None]:
    """Determine link-level `(media_type, media_detail)` from link type and endpoint interfaces."""
    if link_type == LinkType.VIRTUAL:
        for iface, name in ((dst_iface, target_interface_name), (src_iface, source_interface_name)):
            if iface and iface.media_type == "vmbr":
                return "vmbr", iface.media_detail or iface.name
            if _VMBR_RE.match(name.strip()):
                return "vmbr", name.strip()
        return "virtual", "Virtual"

    if link_type == LinkType.CLIENT:
        if wireless_detail:
            return "wifi", wireless_detail
        best_type, best_detail = _best_interface_media([src_iface, dst_iface])
        if best_type:
            return best_type, best_detail
        return classify_media_type(interface_name=source_interface_name)

    if link_type == LinkType.LAG:
        member_pool: list[InterfaceInfo | None] = [
            *(src_member_ifaces or []),
            *(dst_member_ifaces or []),
            src_iface,
            dst_iface,
        ]
        phys_type, phys_detail = _best_interface_media(member_pool, physical_only=True)
        if phys_type:
            lag_detail = f"Port-Channel · {phys_detail}" if phys_detail else "Port-Channel"
            return phys_type, lag_detail
        return "port_channel", "Port-Channel"

    best_type, best_detail = _best_interface_media([src_iface, dst_iface])
    if best_type:
        return best_type, best_detail

    for name in (source_interface_name, target_interface_name):
        fallback_type, fallback_detail = classify_media_type(interface_name=name)
        if fallback_type:
            return fallback_type, fallback_detail
    return None, None
