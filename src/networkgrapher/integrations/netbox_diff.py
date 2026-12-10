"""Pure reconciliation engine comparing a live TopologySnapshot against a NetBoxDataset."""

from __future__ import annotations

import ipaddress
import re
from collections import defaultdict
from typing import Any

from networkgrapher.discovery.stitcher import _is_virtual_interface, _norm_host, _norm_if
from networkgrapher.integrations.netbox_client import NetBoxDataset
from networkgrapher.models.netbox import (
    NetBoxAuditReport,
    NetBoxAuditSummary,
    NetBoxCableAudit,
    NetBoxCategoryCounts,
    NetBoxDeviceAudit,
    NetBoxFieldDiff,
    NetBoxPrefixAudit,
    NetBoxVlanAudit,
)
from networkgrapher.models.topology import (
    DeviceFactSheet,
    DeviceRole,
    DeviceStatus,
    LinkType,
    TopologySnapshot,
)

_NON_ALNUM_RE = re.compile(r"[^a-z0-9]+")


def _norm_slug(text: str | None) -> str:
    if not text:
        return ""
    return _NON_ALNUM_RE.sub("-", text.strip().lower()).strip("-")


def _extract_ip_only(raw: Any) -> str | None:
    if isinstance(raw, dict):
        addr = raw.get("address") or raw.get("display")
    elif isinstance(raw, str):
        addr = raw
    else:
        return None
    if not addr:
        return None
    ip_part = str(addr).split("/", 1)[0].strip()
    return ip_part or None


def _extract_nb_primary_ip(obj: dict[str, Any]) -> str | None:
    for key in ("primary_ip4", "primary_ip", "primary_ip6"):
        ip = _extract_ip_only(obj.get(key))
        if ip:
            return ip
    return None


def _extract_nb_mac(iface: dict[str, Any]) -> str | None:
    p_mac = iface.get("primary_mac_address")
    if isinstance(p_mac, dict) and p_mac.get("mac_address"):
        return str(p_mac["mac_address"]).strip().lower()
    raw = iface.get("mac_address")
    if isinstance(raw, str) and raw.strip():
        return raw.strip().lower()
    return None


def _nb_nested_name(obj: dict[str, Any], key: str) -> str | None:
    val = obj.get(key)
    if isinstance(val, dict):
        return str(val.get("name") or val.get("display") or "").strip() or None
    return None


def _nb_status_value(obj: dict[str, Any]) -> str:
    st = obj.get("status")
    if isinstance(st, dict):
        return str(st.get("value") or st.get("label") or "").strip().lower()
    return str(st or "").strip().lower()


def _nb_display_url(obj: dict[str, Any], base_url: str, path: str) -> str | None:
    url = obj.get("display_url")
    if isinstance(url, str) and url.strip():
        return url.strip()
    oid = obj.get("id")
    if oid is not None and base_url:
        return f"{base_url.rstrip('/')}/{path.strip('/')}/{oid}/"
    return None


def _live_ips(dev: DeviceFactSheet) -> set[str]:
    ips: set[str] = set()
    if dev.management_ip and dev.management_ip != "unknown":
        try:
            ipaddress.ip_address(dev.management_ip.strip())
            ips.add(dev.management_ip.strip())
        except ValueError:
            pass
    for iface in dev.interfaces:
        for cidr in iface.ip_addresses:
            ip_only = cidr.split("/", 1)[0].strip()
            if ip_only:
                ips.add(ip_only)
    return ips


def _live_macs(dev: DeviceFactSheet) -> set[str]:
    return {
        iface.mac_address.lower()
        for iface in dev.interfaces
        if iface.mac_address and not _is_virtual_interface(iface.name)
    }


def _count_statuses(items: list[Any]) -> NetBoxCategoryCounts:
    counts = NetBoxCategoryCounts()
    for item in items:
        st = item.status
        if st == "matched":
            counts.matched += 1
        elif st == "drifted":
            counts.drifted += 1
        elif st == "live_only":
            counts.live_only += 1
        elif st == "netbox_only":
            counts.netbox_only += 1
    return counts


def _is_generic_vlan_name(name: str, vid: int) -> bool:
    low = name.strip().lower()
    return low in ("", f"vlan {vid}", f"vlan{vid}", f"vlan_{vid}", f"vlan{vid:04d}", "default", "default_vlan", "system-vlan")


def reconcile_snapshot_with_netbox(
    snapshot: TopologySnapshot,
    nb: NetBoxDataset,
    site_filter: str | None = None,
) -> NetBoxAuditReport:
    """Compare a live TopologySnapshot against fetched NetBox records (read-only)."""
    live_by_id = {d.id: d for d in snapshot.devices}

    # Index NetBox interfaces by device ID and VM ID
    nb_ifaces_by_dev: dict[int, list[dict[str, Any]]] = defaultdict(list)
    nb_dev_macs: dict[int, set[str]] = defaultdict(set)
    for iface in nb.interfaces:
        dev_ref = iface.get("device")
        if isinstance(dev_ref, dict) and dev_ref.get("id") is not None:
            did = int(dev_ref["id"])
            nb_ifaces_by_dev[did].append(iface)
            mac = _extract_nb_mac(iface)
            if mac:
                nb_dev_macs[did].add(mac)

    nb_vm_macs: dict[int, set[str]] = defaultdict(set)
    for iface in nb.vm_interfaces:
        vm_ref = iface.get("virtual_machine")
        if isinstance(vm_ref, dict) and vm_ref.get("id") is not None:
            vid = int(vm_ref["id"])
            mac = _extract_nb_mac(iface)
            if mac:
                nb_vm_macs[vid].add(mac)

    # ------------------------------------------------------------------
    # 1. Reconcile Infrastructure Devices (DCIM)
    # ------------------------------------------------------------------
    live_infra = [
        d
        for d in snapshot.devices
        if d.role not in (DeviceRole.VM, DeviceRole.CONTAINER, DeviceRole.CLIENT)
        and d.status != DeviceStatus.DISCOVERED_NEIGHBOR
    ]
    live_guests = [
        d for d in snapshot.devices if d.role in (DeviceRole.VM, DeviceRole.CONTAINER)
    ]

    nb_devs_by_id: dict[int, dict[str, Any]] = {
        int(d["id"]): d for d in nb.devices if d.get("id") is not None
    }
    nb_vms_by_id: dict[int, dict[str, Any]] = {
        int(v["id"]): v for v in nb.virtual_machines if v.get("id") is not None
    }

    matched_nb_dev_ids: set[int] = set()
    live_to_nb_dev: dict[str, int] = {}
    deferred_hosted_to_vms: list[DeviceFactSheet] = []
    device_audits: list[NetBoxDeviceAudit] = []

    def _find_nb_match(
        live: DeviceFactSheet,
        candidates: dict[int, dict[str, Any]],
        used: set[int],
        mac_map: dict[int, set[str]],
    ) -> tuple[int | None, str | None]:
        l_host = _norm_host(live.hostname)
        l_slug_host = _norm_slug(live.hostname)
        l_slug_id = _norm_slug(live.id)
        l_ips = _live_ips(live)
        l_macs = _live_macs(live)

        # Priority 1: exact normalized hostname
        for nid, obj in candidates.items():
            if nid in used:
                continue
            nb_name = str(obj.get("name") or "")
            if nb_name and _norm_host(nb_name) == l_host:
                return nid, "name"

        # Priority 2: slug match on hostname or live.id (e.g., "10G Backbone" <-> "10g-backbone")
        for nid, obj in candidates.items():
            if nid in used:
                continue
            nb_slug = _norm_slug(obj.get("name"))
            if nb_slug and (nb_slug == l_slug_host or nb_slug == l_slug_id):
                return nid, "id"

        # Priority 3: primary management IP match
        if l_ips:
            for nid, obj in candidates.items():
                if nid in used:
                    continue
                nb_ip = _extract_nb_primary_ip(obj)
                if nb_ip and nb_ip in l_ips:
                    return nid, "ip"

        # Priority 4: interface MAC overlap
        if l_macs:
            for nid in candidates:
                if nid in used:
                    continue
                if l_macs & mac_map.get(nid, set()):
                    return nid, "mac"

        return None, None

    for live in sorted(live_infra, key=lambda d: d.hostname.lower()):
        nid, method = _find_nb_match(live, nb_devs_by_id, matched_nb_dev_ids, nb_dev_macs)
        if nid is None:
            # If this device is a virtualized appliance (e.g., OPNsense VM) tracked under NetBox VMs
            # rather than DCIM Devices, reconcile it against VMs instead of flagging missing in DCIM.
            if live.parent_device_id is not None or any(
                _norm_host(str(v.get("name") or "")) == _norm_host(live.hostname)
                or (_extract_nb_primary_ip(v) in _live_ips(live))
                for v in nb_vms_by_id.values()
            ):
                deferred_hosted_to_vms.append(live)
                continue

            device_audits.append(
                NetBoxDeviceAudit(
                    status="live_only",
                    is_vm=False,
                    live_id=live.id,
                    live_hostname=live.hostname,
                    live_role=live.role.value,
                    live_ip=live.management_ip,
                )
            )
            continue

        matched_nb_dev_ids.add(nid)
        live_to_nb_dev[live.id] = nid
        nb_dev = nb_devs_by_id[nid]

        diffs: list[NetBoxFieldDiff] = []
        nb_ip = _extract_nb_primary_ip(nb_dev)
        live_ips = _live_ips(live)
        live_mgmt_is_ip = False
        try:
            ipaddress.ip_address(live.management_ip)
            live_mgmt_is_ip = True
        except ValueError:
            pass

        if live_mgmt_is_ip:
            if not nb_ip:
                diffs.append(
                    NetBoxFieldDiff(field="primary_ip", live_value=live.management_ip, netbox_value="(none)")
                )
            elif nb_ip != live.management_ip and nb_ip not in live_ips:
                diffs.append(
                    NetBoxFieldDiff(field="primary_ip", live_value=live.management_ip, netbox_value=nb_ip)
                )

        nb_serial = str(nb_dev.get("serial") or "").strip()
        live_serial = (live.serial_number or "").strip()
        if live_serial and nb_serial != live_serial:
            diffs.append(
                NetBoxFieldDiff(
                    field="serial",
                    live_value=live_serial,
                    netbox_value=nb_serial or "(none)",
                )
            )

        nb_status = _nb_status_value(nb_dev)
        if live.status == DeviceStatus.ONLINE and nb_status in ("offline", "decommissioned", "failed", "planned"):
            diffs.append(
                NetBoxFieldDiff(field="status", live_value=live.status.value, netbox_value=nb_status)
            )
        elif live.status == DeviceStatus.UNREACHABLE and nb_status == "active":
            diffs.append(
                NetBoxFieldDiff(field="status", live_value=live.status.value, netbox_value=nb_status)
            )

        # Compare physical interfaces
        live_phys = {
            _norm_if(i.name): i.name
            for i in live.interfaces
            if not _is_virtual_interface(i.name)
        }
        nb_phys = {
            _norm_if(str(i.get("name") or "")): str(i.get("name") or "")
            for i in nb_ifaces_by_dev.get(nid, [])
            if str(i.get("name") or "").strip()
            and not _is_virtual_interface(str(i.get("name") or ""))
        }
        missing_ifaces = sorted(
            name for norm, name in live_phys.items() if norm not in nb_phys
        )
        extra_ifaces = sorted(
            name for norm, name in nb_phys.items() if norm not in live_phys
        )

        audit_status = "drifted" if (diffs or missing_ifaces) else "matched"
        device_audits.append(
            NetBoxDeviceAudit(
                status=audit_status,
                match_method=method,
                is_vm=False,
                live_id=live.id,
                live_hostname=live.hostname,
                live_role=live.role.value,
                live_ip=live.management_ip,
                netbox_id=nid,
                netbox_name=str(nb_dev.get("name") or ""),
                netbox_url=_nb_display_url(nb_dev, nb.base_url, "dcim/devices"),
                netbox_site=_nb_nested_name(nb_dev, "site"),
                netbox_rack=_nb_nested_name(nb_dev, "rack"),
                netbox_role=_nb_nested_name(nb_dev, "role"),
                diffs=diffs,
                missing_interfaces_in_netbox=missing_ifaces,
                extra_interfaces_in_netbox=extra_ifaces,
            )
        )

    for nid, nb_dev in sorted(nb_devs_by_id.items(), key=lambda kv: str(kv[1].get("name") or "").lower()):
        if nid in matched_nb_dev_ids:
            continue
        device_audits.append(
            NetBoxDeviceAudit(
                status="netbox_only",
                is_vm=False,
                netbox_id=nid,
                netbox_name=str(nb_dev.get("name") or ""),
                netbox_url=_nb_display_url(nb_dev, nb.base_url, "dcim/devices"),
                netbox_site=_nb_nested_name(nb_dev, "site"),
                netbox_rack=_nb_nested_name(nb_dev, "rack"),
                netbox_role=_nb_nested_name(nb_dev, "role"),
                live_ip=_extract_nb_primary_ip(nb_dev),
            )
        )

    # ------------------------------------------------------------------
    # 2. Reconcile Virtual Machines & LXCs (Virtualization)
    # ------------------------------------------------------------------
    matched_nb_vm_ids: set[int] = set()
    vm_audits: list[NetBoxDeviceAudit] = []
    all_live_vms = sorted(
        [*live_guests, *deferred_hosted_to_vms],
        key=lambda d: (d.vmid or 999_999, d.hostname.lower()),
    )

    for live in all_live_vms:
        nid, method = _find_nb_match(live, nb_vms_by_id, matched_nb_vm_ids, nb_vm_macs)
        if nid is None:
            vm_audits.append(
                NetBoxDeviceAudit(
                    status="live_only",
                    is_vm=True,
                    live_id=live.id,
                    live_hostname=live.hostname,
                    live_role=live.role.value,
                    live_ip=live.management_ip,
                )
            )
            continue

        matched_nb_vm_ids.add(nid)
        nb_vm = nb_vms_by_id[nid]
        diffs: list[NetBoxFieldDiff] = []

        nb_status = _nb_status_value(nb_vm)
        if live.status == DeviceStatus.ONLINE and nb_status not in ("active", ""):
            diffs.append(NetBoxFieldDiff(field="status", live_value="online", netbox_value=nb_status))
        elif live.status == DeviceStatus.STOPPED and nb_status == "active":
            diffs.append(NetBoxFieldDiff(field="status", live_value="stopped", netbox_value=nb_status))

        nb_ip = _extract_nb_primary_ip(nb_vm)
        live_ips = _live_ips(live)
        if live.management_ip and live.management_ip != "unknown":
            try:
                ipaddress.ip_address(live.management_ip)
                is_valid_ip = True
            except ValueError:
                is_valid_ip = False
            if is_valid_ip:
                if not nb_ip:
                    diffs.append(
                        NetBoxFieldDiff(field="primary_ip", live_value=live.management_ip, netbox_value="(none)")
                    )
                elif nb_ip != live.management_ip and nb_ip not in live_ips:
                    diffs.append(
                        NetBoxFieldDiff(field="primary_ip", live_value=live.management_ip, netbox_value=nb_ip)
                    )

        nb_host = _nb_nested_name(nb_vm, "device")
        live_parent = live_by_id.get(live.parent_device_id) if live.parent_device_id else None
        if nb_host and live_parent and _norm_host(nb_host) != _norm_host(live_parent.hostname):
            diffs.append(
                NetBoxFieldDiff(
                    field="host",
                    live_value=live_parent.hostname,
                    netbox_value=nb_host,
                )
            )

        vm_audits.append(
            NetBoxDeviceAudit(
                status="drifted" if diffs else "matched",
                match_method=method,
                is_vm=True,
                live_id=live.id,
                live_hostname=live.hostname,
                live_role=live.role.value,
                live_ip=live.management_ip,
                netbox_id=nid,
                netbox_name=str(nb_vm.get("name") or ""),
                netbox_url=_nb_display_url(nb_vm, nb.base_url, "virtualization/virtual-machines"),
                netbox_site=_nb_nested_name(nb_vm, "site"),
                netbox_role=_nb_nested_name(nb_vm, "role"),
                diffs=diffs,
            )
        )

    for nid, nb_vm in sorted(nb_vms_by_id.items(), key=lambda kv: str(kv[1].get("name") or "").lower()):
        if nid in matched_nb_vm_ids:
            continue
        vm_audits.append(
            NetBoxDeviceAudit(
                status="netbox_only",
                is_vm=True,
                netbox_id=nid,
                netbox_name=str(nb_vm.get("name") or ""),
                netbox_url=_nb_display_url(nb_vm, nb.base_url, "virtualization/virtual-machines"),
                netbox_site=_nb_nested_name(nb_vm, "site"),
                netbox_role=_nb_nested_name(nb_vm, "role"),
                live_ip=_extract_nb_primary_ip(nb_vm),
            )
        )

    # ------------------------------------------------------------------
    # 3. Reconcile Physical / LAG / Inferred Cables (DCIM)
    # ------------------------------------------------------------------
    nb_cables_by_key: dict[tuple[tuple[str, str], tuple[str, str]], dict[str, Any]] = {}
    nb_cable_endpoints: dict[int, tuple[str, str, str, str]] = {}

    for cable in nb.cables:
        a_terms = cable.get("a_terminations") or []
        b_terms = cable.get("b_terminations") or []
        if not a_terms or not b_terms:
            continue
        a_obj = a_terms[0].get("object") if isinstance(a_terms[0], dict) else None
        b_obj = b_terms[0].get("object") if isinstance(b_terms[0], dict) else None
        if not isinstance(a_obj, dict) or not isinstance(b_obj, dict):
            continue
        a_dev = a_obj.get("device") or {}
        b_dev = b_obj.get("device") or {}
        a_dev_id = a_dev.get("id")
        b_dev_id = b_dev.get("id")
        a_dev_name = str(a_dev.get("name") or a_dev.get("display") or "").strip()
        b_dev_name = str(b_dev.get("name") or b_dev.get("display") or "").strip()
        a_if = str(a_obj.get("name") or "").strip()
        b_if = str(b_obj.get("name") or "").strip()
        if not a_dev_name or not b_dev_name or not a_if or not b_if:
            continue

        cid = int(cable["id"])
        nb_cable_endpoints[cid] = (a_dev_name, a_if, b_dev_name, b_if)
        end_a = (f"nb:{a_dev_id}" if a_dev_id is not None else _norm_slug(a_dev_name), _norm_if(a_if))
        end_b = (f"nb:{b_dev_id}" if b_dev_id is not None else _norm_slug(b_dev_name), _norm_if(b_if))
        canon = (end_a, end_b) if end_a <= end_b else (end_b, end_a)
        nb_cables_by_key[canon] = cable

    matched_cable_ids: set[int] = set()
    cable_audits: list[NetBoxCableAudit] = []

    for link in snapshot.links:
        if link.link_type in (LinkType.VIRTUAL, LinkType.CLIENT):
            continue
        src_dev = live_by_id.get(link.source_id)
        dst_dev = live_by_id.get(link.target_id)
        if not src_dev or not dst_dev:
            continue
        if src_dev.status == DeviceStatus.DISCOVERED_NEIGHBOR or dst_dev.status == DeviceStatus.DISCOVERED_NEIGHBOR:
            continue

        src_key_dev = (
            f"nb:{live_to_nb_dev[src_dev.id]}"
            if src_dev.id in live_to_nb_dev
            else _norm_slug(src_dev.hostname)
        )
        dst_key_dev = (
            f"nb:{live_to_nb_dev[dst_dev.id]}"
            if dst_dev.id in live_to_nb_dev
            else _norm_slug(dst_dev.hostname)
        )
        end_a = (src_key_dev, _norm_if(link.source_interface))
        end_b = (dst_key_dev, _norm_if(link.target_interface))
        canon = (end_a, end_b) if end_a <= end_b else (end_b, end_a)

        hit = nb_cables_by_key.get(canon)
        if hit is not None:
            cid = int(hit["id"])
            matched_cable_ids.add(cid)
            cable_audits.append(
                NetBoxCableAudit(
                    status="matched",
                    source_device=src_dev.hostname,
                    source_interface=link.source_interface,
                    target_device=dst_dev.hostname,
                    target_interface=link.target_interface,
                    live_link_id=link.id,
                    discovery_source=link.discovery_source,
                    speed_mbps=link.speed_mbps,
                    netbox_cable_id=cid,
                    netbox_url=_nb_display_url(hit, nb.base_url, "dcim/cables"),
                )
            )
        else:
            cable_audits.append(
                NetBoxCableAudit(
                    status="live_only",
                    source_device=src_dev.hostname,
                    source_interface=link.source_interface,
                    target_device=dst_dev.hostname,
                    target_interface=link.target_interface,
                    live_link_id=link.id,
                    discovery_source=link.discovery_source,
                    speed_mbps=link.speed_mbps,
                )
            )

    for cid, (a_dev, a_if, b_dev, b_if) in sorted(nb_cable_endpoints.items()):
        if cid in matched_cable_ids:
            continue
        cable_obj = next((c for c in nb.cables if c.get("id") == cid), {})
        cable_audits.append(
            NetBoxCableAudit(
                status="netbox_only",
                source_device=a_dev,
                source_interface=a_if,
                target_device=b_dev,
                target_interface=b_if,
                netbox_cable_id=cid,
                netbox_url=_nb_display_url(cable_obj, nb.base_url, "dcim/cables"),
            )
        )

    # ------------------------------------------------------------------
    # 4. Reconcile VLANs (IPAM)
    # ------------------------------------------------------------------
    nb_vlans_by_vid: dict[int, dict[str, Any]] = {}
    for v in nb.vlans:
        if v.get("vid") is not None:
            vid = int(v["vid"])
            if vid not in nb_vlans_by_vid:
                nb_vlans_by_vid[vid] = v

    live_vlans_by_vid = {v.vlan_id: v for v in snapshot.vlans}
    all_vids = sorted(set(live_vlans_by_vid.keys()) | set(nb_vlans_by_vid.keys()))
    vlan_audits: list[NetBoxVlanAudit] = []

    for vid in all_vids:
        lv = live_vlans_by_vid.get(vid)
        nv = nb_vlans_by_vid.get(vid)
        if lv and nv:
            live_name = lv.name.strip()
            nb_name = str(nv.get("name") or "").strip()
            diffs: list[NetBoxFieldDiff] = []
            if (
                not _is_generic_vlan_name(live_name, vid)
                and not _is_generic_vlan_name(nb_name, vid)
                and _norm_slug(live_name) != _norm_slug(nb_name)
            ):
                diffs.append(NetBoxFieldDiff(field="name", live_value=live_name, netbox_value=nb_name))
            vlan_audits.append(
                NetBoxVlanAudit(
                    status="drifted" if diffs else "matched",
                    vlan_id=vid,
                    live_name=live_name,
                    netbox_name=nb_name,
                    netbox_id=int(nv["id"]) if nv.get("id") is not None else None,
                    netbox_url=_nb_display_url(nv, nb.base_url, "ipam/vlans"),
                    live_device_count=len(lv.device_ids),
                    diffs=diffs,
                )
            )
        elif lv:
            vlan_audits.append(
                NetBoxVlanAudit(
                    status="live_only",
                    vlan_id=vid,
                    live_name=lv.name.strip(),
                    live_device_count=len(lv.device_ids),
                )
            )
        elif nv:
            vlan_audits.append(
                NetBoxVlanAudit(
                    status="netbox_only",
                    vlan_id=vid,
                    netbox_name=str(nv.get("name") or "").strip(),
                    netbox_id=int(nv["id"]) if nv.get("id") is not None else None,
                    netbox_url=_nb_display_url(nv, nb.base_url, "ipam/vlans"),
                )
            )

    # ------------------------------------------------------------------
    # 5. Reconcile Prefixes / Subnets (IPAM)
    # ------------------------------------------------------------------
    nb_prefixes_by_cidr: dict[str, dict[str, Any]] = {}
    for p in nb.prefixes:
        raw_p = str(p.get("prefix") or "").strip()
        if not raw_p:
            continue
        try:
            canon_cidr = str(ipaddress.ip_network(raw_p, strict=False))
        except ValueError:
            canon_cidr = raw_p
        nb_prefixes_by_cidr[canon_cidr] = p

    live_subnets_by_cidr: dict[str, Any] = {}
    for s in snapshot.subnets:
        try:
            canon_cidr = str(ipaddress.ip_network(s.cidr, strict=False))
        except ValueError:
            canon_cidr = s.cidr
        live_subnets_by_cidr[canon_cidr] = s

    all_cidrs = sorted(set(live_subnets_by_cidr.keys()) | set(nb_prefixes_by_cidr.keys()))
    prefix_audits: list[NetBoxPrefixAudit] = []

    for cidr in all_cidrs:
        ls = live_subnets_by_cidr.get(cidr)
        np = nb_prefixes_by_cidr.get(cidr)
        if ls and np:
            nb_vlan_obj = np.get("vlan")
            nb_vid = (
                int(nb_vlan_obj["vid"])
                if isinstance(nb_vlan_obj, dict) and nb_vlan_obj.get("vid") is not None
                else None
            )
            diffs: list[NetBoxFieldDiff] = []
            if ls.vlan_id is not None and nb_vid is not None and ls.vlan_id != nb_vid:
                diffs.append(
                    NetBoxFieldDiff(
                        field="vlan_id",
                        live_value=str(ls.vlan_id),
                        netbox_value=str(nb_vid),
                    )
                )
            prefix_audits.append(
                NetBoxPrefixAudit(
                    status="drifted" if diffs else "matched",
                    cidr=cidr,
                    live_vlan_id=ls.vlan_id,
                    netbox_vlan_id=nb_vid,
                    netbox_id=int(np["id"]) if np.get("id") is not None else None,
                    netbox_url=_nb_display_url(np, nb.base_url, "ipam/prefixes"),
                    description=str(np.get("description") or "").strip(),
                    diffs=diffs,
                )
            )
        elif ls:
            prefix_audits.append(
                NetBoxPrefixAudit(
                    status="live_only",
                    cidr=cidr,
                    live_vlan_id=ls.vlan_id,
                )
            )
        elif np:
            nb_vlan_obj = np.get("vlan")
            nb_vid = (
                int(nb_vlan_obj["vid"])
                if isinstance(nb_vlan_obj, dict) and nb_vlan_obj.get("vid") is not None
                else None
            )
            prefix_audits.append(
                NetBoxPrefixAudit(
                    status="netbox_only",
                    cidr=cidr,
                    netbox_vlan_id=nb_vid,
                    netbox_id=int(np["id"]) if np.get("id") is not None else None,
                    netbox_url=_nb_display_url(np, nb.base_url, "ipam/prefixes"),
                    description=str(np.get("description") or "").strip(),
                )
            )

    summary = NetBoxAuditSummary(
        devices=_count_statuses(device_audits),
        vms=_count_statuses(vm_audits),
        cables=_count_statuses(cable_audits),
        vlans=_count_statuses(vlan_audits),
        prefixes=_count_statuses(prefix_audits),
    )

    return NetBoxAuditReport(
        site_id=snapshot.site_id,
        site_name=snapshot.site_name,
        netbox_version=nb.version,
        site_filter=site_filter,
        read_only=True,
        summary=summary,
        devices=device_audits,
        vms=vm_audits,
        cables=cable_audits,
        vlans=vlan_audits,
        prefixes=prefix_audits,
        warnings=list(nb.warnings),
    )
