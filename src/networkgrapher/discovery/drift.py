"""Pure snapshot-to-snapshot topology drift detector (Phase 2A)."""

from __future__ import annotations

from networkgrapher.models.history import DriftCounts, DriftEvent, TopologyDriftReport
from networkgrapher.models.topology import (
    DeviceFactSheet,
    DeviceRole,
    DeviceStatus,
    LinkType,
    TopologyLink,
    TopologySnapshot,
)

_SEV_ORDER = {"critical": 0, "warning": 1, "info": 2}


def _fmt_speed(mbps: int | None) -> str:
    if not mbps:
        return "unknown"
    return f"{mbps / 1000:g}G" if mbps >= 1000 else f"{mbps}M"


def _is_guest(dev: DeviceFactSheet) -> bool:
    return dev.role in (DeviceRole.VM, DeviceRole.CONTAINER)


def _link_key(link: TopologyLink) -> tuple[str, str, str, str]:
    a = (link.source_id, link.source_interface.lower())
    b = (link.target_id, link.target_interface.lower())
    return (*a, *b) if a <= b else (*b, *a)


def _diff_matched_device(
    old: DeviceFactSheet,
    cur: DeviceFactSheet,
    name_of: dict[str, str],
    events: list[DriftEvent],
) -> None:
    """Emit drift events comparing two matched snapshots of the same device or guest."""
    did = cur.id
    # Status transitions
    if old.status != cur.status:
        if cur.status == DeviceStatus.UNREACHABLE:
            sev = "critical"
            kind = "device_unreachable"
        elif cur.status == DeviceStatus.STOPPED:
            sev = "warning"
            kind = "guest_stopped"
        elif cur.status == DeviceStatus.ONLINE:
            sev = "info"
            kind = "device_recovered"
        else:
            sev = "warning"
            kind = "device_status_changed"
        events.append(
            DriftEvent(
                severity=sev,
                category="device",
                kind=kind,
                entity_id=did,
                title=f"{cur.hostname} status: {old.status.value} → {cur.status.value}",
                detail=cur.error or f"Changed from {old.status.value} to {cur.status.value}",
                before=old.status.value,
                after=cur.status.value,
            )
        )

    # VM / LXC migration between hypervisors
    if old.parent_device_id and cur.parent_device_id and old.parent_device_id != cur.parent_device_id:
        old_host = name_of.get(old.parent_device_id, old.parent_device_id)
        cur_host = name_of.get(cur.parent_device_id, cur.parent_device_id)
        events.append(
            DriftEvent(
                severity="info",
                category="device",
                kind="vm_migrated",
                entity_id=did,
                title=f"{cur.hostname} migrated: {old_host} → {cur_host}",
                detail=f"Hosting hypervisor changed from {old_host} to {cur_host}",
                before=old_host,
                after=cur_host,
            )
        )

    # OS / firmware version change
    if old.os_version and cur.os_version and old.os_version != cur.os_version:
        events.append(
            DriftEvent(
                severity="info",
                category="device",
                kind="os_version_changed",
                entity_id=did,
                title=f"{cur.hostname} OS version updated",
                detail=f"{old.os_version} → {cur.os_version}",
                before=old.os_version,
                after=cur.os_version,
            )
        )

    # HA / MLAG state change
    if old.ha_state and cur.ha_state and old.ha_state.lower() != cur.ha_state.lower():
        degraded = cur.ha_state.lower() not in ("active", "configured")
        events.append(
            DriftEvent(
                severity="critical" if degraded else "info",
                category="device",
                kind="ha_state_changed",
                entity_id=did,
                title=f"{cur.hostname} HA state: {old.ha_state} → {cur.ha_state}",
                detail=f"Group {cur.ha_group_id or old.ha_group_id or 'HA'} changed state",
                before=old.ha_state,
                after=cur.ha_state,
            )
        )


def _match_migrated_guests_by_vmid(
    prev_unmatched: list[DeviceFactSheet],
    curr_unmatched: list[DeviceFactSheet],
) -> list[tuple[DeviceFactSheet, DeviceFactSheet]]:
    """Pair guests whose IDs changed (e.g. legacy node-scoped -> cluster-scoped) by unique (guest_type, vmid)."""
    prev_buckets: dict[tuple[str, int], list[DeviceFactSheet]] = {}
    curr_buckets: dict[tuple[str, int], list[DeviceFactSheet]] = {}
    for dev in prev_unmatched:
        if _is_guest(dev) and dev.vmid is not None:
            key = (dev.guest_type or dev.role.value, dev.vmid)
            prev_buckets.setdefault(key, []).append(dev)
    for dev in curr_unmatched:
        if _is_guest(dev) and dev.vmid is not None:
            key = (dev.guest_type or dev.role.value, dev.vmid)
            curr_buckets.setdefault(key, []).append(dev)

    pairs: list[tuple[DeviceFactSheet, DeviceFactSheet]] = []
    for key, p_list in prev_buckets.items():
        c_list = curr_buckets.get(key)
        if len(p_list) == 1 and c_list and len(c_list) == 1:
            pairs.append((p_list[0], c_list[0]))
    return pairs


def diff_snapshots(
    previous: TopologySnapshot,
    current: TopologySnapshot,
    *,
    from_snapshot_id: int | None = None,
    to_snapshot_id: int | None = None,
) -> TopologyDriftReport:
    """Compare two historical TopologySnapshots and emit structured drift events."""
    events: list[DriftEvent] = []

    prev_devs = {d.id: d for d in previous.devices if d.role != DeviceRole.CLIENT}
    curr_devs = {d.id: d for d in current.devices if d.role != DeviceRole.CLIENT}
    name_of = {
        **{d.id: d.hostname for d in previous.devices},
        **{d.id: d.hostname for d in current.devices},
    }

    # 1. Device & VM changes
    matched_prev_ids: set[str] = set()
    matched_curr_ids: set[str] = set()
    for did, cur in curr_devs.items():
        if did in prev_devs:
            matched_prev_ids.add(did)
            matched_curr_ids.add(did)
            _diff_matched_device(prev_devs[did], cur, name_of, events)

    # Match moved guests whose ID format changed across snapshots (e.g. legacy node-scoped IDs)
    unmatched_prev = [d for did, d in prev_devs.items() if did not in matched_prev_ids]
    unmatched_curr = [d for did, d in curr_devs.items() if did not in matched_curr_ids]
    for old_guest, cur_guest in _match_migrated_guests_by_vmid(unmatched_prev, unmatched_curr):
        matched_prev_ids.add(old_guest.id)
        matched_curr_ids.add(cur_guest.id)
        _diff_matched_device(old_guest, cur_guest, name_of, events)

    for did, cur in curr_devs.items():
        if did in matched_curr_ids or cur.status == DeviceStatus.DISCOVERED_NEIGHBOR:
            continue
        events.append(
            DriftEvent(
                severity="info",
                category="device",
                kind="device_added",
                entity_id=did,
                title=f"New {cur.role.value}: {cur.hostname}",
                detail=f"Appeared at {cur.management_ip} ({cur.status.value})",
                after=cur.status.value,
            )
        )

    for did, old in prev_devs.items():
        if did in matched_prev_ids or old.status == DeviceStatus.DISCOVERED_NEIGHBOR:
            continue
        events.append(
            DriftEvent(
                severity="info" if _is_guest(old) else "warning",
                category="device",
                kind="device_removed",
                entity_id=None,
                title=f"Removed {old.role.value}: {old.hostname}",
                detail=f"Previously present at {old.management_ip} ({old.status.value})",
                before=old.status.value,
            )
        )

    # 2. Physical / LAG / MAC Link changes (ignore ephemeral virtual & client edge links)
    prev_links = {
        _link_key(l): l
        for l in previous.links
        if l.link_type not in (LinkType.VIRTUAL, LinkType.CLIENT)
    }
    curr_links = {
        _link_key(l): l
        for l in current.links
        if l.link_type not in (LinkType.VIRTUAL, LinkType.CLIENT)
    }

    for k, cur_l in curr_links.items():
        src_name = name_of.get(cur_l.source_id, cur_l.source_id)
        dst_name = name_of.get(cur_l.target_id, cur_l.target_id)
        label = f"{src_name} ({cur_l.source_interface}) ↔ {dst_name} ({cur_l.target_interface})"

        if k not in prev_links:
            events.append(
                DriftEvent(
                    severity="info",
                    category="link",
                    kind="link_added",
                    entity_id=cur_l.id,
                    title=f"New link: {src_name} ↔ {dst_name}",
                    detail=f"{label} [{_fmt_speed(cur_l.speed_mbps)}, {cur_l.discovery_source}]",
                    after=_fmt_speed(cur_l.speed_mbps),
                )
            )
            continue

        old_l = prev_links[k]

        # Link speed change (flag downgrades as critical!)
        if old_l.speed_mbps and cur_l.speed_mbps and old_l.speed_mbps != cur_l.speed_mbps:
            downgraded = cur_l.speed_mbps < old_l.speed_mbps
            events.append(
                DriftEvent(
                    severity="critical" if downgraded else "info",
                    category="link",
                    kind="speed_downgrade" if downgraded else "speed_upgrade",
                    entity_id=cur_l.id,
                    title=f"Link speed {'downgraded' if downgraded else 'upgraded'}: {src_name} ↔ {dst_name}",
                    detail=f"{label}: {_fmt_speed(old_l.speed_mbps)} → {_fmt_speed(cur_l.speed_mbps)}",
                    before=_fmt_speed(old_l.speed_mbps),
                    after=_fmt_speed(cur_l.speed_mbps),
                )
            )

        # LAG member count change
        if old_l.member_links != cur_l.member_links:
            dropped = cur_l.member_links < old_l.member_links
            events.append(
                DriftEvent(
                    severity="critical" if dropped else "info",
                    category="link",
                    kind="lag_members_changed",
                    entity_id=cur_l.id,
                    title=f"LAG members changed: {src_name} ↔ {dst_name}",
                    detail=f"{label}: {old_l.member_links} → {cur_l.member_links} active members",
                    before=str(old_l.member_links),
                    after=str(cur_l.member_links),
                )
            )

        # VLAN mismatch changes
        old_mm = set(old_l.vlan_mismatch)
        cur_mm = set(cur_l.vlan_mismatch)
        new_mm = sorted(cur_mm - old_mm)
        fixed_mm = sorted(old_mm - cur_mm)
        if new_mm:
            events.append(
                DriftEvent(
                    severity="warning",
                    category="link",
                    kind="vlan_mismatch_added",
                    entity_id=cur_l.id,
                    title=f"New VLAN mismatch: {src_name} ↔ {dst_name}",
                    detail=f"{label} — newly mismatched VLAN(s): {new_mm}",
                    before=str(sorted(old_mm)) if old_mm else "none",
                    after=str(sorted(cur_mm)),
                )
            )
        if fixed_mm:
            events.append(
                DriftEvent(
                    severity="info",
                    category="link",
                    kind="vlan_mismatch_resolved",
                    entity_id=cur_l.id,
                    title=f"VLAN mismatch resolved: {src_name} ↔ {dst_name}",
                    detail=f"{label} — resolved VLAN(s): {fixed_mm}",
                    before=str(sorted(old_mm)),
                    after=str(sorted(cur_mm)) if cur_mm else "none",
                )
            )

    for k, old_l in prev_links.items():
        if k not in curr_links:
            src_name = name_of.get(old_l.source_id, old_l.source_id)
            dst_name = name_of.get(old_l.target_id, old_l.target_id)
            events.append(
                DriftEvent(
                    severity="warning",
                    category="link",
                    kind="link_removed",
                    entity_id=None,
                    title=f"Link missing: {src_name} ↔ {dst_name}",
                    detail=(
                        f"{src_name} ({old_l.source_interface}) ↔ {dst_name} ({old_l.target_interface}) "
                        f"[{_fmt_speed(old_l.speed_mbps)}] no longer observed"
                    ),
                    before=_fmt_speed(old_l.speed_mbps),
                )
            )

    # 3. VLAN & Subnet changes
    prev_vlans = {v.vlan_id: v for v in previous.vlans}
    curr_vlans = {v.vlan_id: v for v in current.vlans}
    for vid in sorted(set(curr_vlans) - set(prev_vlans)):
        events.append(
            DriftEvent(
                severity="info",
                category="vlan",
                kind="vlan_added",
                entity_id=str(vid),
                title=f"New VLAN {vid} ({curr_vlans[vid].name})",
                detail=f"Observed on {len(curr_vlans[vid].device_ids)} device(s)",
            )
        )
    for vid in sorted(set(prev_vlans) - set(curr_vlans)):
        events.append(
            DriftEvent(
                severity="info",
                category="vlan",
                kind="vlan_removed",
                entity_id=str(vid),
                title=f"VLAN {vid} removed ({prev_vlans[vid].name})",
                detail=f"Previously observed on {len(prev_vlans[vid].device_ids)} device(s)",
            )
        )

    prev_subs = {s.cidr for s in previous.subnets}
    curr_subs = {s.cidr for s in current.subnets}
    for cidr in sorted(curr_subs - prev_subs):
        events.append(
            DriftEvent(
                severity="info",
                category="subnet",
                kind="subnet_added",
                entity_id=cidr,
                title=f"New L3 subnet {cidr}",
                detail="Newly observed on site interfaces",
            )
        )
    for cidr in sorted(prev_subs - curr_subs):
        events.append(
            DriftEvent(
                severity="info",
                category="subnet",
                kind="subnet_removed",
                entity_id=cidr,
                title=f"L3 subnet removed {cidr}",
                detail="No longer observed on site interfaces",
            )
        )

    events.sort(key=lambda e: (_SEV_ORDER[e.severity], e.category, e.title.lower()))
    counts = DriftCounts(
        critical=sum(1 for e in events if e.severity == "critical"),
        warning=sum(1 for e in events if e.severity == "warning"),
        info=sum(1 for e in events if e.severity == "info"),
        total=len(events),
    )

    return TopologyDriftReport(
        site_id=current.site_id,
        site_name=current.site_name,
        from_snapshot_id=from_snapshot_id,
        from_collected_at=previous.collected_at.isoformat(),
        to_snapshot_id=to_snapshot_id,
        to_collected_at=current.collected_at.isoformat(),
        has_baseline=True,
        counts=counts,
        events=events,
    )
