"""Strictly read-only OpenWrt Access Point discovery driver (SSH -> /usr/libexec/ng-collect.uc)."""

from __future__ import annotations

import asyncio
import json
import os
from collections import defaultdict
from typing import Any

import paramiko

from networkgrapher.config import settings
from networkgrapher.discovery.enrichment import is_unicast_client_mac, normalize_mac
from networkgrapher.discovery.media import classify_media_type
from networkgrapher.models.site import DeviceTarget
from networkgrapher.models.topology import (
    DeviceFactSheet,
    DeviceRole,
    DeviceStatus,
    InterfaceInfo,
    LldpNeighbor,
    MacEntry,
    VlanInfo,
    WirelessClientInfo,
    WirelessRadioInfo,
)

_WIFI_STD_RANK = {"Wi-Fi 7": 4, "Wi-Fi 6": 3, "Wi-Fi 5": 2, "Wi-Fi 4": 1}


def _as_list(val: Any) -> list[Any]:
    if val is None:
        return []
    return val if isinstance(val, list) else [val]


def _to_int(val: Any) -> int | None:
    if val is None or isinstance(val, bool):
        return None
    if isinstance(val, int):
        return val
    if isinstance(val, float):
        return int(val)
    if isinstance(val, str):
        s = val.strip()
        if not s:
            return None
        try:
            return int(float(s))
        except ValueError:
            return None
    return None


def _to_float(val: Any) -> float | None:
    if val is None or isinstance(val, bool):
        return None
    if isinstance(val, (int, float)):
        return float(val)
    if isinstance(val, str):
        s = val.strip()
        if not s:
            return None
        try:
            return float(s)
        except ValueError:
            return None
    return None


def _parse_lldp_neighbors(lldp_blob: dict[str, Any] | None) -> list[LldpNeighbor]:
    """Parse `lldpcli -f json` or `lldpcli -f json0` neighbor payloads into LldpNeighbor entries."""
    if not isinstance(lldp_blob, dict):
        return []
    nbr_root = lldp_blob.get("neighbors")
    if not isinstance(nbr_root, dict):
        return []

    lldp_nodes = _as_list(nbr_root.get("lldp"))
    iface_entries: list[dict[str, Any]] = []
    for node in lldp_nodes:
        if not isinstance(node, dict):
            continue
        raw_if = node.get("interface")
        if isinstance(raw_if, list):
            for entry in raw_if:
                if isinstance(entry, dict):
                    iface_entries.append(entry)
        elif isinstance(raw_if, dict):
            # In lldpd `-f json`, `interface` can be either `{name: {...}}` or `{name: "eth0", chassis: ...}`
            if "chassis" in raw_if or "port" in raw_if:
                iface_entries.append(raw_if)
            else:
                for if_key, if_val in raw_if.items():
                    if isinstance(if_val, dict):
                        merged = dict(if_val)
                        merged.setdefault("name", if_key)
                        iface_entries.append(merged)

    neighbors: list[LldpNeighbor] = []
    seen: set[tuple[str, str, str]] = set()

    for entry in iface_entries:
        # Handle `{ "eth0": { "chassis": ..., "port": ... } }` wrapper items inside a list
        if "chassis" not in entry and "port" not in entry and len(entry) == 1:
            local_if, inner = next(iter(entry.items()))
            if not isinstance(inner, dict):
                continue
        else:
            local_if = str(entry.get("name") or "").strip()
            inner = entry

        if not local_if:
            continue

        # Extract chassis info (dict keyed by sysname OR list of chassis dicts)
        remote_host = ""
        remote_chassis_id: str | None = None
        remote_mgmt_ip: str | None = None

        chassis_raw = inner.get("chassis")
        chassis_objs: list[tuple[str, dict[str, Any]]] = []
        if isinstance(chassis_raw, dict):
            if "id" in chassis_raw or "name" in chassis_raw:
                chassis_objs.append(("", chassis_raw))
            else:
                for k, v in chassis_raw.items():
                    if isinstance(v, dict):
                        chassis_objs.append((str(k), v))
        elif isinstance(chassis_raw, list):
            for item in chassis_raw:
                if isinstance(item, dict):
                    if "id" in item or "name" in item:
                        chassis_objs.append(("", item))
                    else:
                        for k, v in item.items():
                            if isinstance(v, dict):
                                chassis_objs.append((str(k), v))

        for host_key, cdata in chassis_objs:
            name_field = cdata.get("name")
            if isinstance(name_field, list) and name_field:
                name_field = name_field[0]
            if isinstance(name_field, dict):
                name_field = name_field.get("value")
            remote_host = str(name_field or host_key or "").strip()

            id_field = cdata.get("id")
            if isinstance(id_field, list) and id_field:
                id_field = id_field[0]
            if isinstance(id_field, dict):
                raw_cid = str(id_field.get("value") or "").strip()
            else:
                raw_cid = str(id_field or "").strip()
            if raw_cid:
                remote_chassis_id = normalize_mac(raw_cid) or raw_cid

            mgmt_raw = cdata.get("mgmt-ip")
            for m in _as_list(mgmt_raw):
                ip_val = str(m.get("value") if isinstance(m, dict) else m).strip()
                if ip_val and ":" not in ip_val:  # prefer IPv4 mgmt IP
                    remote_mgmt_ip = ip_val
                    break
                if ip_val and remote_mgmt_ip is None:
                    remote_mgmt_ip = ip_val

        # Extract port info
        remote_port = ""
        port_raw = inner.get("port")
        port_objs = _as_list(port_raw)
        for pdata in port_objs:
            if not isinstance(pdata, dict):
                continue
            pid = pdata.get("id")
            if isinstance(pid, list) and pid:
                pid = pid[0]
            pid_val = str(pid.get("value") if isinstance(pid, dict) else (pid or "")).strip()
            pdescr = pdata.get("descr")
            if isinstance(pdescr, list) and pdescr:
                pdescr = pdescr[0]
            pdescr_val = str(pdescr.get("value") if isinstance(pdescr, dict) else (pdescr or "")).strip()
            # Prefer interface name over raw MAC
            if pid_val and not normalize_mac(pid_val):
                remote_port = pid_val
            elif pdescr_val:
                remote_port = pdescr_val
            elif pid_val:
                remote_port = pid_val
            if remote_port:
                break

        if not remote_host and not remote_chassis_id:
            continue
        key = (local_if.lower(), (remote_host or remote_chassis_id or "").lower(), remote_port.lower())
        if key in seen:
            continue
        seen.add(key)
        neighbors.append(
            LldpNeighbor(
                local_interface=local_if,
                remote_hostname=remote_host or (remote_chassis_id or "unknown"),
                remote_interface=remote_port,
                remote_chassis_id=remote_chassis_id,
                remote_management_ip=remote_mgmt_ip,
            )
        )

    return neighbors


def _dedupe_wireless_clients(raw_clients: list[dict[str, Any]]) -> list[WirelessClientInfo]:
    """Normalize and MLO-deduplicate wireless clients reported by `ng-collect.uc`."""
    buckets: dict[str, list[dict[str, Any]]] = defaultdict(list)
    for row in raw_clients:
        if not isinstance(row, dict):
            continue
        mac = normalize_mac(row.get("mld_mac") or row.get("mac"))
        if not mac or not is_unicast_client_mac(mac):
            continue
        buckets[mac].append(row)

    results: list[WirelessClientInfo] = []
    for mac in sorted(buckets.keys()):
        rows = buckets[mac]
        # Prefer the most recently active link as primary
        rows.sort(
            key=lambda r: (
                _to_int(r.get("inactive_ms")) if _to_int(r.get("inactive_ms")) is not None else 10**9,
                -(_to_float(r.get("tx_bitrate_mbps")) or 0.0),
            )
        )
        primary = rows[0]

        bands = sorted({str(r["band"]) for r in rows if r.get("band")})
        is_mlo = any(bool(r.get("is_mlo")) for r in rows) or len(bands) > 1
        if len(bands) > 1:
            compact = "+".join(b.replace("GHz", "") for b in bands)
            band_label = f"{compact}GHz (MLO)" if is_mlo else f"{compact}GHz"
        else:
            band_label = bands[0] if bands else None

        signals = [v for r in rows if (v := _to_int(r.get("signal_dbm"))) is not None]
        noises = [v for r in rows if (v := _to_int(r.get("noise_dbm"))) is not None and v != 0]
        snrs = [v for r in rows if (v := _to_int(r.get("snr_db"))) is not None]
        tx_rates = [v for r in rows if (v := _to_float(r.get("tx_bitrate_mbps"))) is not None and v > 0]
        rx_rates = [v for r in rows if (v := _to_float(r.get("rx_bitrate_mbps"))) is not None and v > 0]
        inactives = [v for r in rows if (v := _to_int(r.get("inactive_ms"))) is not None]
        conns = [v for r in rows if (v := _to_int(r.get("connected_seconds"))) is not None]
        stds = [str(r["wifi_standard"]) for r in rows if r.get("wifi_standard")]
        best_std = max(stds, key=lambda s: _WIFI_STD_RANK.get(s, 0)) if stds else None

        best_signal = max(signals) if signals else None
        best_noise = noises[0] if noises else None
        best_snr = max(snrs) if snrs else ((best_signal - best_noise) if (best_signal is not None and best_noise is not None) else None)

        vid_val = _to_int(primary.get("vlan_id"))
        vid = vid_val if vid_val is not None and 1 <= vid_val <= 4094 else None

        results.append(
            WirelessClientInfo(
                mac=mac,
                ssid=str(primary.get("ssid") or ""),
                bssid=normalize_mac(primary.get("bssid")),
                interface=str(primary.get("interface") or ""),
                vlan_id=vid,
                band=band_label,
                channel=_to_int(primary.get("channel")),
                wifi_standard=best_std,
                signal_dbm=best_signal,
                noise_dbm=best_noise,
                snr_db=best_snr,
                tx_bitrate_mbps=round(max(tx_rates), 1) if tx_rates else None,
                rx_bitrate_mbps=round(max(rx_rates), 1) if rx_rates else None,
                inactive_ms=min(inactives) if inactives else None,
                connected_seconds=max(conns) if conns else None,
                is_mlo=is_mlo,
            )
        )

    return results


def parse_openwrt_collector_payload(target: DeviceTarget, payload: dict[str, Any]) -> DeviceFactSheet:
    """Normalize a JSON payload from `/usr/libexec/ng-collect.uc` into a canonical DeviceFactSheet."""
    sys_info = payload.get("system") if isinstance(payload.get("system"), dict) else {}
    release = sys_info.get("release") if isinstance(sys_info.get("release"), dict) else {}

    hostname = str(sys_info.get("hostname") or target.hostname).strip() or target.hostname
    model = str(target.model or sys_info.get("model") or sys_info.get("board_name") or "OpenWrt AP").strip()
    os_ver_parts = [
        str(release.get("distribution") or "").strip(),
        str(release.get("version") or "").strip(),
        str(release.get("revision") or "").strip(),
    ]
    os_version = " ".join(p for p in os_ver_parts if p) or str(sys_info.get("kernel") or "")
    uptime_raw = sys_info.get("uptime_seconds")
    uptime_seconds = float(uptime_raw) if isinstance(uptime_raw, (int, float)) else None

    # Parse bridge VLAN membership (`bridge -j vlan show`)
    port_pvid: dict[str, int] = {}
    port_tagged: dict[str, set[int]] = defaultdict(set)
    port_untagged: dict[str, set[int]] = defaultdict(set)
    vlan_ifaces: dict[int, set[str]] = defaultdict(set)
    vlan_tagged_ifaces: dict[int, set[str]] = defaultdict(set)
    vlan_untagged_ifaces: dict[int, set[str]] = defaultdict(set)

    for bv in payload.get("bridge_vlans") or []:
        if not isinstance(bv, dict) or not bv.get("ifname"):
            continue
        ifname = str(bv["ifname"]).strip()
        for entry in bv.get("vlans") or []:
            if not isinstance(entry, dict) or not isinstance(entry.get("vlan"), int):
                continue
            vid = entry["vlan"]
            if not (1 <= vid <= 4094):
                continue
            flags = {str(f).lower() for f in (entry.get("flags") or [])}
            vlan_ifaces[vid].add(ifname)
            if "pvid" in flags:
                port_pvid[ifname] = vid
            if "egress untagged" in flags or "untagged" in flags:
                port_untagged[ifname].add(vid)
                vlan_untagged_ifaces[vid].add(ifname)
            else:
                port_tagged[ifname].add(vid)
                vlan_tagged_ifaces[vid].add(ifname)

    # Parse VAP metadata so wireless interfaces carry SSID/band descriptions & VLAN tags
    wireless_blob = payload.get("wireless") if isinstance(payload.get("wireless"), dict) else {}
    vaps_by_if: dict[str, dict[str, Any]] = {}
    vlan_names: dict[int, str] = {1: "Management"}
    for vap in wireless_blob.get("vaps") or []:
        if not isinstance(vap, dict) or not vap.get("ifname"):
            continue
        ifname = str(vap["ifname"]).strip()
        vaps_by_if[ifname] = vap
        vid = vap.get("vlan_id")
        ssid = str(vap.get("ssid") or "").strip()
        if isinstance(vid, int) and 1 <= vid <= 4094:
            vlan_ifaces[vid].add(ifname)
            if vid not in vlan_names and ssid:
                vlan_names[vid] = ssid

    # Parse interfaces + telemetry counters
    interfaces: list[InterfaceInfo] = []
    upstream_if = str(target.optional_args.get("upstream_interface") or "eth0").strip()
    mgmt_ip = target.host

    for item in payload.get("interfaces") or []:
        if not isinstance(item, dict) or not item.get("name"):
            continue
        iname = str(item["name"]).strip()
        cidrs = [str(c).strip() for c in (item.get("ip_addresses") or []) if str(c).strip()]
        if iname in ("br-lan.1", "br-lan") and cidrs:
            for c in cidrs:
                if ":" not in c:
                    mgmt_ip = c.split("/", 1)[0]
                    break

        vap = vaps_by_if.get(iname)
        desc = ""
        access_vlan = port_pvid.get(iname)
        tagged_vlans = sorted(port_tagged.get(iname, set()))

        if vap is not None:
            ssid = str(vap.get("ssid") or "").strip()
            band = str(vap.get("band") or "").strip()
            ch = vap.get("channel")
            parts = [p for p in (ssid, band, f"ch{ch}" if ch else "") if p]
            desc = " · ".join(parts)
            if isinstance(vap.get("vlan_id"), int):
                access_vlan = vap["vlan_id"]
        elif "." in iname:
            tail = iname.rsplit(".", 1)[-1]
            if tail.isdigit():
                access_vlan = int(tail)
                vlan_ifaces[access_vlan].add(iname)

        if access_vlan is None and len(port_untagged.get(iname, set())) == 1:
            access_vlan = next(iter(port_untagged[iname]))

        is_trunk = bool(tagged_vlans) or len(port_tagged.get(iname, set()) | port_untagged.get(iname, set())) > 1
        speed_raw = item.get("speed_mbps")
        speed_mbps = int(speed_raw) if isinstance(speed_raw, (int, float)) and speed_raw > 0 else None

        if vap is not None:
            media_type, media_detail = "wifi", desc or "Wi-Fi"
        elif iname.startswith("br-"):
            if "." in iname:
                media_type, media_detail = "virtual", "Bridge VLAN"
            else:
                media_type, media_detail = "vmbr", iname
        elif iname.startswith(("eth", "lan", "wan")) and "." not in iname:
            media_type = "rj45"
            media_detail = f"{speed_mbps / 1000:g}GBASE-T" if speed_mbps else "RJ45"
        else:
            media_type, media_detail = classify_media_type(
                interface_name=iname,
                is_wireless=False,
            )

        def _cnt(key: str) -> int | None:
            v = item.get(key)
            return int(v) if isinstance(v, (int, float)) and v >= 0 else None

        interfaces.append(
            InterfaceInfo(
                name=iname,
                description=desc,
                is_up=bool(item.get("is_up", False)),
                is_enabled=True,
                speed_mbps=speed_mbps,
                media_type=media_type,
                media_detail=media_detail,
                mac_address=normalize_mac(item.get("mac_address")),
                ip_addresses=cidrs,
                access_vlan=access_vlan,
                tagged_vlans=tagged_vlans,
                is_trunk=is_trunk,
                bridge_ports=[str(p) for p in (item.get("bridge_ports") or [])],
                parent_bridge="br-lan" if vap is not None else None,
                rx_bytes=_cnt("rx_bytes"),
                tx_bytes=_cnt("tx_bytes"),
                rx_packets=_cnt("rx_packets"),
                tx_packets=_cnt("tx_packets"),
                rx_errors=_cnt("rx_errors"),
                tx_errors=_cnt("tx_errors"),
                rx_drops=_cnt("rx_drops"),
                tx_drops=_cnt("tx_drops"),
            )
        )

    # Parse LLDP neighbors
    lldp_neighbors = _parse_lldp_neighbors(payload.get("lldp"))

    # Parse radios & deduplicated wireless clients
    radios: list[WirelessRadioInfo] = []
    for r in wireless_blob.get("radios") or []:
        if not isinstance(r, dict) or not r.get("name"):
            continue
        radios.append(
            WirelessRadioInfo(
                name=str(r["name"]),
                up=bool(r.get("up", True)),
                band=str(r["band"]) if r.get("band") else None,
                channel=_to_int(r.get("channel")),
                htmode=str(r["htmode"]) if r.get("htmode") else None,
                tx_power_dbm=_to_int(r.get("tx_power_dbm")),
                noise_dbm=_to_int(r.get("noise_dbm")),
                channel_utilization_pct=_to_float(r.get("channel_utilization_pct")),
                ssids=[str(s) for s in (r.get("ssids") or []) if s],
                client_count=_to_int(r.get("client_count")) or 0,
            )
        )

    wireless_clients = _dedupe_wireless_clients(wireless_blob.get("clients") or [])

    # Build FDB mac_table: wireless clients on their VAP + downstream wired MACs (never upstream eth0!)
    mac_table: list[MacEntry] = []
    seen_fdb: set[tuple[str, str, int | None]] = set()
    for wc in wireless_clients:
        ifname = wc.interface or "wlan0"
        key = (wc.mac, ifname, wc.vlan_id)
        if key not in seen_fdb:
            seen_fdb.add(key)
            mac_table.append(MacEntry(mac=wc.mac, interface=ifname, vlan_id=wc.vlan_id))

    for fdb in payload.get("bridge_fdb") or []:
        if not isinstance(fdb, dict):
            continue
        ifname = str(fdb.get("interface") or "").strip()
        if not ifname or ifname == upstream_if or ifname.startswith("br-"):
            continue
        mac = normalize_mac(fdb.get("mac"))
        if not mac or not is_unicast_client_mac(mac):
            continue
        vid = fdb.get("vlan_id") if isinstance(fdb.get("vlan_id"), int) else None
        key = (mac, ifname, vid)
        if key not in seen_fdb:
            seen_fdb.add(key)
            mac_table.append(MacEntry(mac=mac, interface=ifname, vlan_id=vid))

    vlans = [
        VlanInfo(
            vlan_id=vid,
            name=vlan_names.get(vid, f"VLAN{vid}"),
            interfaces=sorted(vlan_ifaces[vid]),
            tagged_interfaces=sorted(vlan_tagged_ifaces.get(vid, set())),
            untagged_interfaces=sorted(vlan_untagged_ifaces.get(vid, set())),
        )
        for vid in sorted(vlan_ifaces.keys())
    ]

    warnings: list[str] = []
    if not lldp_neighbors:
        warnings.append("No LLDP neighbors reported by AP (verify lldpd is running on upstream port).")

    role = target.role if target.role != DeviceRole.UNKNOWN else DeviceRole.AP

    return DeviceFactSheet(
        id=target.id,
        hostname=hostname,
        management_ip=mgmt_ip,
        driver_used="openwrt:ssh_ro",
        role=role,
        status=DeviceStatus.ONLINE,
        vendor=target.vendor or "OpenWrt",
        model=model,
        os_version=os_version,
        uptime_seconds=uptime_seconds,
        ha_group_id=target.ha_group,
        capabilities=["read_only_discovery", "openwrt_ucode_collector", "wifi_telemetry"],
        interfaces=interfaces,
        lldp_neighbors=lldp_neighbors,
        vlans=vlans,
        mac_table=mac_table,
        wireless_radios=radios,
        wireless_clients=wireless_clients,
        warnings=warnings,
    )


def _fetch_openwrt_json_sync(target: DeviceTarget) -> dict[str, Any]:
    """Execute the read-only `/usr/libexec/ng-collect.uc` collector over SSH and decode JSON."""
    port = int(target.optional_args.get("port", 22))
    collector_path = str(target.optional_args.get("collector_path") or "/usr/libexec/ng-collect.uc")
    ssh_key_path = target.optional_args.get("ssh_key_path")
    timeout = settings.device_timeout_seconds

    client = paramiko.SSHClient()
    client.set_missing_host_key_policy(paramiko.AutoAddPolicy())

    connect_kwargs: dict[str, Any] = {
        "hostname": target.host,
        "port": port,
        "username": target.username or "root",
        "timeout": timeout,
        "banner_timeout": timeout,
        "auth_timeout": timeout,
        # Avoid Dropbear auth-attempt exhaustion when using explicit key or password auth
        "allow_agent": False,
        "look_for_keys": False,
    }
    if ssh_key_path:
        connect_kwargs["key_filename"] = os.path.expanduser(str(ssh_key_path))
        if target.password:
            connect_kwargs["passphrase"] = target.password
    elif target.password:
        connect_kwargs["password"] = target.password
    else:
        connect_kwargs["allow_agent"] = True
        connect_kwargs["look_for_keys"] = True

    try:
        client.connect(**connect_kwargs)
        _, stdout, stderr = client.exec_command(collector_path, timeout=timeout)
        raw_out = stdout.read().decode("utf-8", errors="replace").strip()
        raw_err = stderr.read().decode("utf-8", errors="replace").strip()
        exit_code = stdout.channel.recv_exit_status()
    except paramiko.SSHException as exc:
        if "no existing session" in str(exc).lower():
            raise RuntimeError(
                "Dropbear closed the SSH session during authentication "
                "(verify password / .env variable or set optional_args.ssh_key_path)"
            ) from exc
        raise
    finally:
        client.close()

    if exit_code != 0 or not raw_out:
        detail = raw_err or raw_out[:200] or f"exit status {exit_code}"
        raise RuntimeError(f"OpenWrt collector '{collector_path}' failed: {detail}")

    # Strip any MOTD/banner lines preceding the top-level JSON object
    start_idx = raw_out.find("{")
    if start_idx > 0:
        raw_out = raw_out[start_idx:]

    parsed = json.loads(raw_out)
    if not isinstance(parsed, dict):
        raise RuntimeError("OpenWrt collector returned non-object JSON payload")
    return parsed


class OpenWrtDriver:
    """Strictly read-only OpenWrt AP discovery driver."""

    name = "openwrt"

    async def discover(self, target: DeviceTarget) -> DeviceFactSheet:
        payload = await asyncio.to_thread(_fetch_openwrt_json_sync, target)
        return parse_openwrt_collector_payload(target, payload)
