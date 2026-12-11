"""Strictly read-only multi-vendor running-config backup collector (Phase 2B)."""

from __future__ import annotations

import asyncio
import json
import re
import time
from dataclasses import dataclass
from typing import Any

import httpx
from netmiko import ConnectHandler

from networkgrapher.config import settings
from networkgrapher.drivers.proxmox_driver import _build_auth_header, _pve_get, _pve_safe_get, _slug
from networkgrapher.models.history import (
    ConfigBackupDetail,
    ConfigBackupRunResult,
    ConfigBackupSummary,
)
from networkgrapher.models.site import DeviceTarget, SiteConfig
from networkgrapher.storage.store import TopologyStore


@dataclass
class RawConfigCapture:
    """Normalized single-device read-only config export."""

    device_id: str
    hostname: str
    driver_used: str
    config_text: str = ""
    startup_config_text: str = ""
    has_unsaved_changes: bool | None = None
    fmt: str = "text"
    error: str | None = None


_VOLATILE_DIFF_HEADER_PATTERNS = (
    r"current configuration\s*:.*|"
    r"startup configuration\s*:.*|"
    r"building configuration.*|"
    r"startup-config data location.*|"
    r"[^\r\n#]+#\s*show\s+(?:running-config|startup-config|configuration|current\s+running-config)\s*$|"
    r"clock set\s+\d{1,2}:\d{2}:\d{2}\b.*|"
    r"!\s*(?:time|command|last configuration change|nvram config last updated|no configuration change|(?:startup|running)-config\s+last\s+modified).*"
)

_VOLATILE_DIFF_HEADER_RE = re.compile(
    rf"^(?:{_VOLATILE_DIFF_HEADER_PATTERNS})$",
    re.IGNORECASE,
)

_VOLATILE_CONFIG_LINE_RE = re.compile(
    rf"^(?:{_VOLATILE_DIFF_HEADER_PATTERNS}|end)$",
    re.IGNORECASE,
)


_VOLATILE_SAVED_LINE_RE = re.compile(
    r"^(?:"
    r"clock set\s+\d{1,2}:\d{2}:\d{2}\b.*|"
    r"!\s*command\s*:.*|"
    r"!\s*(?:startup|running)-config\s+last\s+modified\b.*|"
    r"!\s*(?:time|last configuration change|nvram config last updated)(?:\s*:|\s+at\b).*"
    r")$",
    re.IGNORECASE,
)

_OPNSENSE_VOLATILE_KEYS = frozenset(
    {
        "statistics",
        "uptime",
        "last_change",
        "bytes received",
        "bytes transmitted",
        "packets received",
        "packets transmitted",
        "multicasts received",
        "multicasts transmitted",
    }
)


def _strip_volatile_json(obj: Any) -> Any:
    """Recursively remove runtime telemetry/counter keys from JSON config exports."""
    if isinstance(obj, dict):
        return {
            k: _strip_volatile_json(v)
            for k, v in obj.items()
            if str(k).strip().lower() not in _OPNSENSE_VOLATILE_KEYS
        }
    if isinstance(obj, list):
        return [_strip_volatile_json(item) for item in obj]
    return obj


def _clean_cli_config(raw: str) -> str:
    """Normalize CRLF endings, strip volatile wall-clock lines, and trim outer blank lines."""
    lines = [
        line.rstrip()
        for line in raw.replace("\r\n", "\n").replace("\r", "\n").splitlines()
        if not _VOLATILE_SAVED_LINE_RE.match(line.strip())
    ]
    text = "\n".join(lines).strip("\n")
    return f"{text}\n" if text else ""


def strip_volatile_diff_headers(config_text: str) -> str:
    """Strip volatile header/timestamp lines while keeping blank/`!` lines and `end` for diffs."""
    normalized = config_text.replace("\r\n", "\n").replace("\r", "\n")
    kept = [
        line
        for line in normalized.splitlines()
        if not _VOLATILE_DIFF_HEADER_RE.match(line.strip())
    ]
    if not kept:
        return ""
    return "\n".join(kept) + ("\n" if normalized.endswith("\n") else "")


def normalize_for_unsaved_compare(config_text: str) -> str:
    """Strip volatile header/comment lines so running vs. startup config comparisons avoid noise."""
    kept: list[str] = []
    for raw_line in config_text.replace("\r\n", "\n").replace("\r", "\n").splitlines():
        stripped = raw_line.strip()
        if not stripped or stripped in ("!", "#"):
            continue
        if _VOLATILE_CONFIG_LINE_RE.match(stripped):
            continue
        kept.append(raw_line.rstrip())
    return "\n".join(kept)


def compare_running_vs_startup(running_raw: str, startup_raw: str) -> bool | None:
    """Return True if running differs from startup/flash, False if saved, or None if invalid/truncated."""
    cleaned = _clean_cli_config(running_raw)
    startup_cleaned = _clean_cli_config(startup_raw)
    if not cleaned or not startup_cleaned:
        return None
    for low in (cleaned.lower(), startup_cleaned.lower()):
        if (
            "% invalid input detected" in low
            or "% incomplete command" in low
            or "% invalid command" in low
            or "% ambiguous command" in low
            or "error:" in low[:80]
        ):
            return None
    running_ends_cleanly = cleaned.rstrip().splitlines()[-1].strip().lower() == "end"
    startup_ends_cleanly = startup_cleaned.rstrip().splitlines()[-1].strip().lower() == "end"
    if running_ends_cleanly and not startup_ends_cleanly:
        return None
    return normalize_for_unsaved_compare(cleaned) != normalize_for_unsaved_compare(startup_cleaned)


def _backup_ssh_sync(
    target: DeviceTarget,
    device_type: str,
    cmd: str = "show running-config",
    startup_cmd: str | None = None,
) -> RawConfigCapture:
    """Collect read-only running-config (and optional startup/flash config) via Netmiko SSH."""
    port = int(target.optional_args.get("port", 22))
    secret = target.enable_password or target.optional_args.get("secret") or target.password or ""
    conn_params = {
        "device_type": device_type,
        "host": target.host,
        "port": port,
        "username": target.username or "",
        "password": target.password or "",
        "secret": secret,
        "conn_timeout": settings.device_timeout_seconds,
        "banner_timeout": 15,
        "auth_timeout": 15,
    }
    startup_raw = ""
    with ConnectHandler(**conn_params) as conn:
        if device_type in ("ruckus_fastiron", "arista_eos", "cisco_ios"):
            prompt = conn.find_prompt().strip()
            if prompt.endswith(">") and secret:
                try:
                    conn.enable()
                except Exception:  # noqa: BLE001
                    pass

        if device_type == "tplink_jetstream":
            # Resolve prompt once after session_preparation, then let the channel settle
            time.sleep(0.3)
            conn.clear_buffer()
            if not conn.base_prompt:
                conn.find_prompt()
                time.sleep(0.3)
                conn.clear_buffer()

        def _exec(c: str) -> str:
            if device_type == "tplink_jetstream":
                prompt_pat = (
                    rf"{re.escape(conn.base_prompt)}[ \t]*#"
                    if conn.base_prompt
                    else r"[^\r\n!#]+#"
                )
                # TP-Link JetStream configs always terminate with a standalone `end` line
                # followed by the switch prompt; anchoring on `end` + prompt prevents stopping
                # early on leftover prompts or `#` separator lines inside the config body.
                is_cfg_cmd = "running-config" in c or "startup-config" in c
                expect_pat = (
                    rf"(?m)^end[ \t]*[\r\n]+{prompt_pat}" if is_cfg_cmd else rf"(?m)^{prompt_pat}"
                )
                for _attempt in range(2):
                    time.sleep(0.3)
                    conn.clear_buffer()
                    try:
                        res = conn.send_command(
                            c,
                            expect_string=expect_pat,
                            read_timeout=45,
                            cmd_verify=False,
                            strip_prompt=True,
                            strip_command=True,
                        )
                    except Exception:  # noqa: BLE001
                        # Drain any in-flight output cleanly before retrying
                        time.sleep(1.0)
                        conn.clear_buffer()
                        continue
                    cleaned_try = res.strip()
                    if not cleaned_try:
                        time.sleep(0.5)
                        continue
                    if is_cfg_cmd:
                        # Strip trailing prompt if strip_prompt left it on the last line
                        lines = cleaned_try.splitlines()
                        if lines and re.match(rf"^{prompt_pat}\s*$", lines[-1].strip()):
                            lines.pop()
                        # Drop any leading echoed command line
                        if lines and c.lower() in lines[0].lower():
                            lines.pop(0)
                        # Ensure complete config framing (starts with `!` and ends with `end`)
                        body = "\n".join(lines).strip()
                        if body.startswith("!") and lines[-1].strip().lower() == "end":
                            return body
                        time.sleep(1.0)
                        conn.clear_buffer()
                        continue
                    return cleaned_try
                return ""
            return conn.send_command(c, read_timeout=45)

        out = _exec(cmd)
        if startup_cmd:
            try:
                startup_raw = _exec(startup_cmd)
            except Exception:  # noqa: BLE001
                startup_raw = ""

    cleaned = _clean_cli_config(out)
    low = cleaned.lower()
    if (
        not cleaned
        or "% invalid input detected" in low
        or "% incomplete command" in low
        or "% invalid command" in low
        or "% ambiguous command" in low
    ):
        return RawConfigCapture(
            device_id=target.id,
            hostname=target.hostname,
            driver_used=f"{target.driver}:backup_ro",
            error=f"Invalid or empty output returned from '{cmd}'",
        )

    startup_cleaned = _clean_cli_config(startup_raw)
    startup_low = startup_cleaned.lower()
    has_unsaved: bool | None = None
    # Sanity guard: if running config ends with `end`, require startup config to end with `end`
    # too so a truncated SSH read never triggers a false-positive unsaved-config alert.
    running_ends_cleanly = cleaned.rstrip().splitlines()[-1].strip().lower() == "end"
    startup_ends_cleanly = (
        bool(startup_cleaned)
        and startup_cleaned.rstrip().splitlines()[-1].strip().lower() == "end"
    )
    if (
        startup_cmd
        and startup_cleaned
        and "% invalid input detected" not in startup_low
        and "% incomplete command" not in startup_low
        and "error:" not in startup_low[:80]
        and (not running_ends_cleanly or startup_ends_cleanly)
    ):
        has_unsaved = normalize_for_unsaved_compare(cleaned) != normalize_for_unsaved_compare(
            startup_cleaned
        )
    else:
        startup_cleaned = ""

    return RawConfigCapture(
        device_id=target.id,
        hostname=target.hostname,
        driver_used=f"{target.driver}:backup_ro",
        config_text=cleaned,
        startup_config_text=startup_cleaned,
        has_unsaved_changes=has_unsaved,
        fmt="text",
    )


async def _backup_opnsense(target: DeviceTarget) -> RawConfigCapture:
    """Export OPNsense config.xml (GET only), falling back to JSON interface/route snapshot."""
    api_key = target.api_key or target.username or ""
    api_secret = target.api_secret or target.password or ""
    if not api_key or not api_secret:
        return RawConfigCapture(
            device_id=target.id,
            hostname=target.hostname,
            driver_used="opnsense:backup_ro",
            error="OPNsense backup requires api_key and api_secret",
        )

    port = int(target.optional_args.get("port", 443))
    verify_ssl = bool(target.optional_args.get("verify_ssl", False))
    base_url = f"https://{target.host}:{port}"

    async with httpx.AsyncClient(
        base_url=base_url,
        auth=(api_key, api_secret),
        verify=verify_ssl,
        timeout=max(settings.device_timeout_seconds, 20),
    ) as client:
        resp = await client.get("/api/core/backup/download/this")
        if resp.status_code == 200 and "<opnsense" in resp.text[:400].lower():
            return RawConfigCapture(
                device_id=target.id,
                hostname=target.hostname,
                driver_used="opnsense:xml_backup_ro",
                config_text=_clean_cli_config(resp.text),
                fmt="xml",
            )

        # Fallback: export read-only JSON overview if API key lacks System: Backup privilege
        # Strip live interface packet/byte statistics so SHA-256 only flips on real config changes.
        ov = await client.get("/api/interfaces/overview/export")
        if ov.status_code == 200:
            cleaned_overview = _strip_volatile_json(ov.json())
            payload: dict[str, Any] = {
                "_note": (
                    f"Full XML backup returned HTTP {resp.status_code}; "
                    "grant 'System: Backup' privilege for full config.xml export."
                ),
                "interfaces_overview": cleaned_overview,
            }
            return RawConfigCapture(
                device_id=target.id,
                hostname=target.hostname,
                driver_used="opnsense:json_fallback_ro",
                config_text=json.dumps(payload, indent=2, sort_keys=True) + "\n",
                fmt="json",
            )

        return RawConfigCapture(
            device_id=target.id,
            hostname=target.hostname,
            driver_used="opnsense:backup_ro",
            error=f"OPNsense backup failed (HTTP {resp.status_code})",
        )


async def _backup_proxmox(target: DeviceTarget) -> list[RawConfigCapture]:
    """Export deterministic read-only JSON network + guest config snapshots per Proxmox node."""
    auth_header = _build_auth_header(target)
    port = int(target.optional_args.get("port", 8006))
    verify_ssl = bool(target.optional_args.get("verify_ssl", False))
    node_filter = str(target.optional_args.get("node") or "").strip() or None
    base_url = f"https://{target.host}:{port}/api2/json"

    captures: list[RawConfigCapture] = []
    async with httpx.AsyncClient(
        base_url=base_url,
        headers={"Authorization": auth_header},
        verify=verify_ssl,
        timeout=max(settings.device_timeout_seconds, 20),
    ) as client:
        nodes_raw = await _pve_get(client, "/nodes")
        if not isinstance(nodes_raw, list) or not nodes_raw:
            return [
                RawConfigCapture(
                    device_id=target.id,
                    hostname=target.hostname,
                    driver_used="proxmox:backup_ro",
                    error="Proxmox API returned no nodes",
                )
            ]

        filtered = [
            n
            for n in nodes_raw
            if isinstance(n, dict)
            and n.get("node")
            and (not node_filter or str(n["node"]).lower() == node_filter.lower())
        ]
        single_mode = len(filtered) == 1

        for node_entry in filtered:
            node_name = str(node_entry["node"]).strip()
            node_slug = _slug(node_name)
            if single_mode and (
                node_filter or node_slug == _slug(target.hostname) or node_slug == _slug(target.id)
            ):
                node_id = target.id
            elif node_slug.startswith(_slug(target.id)):
                node_id = node_slug
            else:
                node_id = f"{target.id}-{node_slug}"

            if str(node_entry.get("status") or "").lower() != "online":
                captures.append(
                    RawConfigCapture(
                        device_id=node_id,
                        hostname=node_name,
                        driver_used="proxmox:backup_ro",
                        error=f"Proxmox node '{node_name}' is offline",
                    )
                )
                continue

            net = await _pve_safe_get(client, f"/nodes/{node_name}/network") or []
            qemu_list = await _pve_safe_get(client, f"/nodes/{node_name}/qemu") or []
            lxc_list = await _pve_safe_get(client, f"/nodes/{node_name}/lxc") or []

            sem = asyncio.Semaphore(8)
            qemu_configs: dict[str, Any] = {}
            lxc_configs: dict[str, Any] = {}

            async def _fetch_cfg(gtype: str, vmid: int, dest: dict[str, Any]) -> None:
                async with sem:
                    cfg = await _pve_safe_get(client, f"/nodes/{node_name}/{gtype}/{vmid}/config")
                    if isinstance(cfg, dict):
                        # Strip volatile digest field so SHA-256 only changes on real config edits
                        dest[str(vmid)] = {k: v for k, v in cfg.items() if k != "digest"}

            tasks = []
            for q in qemu_list if isinstance(qemu_list, list) else []:
                if isinstance(q, dict) and q.get("vmid") is not None:
                    tasks.append(_fetch_cfg("qemu", int(q["vmid"]), qemu_configs))
            for c in lxc_list if isinstance(lxc_list, list) else []:
                if isinstance(c, dict) and c.get("vmid") is not None:
                    tasks.append(_fetch_cfg("lxc", int(c["vmid"]), lxc_configs))
            if tasks:
                await asyncio.gather(*tasks)

            doc = {
                "node": node_name,
                "network": sorted(
                    [i for i in net if isinstance(i, dict)],
                    key=lambda x: str(x.get("iface") or ""),
                ),
                "qemu_configs": dict(sorted(qemu_configs.items(), key=lambda kv: int(kv[0]))),
                "lxc_configs": dict(sorted(lxc_configs.items(), key=lambda kv: int(kv[0]))),
            }
            captures.append(
                RawConfigCapture(
                    device_id=node_id,
                    hostname=node_name,
                    driver_used="proxmox:json_backup_ro",
                    config_text=json.dumps(doc, indent=2, sort_keys=True) + "\n",
                    fmt="json",
                )
            )
    return captures


def _backup_demo(target: DeviceTarget) -> RawConfigCapture:
    """Return a clean sanitized sample running config for offline demo testing."""
    cfg = (
        f"! Demo read-only running-config snapshot for {target.hostname}\n"
        f"hostname {target.hostname}\n"
        "!\n"
        "vlan 10\n"
        "   name Management\n"
        "vlan 20\n"
        "   name Servers\n"
        "vlan 30\n"
        "   name Users\n"
        "!\n"
        "interface Management1\n"
        f"   ip address {target.host}/24\n"
        "!\n"
        "end\n"
    )
    return RawConfigCapture(
        device_id=target.id,
        hostname=target.hostname,
        driver_used="demo:backup_ro",
        config_text=cfg,
        fmt="text",
    )


def _sanitize_openwrt_uci(text: str) -> str:
    """Redact Wi-Fi PSKs, RADIUS secrets, and passwords from read-only `uci export` output."""
    redacted_lines: list[str] = []
    for line in text.splitlines():
        if re.match(r"^\s*option\s+(?:key|auth_secret|password|secret|acct_secret)\s+", line, re.IGNORECASE):
            prefix = re.match(r"^(\s*option\s+\S+)\s+", line, re.IGNORECASE)
            redacted_lines.append(f"{prefix.group(1)} '<redacted>'" if prefix else "\toption secret '<redacted>'")
        else:
            redacted_lines.append(line)
    return "\n".join(redacted_lines).strip() + "\n"


def _backup_openwrt_sync(target: DeviceTarget) -> RawConfigCapture:
    """Capture sanitized read-only UCI network/wireless/lldpd config from an OpenWrt AP."""
    import os
    import paramiko

    port = int(target.optional_args.get("port", 22))
    ssh_key_path = target.optional_args.get("ssh_key_path")
    timeout = settings.device_timeout_seconds

    client = paramiko.SSHClient()
    client.set_missing_host_key_policy(paramiko.AutoAddPolicy())
    kwargs: dict[str, Any] = {
        "hostname": target.host,
        "port": port,
        "username": target.username or "root",
        "timeout": timeout,
        "banner_timeout": timeout,
        "auth_timeout": timeout,
        "allow_agent": False,
        "look_for_keys": False,
    }
    if ssh_key_path:
        kwargs["key_filename"] = os.path.expanduser(str(ssh_key_path))
        if target.password:
            kwargs["passphrase"] = target.password
    elif target.password:
        kwargs["password"] = target.password
    else:
        kwargs["allow_agent"] = True
        kwargs["look_for_keys"] = True

    cmd = "uci export system; uci export network; uci export wireless; uci export lldpd"
    try:
        client.connect(**kwargs)
        _, stdout, stderr = client.exec_command(cmd, timeout=timeout)
        raw_out = stdout.read().decode("utf-8", errors="replace").strip()
        raw_err = stderr.read().decode("utf-8", errors="replace").strip()
        exit_code = stdout.channel.recv_exit_status()
    finally:
        client.close()

    if exit_code != 0 or not raw_out:
        raise RuntimeError(raw_err or f"OpenWrt UCI export failed (exit {exit_code})")

    # Forced-command read-only SSH keys return collector JSON instead of UCI; store sanitized snapshot cleanly
    if raw_out.lstrip().startswith("{"):
        return RawConfigCapture(
            device_id=target.id,
            hostname=target.hostname,
            driver_used="openwrt:collector_ro",
            config_text=raw_out + "\n",
            fmt="json",
        )

    return RawConfigCapture(
        device_id=target.id,
        hostname=target.hostname,
        driver_used="openwrt:uci_ro",
        config_text=_sanitize_openwrt_uci(raw_out),
        fmt="text",
    )


async def _backup_target(target: DeviceTarget, sem: asyncio.Semaphore) -> list[RawConfigCapture]:
    async with sem:
        try:
            match target.driver:
                case "arista_ssh" | "napalm":
                    return [
                        await asyncio.to_thread(
                            _backup_ssh_sync,
                            target,
                            "arista_eos",
                            "show running-config",
                            "show startup-config",
                        )
                    ]
                case "ruckus_icx":
                    return [
                        await asyncio.to_thread(
                            _backup_ssh_sync,
                            target,
                            "ruckus_fastiron",
                            "show running-config",
                            "show configuration",
                        )
                    ]
                case "tplink_ssh":
                    return [
                        await asyncio.to_thread(
                            _backup_ssh_sync,
                            target,
                            "tplink_jetstream",
                            "show running-config",
                            "show startup-config",
                        )
                    ]
                case "trendnet_ssh":
                    return [
                        await asyncio.to_thread(
                            _backup_ssh_sync, target, "cisco_ios", "show current running-config", None
                        )
                    ]
                case "opnsense":
                    return [await _backup_opnsense(target)]
                case "proxmox":
                    return await _backup_proxmox(target)
                case "openwrt":
                    return [await asyncio.to_thread(_backup_openwrt_sync, target)]
                case "demo":
                    return [_backup_demo(target)]
                case "snmp" | "sonicwall":
                    return [
                        RawConfigCapture(
                            device_id=target.id,
                            hostname=target.hostname,
                            driver_used=f"{target.driver}:backup_ro",
                            error=f"Running-config export is not yet supported for driver '{target.driver}'",
                        )
                    ]
                case _:
                    return [
                        RawConfigCapture(
                            device_id=target.id,
                            hostname=target.hostname,
                            driver_used=f"{target.driver}:backup_ro",
                            error=f"Unsupported driver '{target.driver}'",
                        )
                    ]
        except Exception as exc:  # noqa: BLE001
            return [
                RawConfigCapture(
                    device_id=target.id,
                    hostname=target.hostname,
                    driver_used=f"{target.driver}:backup_ro",
                    error=str(exc),
                )
            ]


async def run_site_config_backups(site: SiteConfig, store: TopologyStore) -> ConfigBackupRunResult:
    """Concurrently capture read-only running configs for a site and persist to SQLite."""
    sem = asyncio.Semaphore(settings.discovery_concurrency)
    batches = await asyncio.gather(*[_backup_target(t, sem) for t in site.devices])

    saved: list[ConfigBackupSummary] = []
    succeeded = 0
    changed = 0
    unchanged = 0
    unsaved = 0
    failed = 0

    for batch in batches:
        for cap in batch:
            summary = store.save_config_backup(
                site_id=site.id,
                device_id=cap.device_id,
                hostname=cap.hostname,
                driver_used=cap.driver_used,
                config_text=cap.config_text,
                startup_config_text=cap.startup_config_text,
                has_unsaved_changes=cap.has_unsaved_changes,
                fmt=cap.fmt,
                error=cap.error,
            )
            saved.append(summary)
            if cap.error:
                failed += 1
            else:
                succeeded += 1
                if summary.changed:
                    changed += 1
                else:
                    unchanged += 1
                if summary.has_unsaved_changes:
                    unsaved += 1

    return ConfigBackupRunResult(
        site_id=site.id,
        site_name=site.name,
        read_only=True,
        total_devices=len(saved),
        succeeded=succeeded,
        changed=changed,
        unchanged=unchanged,
        unsaved=unsaved,
        failed=failed,
        backups=saved,
    )


async def backup_device_config(
    site: SiteConfig,
    device_id: str,
    store: TopologyStore,
) -> ConfigBackupDetail | None:
    """Capture a strictly read-only running + startup config snapshot for a single device."""
    target = next(
        (t for t in site.devices if t.id == device_id),
        None,
    )
    if target is None:
        target = next(
            (t for t in site.devices if t.hostname.lower() == device_id.lower()),
            None,
        )
    if target is None:
        return None

    sem = asyncio.Semaphore(1)
    captures = await _backup_target(target, sem)
    if not captures:
        return None

    chosen: ConfigBackupDetail | None = None
    for cap in captures:
        summary = store.save_config_backup(
            site_id=site.id,
            device_id=cap.device_id,
            hostname=cap.hostname,
            driver_used=cap.driver_used,
            config_text=cap.config_text,
            startup_config_text=cap.startup_config_text,
            has_unsaved_changes=cap.has_unsaved_changes,
            fmt=cap.fmt,
            error=cap.error,
        )
        detail = store.get_config_backup(site.id, summary.id)
        if detail is not None and (chosen is None or cap.device_id == device_id):
            chosen = detail
    return chosen
