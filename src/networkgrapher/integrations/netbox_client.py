"""Strictly read-only NetBox REST API client (HTTP GET only, NetBox v3.x & v4.x)."""

from __future__ import annotations

import asyncio
from dataclasses import dataclass, field
from typing import Any

import httpx

from networkgrapher.config import settings
from networkgrapher.models.site import NetBoxConfig


def build_netbox_auth_header(token: str) -> str:
    """Format Authorization header for NetBox v1 (`Token ...`) and v2 (`Bearer ...`) tokens."""
    cleaned = token.strip()
    if not cleaned:
        raise RuntimeError("NetBox configuration requires a non-empty API token")
    lower = cleaned.lower()
    if lower.startswith(("bearer ", "token ")):
        return cleaned
    if cleaned.startswith("nbt_") or "." in cleaned:
        return f"Bearer {cleaned}"
    return f"Token {cleaned}"


@dataclass
class NetBoxDataset:
    """Raw read-only NetBox objects fetched for reconciliation."""

    base_url: str
    version: str = ""
    devices: list[dict[str, Any]] = field(default_factory=list)
    interfaces: list[dict[str, Any]] = field(default_factory=list)
    cables: list[dict[str, Any]] = field(default_factory=list)
    vlans: list[dict[str, Any]] = field(default_factory=list)
    prefixes: list[dict[str, Any]] = field(default_factory=list)
    virtual_machines: list[dict[str, Any]] = field(default_factory=list)
    vm_interfaces: list[dict[str, Any]] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)


async def _get_paginated(
    client: httpx.AsyncClient,
    path: str,
    params: dict[str, Any] | None = None,
    warnings: list[str] | None = None,
) -> list[dict[str, Any]]:
    """Follow NetBox pagination using strictly HTTP GET."""
    results: list[dict[str, Any]] = []
    next_url: str | None = path
    query = {"limit": 500, **(params or {})}
    first_page = True

    while next_url:
        resp = await client.get(next_url, params=query if first_page else None)
        first_page = False
        if resp.status_code == 401:
            raise RuntimeError("NetBox API authentication failed (401 Unauthorized)")
        if resp.status_code == 403:
            if warnings is not None:
                warnings.append(f"NetBox token lacks read permission for {path} (403 Forbidden)")
            return results
        resp.raise_for_status()
        payload = resp.json()
        if not isinstance(payload, dict):
            break
        batch = payload.get("results")
        if isinstance(batch, list):
            results.extend(item for item in batch if isinstance(item, dict))
        raw_next = payload.get("next")
        next_url = str(raw_next) if raw_next else None

    return results


async def fetch_netbox_dataset(config: NetBoxConfig) -> NetBoxDataset:
    """Fetch read-only NetBox DCIM, IPAM, and Virtualization records via HTTP GET."""
    base_url = config.url.strip().rstrip("/")
    if not base_url:
        raise RuntimeError("NetBox configuration requires a non-empty URL")
    auth_header = build_netbox_auth_header(config.token)

    warnings: list[str] = []
    site_params = {"site": config.site_slug} if config.site_slug else {}

    async with httpx.AsyncClient(
        base_url=base_url,
        headers={"Authorization": auth_header, "Accept": "application/json"},
        verify=config.verify_ssl,
        timeout=settings.device_timeout_seconds,
    ) as client:
        status_resp = await client.get("/api/status/")
        if status_resp.status_code in (401, 403):
            raise RuntimeError(
                f"NetBox API rejected credentials ({status_resp.status_code}): check token & permissions"
            )
        status_resp.raise_for_status()
        status_json = status_resp.json() if status_resp.content else {}
        version = str(status_json.get("netbox-version") or "")

        # Fetch all read-only inventories concurrently
        (
            devices,
            interfaces,
            cables,
            vlans,
            prefixes,
            vms,
            vm_ifaces,
        ) = await asyncio.gather(
            _get_paginated(client, "/api/dcim/devices/", site_params, warnings),
            _get_paginated(client, "/api/dcim/interfaces/", site_params, warnings),
            _get_paginated(client, "/api/dcim/cables/", {}, warnings),
            _get_paginated(client, "/api/ipam/vlans/", site_params, warnings),
            _get_paginated(client, "/api/ipam/prefixes/", {}, warnings),
            _get_paginated(client, "/api/virtualization/virtual-machines/", site_params, warnings),
            _get_paginated(client, "/api/virtualization/interfaces/", {}, warnings),
        )

    return NetBoxDataset(
        base_url=base_url,
        version=version,
        devices=devices,
        interfaces=interfaces,
        cables=cables,
        vlans=vlans,
        prefixes=prefixes,
        virtual_machines=vms,
        vm_interfaces=vm_ifaces,
        warnings=warnings,
    )
