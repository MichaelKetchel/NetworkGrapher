"""Per-site / per-project inventory configuration and YAML loader."""

from __future__ import annotations

import os
import re
from pathlib import Path
from typing import Any, Literal

import yaml
from dotenv import dotenv_values
from pydantic import BaseModel, Field

from networkgrapher.models.topology import DeviceRole

_ENV_PATTERN = re.compile(r"\$\{([A-Za-z_][A-Za-z0-9_]*)\}")

DriverType = Literal[
    "napalm",
    "arista_ssh",
    "snmp",
    "sonicwall",
    "opnsense",
    "ruckus_icx",
    "tplink_ssh",
    "trendnet_ssh",
    "proxmox",
    "openwrt",
    "demo",
]


def _expand_env(value: Any, env_map: dict[str, str] | None = None) -> Any:
    """Recursively expand `${VAR}` placeholders using environment variables (with live `.env` fallback)."""
    lookup = env_map if env_map is not None else os.environ
    if isinstance(value, str):
        return _ENV_PATTERN.sub(lambda m: lookup.get(m.group(1), ""), value)
    if isinstance(value, list):
        return [_expand_env(item, lookup) for item in value]
    if isinstance(value, dict):
        return {k: _expand_env(v, lookup) for k, v in value.items()}
    return value


class DeviceTarget(BaseModel):
    """A single managed network device within a site inventory."""

    id: str
    hostname: str
    host: str
    driver: DriverType
    napalm_driver: str | None = None
    role: DeviceRole = DeviceRole.UNKNOWN
    vendor: str | None = None
    model: str | None = None
    ha_group: str | None = None
    username: str | None = None
    password: str | None = None
    enable_password: str | None = None
    api_key: str | None = None
    api_secret: str | None = None
    snmp_community: str | None = None
    snmp_port: int = 161
    optional_args: dict[str, Any] = Field(default_factory=dict)


class NetBoxConfig(BaseModel):
    """Optional per-site read-only NetBox API connection settings."""

    url: str
    token: str
    site_slug: str | None = None
    verify_ssl: bool = False


class SiteConfig(BaseModel):
    """Logical site / project boundary (e.g. 'work', 'home', 'demo')."""

    id: str
    name: str
    description: str = ""
    read_only: bool = True
    devices: list[DeviceTarget] = Field(default_factory=list)
    netbox: NetBoxConfig | None = None


class SiteSummary(BaseModel):
    """Safe API view of a site without exposing device credentials."""

    id: str
    name: str
    description: str
    read_only: bool
    device_count: int
    last_discovered_at: str | None = None
    has_netbox: bool = False


def list_site_files(sites_dir: Path) -> list[Path]:
    """Return active site YAML files (skips `*.example.yaml` templates)."""
    if not sites_dir.exists():
        return []
    files: list[Path] = []
    for path in sorted(sites_dir.glob("*.yaml")):
        if path.name.endswith(".example.yaml"):
            continue
        files.append(path)
    return files


def load_site(path: Path) -> SiteConfig:
    """Load and validate a site YAML file with `${ENV_VAR}` substitution (re-reads `.env` live)."""
    raw = yaml.safe_load(path.read_text(encoding="utf-8")) or {}
    env_map: dict[str, str] = {}
    dotenv_path = path.resolve().parent.parent / ".env"
    if dotenv_path.is_file():
        for k, v in dotenv_values(dotenv_path).items():
            if k and v is not None:
                env_map[k] = v
    # Process environment variables always take precedence over `.env`
    env_map.update(os.environ)
    expanded = _expand_env(raw, env_map)
    return SiteConfig.model_validate(expanded)


def load_all_sites(sites_dir: Path) -> dict[str, SiteConfig]:
    """Load all configured sites keyed by site ID."""
    sites: dict[str, SiteConfig] = {}
    for path in list_site_files(sites_dir):
        site = load_site(path)
        sites[site.id] = site
    return sites
