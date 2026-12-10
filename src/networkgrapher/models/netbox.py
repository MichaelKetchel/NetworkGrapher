"""Canonical Pydantic models for read-only NetBox reconciliation and drift reports."""

from __future__ import annotations

from datetime import datetime, timezone
from typing import Literal

from pydantic import BaseModel, Field

AuditStatus = Literal["matched", "drifted", "live_only", "netbox_only"]


class NetBoxFieldDiff(BaseModel):
    """A single field-level discrepancy between live discovery and NetBox."""

    field: str
    live_value: str
    netbox_value: str


class NetBoxDeviceAudit(BaseModel):
    """Reconciliation result for a physical infrastructure device or VM/LXC."""

    status: AuditStatus
    match_method: str | None = None  # "name", "id", "ip", "mac"
    is_vm: bool = False
    live_id: str | None = None
    live_hostname: str | None = None
    live_role: str | None = None
    live_ip: str | None = None
    netbox_id: int | None = None
    netbox_name: str | None = None
    netbox_url: str | None = None
    netbox_site: str | None = None
    netbox_rack: str | None = None
    netbox_role: str | None = None
    diffs: list[NetBoxFieldDiff] = Field(default_factory=list)
    missing_interfaces_in_netbox: list[str] = Field(default_factory=list)
    extra_interfaces_in_netbox: list[str] = Field(default_factory=list)


class NetBoxCableAudit(BaseModel):
    """Reconciliation result for a physical/LAG/MAC link vs. NetBox dcim.cables."""

    status: AuditStatus
    source_device: str
    source_interface: str
    target_device: str
    target_interface: str
    live_link_id: str | None = None
    discovery_source: str | None = None
    speed_mbps: int | None = None
    netbox_cable_id: int | None = None
    netbox_url: str | None = None


class NetBoxVlanAudit(BaseModel):
    """Reconciliation result for a VLAN vs. NetBox ipam.vlans."""

    status: AuditStatus
    vlan_id: int
    live_name: str = ""
    netbox_name: str = ""
    netbox_id: int | None = None
    netbox_url: str | None = None
    live_device_count: int = 0
    diffs: list[NetBoxFieldDiff] = Field(default_factory=list)


class NetBoxPrefixAudit(BaseModel):
    """Reconciliation result for a discovered L3 subnet vs. NetBox ipam.prefixes."""

    status: AuditStatus
    cidr: str
    live_vlan_id: int | None = None
    netbox_vlan_id: int | None = None
    netbox_id: int | None = None
    netbox_url: str | None = None
    description: str = ""
    diffs: list[NetBoxFieldDiff] = Field(default_factory=list)


class NetBoxCategoryCounts(BaseModel):
    """Summary counters for a single reconciliation category."""

    matched: int = 0
    drifted: int = 0
    live_only: int = 0
    netbox_only: int = 0


class NetBoxAuditSummary(BaseModel):
    """High-level audit totals across all NetBox object categories."""

    devices: NetBoxCategoryCounts = Field(default_factory=NetBoxCategoryCounts)
    vms: NetBoxCategoryCounts = Field(default_factory=NetBoxCategoryCounts)
    cables: NetBoxCategoryCounts = Field(default_factory=NetBoxCategoryCounts)
    vlans: NetBoxCategoryCounts = Field(default_factory=NetBoxCategoryCounts)
    prefixes: NetBoxCategoryCounts = Field(default_factory=NetBoxCategoryCounts)


class NetBoxAuditReport(BaseModel):
    """Complete read-only reconciliation report comparing a live snapshot against NetBox."""

    site_id: str
    site_name: str
    netbox_version: str = ""
    site_filter: str | None = None
    read_only: bool = True
    audited_at: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))
    summary: NetBoxAuditSummary = Field(default_factory=NetBoxAuditSummary)
    devices: list[NetBoxDeviceAudit] = Field(default_factory=list)
    vms: list[NetBoxDeviceAudit] = Field(default_factory=list)
    cables: list[NetBoxCableAudit] = Field(default_factory=list)
    vlans: list[NetBoxVlanAudit] = Field(default_factory=list)
    prefixes: list[NetBoxPrefixAudit] = Field(default_factory=list)
    warnings: list[str] = Field(default_factory=list)
