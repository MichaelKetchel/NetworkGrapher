"""Canonical Pydantic models for Phase 2 snapshot history, topology drift, and config backups."""

from __future__ import annotations

from datetime import datetime, timezone
from typing import Literal

from pydantic import BaseModel, Field

DriftSeverity = Literal["critical", "warning", "info"]
DriftCategory = Literal["device", "link", "vlan", "subnet"]


class SnapshotSummary(BaseModel):
    """Lightweight metadata row for a persisted historical TopologySnapshot."""

    id: int
    site_id: str
    collected_at: str
    device_count: int = 0
    link_count: int = 0
    vlan_count: int = 0
    warning_count: int = 0


class DriftEvent(BaseModel):
    """A single detected change between two historical TopologySnapshots."""

    severity: DriftSeverity
    category: DriftCategory
    kind: str
    entity_id: str | None = None
    title: str
    detail: str
    before: str | None = None
    after: str | None = None


class DriftCounts(BaseModel):
    critical: int = 0
    warning: int = 0
    info: int = 0
    total: int = 0


class TopologyDriftReport(BaseModel):
    """Comparison report between two persisted snapshots of the same site."""

    site_id: str
    site_name: str
    from_snapshot_id: int | None = None
    from_collected_at: str | None = None
    to_snapshot_id: int | None = None
    to_collected_at: str | None = None
    has_baseline: bool = False
    counts: DriftCounts = Field(default_factory=DriftCounts)
    events: list[DriftEvent] = Field(default_factory=list)


class ConfigBackupSummary(BaseModel):
    """Metadata for a single read-only device configuration snapshot (without full text)."""

    id: int
    site_id: str
    device_id: str
    hostname: str
    driver_used: str
    collected_at: str
    sha256: str
    line_count: int
    byte_size: int
    changed: bool = True
    has_unsaved_changes: bool | None = None
    format: str = "text"  # "text" | "xml" | "json"
    error: str | None = None


class ConfigBackupDetail(ConfigBackupSummary):
    """Full read-only configuration backup including raw config text."""

    config_text: str = ""
    startup_config_text: str = ""


class ConfigBackupRunResult(BaseModel):
    """Summary returned after running read-only config backups for a site."""

    site_id: str
    site_name: str
    read_only: bool = True
    collected_at: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))
    total_devices: int = 0
    succeeded: int = 0
    changed: int = 0
    unchanged: int = 0
    unsaved: int = 0
    failed: int = 0
    backups: list[ConfigBackupSummary] = Field(default_factory=list)


class DiffRow(BaseModel):
    """A single aligned row for side-by-side configuration diff rendering."""

    tag: Literal["equal", "insert", "delete", "replace"]
    left_line: int | None = None
    left_text: str = ""
    right_line: int | None = None
    right_text: str = ""


class ConfigDiffReport(BaseModel):
    """Side-by-side and unified diff between two stored config backups."""

    site_id: str
    device_id: str
    hostname: str
    from_backup: ConfigBackupSummary
    to_backup: ConfigBackupSummary
    identical: bool = False
    added_lines: int = 0
    removed_lines: int = 0
    unified_diff: str = ""
    rows: list[DiffRow] = Field(default_factory=list)
