"""Pure side-by-side and unified diff computation for stored configuration backups."""

from __future__ import annotations

import difflib

from networkgrapher.models.history import (
    ConfigBackupDetail,
    ConfigBackupSummary,
    ConfigDiffReport,
    DiffRow,
)


def compute_config_diff(
    from_backup: ConfigBackupDetail,
    to_backup: ConfigBackupDetail,
) -> ConfigDiffReport:
    """Compute aligned side-by-side DiffRows and unified diff text between two config backups."""
    left_lines = from_backup.config_text.splitlines()
    right_lines = to_backup.config_text.splitlines()

    matcher = difflib.SequenceMatcher(None, left_lines, right_lines)
    rows: list[DiffRow] = []
    added = 0
    removed = 0

    for tag, i1, i2, j1, j2 in matcher.get_opcodes():
        if tag == "equal":
            for offset in range(i2 - i1):
                rows.append(
                    DiffRow(
                        tag="equal",
                        left_line=i1 + offset + 1,
                        left_text=left_lines[i1 + offset],
                        right_line=j1 + offset + 1,
                        right_text=right_lines[j1 + offset],
                    )
                )
        elif tag == "delete":
            for i in range(i1, i2):
                removed += 1
                rows.append(
                    DiffRow(
                        tag="delete",
                        left_line=i + 1,
                        left_text=left_lines[i],
                    )
                )
        elif tag == "insert":
            for j in range(j1, j2):
                added += 1
                rows.append(
                    DiffRow(
                        tag="insert",
                        right_line=j + 1,
                        right_text=right_lines[j],
                    )
                )
        elif tag == "replace":
            left_span = i2 - i1
            right_span = j2 - j1
            max_span = max(left_span, right_span)
            removed += left_span
            added += right_span
            for offset in range(max_span):
                has_l = offset < left_span
                has_r = offset < right_span
                rows.append(
                    DiffRow(
                        tag="replace" if (has_l and has_r) else ("delete" if has_l else "insert"),
                        left_line=(i1 + offset + 1) if has_l else None,
                        left_text=left_lines[i1 + offset] if has_l else "",
                        right_line=(j1 + offset + 1) if has_r else None,
                        right_text=right_lines[j1 + offset] if has_r else "",
                    )
                )

    unified = "\n".join(
        difflib.unified_diff(
            left_lines,
            right_lines,
            fromfile=f"{from_backup.hostname} (#{from_backup.id} @ {from_backup.collected_at})",
            tofile=f"{to_backup.hostname} (#{to_backup.id} @ {to_backup.collected_at})",
            lineterm="",
        )
    )

    from_summary = ConfigBackupSummary.model_validate(from_backup.model_dump(exclude={"config_text"}))
    to_summary = ConfigBackupSummary.model_validate(to_backup.model_dump(exclude={"config_text"}))

    return ConfigDiffReport(
        site_id=to_backup.site_id,
        device_id=to_backup.device_id,
        hostname=to_backup.hostname,
        from_backup=from_summary,
        to_backup=to_summary,
        identical=(from_backup.sha256 == to_backup.sha256 and from_backup.config_text == to_backup.config_text),
        added_lines=added,
        removed_lines=removed,
        unified_diff=unified,
        rows=rows,
    )
