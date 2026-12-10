"""Shared Finding dataclass, deterministic ID generation, grouping, and scoring logic."""

from __future__ import annotations

import hashlib
import json
from collections.abc import Sequence
from dataclasses import dataclass
from pathlib import Path

from modules.utils import SEVERITY_COLORS, SEVERITY_PRIORITY, Severity, resolve_user_home

AREA_PREFIXES: dict[str, str] = {
    "process": "PRC",
    "network": "NET",
    "startup": "STR",
    "system": "SYS",
    "web": "WEB",
    "code": "COD",
    "browser": "BRW",
}

MAX_WARNING_DEDUCTION = 50


@dataclass(slots=True)
class Finding:
    """Normalized security or system health finding across all guard modules."""

    id: str
    area: str
    level: Severity
    title: str
    detail: str
    fix: str
    key: str = ""
    ref: str = ""

    def to_dict(self) -> dict[str, str]:
        """Convert this finding into a JSON-serializable dictionary."""
        return {
            "id": self.id,
            "area": self.area,
            "level": self.level.value,
            "title": self.title,
            "detail": self.detail,
            "fix": self.fix,
            "key": self.key,
            "ref": self.ref,
        }


def make_finding_id(
    area: str,
    key: str,
    prefix: str | None = None,
) -> str:
    """Generate a stable, readable ID (e.g. PRC-042) from area + key only."""
    tag = prefix if prefix is not None else AREA_PREFIXES.get(area, "SYS")
    digest = hashlib.sha256(f"{area}|{key}".encode("utf-8")).digest()
    number = (int.from_bytes(digest[:4], "big") % 999) + 1
    return f"{tag}-{number:03d}"


def create_finding(
    area: str,
    level: Severity,
    title: str,
    detail: str,
    fix: str = "",
    key: str | None = None,
    prefix: str | None = None,
    ref: str = "",
) -> Finding:
    """Create a Finding with a deterministic ID derived from area + key."""
    finding_key = key if key is not None else title
    return Finding(
        id=make_finding_id(area=area, key=finding_key, prefix=prefix),
        area=area,
        level=level,
        title=title,
        detail=detail,
        fix=fix,
        key=finding_key,
        ref=ref,
    )


def group_findings(findings: Sequence[Finding]) -> list[Finding]:
    """Combine findings sharing (area, key) into one finding with '(xN)' in title."""
    grouped: dict[tuple[str, str], list[Finding]] = {}
    for finding in findings:
        group_key = (finding.area, finding.key or finding.id)
        grouped.setdefault(group_key, []).append(finding)

    result: list[Finding] = []
    for bucket in grouped.values():
        first = bucket[0]
        if len(bucket) == 1:
            result.append(first)
            continue

        highest_level = max(bucket, key=lambda f: SEVERITY_PRIORITY[f.level]).level
        result.append(
            Finding(
                id=first.id,
                area=first.area,
                level=highest_level,
                title=f"{first.title} (x{len(bucket)})",
                detail=first.detail,
                fix=first.fix,
                key=first.key,
                ref=first.ref,
            )
        )
    return result


def calculate_score(findings: Sequence[Finding]) -> tuple[int, str]:
    """Calculate a 0-100 health score; duplicates count once and warnings cap at -50."""
    deduped: dict[tuple[str, str], Severity] = {}
    for finding in findings:
        dedup_key = (finding.area, finding.key or finding.id)
        prev = deduped.get(dedup_key)
        if prev is None or SEVERITY_PRIORITY[finding.level] > SEVERITY_PRIORITY[prev]:
            deduped[dedup_key] = finding.level

    danger_deduction = 0
    warning_deduction = 0
    for level in deduped.values():
        if level == Severity.DANGER:
            danger_deduction += 15
        elif level == Severity.WARNING:
            warning_deduction += 5

    warning_deduction = min(MAX_WARNING_DEDUCTION, warning_deduction)
    score = max(0, 100 - danger_deduction - warning_deduction)

    if score >= 90:
        label = "Good"
    elif score >= 70:
        label = "Fair"
    else:
        label = "At risk"
    return score, label


def get_score_color(score: int) -> str:
    """Return Rich color name for a calculated score."""
    if score >= 90:
        return SEVERITY_COLORS[Severity.INFO]
    if score >= 70:
        return SEVERITY_COLORS[Severity.WARNING]
    return SEVERITY_COLORS[Severity.DANGER]


def _finding_from_dict(raw: dict) -> Finding | None:
    """Convert a JSON dictionary back into a Finding object safely."""
    fid = str(raw.get("id", "")).strip()
    if not fid:
        return None
    try:
        level = Severity(str(raw.get("level", "INFO")).upper())
    except ValueError:
        level = Severity.INFO
    return Finding(
        id=fid,
        area=str(raw.get("area", "system")),
        level=level,
        title=str(raw.get("title", "")),
        detail=str(raw.get("detail", "")),
        fix=str(raw.get("fix", "")),
        key=str(raw.get("key", "")),
        ref=str(raw.get("ref", "")),
    )


def _find_in_newest_report(target_id: str, reports_dir: Path) -> Finding | None:
    """Look up a finding ID (case-insensitive) in the newest JSON report file."""
    if not reports_dir.is_dir():
        return None
    try:
        report_files = sorted(
            (p for p in reports_dir.glob("*.json") if p.is_file()),
            key=lambda p: (p.stat().st_mtime, p.name),
            reverse=True,
        )
    except OSError:
        return None

    if not report_files:
        return None

    newest = report_files[0]
    try:
        data = json.loads(newest.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return None

    for item in data.get("findings", []):
        if not isinstance(item, dict):
            continue
        if str(item.get("id", "")).strip().upper() == target_id:
            return _finding_from_dict(item)
    return None


def find_finding(
    finding_id: str,
    reports_dir: Path | None = None,
) -> Finding | None:
    """Find a Finding by ID (case-insensitive) in newest report or live host checks."""
    target_id = finding_id.strip().upper()
    if not target_id:
        return None

    target_dir = reports_dir if reports_dir is not None else (resolve_user_home() / ".guard" / "reports")
    from_report = _find_in_newest_report(target_id, target_dir)
    if from_report is not None:
        return from_report

    # Fall back to live host collectors (not web or code, which need a target).
    from modules import net, procs, startup, syscheck

    live_findings: list[Finding] = []
    for collector in (
        procs.collect_findings,
        net.collect_findings,
        startup.collect_findings,
        syscheck.collect_findings,
    ):
        try:
            live_findings.extend(collector())
        except Exception:
            continue

    for finding in group_findings(live_findings):
        if finding.id.strip().upper() == target_id:
            return finding

    return None
