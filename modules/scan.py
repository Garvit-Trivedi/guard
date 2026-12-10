"""Unified read-only security and system health scan module."""

from __future__ import annotations

import json
import os
import platform
import socket
from collections.abc import Callable
from datetime import datetime
from pathlib import Path

from rich.console import Console
from rich.table import Table
from rich.text import Text

from modules import net, procs, startup, syscheck
from modules.findings import Finding, calculate_score, get_score_color, group_findings
from modules.utils import (
    SEVERITY_COLORS,
    SEVERITY_PRIORITY,
    Severity,
    console,
    format_flag,
)

SCAN_AREAS: tuple[str, ...] = ("process", "network", "startup", "system")


def _get_area_collectors(use_stderr: bool = False) -> list[tuple[str, str, Callable[[], list[Finding]]]]:
    """Return ordered (area, progress_message, collector_fn) tuples."""
    return [
        ("process", "Checking processes...", procs.collect_findings),
        (
            "network",
            "Checking network...",
            lambda: net.collect_findings(use_stderr=use_stderr),
        ),
        ("startup", "Checking startup items...", startup.collect_findings),
        ("system", "Checking system health...", syscheck.collect_findings),
    ]


def _resolve_user_home() -> Path:
    """Return real user's home directory, using SUDO_USER when run via sudo."""
    sudo_user = os.environ.get("SUDO_USER", "").strip()
    if sudo_user and sudo_user != "root":
        try:
            import pwd

            return Path(pwd.getpwnam(sudo_user).pw_dir)
        except (ImportError, KeyError):
            expanded = Path(f"~{sudo_user}").expanduser()
            if str(expanded) != f"~{sudo_user}":
                return expanded
    return Path.home()


def get_reports_dir() -> Path:
    """Return ~/.guard/reports/ (for the real user under sudo) and create it if missing."""
    reports_dir = _resolve_user_home() / ".guard" / "reports"
    reports_dir.mkdir(parents=True, exist_ok=True)
    return reports_dir


def save_report(
    payload: dict,
    reports_dir: Path | None = None,
    now: datetime | None = None,
) -> Path:
    """Save scan JSON report to ~/.guard/reports/scan-YYYYMMDD-HHMMSS.json."""
    target_dir = reports_dir if reports_dir is not None else get_reports_dir()
    target_dir.mkdir(parents=True, exist_ok=True)
    timestamp = (now if now is not None else datetime.now()).strftime("%Y%m%d-%H%M%S")
    report_path = target_dir / f"scan-{timestamp}.json"
    report_path.write_text(json.dumps(payload, indent=2), encoding="utf-8")
    return report_path


def run_scan_collectors(
    area: str | None = None,
    use_stderr: bool = False,
) -> tuple[list[Finding], list[str]]:
    """Run requested scan areas, printing progress and isolating module crashes."""
    msg_console = Console(stderr=True) if use_stderr else console
    collectors = _get_area_collectors(use_stderr=use_stderr)
    if area is not None:
        collectors = [item for item in collectors if item[0] == area]

    all_findings: list[Finding] = []
    errors: list[str] = []

    for area_name, progress_msg, collector_fn in collectors:
        msg_console.print(progress_msg)
        try:
            area_findings = collector_fn()
            all_findings.extend(area_findings)
        except Exception as exc:
            err_msg = f"Warning: {area_name} check failed ({exc}). Skipping."
            errors.append(err_msg)
            msg_console.print(
                Text(err_msg, style=SEVERITY_COLORS[Severity.WARNING])
            )

    return all_findings, errors


def _sort_findings(findings: list[Finding]) -> list[Finding]:
    """Sort findings DANGER first, then WARNING, then INFO."""
    return sorted(
        findings,
        key=lambda f: (-SEVERITY_PRIORITY[f.level], f.id),
    )


def render_scan_report(
    meta: dict[str, str],
    findings: list[Finding],
    score: int,
    label: str,
) -> None:
    """Print the scan header, area-grouped Rich table, and colored score."""
    console.print(
        f"[bold]Guard Scan Report[/bold] | "
        f"OS: {meta['os']} | Host: {meta['hostname']} | Time: {meta['timestamp']}"
    )

    if findings:
        table = Table(title="Findings")
        table.add_column("ID", style="cyan", no_wrap=True)
        table.add_column("Level", no_wrap=True)
        table.add_column("Title", style="bold", overflow="fold")
        table.add_column("Fix", overflow="fold")

        first_group = True
        for area_name in SCAN_AREAS:
            area_rows = _sort_findings([f for f in findings if f.area == area_name])
            if not area_rows:
                continue
            if not first_group:
                table.add_section()
            first_group = False
            table.add_row(
                "",
                "",
                Text(area_name.upper(), style="bold cyan"),
                "",
            )
            for item in area_rows:
                table.add_row(
                    item.id,
                    format_flag(item.level),
                    item.title,
                    item.fix or "-",
                )

        console.print(table)
    else:
        console.print(
            Text("No security or system health issues found.", style="green")
        )

    dangers = sum(1 for f in findings if f.level == Severity.DANGER)
    warnings = sum(1 for f in findings if f.level == Severity.WARNING)
    infos = sum(1 for f in findings if f.level == Severity.INFO)
    score_color = get_score_color(score)

    console.print(
        f"Summary: [bold]Total findings:[/bold] {len(findings)} | "
        f"[{SEVERITY_COLORS[Severity.DANGER]}]Dangers: {dangers}[/] | "
        f"[{SEVERITY_COLORS[Severity.WARNING]}]Warnings: {warnings}[/] | "
        f"[{SEVERITY_COLORS[Severity.INFO]}]Info: {infos}[/]"
    )
    console.print(
        Text(f"Health Score: {score}/100 ({label})", style=f"bold {score_color}")
    )


def run_scan(
    as_json: bool = False,
    save: bool = False,
    area: str | None = None,
    reports_dir: Path | None = None,
) -> int:
    """Run the guard scan and return exit code 1 if any DANGER exists, else 0."""
    now = datetime.now()
    meta = {
        "os": f"{platform.system()} {platform.release()}".strip(),
        "hostname": socket.gethostname(),
        "timestamp": now.strftime("%Y-%m-%d %H:%M:%S"),
    }

    findings, errors = run_scan_collectors(area=area, use_stderr=as_json)
    ordered_findings = _sort_findings(group_findings(findings))
    score, label = calculate_score(ordered_findings)

    dangers = sum(1 for f in ordered_findings if f.level == Severity.DANGER)
    warnings = sum(1 for f in ordered_findings if f.level == Severity.WARNING)
    infos = sum(1 for f in ordered_findings if f.level == Severity.INFO)

    payload = {
        "meta": meta,
        "score": score,
        "label": label,
        "summary": {
            "total": len(ordered_findings),
            "dangers": dangers,
            "warnings": warnings,
            "info": infos,
        },
        "findings": [f.to_dict() for f in ordered_findings],
        "errors": errors,
    }

    saved_path: Path | None = None
    if save:
        saved_path = save_report(payload=payload, reports_dir=reports_dir, now=now)

    if as_json:
        print(json.dumps(payload, indent=2))
    else:
        render_scan_report(
            meta=meta,
            findings=ordered_findings,
            score=score,
            label=label,
        )
        if saved_path is not None:
            console.print(f"Report saved to: {saved_path}")

    return 1 if dangers > 0 else 0

