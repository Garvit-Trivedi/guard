"""Safe, hardcoded remediation runner for guard findings."""

from __future__ import annotations

import os
import subprocess
import sys
from datetime import datetime
from pathlib import Path

from rich.text import Text

from modules.findings import Finding, find_finding
from modules.knowledge import KnowledgeEntry, get_knowledge
from modules.utils import SEVERITY_COLORS, Severity, console, resolve_user_home

FIX_TIMEOUT_SECONDS = 600

# Hardcoded allowlist of automated commands keyed by finding key.
# Commands are NEVER constructed from finding text.
FIX_TABLE: dict[str, list[list[str]]] = {
    "firewall": [["sudo", "ufw", "enable"]],
    "pending-updates": [
        ["sudo", "apt", "update"],
        ["sudo", "apt", "upgrade"],
    ],
}


def get_fix_commands(finding: Finding) -> list[list[str]] | None:
    """Return hardcoded command list for finding, or None if advice-only."""
    key = finding.key.strip()
    if key == "firewall":
        # Only offer "ufw enable" when firewall is actually inactive (WARNING).
        if finding.level != Severity.WARNING:
            return None
        return FIX_TABLE["firewall"]
    if key in FIX_TABLE:
        return FIX_TABLE[key]
    return None


def _print_manual_advice(knowledge: KnowledgeEntry) -> None:
    """Print step-by-step advice for findings that cannot be auto-fixed."""
    console.print(
        Text(
            "This one needs a manual change in your own files/config.",
            style=SEVERITY_COLORS[Severity.WARNING],
        )
    )
    for idx, step in enumerate(knowledge.steps, start=1):
        console.print(f"  {idx}. {step}")


def _append_fix_log(
    finding_id: str,
    command: list[str],
    exit_code: int,
    guard_dir: Path | None = None,
) -> None:
    """Append (time, id, command, exit code) to ~/.guard/fix.log respecting SUDO_USER."""
    base_dir = guard_dir if guard_dir is not None else (resolve_user_home() / ".guard")
    try:
        base_dir.mkdir(parents=True, exist_ok=True)
        log_path = base_dir / "fix.log"
        ts = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        line = f"[{ts}] {finding_id} | {' '.join(command)} | exit={exit_code}\n"
        with log_path.open("a", encoding="utf-8") as handle:
            handle.write(line)
    except OSError:
        pass


def _is_root() -> bool:
    """Return True when running as root on POSIX."""
    return hasattr(os, "geteuid") and os.geteuid() == 0


def run_fix(
    finding_id: str,
    execute: bool = False,
    reports_dir: Path | None = None,
    guard_dir: Path | None = None,
) -> int:
    """Preview (dry run) or execute a hardcoded fix for a finding ID."""
    finding = find_finding(finding_id, reports_dir=reports_dir)
    if finding is None:
        console.print(
            Text(
                "No finding with that ID. Run 'guard scan --save' first.",
                style=SEVERITY_COLORS[Severity.WARNING],
            )
        )
        return 2

    knowledge = get_knowledge(finding)
    commands = get_fix_commands(finding)

    if commands is None:
        _print_manual_advice(knowledge)
        return 0

    if not execute:
        console.print(Text("Dry run (pass --run to execute):", style="bold cyan"))
        console.print(f"Why: {knowledge.what}")
        for idx, cmd in enumerate(commands, start=1):
            console.print(f"  Step {idx}: {' '.join(cmd)}")
        return 0

    if sys.platform == "win32" or sys.platform == "darwin":
        console.print(
            Text(
                f"Automated fixes are not supported on {sys.platform}; follow manual steps instead:",
                style=SEVERITY_COLORS[Severity.WARNING],
            )
        )
        _print_manual_advice(knowledge)
        return 2

    console.print("Planned fix:")
    for idx, cmd in enumerate(commands, start=1):
        console.print(f"  Step {idx}: {' '.join(cmd)}")

    if any(cmd[0] == "sudo" for cmd in commands) and not _is_root():
        console.print(
            Text(
                "Note: This fix uses sudo and will prompt for your password if needed.",
                style=SEVERITY_COLORS[Severity.INFO],
            )
        )

    answer = input("Run this now? [y/N] ").strip().lower()
    if answer != "y":
        console.print("Cancelled. No changes made.")
        return 0

    last_code = 0
    for cmd in commands:
        try:
            res = subprocess.run(
                cmd,
                shell=False,
                timeout=FIX_TIMEOUT_SECONDS,
                check=False,
            )
            last_code = res.returncode
        except (FileNotFoundError, subprocess.TimeoutExpired, OSError) as exc:
            console.print(
                Text(
                    f"Command failed ({exc}).",
                    style=SEVERITY_COLORS[Severity.DANGER],
                )
            )
            _append_fix_log(finding.id, cmd, 1, guard_dir=guard_dir)
            return 1

        _append_fix_log(finding.id, cmd, last_code, guard_dir=guard_dir)
        console.print(f"Command '{' '.join(cmd)}' exited with code {last_code}.")
        if last_code != 0:
            break

    console.print("Run 'guard scan' to confirm.")
    return last_code

