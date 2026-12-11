"""Process analysis module for the guard CLI tool."""

from __future__ import annotations

import getpass
import heapq
import json
import os
import time
from collections.abc import Callable, Iterator
from dataclasses import dataclass

import psutil
from rich.table import Table

from modules.findings import Finding, create_finding
from modules.utils import (
    SEVERITY_COLORS,
    SEVERITY_PRIORITY,
    Severity,
    console,
    format_flag,
    sudo_scan_hint,
)

# Trusted program path prefixes that are never flagged by folder rules.
TRUSTED_PATH_PREFIXES: list[str] = [
    "/home/garvit/Downloads/Antigravity-IDE",
]

# Thresholds used by resource usage rules.
RAM_THRESHOLD_MB = 1500.0
CPU_THRESHOLD_PERCENT = 80.0

# Folder names checked by the temp and downloads rules (case-insensitive).
TEMP_DIRS = {"temp", "tmp"}
DOWNLOADS_DIRS = {"downloads"}

# Core OS PIDs and names that normally do not expose a user-space exe path.
SYSTEM_PIDS = {0, 1, 2, 4}
SYSTEM_PROCESS_NAMES = {
    "system",
    "system idle process",
    "registry",
    "memory compression",
    "secure system",
    "kernel_task",
    "kthreadd",
    "smss.exe",
    "csrss.exe",
    "wininit.exe",
    "services.exe",
    "lsass.exe",
}
KERNEL_THREAD_PREFIXES = (
    "kworker/",
    "ksoftirqd/",
    "migration/",
    "rcu_",
    "cpuhp/",
    "idle_inject/",
    "watchdog/",
    "irq/",
    "scsi_eh_",
)
SYSTEM_USERNAMES = {
    "nt authority\\system",
    "nt authority\\local service",
    "nt authority\\network service",
}
# Known setuid/PAM helper binaries whose exe path is often unreadable without root.
KNOWN_HELPERS: set[str] = {
    "fusermount3",
    "fusermount",
    "(sd-pam)",
    "sudo",
    "su",
    "passwd",
    "unix_chkpwd",
}


@dataclass(slots=True)
class ProcessRecord:
    """Lightweight summary of one running process."""

    pid: int
    name: str
    exe: str | None
    ram_mb: float
    cpu_percent: float
    is_system: bool
    severity: Severity = Severity.INFO
    reason: str = ""
    username: str = ""
    exe_access_denied: bool = False
    cmdline_empty: bool = False

    def to_dict(self) -> dict[str, int | float | str]:
        """Convert this record into a JSON-serializable dictionary."""
        return {
            "pid": self.pid,
            "name": self.name,
            "exe": self.exe or "",
            "ram_mb": round(self.ram_mb, 2),
            "cpu_percent": round(self.cpu_percent, 1),
            "flag": self.severity.value,
            "reason": self.reason,
        }


@dataclass(slots=True)
class ProcessSummary:
    """Counts collected across all scanned processes."""

    total_processes: int = 0
    warnings: int = 0
    dangers: int = 0

    def to_dict(self) -> dict[str, int]:
        """Convert this summary into a JSON-serializable dictionary."""
        return {
            "total_processes": self.total_processes,
            "warnings": self.warnings,
            "dangers": self.dangers,
        }


# Type alias for a rule function: takes a ProcessRecord and returns (Severity, reason) or None.
ProcessRule = Callable[[ProcessRecord], tuple[Severity, str] | None]


def is_allowlisted(exe: str) -> bool:
    """Return True if exe starts with any trusted prefix in TRUSTED_PATH_PREFIXES."""
    normalized_exe = exe.replace("\\", "/")
    for prefix in TRUSTED_PATH_PREFIXES:
        normalized_prefix = prefix.replace("\\", "/").rstrip("/")
        if not normalized_prefix:
            continue
        is_windows_path = os.name == "nt" or (
            len(normalized_prefix) >= 2 and normalized_prefix[1] == ":"
        )
        candidate = normalized_exe.lower() if is_windows_path else normalized_exe
        target = normalized_prefix.lower() if is_windows_path else normalized_prefix
        if candidate == target or candidate.startswith(target + "/"):
            return True
    return False


def _get_dir_parts(exe: str) -> list[str]:
    """Return lowercase directory path components (excluding the filename)."""
    parts = [part.lower() for part in exe.replace("\\", "/").split("/") if part]
    return parts[:-1]


def is_temp_path(exe: str) -> bool:
    """Return True if exe is inside a Temp, AppData\\Local\\Temp, or /tmp folder."""
    if not exe or is_allowlisted(exe):
        return False
    return any(part in TEMP_DIRS for part in _get_dir_parts(exe))


def is_downloads_path(exe: str) -> bool:
    """Return True if exe is inside a Downloads folder (unless allowlisted)."""
    if not exe or is_allowlisted(exe):
        return False
    return any(part in DOWNLOADS_DIRS for part in _get_dir_parts(exe))


def rule_temp_folder(proc: ProcessRecord) -> tuple[Severity, str] | None:
    """Flag processes running from a Temp, AppData\\Local\\Temp, or /tmp folder."""
    if is_temp_path(proc.exe or ""):
        return (Severity.DANGER, "Runs from temp folder")
    return None


def rule_downloads_folder(proc: ProcessRecord) -> tuple[Severity, str] | None:
    """Flag processes running from a Downloads folder with a warning."""
    if is_downloads_path(proc.exe or ""):
        return (Severity.WARNING, "Runs from Downloads folder (is it installed properly?)")
    return None


def rule_missing_exe(proc: ProcessRecord) -> tuple[Severity, str] | None:
    """Flag non-system processes whose executable path is missing or unreadable."""
    if not proc.is_system and not (proc.exe or "").strip():
        return (Severity.WARNING, "Cannot read program path")
    return None


def rule_high_resource_usage(proc: ProcessRecord) -> tuple[Severity, str] | None:
    """Flag processes exceeding RAM or CPU thresholds."""
    if proc.ram_mb > RAM_THRESHOLD_MB or proc.cpu_percent > CPU_THRESHOLD_PERCENT:
        return (Severity.WARNING, "High resource usage")
    return None


# Ordered list of process inspection rules. Add new rule functions here.
PROCESS_RULES: list[ProcessRule] = [
    rule_temp_folder,
    rule_downloads_folder,
    rule_missing_exe,
    rule_high_resource_usage,
]


def is_system_process(
    pid: int,
    name: str,
    ppid: int | None = None,
    username: str = "",
) -> bool:
    """Return True if the process looks like a core OS or kernel process."""
    if pid in SYSTEM_PIDS or ppid == 2:
        return True

    lower_name = name.strip().lower()
    if lower_name in SYSTEM_PROCESS_NAMES:
        return True
    if lower_name.startswith(KERNEL_THREAD_PREFIXES):
        return True

    if username.strip().lower() in SYSTEM_USERNAMES:
        return True

    return False


def evaluate_process(
    proc: ProcessRecord,
    rules: list[ProcessRule] = PROCESS_RULES,
) -> None:
    """Apply all rules to a ProcessRecord and store the highest severity and reasons."""
    highest = Severity.INFO
    reasons: list[str] = []

    for rule in rules:
        result = rule(proc)
        if result is None:
            continue
        severity, reason = result
        if SEVERITY_PRIORITY[severity] > SEVERITY_PRIORITY[highest]:
            highest = severity
        if reason and reason not in reasons:
            reasons.append(reason)

    proc.severity = highest
    proc.reason = "; ".join(reasons)


def _read_process_record(proc: psutil.Process) -> ProcessRecord | None:
    """Read needed fields from a psutil.Process safely, returning None if gone/zombie."""
    try:
        pid = proc.pid

        try:
            name = proc.name() or "?"
        except psutil.AccessDenied:
            name = "?"

        try:
            exe = proc.exe() or ""
            exe_access_denied = False
        except psutil.AccessDenied:
            exe = ""
            exe_access_denied = True

        cmdline_empty = False
        if not exe:
            try:
                cmdline_empty = not proc.cmdline()
            except (psutil.AccessDenied, AttributeError):
                cmdline_empty = False

        try:
            mem_info = proc.memory_info()
            ram_mb = (mem_info.rss / (1024 * 1024)) if mem_info else 0.0
        except psutil.AccessDenied:
            ram_mb = 0.0

        try:
            cpu_percent = float(proc.cpu_percent(interval=None) or 0.0)
        except psutil.AccessDenied:
            cpu_percent = 0.0

        try:
            ppid = proc.ppid()
        except psutil.AccessDenied:
            ppid = None

        try:
            username = proc.username() or ""
        except psutil.AccessDenied:
            username = ""

    except (psutil.ZombieProcess, psutil.NoSuchProcess):
        return None

    system_flag = is_system_process(pid=pid, name=name, ppid=ppid, username=username)
    return ProcessRecord(
        pid=pid,
        name=name,
        exe=exe,
        ram_mb=ram_mb,
        cpu_percent=cpu_percent,
        is_system=system_flag,
        username=username,
        exe_access_denied=exe_access_denied,
        cmdline_empty=cmdline_empty,
    )


def _prime_cpu_counters() -> None:
    """Initialize psutil per-process CPU counters before sampling."""
    for proc in psutil.process_iter():
        try:
            proc.cpu_percent(interval=None)
        except (psutil.ZombieProcess, psutil.NoSuchProcess, psutil.AccessDenied):
            continue


def _stream_processes(
    summary: ProcessSummary,
    rules: list[ProcessRule],
) -> Iterator[ProcessRecord]:
    """Yield evaluated ProcessRecord objects one at a time while updating summary counts."""
    for proc in psutil.process_iter():
        record = _read_process_record(proc)
        if record is None:
            continue

        evaluate_process(record, rules=rules)
        summary.total_processes += 1
        if record.severity == Severity.WARNING:
            summary.warnings += 1
        elif record.severity == Severity.DANGER:
            summary.dangers += 1

        yield record


def scan_processes(
    top: int = 10,
    sort_by: str = "ram",
    cpu_sample_interval: float = 0.1,
    rules: list[ProcessRule] = PROCESS_RULES,
) -> tuple[list[ProcessRecord], ProcessSummary]:
    """Scan running processes and return the top N sorted records plus overall summary."""
    if top < 1:
        raise ValueError("top must be at least 1")
    if sort_by not in ("ram", "cpu"):
        raise ValueError("sort_by must be 'ram' or 'cpu'")

    # Prime CPU counters briefly so the first CLI run reports real CPU usage.
    if cpu_sample_interval > 0:
        _prime_cpu_counters()
        time.sleep(cpu_sample_interval)

    summary = ProcessSummary()
    if sort_by == "cpu":
        key_fn = lambda r: (r.cpu_percent, r.ram_mb)
    else:
        key_fn = lambda r: (r.ram_mb, r.cpu_percent)

    # heapq.nlargest keeps only the top N records in memory instead of the whole process list.
    top_processes = heapq.nlargest(
        top,
        _stream_processes(summary=summary, rules=rules),
        key=key_fn,
    )
    return top_processes, summary


def render_procs_table(
    processes: list[ProcessRecord],
    summary: ProcessSummary,
    sort_by: str,
) -> None:
    """Print the scanned processes as a Rich table followed by a summary line."""
    table = Table(title=f"Top {len(processes)} Processes (sorted by {sort_by.upper()})")
    table.add_column("PID", justify="right", style="cyan", no_wrap=True)
    table.add_column("Name", style="bold")
    table.add_column("Exe Path", overflow="fold")
    table.add_column("RAM (MB)", justify="right", no_wrap=True)
    table.add_column("CPU (%)", justify="right", no_wrap=True)
    table.add_column("Flag")

    for proc in processes:
        table.add_row(
            str(proc.pid),
            proc.name,
            proc.exe if proc.exe else "-",
            f"{proc.ram_mb:.1f}",
            f"{proc.cpu_percent:.1f}",
            format_flag(proc.severity, proc.reason),
        )

    console.print(table)
    console.print(
        f"Summary: [bold]Total processes:[/bold] {summary.total_processes} | "
        f"[{SEVERITY_COLORS[Severity.WARNING]}]Warnings: {summary.warnings}[/] | "
        f"[{SEVERITY_COLORS[Severity.DANGER]}]Dangers: {summary.dangers}[/]"
    )


def _process_fix_advice(reason: str) -> str:
    """Return practical fix advice for a flagged process."""
    lower = reason.lower()
    if "temp" in lower or "downloads" in lower:
        return "Stop the process if unexpected; move trusted apps to a standard folder."
    if "cannot read program path" in lower:
        return "Re-run with sudo / Administrator or inspect this process manually."
    if "high resource usage" in lower:
        return "Check whether high CPU/RAM usage is expected or close the process."
    return "Inspect this process and terminate it if unrecognized."


def _current_username() -> str:
    """Return the current OS username in lowercase without domain prefix."""
    try:
        user = getpass.getuser()
    except OSError:
        user = os.environ.get("USER") or os.environ.get("USERNAME") or ""
    return user.split("\\")[-1].strip().lower()


def _is_root_user() -> bool:
    """Return True when running with root privileges on POSIX."""
    return hasattr(os, "geteuid") and os.geteuid() == 0


def collect_findings(
    cpu_sample_interval: float = 0.1,
    rules: list[ProcessRule] = PROCESS_RULES,
) -> list[Finding]:
    """Scan all running processes and return Finding objects for WARNING/DANGER rows."""
    if cpu_sample_interval > 0:
        _prime_cpu_counters()
        time.sleep(cpu_sample_interval)

    current_user = _current_username()
    is_root = _is_root_user()
    summary = ProcessSummary()
    findings: list[Finding] = []
    other_user_denied_count = 0

    for record in _stream_processes(summary=summary, rules=rules):
        if record.severity not in (Severity.WARNING, Severity.DANGER):
            continue

        proc_user = record.username.split("\\")[-1].strip().lower()
        belongs_to_current_user = bool(proc_user) and proc_user == current_user
        is_known_helper = record.name.strip().lower() in KNOWN_HELPERS

        # Suppress "Cannot read program path" WARNING for other users, known helpers, or empty cmdline.
        if "Cannot read program path" in record.reason and (
            not belongs_to_current_user or is_known_helper or record.cmdline_empty
        ):
            if (
                (record.exe_access_denied and not belongs_to_current_user)
                or is_known_helper
                or record.cmdline_empty
            ):
                other_user_denied_count += 1
            non_path_rules = [r for r in rules if r is not rule_missing_exe]
            evaluate_process(record, rules=non_path_rules)
            if record.severity not in (Severity.WARNING, Severity.DANGER):
                continue

        title = f"{record.name}: {record.reason}"
        detail = (
            f"pid={record.pid}, exe={record.exe or '-'}, "
            f"ram={record.ram_mb:.1f} MB, cpu={record.cpu_percent:.1f}%"
        )
        findings.append(
            create_finding(
                area="process",
                level=record.severity,
                title=title,
                detail=detail,
                fix=_process_fix_advice(record.reason),
                key=f"{record.name}:{record.reason}",
            )
        )

    if other_user_denied_count > 0:
        findings.append(
            create_finding(
                area="process",
                level=Severity.INFO,
                title=(
                    f"{other_user_denied_count} processes owned by other users "
                    "could not be inspected (run with sudo for a full check)"
                ),
                detail=f"access_denied_count={other_user_denied_count}",
                fix=sudo_scan_hint("process"),
                key="other-users-access-denied",
            )
        )

    return findings


def run_procs(
    top: int = 10,
    sort_by: str = "ram",
    as_json: bool = False,
) -> None:
    """Run process analysis and output either JSON or a Rich table."""
    processes, summary = scan_processes(top=top, sort_by=sort_by)

    if as_json:
        payload = {
            "processes": [proc.to_dict() for proc in processes],
            "summary": summary.to_dict(),
        }
        print(json.dumps(payload, indent=2))
        return

    render_procs_table(processes=processes, summary=summary, sort_by=sort_by)

