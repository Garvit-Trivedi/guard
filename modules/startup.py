"""Startup and persistence inspection module for the guard CLI tool."""

from __future__ import annotations

import csv
import io
import json
import os
import plistlib
import re
import shutil
import subprocess
import sys
import time
from collections.abc import Callable
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path

from rich.table import Table

from modules.findings import Finding, create_finding
from modules.utils import (
    SEVERITY_COLORS,
    SEVERITY_PRIORITY,
    Severity,
    console,
    format_flag,
)

# Trusted path prefixes that are never flagged by rules a, c, or e.
ALLOWLIST: list[str] = [
    "/home/garvit/Downloads/Antigravity-IDE",
]

SEVEN_DAYS_SECONDS = 7 * 24 * 60 * 60
TEMP_DIRS = {"temp", "tmp"}
EXCLUDED_HIDDEN_DIRS = {".", "..", ".config", ".local"}

# Compiled risky command patterns used by both shell-rc collection and rule b.
RISKY_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    (
        "curl/wget piped to shell",
        re.compile(
            r"\b(?:curl|wget)\b[^|\n]*\|\s*(?:sudo\s+)?(?:(?:/[^\s]+/)?(?:ba)?sh)\b",
            re.IGNORECASE,
        ),
    ),
    ("base64 -d", re.compile(r"\bbase64\b[^\n]*\s-d\b", re.IGNORECASE)),
    ("nc -e", re.compile(r"\bnc\b[^\n]*\s-e\b", re.IGNORECASE)),
    ("ncat -e", re.compile(r"\bncat\b[^\n]*\s-e\b", re.IGNORECASE)),
    ("/dev/tcp/", re.compile(r"/dev/tcp/", re.IGNORECASE)),
    ("bash -i", re.compile(r"\bbash\b[^\n]*\s-i\b", re.IGNORECASE)),
    (
        "python -c with socket",
        re.compile(r"\bpython3?\b[^\n]*\s-c\b[^\n]*\bsocket\b", re.IGNORECASE),
    ),
    (
        "powershell -enc",
        re.compile(r"\bpowershell(?:\.exe)?\b[^\n]*\s-enc", re.IGNORECASE),
    ),
    (
        "powershell -w hidden",
        re.compile(
            r"\bpowershell(?:\.exe)?\b[^\n]*(?:-w\s+hidden|-windowstyle\s+hidden)",
            re.IGNORECASE,
        ),
    ),
    ("mshta", re.compile(r"\bmshta(?:\.exe)?\b", re.IGNORECASE)),
    (
        "certutil -urlcache",
        re.compile(r"\bcertutil(?:\.exe)?\b[^\n]*-urlcache", re.IGNORECASE),
    ),
)


@dataclass(slots=True)
class StartupRecord:
    """Summary of one startup or persistence entry."""

    source: str
    name: str
    command: str
    resolved_path: str
    modified_at: float | None
    severity: Severity = Severity.INFO
    reason: str = ""

    def formatted_modified(self) -> str:
        """Format modified_at timestamp as YYYY-MM-DD HH:MM or '-'."""
        if self.modified_at is None:
            return "-"
        return datetime.fromtimestamp(self.modified_at).strftime("%Y-%m-%d %H:%M")

    def to_dict(self) -> dict[str, str | None]:
        """Convert this record into a JSON-serializable dictionary."""
        return {
            "source": self.source,
            "name": self.name,
            "command": self.command,
            "resolved_path": self.resolved_path,
            "modified": self.formatted_modified(),
            "flag": self.severity.value,
            "reason": self.reason,
        }


@dataclass(slots=True)
class StartupSummary:
    """Counts collected across all found startup items."""

    total_items: int = 0
    warnings: int = 0
    dangers: int = 0

    def to_dict(self) -> dict[str, int]:
        """Convert this summary into a JSON-serializable dictionary."""
        return {
            "total_items": self.total_items,
            "warnings": self.warnings,
            "dangers": self.dangers,
        }


# Type alias for a startup rule function.
StartupRule = Callable[[StartupRecord], tuple[Severity, str] | None]


def is_allowlisted(path: str, allowlist: list[str] | None = None) -> bool:
    """Return True if path starts with any prefix in ALLOWLIST."""
    if not path:
        return False
    prefixes = ALLOWLIST if allowlist is None else allowlist
    normalized_path = path.replace("\\", "/")
    for prefix in prefixes:
        normalized_prefix = prefix.replace("\\", "/").rstrip("/")
        if not normalized_prefix:
            continue
        is_windows_path = os.name == "nt" or (
            len(normalized_prefix) >= 2 and normalized_prefix[1] == ":"
        )
        candidate = normalized_path.lower() if is_windows_path else normalized_path
        target = normalized_prefix.lower() if is_windows_path else normalized_prefix
        if candidate == target or candidate.startswith(target + "/"):
            return True
    return False


def find_risky_pattern(command: str) -> str | None:
    """Return the label of the first risky pattern matched in command, or None."""
    for label, pattern in RISKY_PATTERNS:
        if pattern.search(command):
            return label
    return None


def _extract_first_token(command: str) -> str:
    """Extract the first executable token from a command line safely."""
    text = command.strip()
    while text:
        if text[0] in ('"', "'"):
            quote = text[0]
            end = text.find(quote, 1)
            if end != -1:
                return text[1:end]
            return text[1:]

        parts = text.split(None, 1)
        token = parts[0]
        rest = parts[1] if len(parts) > 1 else ""

        # Skip leading environment assignments (KEY=VAL) or 'env'.
        if (token == "env" or ("=" in token and "/" not in token and "\\" not in token)) and rest:
            text = rest.lstrip()
            continue
        return token
    return ""


def _resolve_command_path(command: str, allow_bare_missing: bool = True) -> str:
    """Extract and resolve the target executable path from a command string."""
    token = _extract_first_token(command)
    if not token:
        return ""

    # Strip systemd ExecStart modifiers such as '-', '@', '+', '!'.
    if token[0] in "-@+!" and len(token) > 1 and ("/" in token or "\\" in token):
        token = token.lstrip("-@+!")

    if token.startswith("~"):
        token = str(Path(token).expanduser())

    has_separator = "/" in token or "\\" in token or (len(token) >= 2 and token[1] == ":")
    if has_separator:
        return token

    try:
        found = shutil.which(token)
    except AttributeError:
        found = None
    if found:
        return found
    return token if allow_bare_missing else ""


def _safe_mtime(path: Path) -> float | None:
    """Return a file's modification time or None if unreadable."""
    try:
        return path.stat().st_mtime
    except OSError:
        return None


def _iter_files(directory: Path, pattern: str) -> list[Path]:
    """Safely list matching files in a directory, returning [] if missing/unreadable."""
    try:
        if not directory.is_dir():
            return []
        return sorted(p for p in directory.glob(pattern) if p.is_file())
    except OSError:
        return []


def collect_desktop_autostart(
    home: Path | None = None,
    system_dir: Path | None = None,
) -> list[StartupRecord]:
    """Collect autostart entries from XDG .desktop files."""
    user_home = home if home is not None else Path.home()
    dirs = [
        user_home / ".config" / "autostart",
        system_dir if system_dir is not None else Path("/etc/xdg/autostart"),
    ]
    records: list[StartupRecord] = []

    for directory in dirs:
        for desktop_file in _iter_files(directory, "*.desktop"):
            try:
                content = desktop_file.read_text(encoding="utf-8", errors="ignore")
            except OSError:
                continue

            name = desktop_file.stem
            exec_cmd = ""
            in_main_section = True
            for raw_line in content.splitlines():
                line = raw_line.strip()
                if not line or line.startswith("#"):
                    continue
                if line.startswith("["):
                    in_main_section = line == "[Desktop Entry]"
                    continue
                if not in_main_section:
                    continue
                if line.startswith("Name=") and not name_set(name, desktop_file.stem):
                    name = line.split("=", 1)[1].strip() or name
                elif line.startswith("Exec=") and not exec_cmd:
                    exec_cmd = line.split("=", 1)[1].strip()

            if not exec_cmd:
                continue

            records.append(
                StartupRecord(
                    source="autostart",
                    name=name,
                    command=exec_cmd,
                    resolved_path=_resolve_command_path(exec_cmd),
                    modified_at=_safe_mtime(desktop_file),
                )
            )
    return records


def name_set(current_name: str, default_stem: str) -> bool:
    """Return True once the desktop entry Name has already been overridden."""
    return current_name != default_stem


def collect_systemd_services(
    home: Path | None = None,
    system_dir: Path | None = None,
) -> list[StartupRecord]:
    """Collect ExecStart entries from user and system systemd .service files."""
    user_home = home if home is not None else Path.home()
    dirs = [
        user_home / ".config" / "systemd" / "user",
        system_dir if system_dir is not None else Path("/etc/systemd/system"),
    ]
    records: list[StartupRecord] = []

    for directory in dirs:
        for service_file in _iter_files(directory, "*.service"):
            try:
                content = service_file.read_text(encoding="utf-8", errors="ignore")
            except OSError:
                continue

            mtime = _safe_mtime(service_file)
            for raw_line in content.splitlines():
                line = raw_line.strip()
                if not line or line.startswith(("#", ";")):
                    continue
                if line.startswith("ExecStart="):
                    cmd = line.split("=", 1)[1].strip()
                    if not cmd:
                        continue
                    records.append(
                        StartupRecord(
                            source="systemd",
                            name=service_file.name,
                            command=cmd,
                            resolved_path=_resolve_command_path(cmd),
                            modified_at=mtime,
                        )
                    )
    return records


def _parse_cron_command(line: str, has_user_column: bool) -> str:
    """Extract the command portion from a crontab or /etc/cron.d line."""
    tokens = line.split()
    if not tokens:
        return ""
    if tokens[0].startswith("@"):
        offset = 2 if has_user_column else 1
    else:
        offset = 6 if has_user_column else 5
    if len(tokens) <= offset:
        return ""
    parts = line.split(None, offset)
    return parts[offset].strip() if len(parts) > offset else ""


def _is_cron_env_line(line: str) -> bool:
    """Return True for cron environment assignment lines like SHELL=/bin/sh."""
    first = line.split(None, 1)[0]
    return "=" in first and not first.startswith("@")


def collect_crontab(cron_d_dir: Path | None = None) -> list[StartupRecord]:
    """Collect user crontab entries via 'crontab -l' and /etc/cron.d/* files."""
    records: list[StartupRecord] = []

    try:
        result = subprocess.run(
            ["crontab", "-l"],
            capture_output=True,
            text=True,
            timeout=5,
            check=False,
        )
        if result.returncode == 0:
            for raw_line in result.stdout.splitlines():
                line = raw_line.strip()
                if not line or line.startswith("#") or _is_cron_env_line(line):
                    continue
                cmd = _parse_cron_command(line, has_user_column=False) or line
                records.append(
                    StartupRecord(
                        source="crontab",
                        name="user-crontab",
                        command=cmd,
                        resolved_path=_resolve_command_path(cmd, allow_bare_missing=False),
                        modified_at=None,
                    )
                )
    except (FileNotFoundError, subprocess.TimeoutExpired, OSError):
        pass

    target_cron_d = cron_d_dir if cron_d_dir is not None else Path("/etc/cron.d")
    for cron_file in _iter_files(target_cron_d, "*"):
        try:
            content = cron_file.read_text(encoding="utf-8", errors="ignore")
        except OSError:
            continue

        mtime = _safe_mtime(cron_file)
        for raw_line in content.splitlines():
            line = raw_line.strip()
            if not line or line.startswith("#") or _is_cron_env_line(line):
                continue
            cmd = _parse_cron_command(line, has_user_column=True)
            if not cmd:
                continue
            records.append(
                StartupRecord(
                    source="cron.d",
                    name=cron_file.name,
                    command=cmd,
                    resolved_path=_resolve_command_path(cmd, allow_bare_missing=False),
                    modified_at=mtime,
                )
            )
    return records


def collect_shell_startup(home: Path | None = None) -> list[StartupRecord]:
    """Scan ~/.bashrc, ~/.profile, and ~/.zshrc and report only risky lines."""
    user_home = home if home is not None else Path.home()
    rc_files = [user_home / ".bashrc", user_home / ".profile", user_home / ".zshrc"]
    records: list[StartupRecord] = []

    for rc_file in rc_files:
        try:
            if not rc_file.is_file():
                continue
            mtime = _safe_mtime(rc_file)
            with rc_file.open("r", encoding="utf-8", errors="ignore") as handle:
                for raw_line in handle:
                    line = raw_line.strip()
                    if not line or line.startswith("#"):
                        continue
                    if find_risky_pattern(line) is not None:
                        records.append(
                            StartupRecord(
                                source="shell-rc",
                                name=rc_file.name,
                                command=line,
                                resolved_path=_resolve_command_path(
                                    line, allow_bare_missing=False
                                ),
                                modified_at=mtime,
                            )
                        )
        except OSError:
            continue
    return records


def collect_mac_launch_agents(home: Path | None = None) -> list[StartupRecord]:
    """Collect macOS LaunchAgents from ~/Library/LaunchAgents/*.plist."""
    user_home = home if home is not None else Path.home()
    agents_dir = user_home / "Library" / "LaunchAgents"
    records: list[StartupRecord] = []

    for plist_file in _iter_files(agents_dir, "*.plist"):
        try:
            with plist_file.open("rb") as handle:
                data = plistlib.load(handle)
        except (plistlib.InvalidFileException, OSError, ValueError):
            continue

        if not isinstance(data, dict):
            continue

        prog_args = data.get("ProgramArguments")
        program = data.get("Program")
        if isinstance(prog_args, list) and prog_args:
            cmd = " ".join(str(arg) for arg in prog_args)
            resolved = _resolve_command_path(str(prog_args[0]))
        elif isinstance(program, str) and program.strip():
            cmd = program.strip()
            resolved = _resolve_command_path(cmd)
        else:
            continue

        label = data.get("Label")
        name = str(label) if isinstance(label, str) and label else plist_file.stem
        records.append(
            StartupRecord(
                source="launchagent",
                name=name,
                command=cmd,
                resolved_path=resolved,
                modified_at=_safe_mtime(plist_file),
            )
        )
    return records


def collect_windows_registry_run() -> list[StartupRecord]:
    """Collect Windows Run keys from HKCU and HKLM using winreg."""
    if sys.platform != "win32":
        return []

    import winreg  # Imported lazily so non-Windows platforms never fail.

    records: list[StartupRecord] = []
    subkey = r"Software\Microsoft\Windows\CurrentVersion\Run"
    roots = (
        ("registry-hkcu", winreg.HKEY_CURRENT_USER),
        ("registry-hklm", winreg.HKEY_LOCAL_MACHINE),
    )

    for source_name, root in roots:
        try:
            with winreg.OpenKey(root, subkey) as key:
                index = 0
                while True:
                    try:
                        val_name, val_data, _ = winreg.EnumValue(key, index)
                        index += 1
                    except OSError:
                        break
                    cmd = str(val_data).strip()
                    if not cmd:
                        continue
                    records.append(
                        StartupRecord(
                            source=source_name,
                            name=str(val_name),
                            command=cmd,
                            resolved_path=_resolve_command_path(cmd),
                            modified_at=None,
                        )
                    )
        except OSError:
            continue
    return records


def collect_windows_startup_folders() -> list[StartupRecord]:
    """Collect entries from the Windows user and all-users Startup folders."""
    if sys.platform != "win32":
        return []

    folders: list[Path] = []
    appdata = os.environ.get("APPDATA", "")
    if appdata:
        folders.append(
            Path(appdata) / "Microsoft" / "Windows" / "Start Menu" / "Programs" / "Startup"
        )
    programdata = os.environ.get("PROGRAMDATA", r"C:\ProgramData")
    if programdata:
        folders.append(
            Path(programdata) / "Microsoft" / "Windows" / "Start Menu" / "Programs" / "Startup"
        )

    records: list[StartupRecord] = []
    for folder in folders:
        for entry in _iter_files(folder, "*"):
            if entry.name.lower() == "desktop.ini":
                continue
            path_str = str(entry)
            records.append(
                StartupRecord(
                    source="startup-folder",
                    name=entry.name,
                    command=path_str,
                    resolved_path=path_str,
                    modified_at=_safe_mtime(entry),
                )
            )
    return records


def collect_windows_scheduled_tasks() -> list[StartupRecord]:
    """Collect Windows scheduled tasks via 'schtasks /query /fo csv /v'."""
    if sys.platform != "win32":
        return []

    records: list[StartupRecord] = []
    try:
        result = subprocess.run(
            ["schtasks", "/query", "/fo", "csv", "/v"],
            capture_output=True,
            text=True,
            timeout=15,
            check=False,
        )
    except (FileNotFoundError, subprocess.TimeoutExpired, OSError):
        return records

    if result.returncode != 0 or not result.stdout.strip():
        return records

    reader = csv.DictReader(io.StringIO(result.stdout))
    for row in reader:
        task_name = (row.get("TaskName") or "").strip()
        cmd = (row.get("Task To Run") or "").strip()
        if not task_name or task_name == "TaskName" or not cmd or cmd.upper() == "N/A":
            continue
        records.append(
            StartupRecord(
                source="schtasks",
                name=task_name.lstrip("\\"),
                command=cmd,
                resolved_path=_resolve_command_path(cmd, allow_bare_missing=False),
                modified_at=None,
            )
        )
    return records


def _get_dir_parts(path_str: str) -> list[str]:
    """Return directory path components (excluding the filename)."""
    parts = [part for part in path_str.replace("\\", "/").split("/") if part]
    return parts[:-1]


def rule_temp_folder(item: StartupRecord) -> tuple[Severity, str] | None:
    """a. Command path inside Temp (/tmp, /var/tmp, AppData\\Local\\Temp) -> DANGER."""
    if not item.resolved_path or is_allowlisted(item.resolved_path):
        return None
    dir_parts = [part.lower() for part in _get_dir_parts(item.resolved_path)]
    if any(part in TEMP_DIRS for part in dir_parts):
        return (Severity.DANGER, "Starts from a temp folder")
    return None


def rule_risky_command(item: StartupRecord) -> tuple[Severity, str] | None:
    """b. Command contains a known risky pattern -> DANGER."""
    matched = find_risky_pattern(item.command)
    if matched is not None:
        return (Severity.DANGER, f"Risky command pattern: {matched}")
    return None


def rule_downloads_or_hidden(item: StartupRecord) -> tuple[Severity, str] | None:
    """c. Command path in Downloads or a hidden folder -> WARNING."""
    if not item.resolved_path or is_allowlisted(item.resolved_path):
        return None

    for part in _get_dir_parts(item.resolved_path):
        lower = part.lower()
        if lower == "downloads":
            return (Severity.WARNING, "Starts from Downloads or a hidden folder")
        if part.startswith(".") and lower not in EXCLUDED_HIDDEN_DIRS:
            return (Severity.WARNING, "Starts from Downloads or a hidden folder")
    return None


def rule_missing_target(item: StartupRecord) -> tuple[Severity, str] | None:
    """d. Target executable path does not exist -> WARNING."""
    if not item.resolved_path:
        return None
    if not Path(item.resolved_path).exists():
        return (Severity.WARNING, "Target file is missing")
    return None


def rule_recently_modified(item: StartupRecord) -> tuple[Severity, str] | None:
    """e. File modified in the last 7 days -> INFO."""
    if is_allowlisted(item.resolved_path) or item.modified_at is None:
        return None
    age = time.time() - item.modified_at
    if age <= SEVEN_DAYS_SECONDS:
        return (Severity.INFO, "Recently added or changed")
    return None


# Ordered list of startup inspection rules. Add new rule functions here.
STARTUP_RULES: list[StartupRule] = [
    rule_temp_folder,
    rule_risky_command,
    rule_downloads_or_hidden,
    rule_missing_target,
    rule_recently_modified,
]


def evaluate_startup_item(
    item: StartupRecord,
    rules: list[StartupRule] = STARTUP_RULES,
) -> None:
    """Apply all rules to a StartupRecord and store highest severity and reasons."""
    highest = Severity.INFO
    reasons: list[str] = []

    for rule in rules:
        result = rule(item)
        if result is None:
            continue
        severity, reason = result
        if SEVERITY_PRIORITY[severity] > SEVERITY_PRIORITY[highest]:
            highest = severity
        if reason and reason not in reasons:
            reasons.append(reason)

    item.severity = highest
    item.reason = "; ".join(reasons)


def collect_all_startup_items() -> list[StartupRecord]:
    """Collect startup entries for the current operating system."""
    if sys.platform == "win32":
        items = (
            collect_windows_registry_run()
            + collect_windows_startup_folders()
            + collect_windows_scheduled_tasks()
        )
        return items

    items = (
        collect_desktop_autostart()
        + collect_systemd_services()
        + collect_crontab()
        + collect_shell_startup()
    )
    if sys.platform == "darwin":
        items.extend(collect_mac_launch_agents())
    return items


def scan_startup(
    show_all: bool = False,
    items: list[StartupRecord] | None = None,
    rules: list[StartupRule] = STARTUP_RULES,
) -> tuple[list[StartupRecord], StartupSummary]:
    """Evaluate startup items, sort DANGER -> WARNING -> INFO, and filter plain INFO rows."""
    all_items = collect_all_startup_items() if items is None else items
    summary = StartupSummary(total_items=len(all_items))

    visible_items: list[StartupRecord] = []
    for item in all_items:
        evaluate_startup_item(item, rules=rules)
        if item.severity == Severity.WARNING:
            summary.warnings += 1
        elif item.severity == Severity.DANGER:
            summary.dangers += 1

        if show_all or item.severity != Severity.INFO or item.reason:
            visible_items.append(item)

    visible_items.sort(
        key=lambda r: (
            -SEVERITY_PRIORITY[r.severity],
            r.source.lower(),
            r.name.lower(),
        )
    )
    return visible_items, summary


def _shorten_command(command: str, max_len: int = 60) -> str:
    """Shorten a command string to at most 60 characters for table display."""
    if len(command) <= max_len:
        return command
    return command[: max_len - 3] + "..."


def render_startup_table(
    items: list[StartupRecord],
    summary: StartupSummary,
) -> None:
    """Print startup items as a Rich table followed by a summary line."""
    table = Table(title="Startup & Persistence Items")
    table.add_column("Source", style="cyan", no_wrap=True)
    table.add_column("Name", style="bold", overflow="fold")
    table.add_column("Command", overflow="fold")
    table.add_column("Modified", no_wrap=True)
    table.add_column("Flag", overflow="fold")

    for item in items:
        table.add_row(
            item.source,
            item.name,
            _shorten_command(item.command),
            item.formatted_modified(),
            format_flag(item.severity, item.reason),
        )

    console.print(table)
    console.print(
        f"Summary: [bold]Total items:[/bold] {summary.total_items} | "
        f"[{SEVERITY_COLORS[Severity.WARNING]}]Warnings: {summary.warnings}[/] | "
        f"[{SEVERITY_COLORS[Severity.DANGER]}]Dangers: {summary.dangers}[/]"
    )


def _startup_fix_advice(reason: str) -> str:
    """Return suggested fix advice for a flagged startup item."""
    lower = reason.lower()
    if "risky command" in lower or "temp folder" in lower:
        return "Remove or disable this startup entry and inspect the target command."
    if "missing" in lower:
        return "Remove this broken startup entry if the program was uninstalled."
    if "downloads" in lower or "hidden" in lower:
        return "Move trusted programs to a standard folder or review this startup item."
    return "Inspect this startup item."


def collect_findings() -> list[Finding]:
    """Scan startup entries and return Finding objects for WARNING/DANGER rows."""
    items, _ = scan_startup(show_all=False)
    findings: list[Finding] = []
    for item in items:
        if item.severity not in (Severity.WARNING, Severity.DANGER):
            continue
        title = f"{item.source}: {item.name} ({item.reason})"
        detail = f"command={item.command}, path={item.resolved_path or '-'}"
        findings.append(
            create_finding(
                area="startup",
                level=item.severity,
                title=title,
                detail=detail,
                fix=_startup_fix_advice(item.reason),
                key=f"{item.source}:{item.name}:{item.reason}",
            )
        )
    return findings


def run_startup(as_json: bool = False, show_all: bool = False) -> None:
    """Run startup analysis and output either JSON or a Rich table."""
    items, summary = scan_startup(show_all=show_all)

    if as_json:
        payload = {
            "items": [item.to_dict() for item in items],
            "summary": summary.to_dict(),
        }
        print(json.dumps(payload, indent=2))
        return

    render_startup_table(items=items, summary=summary)
