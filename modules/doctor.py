"""Read-only self-diagnostics for the guard CLI installation and data directory."""

from __future__ import annotations

import importlib
import json
import os
import shutil
import stat
import sys
import time
from collections.abc import Callable
from pathlib import Path

from rich.table import Table
from rich.text import Text

from modules.blocklist import FEODO_FILENAME
from modules.browse import (
    CONFIG_FILENAME,
    MIN_URLHAUS_DOMAINS,
    URLHAUS_FILENAME,
    _mask_key,
    get_abusech_key,
    load_urlhaus_domains,
)
from modules.utils import SEVERITY_COLORS, Severity, console, resolve_user_home
from modules.watch import _is_live_python_process

REQUIRED_LIBRARIES: tuple[str, ...] = ("psutil", "rich", "requests")
OPTIONAL_TOOLS: tuple[str, ...] = (
    "bandit",
    "pip-audit",
    "semgrep",
    "ollama",
    "notify-send",
    "ufw",
)
BLOCKLIST_STALE_DAYS = 3.0
REPORT_STALE_DAYS = 7.0
GUARD_DIR_MAX_MB = 100.0

STATUS_COLORS: dict[str, str] = {
    "OK": SEVERITY_COLORS[Severity.INFO],
    "WARN": SEVERITY_COLORS[Severity.WARNING],
    "FAIL": SEVERITY_COLORS[Severity.DANGER],
}

DoctorResult = tuple[str, str, str, str]  # (status, name, message, fix)


def get_guard_home() -> Path:
    """Return ~/.guard/ respecting SUDO_USER without creating it."""
    return resolve_user_home() / ".guard"


def check_python_version() -> DoctorResult:
    """1. Verify Python version is 3.10 or newer."""
    major, minor, micro = sys.version_info[:3]
    version_str = f"{major}.{minor}.{micro}"
    if sys.version_info < (3, 10):
        return (
            "FAIL",
            "Python version",
            f"Python {version_str} is below required 3.10+",
            "Install Python 3.10 or newer.",
        )
    return ("OK", "Python version", f"Python {version_str}", "")


def check_required_libraries() -> DoctorResult:
    """2. Verify psutil, rich, and requests can be imported."""
    missing: list[str] = []
    for pkg in REQUIRED_LIBRARIES:
        try:
            importlib.import_module(pkg)
        except ImportError:
            missing.append(pkg)
    if missing:
        return (
            "FAIL",
            "Required libraries",
            f"Missing package(s): {', '.join(missing)}",
            "pip install -r requirements.txt",
        )
    return ("OK", "Required libraries", "psutil, rich, requests importable", "")


def check_guard_dir(guard_dir: Path | None = None) -> DoctorResult:
    """3. Check ~/.guard exists, is writable, and config.ini has mode 600 if present."""
    target = guard_dir if guard_dir is not None else get_guard_home()
    if not target.exists():
        return (
            "WARN",
            "~/.guard directory",
            "~/.guard does not exist yet",
            "Run any guard command to initialize ~/.guard.",
        )
    if not target.is_dir() or not os.access(target, os.W_OK | os.X_OK):
        return (
            "WARN",
            "~/.guard directory",
            f"{target} is not writable",
            "Fix folder permissions on ~/.guard.",
        )

    cfg_path = target / CONFIG_FILENAME
    if cfg_path.is_file() and sys.platform != "win32":
        try:
            mode = stat.S_IMODE(cfg_path.stat().st_mode)
        except OSError as exc:
            return (
                "WARN",
                "~/.guard directory",
                f"Cannot inspect config.ini permissions ({exc})",
                "chmod 600 ~/.guard/config.ini",
            )
        if mode != 0o600:
            return (
                "WARN",
                "~/.guard directory",
                f"config.ini has permissions {oct(mode)} instead of 0o600",
                "chmod 600 ~/.guard/config.ini",
            )

    return ("OK", "~/.guard directory", "~/.guard exists, writable, permissions OK", "")


def check_abusech_key(guard_dir: Path | None = None) -> DoctorResult:
    """4. Report whether an abuse.ch Auth-Key is configured without ever exposing it."""
    target = guard_dir if guard_dir is not None else get_guard_home()
    key = get_abusech_key(config_path=target / CONFIG_FILENAME)
    if key:
        return ("OK", "abuse.ch key", "abuse.ch key is configured (hidden)", "")
    return (
        "WARN",
        "abuse.ch key",
        "abuse.ch key is not configured (URLhaus download disabled)",
        "Get a free key at https://auth.abuse.ch/ then run guard browse set-key",
    )


def _count_feodo_ips(feodo_path: Path) -> int:
    """Count IP entries in feodo.txt ignoring comments and blank lines."""
    ips: set[str] = set()
    for raw_line in feodo_path.read_text(encoding="utf-8", errors="ignore").splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#"):
            continue
        tokens = line.split(",", 1)[0].split()
        if tokens:
            ips.add(tokens[0])
    return len(ips)


def check_feodo_blocklist(guard_dir: Path | None = None) -> DoctorResult:
    """5. Check feodo.txt existence, age (<= 3 days), and IP count."""
    target = guard_dir if guard_dir is not None else get_guard_home()
    feodo_path = target / "blocklists" / FEODO_FILENAME
    if not feodo_path.is_file():
        return (
            "WARN",
            "Feodo blocklist",
            "feodo.txt is missing (0 IPs)",
            "guard net --update-blocklist",
        )

    ip_count = _count_feodo_ips(feodo_path)
    age_days = (time.time() - feodo_path.stat().st_mtime) / 86400.0
    if age_days > BLOCKLIST_STALE_DAYS:
        return (
            "WARN",
            "Feodo blocklist",
            f"feodo.txt is {int(age_days)} days old ({ip_count} IPs)",
            "guard net --update-blocklist",
        )
    return ("OK", "Feodo blocklist", f"feodo.txt present ({ip_count} IPs)", "")


def check_urlhaus_blocklist(guard_dir: Path | None = None) -> DoctorResult:
    """6. Check urlhaus.txt existence, domain count (>= 10), and age (<= 3 days)."""
    target = guard_dir if guard_dir is not None else get_guard_home()
    blocklist_dir = target / "blocklists"
    urlhaus_path = blocklist_dir / URLHAUS_FILENAME
    if not urlhaus_path.is_file():
        return (
            "WARN",
            "URLhaus blocklist",
            "urlhaus.txt is missing (0 domains)",
            "Run guard browse set-key then guard browse check https://example.com",
        )

    domains = load_urlhaus_domains(blocklist_dir=blocklist_dir)
    domain_count = len(domains)
    if domain_count < MIN_URLHAUS_DOMAINS:
        return (
            "WARN",
            "URLhaus blocklist",
            f"urlhaus.txt has only {domain_count} domains (needs >= {MIN_URLHAUS_DOMAINS})",
            "Run guard browse set-key and refresh URLhaus",
        )

    age_days = (time.time() - urlhaus_path.stat().st_mtime) / 86400.0
    if age_days > BLOCKLIST_STALE_DAYS:
        return (
            "WARN",
            "URLhaus blocklist",
            f"urlhaus.txt is {int(age_days)} days old ({domain_count} domains)",
            "guard browse check https://example.com",
        )
    return ("OK", "URLhaus blocklist", f"urlhaus.txt present ({domain_count} domains)", "")


def check_optional_tools() -> DoctorResult:
    """7. Check optional third-party tools on PATH (never FAIL when missing)."""
    present: list[str] = []
    missing: list[str] = []
    for tool in OPTIONAL_TOOLS:
        if shutil.which(tool):
            present.append(tool)
        else:
            missing.append(tool)

    if not missing:
        return ("OK", "Optional tools", f"All optional tools found: {', '.join(present)}", "")
    found_part = f"found: {', '.join(present)}; " if present else ""
    return (
        "OK",
        "Optional tools",
        f"{found_part}not installed (optional): {', '.join(missing)}",
        "Optional extras only; install as needed.",
    )


def check_last_scan_report(guard_dir: Path | None = None) -> DoctorResult:
    """8. Check latest saved scan report in ~/.guard/reports (missing or > 7 days)."""
    target = guard_dir if guard_dir is not None else get_guard_home()
    reports_dir = target / "reports"
    if not reports_dir.is_dir():
        return (
            "WARN",
            "Last scan report",
            "No saved scan report found",
            "run guard scan --save",
        )

    reports = [p for p in reports_dir.glob("*.json") if p.is_file()]
    if not reports:
        return (
            "WARN",
            "Last scan report",
            "No saved scan report found",
            "run guard scan --save",
        )

    newest = max(reports, key=lambda p: p.stat().st_mtime)
    age_days = (time.time() - newest.stat().st_mtime) / 86400.0
    if age_days > REPORT_STALE_DAYS:
        return (
            "WARN",
            "Last scan report",
            f"Latest report {newest.name} is {int(age_days)} days old",
            "run guard scan --save",
        )
    return ("OK", "Last scan report", f"Latest report: {newest.name}", "")


def check_watch_status(guard_dir: Path | None = None) -> DoctorResult:
    """9. Check ~/.guard/watch.pid and report whether guard watch is running."""
    target = guard_dir if guard_dir is not None else get_guard_home()
    pidfile = target / "watch.pid"
    if not pidfile.is_file():
        return ("OK", "Watch status", "not running", "")

    try:
        pid = int(pidfile.read_text(encoding="utf-8").strip())
    except (ValueError, OSError):
        return ("OK", "Watch status", "not running (stale pidfile)", "")

    if _is_live_python_process(pid):
        return ("OK", "Watch status", f"running (PID {pid})", "")
    return ("OK", "Watch status", "not running (stale pidfile)", "")


def check_guard_disk_usage(guard_dir: Path | None = None) -> DoctorResult:
    """10. Measure ~/.guard disk usage (read-only) and warn if above 100 MB."""
    target = guard_dir if guard_dir is not None else get_guard_home()
    if not target.exists():
        return ("OK", "~/.guard disk usage", "0.0 MB (~/.guard not created yet)", "")

    total_bytes = 0
    for entry in target.rglob("*"):
        try:
            if entry.is_file() and not entry.is_symlink():
                total_bytes += entry.stat().st_size
        except OSError:
            continue

    size_mb = total_bytes / (1024 * 1024)
    if size_mb > GUARD_DIR_MAX_MB:
        return (
            "WARN",
            "~/.guard disk usage",
            f"{size_mb:.1f} MB used (above {int(GUARD_DIR_MAX_MB)} MB)",
            "Delete old reports in ~/.guard/reports/ to free space.",
        )
    return ("OK", "~/.guard disk usage", f"{size_mb:.2f} MB", "")


def check_guard_on_path() -> DoctorResult:
    """11. Check whether the 'guard' CLI entry point is on PATH."""
    found = shutil.which("guard")
    if not found:
        return (
            "WARN",
            "guard command",
            "'guard' command not found on PATH",
            "pip install -e .",
        )
    return ("OK", "guard command", f"Found at {found}", "")


def run_doctor_checks(guard_dir: Path | None = None) -> list[DoctorResult]:
    """Run all doctor checks safely so one failing check never crashes the run."""
    target = guard_dir if guard_dir is not None else get_guard_home()
    secret_key = get_abusech_key(config_path=target / CONFIG_FILENAME)

    checks: list[tuple[str, Callable[[], DoctorResult]]] = [
        ("Python version", check_python_version),
        ("Required libraries", check_required_libraries),
        ("~/.guard directory", lambda: check_guard_dir(target)),
        ("abuse.ch key", lambda: check_abusech_key(target)),
        ("Feodo blocklist", lambda: check_feodo_blocklist(target)),
        ("URLhaus blocklist", lambda: check_urlhaus_blocklist(target)),
        ("Optional tools", check_optional_tools),
        ("Last scan report", lambda: check_last_scan_report(target)),
        ("Watch status", lambda: check_watch_status(target)),
        ("~/.guard disk usage", lambda: check_guard_disk_usage(target)),
        ("guard command", check_guard_on_path),
    ]

    results: list[DoctorResult] = []
    for name, fn in checks:
        try:
            status, check_name, message, fix = fn()
        except Exception as exc:
            status, check_name, message, fix = ("WARN", name, f"Check failed: {exc}", "")
        if secret_key:
            message = _mask_key(message, secret_key)
            fix = _mask_key(fix, secret_key)
        results.append((status, check_name, message, fix))
    return results


def run_doctor(as_json: bool = False, guard_dir: Path | None = None) -> int:
    """Run guard doctor checks and return 0 if no FAIL, else 1."""
    results = run_doctor_checks(guard_dir=guard_dir)
    ok_count = sum(1 for s, _, _, _ in results if s == "OK")
    warn_count = sum(1 for s, _, _, _ in results if s == "WARN")
    fail_count = sum(1 for s, _, _, _ in results if s == "FAIL")

    if as_json:
        payload = {
            "checks": [
                {
                    "status": status,
                    "check": name,
                    "message": message,
                    "fix": fix,
                }
                for status, name, message, fix in results
            ],
            "summary": {
                "ok": ok_count,
                "warn": warn_count,
                "fail": fail_count,
            },
        }
        print(json.dumps(payload, indent=2))
        return 0 if fail_count == 0 else 1

    table = Table(title="Guard Doctor Diagnostics")
    table.add_column("Status", no_wrap=True)
    table.add_column("Check", style="bold", overflow="fold")
    table.add_column("Message", overflow="fold")
    table.add_column("Fix", overflow="fold")

    for status, name, message, fix in results:
        color = STATUS_COLORS.get(status, "white")
        table.add_row(Text(status, style=color), name, message, fix)

    console.print(table)
    console.print(f"{ok_count} OK, {warn_count} WARN, {fail_count} FAIL")
    return 0 if fail_count == 0 else 1

