"""Foreground security watcher reusing net, startup, and blocklist rules."""

from __future__ import annotations

import os
import shutil
import subprocess
import sys
import time
from datetime import datetime
from pathlib import Path

import psutil
from rich.text import Text

from modules.blocklist import load_blocklist
from modules.health import (
    HealthTracker,
    append_health_sample,
    collect_health_sample,
    evaluate_health_alerts,
    get_health_log_path,
)
from modules.net import scan_connections, scan_listening
from modules.scan import _resolve_user_home
from modules.startup import scan_startup
from modules.utils import SEVERITY_COLORS, Severity, console

MIN_INTERVAL_SECONDS = 10
DEFAULT_INTERVAL_SECONDS = 30
MAX_SEEN_ENTRIES = 5000
MAX_DEDUP_ENTRIES = 1000
ALERT_DEDUP_SECONDS = 3600.0
BLOCKLIST_RELOAD_SECONDS = 3600.0
MAX_LOG_BYTES = 1 * 1024 * 1024  # 1 MB
NOTIFY_TIMEOUT_SECONDS = 3
STARTUP_CYCLE_EVERY = 10


class BoundedSeenSet:
    """Insertion-ordered set capped at max_size entries, dropping the oldest first."""

    def __init__(self, max_size: int = MAX_SEEN_ENTRIES) -> None:
        self.max_size = max_size
        self._items: dict[tuple, None] = {}

    def __contains__(self, item: tuple) -> bool:
        return item in self._items

    def __len__(self) -> int:
        return len(self._items)

    def add(self, item: tuple) -> None:
        """Insert item, evicting the oldest entry if at capacity."""
        if item in self._items:
            return
        if len(self._items) >= self.max_size:
            oldest = next(iter(self._items))
            del self._items[oldest]
        self._items[item] = None


def get_guard_dir() -> Path:
    """Return ~/.guard/ for the real user (respecting SUDO_USER) and create it."""
    guard_dir = _resolve_user_home() / ".guard"
    guard_dir.mkdir(parents=True, exist_ok=True)
    return guard_dir


def _is_live_python_process(pid: int) -> bool:
    """Return True if pid is alive and appears to be a Python process."""
    if pid <= 0:
        return False
    try:
        proc = psutil.Process(pid)
        if not proc.is_running():
            return False
        name = (proc.name() or "").lower()
        if "python" in name:
            return True
        try:
            cmdline = " ".join(proc.cmdline()).lower()
            return "python" in cmdline
        except (psutil.AccessDenied, psutil.ZombieProcess, psutil.NoSuchProcess):
            return False
    except (psutil.NoSuchProcess, psutil.ZombieProcess, psutil.AccessDenied):
        return False


def _acquire_pidfile(pidfile: Path) -> bool:
    """Create pidfile for this process, returning False if another live watcher exists."""
    if pidfile.exists():
        try:
            old_pid = int(pidfile.read_text(encoding="utf-8").strip())
        except (ValueError, OSError):
            old_pid = -1
        if old_pid != os.getpid() and _is_live_python_process(old_pid):
            console.print(
                Text(
                    f"Refused: Another guard watch instance is already running (PID {old_pid}).",
                    style=SEVERITY_COLORS[Severity.DANGER],
                )
            )
            return False

    pidfile.parent.mkdir(parents=True, exist_ok=True)
    pidfile.write_text(str(os.getpid()), encoding="utf-8")
    return True


def _release_pidfile(pidfile: Path) -> None:
    """Remove pidfile cleanly on exit."""
    try:
        if pidfile.exists():
            pidfile.unlink()
    except OSError:
        pass


def _append_watch_log(log_path: Path, line: str) -> None:
    """Append one plain line to watch.log, rotating to watch.log.1 at 1 MB."""
    try:
        log_path.parent.mkdir(parents=True, exist_ok=True)
        if log_path.exists() and log_path.stat().st_size >= MAX_LOG_BYTES:
            rotated = log_path.with_name(f"{log_path.name}.1")
            log_path.replace(rotated)
        with log_path.open("a", encoding="utf-8") as handle:
            handle.write(line + "\n")
    except OSError:
        pass


def _send_desktop_notification(area: str, message: str) -> None:
    """Send a best-effort desktop notification for DANGER alerts."""
    title = "guard watch DANGER"
    body = f"{area}: {message}"
    try:
        if sys.platform.startswith("linux") and shutil.which("notify-send"):
            subprocess.run(
                ["notify-send", title, body],
                capture_output=True,
                timeout=NOTIFY_TIMEOUT_SECONDS,
                check=False,
            )
        elif sys.platform == "darwin" and shutil.which("osascript"):
            safe_body = body.replace("\\", "\\\\").replace('"', '\\"')
            subprocess.run(
                [
                    "osascript",
                    "-e",
                    f'display notification "{safe_body}" with title "{title}"',
                ],
                capture_output=True,
                timeout=NOTIFY_TIMEOUT_SECONDS,
                check=False,
            )
    except (subprocess.TimeoutExpired, OSError):
        pass


def _record_dedup(dedup: dict[str, float], key: str, now: float) -> bool:
    """Return True and record timestamp if key has not alerted in the last 3600s."""
    last_time = dedup.get(key)
    if last_time is not None and (now - last_time) < ALERT_DEDUP_SECONDS:
        return False

    if key in dedup:
        del dedup[key]
    elif len(dedup) >= MAX_DEDUP_ENTRIES:
        oldest_key = next(iter(dedup))
        del dedup[oldest_key]

    dedup[key] = now
    return True


def _emit_alert(
    level: Severity,
    area: str,
    message: str,
    dedup_key: str,
    dedup: dict[str, float],
    log_path: Path,
    notify: bool,
    now: float,
) -> bool:
    """Print, log, and optionally notify on a new alert unless deduplicated."""
    if not _record_dedup(dedup, dedup_key, now):
        return False

    timestamp = datetime.fromtimestamp(now).strftime("%H:%M:%S")
    plain_line = f"[{timestamp}] {level.value} {area}: {message}"
    console.print(Text(plain_line, style=SEVERITY_COLORS[level]))
    _append_watch_log(log_path, plain_line)

    if notify and level == Severity.DANGER:
        _send_desktop_notification(area=area, message=message)
    return True


def _warn_check_failed(check_name: str, exc: Exception) -> None:
    """Print a yellow warning when one check fails without stopping the watch loop."""
    console.print(
        Text(
            f"Warning: {check_name} check failed ({exc}). Continuing.",
            style=SEVERITY_COLORS[Severity.WARNING],
        )
    )


def run_watch(
    interval: int = DEFAULT_INTERVAL_SECONDS,
    notify: bool = False,
    once: bool = False,
    cycles: int | None = None,
    quiet: bool = False,
    guard_dir: Path | None = None,
) -> int:
    """Run the foreground watch loop and return 0 on clean exit or 2 if already running."""
    effective_interval = max(MIN_INTERVAL_SECONDS, interval)
    target_cycles = 2 if (once and cycles is None) else cycles

    base_dir = guard_dir if guard_dir is not None else get_guard_dir()
    pidfile = base_dir / "watch.pid"
    log_path = base_dir / "watch.log"
    health_path = get_health_log_path(guard_dir=base_dir)

    if not _acquire_pidfile(pidfile):
        return 2

    seen_connections = BoundedSeenSet(MAX_SEEN_ENTRIES)
    seen_listeners = BoundedSeenSet(MAX_SEEN_ENTRIES)
    seen_startup = BoundedSeenSet(MAX_SEEN_ENTRIES)
    alert_dedup: dict[str, float] = {}
    proc_cache: dict[int, psutil.Process] = {}
    health_tracker = HealthTracker()

    blocklist: set[str] = set()
    last_blocklist_load = 0.0
    cycles_run = 0
    alerts_shown = 0
    started_at = time.monotonic()

    try:
        while target_cycles is None or cycles_run < target_cycles:
            cycles_run += 1
            is_baseline = cycles_run == 1
            now = time.time()
            cycle_alerts = 0

            # Reload blocklist from disk at start and once per hour.
            if cycles_run == 1 or (now - last_blocklist_load) >= BLOCKLIST_RELOAD_SECONDS:
                try:
                    blocklist = load_blocklist()
                    last_blocklist_load = now
                except Exception as exc:
                    _warn_check_failed("blocklist", exc)

            # 1. Established connections
            try:
                connections, _ = scan_connections(show_all=False, blocklist=blocklist)
                for rec in connections:
                    conn_key = (rec.program, rec.remote_ip, rec.remote_port)
                    if conn_key in seen_connections:
                        continue
                    seen_connections.add(conn_key)
                    if is_baseline:
                        continue
                    if rec.severity in (Severity.WARNING, Severity.DANGER):
                        msg = f"{rec.program} -> {rec.remote_ip}:{rec.remote_port} ({rec.reason})"
                        dkey = f"network:{rec.program}:{rec.remote_ip}:{rec.remote_port}:{rec.reason}"
                        if _emit_alert(rec.severity, "network", msg, dkey, alert_dedup, log_path, notify, now):
                            cycle_alerts += 1
            except Exception as exc:
                _warn_check_failed("network connections", exc)

            # 2. Listening ports
            try:
                listeners, _ = scan_listening(blocklist=blocklist)
                for rec in listeners:
                    listen_key = (rec.protocol, rec.local_port, rec.local_ip)
                    if listen_key in seen_listeners:
                        continue
                    seen_listeners.add(listen_key)
                    if is_baseline:
                        continue
                    is_exposed = rec.local_ip in ("0.0.0.0", "::")
                    if is_exposed or rec.severity in (Severity.WARNING, Severity.DANGER):
                        level = Severity.WARNING if rec.severity == Severity.INFO else rec.severity
                        msg = f"{rec.program} listening on {rec.local_ip}:{rec.local_port} ({rec.reason})"
                        dkey = f"network:listen:{rec.protocol}:{rec.local_port}:{rec.local_ip}"
                        if _emit_alert(level, "network", msg, dkey, alert_dedup, log_path, notify, now):
                            cycle_alerts += 1
            except Exception as exc:
                _warn_check_failed("listening ports", exc)

            # 3. Startup items (baseline on cycle 1, then every 10th cycle)
            if cycles_run == 1 or cycles_run % STARTUP_CYCLE_EVERY == 0:
                try:
                    startup_items, _ = scan_startup(show_all=True)
                    for item in startup_items:
                        st_key = (item.source, item.name, item.command)
                        if st_key in seen_startup:
                            continue
                        seen_startup.add(st_key)
                        if is_baseline:
                            continue
                        if item.severity in (Severity.WARNING, Severity.DANGER):
                            msg = f"{item.source}: {item.name} ({item.reason})"
                            dkey = f"startup:{item.source}:{item.name}:{item.reason}"
                            if _emit_alert(item.severity, "startup", msg, dkey, alert_dedup, log_path, notify, now):
                                cycle_alerts += 1
                except Exception as exc:
                    _warn_check_failed("startup", exc)

            # 4. Resource health sample + sustained spike alerts
            try:
                sample, pid_cpu_readings = collect_health_sample(
                    proc_cache=proc_cache,
                    now=now,
                    ignore_cpu=False,
                    exclude_pids={os.getpid()},
                )
                append_health_sample(health_path, sample)
                health_alerts = evaluate_health_alerts(
                    sample=sample,
                    pid_cpu_readings=pid_cpu_readings,
                    tracker=health_tracker,
                    proc_cache=proc_cache,
                )
                if not is_baseline:
                    for h_alert in health_alerts:
                        if _emit_alert(
                            h_alert.level,
                            "resource",
                            h_alert.message,
                            h_alert.dedup_key,
                            alert_dedup,
                            log_path,
                            notify,
                            now,
                        ):
                            cycle_alerts += 1
            except Exception as exc:
                _warn_check_failed("resource health", exc)

            alerts_shown += cycle_alerts
            if not quiet:
                ts = datetime.fromtimestamp(now).strftime("%H:%M:%S")
                if is_baseline:
                    status_text = f"[{ts}] cycle 1: baseline built"
                elif cycle_alerts == 0:
                    status_text = f"[{ts}] cycle {cycles_run}: ok"
                else:
                    status_text = f"[{ts}] cycle {cycles_run}: {cycle_alerts} alert(s)"
                console.print(Text(status_text, style="dim"))

            if target_cycles is not None and cycles_run >= target_cycles:
                break
            time.sleep(effective_interval)

    except KeyboardInterrupt:
        pass
    finally:
        _release_pidfile(pidfile)

    elapsed = time.monotonic() - started_at
    console.print(
        f"Watch stopped | Cycles: {cycles_run} | Alerts: {alerts_shown} | "
        f"Runtime: {elapsed:.1f}s"
    )
    return 0

