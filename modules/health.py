"""Lightweight resource health recording, watch alerts, and 'guard why' analysis."""

from __future__ import annotations

import json
import os
import re
import subprocess
import sys
import tempfile
import time
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from pathlib import Path

import psutil
from rich.panel import Panel
from rich.table import Table
from rich.text import Text

from modules.procs import is_downloads_path, is_temp_path
from modules.utils import SEVERITY_COLORS, Severity, console, resolve_user_home

# Resource alert thresholds (constants for easy tuning).
CPU_HIGH_PERCENT = 90.0
CPU_STREAK_REQUIRED = 3
RAM_HIGH_PERCENT = 90.0
RAM_STREAK_REQUIRED = 3
SWAP_HIGH_PERCENT = 80.0
SWAP_STREAK_REQUIRED = 3
TEMP_WARN_CELSIUS = 85.0
TEMP_DANGER_CELSIUS = 95.0
ADVICE_TEMP_THRESHOLD_CELSIUS = 80.0
PROC_CPU_HIGH_PERCENT = 80.0
PROC_CPU_STREAK_REQUIRED = 20

MAX_PROC_CACHE = 2000
HEALTH_MAX_LINES = 3000
HEALTH_ROTATE_THRESHOLD = 3500
WHY_DEFAULT_LAST = 120
MIN_SAMPLES_FOR_ADVICE = 20
LIVE_SAMPLE_INTERVAL_SECONDS = 1.0
JOURNALCTL_TIMEOUT_SECONDS = 10

JOURNAL_MARKERS: tuple[str, ...] = (
    "out of memory",
    "oom-kill",
    "killed process",
    "temperature above threshold",
    "cpu clock throttled",
    "throttled",
    "call trace",
    "thermal shutdown",
    "critical temperature",
)
THROTTLING_MARKERS: tuple[str, ...] = (
    "temperature above threshold",
    "cpu clock throttled",
    "throttled",
    "thermal shutdown",
    "critical temperature",
)
BROWSER_NAMES: frozenset[str] = frozenset(
    {
        "firefox",
        "firefox-bin",
        "chrome",
        "chromium",
        "chromium-browser",
        "brave",
        "brave-browser",
        "msedge",
        "microsoft-edge",
        "opera",
        "vivaldi",
        "safari",
    }
)
KNOWN_BENIGN_PROCS: frozenset[str] = BROWSER_NAMES | frozenset(
    {"systemd", "xorg", "xwayland", "gnome-shell", "kwin_wayland", "plasmashell", "code"}
)
_LOG_TIME_RE = re.compile(r"^\[(\d{2}:\d{2}:\d{2})\]")


@dataclass(slots=True)
class HealthTracker:
    """Rolling consecutive-cycle counters used by watch to spot sustained spikes."""

    cpu_streak: int = 0
    ram_streak: int = 0
    swap_streak: int = 0
    proc_cpu_streaks: dict[tuple[int, str], int] = field(default_factory=dict)


@dataclass(slots=True)
class ResourceAlert:
    """Alert generated from resource health thresholds for watch emission."""

    level: Severity
    message: str
    dedup_key: str


def get_health_log_path(guard_dir: Path | None = None) -> Path:
    """Return ~/.guard/health.jsonl respecting SUDO_USER."""
    base_dir = guard_dir if guard_dir is not None else (resolve_user_home() / ".guard")
    return base_dir / "health.jsonl"


def _read_max_temperature_celsius() -> float | None:
    """Return highest sensor temperature in Celsius, or None if unsupported."""
    sensors_fn = getattr(psutil, "sensors_temperatures", None)
    if sensors_fn is None:
        return None
    try:
        readings = sensors_fn()
    except Exception:
        return None
    if not readings:
        return None

    temps: list[float] = []
    for entries in readings.values():
        for entry in entries or ():
            current = getattr(entry, "current", None)
            if isinstance(current, (int, float)) and -50.0 < float(current) < 200.0:
                temps.append(round(float(current), 1))
    return max(temps) if temps else None


def _read_load_average() -> list[float] | None:
    """Return 1/5/15 min load averages on POSIX, or None on Windows/error."""
    if sys.platform == "win32" or not hasattr(os, "getloadavg"):
        return None
    try:
        return [round(val, 2) for val in os.getloadavg()]
    except OSError:
        return None


def _excluded_self_pids(include_parents: bool = False) -> set[int]:
    """Return current PID (and optionally ancestor PIDs) to exclude from offender lists."""
    own_pid = os.getpid()
    excluded = {own_pid}
    if not include_parents:
        return excluded
    try:
        proc: psutil.Process | None = psutil.Process(own_pid)
        for _ in range(32):
            if proc is None:
                break
            parent = proc.parent()
            if parent is None:
                break
            parent_pid = getattr(parent, "pid", None)
            if not isinstance(parent_pid, int) or parent_pid <= 0 or parent_pid in excluded:
                break
            excluded.add(parent_pid)
            proc = parent
    except (psutil.NoSuchProcess, psutil.AccessDenied, psutil.ZombieProcess, OSError):
        pass
    return excluded


def collect_health_sample(
    proc_cache: dict[int, psutil.Process],
    now: float | None = None,
    ignore_cpu: bool = False,
    exclude_pids: set[int] | None = None,
) -> tuple[dict, list[tuple[int, str, float]]]:
    """Collect one lightweight system+process snapshot without reading cmdlines."""
    ts = float(now if now is not None else time.time())
    try:
        cpu_pct = round(float(psutil.cpu_percent(interval=None)), 1)
    except Exception:
        cpu_pct = 0.0
    if ignore_cpu:
        cpu_pct = 0.0

    try:
        ram_pct = round(float(psutil.virtual_memory().percent), 1)
    except Exception:
        ram_pct = 0.0

    try:
        swap_pct = round(float(psutil.swap_memory().percent), 1)
    except Exception:
        swap_pct = 0.0

    skipped_pids = exclude_pids if exclude_pids is not None else set()

    try:
        live_pids = list(psutil.pids())
    except Exception:
        live_pids = []
    live_set = set(live_pids)

    for dead_pid in [pid for pid in proc_cache if pid not in live_set or pid in skipped_pids]:
        del proc_cache[dead_pid]

    cpu_entries: list[tuple[float, str, int]] = []
    ram_entries: list[tuple[float, str]] = []
    pid_cpu_readings: list[tuple[int, str, float]] = []

    for pid in live_pids:
        if pid in skipped_pids:
            continue
        was_cached = pid in proc_cache
        proc = proc_cache.get(pid)
        if proc is None:
            if len(proc_cache) >= MAX_PROC_CACHE:
                continue
            try:
                proc = psutil.Process(pid)
            except (psutil.NoSuchProcess, psutil.ZombieProcess, psutil.AccessDenied):
                continue
            proc_cache[pid] = proc

        try:
            name = proc.name() or "?"
            mem_pct = round(float(proc.memory_percent() or 0.0), 1)
            raw_cpu = proc.cpu_percent(None)
        except (psutil.NoSuchProcess, psutil.ZombieProcess):
            proc_cache.pop(pid, None)
            continue
        except psutil.AccessDenied:
            continue

        ram_entries.append((mem_pct, name))
        if ignore_cpu or not was_cached:
            continue
        proc_cpu = round(float(raw_cpu or 0.0), 1)
        cpu_entries.append((proc_cpu, name, pid))
        pid_cpu_readings.append((pid, name, proc_cpu))

    cpu_entries.sort(key=lambda item: item[0], reverse=True)
    ram_entries.sort(key=lambda item: item[0], reverse=True)

    sample = {
        "timestamp": round(ts, 3),
        "cpu_percent": cpu_pct,
        "ram_percent": ram_pct,
        "swap_percent": swap_pct,
        "load_avg": _read_load_average(),
        "temp_celsius": _read_max_temperature_celsius(),
        "top_cpu": [{"name": n, "percent": p} for p, n, _ in cpu_entries[:3]],
        "top_ram": [{"name": n, "percent": p} for p, n in ram_entries[:3]],
    }
    return sample, pid_cpu_readings


def append_health_sample(health_path: Path, sample: dict) -> None:
    """Append one JSON sample line and atomically trim to 3000 lines past 3500."""
    health_path.parent.mkdir(parents=True, exist_ok=True)
    with health_path.open("a", encoding="utf-8") as handle:
        handle.write(json.dumps(sample) + "\n")

    lines = health_path.read_text(encoding="utf-8", errors="ignore").splitlines()
    if len(lines) <= HEALTH_ROTATE_THRESHOLD:
        return

    trimmed = lines[-HEALTH_MAX_LINES:]
    tmp_path: str | None = None
    try:
        with tempfile.NamedTemporaryFile(
            mode="w",
            dir=str(health_path.parent),
            prefix="health_",
            suffix=".tmp",
            encoding="utf-8",
            delete=False,
        ) as tmp_file:
            tmp_path = tmp_file.name
            tmp_file.write("\n".join(trimmed) + "\n")
        os.replace(tmp_path, health_path)
    except OSError:
        if tmp_path and os.path.exists(tmp_path):
            try:
                os.unlink(tmp_path)
            except OSError:
                pass


def _proc_in_temp_or_downloads(proc: psutil.Process | None) -> bool:
    """Check proc.exe() lazily for sustained-CPU miner/runaway rules."""
    if proc is None:
        return False
    try:
        exe = proc.exe() or ""
    except (psutil.AccessDenied, psutil.NoSuchProcess, psutil.ZombieProcess, OSError):
        return False
    return is_temp_path(exe) or is_downloads_path(exe)


def evaluate_health_alerts(
    sample: dict,
    pid_cpu_readings: list[tuple[int, str, float]],
    tracker: HealthTracker,
    proc_cache: dict[int, psutil.Process],
) -> list[ResourceAlert]:
    """Update rolling streaks from one sample and return any triggered ResourceAlerts."""
    alerts: list[ResourceAlert] = []
    cpu_pct = float(sample.get("cpu_percent", 0.0))
    ram_pct = float(sample.get("ram_percent", 0.0))
    swap_pct = float(sample.get("swap_percent", 0.0))
    temp_c = sample.get("temp_celsius")
    top_cpu = sample.get("top_cpu") or []
    top_ram = sample.get("top_ram") or []

    # a. CPU > 90% for 3 consecutive samples -> WARNING
    tracker.cpu_streak = tracker.cpu_streak + 1 if cpu_pct > CPU_HIGH_PERCENT else 0
    if tracker.cpu_streak >= CPU_STREAK_REQUIRED:
        if top_cpu:
            proc_name = str(top_cpu[0].get("name", "unknown"))
            proc_pct = float(top_cpu[0].get("percent", cpu_pct))
        else:
            proc_name = "system"
            proc_pct = cpu_pct
        alerts.append(
            ResourceAlert(
                level=Severity.WARNING,
                message=f"High CPU: {proc_name} {proc_pct:.1f}%",
                dedup_key="resource:high-cpu",
            )
        )

    # b. RAM > 90% or Swap > 80% for 3 consecutive samples -> WARNING
    tracker.ram_streak = tracker.ram_streak + 1 if ram_pct > RAM_HIGH_PERCENT else 0
    if tracker.ram_streak >= RAM_STREAK_REQUIRED:
        ram_hint = f" ({top_ram[0]['name']} {top_ram[0]['percent']}%)" if top_ram else ""
        alerts.append(
            ResourceAlert(
                level=Severity.WARNING,
                message=f"High RAM: {ram_pct:.1f}%{ram_hint}",
                dedup_key="resource:high-ram",
            )
        )

    tracker.swap_streak = tracker.swap_streak + 1 if swap_pct > SWAP_HIGH_PERCENT else 0
    if tracker.swap_streak >= SWAP_STREAK_REQUIRED:
        alerts.append(
            ResourceAlert(
                level=Severity.WARNING,
                message=f"High Swap: {swap_pct:.1f}%",
                dedup_key="resource:high-swap",
            )
        )

    # c. Temperature >= 85 C -> WARNING; >= 95 C -> DANGER
    if temp_c is not None:
        temp_val = float(temp_c)
        if temp_val >= TEMP_DANGER_CELSIUS:
            alerts.append(
                ResourceAlert(
                    level=Severity.DANGER,
                    message=f"Critical temperature: {temp_val:.1f}C",
                    dedup_key="resource:temp-danger",
                )
            )
        elif temp_val >= TEMP_WARN_CELSIUS:
            alerts.append(
                ResourceAlert(
                    level=Severity.WARNING,
                    message=f"High temperature: {temp_val:.1f}C",
                    dedup_key="resource:temp-warning",
                )
            )

    # d. Single process > 80% CPU for 20 consecutive samples -> WARNING (DANGER if Temp/Downloads)
    hot_this_cycle: dict[tuple[int, str], float] = {}
    for pid, name, pct in pid_cpu_readings:
        if pct > PROC_CPU_HIGH_PERCENT:
            hot_this_cycle[(pid, name)] = pct

    next_streaks: dict[tuple[int, str], int] = {}
    for key, pct in hot_this_cycle.items():
        streak = tracker.proc_cpu_streaks.get(key, 0) + 1
        next_streaks[key] = streak
        if streak >= PROC_CPU_STREAK_REQUIRED:
            pid, name = key
            risky_folder = _proc_in_temp_or_downloads(proc_cache.get(pid))
            level = Severity.DANGER if risky_folder else Severity.WARNING
            location_note = " from Temp/Downloads" if risky_folder else ""
            alerts.append(
                ResourceAlert(
                    level=level,
                    message=(
                        f"Sustained high CPU{location_note}: {name} {pct:.1f}% "
                        "(possible crypto-miner or runaway program)"
                    ),
                    dedup_key=f"resource:proc-cpu:{name}",
                )
            )
    tracker.proc_cpu_streaks = next_streaks
    return alerts


def load_health_samples(health_path: Path, last_n: int = WHY_DEFAULT_LAST) -> list[dict]:
    """Read the last N valid JSONL samples from health.jsonl."""
    if not health_path.is_file():
        return []
    samples: list[dict] = []
    try:
        lines = health_path.read_text(encoding="utf-8", errors="ignore").splitlines()
    except OSError:
        return []
    for raw in lines:
        line = raw.strip()
        if not line:
            continue
        try:
            item = json.loads(line)
        except json.JSONDecodeError:
            continue
        if isinstance(item, dict) and isinstance(item.get("timestamp"), (int, float)):
            samples.append(item)
    return samples[-max(1, last_n):]


def _fmt_time(ts: float) -> str:
    """Format Unix timestamp cleanly as YYYY-MM-DD HH:MM:SS."""
    return datetime.fromtimestamp(ts).strftime("%Y-%m-%d %H:%M:%S")


def _sample_stress_score(sample: dict) -> float:
    """Compute a stress score for ranking worst recorded moments."""
    cpu = float(sample.get("cpu_percent", 0.0))
    ram = float(sample.get("ram_percent", 0.0))
    swap = float(sample.get("swap_percent", 0.0))
    temp = float(sample["temp_celsius"]) if sample.get("temp_celsius") is not None else 0.0
    return max(cpu, ram, swap, temp) + (0.1 * (cpu + ram + swap))


def _read_watch_alerts_in_window(
    guard_dir: Path,
    start_ts: float,
    end_ts: float,
) -> list[str]:
    """Extract watch.log lines whose timestamp falls within [start_ts, end_ts]."""
    alerts: list[str] = []
    start_dt = datetime.fromtimestamp(start_ts)
    end_dt = datetime.fromtimestamp(end_ts)
    span_days = max(0, (end_dt.date() - start_dt.date()).days)
    candidate_days = [
        start_dt.date() + timedelta(days=offset)
        for offset in range(min(span_days + 1, 8))
    ]

    for log_name in ("watch.log.1", "watch.log"):
        log_path = guard_dir / log_name
        if not log_path.is_file():
            continue
        try:
            if log_path.stat().st_mtime < start_ts:
                continue
            raw_lines = log_path.read_text(encoding="utf-8", errors="ignore").splitlines()
        except OSError:
            continue
        for line in raw_lines:
            match = _LOG_TIME_RE.match(line.strip())
            if not match:
                continue
            try:
                parsed_t = datetime.strptime(match.group(1), "%H:%M:%S").time()
            except ValueError:
                continue
            for day in candidate_days:
                cand_ts = datetime.combine(day, parsed_t).timestamp()
                if start_ts - 1.0 <= cand_ts <= end_ts + 1.0:
                    alerts.append(line.strip())
                    break
    return alerts


def read_kernel_journal_issues() -> list[str]:
    """Best-effort check of kernel journal (-b -1) for OOM/thermal/trace lines."""
    if not sys.platform.startswith("linux"):
        return []
    try:
        res = subprocess.run(
            ["journalctl", "-k", "-b", "-1", "--no-pager", "-n", "300"],
            capture_output=True,
            text=True,
            timeout=JOURNALCTL_TIMEOUT_SECONDS,
            check=False,
        )
    except (FileNotFoundError, subprocess.TimeoutExpired, OSError):
        return []

    if res.returncode != 0 or not res.stdout:
        return []

    hits: list[str] = []
    for raw_line in res.stdout.splitlines():
        lowered = raw_line.lower()
        if any(marker in lowered for marker in JOURNAL_MARKERS):
            hits.append(raw_line.strip()[:150])
            if len(hits) >= 5:
                break
    return hits


def build_why_advice(
    peaks: dict,
    offenders: list[dict],
    alerts: list[str],
    journal_lines: list[str],
    sample_count: int = MIN_SAMPLES_FOR_ADVICE,
) -> list[str]:
    """Generate plain-English diagnosis hints from recorded symptoms."""
    if sample_count < MIN_SAMPLES_FOR_ADVICE:
        return []

    advice: list[str] = []
    ram_high = float(peaks["ram"]["value"]) >= RAM_HIGH_PERCENT
    swap_high = float(peaks["swap"]["value"]) >= SWAP_HIGH_PERCENT
    top_name = str(offenders[0]["name"]).lower() if offenders else ""

    if (ram_high or swap_high) and any(browser in top_name for browser in BROWSER_NAMES):
        advice.append("close tabs or restart the browser")

    peak_temp = peaks["temp"]["value"]
    has_throttle_log = any(
        marker in line.lower() for line in journal_lines for marker in THROTTLING_MARKERS
    )
    if (peak_temp is not None and float(peak_temp) >= ADVICE_TEMP_THRESHOLD_CELSIUS) or has_throttle_log:
        advice.append("check fans, dust, use a hard flat surface")

    has_sustained_alert = any("sustained high cpu" in line.lower() for line in alerts)
    has_unknown_hot_proc = any(
        float(item["max_percent"]) >= PROC_CPU_HIGH_PERCENT
        and item["appearances"] >= 3
        and str(item["name"]).lower() not in KNOWN_BENIGN_PROCS
        for item in offenders
    )
    if has_sustained_alert or has_unknown_hot_proc:
        advice.append("inspect it with guard procs and guard explain")

    has_oom = any(
        "out of memory" in line.lower() or "oom-kill" in line.lower() or "killed process" in line.lower()
        for line in journal_lines
    )
    if has_oom:
        advice.append("the system ran out of memory; run fewer programs or add RAM")

    return advice


def analyze_health_window(
    samples: list[dict],
    guard_dir: Path,
    journal_lines: list[str] | None = None,
) -> dict:
    """Summarize peaks, top offenders, worst moments, alerts, and advice for a window."""
    start_ts = float(samples[0]["timestamp"])
    end_ts = float(samples[-1]["timestamp"])

    cpu_peak_s = max(samples, key=lambda s: float(s.get("cpu_percent", 0.0)))
    ram_peak_s = max(samples, key=lambda s: float(s.get("ram_percent", 0.0)))
    swap_peak_s = max(samples, key=lambda s: float(s.get("swap_percent", 0.0)))
    temp_samples = [s for s in samples if s.get("temp_celsius") is not None]
    temp_peak_s = max(temp_samples, key=lambda s: float(s["temp_celsius"])) if temp_samples else None

    peaks = {
        "cpu": {"value": float(cpu_peak_s.get("cpu_percent", 0.0)), "time": _fmt_time(float(cpu_peak_s["timestamp"]))},
        "ram": {"value": float(ram_peak_s.get("ram_percent", 0.0)), "time": _fmt_time(float(ram_peak_s["timestamp"]))},
        "swap": {"value": float(swap_peak_s.get("swap_percent", 0.0)), "time": _fmt_time(float(swap_peak_s["timestamp"]))},
        "temp": (
            {"value": float(temp_peak_s["temp_celsius"]), "time": _fmt_time(float(temp_peak_s["timestamp"]))}
            if temp_peak_s is not None
            else {"value": None, "time": None}
        ),
    }

    offender_counts: dict[str, int] = {}
    offender_max_pct: dict[str, float] = {}
    for sample in samples:
        for entry in (sample.get("top_cpu") or []) + (sample.get("top_ram") or []):
            name = str(entry.get("name", "")).strip()
            pct = float(entry.get("percent", 0.0))
            if not name:
                continue
            offender_counts[name] = offender_counts.get(name, 0) + 1
            if pct > offender_max_pct.get(name, 0.0):
                offender_max_pct[name] = pct

    offenders = [
        {
            "name": name,
            "appearances": count,
            "max_percent": round(offender_max_pct[name], 1),
        }
        for name, count in sorted(
            offender_counts.items(),
            key=lambda kv: (-kv[1], -offender_max_pct[kv[0]], kv[0].lower()),
        )[:5]
    ]

    worst_samples = sorted(samples, key=_sample_stress_score, reverse=True)[:5]
    worst_moments = []
    for sample in worst_samples:
        top_cpu = sample.get("top_cpu") or []
        top_ram = sample.get("top_ram") or []
        if top_cpu:
            top_label = f"{top_cpu[0]['name']} ({top_cpu[0]['percent']}% CPU)"
        elif top_ram:
            top_label = f"{top_ram[0]['name']} ({top_ram[0]['percent']}% RAM)"
        else:
            top_label = "-"
        worst_moments.append(
            {
                "time": _fmt_time(float(sample["timestamp"])),
                "cpu_percent": float(sample.get("cpu_percent", 0.0)),
                "ram_percent": float(sample.get("ram_percent", 0.0)),
                "swap_percent": float(sample.get("swap_percent", 0.0)),
                "temp_celsius": sample.get("temp_celsius"),
                "top_process": top_label,
            }
        )

    alerts = _read_watch_alerts_in_window(guard_dir, start_ts, end_ts)
    kernel_lines = read_kernel_journal_issues() if journal_lines is None else journal_lines
    advice = build_why_advice(peaks, offenders, alerts, kernel_lines, sample_count=len(samples))

    sample_note = (
        f"Only {len(samples)} samples so far: keep guard watch running for a better picture"
        if len(samples) < MIN_SAMPLES_FOR_ADVICE
        else ""
    )
    peak_temp = peaks["temp"]["value"]
    thermal_note = (
        f"No sign of overheating (peak {float(peak_temp):g} C)"
        if peak_temp is not None and float(peak_temp) < ADVICE_TEMP_THRESHOLD_CELSIUS
        else ""
    )

    return {
        "samples": len(samples),
        "window": {"start": _fmt_time(start_ts), "end": _fmt_time(end_ts)},
        "peaks": peaks,
        "top_offenders": offenders,
        "worst_moments": worst_moments,
        "alerts": alerts,
        "kernel_journal": kernel_lines,
        "sample_note": sample_note,
        "thermal_note": thermal_note,
        "advice": advice,
    }


def collect_live_sample(sample_interval: float = LIVE_SAMPLE_INTERVAL_SECONDS) -> dict:
    """Take two CPU readings 1s apart, excluding guard and its parent processes."""
    proc_cache: dict[int, psutil.Process] = {}
    excluded_pids = _excluded_self_pids(include_parents=True)
    collect_health_sample(proc_cache, ignore_cpu=True, exclude_pids=excluded_pids)
    if sample_interval > 0:
        time.sleep(sample_interval)
    sample, _ = collect_health_sample(proc_cache, ignore_cpu=False, exclude_pids=excluded_pids)
    return sample


def _render_live_report(sample: dict) -> None:
    """Render a live snapshot panel with top CPU and RAM processes."""
    temp_str = f"{sample['temp_celsius']}C" if sample.get("temp_celsius") is not None else "N/A"
    load_str = ", ".join(str(x) for x in sample["load_avg"]) if sample.get("load_avg") else "N/A"
    console.print(
        Panel(
            f"Time: {_fmt_time(float(sample['timestamp']))}\n"
            f"CPU: {sample['cpu_percent']}% | RAM: {sample['ram_percent']}% | "
            f"Swap: {sample['swap_percent']}%\n"
            f"Temp: {temp_str} | Load avg: {load_str}",
            title="Live System Health Snapshot",
            expand=False,
        )
    )

    table = Table(title="Current Top Processes")
    table.add_column("Metric", no_wrap=True)
    table.add_column("Process", style="bold")
    table.add_column("Usage", justify="right", no_wrap=True)
    for item in sample.get("top_cpu") or []:
        table.add_row("CPU", str(item["name"]), f"{item['percent']}%")
    for item in sample.get("top_ram") or []:
        table.add_row("RAM", str(item["name"]), f"{item['percent']}%")
    console.print(table)


def run_why(
    last: int = WHY_DEFAULT_LAST,
    live: bool = False,
    as_json: bool = False,
    guard_dir: Path | None = None,
    sample_interval: float = LIVE_SAMPLE_INTERVAL_SECONDS,
) -> int:
    """Explain recent resource spikes or crashes from health.jsonl or a live sample."""
    if live:
        sample = collect_live_sample(sample_interval=sample_interval)
        if as_json:
            print(json.dumps({"mode": "live", "sample": sample}, indent=2))
            return 0
        _render_live_report(sample)
        return 0

    base_dir = guard_dir if guard_dir is not None else (resolve_user_home() / ".guard")
    health_path = get_health_log_path(guard_dir=base_dir)
    samples = load_health_samples(health_path, last_n=last)
    if not samples:
        msg = "Run guard watch (or guard autostart enable) first"
        if as_json:
            print(json.dumps({"samples": 0, "message": msg}, indent=2))
        else:
            console.print(Text(msg, style=SEVERITY_COLORS[Severity.INFO]))
        return 0

    report = analyze_health_window(samples=samples, guard_dir=base_dir)
    if as_json:
        print(json.dumps(report, indent=2))
        return 0

    peaks = report["peaks"]
    temp_summary = (
        f"{peaks['temp']['value']}C at {peaks['temp']['time']}"
        if peaks["temp"]["value"] is not None
        else "N/A"
    )
    console.print(
        Panel(
            f"Samples: {report['samples']} | Window: {report['window']['start']} -> {report['window']['end']}\n"
            f"Peak CPU:  {peaks['cpu']['value']}% at {peaks['cpu']['time']}\n"
            f"Peak RAM:  {peaks['ram']['value']}% at {peaks['ram']['time']}\n"
            f"Peak Swap: {peaks['swap']['value']}% at {peaks['swap']['time']}\n"
            f"Peak Temp: {temp_summary}",
            title="Resource History Summary",
            expand=False,
        )
    )

    if report["top_offenders"]:
        off_table = Table(title="Top Offender Processes")
        off_table.add_column("Process", style="bold")
        off_table.add_column("Top-3 Count", justify="right", no_wrap=True)
        off_table.add_column("Max %", justify="right", no_wrap=True)
        for item in report["top_offenders"]:
            off_table.add_row(str(item["name"]), str(item["appearances"]), f"{item['max_percent']}%")
        console.print(off_table)

    moments_table = Table(title="5 Worst Moments")
    moments_table.add_column("Time", no_wrap=True)
    moments_table.add_column("CPU %", justify="right", no_wrap=True)
    moments_table.add_column("RAM %", justify="right", no_wrap=True)
    moments_table.add_column("Swap %", justify="right", no_wrap=True)
    moments_table.add_column("Temp C", justify="right", no_wrap=True)
    moments_table.add_column("Top Process", overflow="fold")
    for m in report["worst_moments"]:
        moments_table.add_row(
            str(m["time"]),
            f"{m['cpu_percent']:.1f}",
            f"{m['ram_percent']:.1f}",
            f"{m['swap_percent']:.1f}",
            f"{m['temp_celsius']:.1f}" if m["temp_celsius"] is not None else "N/A",
            str(m["top_process"]),
        )
    console.print(moments_table)

    if report["alerts"]:
        console.print("[bold]Watch alerts in window:[/bold]")
        for line in report["alerts"]:
            console.print(f"  {line}")

    if report["kernel_journal"]:
        console.print("[bold]Previous-boot kernel messages:[/bold]")
        for line in report["kernel_journal"]:
            console.print(f"  {line}")

    if report["thermal_note"]:
        console.print(Text(report["thermal_note"], style=SEVERITY_COLORS[Severity.INFO]))

    if report["sample_note"]:
        console.print(Text(report["sample_note"], style=SEVERITY_COLORS[Severity.INFO]))
        return 0

    console.print("[bold]Advice:[/bold]")
    if report["advice"]:
        for tip in report["advice"]:
            console.print(f"  - {tip}")
    else:
        console.print("  - No critical resource bottlenecks detected in this window.")
    return 0

