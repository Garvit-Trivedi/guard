"""Unit tests for resource health recording, watch alerts, and 'guard why'."""

from __future__ import annotations

import json
import subprocess
import time
from datetime import datetime
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import MagicMock, patch

import psutil
import pytest

import guard
from modules.health import (
    HEALTH_MAX_LINES,
    HEALTH_ROTATE_THRESHOLD,
    MAX_PROC_CACHE,
    HealthTracker,
    _read_watch_alerts_in_window,
    analyze_health_window,
    append_health_sample,
    collect_health_sample,
    evaluate_health_alerts,
    read_kernel_journal_issues,
    run_why,
)
from modules.utils import Severity
from modules.watch import run_watch


def _fake_proc(
    pid: int,
    name: str,
    cpu_values: list[float] | float = 0.0,
    mem_pct: float = 1.0,
    exe: str = "/usr/bin/app",
) -> MagicMock:
    proc = MagicMock()
    proc.pid = pid
    proc.name.return_value = name
    proc.memory_percent.return_value = mem_pct
    if isinstance(cpu_values, list):
        proc.cpu_percent.side_effect = cpu_values
    else:
        proc.cpu_percent.return_value = cpu_values
    proc.exe.return_value = exe
    proc.cmdline.side_effect = AssertionError("collect_health_sample must never read cmdline()")
    return proc


def test_collect_health_sample_cache_drops_dead_caps_2000_and_skips_first_cpu() -> None:
    """First cycle ignores per-proc CPU; dead PIDs dropped; cache capped at 2000; never reads cmdline."""
    p1 = _fake_proc(1, "firefox", cpu_values=[99.0, 42.0], mem_pct=35.0)
    p2 = _fake_proc(2, "python3", cpu_values=[88.0, 12.0], mem_pct=15.0)
    procs_by_pid = {1: p1, 2: p2}
    proc_cache: dict[int, psutil.Process] = {}

    with patch("modules.health.psutil.cpu_percent", return_value=25.0):
        with patch("modules.health.psutil.virtual_memory", return_value=SimpleNamespace(percent=50.0)):
            with patch("modules.health.psutil.swap_memory", return_value=SimpleNamespace(percent=10.0)):
                with patch("modules.health.psutil.pids", return_value=[1, 2]):
                    with patch("modules.health.psutil.Process", side_effect=lambda pid: procs_by_pid[pid]):
                        with patch("modules.health.os.getloadavg", return_value=(1.2, 0.9, 0.7)):
                            with patch(
                                "modules.health.psutil.sensors_temperatures",
                                return_value={"coretemp": [SimpleNamespace(current=61.0), SimpleNamespace(current=74.5)]},
                            ):
                                s1, readings1 = collect_health_sample(proc_cache, now=1000.0)

    assert s1["temp_celsius"] == 74.5
    assert s1["load_avg"] == [1.2, 0.9, 0.7]
    assert s1["top_cpu"] == []  # cycle 1 ignores unprimed per-process CPU values
    assert readings1 == []
    assert [x["name"] for x in s1["top_ram"]] == ["firefox", "python3"]
    assert set(proc_cache) == {1, 2}

    # Cycle 2: PID 2 died -> dropped from cache; PID 1 uses cached object; AttributeError on sensors -> None.
    with patch("modules.health.psutil.cpu_percent", return_value=45.0):
        with patch("modules.health.psutil.virtual_memory", return_value=SimpleNamespace(percent=55.0)):
            with patch("modules.health.psutil.swap_memory", return_value=SimpleNamespace(percent=10.0)):
                with patch("modules.health.psutil.pids", return_value=[1]):
                    with patch(
                        "modules.health.psutil.sensors_temperatures",
                        side_effect=AttributeError("sensors_temperatures unsupported"),
                    ):
                        s2, readings2 = collect_health_sample(proc_cache, now=1030.0)

    assert set(proc_cache) == {1}
    assert s2["temp_celsius"] is None
    assert s2["top_cpu"] == [{"name": "firefox", "percent": 42.0}]
    assert len(s2["top_cpu"]) <= 3 and len(s2["top_ram"]) <= 3
    assert all(set(item.keys()) == {"name", "percent"} for item in s2["top_cpu"] + s2["top_ram"])
    assert "cmdline" not in json.dumps(s2)
    assert readings2 == [(1, "firefox", 42.0)]

    # Windows skips os.getloadavg and cache never exceeds MAX_PROC_CACHE (2000).
    big_cache: dict[int, psutil.Process] = {
        pid: _fake_proc(pid, f"p{pid}", cpu_values=0.0, mem_pct=0.1)
        for pid in range(1, MAX_PROC_CACHE + 25)
    }
    with patch("modules.health.sys.platform", "win32"):
        with patch("modules.health.psutil.cpu_percent", return_value=5.0):
            with patch("modules.health.psutil.virtual_memory", return_value=SimpleNamespace(percent=20.0)):
                with patch("modules.health.psutil.swap_memory", return_value=SimpleNamespace(percent=0.0)):
                    with patch("modules.health.psutil.pids", return_value=list(big_cache.keys())):
                        with patch("modules.health.psutil.Process", side_effect=lambda pid: big_cache[pid]):
                            with patch("modules.health.psutil.sensors_temperatures", return_value={}):
                                limited_cache: dict[int, psutil.Process] = {}
                                s_win, _ = collect_health_sample(limited_cache, now=1060.0)
    assert s_win["load_avg"] is None
    assert len(limited_cache) == MAX_PROC_CACHE


def test_append_health_sample_rotates_above_3500_lines_to_3000(tmp_path: Path) -> None:
    """health.jsonl trims atomically to the newest 3000 lines when exceeding 3500 lines."""
    health_file = tmp_path / "health.jsonl"
    existing = [json.dumps({"timestamp": float(i), "cpu_percent": 1.0}) for i in range(HEALTH_ROTATE_THRESHOLD)]
    health_file.write_text("\n".join(existing) + "\n", encoding="utf-8")

    # Line 3501 triggers rotation down to newest 3000 entries.
    append_health_sample(health_file, {"timestamp": float(HEALTH_ROTATE_THRESHOLD), "cpu_percent": 2.0})
    kept_lines = health_file.read_text(encoding="utf-8").splitlines()
    assert len(kept_lines) == HEALTH_MAX_LINES
    assert json.loads(kept_lines[0])["timestamp"] == float(HEALTH_ROTATE_THRESHOLD + 1 - HEALTH_MAX_LINES)
    assert json.loads(kept_lines[-1])["timestamp"] == float(HEALTH_ROTATE_THRESHOLD)


def test_watch_resource_alerts_streaks_temp_and_miner_rule(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    """5-9, 18. Streaks (2 vs 3), 85/96/70 temp, 20-cycle miner, 3600s dedup, failed sample resilience."""
    # 0. Direct threshold checks: 2 samples >90 -> no alert; temp 70 -> nothing, 85 -> WARN, 96 -> DANGER.
    t_direct = HealthTracker()
    assert evaluate_health_alerts({"cpu_percent": 95.0, "ram_percent": 95.0, "swap_percent": 85.0, "temp_celsius": 70.0}, [], t_direct, {}) == []
    assert evaluate_health_alerts({"cpu_percent": 95.0, "ram_percent": 95.0, "swap_percent": 85.0, "temp_celsius": 70.0}, [], t_direct, {}) == []
    a85 = evaluate_health_alerts({"cpu_percent": 10.0, "ram_percent": 10.0, "swap_percent": 10.0, "temp_celsius": 85.0}, [], t_direct, {})
    assert len(a85) == 1 and a85[0].level == Severity.WARNING
    a96 = evaluate_health_alerts({"cpu_percent": 10.0, "ram_percent": 10.0, "swap_percent": 10.0, "temp_celsius": 96.0}, [], t_direct, {})
    assert len(a96) == 1 and a96[0].level == Severity.DANGER

    # 1. Watch loop: 4 cycles of high CPU/RAM/Swap emits on cycle 3, deduplicates on cycle 4 within 3600s.
    hot_proc = _fake_proc(50, "blender", cpu_values=[0.0, 91.5, 93.0, 94.0], mem_pct=65.0, exe="/usr/bin/blender")
    t_counter = iter([1000.0, 1030.0, 1060.0, 1090.0])
    with patch("modules.watch.time.sleep"):
        with patch("modules.watch.time.time", side_effect=lambda: next(t_counter)):
            with patch("modules.watch.load_blocklist", return_value=set()):
                with patch("modules.watch.scan_connections", return_value=([], MagicMock())):
                    with patch("modules.watch.scan_listening", return_value=([], MagicMock())):
                        with patch("modules.watch.scan_startup", return_value=([], MagicMock())):
                            with patch("modules.health.psutil.cpu_percent", return_value=95.0):
                                with patch("modules.health.psutil.virtual_memory", return_value=SimpleNamespace(percent=92.0)):
                                    with patch("modules.health.psutil.swap_memory", return_value=SimpleNamespace(percent=85.0)):
                                        with patch("modules.health.psutil.pids", return_value=[50]):
                                            with patch("modules.health.psutil.Process", return_value=hot_proc):
                                                with patch(
                                                    "modules.health.psutil.sensors_temperatures",
                                                    side_effect=[
                                                        {},  # cycle 1 baseline
                                                        {"acpitz": [SimpleNamespace(current=85.0)]},  # cycle 2 -> WARN
                                                        {"acpitz": [SimpleNamespace(current=96.0)]},  # cycle 3 -> DANGER
                                                        {"acpitz": [SimpleNamespace(current=96.0)]},  # cycle 4 -> deduped
                                                    ],
                                                ):
                                                    with patch("modules.watch.sys.platform", "linux"):
                                                        with patch("modules.watch.shutil.which", return_value="/usr/bin/notify-send"):
                                                            with patch("modules.watch.subprocess.run") as mock_notify:
                                                                rc = run_watch(interval=10, cycles=4, notify=True, guard_dir=tmp_path)

    assert rc == 0
    out = capsys.readouterr().out
    assert out.count("WARNING resource: High temperature: 85.0C") == 1
    assert out.count("DANGER resource: Critical temperature: 96.0C") == 1
    assert out.count("WARNING resource: High CPU: blender 93.0%") == 1
    assert "blender 94.0%" not in out  # cycle 4 suppressed by 3600s dedup
    assert out.count("WARNING resource: High RAM: 92.0%") == 1
    assert out.count("WARNING resource: High Swap: 85.0%") == 1
    assert mock_notify.call_count == 1  # only DANGER temperature notified once
    assert len((tmp_path / "health.jsonl").read_text(encoding="utf-8").splitlines()) == 4

    # 1b. Failing health sample on cycle 1 must not stop cycle 2 of watch loop.
    good_sample = (
        {"timestamp": 2030.0, "cpu_percent": 10.0, "ram_percent": 20.0, "swap_percent": 0.0, "load_avg": None, "temp_celsius": None, "top_cpu": [], "top_ram": []},
        [],
    )
    with patch("modules.watch.time.sleep"):
        with patch("modules.watch.load_blocklist", return_value=set()):
            with patch("modules.watch.scan_connections", return_value=([], MagicMock())):
                with patch("modules.watch.scan_listening", return_value=([], MagicMock())):
                    with patch("modules.watch.scan_startup", return_value=([], MagicMock())):
                        with patch(
                            "modules.watch.collect_health_sample",
                            side_effect=[RuntimeError("sensor read error"), good_sample],
                        ):
                            assert run_watch(interval=10, cycles=2, guard_dir=tmp_path / "fail_resilient") == 0
    fail_out = capsys.readouterr().out
    assert "resource health check failed" in fail_out
    assert "cycle 2: ok" in fail_out

    # 2. Direct streak test for rule d: 20 consecutive cycles > 80% CPU -> WARNING vs Temp DANGER.
    tracker = HealthTracker()
    normal_proc = _fake_proc(101, "compile", exe="/usr/bin/gcc")
    tmp_proc = _fake_proc(102, "xmrig", exe="/tmp/xmrig")
    dl_proc = _fake_proc(103, "miner", exe="/home/u/Downloads/miner")
    cache = {101: normal_proc, 102: tmp_proc, 103: dl_proc}

    alerts_19 = []
    for _ in range(19):
        alerts_19 = evaluate_health_alerts(
            {"cpu_percent": 50.0, "ram_percent": 40.0, "swap_percent": 5.0, "temp_celsius": None},
            [(101, "compile", 85.0), (102, "xmrig", 88.0), (103, "miner", 82.0)],
            tracker,
            cache,
        )
    assert alerts_19 == []

    alerts_20 = evaluate_health_alerts(
        {"cpu_percent": 50.0, "ram_percent": 40.0, "swap_percent": 5.0, "temp_celsius": None},
        [(101, "compile", 85.0), (102, "xmrig", 88.0), (103, "miner", 82.0)],
        tracker,
        cache,
    )
    by_msg = {a.dedup_key: a for a in alerts_20}
    assert by_msg["resource:proc-cpu:compile"].level == Severity.WARNING
    assert by_msg["resource:proc-cpu:xmrig"].level == Severity.DANGER
    assert by_msg["resource:proc-cpu:miner"].level == Severity.DANGER
    assert "crypto-miner or runaway program" in by_msg["resource:proc-cpu:xmrig"].message


def test_why_missing_data_live_window_journal_advice_and_json(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    """why handles missing log, old post-reboot window, watch.log alerts, journalctl, advice, --live, --json."""
    # Missing health.jsonl -> friendly prompt and exit 0.
    with patch("modules.health.resolve_user_home", return_value=tmp_path / "missing_home"):
        assert guard.main(["why"]) == 0
    assert "Run guard watch (or guard autostart enable) first" in capsys.readouterr().out

    # Create guard dir with 150 historical samples (5 days old, ending at newest sample not now):
    # sample 0 has a huge CPU=99.9% outside the default newest-120 window so we prove --last 120 slices correctly.
    guard_dir = tmp_path / ".guard"
    guard_dir.mkdir(parents=True)
    health_path = guard_dir / "health.jsonl"
    base_ts = time.time() - (5 * 86400)

    samples = []
    for i in range(150):
        idx_in_last_120 = i >= 30
        samples.append(
            {
                "timestamp": base_ts + (i * 30),
                "cpu_percent": 99.9 if i == 0 else (94.0 if i == 140 else 25.0),
                "ram_percent": 96.0 if i >= 135 else 45.0,
                "swap_percent": 82.0 if i == 142 else 10.0,
                "load_avg": [3.5, 2.0, 1.0],
                "temp_celsius": 89.5 if i == 138 else 65.0,
                "top_cpu": (
                    [{"name": "chrome", "percent": 60.0}, {"name": "mysterybin", "percent": 86.0}]
                    if idx_in_last_120
                    else [{"name": "ancientproc", "percent": 99.0}]
                ),
                "top_ram": [{"name": "chrome", "percent": 55.0}],
            }
        )
    health_path.write_text("\n".join(json.dumps(s) for s in samples) + "\n", encoding="utf-8")

    # Write watch.log with one alert inside the newest-120 window and one outside.
    alert_dt = datetime.fromtimestamp(base_ts + (140 * 30)).strftime("%H:%M:%S")
    watch_log = guard_dir / "watch.log"
    watch_log.write_text(
        "[00:00:01] WARNING resource: stale morning alert\n"
        f"[{alert_dt}] WARNING resource: Sustained high CPU: mysterybin 86.0%\n",
        encoding="utf-8",
    )

    long_oom = "kernel: Out of memory: Killed process 999 (chrome) total-vm:12000kB " + ("x" * 160)
    journal_res = SimpleNamespace(
        returncode=0,
        stdout=f"normal line\n{long_oom}\nkernel: cpu0: thermal throttling activated\n",
    )

    with patch("modules.health.sys.platform", "linux"):
        with patch("modules.health.subprocess.run", return_value=journal_res) as mock_jctl:
            with patch("modules.health.resolve_user_home", return_value=tmp_path):
                rc_table = guard.main(["why"])
                table_out = capsys.readouterr().out
                rc_json = guard.main(["why", "--json"])
                json_out = capsys.readouterr().out

    assert rc_table == 0 and rc_json == 0
    assert mock_jctl.call_args.args[0] == ["journalctl", "-k", "-b", "-1", "--no-pager", "-n", "300"]
    assert mock_jctl.call_args.kwargs["timeout"] == 10

    parsed = json.loads(json_out)
    assert parsed["samples"] == 120  # default newest 120 samples; excluded sample 0 (99.9%)
    assert parsed["peaks"]["cpu"]["value"] == 94.0
    assert parsed["peaks"]["ram"]["value"] == 96.0
    assert parsed["peaks"]["swap"]["value"] == 82.0
    assert parsed["peaks"]["temp"]["value"] == 89.5
    assert parsed["top_offenders"][0] == {"name": "chrome", "appearances": 240, "max_percent": 60.0}
    assert parsed["top_offenders"][1] == {"name": "mysterybin", "appearances": 120, "max_percent": 86.0}
    assert len(parsed["worst_moments"]) == 5
    assert any("mysterybin" in line for line in parsed["alerts"])
    assert not any("stale morning" in line for line in parsed["alerts"])
    assert len(parsed["kernel_journal"][0]) == 150
    assert "close tabs or restart the browser" in parsed["advice"]
    assert "check fans, dust, use a hard flat surface" in parsed["advice"]
    assert "inspect it with guard procs and guard explain" in parsed["advice"]
    assert "the system ran out of memory; run fewer programs or add RAM" in parsed["advice"]
    assert "Peak CPU:" in table_out and "5 Worst Moments" in table_out

    # PermissionError / FileNotFoundError / timeout in journalctl are skipped silently.
    with patch("modules.health.sys.platform", "linux"):
        with patch("modules.health.subprocess.run", side_effect=PermissionError("denied")):
            assert read_kernel_journal_issues() == []
        with patch("modules.health.subprocess.run", side_effect=FileNotFoundError("no journalctl")):
            assert read_kernel_journal_issues() == []
        with patch(
            "modules.health.subprocess.run",
            side_effect=subprocess.TimeoutExpired(cmd="journalctl", timeout=10),
        ):
            assert read_kernel_journal_issues() == []

    # --live works even with no health.jsonl present.
    live_proc = _fake_proc(12, "python3", cpu_values=[0.0, 22.0], mem_pct=18.0)
    with patch("modules.health.resolve_user_home", return_value=tmp_path / "empty_live_home"):
        with patch("modules.health.time.sleep"):
            with patch("modules.health.psutil.cpu_percent", return_value=22.0):
                with patch("modules.health.psutil.virtual_memory", return_value=SimpleNamespace(percent=40.0)):
                    with patch("modules.health.psutil.swap_memory", return_value=SimpleNamespace(percent=5.0)):
                        with patch("modules.health.psutil.pids", return_value=[12]):
                            with patch("modules.health.psutil.Process", return_value=live_proc):
                                with patch("modules.health.psutil.sensors_temperatures", return_value={}):
                                    rc_live = run_why(live=True, as_json=True, sample_interval=0.0)
    live_payload = json.loads(capsys.readouterr().out)
    assert rc_live == 0
    assert live_payload["mode"] == "live"
    assert live_payload["sample"]["top_cpu"][0]["name"] == "python3"


def test_why_filters_netlink_shows_throttle_cool_temp_low_samples_and_self_exclusion(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    """Kernel filter ignores thermal netlink, catches throttling; 43C note; <20 samples note; --live/watch self exclusion."""
    # 1. Journal filter: harmless thermal netlink skipped, real throttling caught.
    j_res = SimpleNamespace(
        returncode=0,
        stdout=(
            "kernel: thermal_sys: Consider using thermal netlink events interface\n"
            "kernel: CPU0: Package power limit normal\n"
            "kernel: mce: CPU2: Package temperature above threshold, cpu clock throttled\n"
        ),
    )
    with patch("modules.health.sys.platform", "linux"):
        with patch("modules.health.subprocess.run", return_value=j_res):
            hits = read_kernel_journal_issues()
    assert len(hits) == 1
    assert "cpu clock throttled" in hits[0]
    assert "thermal netlink" not in "\n".join(hits)

    # 2. Cool 43 C peak with >= 20 samples: no fan advice and prints "No sign of overheating (peak 43 C)".
    guard_dir = tmp_path / ".guard"
    guard_dir.mkdir(parents=True)
    health_path = guard_dir / "health.jsonl"
    base_ts = 1700000000.0
    cool_samples = [
        {
            "timestamp": base_ts + i * 30,
            "cpu_percent": 30.0,
            "ram_percent": 50.0,
            "swap_percent": 5.0,
            "load_avg": [0.5, 0.4, 0.3],
            "temp_celsius": 43.0 if i == 10 else 40.0,
            "top_cpu": [{"name": "firefox", "percent": 15.0}],
            "top_ram": [{"name": "firefox", "percent": 20.0}],
        }
        for i in range(25)
    ]
    health_path.write_text("\n".join(json.dumps(s) for s in cool_samples) + "\n", encoding="utf-8")

    with patch("modules.health.sys.platform", "linux"):
        with patch("modules.health.subprocess.run", return_value=SimpleNamespace(returncode=0, stdout="")):
            assert run_why(guard_dir=guard_dir) == 0
    cool_out = capsys.readouterr().out
    assert "No sign of overheating (peak 43 C)" in cool_out
    assert "check fans, dust, use a hard flat surface" not in cool_out

    # 3. Fewer than 20 samples (5 samples): prints low-sample notice and shows no advice.
    health_path.write_text("\n".join(json.dumps(s) for s in cool_samples[:5]) + "\n", encoding="utf-8")
    hot_cool_samples = []
    for i in range(5):
        item = dict(cool_samples[i])
        item["ram_percent"] = 96.0
        item["temp_celsius"] = 90.0
        hot_cool_samples.append(item)
    health_path.write_text("\n".join(json.dumps(s) for s in hot_cool_samples) + "\n", encoding="utf-8")

    with patch("modules.health.sys.platform", "linux"):
        with patch("modules.health.subprocess.run", return_value=SimpleNamespace(returncode=0, stdout="")):
            assert run_why(guard_dir=guard_dir) == 0
            low_table = capsys.readouterr().out
            assert run_why(as_json=True, guard_dir=guard_dir) == 0
            low_json = json.loads(capsys.readouterr().out)
    assert "Only 5 samples so far: keep guard watch running for a better picture" in low_table
    assert "Advice:" not in low_table
    assert low_json["advice"] == []

    # 4. --live sleeps 1s and excludes current guard PID and its parent PIDs.
    own_pid = 8001
    parent_pid = 8000
    other_pid = 8002
    guard_proc = _fake_proc(own_pid, "guard", cpu_values=[0.0, 99.0], mem_pct=90.0)
    shell_parent = _fake_proc(parent_pid, "bash", cpu_values=[0.0, 80.0], mem_pct=70.0)
    guard_proc.parent.return_value = shell_parent
    shell_parent.parent.return_value = None
    real_other = _fake_proc(other_pid, "worker", cpu_values=[0.0, 18.0], mem_pct=12.0)
    proc_map = {own_pid: guard_proc, parent_pid: shell_parent, other_pid: real_other}

    with patch("modules.health.os.getpid", return_value=own_pid):
        with patch("modules.health.time.sleep") as mock_sleep:
            with patch("modules.health.psutil.cpu_percent", side_effect=[0.0, 20.0]):
                with patch("modules.health.psutil.virtual_memory", return_value=SimpleNamespace(percent=30.0)):
                    with patch("modules.health.psutil.swap_memory", return_value=SimpleNamespace(percent=2.0)):
                        with patch("modules.health.psutil.pids", return_value=[own_pid, parent_pid, other_pid]):
                            with patch("modules.health.psutil.Process", side_effect=lambda pid: proc_map[pid]):
                                with patch("modules.health.psutil.sensors_temperatures", return_value={}):
                                    rc_live = guard.main(["why", "--live", "--json"])
    mock_sleep.assert_called_once_with(1.0)
    live_data = json.loads(capsys.readouterr().out)
    assert rc_live == 0
    assert [p["name"] for p in live_data["sample"]["top_cpu"]] == ["worker"]
    assert [p["name"] for p in live_data["sample"]["top_ram"]] == ["worker"]

    # 5. Watch excludes its own PID from offender lists in health.jsonl.
    watch_dir = tmp_path / "watch_self"
    watch_pid = 9001
    watch_proc = _fake_proc(watch_pid, "guard", cpu_values=[0.0, 95.0], mem_pct=88.0)
    other_watch_proc = _fake_proc(9002, "nginx", cpu_values=[0.0, 5.0], mem_pct=4.0)
    watch_map = {watch_pid: watch_proc, 9002: other_watch_proc}
    with patch("modules.watch.os.getpid", return_value=watch_pid):
        with patch("modules.watch.time.sleep"):
            with patch("modules.watch.load_blocklist", return_value=set()):
                with patch("modules.watch.scan_connections", return_value=([], MagicMock())):
                    with patch("modules.watch.scan_listening", return_value=([], MagicMock())):
                        with patch("modules.watch.scan_startup", return_value=([], MagicMock())):
                            with patch("modules.health.psutil.cpu_percent", return_value=10.0):
                                with patch("modules.health.psutil.virtual_memory", return_value=SimpleNamespace(percent=30.0)):
                                    with patch("modules.health.psutil.swap_memory", return_value=SimpleNamespace(percent=0.0)):
                                        with patch("modules.health.psutil.pids", return_value=[watch_pid, 9002]):
                                            with patch("modules.health.psutil.Process", side_effect=lambda pid: watch_map[pid]):
                                                with patch("modules.health.psutil.sensors_temperatures", return_value={}):
                                                    assert run_watch(interval=10, cycles=2, guard_dir=watch_dir) == 0
    recorded = [
        json.loads(line)
        for line in (watch_dir / "health.jsonl").read_text(encoding="utf-8").splitlines()
    ]
    assert all(
        "guard" not in [p["name"] for p in row["top_cpu"] + row["top_ram"]]
        for row in recorded
    )
    capsys.readouterr()

