"""Unit tests for the foreground guard watch module."""

from __future__ import annotations

import os
import subprocess
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import MagicMock, patch

import psutil
import pytest

import guard
from modules.startup import StartupRecord
from modules.utils import Severity
from modules.watch import (
    MAX_DEDUP_ENTRIES,
    MAX_LOG_BYTES,
    MAX_SEEN_ENTRIES,
    BoundedSeenSet,
    _append_watch_log,
    _emit_alert,
    _record_dedup,
    get_guard_dir,
    run_watch,
)


def _net_conn(
    pid: int = 100,
    status: str = psutil.CONN_ESTABLISHED,
    laddr: tuple[str, int] = ("192.168.1.50", 54321),
    raddr: tuple[str, int] | None = ("93.184.216.34", 443),
) -> SimpleNamespace:
    return SimpleNamespace(
        pid=pid,
        status=status,
        laddr=SimpleNamespace(ip=laddr[0], port=laddr[1]),
        raddr=SimpleNamespace(ip=raddr[0], port=raddr[1]) if raddr is not None else (),
    )


def _mock_proc(name: str = "curl", exe: str = "/usr/bin/curl") -> MagicMock:
    proc = MagicMock()
    proc.name.return_value = name
    proc.exe.return_value = exe
    return proc


def test_baseline_danger_silent_and_connection_rules_across_cycles(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    """1-5. Baseline DANGER silent; new blocklist IP -> DANGER once; normal 443 -> none; port 4444 -> WARNING."""
    baseline_danger = _net_conn(pid=1, raddr=("185.220.101.1", 80))
    new_blocklist = _net_conn(pid=2, raddr=("185.220.101.2", 80))
    new_normal = _net_conn(pid=3, raddr=("93.184.216.34", 443))
    new_port_4444 = _net_conn(pid=4, raddr=("93.184.216.35", 4444))

    net_cycles = [
        [baseline_danger],  # cycle 1 scan_connections
        [baseline_danger],  # cycle 1 scan_listening
        [baseline_danger, new_blocklist, new_normal, new_port_4444],  # cycle 2 scan_connections
        [baseline_danger, new_blocklist, new_normal, new_port_4444],  # cycle 2 scan_listening
        [baseline_danger, new_blocklist, new_normal, new_port_4444],  # cycle 3 scan_connections
        [baseline_danger, new_blocklist, new_normal, new_port_4444],  # cycle 3 scan_listening
    ]

    with patch("modules.watch.time.sleep"):
        with patch("modules.watch.load_blocklist", return_value={"185.220.101.1", "185.220.101.2"}):
            with patch("modules.net.psutil.net_connections", side_effect=net_cycles):
                with patch("modules.net.psutil.Process", return_value=_mock_proc()):
                    with patch("modules.watch.scan_startup", return_value=([], MagicMock())):
                        code = run_watch(interval=10, cycles=3, guard_dir=tmp_path)

    assert code == 0
    out = capsys.readouterr().out
    assert "cycle 1: baseline built" in out
    assert "185.220.101.1" not in out  # cycle 1 baseline DANGER raised zero alerts
    assert out.count("DANGER network: curl -> 185.220.101.2:80") == 1  # alerted in cycle 2, not repeated in 3
    assert "93.184.216.34:443" not in out  # normal port 443 raises no alert
    assert out.count("WARNING network: curl -> 93.184.216.35:4444") == 1  # port 4444 -> WARNING
    assert "cycle 3: ok" in out


def test_listeners_exposed_warning_vs_localhost_none(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    """6. New listener on 0.0.0.0:8000 raises WARNING; 127.0.0.1:8000 raises none."""
    exposed = _net_conn(pid=10, status=psutil.CONN_LISTEN, laddr=("0.0.0.0", 8000), raddr=None)
    localhost = _net_conn(pid=11, status=psutil.CONN_LISTEN, laddr=("127.0.0.1", 8000), raddr=None)

    with patch("modules.watch.time.sleep"):
        with patch("modules.watch.load_blocklist", return_value=set()):
            with patch(
                "modules.net.psutil.net_connections",
                side_effect=[[], [], [exposed, localhost], [exposed, localhost]],
            ):
                with patch("modules.net.psutil.Process", return_value=_mock_proc("srv")):
                    with patch("modules.watch.scan_startup", return_value=([], MagicMock())):
                        code = run_watch(once=True, guard_dir=tmp_path)

    assert code == 0
    out = capsys.readouterr().out
    assert "WARNING network: srv listening on 0.0.0.0:8000" in out
    assert "127.0.0.1:8000" not in out


def test_startup_tmp_item_raises_danger_on_10th_cycle(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    """7. A new startup item running from /tmp raises DANGER."""
    bad_startup = StartupRecord(
        source="crontab",
        name="evil",
        command="/tmp/evil.sh",
        resolved_path="/tmp/evil.sh",
        modified_at=None,
        severity=Severity.DANGER,
        reason="Starts from a temp folder",
    )

    with patch("modules.watch.time.sleep"):
        with patch("modules.watch.load_blocklist", return_value=set()):
            with patch("modules.watch.scan_connections", return_value=([], MagicMock())):
                with patch("modules.watch.scan_listening", return_value=([], MagicMock())):
                    with patch(
                        "modules.watch.scan_startup",
                        side_effect=[([], MagicMock()), ([bad_startup], MagicMock())],
                    ) as mock_st:
                        code = run_watch(interval=10, cycles=10, guard_dir=tmp_path)

    assert code == 0
    assert mock_st.call_count == 2  # cycle 1 baseline and cycle 10
    assert "DANGER startup: crontab: evil" in capsys.readouterr().out


def test_alert_dedup_3600s_clock_and_seen_cap_5000(tmp_path: Path) -> None:
    """8, 14. Same alert key suppressed for 3600s and shown again after; seen sets cap at 5000."""
    dedup: dict[str, float] = {}
    log_path = tmp_path / "watch.log"

    # Clock at t=1000 -> shown; t=2500 (<3600s) -> suppressed; t=4601 (>3600s) -> shown again.
    assert _emit_alert(Severity.WARNING, "network", "msg", "network:k1", dedup, log_path, False, 1000.0) is True
    assert _emit_alert(Severity.WARNING, "network", "msg", "network:k1", dedup, log_path, False, 2500.0) is False
    assert _emit_alert(Severity.WARNING, "network", "msg", "network:k1", dedup, log_path, False, 4601.0) is True
    assert len(log_path.read_text(encoding="utf-8").splitlines()) == 2

    # Seen sets never grow above 5000 entries.
    seen = BoundedSeenSet(MAX_SEEN_ENTRIES)
    for i in range(MAX_SEEN_ENTRIES + 50):
        seen.add(("proc", "1.2.3.4", i))
    assert len(seen) == MAX_SEEN_ENTRIES
    assert ("proc", "1.2.3.4", 0) not in seen
    assert ("proc", "1.2.3.4", MAX_SEEN_ENTRIES + 49) in seen

    for i in range(MAX_DEDUP_ENTRIES + 20):
        _record_dedup(dedup, f"k-{i}", 5000.0 + i)
    assert len(dedup) == MAX_DEDUP_ENTRIES


def test_interval_3_raised_to_10_and_cycles_3(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    """9, 15. --interval 3 is raised to 10; --cycles 3 runs exactly 3 cycles and exits 0."""
    with patch("modules.watch.get_guard_dir", return_value=tmp_path):
        with patch("modules.watch.time.sleep") as mock_sleep:
            with patch("modules.watch.load_blocklist", return_value=set()):
                with patch("modules.watch.scan_connections", return_value=([], MagicMock())):
                    with patch("modules.watch.scan_listening", return_value=([], MagicMock())):
                        with patch("modules.watch.scan_startup", return_value=([], MagicMock())):
                            code = guard.main(["watch", "--interval", "3", "--cycles", "3"])

    assert code == 0
    assert mock_sleep.call_count == 2  # sleeps after cycles 1 and 2, exits after cycle 3
    mock_sleep.assert_called_with(10)
    out = capsys.readouterr().out
    assert "Watch stopped | Cycles: 3 |" in out


def test_notify_danger_only_and_file_not_found_safe(tmp_path: Path) -> None:
    """10. --notify calls notify-send only for DANGER; FileNotFoundError does not crash."""
    warn_conn = _net_conn(pid=1, raddr=("93.184.216.34", 4444))
    danger_conn = _net_conn(pid=2, raddr=("185.220.101.9", 443))

    with patch("modules.watch.sys.platform", "linux"):
        with patch("modules.watch.shutil.which", return_value="/usr/bin/notify-send"):
            with patch("modules.watch.subprocess.run") as mock_sub:
                with patch("modules.watch.time.sleep"):
                    with patch("modules.watch.load_blocklist", return_value={"185.220.101.9"}):
                        with patch(
                            "modules.net.psutil.net_connections",
                            side_effect=[[], [], [warn_conn, danger_conn], [warn_conn, danger_conn]],
                        ):
                            with patch("modules.net.psutil.Process", return_value=_mock_proc()):
                                with patch("modules.watch.scan_startup", return_value=([], MagicMock())):
                                    assert run_watch(once=True, notify=True, guard_dir=tmp_path) == 0

    assert mock_sub.call_count == 1
    assert mock_sub.call_args.args[0][0] == "notify-send"
    assert mock_sub.call_args.kwargs["timeout"] == 3

    # FileNotFoundError from notify-send does not crash the loop.
    with patch("modules.watch.sys.platform", "linux"):
        with patch("modules.watch.shutil.which", return_value="/usr/bin/notify-send"):
            with patch("modules.watch.subprocess.run", side_effect=FileNotFoundError("gone")):
                with patch("modules.watch.time.sleep"):
                    with patch("modules.watch.load_blocklist", return_value={"185.220.101.9"}):
                        with patch(
                            "modules.net.psutil.net_connections",
                            side_effect=[[], [], [danger_conn], [danger_conn]],
                        ):
                            with patch("modules.net.psutil.Process", return_value=_mock_proc()):
                                with patch("modules.watch.scan_startup", return_value=([], MagicMock())):
                                    assert run_watch(once=True, notify=True, guard_dir=tmp_path) == 0


def test_watch_log_append_and_rotation_at_1mb(tmp_path: Path) -> None:
    """11. Alerts append to watch.log and rotate to watch.log.1 after 1 MB."""
    log_path = tmp_path / "watch.log"
    _append_watch_log(log_path, "[10:00:00] WARNING network: first")
    assert "first" in log_path.read_text(encoding="utf-8")

    log_path.write_bytes(b"A" * MAX_LOG_BYTES)
    _append_watch_log(log_path, "[10:01:00] DANGER network: second")
    rotated = tmp_path / "watch.log.1"
    assert rotated.exists() and rotated.stat().st_size == MAX_LOG_BYTES
    assert log_path.read_text(encoding="utf-8").strip() == "[10:01:00] DANGER network: second"


def test_exception_in_check_continues_and_keyboard_interrupt_cleans_pidfile(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    """12, 16. Exception in a check continues to next cycle; KeyboardInterrupt exits 0 and removes pidfile."""
    with patch("modules.watch.time.sleep"):
        with patch("modules.watch.load_blocklist", return_value=set()):
            with patch(
                "modules.watch.scan_connections",
                side_effect=[RuntimeError("transient"), ([], MagicMock())],
            ) as mock_conns:
                with patch("modules.watch.scan_listening", return_value=([], MagicMock())):
                    with patch("modules.watch.scan_startup", return_value=([], MagicMock())):
                        code = run_watch(cycles=2, guard_dir=tmp_path)

    assert code == 0
    assert mock_conns.call_count == 2
    assert "Warning: network connections check failed" in capsys.readouterr().out

    # KeyboardInterrupt exits 0 and removes pidfile.
    with patch("modules.watch.time.sleep", side_effect=KeyboardInterrupt):
        with patch("modules.watch.load_blocklist", return_value=set()):
            with patch("modules.watch.scan_connections", return_value=([], MagicMock())):
                with patch("modules.watch.scan_listening", return_value=([], MagicMock())):
                    with patch("modules.watch.scan_startup", return_value=([], MagicMock())):
                        kb_code = run_watch(guard_dir=tmp_path)

    assert kb_code == 0
    assert not (tmp_path / "watch.pid").exists()
    assert "Watch stopped | Cycles: 1" in capsys.readouterr().out


def test_pidfile_live_exits_2_and_stale_pid_replaced(tmp_path: Path) -> None:
    """13. Live python pidfile -> exit 2; stale pid -> replaced and cleaned up."""
    pidfile = tmp_path / "watch.pid"
    pidfile.write_text("88888", encoding="utf-8")

    live_proc = MagicMock()
    live_proc.is_running.return_value = True
    live_proc.name.return_value = "python3"
    with patch("modules.watch.psutil.Process", return_value=live_proc):
        assert run_watch(once=True, guard_dir=tmp_path) == 2
    assert pidfile.read_text(encoding="utf-8") == "88888"

    # Stale pid -> replaced with current pid during run, then removed on exit.
    observed_pid_during_run: list[str] = []

    def capture_pid(*args, **kwargs):
        observed_pid_during_run.append(pidfile.read_text(encoding="utf-8"))
        return [], MagicMock()

    with patch("modules.watch.psutil.Process", side_effect=psutil.NoSuchProcess(pid=88888)):
        with patch("modules.watch.time.sleep"):
            with patch("modules.watch.load_blocklist", return_value=set()):
                with patch("modules.watch.scan_connections", side_effect=capture_pid):
                    with patch("modules.watch.scan_listening", return_value=([], MagicMock())):
                        with patch("modules.watch.scan_startup", return_value=([], MagicMock())):
                            assert run_watch(once=True, guard_dir=tmp_path) == 0

    assert observed_pid_during_run == [str(os.getpid()), str(os.getpid())]
    assert not pidfile.exists()
