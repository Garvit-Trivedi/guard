"""Unit tests for the procs module and CLI commands."""

from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import MagicMock, patch

import psutil
import pytest

import guard
from modules.procs import scan_processes
from modules.utils import Severity

REPO_ROOT = Path(__file__).resolve().parent.parent


def _mock_proc(
    pid: int = 1000,
    name: str = "app",
    exe: str | None = "/usr/bin/app",
    ram_mb: float = 50.0,
    cpu: float = 2.0,
    ppid: int = 1,
    username: str = "user",
    exe_side_effect: Exception | None = None,
    all_side_effect: Exception | None = None,
) -> MagicMock:
    """Create a mock psutil.Process for testing."""
    proc = MagicMock()
    proc.pid = pid

    if all_side_effect is not None:
        proc.name.side_effect = all_side_effect
        proc.exe.side_effect = all_side_effect
        proc.memory_info.side_effect = all_side_effect
        proc.cpu_percent.side_effect = all_side_effect
        proc.ppid.side_effect = all_side_effect
        proc.username.side_effect = all_side_effect
        return proc

    proc.name.return_value = name
    if exe_side_effect is not None:
        proc.exe.side_effect = exe_side_effect
    else:
        proc.exe.return_value = exe
    proc.memory_info.return_value = SimpleNamespace(rss=int(ram_mb * 1024 * 1024))
    proc.cpu_percent.return_value = cpu
    proc.ppid.return_value = ppid
    proc.username.return_value = username
    return proc


def test_windows_appdata_temp_exe_flagged_danger() -> None:
    """1. Process with exe path in AppData\\Local\\Temp is flagged DANGER."""
    proc = _mock_proc(pid=101, name="x.exe", exe=r"C:\Users\me\AppData\Local\Temp\x.exe")

    with patch("modules.procs.psutil.process_iter", return_value=[proc]):
        records, summary = scan_processes(top=10, cpu_sample_interval=0.0)

    assert len(records) == 1
    assert records[0].severity == Severity.DANGER
    assert records[0].reason == "Runs from temp folder"
    assert summary.dangers == 1


def test_linux_tmp_exe_flagged_danger() -> None:
    """2. Process with exe path '/tmp/run.sh' is flagged DANGER."""
    proc = _mock_proc(pid=102, name="run.sh", exe="/tmp/run.sh")

    with patch("modules.procs.psutil.process_iter", return_value=[proc]):
        records, summary = scan_processes(top=10, cpu_sample_interval=0.0)

    assert len(records) == 1
    assert records[0].severity == Severity.DANGER
    assert records[0].reason == "Runs from temp folder"
    assert summary.dangers == 1


def test_downloads_exe_flagged_warning() -> None:
    """Process running from a Downloads folder is flagged WARNING."""
    proc = _mock_proc(pid=111, name="installer", exe="/home/alice/Downloads/installer")

    with patch("modules.procs.psutil.process_iter", return_value=[proc]):
        records, summary = scan_processes(top=10, cpu_sample_interval=0.0)

    assert len(records) == 1
    assert records[0].severity == Severity.WARNING
    assert records[0].reason == "Runs from Downloads folder (is it installed properly?)"
    assert summary.warnings == 1
    assert summary.dangers == 0


def test_allowlisted_downloads_exe_not_flagged() -> None:
    """Allowlisted path prefix inside Downloads is not flagged by folder rules."""
    proc = _mock_proc(
        pid=112,
        name="antigravity-ide",
        exe="/home/garvit/Downloads/Antigravity-IDE/antigravity-ide",
    )

    with patch("modules.procs.psutil.process_iter", return_value=[proc]):
        records, summary = scan_processes(top=10, cpu_sample_interval=0.0)

    assert len(records) == 1
    assert records[0].severity == Severity.INFO
    assert records[0].reason == ""
    assert summary.warnings == 0
    assert summary.dangers == 0


def test_normal_exe_and_low_usage_not_flagged() -> None:
    """3. Process with exe path '/usr/bin/python3' and low usage is NOT flagged."""
    proc = _mock_proc(pid=103, name="python3", exe="/usr/bin/python3", ram_mb=40.0, cpu=1.5)

    with patch("modules.procs.psutil.process_iter", return_value=[proc]):
        records, summary = scan_processes(top=10, cpu_sample_interval=0.0)

    assert len(records) == 1
    assert records[0].severity == Severity.INFO
    assert records[0].reason == ""
    assert summary.warnings == 0
    assert summary.dangers == 0


def test_exe_none_flagged_warning() -> None:
    """4. Non-system process with exe = None is flagged WARNING."""
    proc = _mock_proc(pid=104, name="mystery", exe=None)

    with patch("modules.procs.psutil.process_iter", return_value=[proc]):
        records, summary = scan_processes(top=10, cpu_sample_interval=0.0)

    assert len(records) == 1
    assert records[0].severity == Severity.WARNING
    assert records[0].reason == "Cannot read program path"
    assert summary.warnings == 1


def test_high_ram_usage_flagged_warning() -> None:
    """5. Process using 2000 MB RAM is flagged WARNING for high usage."""
    proc = _mock_proc(pid=105, name="memhog", exe="/usr/bin/memhog", ram_mb=2000.0, cpu=5.0)

    with patch("modules.procs.psutil.process_iter", return_value=[proc]):
        records, summary = scan_processes(top=10, cpu_sample_interval=0.0)

    assert len(records) == 1
    assert records[0].severity == Severity.WARNING
    assert records[0].reason == "High resource usage"
    assert summary.warnings == 1


def test_high_cpu_usage_flagged_warning() -> None:
    """6. Process using 95 percent CPU is flagged WARNING for high usage."""
    proc = _mock_proc(pid=106, name="cpuhog", exe="/usr/bin/cpuhog", ram_mb=100.0, cpu=95.0)

    with patch("modules.procs.psutil.process_iter", return_value=[proc]):
        records, summary = scan_processes(top=10, cpu_sample_interval=0.0)

    assert len(records) == 1
    assert records[0].severity == Severity.WARNING
    assert records[0].reason == "High resource usage"
    assert summary.warnings == 1


def test_access_denied_does_not_crash() -> None:
    """7. Process raising psutil.AccessDenied does not crash the tool."""
    denied_all = _mock_proc(pid=107, all_side_effect=psutil.AccessDenied(pid=107))
    denied_exe = _mock_proc(
        pid=108,
        name="restricted",
        exe_side_effect=psutil.AccessDenied(pid=108),
        ram_mb=80.0,
    )

    with patch("modules.procs.psutil.process_iter", return_value=[denied_all, denied_exe]):
        records, summary = scan_processes(top=10, cpu_sample_interval=0.0)

    assert summary.total_processes == 2
    assert len(records) == 2
    assert all(r.severity == Severity.WARNING for r in records)


def test_no_such_process_is_skipped_silently() -> None:
    """8. Process raising psutil.NoSuchProcess is skipped silently."""
    gone_proc = _mock_proc(pid=109, all_side_effect=psutil.NoSuchProcess(pid=109))
    live_proc = _mock_proc(pid=110, name="alive", exe="/usr/bin/alive")

    with patch("modules.procs.psutil.process_iter", return_value=[gone_proc, live_proc]):
        records, summary = scan_processes(top=10, cpu_sample_interval=0.0)

    assert summary.total_processes == 1
    assert [r.pid for r in records] == [110]


def test_top_3_returns_exactly_3_rows(capsys: pytest.CaptureFixture[str]) -> None:
    """9. '--top 3' returns exactly 3 rows."""
    procs = [
        _mock_proc(pid=1, name="p1", ram_mb=100.0),
        _mock_proc(pid=2, name="p2", ram_mb=400.0),
        _mock_proc(pid=3, name="p3", ram_mb=300.0),
        _mock_proc(pid=4, name="p4", ram_mb=200.0),
        _mock_proc(pid=5, name="p5", ram_mb=500.0),
    ]

    with patch("modules.procs.psutil.process_iter", return_value=procs):
        with patch("modules.procs.time.sleep"):
            exit_code = guard.main(["procs", "--top", "3", "--json"])

    assert exit_code == 0
    data = json.loads(capsys.readouterr().out)
    assert len(data["processes"]) == 3
    assert [p["pid"] for p in data["processes"]] == [5, 2, 3]
    assert data["summary"]["total_processes"] == 5


def test_json_output_is_valid_json(capsys: pytest.CaptureFixture[str]) -> None:
    """10. '--json' output is valid JSON parseable by json.loads."""
    procs = [
        _mock_proc(pid=201, name="alpha", exe="/usr/bin/alpha", ram_mb=250.0, cpu=12.0),
        _mock_proc(pid=202, name="beta", exe="/tmp/beta", ram_mb=120.0, cpu=4.0),
    ]

    with patch("modules.procs.psutil.process_iter", return_value=procs):
        with patch("modules.procs.time.sleep"):
            exit_code = guard.main(["procs", "--json"])

    assert exit_code == 0
    parsed = json.loads(capsys.readouterr().out)
    assert isinstance(parsed, dict)
    assert "processes" in parsed and "summary" in parsed
    assert len(parsed["processes"]) == 2
    assert parsed["summary"] == {"total_processes": 2, "warnings": 0, "dangers": 1}


def test_guard_help_lists_subcommands_and_exits_zero() -> None:
    """11. Running 'python guard.py --help' exits 0 and lists all subcommands."""
    result = subprocess.run(
        [sys.executable, str(REPO_ROOT / "guard.py"), "--help"],
        cwd=REPO_ROOT,
        capture_output=True,
        text=True,
        check=False,
    )

    assert result.returncode == 0
    for cmd in ("procs", "net", "startup", "scan", "web", "code", "watch", "explain", "fix"):
        assert cmd in result.stdout
