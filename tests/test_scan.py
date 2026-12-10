"""Unit tests for findings, system checks, and unified guard scan."""

from __future__ import annotations

import json
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import MagicMock, patch

import psutil
import pytest

import guard
from modules import net, procs, startup, syscheck
from modules.findings import calculate_score, create_finding, make_finding_id
from modules.net import ConnectionRecord
from modules.procs import ProcessRecord
from modules.startup import StartupRecord
from modules.utils import Severity


def test_score_empty_danger_warning_info_and_floor() -> None:
    """1-3. Score starts at 100, deducts 15/DANGER and 5/WARNING, 0/INFO, min 0."""
    assert calculate_score([]) == (100, "Good")

    one_danger = [create_finding("system", Severity.DANGER, "d", "detail")]
    one_warning = [create_finding("system", Severity.WARNING, "w", "detail")]
    one_info = [create_finding("system", Severity.INFO, "i", "detail")]
    ten_dangers = [create_finding("system", Severity.DANGER, f"d{i}", "detail") for i in range(10)]

    assert calculate_score(one_danger)[0] == 85
    assert calculate_score(one_warning)[0] == 95
    assert calculate_score(one_info)[0] == 100
    assert calculate_score(ten_dangers)[0] == 0


def test_score_labels_good_fair_at_risk() -> None:
    """4. Score labels: 95 Good, 80 Fair, 50 At risk."""
    score_95, label_95 = calculate_score(
        [create_finding("system", Severity.WARNING, "w", "d")]
    )
    score_80, label_80 = calculate_score(
        [
            create_finding("system", Severity.DANGER, "d", "d"),
            create_finding("system", Severity.WARNING, "w", "d"),
        ]
    )
    # 100 - (3 * 15) - 5 = 50
    score_50, label_50 = calculate_score(
        [
            create_finding("system", Severity.DANGER, "d1", "d"),
            create_finding("system", Severity.DANGER, "d2", "d"),
            create_finding("system", Severity.DANGER, "d3", "d"),
            create_finding("system", Severity.WARNING, "w1", "d"),
        ]
    )

    assert (score_95, label_95) == (95, "Good")
    assert (score_80, label_80) == (80, "Fair")
    assert (score_50, label_50) == (50, "At risk")


def test_finding_ids_stable_and_distinct() -> None:
    """5-6. Same area+key yields identical ID; different keys yield different IDs."""
    id_a1 = make_finding_id("process", "python:High resource usage")
    id_a2 = make_finding_id("process", "python:High resource usage")
    id_b = make_finding_id("process", "dropper:Runs from temp folder")
    id_c = make_finding_id("network", "curl:1.2.3.4:443:Known malware server (blocklist)")

    assert id_a1 == id_a2
    assert id_a1.startswith("PRC-")
    assert id_c.startswith("NET-")
    assert len({id_a1, id_b, id_c}) == 3


def test_disk_thresholds_and_squashfs_skipped() -> None:
    """7. Disk 92% -> WARNING, 97% -> DANGER, 50% -> none, squashfs skipped."""
    parts = [
        SimpleNamespace(device="/dev/loop0", mountpoint="/snap/core/1", fstype="squashfs"),
        SimpleNamespace(device="/dev/sda1", mountpoint="/", fstype="ext4"),
        SimpleNamespace(device="/dev/sdb1", mountpoint="/warn", fstype="ext4"),
        SimpleNamespace(device="/dev/sdc1", mountpoint="/crit", fstype="ext4"),
    ]
    usages = {
        "/snap/core/1": SimpleNamespace(percent=100.0),
        "/": SimpleNamespace(percent=50.0),
        "/warn": SimpleNamespace(percent=92.0),
        "/crit": SimpleNamespace(percent=97.0),
    }

    with patch("modules.syscheck.psutil.disk_partitions", return_value=parts):
        with patch("modules.syscheck.psutil.disk_usage", side_effect=lambda m: usages[m]):
            findings = syscheck.check_disk_usage()

    assert len(findings) == 2
    assert findings[0].level == Severity.WARNING
    assert "/warn" in findings[0].title
    assert findings[1].level == Severity.DANGER
    assert "/crit" in findings[1].title


def test_ram_95_percent_warning() -> None:
    """8. RAM at 95 percent gives WARNING."""
    with patch("modules.syscheck.psutil.virtual_memory", return_value=SimpleNamespace(percent=95.0)):
        with patch("modules.syscheck.psutil.swap_memory", return_value=SimpleNamespace(total=0, percent=0.0)):
            findings = syscheck.check_memory_usage()

    assert len(findings) == 1
    assert findings[0].level == Severity.WARNING
    assert "95.0%" in findings[0].title


def test_firewall_ufw_status_and_file_not_found() -> None:
    """9-10. ufw inactive -> WARNING, active -> none, FileNotFoundError -> no crash."""
    inactive = SimpleNamespace(returncode=0, stdout="Status: inactive\n", stderr="")
    active = SimpleNamespace(returncode=0, stdout="Status: active\n", stderr="")

    with patch("modules.syscheck.sys.platform", "linux"):
        with patch(
            "modules.syscheck.subprocess.run",
            side_effect=[inactive, FileNotFoundError(), FileNotFoundError()],
        ):
            off_res = syscheck.check_firewall_linux()
        assert len(off_res) == 1
        assert off_res[0].level == Severity.WARNING

        with patch("modules.syscheck.subprocess.run", return_value=active):
            on_res = syscheck.check_firewall_linux()
        assert on_res == []

        with patch("modules.syscheck.subprocess.run", side_effect=FileNotFoundError()):
            missing_res = syscheck.check_firewall_linux()
        assert missing_res == []


def test_sshd_config_permit_root_login(tmp_path: Path) -> None:
    """11. PermitRootLogin yes -> WARNING; commented line does not."""
    sshd_bad = tmp_path / "sshd_bad"
    sshd_bad.write_text("PermitRootLogin yes\n", encoding="utf-8")
    res_bad = syscheck.check_ssh_config(sshd_bad)
    assert len(res_bad) == 1
    assert res_bad[0].level == Severity.WARNING

    sshd_commented = tmp_path / "sshd_ok"
    sshd_commented.write_text("#PermitRootLogin yes\nPermitRootLogin no\n", encoding="utf-8")
    assert syscheck.check_ssh_config(sshd_commented) == []


def test_passwd_second_uid_zero_danger(tmp_path: Path) -> None:
    """12. Fake /etc/passwd with a second UID 0 account gives DANGER."""
    passwd = tmp_path / "passwd"
    passwd.write_text(
        "root:x:0:0:root:/root:/bin/bash\n"
        "toor:x:0:0::/root:/bin/sh\n",
        encoding="utf-8",
    )
    findings = syscheck.check_uid_zero_users(passwd)
    assert len(findings) == 1
    assert findings[0].level == Severity.DANGER
    assert "toor" in findings[0].title


def test_pending_updates_25_warning_and_3_info() -> None:
    """13. 25 pending updates gives WARNING; 3 gives INFO."""
    lines_25 = "Listing...\n" + "\n".join(
        f"pkg{i}/noble 1.0 amd64 [upgradable from: 0.9]" for i in range(25)
    )
    lines_3 = "Listing...\n" + "\n".join(
        f"pkg{i}/noble 1.0 amd64 [upgradable from: 0.9]" for i in range(3)
    )

    with patch("modules.syscheck.sys.platform", "linux"):
        with patch(
            "modules.syscheck.subprocess.run",
            return_value=SimpleNamespace(returncode=0, stdout=lines_25, stderr=""),
        ):
            res_25 = syscheck.check_updates_linux()
        with patch(
            "modules.syscheck.subprocess.run",
            return_value=SimpleNamespace(returncode=0, stdout=lines_3, stderr=""),
        ):
            res_3 = syscheck.check_updates_linux()

    assert len(res_25) == 1 and res_25[0].level == Severity.WARNING
    assert len(res_3) == 1 and res_3[0].level == Severity.INFO


def test_scan_continues_when_one_module_crashes_and_area_system_only(
    capsys: pytest.CaptureFixture[str],
) -> None:
    """14-15. Crashing module yields warning and continues; --area system runs system only."""
    sys_finding = create_finding("system", Severity.WARNING, "25 updates", "d", "apt upgrade")

    with patch("modules.scan.procs.collect_findings", side_effect=RuntimeError("proc crash")):
        with patch("modules.scan.net.collect_findings", return_value=[]):
            with patch("modules.scan.startup.collect_findings", return_value=[]):
                with patch("modules.scan.syscheck.collect_findings", return_value=[sys_finding]):
                    code = guard.main(["scan", "--json"])

    captured = capsys.readouterr()
    assert code == 0
    assert "Warning: process check failed" in captured.err
    parsed = json.loads(captured.out)
    assert len(parsed["findings"]) == 1
    assert parsed["findings"][0]["title"] == "25 updates"

    with patch("modules.scan.procs.collect_findings") as mock_procs:
        with patch("modules.scan.net.collect_findings") as mock_net:
            with patch("modules.scan.startup.collect_findings") as mock_startup:
                with patch("modules.scan.syscheck.collect_findings", return_value=[sys_finding]) as mock_sys:
                    code_area = guard.main(["scan", "--area", "system", "--json"])

    assert code_area == 0
    mock_procs.assert_not_called()
    mock_net.assert_not_called()
    mock_startup.assert_not_called()
    mock_sys.assert_called_once()
    capsys.readouterr()


def test_scan_json_save_and_exit_codes(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    """16-18. --json parses, --save writes valid JSON to mocked folder, exit code 1 on DANGER else 0."""
    warn_only = [create_finding("system", Severity.WARNING, "Warn", "detail", "fix")]
    with_danger = [create_finding("system", Severity.DANGER, "Danger", "detail", "fix")]

    with patch("modules.scan.get_reports_dir", return_value=tmp_path):
        with patch("modules.scan.procs.collect_findings", return_value=[]):
            with patch("modules.scan.net.collect_findings", return_value=[]):
                with patch("modules.scan.startup.collect_findings", return_value=[]):
                    with patch("modules.scan.syscheck.collect_findings", return_value=warn_only):
                        code_ok = guard.main(["scan", "--json", "--save"])

    assert code_ok == 0
    parsed = json.loads(capsys.readouterr().out)
    assert parsed["score"] == 95

    saved = list(tmp_path.glob("scan-*.json"))
    assert len(saved) == 1
    saved_data = json.loads(saved[0].read_text(encoding="utf-8"))
    assert saved_data["findings"][0]["level"] == "WARNING"

    with patch("modules.scan.procs.collect_findings", return_value=[]):
        with patch("modules.scan.net.collect_findings", return_value=[]):
            with patch("modules.scan.startup.collect_findings", return_value=[]):
                with patch("modules.scan.syscheck.collect_findings", return_value=with_danger):
                    code_danger = guard.main(["scan", "--json"])

    assert code_danger == 1
    assert json.loads(capsys.readouterr().out)["summary"]["dangers"] == 1


def test_refactored_collect_findings_smoke() -> None:
    """Verify collect_findings() on procs, net, and startup returns WARNING/DANGER Findings."""
    proc_rows = [
        ProcessRecord(1, "bad", "/tmp/bad", 10.0, 1.0, False, Severity.DANGER, "Runs from temp folder")
    ]
    with patch("modules.procs._stream_processes", return_value=iter(proc_rows)):
        assert len(procs.collect_findings(cpu_sample_interval=0.0)) == 1

    conn_rows = [
        ConnectionRecord("nc", 2, "/usr/bin/nc", "1.2.3.4", 4444, "ESTABLISHED", False, 1, Severity.WARNING, "Suspicious port")
    ]
    with patch("modules.net.update_blocklist"):
        with patch("modules.net.load_blocklist", return_value=set()):
            with patch("modules.net.scan_connections", return_value=(conn_rows, MagicMock())):
                with patch("modules.net.scan_listening", return_value=([], MagicMock())):
                    assert len(net.collect_findings()) == 1

    st_rows = [
        StartupRecord("crontab", "evil", "/tmp/x.sh", "/tmp/x.sh", None, Severity.DANGER, "Starts from a temp folder")
    ]
    with patch("modules.startup.scan_startup", return_value=(st_rows, MagicMock())):
        assert len(startup.collect_findings()) == 1


def test_ids_stay_same_when_swap_percent_or_pid_changes() -> None:
    """IDs derive from area + key and stay identical when swap % or PID changes."""
    with patch("modules.syscheck.psutil.virtual_memory", return_value=SimpleNamespace(percent=40.0)):
        with patch("modules.syscheck.psutil.swap_memory", return_value=SimpleNamespace(total=1000, percent=55.0)):
            swap_55 = syscheck.check_memory_usage()
        with patch("modules.syscheck.psutil.swap_memory", return_value=SimpleNamespace(total=1000, percent=88.0)):
            swap_88 = syscheck.check_memory_usage()

    assert len(swap_55) == 1 and len(swap_88) == 1
    assert swap_55[0].key == "swap-high"
    assert swap_55[0].id == swap_88[0].id

    p1 = [ProcessRecord(101, "evil", "/tmp/evil", 10.0, 1.0, False, Severity.DANGER, "Runs from temp folder")]
    p2 = [ProcessRecord(9999, "evil", "/tmp/evil", 10.0, 1.0, False, Severity.DANGER, "Runs from temp folder")]
    with patch("modules.procs._stream_processes", return_value=iter(p1)):
        f1 = procs.collect_findings(cpu_sample_interval=0.0)
    with patch("modules.procs._stream_processes", return_value=iter(p2)):
        f2 = procs.collect_findings(cpu_sample_interval=0.0)

    assert f1[0].id == f2[0].id
    assert f1[0].key == "evil:Runs from temp folder"


def test_eight_postgres_findings_group_into_one(capsys: pytest.CaptureFixture[str]) -> None:
    """8 findings with same area and key group into 1 with '(x8)' in title."""
    pg_findings = [
        create_finding(
            area="process",
            level=Severity.WARNING,
            title="postgres: High resource usage",
            detail=f"pid={100 + i}",
            key="postgres:High resource usage",
        )
        for i in range(8)
    ]

    with patch("modules.scan.procs.collect_findings", return_value=pg_findings):
        with patch("modules.scan.net.collect_findings", return_value=[]):
            with patch("modules.scan.startup.collect_findings", return_value=[]):
                with patch("modules.scan.syscheck.collect_findings", return_value=[]):
                    code = guard.main(["scan", "--json"])

    assert code == 0
    data = json.loads(capsys.readouterr().out)
    assert len(data["findings"]) == 1
    assert data["findings"][0]["title"] == "postgres: High resource usage (x8)"
    assert data["score"] == 95


def test_score_warning_cap_and_duplicate_dedup() -> None:
    """Identical findings count once; distinct WARNING deductions cap at 50."""
    # 15 distinct warnings: 15 * 5 = 75 -> capped at 50 -> score 50.
    fifteen_warnings = [
        create_finding("system", Severity.WARNING, f"Warn {i}", "d", key=f"warn-{i}")
        for i in range(15)
    ]
    score, label = calculate_score(fifteen_warnings)
    assert score == 50
    assert label == "At risk"

    # 8 duplicate warnings count once (-5) -> score 95.
    duplicate_warnings = [
        create_finding("process", Severity.WARNING, "dup", f"pid={i}", key="dup-key")
        for i in range(8)
    ]
    assert calculate_score(duplicate_warnings) == (95, "Good")


def test_access_denied_other_user_produces_info_not_warning() -> None:
    """AccessDenied process owned by another user yields one INFO, not WARNING."""
    other_1 = ProcessRecord(
        pid=200,
        name="postgres",
        exe="",
        ram_mb=10.0,
        cpu_percent=0.0,
        is_system=False,
        severity=Severity.WARNING,
        reason="Cannot read program path",
        username="postgres",
        exe_access_denied=True,
    )
    other_2 = ProcessRecord(
        pid=201,
        name="redis-server",
        exe="",
        ram_mb=10.0,
        cpu_percent=0.0,
        is_system=False,
        severity=Severity.WARNING,
        reason="Cannot read program path",
        username="redis",
        exe_access_denied=True,
    )
    own_denied = ProcessRecord(
        pid=202,
        name="mytool",
        exe="",
        ram_mb=10.0,
        cpu_percent=0.0,
        is_system=False,
        severity=Severity.WARNING,
        reason="Cannot read program path",
        username="current_tester",
        exe_access_denied=True,
    )

    with patch("modules.utils.shutil.which", return_value=None):
        with patch("modules.procs._current_username", return_value="current_tester"):
            with patch("modules.procs._is_root_user", return_value=False):
                with patch(
                    "modules.procs._stream_processes",
                    return_value=iter([other_1, other_2, own_denied]),
                ):
                    findings = procs.collect_findings(cpu_sample_interval=0.0)

    warnings = [f for f in findings if f.level == Severity.WARNING]
    infos = [f for f in findings if f.level == Severity.INFO]
    assert len(warnings) == 1
    assert "mytool" in warnings[0].title
    assert len(infos) == 1
    assert infos[0].title == (
        "2 processes owned by other users could not be inspected (run with sudo for a full check)"
    )
    assert infos[0].fix == "sudo $(which python) guard.py scan"


def test_fix_text_and_sudo_user_reports_dir(tmp_path: Path) -> None:
    """Firewall root fix adapts to installed guard binary and SUDO_USER controls reports dir."""
    root_err = SimpleNamespace(returncode=1, stdout="", stderr="ERROR: You need to be root")
    with patch("modules.utils.shutil.which", return_value=None):
        with patch("modules.syscheck.sys.platform", "linux"):
            with patch("modules.syscheck._run_readonly_cmd", side_effect=[root_err, None, None]):
                fw_findings = syscheck.check_firewall_linux()
    assert fw_findings[0].fix == "sudo $(which python) guard.py scan"

    with patch("modules.utils.shutil.which", return_value="/usr/local/bin/guard"):
        with patch("modules.syscheck.sys.platform", "linux"):
            with patch("modules.syscheck._run_readonly_cmd", side_effect=[root_err, None, None]):
                fw_installed = syscheck.check_firewall_linux()
        with patch("modules.procs._current_username", return_value="current_tester"):
            with patch("modules.procs._is_root_user", return_value=False):
                with patch(
                    "modules.procs.psutil.process_iter",
                    return_value=[_mock_psutil_proc(90, "rootproc", "root", ["/usr/sbin/rootproc"])],
                ):
                    proc_installed = [
                        f for f in procs.collect_findings(cpu_sample_interval=0.0) if f.level == Severity.INFO
                    ]
    assert fw_installed[0].fix == "sudo $(which guard) scan --area system"
    assert proc_installed[0].fix == "sudo $(which guard) scan --area process"

    fake_pw = SimpleNamespace(pw_dir=str(tmp_path))
    with patch.dict("os.environ", {"SUDO_USER": "realuser"}):
        with patch("pwd.getpwnam", return_value=fake_pw):
            reports_dir = guard_reports_dir()
    assert reports_dir == tmp_path / ".guard" / "reports"
    assert reports_dir.is_dir()


def guard_reports_dir() -> Path:
    from modules.scan import get_reports_dir

    return get_reports_dir()


def _mock_psutil_proc(
    pid: int,
    name: str,
    username: str,
    cmdline: list[str],
    exe_error: bool = True,
) -> MagicMock:
    proc = MagicMock()
    proc.pid = pid
    proc.name.return_value = name
    proc.username.return_value = username
    proc.ppid.return_value = 1
    proc.memory_info.return_value = SimpleNamespace(rss=10 * 1024 * 1024)
    proc.cpu_percent.return_value = 0.0
    proc.cmdline.return_value = cmdline
    if exe_error:
        proc.exe.side_effect = psutil.AccessDenied(pid=pid)
    else:
        proc.exe.return_value = f"/usr/bin/{name}"
    return proc


def test_known_helper_with_unreadable_exe_counted_as_info_not_warning() -> None:
    """Known helper (e.g. fusermount3, (sd-pam)) with unreadable exe produces INFO, not WARNING."""
    helper_1 = _mock_psutil_proc(301, "fusermount3", "current_tester", ["fusermount3", "/mnt"])
    helper_2 = _mock_psutil_proc(302, "(sd-pam)", "current_tester", ["(sd-pam)"])

    with patch("modules.procs._current_username", return_value="current_tester"):
        with patch("modules.procs.psutil.process_iter", return_value=[helper_1, helper_2]):
            findings = procs.collect_findings(cpu_sample_interval=0.0)

    assert [f for f in findings if f.level == Severity.WARNING] == []
    infos = [f for f in findings if f.level == Severity.INFO]
    assert len(infos) == 1
    assert infos[0].title.startswith("2 processes")


def test_empty_cmdline_with_unreadable_exe_counted_as_info_not_warning() -> None:
    """Process with unreadable exe and empty cmdline produces INFO, not WARNING."""
    empty_cmd_proc = _mock_psutil_proc(303, "anon_worker", "current_tester", cmdline=[])
    real_unknown_proc = _mock_psutil_proc(
        304,
        "suspicious_bin",
        "current_tester",
        cmdline=["/hidden/suspicious_bin", "--flag"],
    )

    with patch("modules.procs._current_username", return_value="current_tester"):
        with patch(
            "modules.procs.psutil.process_iter",
            return_value=[empty_cmd_proc, real_unknown_proc],
        ):
            findings = procs.collect_findings(cpu_sample_interval=0.0)

    warnings = [f for f in findings if f.level == Severity.WARNING]
    infos = [f for f in findings if f.level == Severity.INFO]
    assert len(warnings) == 1
    assert "suspicious_bin" in warnings[0].title
    assert len(infos) == 1
    assert infos[0].title.startswith("1 processes")
