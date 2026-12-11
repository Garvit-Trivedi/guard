"""Unit tests for guard doctor and --version (no real home folder touched)."""

from __future__ import annotations

import importlib
import importlib.metadata
import json
import os
import time
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

import pytest

import guard
from modules import doctor


def _write_good_guard_dir(guard_dir: Path, secret_key: str) -> None:
    guard_dir.mkdir(parents=True, exist_ok=True)
    cfg = guard_dir / "config.ini"
    cfg.write_text(f"[abusech]\nkey = {secret_key}\n", encoding="utf-8")
    os.chmod(cfg, 0o600)

    bl_dir = guard_dir / "blocklists"
    bl_dir.mkdir(parents=True, exist_ok=True)
    (bl_dir / "feodo.txt").write_text("# Feodo\n1.2.3.4\n5.6.7.8\n", encoding="utf-8")
    (bl_dir / "urlhaus.txt").write_text(
        "\n".join(f"127.0.0.1 evil{i}.example.com" for i in range(1, 13)) + "\n",
        encoding="utf-8",
    )

    reports_dir = guard_dir / "reports"
    reports_dir.mkdir(parents=True, exist_ok=True)
    (reports_dir / "scan-20261211-120000.json").write_text("{}", encoding="utf-8")


def test_doctor_all_ok_and_json_hides_key(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Healthy guard dir passes all checks (exit 0) and JSON never leaks abuse.ch key."""
    monkeypatch.delenv("GUARD_ABUSECH_KEY", raising=False)
    secret = "SECRETKEY123"
    guard_dir = tmp_path / ".guard"
    _write_good_guard_dir(guard_dir, secret)

    with patch("modules.doctor.shutil.which", return_value="/usr/local/bin/tool"):
        rc_table = doctor.run_doctor(as_json=False, guard_dir=guard_dir)
        table_out = capsys.readouterr().out
        rc_json = doctor.run_doctor(as_json=True, guard_dir=guard_dir)
        json_out = capsys.readouterr().out

    assert rc_table == 0
    assert rc_json == 0
    assert "0 WARN, 0 FAIL" in table_out
    assert secret not in table_out
    assert secret not in json_out

    parsed = json.loads(json_out)
    assert parsed["summary"] == {"ok": 11, "warn": 0, "fail": 0}
    assert len(parsed["checks"]) == 11
    feodo_row = next(c for c in parsed["checks"] if c["check"] == "Feodo blocklist")
    assert feodo_row["status"] == "OK" and "2 IPs" in feodo_row["message"]


def test_doctor_python_and_library_failures_exit_1(tmp_path: Path) -> None:
    """2-3. Python < 3.10 and missing libraries return FAIL and exit code 1."""
    guard_dir = tmp_path / ".guard"
    _write_good_guard_dir(guard_dir, "SECRETKEY123")

    with patch("modules.doctor.sys.version_info", (3, 9, 18, "final", 0)):
        status, _, msg, _ = doctor.check_python_version()
        with patch("modules.doctor.shutil.which", return_value="/usr/local/bin/tool"):
            rc_py = doctor.run_doctor(as_json=True, guard_dir=guard_dir)
    assert status == "FAIL"
    assert "3.9.18" in msg
    assert rc_py == 1

    real_import = importlib.import_module

    def _fake_import(name: str):
        if name == "rich":
            raise ImportError("No module named 'rich'")
        return real_import(name)

    with patch("modules.doctor.importlib.import_module", side_effect=_fake_import):
        status, _, _, fix = doctor.check_required_libraries()
    assert status == "FAIL"
    assert fix == "pip install -r requirements.txt"

    with patch("modules.doctor.run_doctor_checks", return_value=[("FAIL", "Python version", "old", "upgrade")]):
        assert doctor.run_doctor(as_json=True) == 1


def test_doctor_warns_on_permissions_missing_key_stale_feeds_and_reports(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Warnings trigger on open config.ini, missing key, stale/small feeds, old reports, and missing guard."""
    monkeypatch.delenv("GUARD_ABUSECH_KEY", raising=False)
    guard_dir = tmp_path / ".guard"
    guard_dir.mkdir()
    cfg = guard_dir / "config.ini"
    cfg.write_text("[abusech]\n", encoding="utf-8")
    os.chmod(cfg, 0o644)

    status_dir, _, _, fix_dir = doctor.check_guard_dir(guard_dir)
    assert status_dir == "WARN"
    assert fix_dir == "chmod 600 ~/.guard/config.ini"

    os.chmod(cfg, 0o600)
    status_dir_ok, _, _, _ = doctor.check_guard_dir(guard_dir)
    assert status_dir_ok == "OK"

    status_key, _, _, fix_key = doctor.check_abusech_key(guard_dir)
    assert status_key == "WARN"
    assert "set-key" in fix_key

    bl_dir = guard_dir / "blocklists"
    bl_dir.mkdir()
    feodo = bl_dir / "feodo.txt"
    feodo.write_text("1.1.1.1\n2.2.2.2\n", encoding="utf-8")
    now_ts = time.time()
    st_feodo_fresh, _, msg_feodo_fresh, _ = doctor.check_feodo_blocklist(guard_dir)
    assert st_feodo_fresh == "OK" and "2 IPs" in msg_feodo_fresh
    with patch("modules.doctor.time.time", return_value=now_ts + (4 * 86400)):
        st_feodo, _, msg_feodo, _ = doctor.check_feodo_blocklist(guard_dir)
    assert st_feodo == "WARN" and "2 IPs" in msg_feodo

    urlhaus = bl_dir / "urlhaus.txt"
    urlhaus.write_text(
        "\n".join(f"127.0.0.1 d{i}.example.com" for i in range(5)) + "\n",
        encoding="utf-8",
    )
    st_urlhaus_5, _, msg_urlhaus_5, _ = doctor.check_urlhaus_blocklist(guard_dir)
    assert st_urlhaus_5 == "WARN" and "5 domains" in msg_urlhaus_5

    urlhaus.write_text(
        "\n".join(f"127.0.0.1 d{i}.example.com" for i in range(500)) + "\n",
        encoding="utf-8",
    )
    st_urlhaus_500, _, msg_urlhaus_500, _ = doctor.check_urlhaus_blocklist(guard_dir)
    assert st_urlhaus_500 == "OK" and "500 domains" in msg_urlhaus_500

    reports_dir = guard_dir / "reports"
    reports_dir.mkdir()
    st_rep_none, _, _, fix_rep = doctor.check_last_scan_report(guard_dir)
    assert st_rep_none == "WARN" and "guard scan --save" in fix_rep

    old_rep = reports_dir / "scan-old.json"
    old_rep.write_text("{}", encoding="utf-8")
    old_10d = time.time() - (10 * 86400)
    os.utime(old_rep, (old_10d, old_10d))
    st_rep_old, _, msg_rep_old, _ = doctor.check_last_scan_report(guard_dir)
    assert st_rep_old == "WARN" and "10 days old" in msg_rep_old

    with patch("modules.doctor.shutil.which", return_value=None):
        st_opt, _, msg_opt, _ = doctor.check_optional_tools()
        st_guard, _, _, fix_guard = doctor.check_guard_on_path()
    assert st_opt == "OK" and "optional" in msg_opt.lower()
    assert st_guard == "WARN" and fix_guard == "pip install -e ."


def test_doctor_watch_disk_usage_exception_isolation_and_version(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Watch status (missing/stale/live), >100 MB disk warning, isolated exceptions, and --version."""
    guard_dir = tmp_path / ".guard"
    guard_dir.mkdir()

    st_missing, _, msg_missing, _ = doctor.check_watch_status(guard_dir)
    assert st_missing == "OK" and "not running" in msg_missing

    (guard_dir / "watch.pid").write_text("42424", encoding="utf-8")

    with patch("modules.doctor._is_live_python_process", return_value=True):
        st_run, _, msg_run, _ = doctor.check_watch_status(guard_dir)
    assert st_run == "OK" and "running" in msg_run and "42424" in msg_run

    with patch("modules.doctor._is_live_python_process", return_value=False):
        st_stop, _, msg_stop, _ = doctor.check_watch_status(guard_dir)
    assert st_stop == "OK" and "not running" in msg_stop

    # > 100 MB warning without deleting anything.
    big_report = guard_dir / "reports" / "big.json"
    big_report.parent.mkdir(parents=True, exist_ok=True)
    big_report.write_text("{}", encoding="utf-8")
    fake_stat = SimpleNamespace(st_size=120 * 1024 * 1024)
    real_stat = Path.stat

    def _mock_stat(self: Path, *args, **kwargs):
        if self == big_report:
            return fake_stat
        return real_stat(self, *args, **kwargs)

    with patch.object(Path, "stat", _mock_stat):
        st_disk, _, msg_disk, fix_disk = doctor.check_guard_disk_usage(guard_dir)
    assert st_disk == "WARN" and "delete" in fix_disk.lower()
    assert big_report.exists()

    # Check exception must not crash doctor and must mask secret key.
    secret = "KEY_INSIDE_EXCEPTION_123"
    monkeypatch.setenv("GUARD_ABUSECH_KEY", secret)
    with patch("modules.doctor.check_python_version", side_effect=RuntimeError(f"boom {secret}")):
        results = doctor.run_doctor_checks(guard_dir=guard_dir)
    assert len(results) == 11
    assert results[0][0] == "WARN"
    assert secret not in results[0][2]

    # --version reads package metadata or falls back to 'dev'.
    with patch("importlib.metadata.version", return_value="1.2.3"):
        assert guard.get_guard_version() == "1.2.3"
        with pytest.raises(SystemExit) as exc_info:
            guard.main(["--version"])
        assert exc_info.value.code == 0
        assert "1.2.3" in capsys.readouterr().out

    with patch(
        "importlib.metadata.version",
        side_effect=importlib.metadata.PackageNotFoundError,
    ):
        assert guard.get_guard_version() == "dev"

