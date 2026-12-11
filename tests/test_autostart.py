"""Unit tests for guard autostart systemd user management (no real systemctl/home writes)."""

from __future__ import annotations

import subprocess
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

import pytest

import guard
from modules import autostart


def test_autostart_non_linux_or_missing_systemctl_is_advice_only(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    """Windows, macOS, and Linux without systemctl make zero changes and exit 0."""
    for platform_name in ("win32", "darwin"):
        with patch("modules.autostart.sys.platform", platform_name):
            with patch("modules.autostart.subprocess.run") as mock_run:
                rc = autostart.run_autostart("enable", yes=True, home=tmp_path)
        assert rc == 0
        mock_run.assert_not_called()
        assert "systemd" in capsys.readouterr().out.lower()

    with patch("modules.autostart.sys.platform", "linux"):
        with patch("modules.autostart.shutil.which", return_value=None):
            with patch("modules.autostart.subprocess.run") as mock_run:
                rc_no_sc = autostart.run_autostart("enable", yes=True, home=tmp_path)
    assert rc_no_sc == 0
    mock_run.assert_not_called()
    assert not (tmp_path / ".config").exists()


def test_autostart_enable_refuses_without_guard_on_path(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    """enable refuses cleanly if 'guard' binary is not found on PATH."""
    def _which(name: str) -> str | None:
        return "/usr/bin/systemctl" if name == "systemctl" else None

    with patch("modules.autostart.sys.platform", "linux"):
        with patch("modules.autostart.shutil.which", side_effect=_which):
            with patch("modules.autostart.subprocess.run") as mock_run:
                rc = autostart.run_autostart("enable", yes=True, home=tmp_path)

    assert rc == 2
    mock_run.assert_not_called()
    assert "pip install -e . first" in capsys.readouterr().out


def test_autostart_enable_confirmation_unit_contents_and_live_watch_warning(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    """enable prints unit, warns on live watch.pid, respects N vs --yes, runs systemctl without sudo."""
    guard_dir = tmp_path / ".guard"
    guard_dir.mkdir(parents=True)
    (guard_dir / "watch.pid").write_text("5150", encoding="utf-8")

    def _which(name: str) -> str | None:
        if name == "systemctl":
            return "/usr/bin/systemctl"
        if name == "guard":
            return "/home/user/venv/bin/guard"
        return None

    # Saying 'n' makes zero writes or systemctl calls.
    with patch("modules.autostart.sys.platform", "linux"):
        with patch("modules.autostart.shutil.which", side_effect=_which):
            with patch("modules.autostart._is_live_python_process", return_value=True):
                with patch("builtins.input", return_value="n"):
                    with patch("modules.autostart.subprocess.run") as mock_run:
                        rc_cancel = autostart.run_autostart("enable", yes=False, home=tmp_path)

    cancel_out = capsys.readouterr().out
    unit_file = tmp_path / ".config" / "systemd" / "user" / "guard-watch.service"
    assert rc_cancel == 0
    assert not unit_file.exists()
    mock_run.assert_not_called()
    assert "refuse to start" in cancel_out
    assert "ExecStart=/home/user/venv/bin/guard watch --interval 30 --quiet --notify" in cancel_out

    # Saying 'y' writes unit file and runs daemon-reload + enable --now with timeout=15 and no sudo/shell=True.
    ok_proc = SimpleNamespace(returncode=0, stdout="", stderr="")
    with patch("modules.autostart.sys.platform", "linux"):
        with patch("modules.autostart.shutil.which", side_effect=_which):
            with patch("modules.autostart._is_live_python_process", return_value=False):
                with patch("builtins.input", return_value="y"):
                    with patch("modules.autostart.subprocess.run", return_value=ok_proc) as mock_run:
                        with patch("modules.autostart.resolve_user_home", return_value=tmp_path):
                            rc_ok = guard.main(["autostart", "enable"])

    assert rc_ok == 0
    assert unit_file.is_file()
    unit_content = unit_file.read_text(encoding="utf-8")
    for required_line in (
        "ExecStart=/home/user/venv/bin/guard watch --interval 30 --quiet --notify",
        "Restart=on-failure",
        "RestartSec=30",
        "Nice=10",
        "NoNewPrivileges=yes",
        "WantedBy=default.target",
    ):
        assert required_line in unit_content

    calls = [c.args[0] for c in mock_run.call_args_list]
    assert calls == [
        ["systemctl", "--user", "daemon-reload"],
        ["systemctl", "--user", "enable", "--now", "guard-watch.service"],
    ]
    for c in mock_run.call_args_list:
        assert "sudo" not in c.args[0]
        assert c.kwargs.get("timeout") == 15
        assert not c.kwargs.get("shell", False)

    # Subprocess timeout during enable does not crash.
    with patch("modules.autostart.sys.platform", "linux"):
        with patch("modules.autostart.shutil.which", side_effect=_which):
            with patch("modules.autostart._is_live_python_process", return_value=False):
                with patch(
                    "modules.autostart.subprocess.run",
                    side_effect=subprocess.TimeoutExpired(cmd="systemctl", timeout=15),
                ):
                    rc_timeout = autostart.run_autostart("enable", yes=True, home=tmp_path)
    assert rc_timeout == 1


def test_autostart_disable_deletes_only_guard_unit_file_and_status_shows_log_tail(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    """disable removes only guard-watch.service after confirmation; status prints last 5 log lines."""
    unit_dir = tmp_path / ".config" / "systemd" / "user"
    unit_dir.mkdir(parents=True)
    unit_file = unit_dir / "guard-watch.service"
    sibling_file = unit_dir / "other-user.service"
    unit_file.write_text("[Unit]\n", encoding="utf-8")
    sibling_file.write_text("[Unit]\nKeep me\n", encoding="utf-8")

    # Rejecting disable preserves unit file.
    with patch("modules.autostart.sys.platform", "linux"):
        with patch("modules.autostart.shutil.which", return_value="/usr/bin/systemctl"):
            with patch("builtins.input", return_value="n"):
                with patch("modules.autostart.subprocess.run") as mock_run:
                    assert autostart.run_autostart("disable", yes=False, home=tmp_path) == 0
    assert unit_file.exists()
    mock_run.assert_not_called()

    # Status shows is-active, is-enabled, and last 5 lines of watch.log.
    guard_dir = tmp_path / ".guard"
    guard_dir.mkdir(parents=True)
    (guard_dir / "watch.log").write_text(
        "\n".join(f"line {i}" for i in range(1, 8)) + "\n",
        encoding="utf-8",
    )
    active_res = SimpleNamespace(returncode=0, stdout="active\n", stderr="")
    enabled_res = SimpleNamespace(returncode=0, stdout="enabled\n", stderr="")
    with patch("modules.autostart.sys.platform", "linux"):
        with patch("modules.autostart.shutil.which", return_value="/usr/bin/systemctl"):
            with patch(
                "modules.autostart.subprocess.run",
                side_effect=[active_res, enabled_res],
            ):
                rc_status = autostart.run_autostart("status", home=tmp_path)

    status_out = capsys.readouterr().out
    assert rc_status == 0
    assert "active" in status_out and "enabled" in status_out
    assert "line 2" not in status_out
    assert "line 3" in status_out and "line 7" in status_out

    # Confirmed disable deletes only guard-watch.service and handles systemctl timeout safely.
    ok_res = SimpleNamespace(returncode=0, stdout="", stderr="")
    with patch("modules.autostart.sys.platform", "linux"):
        with patch("modules.autostart.shutil.which", return_value="/usr/bin/systemctl"):
            with patch("modules.autostart.subprocess.run", return_value=ok_res) as mock_run:
                rc_dis = autostart.run_autostart("disable", yes=True, home=tmp_path)

    assert rc_dis == 0
    assert not unit_file.exists()
    assert sibling_file.exists()
    assert mock_run.call_args_list[0].args[0] == [
        "systemctl",
        "--user",
        "disable",
        "--now",
        "guard-watch.service",
    ]

    with patch("modules.autostart.sys.platform", "linux"):
        with patch("modules.autostart.shutil.which", return_value="/usr/bin/systemctl"):
            with patch(
                "modules.autostart.subprocess.run",
                side_effect=subprocess.TimeoutExpired(cmd="systemctl", timeout=15),
            ):
                assert autostart.run_autostart("status", home=tmp_path) == 0

