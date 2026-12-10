"""Unit tests for the safe hardcoded guard fix command."""

from __future__ import annotations

import os
import subprocess
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

import pytest

import guard
from modules.findings import create_finding
from modules.fix import FIX_TIMEOUT_SECONDS, run_fix
from modules.utils import Severity


def test_fix_missing_id_exits_2(capsys: pytest.CaptureFixture[str]) -> None:
    with patch("modules.fix.find_finding", return_value=None):
        code = guard.main(["fix", "NOPE-001"])
    assert code == 2
    assert "No finding with that ID. Run 'guard scan --save' first." in " ".join(
        capsys.readouterr().out.split()
    )


def test_fix_advice_only_web_code_and_info_do_not_run_commands(
    capsys: pytest.CaptureFixture[str],
) -> None:
    """16. Web, code, and advice-only findings never call subprocess even with --run."""
    swap_finding = create_finding("system", Severity.INFO, "High swap", "60%", "", key="swap-high")
    web_finding = create_finding("web", Severity.DANGER, "Exposed .env", "url", "", key="exposed-env")
    code_finding = create_finding("code", Severity.DANGER, "Hardcoded secret", "app.py", "", key="secret:app.py")

    with patch("modules.fix.subprocess.run") as mock_sub:
        for finding in (swap_finding, web_finding, code_finding):
            with patch("modules.fix.find_finding", return_value=finding):
                assert guard.main(["fix", finding.id, "--run"]) == 0

    mock_sub.assert_not_called()
    out = capsys.readouterr().out
    assert "This one needs a manual change in your own files/config." in out


def test_fix_dry_run_by_default_and_never_builds_from_finding_text(
    capsys: pytest.CaptureFixture[str],
) -> None:
    fw_finding = create_finding(
        "system",
        Severity.WARNING,
        "No active firewall; rm -rf /",
        "$(evil_cmd)",
        "evil",
        key="firewall",
    )

    with patch("modules.fix.subprocess.run") as mock_sub:
        with patch("modules.fix.find_finding", return_value=fw_finding):
            code = guard.main(["fix", fw_finding.id])

    mock_sub.assert_not_called()
    assert code == 0
    out = capsys.readouterr().out
    assert "Dry run" in out
    assert "sudo ufw enable" in out
    assert "rm -rf /" not in out


def test_fix_run_requires_y_confirmation_executes_hardcoded_list_and_logs(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    upd_finding = create_finding(
        "system",
        Severity.WARNING,
        "25 pending updates",
        "apt",
        "sudo apt update && sudo apt upgrade",
        key="pending-updates",
    )

    # Declining confirmation ('n') does not run anything.
    with patch("modules.fix.sys.platform", "linux"):
        with patch("modules.fix.find_finding", return_value=upd_finding):
            with patch("builtins.input", return_value="n"):
                with patch("modules.fix.subprocess.run") as mock_sub:
                    assert run_fix(upd_finding.id, execute=True, guard_dir=tmp_path) == 0
    mock_sub.assert_not_called()
    capsys.readouterr()

    # Typing 'y' runs exact two hardcoded steps with shell=False and timeout=600, and logs.
    with patch("modules.fix.sys.platform", "linux"):
        with patch("modules.fix._is_root", return_value=False):
            with patch("modules.fix.find_finding", return_value=upd_finding):
                with patch("builtins.input", return_value="y"):
                    with patch(
                        "modules.fix.subprocess.run",
                        side_effect=[
                            SimpleNamespace(returncode=0),
                            SimpleNamespace(returncode=0),
                        ],
                    ) as mock_sub:
                        code = run_fix(upd_finding.id, execute=True, guard_dir=tmp_path)

    assert code == 0
    assert mock_sub.call_count == 2
    assert mock_sub.call_args_list[0].args[0] == ["sudo", "apt", "update"]
    assert mock_sub.call_args_list[1].args[0] == ["sudo", "apt", "upgrade"]
    for call in mock_sub.call_args_list:
        assert call.kwargs["shell"] is False
        assert call.kwargs["timeout"] == FIX_TIMEOUT_SECONDS == 600

    out = capsys.readouterr().out
    assert "uses sudo" in out
    assert "exited with code 0" in out
    assert "Run 'guard scan' to confirm." in out

    log_lines = (tmp_path / "fix.log").read_text(encoding="utf-8").splitlines()
    assert len(log_lines) == 2
    assert upd_finding.id in log_lines[0] and "sudo apt update" in log_lines[0] and "exit=0" in log_lines[0]
    assert upd_finding.id in log_lines[1] and "sudo apt upgrade" in log_lines[1] and "exit=0" in log_lines[1]


def test_fix_pending_updates_stops_if_first_step_fails_and_malicious_title_ignored(
    tmp_path: Path,
) -> None:
    """14-15. Pending updates stops if step 1 fails; malicious title never alters command."""
    upd_finding = create_finding("system", Severity.WARNING, "25 updates", "apt", "", key="pending-updates")
    with patch("modules.fix.sys.platform", "linux"):
        with patch("modules.fix.find_finding", return_value=upd_finding):
            with patch("builtins.input", return_value="y"):
                with patch(
                    "modules.fix.subprocess.run",
                    side_effect=[SimpleNamespace(returncode=100), SimpleNamespace(returncode=0)],
                ) as mock_sub:
                    code = run_fix(upd_finding.id, execute=True, guard_dir=tmp_path)

    assert code == 100
    assert mock_sub.call_count == 1
    assert mock_sub.call_args.args[0] == ["sudo", "apt", "update"]

    malicious_fw = create_finding(
        "system",
        Severity.WARNING,
        "No firewall; rm -rf ~",
        "$(touch /tmp/pwned)",
        "rm -rf /",
        key="firewall",
    )
    with patch("modules.fix.sys.platform", "linux"):
        with patch("modules.fix.find_finding", return_value=malicious_fw):
            with patch("builtins.input", return_value="y"):
                with patch(
                    "modules.fix.subprocess.run",
                    return_value=SimpleNamespace(returncode=0),
                ) as mock_fw_sub:
                    assert run_fix(malicious_fw.id, execute=True, guard_dir=tmp_path) == 0

    assert mock_fw_sub.call_args.args[0] == ["sudo", "ufw", "enable"]
    assert mock_fw_sub.call_args.kwargs["shell"] is False


def test_fix_refuses_windows_and_mac_and_respects_sudo_user_log(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    fw_finding = create_finding("system", Severity.WARNING, "No firewall", "off", "", key="firewall")

    for plat in ("win32", "darwin"):
        with patch("modules.fix.sys.platform", plat):
            with patch("modules.fix.find_finding", return_value=fw_finding):
                with patch("modules.fix.subprocess.run") as mock_sub:
                    code = run_fix(fw_finding.id, execute=True, guard_dir=tmp_path)
        assert code == 2
        mock_sub.assert_not_called()
        assert "not supported" in capsys.readouterr().out

    # Verify default fix.log path respects SUDO_USER.
    fake_pw = SimpleNamespace(pw_dir=str(tmp_path))
    with patch("modules.fix.sys.platform", "linux"):
        with patch.dict(os.environ, {"SUDO_USER": "realuser"}):
            with patch("pwd.getpwnam", return_value=fake_pw):
                with patch("modules.fix.find_finding", return_value=fw_finding):
                    with patch("builtins.input", return_value="y"):
                        with patch("modules.fix.subprocess.run", return_value=SimpleNamespace(returncode=0)):
                            assert guard.main(["fix", fw_finding.id, "--run"]) == 0
    assert (tmp_path / ".guard" / "fix.log").is_file()


def test_fix_handles_subprocess_timeout(tmp_path: Path) -> None:
    fw_finding = create_finding("system", Severity.WARNING, "No firewall", "off", "", key="firewall")
    with patch("modules.fix.sys.platform", "linux"):
        with patch("modules.fix.find_finding", return_value=fw_finding):
            with patch("builtins.input", return_value="y"):
                with patch(
                    "modules.fix.subprocess.run",
                    side_effect=subprocess.TimeoutExpired(cmd="sudo", timeout=600),
                ):
                    code = run_fix(fw_finding.id, execute=True, guard_dir=tmp_path)
    assert code == 1
    assert "exit=1" in (tmp_path / "fix.log").read_text(encoding="utf-8")

