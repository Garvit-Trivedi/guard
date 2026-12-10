"""Unit tests for blocklist caching and network connection analysis."""

from __future__ import annotations

import json
import os
import time
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import MagicMock, patch

import psutil
import pytest
import requests

import guard
from modules.blocklist import FEODO_URL, load_blocklist, update_blocklist
from modules.net import scan_connections, scan_listening
from modules.utils import Severity


def _make_addr(ip: str, port: int) -> SimpleNamespace:
    return SimpleNamespace(ip=ip, port=port)


def _make_conn(
    pid: int | None = 1000,
    status: str = psutil.CONN_ESTABLISHED,
    laddr: tuple[str, int] = ("192.168.1.50", 54321),
    raddr: tuple[str, int] | None = ("93.184.216.34", 443),
) -> SimpleNamespace:
    return SimpleNamespace(
        pid=pid,
        status=status,
        laddr=_make_addr(*laddr),
        raddr=_make_addr(*raddr) if raddr is not None else (),
    )


def _mock_process(
    name: str | Exception = "python3",
    exe: str | Exception = "/usr/bin/python3",
) -> MagicMock:
    proc = MagicMock()
    if isinstance(name, Exception):
        proc.name.side_effect = name
    else:
        proc.name.return_value = name
    if isinstance(exe, Exception):
        proc.exe.side_effect = exe
    else:
        proc.exe.return_value = exe
    return proc


def test_update_blocklist_creates_dir_downloads_and_caches(tmp_path: Path) -> None:
    target_dir = tmp_path / ".guard" / "blocklists"
    mock_resp = MagicMock()
    mock_resp.text = "# Feodo\n1.2.3.4\n"

    with patch("modules.blocklist.requests.get", return_value=mock_resp) as mock_get:
        result = update_blocklist(force=False, blocklist_dir=target_dir)
        assert result == target_dir / "feodo.txt"
        assert result.read_text(encoding="utf-8") == "# Feodo\n1.2.3.4\n"
        mock_get.assert_called_once_with(FEODO_URL, timeout=10)

        # Fresh cache (< 24h) should not trigger another download.
        update_blocklist(force=False, blocklist_dir=target_dir)
        assert mock_get.call_count == 1

        # force=True bypasses the 24-hour cache.
        update_blocklist(force=True, blocklist_dir=target_dir)
        assert mock_get.call_count == 2


def test_update_blocklist_redownloads_when_older_than_24_hours(tmp_path: Path) -> None:
    feodo_file = tmp_path / "feodo.txt"
    feodo_file.write_text("1.1.1.1\n", encoding="utf-8")
    old_time = time.time() - (25 * 60 * 60)
    os.utime(feodo_file, (old_time, old_time))

    mock_resp = MagicMock()
    mock_resp.text = "2.2.2.2\n"

    with patch("modules.blocklist.requests.get", return_value=mock_resp) as mock_get:
        update_blocklist(force=False, blocklist_dir=tmp_path)

    mock_get.assert_called_once_with(FEODO_URL, timeout=10)
    assert feodo_file.read_text(encoding="utf-8") == "2.2.2.2\n"


def test_update_blocklist_connection_error_uses_cache_without_crashing(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    cached_file = tmp_path / "feodo.txt"
    cached_file.write_text("9.9.9.9\n", encoding="utf-8")

    with patch(
        "modules.blocklist.requests.get",
        side_effect=requests.exceptions.ConnectionError("network unreachable"),
    ):
        result = update_blocklist(force=True, blocklist_dir=tmp_path)

    assert result == cached_file
    assert "Warning:" in capsys.readouterr().out


def test_load_blocklist_parses_all_txt_files_and_strips_comments(tmp_path: Path) -> None:
    (tmp_path / "feodo.txt").write_text(
        "# Comment line\n\n1.2.3.4\n5.6.7.8,2026-01-01,Dridex\n",
        encoding="utf-8",
    )
    (tmp_path / "custom.txt").write_text(
        "   # Another comment\n10.20.30.40 # custom note\n",
        encoding="utf-8",
    )
    (tmp_path / "ignored.log").write_text("99.99.99.99\n", encoding="utf-8")

    loaded = load_blocklist(blocklist_dir=tmp_path)
    assert loaded == {"1.2.3.4", "5.6.7.8", "10.20.30.40"}


def test_scan_connections_filters_loopback_and_private_unless_all() -> None:
    conns = [
        _make_conn(pid=1, raddr=("127.0.0.1", 8080)),
        _make_conn(pid=1, raddr=("::1", 8080)),
        _make_conn(pid=1, raddr=("192.168.1.1", 443)),
        _make_conn(pid=1, raddr=("10.0.0.5", 443)),
        _make_conn(pid=1, raddr=("93.184.216.34", 443)),
    ]

    with patch("modules.net.psutil.net_connections", return_value=conns):
        with patch("modules.net.psutil.Process", return_value=_mock_process()):
            public_only, summary_pub = scan_connections(show_all=False, blocklist=set())
            all_conns, summary_all = scan_connections(show_all=True, blocklist=set())

    assert len(public_only) == 1
    assert public_only[0].remote_ip == "93.184.216.34"
    assert summary_pub.total_connections == 1
    assert len(all_conns) == 5
    assert summary_all.total_connections == 5


def test_scan_connections_rules_and_severity_sorting() -> None:
    conns = [
        _make_conn(pid=1, raddr=("8.8.8.8", 443)),  # INFO
        _make_conn(pid=2, raddr=("45.33.32.156", 4444)),  # WARNING (suspicious port)
        _make_conn(pid=3, raddr=("151.101.1.69", 443)),  # WARNING (temp folder exe)
        _make_conn(pid=4, raddr=("104.16.132.229", 443)),  # INFO (allowlisted path)
        _make_conn(pid=5, raddr=("185.220.101.1", 443)),  # DANGER (blocklist)
    ]

    proc_map = {
        1: _mock_process("curl", "/usr/bin/curl"),
        2: _mock_process("nc", "/usr/bin/nc"),
        3: _mock_process("dropper", "/tmp/dropper"),
        4: _mock_process(
            "antigravity-ide",
            "/home/garvit/Downloads/Antigravity-IDE/antigravity-ide",
        ),
        5: _mock_process("chrome", "/opt/google/chrome/chrome"),
    }

    with patch("modules.net.psutil.net_connections", return_value=conns):
        with patch("modules.net.psutil.Process", side_effect=lambda pid: proc_map[pid]):
            records, summary = scan_connections(
                show_all=False,
                blocklist={"185.220.101.1"},
            )

    # Sorted DANGER -> WARNING -> INFO.
    assert [r.severity for r in records] == [
        Severity.DANGER,
        Severity.WARNING,
        Severity.WARNING,
        Severity.INFO,
        Severity.INFO,
    ]
    assert records[0].reason == "Known malware server (blocklist)"
    assert {r.reason for r in records[1:3]} == {
        "Suspicious port",
        "Temp-folder program is using the internet",
    }
    assert summary.total_connections == 5
    assert summary.warnings == 2
    assert summary.dangers == 1
    assert summary.blocklist_ips == 1


def test_temp_program_allowlist_never_flagged_by_temp_rule() -> None:
    conns = [_make_conn(pid=10, raddr=("93.184.216.34", 443))]
    allowlisted_proc = _mock_process(
        "trusted",
        "/tmp/trusted-app/bin/app",
    )

    with patch("modules.procs.TRUSTED_PATH_PREFIXES", ["/tmp/trusted-app"]):
        with patch("modules.net.psutil.net_connections", return_value=conns):
            with patch("modules.net.psutil.Process", return_value=allowlisted_proc):
                records, summary = scan_connections(blocklist=set())

    assert len(records) == 1
    assert records[0].severity == Severity.INFO
    assert records[0].reason == ""
    assert summary.warnings == 0


def test_too_many_connections_to_one_ip_flagged_warning() -> None:
    conns = [_make_conn(pid=1, raddr=("93.184.216.34", 10000 + i)) for i in range(51)]

    with patch("modules.net.psutil.net_connections", return_value=conns):
        with patch("modules.net.psutil.Process", return_value=_mock_process()):
            records, summary = scan_connections(blocklist=set())

    assert summary.total_connections == 51
    assert summary.warnings == 51
    assert all(r.severity == Severity.WARNING for r in records)
    assert all(r.reason == "Too many connections to one IP" for r in records)


def test_three_connections_to_one_ip_not_flagged() -> None:
    conns = [_make_conn(pid=1, raddr=("93.184.216.34", 10000 + i)) for i in range(3)]

    with patch("modules.net.psutil.net_connections", return_value=conns):
        with patch("modules.net.psutil.Process", return_value=_mock_process()):
            records, summary = scan_connections(blocklist=set())

    assert summary.total_connections == 3
    assert summary.warnings == 0
    assert all(r.severity == Severity.INFO for r in records)
    assert all(r.reason == "" for r in records)


def test_unknown_owners_and_psutil_errors_handled_without_crash() -> None:
    conns = [
        _make_conn(pid=None, raddr=("8.8.8.8", 443)),
        _make_conn(pid=20, raddr=("8.8.4.4", 443)),
        _make_conn(pid=21, raddr=("1.1.1.1", 443)),
        _make_conn(pid=22, raddr=("1.0.0.1", 443)),
    ]

    def process_factory(pid: int) -> MagicMock:
        if pid == 20:
            raise psutil.AccessDenied(pid=20)
        if pid == 21:
            raise psutil.NoSuchProcess(pid=21)
        raise psutil.ZombieProcess(pid=22)

    with patch("modules.net.psutil.net_connections", return_value=conns):
        with patch("modules.net.psutil.Process", side_effect=process_factory):
            records, summary = scan_connections(blocklist=set())

    assert summary.total_connections == 4
    assert all(r.program == "?" for r in records)
    assert all(r.severity == Severity.INFO for r in records)
    assert all(r.reason == "Owner unknown (try running with sudo / as admin)" for r in records)


def test_scan_listening_flags_exposed_vs_localhost() -> None:
    conns = [
        _make_conn(pid=1, status=psutil.CONN_LISTEN, laddr=("0.0.0.0", 80), raddr=None),
        _make_conn(pid=2, status=psutil.CONN_LISTEN, laddr=("::", 443), raddr=None),
        _make_conn(pid=3, status=psutil.CONN_LISTEN, laddr=("127.0.0.1", 5432), raddr=None),
    ]

    with patch("modules.net.psutil.net_connections", return_value=conns):
        with patch("modules.net.psutil.Process", return_value=_mock_process("svc")):
            records, summary = scan_listening(blocklist={"1.2.3.4"})

    assert len(records) == 3
    assert [r.severity for r in records] == [
        Severity.WARNING,
        Severity.WARNING,
        Severity.INFO,
    ]
    assert records[2].local_ip == "127.0.0.1"
    assert summary.warnings == 2
    assert summary.blocklist_ips == 1


def test_cli_net_listening_and_all_flags(capsys: pytest.CaptureFixture[str]) -> None:
    listen_conns = [
        _make_conn(pid=1, status=psutil.CONN_LISTEN, laddr=("0.0.0.0", 80), raddr=None),
        _make_conn(pid=2, status=psutil.CONN_LISTEN, laddr=("127.0.0.1", 5432), raddr=None),
    ]

    with patch("modules.net.update_blocklist"):
        with patch("modules.net.load_blocklist", return_value=set()):
            with patch("modules.net.psutil.net_connections", return_value=listen_conns):
                with patch("modules.net.psutil.Process", return_value=_mock_process("svc")):
                    code = guard.main(["net", "--listening"])

    assert code == 0
    out = capsys.readouterr().out
    assert "0.0.0.0" in out
    assert "WARNING" in out
    assert "127.0.0.1" in out
    assert "INFO" in out

    est_conns = [
        _make_conn(pid=1, raddr=("127.0.0.1", 8080)),
        _make_conn(pid=1, raddr=("192.168.1.10", 443)),
        _make_conn(pid=1, raddr=("93.184.216.34", 443)),
    ]

    with patch("modules.net.update_blocklist"):
        with patch("modules.net.load_blocklist", return_value=set()):
            with patch("modules.net.psutil.net_connections", return_value=est_conns):
                with patch("modules.net.psutil.Process", return_value=_mock_process()):
                    assert guard.main(["net", "--json"]) == 0
                    default_out = json.loads(capsys.readouterr().out)
                    assert guard.main(["net", "--all", "--json"]) == 0
                    all_out = json.loads(capsys.readouterr().out)

    assert [c["remote_ip"] for c in default_out["connections"]] == ["93.184.216.34"]
    assert len(all_out["connections"]) == 3


def test_cli_net_json_and_update_blocklist_flags(capsys: pytest.CaptureFixture[str]) -> None:
    conns = [_make_conn(pid=10, raddr=("185.220.101.5", 443))]

    with patch("modules.net.update_blocklist") as mock_update:
        with patch("modules.net.load_blocklist", return_value={"185.220.101.5"}):
            with patch("modules.net.psutil.net_connections", return_value=conns):
                with patch("modules.net.psutil.Process", return_value=_mock_process()):
                    code = guard.main(["net", "--json"])

    assert code == 0
    mock_update.assert_called_once_with(force=False, use_stderr=True)
    parsed = json.loads(capsys.readouterr().out)
    assert parsed["connections"][0]["flag"] == "DANGER"
    assert parsed["summary"]["blocklist_ips"] == 1

    with patch("modules.net.update_blocklist", return_value=Path("/tmp/feodo.txt")) as mock_force:
        with patch("modules.net.load_blocklist", return_value={"1.2.3.4", "5.6.7.8"}):
            with patch("modules.net.psutil.net_connections") as mock_net:
                code_update = guard.main(["net", "--update-blocklist"])

    assert code_update == 0
    mock_force.assert_called_once_with(force=True, use_stderr=False)
    mock_net.assert_not_called()
    assert "2 IPs loaded" in capsys.readouterr().out


@pytest.mark.parametrize("status_code", [401, 403, 410])
def test_update_blocklist_401_403_410_warns_once_and_keeps_cache(
    status_code: int,
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    """Feodo 401/403/410 prints one clear message and keeps the existing cached file."""
    cached_file = tmp_path / "feodo.txt"
    cached_file.write_text("9.9.9.9\n", encoding="utf-8")

    mock_resp = MagicMock()
    mock_resp.status_code = status_code

    with patch("modules.blocklist.requests.get", return_value=mock_resp) as mock_get:
        result = update_blocklist(force=True, blocklist_dir=tmp_path)

    mock_get.assert_called_once_with(FEODO_URL, timeout=10)
    assert result == cached_file
    assert cached_file.read_text(encoding="utf-8") == "9.9.9.9\n"
    out = capsys.readouterr().out
    assert f"HTTP {status_code}" in out
    assert "Using cached blocklist." in out
