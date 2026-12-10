"""Unit tests for offline URL checking and privacy-preserving browser history analysis."""

from __future__ import annotations

import json
import os
import sqlite3
import stat
import time
import tomllib
from datetime import datetime, timezone
from pathlib import Path
from unittest.mock import MagicMock, patch
from urllib.parse import quote

import pytest
import requests

import guard
from modules.blocklist import load_blocklist
from modules.browse import (
    CHROME_EPOCH_DIFF_SECONDS,
    URLHAUS_URL,
    _chrome_time_to_unix,
    _firefox_time_to_unix,
    _mask_key,
    _read_history_db_copy,
    evaluate_url,
    find_history_files,
    get_abusech_key,
    get_registrable_domain,
    load_trusted_domains,
    load_urlhaus_domains,
    run_browse_check,
    run_browse_set_key,
    update_urlhaus,
)
from modules.utils import Severity


@pytest.fixture(autouse=True)
def _isolate_browse_home(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """Keep all browse config and trusted-domain lookups out of the real home folder."""
    monkeypatch.delenv("GUARD_ABUSECH_KEY", raising=False)
    monkeypatch.setattr("modules.browse.get_config_path", lambda: tmp_path / "home_guard" / "config.ini")
    monkeypatch.setattr(
        "modules.browse.get_trusted_domains_path",
        lambda: tmp_path / "home_guard" / "trusted-domains.txt",
    )


def _sample_urlhaus_hostfile(*extra_domains: str) -> str:
    """Build a valid URLhaus hostfile sample with at least 10 valid domains."""
    domains = list(extra_domains) + [f"bad{i}.example.com" for i in range(1, 13)]
    lines = ["# URLhaus hostfile", "", "127.0.0.1 localhost"]
    lines.extend(f"127.0.0.1 {domain}" for domain in domains)
    return "\n".join(lines) + "\n"


def test_urlhaus_download_cache_fallback_and_separate_from_ip_blocklist(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """14-16. Parse URLhaus (skipping #/empty), offline fallback to cache, isolated from net.py IP set."""
    monkeypatch.setenv("GUARD_ABUSECH_KEY", "test-abuse-key-123")
    hostfile_text = (
        "# URLhaus hostfile\n"
        "\n"
        "127.0.0.1 localhost\n"
        "127.0.0.1 Evil.Example.com # malware\n"
        "127.0.0.1 dropper.tk\n"
        + "\n".join(f"127.0.0.1 sample{i}.bad.org" for i in range(1, 11))
        + "\n"
    )
    mock_resp = MagicMock()
    mock_resp.status_code = 200
    mock_resp.text = hostfile_text
    expected_url = URLHAUS_URL.format(KEY="test-abuse-key-123")

    with patch("modules.browse.requests.get", return_value=mock_resp) as mock_get:
        path = update_urlhaus(force=False, blocklist_dir=tmp_path)
        assert path == tmp_path / "urlhaus.txt"
        mock_get.assert_called_once_with(expected_url, timeout=10)

        # Within 24h -> cached, no second download.
        update_urlhaus(force=False, blocklist_dir=tmp_path)
        assert mock_get.call_count == 1

    with patch(
        "modules.browse.requests.get",
        side_effect=requests.exceptions.ConnectionError(
            f"offline fetching {expected_url}"
        ),
    ):
        cached = update_urlhaus(force=True, blocklist_dir=tmp_path)
    out = capsys.readouterr().out
    assert cached == tmp_path / "urlhaus.txt"
    assert "Warning:" in out
    assert "test-abuse-key-123" not in out
    assert "****" in out

    domains = load_urlhaus_domains(blocklist_dir=tmp_path)
    assert {"evil.example.com", "dropper.tk"}.issubset(domains)
    assert "localhost" not in domains

    # net.py IP blocklist must not include urlhaus.txt domains.
    (tmp_path / "feodo.txt").write_text("185.220.101.1\n", encoding="utf-8")
    assert load_blocklist(blocklist_dir=tmp_path) == {"185.220.101.1"}


def test_urlhaus_no_key_skips_download_and_bad_download_keeps_good_cache(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """No key makes zero downloads; HTML or <10 domain responses preserve existing cache."""
    # No key and no cache -> INFO message, zero HTTP requests.
    with patch("modules.browse.requests.get") as mock_get:
        assert update_urlhaus(force=False, blocklist_dir=tmp_path) is None
    mock_get.assert_not_called()
    no_key_out = capsys.readouterr().out
    assert "URLhaus needs a free key: https://auth.abuse.ch/ then run guard browse set-key" in no_key_out

    # No key WITH existing cache -> still zero HTTP requests and uses cached file.
    cache_file = tmp_path / "urlhaus.txt"
    good_content = _sample_urlhaus_hostfile("good-cache.example")
    cache_file.write_text(good_content, encoding="utf-8")
    with patch("modules.browse.requests.get") as mock_get:
        res = update_urlhaus(force=True, blocklist_dir=tmp_path)
    mock_get.assert_not_called()
    assert res == cache_file
    assert "URLhaus needs a free key:" in capsys.readouterr().out

    # Configure key and force updates with bad responses: none may overwrite cache_file.
    monkeypatch.setenv("GUARD_ABUSECH_KEY", "super-secret-key-xyz")

    html_resp = MagicMock(status_code=200, text="<html><body>Rate limited</body></html>")
    short_resp = MagicMock(
        status_code=200,
        text="\n".join(f"127.0.0.1 tiny{i}.example.com" for i in range(5)),
    )
    err_resp = MagicMock(status_code=410, text="Gone")

    for bad_resp in (html_resp, short_resp, err_resp):
        with patch("modules.browse.requests.get", return_value=bad_resp):
            returned = update_urlhaus(force=True, blocklist_dir=tmp_path)
        assert returned == cache_file
        assert cache_file.read_text(encoding="utf-8") == good_content
        warn_out = capsys.readouterr().out
        assert "Warning:" in warn_out
        assert "super-secret-key-xyz" not in warn_out


def test_mask_key_hides_raw_and_url_encoded_key_with_plus_and_slash(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A key with '+' and '/' is masked in both raw and quote(key, safe='') forms."""
    raw_key = "part1+part2/part3"
    encoded_key = quote(raw_key, safe="")
    assert encoded_key == "part1%2Bpart2%2Fpart3"

    masked = _mask_key(f"raw={raw_key} url=https://x/{encoded_key}/hostfile.txt", raw_key)
    assert raw_key not in masked
    assert encoded_key not in masked
    assert masked == "raw=**** url=https://x/****/hostfile.txt"

    monkeypatch.setenv("GUARD_ABUSECH_KEY", raw_key)
    exc_text = f"HTTP error for raw={raw_key} and encoded={URLHAUS_URL.format(KEY=encoded_key)}"
    with patch(
        "modules.browse.requests.get",
        side_effect=requests.exceptions.HTTPError(exc_text),
    ):
        res = update_urlhaus(force=True, blocklist_dir=tmp_path)
    out = capsys.readouterr().out
    assert res is None
    assert "Warning:" in out
    assert raw_key not in out
    assert encoded_key not in out
    assert "****" in out


def test_empty_or_undersized_fresh_cache_triggers_download_while_valid_fresh_cache_skips(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Fresh empty or <10-domain cache re-downloads; valid >=10-domain fresh cache skips download."""
    monkeypatch.setenv("GUARD_ABUSECH_KEY", "cache-test-key")
    cache_file = tmp_path / "urlhaus.txt"
    good_hostfile = _sample_urlhaus_hostfile("fresh-hit.example")
    mock_resp = MagicMock(status_code=200, text=good_hostfile)

    # Empty cache with fresh mtime triggers download.
    cache_file.write_text("", encoding="utf-8")
    with patch("modules.browse.requests.get", return_value=mock_resp) as mock_get:
        res_empty = update_urlhaus(force=False, blocklist_dir=tmp_path)
    assert res_empty == cache_file
    assert mock_get.call_count == 1
    assert "fresh-hit.example" in load_urlhaus_domains(blocklist_dir=tmp_path)

    # Fresh cache with fewer than 10 domains also triggers download.
    cache_file.write_text("127.0.0.1 only1.example.com\n127.0.0.1 only2.example.com\n", encoding="utf-8")
    with patch("modules.browse.requests.get", return_value=mock_resp) as mock_get:
        res_small = update_urlhaus(force=False, blocklist_dir=tmp_path)
    assert res_small == cache_file
    assert mock_get.call_count == 1

    # Fresh cache with >= 10 valid domains skips download completely.
    with patch("modules.browse.requests.get") as mock_get:
        res_valid = update_urlhaus(force=False, blocklist_dir=tmp_path)
    assert res_valid == cache_file
    mock_get.assert_not_called()


def test_browse_set_key_saves_chmod_600_and_never_prints_key(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """guard browse set-key uses getpass, writes config.ini (600), respects SUDO_USER, hides key."""
    fake_home = tmp_path / "sudo_home"
    secret = "my-abusech-secret-987654"
    with patch.dict("os.environ", {"SUDO_USER": "realuser"}, clear=False):
        with patch("pwd.getpwnam", return_value=MagicMock(pw_dir=str(fake_home))):
            # Use the unpatched get_config_path logic by reading resolve_user_home directly.
            monkeypatch.undo()
            monkeypatch.delenv("GUARD_ABUSECH_KEY", raising=False)
            with patch("modules.browse.getpass.getpass", return_value=secret) as mock_gp:
                rc = run_browse_set_key()
                read_back = get_abusech_key()

    mock_gp.assert_called_once()
    assert rc == 0
    cfg = fake_home / ".guard" / "config.ini"
    assert cfg.is_file()
    assert stat.S_IMODE(cfg.stat().st_mode) == 0o600
    assert read_back == secret
    out = capsys.readouterr().out
    assert secret not in out
    assert "600" in out


def test_url_rules_1_through_11() -> None:
    """1-11. All URL rules, local IPs, brand lookalikes, registrable domain, dots, http, .zip TLD."""
    urlhaus = {"bad-site.com"}

    # 1. Exact domain and subdomain in URLhaus -> DANGER.
    _, _, f_exact = evaluate_url("https://bad-site.com/file", urlhaus)
    _, _, f_sub = evaluate_url("https://dl.bad-site.com/file", urlhaus)
    assert any(f.level == Severity.DANGER and f.id.startswith("BRW-") for f in f_exact)
    assert any(f.level == Severity.DANGER and f.id.startswith("BRW-") for f in f_sub)

    # 2. Normal URL https://www.wikipedia.org is not flagged by any rule.
    _, _, f_wiki = evaluate_url("https://www.wikipedia.org", urlhaus)
    assert f_wiki == []

    # 3. http://45.33.1.2/login is flagged as raw IP.
    _, _, f_ip = evaluate_url("http://45.33.1.2/login", set())
    assert any(f.key == "raw-ip:45.33.1.2" and f.level == Severity.WARNING for f in f_ip)

    # 4. Local/private IPs 127.0.0.1 and 192.168.1.5 are NOT flagged as raw IP.
    for local_url in ("http://127.0.0.1:8000", "http://192.168.1.5"):
        _, _, f_loc = evaluate_url(local_url, set())
        assert not any(f.key.startswith("raw-ip:") for f in f_loc)

    # 5. '@' trick flagged WARNING.
    _, _, f_at = evaluate_url("https://google.com@evil.example.com", set())
    assert any("disguised:" in f.key and f.level == Severity.WARNING for f in f_at)

    # 6. Punycode 'xn--' flagged WARNING.
    _, _, f_puny = evaluate_url("https://xn--pple-43d.com/", set())
    assert any("disguised:" in f.key and f.level == Severity.WARNING for f in f_puny)

    # 7. Brand lookalike vs legitimate / brand-TLD / trusted domains.
    _, _, f_fake_pp = evaluate_url("https://paypal-login.example.com", set())
    assert any(f.level == Severity.WARNING and "paypal" in f.title for f in f_fake_pp)
    _, _, f_fake_amz = evaluate_url("https://amazon-support.example.net", set())
    assert any(f.level == Severity.WARNING and "amazon" in f.title for f in f_fake_amz)

    for legit in (
        "https://www.paypal.com",
        "https://paypal.co.in",
        "https://amazon.jobs",
        "https://amazoncognito.com",
        "https://atoz.amazon",
        "https://antigravity.google",
        "https://fonts.gstatic.com",
        "https://experiments.withgoogle.com",
        "https://login.microsoftonline.com",
        "https://portal.azure.com",
        "https://about.meta.com",
    ):
        assert evaluate_url(legit, set())[2] == [], f"Unexpected finding for {legit}"

    # Trusted domains allowlist suppresses lookalike rule (exact and subdomains, ignoring # comments).
    trusted_file = Path(__file__).resolve()  # unused sentinel; pass explicit set & file test below
    assert evaluate_url(
        "https://sub.amazon-support.example.net",
        set(),
        trusted_domains={"amazon-support.example.net"},
    )[2] == []
    _ = trusted_file

    # 8. Registrable domain for .co.in two-part suffix.
    assert get_registrable_domain("mysite.co.in") == "mysite.co.in"
    assert get_registrable_domain("sub.mysite.co.in") == "mysite.co.in"

    # 9. Host with 6 dots -> long subdomain chain INFO.
    _, _, f_dots = evaluate_url("https://a.b.c.d.e.f.example.com/", set())
    assert any(f.key.startswith("long-sub:") and f.level == Severity.INFO for f in f_dots)

    # 10. http:// on public host -> INFO; https:// -> not flagged.
    _, _, f_http = evaluate_url("http://www.wikipedia.org/", set())
    _, _, f_https = evaluate_url("https://www.wikipedia.org/", set())
    assert any(f.key.startswith("http-unencrypted:") and f.level == Severity.INFO for f in f_http)
    assert f_https == []

    # 11. .zip TLD -> INFO.
    _, _, f_zip = evaluate_url("https://archive.example.zip/", set())
    assert any(f.key == "suspicious-tld:zip:archive.example.zip" and f.level == Severity.INFO for f in f_zip)


def test_trusted_domains_file_suppresses_lookalike(tmp_path: Path) -> None:
    """trusted-domains.txt ignores comments/blanks and suppresses matching domains and subdomains."""
    trusted_file = tmp_path / "trusted-domains.txt"
    trusted_file.write_text(
        "# Local corporate portal\n"
        "\n"
        "corp-amazon-sso.internal # inline comment\n",
        encoding="utf-8",
    )
    trusted = load_trusted_domains(trusted_path=trusted_file)
    assert trusted == {"corp-amazon-sso.internal"}

    with patch("modules.browse.get_trusted_domains_path", return_value=trusted_file):
        assert evaluate_url("https://corp-amazon-sso.internal", set())[2] == []
        assert evaluate_url("https://auth.corp-amazon-sso.internal", set())[2] == []
        _, _, still_bad = evaluate_url("https://amazon-support.example.net", set())
        assert any("amazon" in f.title for f in still_bad)


def test_cli_browse_check_invalid_url_no_target_requests_and_json(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """12-13, 23. Invalid URL exits 2; never requests checked URL; --json parses."""
    assert run_browse_check("not a url", blocklist_dir=tmp_path) == 2
    capsys.readouterr()

    # Fresh list download calls requests.get ONLY for URLhaus, never for checked target URL.
    monkeypatch.setenv("GUARD_ABUSECH_KEY", "cli-test-key-456")
    mock_resp = MagicMock()
    mock_resp.status_code = 200
    mock_resp.text = _sample_urlhaus_hostfile("evil-target.example")
    expected_url = URLHAUS_URL.format(KEY="cli-test-key-456")

    with patch("modules.browse.get_urlhaus_dir", return_value=tmp_path):
        with patch("modules.browse.requests.get", return_value=mock_resp) as mock_get:
            code_bad = guard.main(["browse", "check", "https://evil-target.example/path", "--json"])

    mock_get.assert_called_once_with(expected_url, timeout=10)
    assert code_bad == 1
    out_json = capsys.readouterr().out
    assert "cli-test-key-456" not in out_json
    parsed = json.loads(out_json)
    assert parsed["verdict"] == "DANGEROUS"

    # Cached list (<24h) makes zero network requests.
    with patch("modules.browse.get_urlhaus_dir", return_value=tmp_path):
        with patch("modules.browse.requests.get") as mock_get_cached:
            code_ok = guard.main(["browse", "check", "https://www.wikipedia.org"])
    mock_get_cached.assert_not_called()
    assert code_ok == 0
    assert "No findings does not guarantee a site is safe." in capsys.readouterr().out


def _create_chrome_history_db(path: Path, rows: list[tuple[str, int]]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with sqlite3.connect(path) as conn:
        conn.execute("CREATE TABLE urls (url TEXT, last_visit_time INTEGER)")
        conn.executemany("INSERT INTO urls (url, last_visit_time) VALUES (?, ?)", rows)


def test_chrome_and_firefox_timestamps_convert_correctly() -> None:
    """18. Chrome (1601 epoch) and Firefox (1970 epoch) convert to the exact date."""
    target_dt = datetime(2026, 6, 15, 12, 30, 0, tzinfo=timezone.utc)
    target_unix = target_dt.timestamp()

    chrome_micros = int((target_unix + CHROME_EPOCH_DIFF_SECONDS) * 1_000_000)
    firefox_micros = int(target_unix * 1_000_000)

    assert abs(_chrome_time_to_unix(chrome_micros) - target_unix) < 1.0
    assert abs(_firefox_time_to_unix(firefox_micros) - target_unix) < 1.0


def test_temp_copy_deleted_even_when_sqlite_read_fails(tmp_path: Path) -> None:
    """19. Original DB untouched and temporary copy deleted even on sqlite error."""
    corrupt_db = tmp_path / "History"
    corrupt_db.write_bytes(b"not a valid sqlite database")
    scratch_root = tmp_path / "scratch"
    scratch_root.mkdir()

    with patch("modules.browse.tempfile.mkdtemp", side_effect=lambda prefix="": str(scratch_root / "copy_dir")):
        (scratch_root / "copy_dir").mkdir()
        result = _read_history_db_copy("chrome", corrupt_db, cutoff_unix=0.0)

    assert result == []
    assert corrupt_db.read_bytes() == b"not a valid sqlite database"
    assert not (scratch_root / "copy_dir").exists()


def test_browse_history_chrome_days_privacy_table_json_and_empty(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    """17, 20-23. Chrome history filters bad domain, hides full URLs/tokens, --days, empty -> 0, --json."""
    # 21. No browser found -> clear message and exit 0.
    with patch("modules.browse.find_history_files", return_value=[]):
        assert guard.main(["browse", "history"]) == 0
    assert "No browser history files found." in capsys.readouterr().out

    now = time.time()
    recent_chrome = int((now - 3600 + CHROME_EPOCH_DIFF_SECONDS) * 1_000_000)
    old_chrome = int((now - 10 * 86400 + CHROME_EPOCH_DIFF_SECONDS) * 1_000_000)

    home = tmp_path / "home"
    chrome_db = home / ".config" / "google-chrome" / "Default" / "History"
    secret_token = "SECRET_QUERY_TOKEN_999"
    _create_chrome_history_db(
        chrome_db,
        [
            (f"https://paypal-login.example.com/secret-path?token={secret_token}", recent_chrome),
            ("https://www.wikipedia.org/wiki/Python", recent_chrome),
            ("https://old-paypal-phish.example.com/old", old_chrome),  # older than --days 7
        ],
    )
    original_bytes = chrome_db.read_bytes()
    (tmp_path / "urlhaus.txt").write_text("", encoding="utf-8")

    with patch("modules.browse.sys.platform", "linux"):
        discovered = find_history_files(home=home)
    assert discovered == [("chrome", chrome_db)]

    with patch("modules.browse.get_urlhaus_dir", return_value=tmp_path):
        with patch("modules.browse.find_history_files", return_value=discovered):
            code_table = guard.main(["browse", "history", "--days", "7"])
            table_out = capsys.readouterr().out
            code_json = guard.main(["browse", "history", "--days", "7", "--json"])
            json_out = capsys.readouterr().out

    assert code_table == 0 and code_json == 0
    assert chrome_db.read_bytes() == original_bytes

    # 20. Output shows domain only, never full URL or query string.
    for out in (table_out, json_out):
        assert "paypal-login.example.com" in out
        assert "wikipedia.org" not in out
        assert "old-paypal-phish.example.com" not in out
        assert secret_token not in out
        assert "/secret-path" not in out

    parsed = json.loads(json_out)
    assert len(parsed["flagged_domains"]) == 1
    assert parsed["flagged_domains"][0]["domain"] == "paypal-login.example.com"


def test_pyproject_toml_declares_guard_console_script() -> None:
    """24. pyproject.toml exists and declares the 'guard' console script."""
    pyproject_path = Path(__file__).resolve().parent.parent / "pyproject.toml"
    assert pyproject_path.is_file()
    data = tomllib.loads(pyproject_path.read_text(encoding="utf-8"))

    assert data["project"]["name"] == "guard"
    assert data["project"]["scripts"]["guard"] == "guard:main"
    assert {"psutil", "rich", "requests"}.issubset(set(data["project"]["dependencies"]))
    assert "modules" in data["tool"]["setuptools"]["packages"]
