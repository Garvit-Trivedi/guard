"""Unit tests for the passive web security checker (all requests/TLS mocked)."""

from __future__ import annotations

import json
import ssl
import time
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import MagicMock, patch

import pytest
import requests

import guard
from modules.utils import Severity
from modules.web import (
    MAX_PAGE_BYTES,
    MAX_PROBE_BYTES,
    MAX_REQUESTS,
    USER_AGENT,
    PageResult,
    _WebClient,
    check_cookies,
    check_cors,
    check_directory_listing,
    check_exposed_files,
    check_http_methods,
    check_https,
    check_info_leaks,
    check_mixed_content_and_scripts,
    check_security_headers,
    check_tls,
)


def _fake_http_response(
    status_code: int = 200,
    headers: dict[str, str] | None = None,
    chunks: list[bytes] | None = None,
    raw_cookies: list[str] | None = None,
) -> MagicMock:
    resp = MagicMock()
    resp.status_code = status_code
    resp.headers = headers or {}
    body_chunks = chunks if chunks is not None else [b"<html><body>ok</body></html>"]
    resp.iter_content.side_effect = lambda chunk_size=4096: iter(body_chunks)
    if raw_cookies is not None:
        resp.raw = SimpleNamespace(
            headers=SimpleNamespace(getlist=lambda name: raw_cookies if name == "Set-Cookie" else [])
        )
    else:
        resp.raw = None
    return resp


def _page(
    url: str = "https://example.com/",
    status_code: int = 200,
    headers: dict[str, str] | None = None,
    raw_cookies: list[str] | None = None,
    body: bytes = b"<html></html>",
) -> PageResult:
    return PageResult(
        url=url,
        status_code=status_code,
        headers={k.lower(): v for k, v in (headers or {}).items()},
        raw_set_cookies=raw_cookies or [],
        body_bytes=body,
        elapsed_ms=10.0,
    )


def test_missing_headers_warnings_and_all_headers_clean() -> None:
    """1-2. No security headers -> WARNINGs for CSP, clickjacking, nosniff; all present -> none."""
    bare = _page(url="https://example.com/", headers={})
    findings = check_security_headers(bare, "https", is_local=False, stack=None)
    keys = {f.key: f for f in findings}
    assert keys["header-missing-csp"].level == Severity.WARNING
    assert keys["header-missing-clickjacking"].level == Severity.WARNING
    assert keys["header-missing-nosniff"].level == Severity.WARNING

    complete = _page(
        url="https://example.com/",
        headers={
            "Content-Security-Policy": "default-src 'self'; frame-ancestors 'none'",
            "Strict-Transport-Security": "max-age=31536000",
            "X-Frame-Options": "DENY",
            "X-Content-Type-Options": "nosniff",
            "Referrer-Policy": "no-referrer",
            "Permissions-Policy": "geolocation=()",
        },
    )
    assert check_security_headers(complete, "https", is_local=False, stack=None) == []


def test_server_header_version_warning_vs_no_version_info() -> None:
    """3. 'Server: nginx/1.14.0' gives WARNING; 'Server: nginx' gives INFO."""
    with_ver = check_info_leaks(_page(headers={"Server": "nginx/1.14.0"}), stack=None)
    without_ver = check_info_leaks(_page(headers={"Server": "nginx"}), stack=None)

    assert len(with_ver) == 1 and with_ver[0].level == Severity.WARNING
    assert len(without_ver) == 1 and without_ver[0].level == Severity.INFO


def test_cookie_flags_warning_vs_clean() -> None:
    """4. 'sid=abc' gives WARNING; 'sid=abc; HttpOnly; Secure; SameSite=Lax' gives none."""
    bad = check_cookies(_page(raw_cookies=["sid=abc"]), effective_scheme="https", stack=None)
    good = check_cookies(
        _page(raw_cookies=["sid=abc; HttpOnly; Secure; SameSite=Lax"]),
        effective_scheme="https",
        stack=None,
    )

    assert len(bad) == 1 and bad[0].level == Severity.WARNING
    assert good == []


def test_exposed_env_git_head_soft_404_and_all_200_site() -> None:
    """5-7. Real .env/.git/HEAD -> DANGER; soft-404 / random text / all-200 HTML -> no DANGER."""
    soft_404_html = b"<html><body>Custom Not Found</body></html>"

    # Case 5a & 6a: Real .env and .git/HEAD exposed -> DANGER.
    def exposed_fetch(method: str, url: str, max_bytes: int = MAX_PROBE_BYTES) -> PageResult:
        if "/_guard_nonexistent_" in url:
            return _page(url=url, status_code=200, headers={"Content-Type": "text/html"}, body=soft_404_html)
        if url.endswith("/.env"):
            return _page(url=url, status_code=200, body=b"DB_PASS=123\n")
        if url.endswith("/.git/HEAD"):
            return _page(url=url, status_code=200, body=b"ref: refs/heads/main\n")
        return _page(url=url, status_code=404, body=b"Not Found")

    client = MagicMock()
    client.fetch.side_effect = exposed_fetch
    res_exposed = check_exposed_files("https://example.com/", client, stack=None)
    by_key = {f.key: f for f in res_exposed}
    assert by_key["exposed-env"].level == Severity.DANGER
    assert by_key["exposed-git-HEAD"].level == Severity.DANGER

    # Case 5b & 6b & 7: soft-404 HTML for every path (plus random text on .git/HEAD) -> no DANGER.
    def all_200_fetch(method: str, url: str, max_bytes: int = MAX_PROBE_BYTES) -> PageResult:
        if url.endswith("/.git/HEAD"):
            return _page(url=url, status_code=200, body=b"just some random non-git text")
        return _page(url=url, status_code=200, headers={"Content-Type": "text/html"}, body=soft_404_html)

    client.fetch.side_effect = all_200_fetch
    res_all_200 = check_exposed_files("https://example.com/", client, stack=None)
    assert not any(f.level == Severity.DANGER for f in res_all_200)
    assert "exposed-env" not in {f.key for f in res_all_200}
    assert "exposed-git-HEAD" not in {f.key for f in res_all_200}


def test_all_200_identical_html_site_no_exposed_danger(
    capsys: pytest.CaptureFixture[str],
) -> None:
    """7. A site returning 200 with identical HTML for EVERY path gives no exposed-file DANGER."""
    identical_html = b"<html><body><h1>Welcome SPA</h1></body></html>"

    def fake_request(
        self,
        method: str,
        url: str,
        timeout: int = 8,
        allow_redirects: bool = False,
        stream: bool = True,
        headers: dict[str, str] | None = None,
    ) -> MagicMock:
        return _fake_http_response(
            200,
            {"Content-Type": "text/html"},
            [identical_html],
        )

    with patch("modules.web.time.sleep"):
        with patch("modules.web.requests.Session.request", new=fake_request):
            exit_code = guard.main(["web", "http://127.0.0.1:8000", "--json"])

    assert exit_code == 0
    parsed = json.loads(capsys.readouterr().out)
    exposed = [f for f in parsed["findings"] if f["key"].startswith("exposed-")]
    assert exposed == []


def test_cors_evil_origin_with_credentials_danger() -> None:
    """8. CORS reflecting evil origin with credentials true is DANGER."""
    client = MagicMock()
    client.fetch.return_value = _page(
        headers={
            "Access-Control-Allow-Origin": "https://evil.example.com",
            "Access-Control-Allow-Credentials": "true",
        }
    )
    findings = check_cors("https://example.com/", client, stack=None)
    assert len(findings) == 1
    assert findings[0].level == Severity.DANGER
    _, kwargs = client.fetch.call_args
    assert kwargs["headers"] == {"Origin": "https://evil.example.com"}


def test_directory_listing_mixed_content_http_password_and_options_trace() -> None:
    """9-12. Directory listing, mixed content script, HTTP password input, OPTIONS TRACE."""
    # 9. Index of / -> directory listing WARNING.
    dir_client = MagicMock()
    dir_client.fetch.return_value = _page(status_code=404)
    dir_findings = check_directory_listing(
        "https://example.com/",
        _page(body=b"<html><body><h1>Index of /</h1></body></html>"),
        dir_client,
        stack=None,
    )
    assert len(dir_findings) == 1 and dir_findings[0].level == Severity.WARNING

    # 10. HTTPS page with http:// script -> mixed content WARNING.
    https_mixed = _page(
        url="https://example.com/",
        body=b'<script src="http://x.com/a.js"></script>',
    )
    mixed_res = check_mixed_content_and_scripts(https_mixed, "https", is_local=False)
    assert any(f.key == "mixed-content" and f.level == Severity.WARNING for f in mixed_res)

    # 11. Password input on non-local http:// page -> DANGER.
    http_login = _page(
        url="http://example.com/",
        body=b'<form><input type="password" name="pw"></form>',
    )
    pw_res = check_mixed_content_and_scripts(http_login, "http", is_local=False)
    assert any(f.key == "http-password-input" and f.level == Severity.DANGER for f in pw_res)

    # 12. OPTIONS Allow: GET, TRACE -> WARNING.
    opt_client = MagicMock()
    opt_client.fetch.return_value = _page(headers={"Allow": "GET, TRACE"})
    method_res = check_http_methods("https://example.com/", opt_client, stack=None)
    assert len(method_res) == 1 and method_res[0].level == Severity.WARNING


def test_ownership_gate_and_local_ips_allowed(capsys: pytest.CaptureFixture[str]) -> None:
    """13-14. Remote host refused (exit 2, 0 requests); 127.0.0.1 and 192.168.1.5 allowed."""
    with patch("modules.web.requests.Session.request") as mock_req:
        code_refused = guard.main(["web", "https://example.com"])
    assert code_refused == 2
    mock_req.assert_not_called()
    capsys.readouterr()

    for host in ("http://127.0.0.1:8000", "http://192.168.1.5:8000"):
        with patch("modules.web.time.sleep"):
            with patch(
                "modules.web.requests.Session.request",
                return_value=_fake_http_response(404 if False else 200, {}, [b"<html>ok</html>"]),
            ) as mock_local_req:
                code_local = guard.main(["web", host, "--json"])
        assert code_local == 0
        assert mock_local_req.call_count >= 1
        capsys.readouterr()


def test_connection_error_exit_code_2_and_check_exception_isolation(
    capsys: pytest.CaptureFixture[str],
) -> None:
    """15-16. ConnectionError -> exit code 2; one failing check does not stop others."""
    with patch(
        "modules.web.requests.Session.request",
        side_effect=requests.exceptions.ConnectionError("refused"),
    ):
        code_err = guard.main(["web", "http://127.0.0.1:9999"])
    assert code_err == 2
    capsys.readouterr()

    with patch("modules.web.time.sleep"):
        with patch("modules.web.check_cors", side_effect=RuntimeError("boom")):
            with patch(
                "modules.web.requests.Session.request",
                return_value=_fake_http_response(200, {}, [b"<html>ok</html>"]),
            ):
                code_ok = guard.main(["web", "http://127.0.0.1:8000", "--json"])
    assert code_ok == 0
    parsed = json.loads(capsys.readouterr().out)
    # Other checks (like missing security headers) still produced findings.
    assert len(parsed["findings"]) > 0


def test_request_count_cap_stable_ids_stack_fixes_json_and_save(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    """17-20. <=30 requests per run; identical IDs; --stack nginx/express; --json & --save."""
    def fake_request(
        method: str,
        url: str,
        timeout: int = 8,
        allow_redirects: bool = False,
        stream: bool = True,
        headers: dict[str, str] | None = None,
    ) -> MagicMock:
        if method == "OPTIONS":
            return _fake_http_response(200, {"Allow": "GET, OPTIONS"})
        if url in (
            "https://example.com",
            "https://example.com/",
            "http://127.0.0.1:8000",
            "http://127.0.0.1:8000/",
        ):
            return _fake_http_response(200, {}, [b"<html><body>Hi</body></html>"])
        return _fake_http_response(404, {}, [b"Not Found"])

    with patch("modules.web.time.sleep"):
        with patch("modules.web.get_reports_dir", return_value=tmp_path):
            with patch("modules.web.check_tls", return_value=[]):
                with patch("modules.web.requests.Session.request", side_effect=fake_request) as mock_req:
                    c1 = guard.main(["web", "https://example.com", "--yes-i-own-this", "--json", "--save"])
                    run1 = json.loads(capsys.readouterr().out)
                    calls_run1 = mock_req.call_count

                    c_same = guard.main(["web", "https://example.com", "--yes-i-own-this", "--json"])
                    run_same = json.loads(capsys.readouterr().out)

                    c_nginx = guard.main(["web", "http://127.0.0.1:8000", "--stack", "nginx", "--json"])
                    run_nginx = json.loads(capsys.readouterr().out)

                    c_express = guard.main(["web", "http://127.0.0.1:8000", "--stack", "express", "--json"])
                    run_express = json.loads(capsys.readouterr().out)

    assert c1 == 0 and c_same == 0 and c_nginx == 0 and c_express == 0
    # 17. Total requests (actual HTTP calls and metadata) <= 30.
    assert calls_run1 <= 30
    assert run1["meta"]["requests_sent"] <= MAX_REQUESTS

    # 18. Finding IDs identical across two runs of the exact same input.
    assert [f["id"] for f in run1["findings"]] == [f["id"] for f in run_same["findings"]]
    assert all(f["id"].startswith("WEB-") for f in run1["findings"])

    # 19. Stack-specific fix text.
    csp_nginx = next(f for f in run_nginx["findings"] if f["key"] == "header-missing-csp")
    csp_express = next(f for f in run_express["findings"] if f["key"] == "header-missing-csp")
    assert "add_header" in csp_nginx["fix"]
    assert "helmet" in csp_express["fix"]

    # 20. --save writes a valid JSON file into tmp_path.
    saved = list(tmp_path.glob("web-*.json"))
    assert len(saved) == 1
    saved_payload = json.loads(saved[0].read_text(encoding="utf-8"))
    assert saved_payload["meta"]["url"] == "https://example.com"


def test_tls_and_client_safety_helpers() -> None:
    """Extra coverage for TLS cert checks, redirects, User-Agent, and byte limits."""
    with patch("modules.web.socket.create_connection", side_effect=ssl.SSLCertVerificationError("expired")):
        tls_err = check_tls("example.com", 443, "https", is_local=False, timeout=5)
    assert len(tls_err) == 1 and tls_err[0].level == Severity.DANGER

    client = _WebClient("example.com", timeout=5)
    assert client.session.headers["User-Agent"] == USER_AGENT
    big = _fake_http_response(200, {}, [b"X" * (MAX_PAGE_BYTES + 1024)])
    with patch("modules.web.time.sleep"):
        with patch.object(client.session, "request", return_value=big):
            page = client.fetch("GET", "https://example.com/", max_bytes=MAX_PAGE_BYTES)
    assert page is not None and len(page.body_bytes) == MAX_PAGE_BYTES

    res_http = check_https("http://example.com/", _page(url="http://example.com/"), MagicMock(), False, None)
    assert len(res_http) == 1 and res_http[0].level == Severity.WARNING
