"""Passive, defensive web security checker for websites you own."""

from __future__ import annotations

import ipaddress
import json
import re
import secrets
import socket
import ssl
import time
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path
from urllib.parse import urljoin, urlparse

import requests
from rich.console import Console
from rich.table import Table
from rich.text import Text

from modules.findings import (
    Finding,
    calculate_score,
    create_finding,
    get_score_color,
    group_findings,
)
from modules.scan import get_reports_dir
from modules.utils import (
    SEVERITY_COLORS,
    SEVERITY_PRIORITY,
    Severity,
    console,
    format_flag,
)

USER_AGENT = "guard-scanner/1.0 (personal security check)"
REQUEST_DELAY_SECONDS = 0.2
MAX_REQUESTS = 30
MAX_PAGE_BYTES = 200 * 1024
MAX_PROBE_BYTES = 2 * 1024
MAX_REDIRECTS = 5
WEB_STACKS: tuple[str, ...] = ("nginx", "apache", "express", "flask")

# Stack-specific fix snippets for common headers and misconfigurations.
STACK_FIXES: dict[str, dict[str, str]] = {
    "csp": {
        "nginx": 'add_header Content-Security-Policy "default-src \'self\'" always;',
        "apache": 'Header always set Content-Security-Policy "default-src \'self\'"',
        "express": "app.use(helmet())  (npm i helmet)",
        "flask": "@app.after_request adding Content-Security-Policy to the response",
    },
    "hsts": {
        "nginx": 'add_header Strict-Transport-Security "max-age=31536000; includeSubDomains" always;',
        "apache": 'Header always set Strict-Transport-Security "max-age=31536000; includeSubDomains"',
        "express": "app.use(helmet.hsts({ maxAge: 31536000 }))  (npm i helmet)",
        "flask": "@app.after_request adding Strict-Transport-Security to the response",
    },
    "clickjacking": {
        "nginx": 'add_header X-Frame-Options "SAMEORIGIN" always;',
        "apache": 'Header always set X-Frame-Options "SAMEORIGIN"',
        "express": "app.use(helmet.frameguard({ action: 'sameorigin' }))  (npm i helmet)",
        "flask": "@app.after_request adding X-Frame-Options: SAMEORIGIN to the response",
    },
    "nosniff": {
        "nginx": 'add_header X-Content-Type-Options "nosniff" always;',
        "apache": 'Header always set X-Content-Type-Options "nosniff"',
        "express": "app.use(helmet.noSniff())  (npm i helmet)",
        "flask": "@app.after_request adding X-Content-Type-Options: nosniff to the response",
    },
    "referrer": {
        "nginx": 'add_header Referrer-Policy "strict-origin-when-cross-origin" always;',
        "apache": 'Header always set Referrer-Policy "strict-origin-when-cross-origin"',
        "express": "app.use(helmet.referrerPolicy({ policy: 'strict-origin-when-cross-origin' }))  (npm i helmet)",
        "flask": "@app.after_request adding Referrer-Policy to the response",
    },
    "permissions": {
        "nginx": 'add_header Permissions-Policy "geolocation=(), microphone=(), camera=()" always;',
        "apache": 'Header always set Permissions-Policy "geolocation=(), microphone=(), camera=()"',
        "express": "res.setHeader('Permissions-Policy', 'geolocation=()') in middleware",
        "flask": "@app.after_request adding Permissions-Policy to the response",
    },
    "server_leak": {
        "nginx": "server_tokens off;",
        "apache": "ServerTokens Prod  and  ServerSignature Off",
        "express": "app.disable('x-powered-by')",
        "flask": "Configure reverse proxy (server_tokens off) to hide server version headers",
    },
    "cookies": {
        "nginx": "proxy_cookie_flags ~ httponly secure samesite=lax;",
        "apache": "Header edit Set-Cookie ^(.*)$ $1;HttpOnly;Secure;SameSite=Lax",
        "express": "res.cookie(name, val, { httpOnly: true, secure: true, sameSite: 'lax' })",
        "flask": "Set SESSION_COOKIE_HTTPONLY=True, SESSION_COOKIE_SECURE=True, SESSION_COOKIE_SAMESITE='Lax'",
    },
    "cors": {
        "nginx": "add_header Access-Control-Allow-Origin 'https://your-trusted-origin.example';",
        "apache": "Header set Access-Control-Allow-Origin 'https://your-trusted-origin.example'",
        "express": "app.use(cors({ origin: 'https://your-trusted-origin.example' }))",
        "flask": "CORS(app, origins=['https://your-trusted-origin.example'])",
    },
    "exposed_files": {
        "nginx": "location ~ /\\.(env|git|DS_Store) { deny all; return 404; }",
        "apache": 'RedirectMatch 404 /\\.(env|git|DS_Store)',
        "express": "Block dotfiles in static middleware: express.static('public', { dotfiles: 'deny' })",
        "flask": "Ensure sensitive files and backups are stored outside the web root",
    },
    "dir_listing": {
        "nginx": "autoindex off;",
        "apache": "Options -Indexes",
        "express": "Remove directory-listing middleware (serve-index)",
        "flask": "Disable auto-indexing in the reverse proxy (autoindex off)",
    },
    "methods": {
        "nginx": "if ($request_method !~ ^(GET|HEAD|POST|OPTIONS)$) { return 405; }",
        "apache": "TraceEnable off",
        "express": "Reject unexpected HTTP methods in router or reverse proxy",
        "flask": "TraceEnable off in reverse proxy and restrict route methods",
    },
}

# Probes: (path, level, category, title, detail)
EXPOSED_FILE_PROBES: tuple[tuple[str, Severity, str, str, str], ...] = (
    (
        "/.env",
        Severity.DANGER,
        "env",
        "Exposed .env file",
        "Attackers can read database passwords, API keys, and application secrets.",
    ),
    (
        "/.git/HEAD",
        Severity.DANGER,
        "git_head",
        "Exposed .git/HEAD file",
        "Attackers may download your Git repository history and source code.",
    ),
    (
        "/.git/config",
        Severity.DANGER,
        "git_config",
        "Exposed .git/config file",
        "Attackers can inspect repository remotes and potentially download source code.",
    ),
    (
        "/backup.zip",
        Severity.DANGER,
        "non_html",
        "Exposed backup archive (/backup.zip)",
        "Attackers can download full site backups containing source code or user data.",
    ),
    (
        "/backup.sql",
        Severity.DANGER,
        "non_html",
        "Exposed SQL backup (/backup.sql)",
        "Attackers can download raw database dumps with user records and credentials.",
    ),
    (
        "/db.sql",
        Severity.DANGER,
        "non_html",
        "Exposed SQL dump (/db.sql)",
        "Attackers can download raw database dumps with user records and credentials.",
    ),
    (
        "/dump.sql",
        Severity.DANGER,
        "non_html",
        "Exposed SQL dump (/dump.sql)",
        "Attackers can download raw database dumps with user records and credentials.",
    ),
    (
        "/site.zip",
        Severity.DANGER,
        "non_html",
        "Exposed site archive (/site.zip)",
        "Attackers can download site archives containing source code and secrets.",
    ),
    (
        "/wp-config.php.bak",
        Severity.DANGER,
        "non_html",
        "Exposed WordPress config backup (/wp-config.php.bak)",
        "Attackers can read plaintext database credentials and security salts.",
    ),
    (
        "/phpinfo.php",
        Severity.WARNING,
        "phpinfo",
        "Exposed phpinfo.php page",
        "Attackers can read PHP versions, extensions, and server paths to plan attacks.",
    ),
    (
        "/server-status",
        Severity.WARNING,
        "server_status",
        "Exposed Apache /server-status page",
        "Attackers can view active client requests, URLs, and server internals.",
    ),
    (
        "/.DS_Store",
        Severity.WARNING,
        "status_200",
        "Exposed .DS_Store file",
        "Attackers can enumerate hidden files and folder names on the server.",
    ),
    (
        "/composer.json",
        Severity.WARNING,
        "non_html",
        "Exposed composer.json file",
        "Attackers can see exact PHP dependency versions to find known vulnerabilities.",
    ),
    (
        "/package.json",
        Severity.WARNING,
        "non_html",
        "Exposed package.json file",
        "Attackers can see exact Node.js dependency versions to find known vulnerabilities.",
    ),
    (
        "/admin",
        Severity.INFO,
        "status_200",
        "Public /admin endpoint reachable",
        "An exposed admin panel may be targeted by credential stuffing if unprotected.",
    ),
    (
        "/login",
        Severity.INFO,
        "status_200",
        "Public /login endpoint reachable",
        "Ensure login pages enforce strong passwords and rate limiting.",
    ),
    (
        "/wp-login.php",
        Severity.INFO,
        "status_200",
        "Public /wp-login.php endpoint reachable",
        "WordPress login endpoints are commonly targeted by brute-force bots.",
    ),
)

TAG_WITH_HTTP_SRC_RE = re.compile(
    r"<(?:script|img|link|iframe)\b[^>]*(?:src|href)\s*=\s*['\"]http://[^'\"]+['\"]",
    re.IGNORECASE,
)
SCRIPT_TAG_RE = re.compile(r"<script\b([^>]*)>", re.IGNORECASE)
SCRIPT_SRC_RE = re.compile(r"\bsrc\s*=\s*['\"]([^'\"]+)['\"]", re.IGNORECASE)
INTEGRITY_ATTR_RE = re.compile(r"\bintegrity\s*=", re.IGNORECASE)
PASSWORD_INPUT_RE = re.compile(
    r"<input\b[^>]*\btype\s*=\s*['\"]?password['\"]?",
    re.IGNORECASE,
)
VERSION_RE = re.compile(r"(?:\d+\.\d+|/\d+)")
ENV_LINE_RE = re.compile(r"^[A-Z0-9_]{2,}=.+$", re.MULTILINE)


@dataclass(slots=True)
class PageResult:
    """Lightweight response container holding capped body bytes."""

    url: str
    status_code: int
    headers: dict[str, str]
    raw_set_cookies: list[str]
    body_bytes: bytes
    elapsed_ms: float

    @property
    def text(self) -> str:
        """Decode captured bytes safely as UTF-8."""
        return self.body_bytes.decode("utf-8", errors="ignore")


def format_stack_fix(stack: str | None, category: str, fallback: str = "") -> str:
    """Format a paste-ready fix line for the requested stack (or nginx + express)."""
    fixes = STACK_FIXES.get(category)
    if not fixes:
        return fallback
    if stack is not None and stack in fixes:
        return f"{stack}: {fixes[stack]}"
    return f"nginx: {fixes['nginx']} | express: {fixes['express']}"


def normalize_url(raw_url: str) -> str:
    """Ensure URL has a scheme and valid host."""
    cleaned = raw_url.strip()
    if not cleaned:
        raise ValueError("URL cannot be empty")
    if "://" not in cleaned:
        host_part = cleaned.split("/", 1)[0].split(":", 1)[0]
        scheme = "http" if is_local_host(host_part) else "https"
        cleaned = f"{scheme}://{cleaned}"

    parsed = urlparse(cleaned)
    if parsed.scheme not in ("http", "https") or not parsed.hostname:
        raise ValueError(f"Invalid URL: {raw_url}")
    return cleaned


def is_local_host(hostname: str) -> bool:
    """Return True for localhost, 127.x, ::1, or private LAN IP addresses."""
    clean = hostname.strip().strip("[]").lower()
    if not clean:
        return False
    if clean in ("localhost", "localhost.localdomain") or clean.endswith(".localhost"):
        return True
    try:
        ip_obj = ipaddress.ip_address(clean)
    except ValueError:
        return False
    mapped = getattr(ip_obj, "ipv4_mapped", None)
    check_ip = mapped if mapped is not None else ip_obj
    return check_ip.is_loopback or check_ip.is_private or check_ip.is_link_local


def _extract_set_cookies(resp: requests.Response) -> list[str]:
    """Extract individual Set-Cookie header strings safely."""
    raw = getattr(resp, "raw", None)
    raw_headers = getattr(raw, "headers", None)
    if raw_headers is not None and hasattr(raw_headers, "getlist"):
        values = raw_headers.getlist("Set-Cookie")
        if values:
            return [str(v) for v in values]

    header_val = resp.headers.get("Set-Cookie")
    if not header_val:
        return []
    # Split combined Set-Cookie headers without breaking Expires=Wed, ... dates.
    return [part.strip() for part in re.split(r", (?=[^;,\s]+=)", header_val) if part.strip()]


def _read_body_bytes(resp: requests.Response, max_bytes: int) -> bytes:
    """Stream up to max_bytes from a response without loading large payloads."""
    chunks: list[bytes] = []
    total = 0
    iter_fn = getattr(resp, "iter_content", None)
    if callable(iter_fn):
        try:
            for chunk in iter_fn(chunk_size=min(4096, max_bytes)):
                if not isinstance(chunk, (bytes, bytearray)):
                    break
                remaining = max_bytes - total
                if remaining <= 0:
                    break
                chunks.append(bytes(chunk[:remaining]))
                total += min(len(chunk), remaining)
                if total >= max_bytes:
                    break
        except TypeError:
            pass
    if chunks:
        return b"".join(chunks)

    raw_content = getattr(resp, "content", b"")
    if isinstance(raw_content, (bytes, bytearray)):
        return bytes(raw_content[:max_bytes])
    text_val = getattr(resp, "text", "")
    if isinstance(text_val, str):
        return text_val.encode("utf-8", errors="ignore")[:max_bytes]
    return b""


class _WebClient:
    """Passive, rate-limited HTTP client capped at MAX_REQUESTS."""

    def __init__(self, base_host: str, timeout: int = 8) -> None:
        self.base_host = base_host.lower()
        self.timeout = timeout
        self.request_count = 0
        self.session = requests.Session()
        self.session.headers.update({"User-Agent": USER_AGENT})

    def fetch(
        self,
        method: str,
        url: str,
        max_bytes: int = MAX_PROBE_BYTES,
        headers: dict[str, str] | None = None,
        follow_same_domain: bool = True,
    ) -> PageResult | None:
        """Perform a GET/OPTIONS request respecting delay, budget, and redirect rules."""
        if method not in ("GET", "OPTIONS"):
            raise ValueError(f"Unsupported passive method: {method}")

        current_url = url
        for _ in range(MAX_REDIRECTS + 1):
            if self.request_count >= MAX_REQUESTS:
                return None
            if self.request_count > 0:
                time.sleep(REQUEST_DELAY_SECONDS)
            self.request_count += 1

            start = time.perf_counter()
            resp = self.session.request(
                method=method,
                url=current_url,
                timeout=self.timeout,
                allow_redirects=False,
                stream=True,
                headers=headers,
            )
            try:
                elapsed_ms = (time.perf_counter() - start) * 1000.0
                if (
                    follow_same_domain
                    and resp.status_code in (301, 302, 303, 307, 308)
                    and resp.headers.get("Location")
                ):
                    next_url = urljoin(current_url, resp.headers["Location"])
                    next_host = (urlparse(next_url).hostname or "").lower()
                    if next_host == self.base_host:
                        current_url = next_url
                        continue

                body_bytes = _read_body_bytes(resp, max_bytes=max_bytes)
                norm_headers = {k.lower(): str(v) for k, v in resp.headers.items()}
                return PageResult(
                    url=current_url,
                    status_code=int(resp.status_code),
                    headers=norm_headers,
                    raw_set_cookies=_extract_set_cookies(resp),
                    body_bytes=body_bytes,
                    elapsed_ms=elapsed_ms,
                )
            finally:
                close_fn = getattr(resp, "close", None)
                if callable(close_fn):
                    close_fn()

        return None


def check_https(
    target_url: str,
    main_page: PageResult,
    client: _WebClient,
    is_local: bool,
    stack: str | None,
) -> list[Finding]:
    """2. Check whether HTTP redirects to HTTPS on non-local hosts."""
    if is_local:
        if urlparse(main_page.url).scheme == "http":
            return [
                create_finding(
                    area="web",
                    level=Severity.INFO,
                    title="Local HTTP target (HTTPS not enabled)",
                    detail="Local development server uses plain HTTP, which is fine locally but unsafe in production.",
                    fix="Use HTTPS with a valid certificate before deploying publicly.",
                    key="https-local-http",
                    ref="A02:2021 Cryptographic Failures",
                )
            ]
        return []

    parsed_initial = urlparse(target_url)
    if parsed_initial.scheme == "http":
        if urlparse(main_page.url).scheme != "https":
            return [
                create_finding(
                    area="web",
                    level=Severity.WARNING,
                    title="HTTP does not redirect to HTTPS",
                    detail="Attackers on the same network can read or modify unencrypted HTTP traffic.",
                    fix=format_stack_fix(
                        stack,
                        "hsts",
                        "Redirect all port 80 traffic to https://",
                    ),
                    key="https-no-redirect",
                    ref="A02:2021 Cryptographic Failures",
                )
            ]
        return []

    # Target started with https://; probe http:// once without following redirects.
    http_url = parsed_initial._replace(scheme="http").geturl()
    try:
        probe = client.fetch("GET", http_url, max_bytes=MAX_PROBE_BYTES, follow_same_domain=False)
    except (requests.RequestException, OSError):
        return []

    if probe is None:
        return []
    location = probe.headers.get("location", "")
    redirects_to_https = probe.status_code in (301, 302, 303, 307, 308) and location.lower().startswith("https://")
    if not redirects_to_https:
        return [
            create_finding(
                area="web",
                level=Severity.WARNING,
                title="HTTP does not redirect to HTTPS",
                detail="Visitors typing the domain without https:// may stay on unencrypted HTTP, exposing traffic to interception.",
                fix="Redirect HTTP (port 80) permanently to HTTPS (port 443).",
                key="https-no-redirect",
                ref="A02:2021 Cryptographic Failures",
            )
        ]
    return []


def check_tls(
    host: str,
    port: int,
    effective_scheme: str,
    is_local: bool,
    timeout: int,
) -> list[Finding]:
    """3. Inspect TLS certificate validity, expiration, and protocol version."""
    if is_local or effective_scheme != "https":
        return []

    findings: list[Finding] = []
    ctx = ssl.create_default_context()
    try:
        with socket.create_connection((host, port), timeout=timeout) as sock:
            with ctx.wrap_socket(sock, server_hostname=host) as ssock:
                cert = ssock.getpeercert() or {}
                protocol = ssock.version() or ""
    except ssl.SSLCertVerificationError as exc:
        return [
            create_finding(
                area="web",
                level=Severity.DANGER,
                title="TLS certificate invalid or hostname mismatch",
                detail=f"Browsers cannot verify the server identity ({exc}), enabling man-in-the-middle attacks.",
                fix="Install a valid TLS certificate matching this domain (e.g. via Let's Encrypt).",
                key="tls-invalid-cert",
                ref="A02:2021 Cryptographic Failures",
            )
        ]
    except (ssl.SSLError, OSError, TimeoutError):
        return []

    not_after = cert.get("notAfter")
    if isinstance(not_after, str) and not_after:
        try:
            expiry_ts = ssl.cert_time_to_seconds(not_after)
            days_left = (expiry_ts - time.time()) / 86400.0
            if days_left < 0:
                findings.append(
                    create_finding(
                        area="web",
                        level=Severity.DANGER,
                        title="TLS certificate is expired",
                        detail="An expired certificate triggers security warnings and weakens trust in encrypted connections.",
                        fix="Renew the TLS certificate immediately.",
                        key="tls-expired-cert",
                        ref="A02:2021 Cryptographic Failures",
                    )
                )
            elif days_left < 30:
                findings.append(
                    create_finding(
                        area="web",
                        level=Severity.WARNING,
                        title="TLS certificate expires soon",
                        detail=f"The certificate expires in under 30 days ({int(days_left)} days left) and may cause outages.",
                        fix="Renew the TLS certificate before expiration.",
                        key="tls-expiring-soon",
                        ref="A02:2021 Cryptographic Failures",
                    )
                )
        except ValueError:
            pass

    if protocol in ("SSLv2", "SSLv3", "TLSv1", "TLSv1.1"):
        findings.append(
            create_finding(
                area="web",
                level=Severity.WARNING,
                title=f"Weak TLS protocol negotiated ({protocol})",
                detail="Old TLS versions have known cryptographic weaknesses that attackers can exploit.",
                fix="Disable TLS 1.0/1.1 and allow only TLS 1.2 and TLS 1.3.",
                key="tls-weak-protocol",
                ref="A02:2021 Cryptographic Failures",
            )
        )

    return findings


def check_security_headers(
    main_page: PageResult,
    effective_scheme: str,
    is_local: bool,
    stack: str | None,
) -> list[Finding]:
    """4. Check key HTTP security headers on the main page."""
    headers = main_page.headers
    findings: list[Finding] = []

    csp = headers.get("content-security-policy", "")
    if not csp:
        findings.append(
            create_finding(
                area="web",
                level=Severity.WARNING,
                title="Missing Content-Security-Policy header",
                detail="Without CSP, attackers who inject scripts can run arbitrary JavaScript in users' browsers.",
                fix=format_stack_fix(stack, "csp"),
                key="header-missing-csp",
                ref="A05:2021 Security Misconfiguration / A03:2021 Injection",
            )
        )
    else:
        lower_csp = csp.lower()
        has_bare_star = bool(re.search(r"(?:^|[\s;])\*(?:$|[\s;])", lower_csp))
        if "'unsafe-inline'" in lower_csp or "'unsafe-eval'" in lower_csp or has_bare_star:
            findings.append(
                create_finding(
                    area="web",
                    level=Severity.INFO,
                    title="Weak Content-Security-Policy directives",
                    detail="Allowing 'unsafe-inline', 'unsafe-eval', or '*' weakens XSS protections.",
                    fix=format_stack_fix(stack, "csp"),
                    key="header-weak-csp",
                    ref="A05:2021 Security Misconfiguration / A03:2021 Injection",
                )
            )

    if not is_local and effective_scheme == "https" and "strict-transport-security" not in headers:
        findings.append(
            create_finding(
                area="web",
                level=Severity.WARNING,
                title="Missing Strict-Transport-Security header",
                detail="Without HSTS, attackers can downgrade a user's initial connection to plain HTTP.",
                fix=format_stack_fix(stack, "hsts"),
                key="header-missing-hsts",
                ref="A02:2021 Cryptographic Failures",
            )
        )

    has_xfo = "x-frame-options" in headers
    has_frame_ancestors = "frame-ancestors" in csp.lower()
    if not has_xfo and not has_frame_ancestors:
        findings.append(
            create_finding(
                area="web",
                level=Severity.WARNING,
                title="Missing clickjacking protection",
                detail="Attackers can embed your site in a hidden iframe to trick users into clicking unintended buttons.",
                fix=format_stack_fix(stack, "clickjacking"),
                key="header-missing-clickjacking",
                ref="A05:2021 Security Misconfiguration",
            )
        )

    nosniff = headers.get("x-content-type-options", "").lower()
    if nosniff != "nosniff":
        findings.append(
            create_finding(
                area="web",
                level=Severity.WARNING,
                title="Missing X-Content-Type-Options: nosniff",
                detail="Browsers may MIME-sniff uploaded files as executable scripts, enabling XSS.",
                fix=format_stack_fix(stack, "nosniff"),
                key="header-missing-nosniff",
                ref="A05:2021 Security Misconfiguration",
            )
        )

    if "referrer-policy" not in headers:
        findings.append(
            create_finding(
                area="web",
                level=Severity.INFO,
                title="Missing Referrer-Policy header",
                detail="Sensitive URL paths or tokens could leak to third-party sites in Referer headers.",
                fix=format_stack_fix(stack, "referrer"),
                key="header-missing-referrer-policy",
                ref="A05:2021 Security Misconfiguration",
            )
        )

    if "permissions-policy" not in headers:
        findings.append(
            create_finding(
                area="web",
                level=Severity.INFO,
                title="Missing Permissions-Policy header",
                detail="Without Permissions-Policy, embedded scripts or frames may request powerful browser features.",
                fix=format_stack_fix(stack, "permissions"),
                key="header-missing-permissions-policy",
                ref="A05:2021 Security Misconfiguration",
            )
        )

    return findings


def check_info_leaks(main_page: PageResult, stack: str | None) -> list[Finding]:
    """5. Check Server, X-Powered-By, and X-AspNet-Version headers for version leaks."""
    findings: list[Finding] = []
    for header_name in ("server", "x-powered-by", "x-aspnet-version"):
        value = main_page.headers.get(header_name, "").strip()
        if not value:
            continue
        has_version = bool(VERSION_RE.search(value))
        if has_version:
            findings.append(
                create_finding(
                    area="web",
                    level=Severity.WARNING,
                    title=f"Header '{header_name}' leaks version ({value})",
                    detail="Attackers can look up known CVEs for the exact software version shown.",
                    fix=format_stack_fix(stack, "server_leak"),
                    key=f"leak-{header_name}-version",
                    ref="A06:2021 Vulnerable and Outdated Components",
                )
            )
        else:
            findings.append(
                create_finding(
                    area="web",
                    level=Severity.INFO,
                    title=f"Header '{header_name}' reveals technology ({value})",
                    detail="Revealing backend technology helps attackers narrow down targeted probes.",
                    fix=format_stack_fix(stack, "server_leak"),
                    key=f"leak-{header_name}",
                    ref="A06:2021 Vulnerable and Outdated Components",
                )
            )
    return findings


def check_cookies(
    main_page: PageResult,
    effective_scheme: str,
    stack: str | None,
) -> list[Finding]:
    """6. Check Set-Cookie headers for HttpOnly, Secure (https), and SameSite flags."""
    missing_by_cookie: dict[str, set[str]] = {}
    for raw_cookie in main_page.raw_set_cookies:
        parts = [p.strip() for p in raw_cookie.split(";") if p.strip()]
        if not parts or "=" not in parts[0]:
            continue
        cookie_name = parts[0].split("=", 1)[0].strip()
        if not cookie_name:
            continue
        attrs = {p.split("=", 1)[0].strip().lower() for p in parts[1:]}

        missing = missing_by_cookie.setdefault(cookie_name, set())
        if "httponly" not in attrs:
            missing.add("HttpOnly")
        if effective_scheme == "https" and "secure" not in attrs:
            missing.add("Secure")
        if "samesite" not in attrs:
            missing.add("SameSite")

    findings: list[Finding] = []
    for cookie_name, missing_set in missing_by_cookie.items():
        if not missing_set:
            continue
        ordered_missing = [attr for attr in ("HttpOnly", "Secure", "SameSite") if attr in missing_set]
        findings.append(
            create_finding(
                area="web",
                level=Severity.WARNING,
                title=f"Cookie '{cookie_name}' missing {', '.join(ordered_missing)}",
                detail="Missing cookie flags make session cookies easier to steal via XSS, network sniffing, or CSRF.",
                fix=format_stack_fix(stack, "cookies"),
                key=f"cookie-{cookie_name.lower()}",
                ref="A05:2021 / A07:2021 Identification and Authentication Failures",
            )
        )
    return findings


def check_cors(
    target_url: str,
    client: _WebClient,
    stack: str | None,
) -> list[Finding]:
    """7. Send one request with an untrusted Origin header to check CORS policy."""
    evil_origin = "https://evil.example.com"
    try:
        resp = client.fetch(
            "GET",
            target_url,
            max_bytes=MAX_PROBE_BYTES,
            headers={"Origin": evil_origin},
        )
    except (requests.RequestException, OSError):
        return []

    if resp is None:
        return []

    acao = resp.headers.get("access-control-allow-origin", "").strip()
    acac = resp.headers.get("access-control-allow-credentials", "").strip().lower()

    if acao == evil_origin or (acao == "*" and acac == "true"):
        return [
            create_finding(
                area="web",
                level=Severity.DANGER,
                title="Unsafe CORS policy allows arbitrary origins",
                detail="Malicious websites can make authenticated browser requests and read private responses from your users.",
                fix=format_stack_fix(stack, "cors"),
                key="cors-unsafe",
                ref="A01:2021 Broken Access Control",
            )
        ]
    if acao == "*":
        return [
            create_finding(
                area="web",
                level=Severity.INFO,
                title="CORS allows any origin (*)",
                detail="Any website can read public responses without credentials; verify this endpoint has no private data.",
                fix=format_stack_fix(stack, "cors"),
                key="cors-wildcard",
                ref="A01:2021 Broken Access Control",
            )
        ]
    return []


def _matches_soft_404(probe: PageResult, baseline: PageResult | None) -> bool:
    """Return True if probe looks identical to the soft-404 baseline response."""
    if baseline is None or baseline.status_code != 200:
        return False
    if probe.status_code != baseline.status_code:
        return False
    if probe.body_bytes == baseline.body_bytes:
        return True
    return abs(len(probe.body_bytes) - len(baseline.body_bytes)) <= 32 and (
        probe.text[:120] == baseline.text[:120]
    )


def _looks_like_html(probe: PageResult) -> bool:
    """Return True if a response appears to be an HTML page."""
    ctype = probe.headers.get("content-type", "").lower()
    if "text/html" in ctype:
        return True
    snippet = probe.text.lstrip()[:64].lower()
    return snippet.startswith("<!doctype html") or snippet.startswith("<html")


def _probe_matches_rule(probe: PageResult, check_kind: str) -> bool:
    """Verify probe response status and body content match the exposed-file type."""
    if probe.status_code != 200:
        return False
    text = probe.text
    if check_kind == "env":
        return bool(ENV_LINE_RE.search(text))
    if check_kind == "git_head":
        return text.lstrip().startswith("ref:")
    if check_kind == "git_config":
        return "[core]" in text
    if check_kind == "non_html":
        return not _looks_like_html(probe)
    if check_kind == "phpinfo":
        return "phpinfo" in text.lower()
    if check_kind == "server_status":
        return "apache server status" in text.lower()
    if check_kind == "status_200":
        return True
    return False


def check_exposed_files(
    base_url: str,
    client: _WebClient,
    stack: str | None,
) -> list[Finding]:
    """8. Probe sensitive paths using soft-404 baseline filtering and content checks."""
    baseline_path = f"/_guard_nonexistent_{secrets.token_hex(6)}"
    baseline: PageResult | None = None
    try:
        baseline = client.fetch("GET", urljoin(base_url, baseline_path), max_bytes=MAX_PROBE_BYTES)
    except (requests.RequestException, OSError):
        baseline = None

    findings: list[Finding] = []
    for path, level, check_kind, title, detail in EXPOSED_FILE_PROBES:
        try:
            probe = client.fetch("GET", urljoin(base_url, path), max_bytes=MAX_PROBE_BYTES)
        except (requests.RequestException, OSError):
            continue
        if probe is None or _matches_soft_404(probe, baseline):
            continue
        if _probe_matches_rule(probe, check_kind):
            owasp = (
                "A05:2021 Security Misconfiguration / A01:2021 Broken Access Control"
                if level != Severity.INFO
                else "A01:2021 Broken Access Control"
            )
            findings.append(
                create_finding(
                    area="web",
                    level=level,
                    title=title,
                    detail=detail,
                    fix=format_stack_fix(stack, "exposed_files"),
                    key=f"exposed-{path.lstrip('/.').replace('/', '-').replace('.', '-')}",
                    ref=owasp,
                )
            )
    return findings


def check_directory_listing(
    base_url: str,
    main_page: PageResult,
    client: _WebClient,
    stack: str | None,
) -> list[Finding]:
    """9. Check main page and common asset directories for 'Index of /'."""
    findings: list[Finding] = []
    if "Index of /" in main_page.text:
        findings.append(
            create_finding(
                area="web",
                level=Severity.WARNING,
                title="Directory listing enabled on /",
                detail="Attackers can browse all files in this directory and discover backups or sensitive assets.",
                fix=format_stack_fix(stack, "dir_listing"),
                key="dirlist-root",
                ref="A05:2021 Security Misconfiguration",
            )
        )

    for folder in ("/uploads/", "/images/", "/static/"):
        try:
            probe = client.fetch("GET", urljoin(base_url, folder), max_bytes=MAX_PROBE_BYTES)
        except (requests.RequestException, OSError):
            continue
        if probe is not None and probe.status_code == 200 and "Index of /" in probe.text:
            findings.append(
                create_finding(
                    area="web",
                    level=Severity.WARNING,
                    title=f"Directory listing enabled on {folder}",
                    detail="Attackers can browse all files in this folder and discover sensitive uploads.",
                    fix=format_stack_fix(stack, "dir_listing"),
                    key=f"dirlist-{folder.strip('/')}",
                    ref="A05:2021 Security Misconfiguration",
                )
            )
    return findings


def check_mixed_content_and_scripts(
    main_page: PageResult,
    effective_scheme: str,
    is_local: bool,
) -> list[Finding]:
    """10. Check HTML body (first 200 KB) via regex for mixed content, missing SRI, and HTTP passwords."""
    html = main_page.text
    main_host = (urlparse(main_page.url).hostname or "").lower()
    findings: list[Finding] = []

    if effective_scheme == "https" and TAG_WITH_HTTP_SRC_RE.search(html):
        findings.append(
            create_finding(
                area="web",
                level=Severity.WARNING,
                title="Mixed content: http:// resource on HTTPS page",
                detail="Attackers on the network can tamper with unencrypted http:// scripts or frames loaded on an HTTPS page.",
                fix="Change all http:// script, img, link, and iframe URLs to https://.",
                key="mixed-content",
                ref="A02:2021 Cryptographic Failures",
            )
        )

    missing_sri = False
    for match in SCRIPT_TAG_RE.finditer(html):
        attrs = match.group(1)
        src_match = SCRIPT_SRC_RE.search(attrs)
        if not src_match:
            continue
        src = src_match.group(1).strip()
        if src.startswith("//"):
            src_host = (urlparse(f"{effective_scheme}:{src}").hostname or "").lower()
        elif src.startswith(("http://", "https://")):
            src_host = (urlparse(src).hostname or "").lower()
        else:
            src_host = main_host

        if src_host and src_host != main_host and not INTEGRITY_ATTR_RE.search(attrs):
            missing_sri = True
            break

    if missing_sri:
        findings.append(
            create_finding(
                area="web",
                level=Severity.INFO,
                title="External script without integrity (SRI) attribute",
                detail="If a third-party CDN is compromised, attackers can run malicious JavaScript in your site.",
                fix="Add integrity='sha384-...' and crossorigin='anonymous' to external <script> tags.",
                key="script-missing-sri",
                ref="A08:2021 Software and Data Integrity Failures",
            )
        )

    if not is_local and effective_scheme == "http" and PASSWORD_INPUT_RE.search(html):
        findings.append(
            create_finding(
                area="web",
                level=Severity.DANGER,
                title="Password input served over unencrypted HTTP",
                detail="Attackers on the network can steal user passwords in plaintext as they are submitted.",
                fix="Serve login pages exclusively over HTTPS.",
                key="http-password-input",
                ref="A02:2021 Cryptographic Failures",
            )
        )

    return findings


def check_http_methods(
    target_url: str,
    client: _WebClient,
    stack: str | None,
) -> list[Finding]:
    """11. Send OPTIONS only and flag TRACE (WARNING) or advertised PUT/DELETE (INFO)."""
    try:
        resp = client.fetch("OPTIONS", target_url, max_bytes=MAX_PROBE_BYTES)
    except (requests.RequestException, OSError):
        return []
    if resp is None:
        return []

    allow_header = resp.headers.get("allow", "")
    methods = {m.strip().upper() for m in allow_header.split(",") if m.strip()}
    findings: list[Finding] = []

    if "TRACE" in methods:
        findings.append(
            create_finding(
                area="web",
                level=Severity.WARNING,
                title="HTTP TRACE method enabled",
                detail="TRACE echoes request headers back and can help attackers bypass HttpOnly cookies in cross-site tracing attacks.",
                fix=format_stack_fix(stack, "methods"),
                key="http-method-trace",
                ref="A05:2021 Security Misconfiguration",
            )
        )

    write_methods = sorted(m for m in ("PUT", "DELETE") if m in methods)
    if write_methods:
        findings.append(
            create_finding(
                area="web",
                level=Severity.INFO,
                title=f"HTTP {'/'.join(write_methods)} methods advertised in Allow",
                detail="Verify that write methods require strict authentication and cannot modify files unexpectedly.",
                fix=format_stack_fix(stack, "methods"),
                key="http-methods-write",
                ref="A05:2021 Security Misconfiguration",
            )
        )

    return findings


def _run_safe(fn, *args) -> list[Finding]:
    """Run one check function and never crash the whole scan if it fails."""
    try:
        return fn(*args)
    except Exception:
        return []


def render_web_report(
    meta: dict[str, str | int | float],
    findings: list[Finding],
    score: int,
    label: str,
) -> None:
    """Print target header, Rich table (ID, Level, Check, OWASP, Fix), summary, and score."""
    console.print(
        f"[bold]Guard Web Scan[/bold] | URL: {meta['url']} | "
        f"Status: {meta['status_code']} | Time: {meta['response_ms']:.0f} ms"
    )

    if findings:
        table = Table(title="Web Security Findings")
        table.add_column("ID", style="cyan", no_wrap=True)
        table.add_column("Level", no_wrap=True)
        table.add_column("Check", style="bold", overflow="fold")
        table.add_column("OWASP", overflow="fold")
        table.add_column("Fix", overflow="fold")

        for item in findings:
            table.add_row(
                item.id,
                format_flag(item.level),
                item.title,
                item.ref or "-",
                item.fix or "-",
            )
        console.print(table)
    else:
        console.print(Text("No web security issues found.", style="green"))

    dangers = sum(1 for f in findings if f.level == Severity.DANGER)
    warnings = sum(1 for f in findings if f.level == Severity.WARNING)
    infos = sum(1 for f in findings if f.level == Severity.INFO)
    score_color = get_score_color(score)

    console.print(
        f"Summary: [bold]Total findings:[/bold] {len(findings)} | "
        f"[{SEVERITY_COLORS[Severity.DANGER]}]Dangers: {dangers}[/] | "
        f"[{SEVERITY_COLORS[Severity.WARNING]}]Warnings: {warnings}[/] | "
        f"[{SEVERITY_COLORS[Severity.INFO]}]Info: {infos}[/]"
    )
    console.print(
        Text(f"Health Score: {score}/100 ({label})", style=f"bold {score_color}")
    )


def save_web_report(
    payload: dict,
    reports_dir: Path | None = None,
    now: datetime | None = None,
) -> Path:
    """Save web JSON report to ~/.guard/reports/web-YYYYMMDD-HHMMSS.json."""
    target_dir = reports_dir if reports_dir is not None else get_reports_dir()
    target_dir.mkdir(parents=True, exist_ok=True)
    ts = (now if now is not None else datetime.now()).strftime("%Y%m%d-%H%M%S")
    report_path = target_dir / f"web-{ts}.json"
    report_path.write_text(json.dumps(payload, indent=2), encoding="utf-8")
    return report_path


def run_web(
    url: str,
    as_json: bool = False,
    save: bool = False,
    timeout: int = 8,
    stack: str | None = None,
    yes_i_own_this: bool = False,
    reports_dir: Path | None = None,
) -> int:
    """Run passive web security checks and return 0 (safe), 1 (DANGER), or 2 (refused/unreachable)."""
    msg_console = Console(stderr=True) if as_json else console

    try:
        normalized_url = normalize_url(url)
    except ValueError as exc:
        msg_console.print(Text(f"Error: {exc}", style=SEVERITY_COLORS[Severity.DANGER]))
        return 2

    parsed = urlparse(normalized_url)
    host = parsed.hostname or ""
    is_local = is_local_host(host)

    if not is_local and not yes_i_own_this:
        msg_console.print(
            Text(
                f"Refused: '{host}' is not a local/private host. "
                "Re-run with --yes-i-own-this only for sites you own.",
                style=SEVERITY_COLORS[Severity.DANGER],
            )
        )
        return 2

    if not is_local and yes_i_own_this:
        msg_console.print(
            Text(
                "Reminder: Scanning websites you do not own or have permission to test may be illegal.",
                style=SEVERITY_COLORS[Severity.WARNING],
            )
        )

    client = _WebClient(base_host=host, timeout=timeout)
    try:
        main_page = client.fetch("GET", normalized_url, max_bytes=MAX_PAGE_BYTES)
    except (requests.RequestException, OSError) as exc:
        msg_console.print(
            Text(
                f"Error: Could not reach {normalized_url} ({exc}).",
                style=SEVERITY_COLORS[Severity.DANGER],
            )
        )
        return 2

    if main_page is None:
        msg_console.print(
            Text(
                f"Error: Could not reach {normalized_url}.",
                style=SEVERITY_COLORS[Severity.DANGER],
            )
        )
        return 2

    final_parsed = urlparse(main_page.url)
    effective_scheme = final_parsed.scheme or parsed.scheme
    effective_host = final_parsed.hostname or host
    effective_port = final_parsed.port or (443 if effective_scheme == "https" else 80)
    base_url = f"{effective_scheme}://{final_parsed.netloc}/"

    raw_findings: list[Finding] = []
    raw_findings.extend(_run_safe(check_https, normalized_url, main_page, client, is_local, stack))
    raw_findings.extend(_run_safe(check_tls, effective_host, effective_port, effective_scheme, is_local, timeout))
    raw_findings.extend(_run_safe(check_security_headers, main_page, effective_scheme, is_local, stack))
    raw_findings.extend(_run_safe(check_info_leaks, main_page, stack))
    raw_findings.extend(_run_safe(check_cookies, main_page, effective_scheme, stack))
    raw_findings.extend(_run_safe(check_cors, main_page.url, client, stack))
    raw_findings.extend(_run_safe(check_exposed_files, base_url, client, stack))
    raw_findings.extend(_run_safe(check_directory_listing, base_url, main_page, client, stack))
    raw_findings.extend(_run_safe(check_mixed_content_and_scripts, main_page, effective_scheme, is_local))
    raw_findings.extend(_run_safe(check_http_methods, main_page.url, client, stack))

    ordered_findings = sorted(
        group_findings(raw_findings),
        key=lambda f: (-SEVERITY_PRIORITY[f.level], f.id),
    )
    score, label = calculate_score(ordered_findings)
    dangers = sum(1 for f in ordered_findings if f.level == Severity.DANGER)
    warnings = sum(1 for f in ordered_findings if f.level == Severity.WARNING)
    infos = sum(1 for f in ordered_findings if f.level == Severity.INFO)

    now = datetime.now()
    meta: dict[str, str | int | float] = {
        "url": main_page.url,
        "status_code": main_page.status_code,
        "response_ms": round(main_page.elapsed_ms, 1),
        "requests_sent": client.request_count,
        "timestamp": now.strftime("%Y-%m-%d %H:%M:%S"),
    }
    payload = {
        "meta": meta,
        "score": score,
        "label": label,
        "summary": {
            "total": len(ordered_findings),
            "dangers": dangers,
            "warnings": warnings,
            "info": infos,
        },
        "findings": [f.to_dict() for f in ordered_findings],
    }

    saved_path: Path | None = None
    if save:
        saved_path = save_web_report(payload=payload, reports_dir=reports_dir, now=now)

    if as_json:
        print(json.dumps(payload, indent=2))
    else:
        render_web_report(meta=meta, findings=ordered_findings, score=score, label=label)
        if saved_path is not None:
            console.print(f"Report saved to: {saved_path}")

    return 1 if dangers > 0 else 0
