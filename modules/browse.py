"""Offline URL safety checker and privacy-preserving browser history analyzer."""

from __future__ import annotations

import configparser
import getpass
import ipaddress
import json
import os
import re
import shutil
import sqlite3
import sys
import tempfile
import time
from collections.abc import Callable
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path
from urllib.parse import quote, urlparse

import requests
from rich.console import Console
from rich.table import Table
from rich.text import Text

from modules.blocklist import MAX_CACHE_AGE_SECONDS, REQUEST_TIMEOUT_SECONDS
from modules.findings import Finding, create_finding
from modules.utils import (
    SEVERITY_COLORS,
    SEVERITY_PRIORITY,
    Severity,
    console,
    format_flag,
    resolve_user_home,
)
from modules.web import is_local_host

URLHAUS_URL = "https://urlhaus-api.abuse.ch/v2/files/exports/{KEY}/hostfile.txt"
URLHAUS_FILENAME = "urlhaus.txt"
CONFIG_FILENAME = "config.ini"
TRUSTED_DOMAINS_FILENAME = "trusted-domains.txt"
MIN_URLHAUS_DOMAINS = 10
MAX_HISTORY_ROWS = 20000
CHROME_EPOCH_DIFF_SECONDS = 11644473600

TWO_PART_SUFFIXES: frozenset[str] = frozenset(
    {"co.in", "co.uk", "com.au", "org.in", "net.in", "gov.in"}
)

SUSPICIOUS_TLDS: frozenset[str] = frozenset(
    {"zip", "mov", "tk", "ml", "ga", "cf", "gq", "top", "xyz", "click", "country"}
)

BRAND_OWNED_TLDS: frozenset[str] = frozenset({"amazon", "google", "microsoft", "apple"})

_DOMAIN_LABEL_RE = re.compile(
    r"^[a-z0-9](?:[a-z0-9_-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9_-]{0,61}[a-z0-9])?)*\.(?:[a-z]{2,}|xn--[a-z0-9]+)$"
)

BRAND_DOMAINS: dict[str, frozenset[str]] = {
    "paypal": frozenset({"paypal.com", "paypal.co.in", "paypal.co.uk"}),
    "google": frozenset(
        {
            "google.com",
            "google.co.in",
            "google.co.uk",
            "googleapis.com",
            "gstatic.com",
            "googleusercontent.com",
            "withgoogle.com",
            "youtube.com",
        }
    ),
    "microsoft": frozenset(
        {
            "microsoft.com",
            "live.com",
            "outlook.com",
            "office.com",
            "azure.com",
            "microsoftonline.com",
        }
    ),
    "apple": frozenset({"apple.com", "icloud.com"}),
    "amazon": frozenset(
        {
            "amazon.com",
            "amazon.in",
            "amazon.jobs",
            "amazon.dev",
            "amazon.co.uk",
            "amazonaws.com",
            "amazoncognito.com",
        }
    ),
    "facebook": frozenset({"facebook.com", "fb.com", "meta.com"}),
    "instagram": frozenset({"instagram.com"}),
    "netflix": frozenset({"netflix.com"}),
    "sbi": frozenset({"sbi.co.in", "onlinesbi.sbi", "onlinesbi.com"}),
    "hdfc": frozenset({"hdfcbank.com", "hdfc.com"}),
    "icici": frozenset({"icicibank.com", "icici.com"}),
    "paytm": frozenset({"paytm.com", "paytmbank.com"}),
    "phonepe": frozenset({"phonepe.com"}),
}


@dataclass(slots=True)
class HistoryHit:
    """Flagged domain aggregated from local browser history (never stores full URL)."""

    domain: str
    visits: int
    last_visit_ts: float
    level: Severity
    reasons: list[str]
    findings: list[Finding]

    def formatted_last_visit(self) -> str:
        """Format last visit timestamp as YYYY-MM-DD HH:MM."""
        return datetime.fromtimestamp(self.last_visit_ts).strftime("%Y-%m-%d %H:%M")

    def to_dict(self) -> dict[str, object]:
        """Convert this history hit into a JSON-serializable dictionary."""
        return {
            "domain": self.domain,
            "visits": self.visits,
            "last_visit": self.formatted_last_visit(),
            "level": self.level.value,
            "reasons": self.reasons,
            "findings": [f.to_dict() for f in self.findings],
        }


def get_urlhaus_dir() -> Path:
    """Return ~/.guard/blocklists/ respecting SUDO_USER and create it if missing."""
    target = resolve_user_home() / ".guard" / "blocklists"
    target.mkdir(parents=True, exist_ok=True)
    return target


def get_config_path() -> Path:
    """Return ~/.guard/config.ini respecting SUDO_USER."""
    return resolve_user_home() / ".guard" / CONFIG_FILENAME


def get_trusted_domains_path() -> Path:
    """Return ~/.guard/trusted-domains.txt respecting SUDO_USER."""
    return resolve_user_home() / ".guard" / TRUSTED_DOMAINS_FILENAME


def get_abusech_key(config_path: Path | None = None) -> str:
    """Read the abuse.ch Auth-Key from GUARD_ABUSECH_KEY or ~/.guard/config.ini."""
    env_key = os.environ.get("GUARD_ABUSECH_KEY", "").strip()
    if env_key:
        return env_key

    cfg_path = config_path if config_path is not None else get_config_path()
    if not cfg_path.is_file():
        return ""

    parser = configparser.RawConfigParser()
    try:
        parser.read(cfg_path, encoding="utf-8")
        return parser.get("abusech", "key", fallback="").strip()
    except (configparser.Error, OSError):
        return ""


def _mask_key(text: str, key: str) -> str:
    """Replace any occurrence of both the raw and URL-encoded secret key with '****'."""
    if not text or not key:
        return text
    encoded = quote(key, safe="")
    masked = text.replace(encoded, "****") if encoded else text
    return masked.replace(key, "****")


def run_browse_set_key(config_path: Path | None = None) -> int:
    """Prompt cleanly for an abuse.ch Auth-Key, save to config.ini, and chmod 600."""
    key = getpass.getpass("Enter your abuse.ch Auth-Key: ").strip()
    if not key:
        console.print(
            Text(
                "No key entered; configuration was not changed.",
                style=SEVERITY_COLORS[Severity.WARNING],
            )
        )
        return 1

    cfg_path = config_path if config_path is not None else get_config_path()
    cfg_path.parent.mkdir(parents=True, exist_ok=True)

    parser = configparser.RawConfigParser()
    if cfg_path.is_file():
        try:
            parser.read(cfg_path, encoding="utf-8")
        except (configparser.Error, OSError):
            parser = configparser.RawConfigParser()

    if not parser.has_section("abusech"):
        parser.add_section("abusech")
    parser.set("abusech", "key", key)

    with cfg_path.open("w", encoding="utf-8") as handle:
        parser.write(handle)
    try:
        os.chmod(cfg_path, 0o600)
    except OSError:
        pass

    console.print(
        Text(
            f"Saved abuse.ch key to {cfg_path} (permissions 600).",
            style=SEVERITY_COLORS[Severity.INFO],
        )
    )
    return 0


def _is_valid_hostfile_domain(host: str) -> bool:
    """Return True if host looks like a genuine domain name (not HTML or plain text)."""
    return bool(_DOMAIN_LABEL_RE.fullmatch(host))


def _parse_urlhaus_domains(raw_text: str) -> set[str]:
    """Extract lowercase domains from URLhaus hostfile text, ignoring comments and blanks."""
    domains: set[str] = set()
    for raw_line in raw_text.splitlines():
        line = raw_line.split("#", 1)[0].strip()
        if not line:
            continue
        parts = line.split()
        if parts[0] in ("127.0.0.1", "0.0.0.0") and len(parts) >= 2:
            host = parts[1].strip().lower()
        else:
            host = parts[0].strip().lower()
        if host and host not in ("localhost", "127.0.0.1", "0.0.0.0") and _is_valid_hostfile_domain(host):
            domains.add(host)
    return domains


def _has_valid_cached_urlhaus(urlhaus_path: Path) -> bool:
    """Return True if cached urlhaus.txt exists and contains at least MIN_URLHAUS_DOMAINS domains."""
    if not urlhaus_path.is_file():
        return False
    try:
        cached_domains = _parse_urlhaus_domains(
            urlhaus_path.read_text(encoding="utf-8", errors="ignore")
        )
    except OSError:
        return False
    return len(cached_domains) >= MIN_URLHAUS_DOMAINS


def update_urlhaus(
    force: bool = False,
    blocklist_dir: Path | None = None,
    use_stderr: bool = False,
    config_path: Path | None = None,
) -> Path | None:
    """Download URLhaus hostfile once every 24h using abuse.ch key, preserving valid cache."""
    target_dir = blocklist_dir if blocklist_dir is not None else get_urlhaus_dir()
    target_dir.mkdir(parents=True, exist_ok=True)
    urlhaus_path = target_dir / URLHAUS_FILENAME
    out_console = Console(stderr=True) if use_stderr else console

    key = get_abusech_key(config_path=config_path)
    if not key:
        out_console.print(
            Text(
                "URLhaus needs a free key: https://auth.abuse.ch/ then run guard browse set-key",
                style=SEVERITY_COLORS[Severity.INFO],
            )
        )
        return urlhaus_path if urlhaus_path.exists() else None

    if not force and _has_valid_cached_urlhaus(urlhaus_path):
        age_seconds = time.time() - urlhaus_path.stat().st_mtime
        if age_seconds < MAX_CACHE_AGE_SECONDS:
            return urlhaus_path

    download_url = URLHAUS_URL.format(KEY=quote(key, safe=""))
    note = (
        "Using cached URLhaus list."
        if urlhaus_path.exists()
        else "No cached URLhaus list available."
    )

    try:
        response = requests.get(download_url, timeout=REQUEST_TIMEOUT_SECONDS)
        if response.status_code != 200:
            out_console.print(
                Text(
                    f"Warning: URLhaus returned HTTP {response.status_code}. {note}",
                    style=SEVERITY_COLORS[Severity.WARNING],
                )
            )
            return urlhaus_path if urlhaus_path.exists() else None

        parsed_domains = _parse_urlhaus_domains(response.text)
        if len(parsed_domains) < MIN_URLHAUS_DOMAINS:
            out_console.print(
                Text(
                    (
                        "Warning: URLhaus response did not contain at least "
                        f"{MIN_URLHAUS_DOMAINS} valid domains (got {len(parsed_domains)}). {note}"
                    ),
                    style=SEVERITY_COLORS[Severity.WARNING],
                )
            )
            return urlhaus_path if urlhaus_path.exists() else None

        urlhaus_path.write_text(response.text, encoding="utf-8")
        return urlhaus_path
    except (requests.RequestException, OSError) as exc:
        safe_err = _mask_key(str(exc), key)
        msg = _mask_key(f"Warning: Could not download URLhaus list ({safe_err}). {note}", key)
        out_console.print(Text(msg, style=SEVERITY_COLORS[Severity.WARNING]))
        return urlhaus_path if urlhaus_path.exists() else None


def load_urlhaus_domains(blocklist_dir: Path | None = None) -> set[str]:
    """Parse urlhaus.txt into a lowercase set of malicious hostnames."""
    target_dir = blocklist_dir if blocklist_dir is not None else get_urlhaus_dir()
    urlhaus_path = target_dir / URLHAUS_FILENAME
    if not urlhaus_path.is_file():
        return set()

    try:
        raw_text = urlhaus_path.read_text(encoding="utf-8", errors="ignore")
    except OSError:
        return set()
    return _parse_urlhaus_domains(raw_text)


def load_trusted_domains(trusted_path: Path | None = None) -> set[str]:
    """Read ~/.guard/trusted-domains.txt (one domain per line, # comments ignored)."""
    target_path = trusted_path if trusted_path is not None else get_trusted_domains_path()
    if not target_path.is_file():
        return set()

    trusted: set[str] = set()
    try:
        for raw_line in target_path.read_text(encoding="utf-8", errors="ignore").splitlines():
            clean = raw_line.split("#", 1)[0].strip().lower().strip(".")
            if clean:
                trusted.add(clean)
    except OSError:
        return set()
    return trusted


def _host_matches_domain(host: str, domain: str) -> bool:
    """Return True if host equals domain or is a subdomain of domain."""
    clean_host = host.strip(".").lower()
    clean_domain = domain.strip(".").lower()
    if not clean_host or not clean_domain:
        return False
    return clean_host == clean_domain or clean_host.endswith(f".{clean_domain}")


def _is_ip_literal(host: str) -> bool:
    """Return True if host is an IPv4 or IPv6 literal."""
    try:
        ipaddress.ip_address(host.strip("[]"))
        return True
    except ValueError:
        return False


def get_registrable_domain(host: str) -> str:
    """Return the registrable domain (e.g. sbi.co.in or paypal.com) without external libs."""
    clean = host.strip(".").lower()
    if _is_ip_literal(clean):
        return clean
    labels = [p for p in clean.split(".") if p]
    if len(labels) <= 2:
        return ".".join(labels)
    last_two = ".".join(labels[-2:])
    if last_two in TWO_PART_SUFFIXES and len(labels) >= 3:
        return ".".join(labels[-3:])
    return last_two


def parse_checked_url(raw_url: str) -> tuple[str, str, str]:
    """Parse and validate a URL locally; return (scheme, host, netloc)."""
    cleaned = raw_url.strip()
    if not cleaned or any(ch.isspace() for ch in cleaned):
        raise ValueError("Invalid URL")

    if "://" not in cleaned:
        candidate_host = cleaned.split("/", 1)[0].split("@")[-1].split(":", 1)[0].lower()
        if "." not in candidate_host and candidate_host != "localhost" and not _is_ip_literal(candidate_host):
            raise ValueError(f"Invalid URL: {raw_url}")
        cleaned = f"https://{cleaned}"

    parsed = urlparse(cleaned)
    if parsed.scheme not in ("http", "https") or not parsed.hostname:
        raise ValueError(f"Invalid URL: {raw_url}")

    return parsed.scheme.lower(), parsed.hostname.lower(), parsed.netloc


def rule_urlhaus(
    scheme: str,
    host: str,
    netloc: str,
    urlhaus_domains: set[str],
) -> Finding | None:
    """a. Host or any parent domain in URLhaus set -> DANGER."""
    if _is_ip_literal(host):
        candidates = [host]
    else:
        labels = [p for p in host.split(".") if p]
        candidates = [
            ".".join(labels[i:])
            for i in range(len(labels))
            if len(labels) - i >= 2
        ]
    for candidate in candidates:
        if candidate in urlhaus_domains:
            return create_finding(
                area="browser",
                level=Severity.DANGER,
                title="Known malware distribution domain",
                detail=f"Domain '{host}' (matched '{candidate}') is listed on URLhaus.",
                fix="Do not visit or download files from this domain.",
                key=f"urlhaus:{host}",
            )
    return None


def rule_raw_ip(
    scheme: str,
    host: str,
    netloc: str,
    urlhaus_domains: set[str],
) -> Finding | None:
    """b. Non-local raw IP address host -> WARNING."""
    if _is_ip_literal(host) and not is_local_host(host):
        return create_finding(
            area="browser",
            level=Severity.WARNING,
            title="URL uses a raw IP address",
            detail=f"Legitimate public websites rarely ask users to visit a bare IP ({host}).",
            fix="Verify the link before trusting it or entering credentials.",
            key=f"raw-ip:{host}",
        )
    return None


def rule_disguised_link(
    scheme: str,
    host: str,
    netloc: str,
    urlhaus_domains: set[str],
) -> Finding | None:
    """c. '@' in authority before host or punycode 'xn--' in host -> WARNING."""
    if "@" in netloc or "xn--" in host:
        return create_finding(
            area="browser",
            level=Severity.WARNING,
            title="Possible disguised link (punycode or @ trick)",
            detail=f"The host '{host}' uses '@' or 'xn--' punycode, which can hide the true destination.",
            fix="Inspect the actual domain carefully and type known addresses manually.",
            key=f"disguised:{host}",
        )
    return None


def rule_long_subdomain(
    scheme: str,
    host: str,
    netloc: str,
    urlhaus_domains: set[str],
) -> Finding | None:
    """d. 5 or more dots in the host -> INFO."""
    if host.count(".") >= 5:
        return create_finding(
            area="browser",
            level=Severity.INFO,
            title="Unusually long subdomain chain",
            detail=f"Host '{host}' has {host.count('.')} dots, a pattern sometimes used to hide phishing domains.",
            fix="Check the rightmost registrable domain before trusting the page.",
            key=f"long-sub:{host}",
        )
    return None


def rule_brand_lookalike(
    scheme: str,
    host: str,
    netloc: str,
    urlhaus_domains: set[str],
    trusted_domains: set[str] | None = None,
) -> Finding | None:
    """e. Host contains a famous brand (outside TLD/allowlist) without matching real domains."""
    if _is_ip_literal(host):
        return None

    clean_host = host.strip(".").lower()
    labels = [p for p in clean_host.split(".") if p]
    if not labels:
        return None

    # A host whose last label is a brand-owned TLD is never a lookalike.
    if labels[-1] in BRAND_OWNED_TLDS:
        return None

    # Skip any domain explicitly trusted by the user.
    active_trusted = trusted_domains if trusted_domains is not None else load_trusted_domains()
    if any(_host_matches_domain(clean_host, trusted) for trusted in active_trusted):
        return None

    # Search for brand names only in the host with its TLD removed.
    host_without_tld = ".".join(labels[:-1]) if len(labels) >= 2 else clean_host
    reg_domain = get_registrable_domain(clean_host)

    for brand, real_domains in BRAND_DOMAINS.items():
        if len(brand) <= 4:
            matched = bool(
                re.search(rf"(?:^|[.\-_]){re.escape(brand)}(?:$|[.\-_0-9])", host_without_tld)
            )
        else:
            matched = brand in host_without_tld

        if matched and not any(_host_matches_domain(clean_host, real) for real in real_domains):
            return create_finding(
                area="browser",
                level=Severity.WARNING,
                title=f"Lookalike of brand {brand}",
                detail=(
                    f"Host '{clean_host}' mentions '{brand}' but its registrable domain is '{reg_domain}'."
                ),
                fix=f"Only enter {brand} credentials on its official domain.",
                key=f"brand-lookalike:{brand}:{reg_domain}",
            )
    return None


def rule_http_unencrypted(
    scheme: str,
    host: str,
    netloc: str,
    urlhaus_domains: set[str],
) -> Finding | None:
    """f. http:// on a non-local host -> INFO."""
    if scheme == "http" and not is_local_host(host):
        return create_finding(
            area="browser",
            level=Severity.INFO,
            title="Not encrypted (HTTP)",
            detail="Plain HTTP traffic can be read or modified by anyone on the network.",
            fix="Use https:// and avoid sending sensitive data over HTTP.",
            key=f"http-unencrypted:{host}",
        )
    return None


def rule_suspicious_tld(
    scheme: str,
    host: str,
    netloc: str,
    urlhaus_domains: set[str],
) -> Finding | None:
    """g. Frequently abused TLD -> INFO."""
    if _is_ip_literal(host) or "." not in host:
        return None
    tld = host.rsplit(".", 1)[-1].lower()
    if tld in SUSPICIOUS_TLDS:
        return create_finding(
            area="browser",
            level=Severity.INFO,
            title="Frequently abused domain ending",
            detail=f"The '.{tld}' ending is commonly seen in spam and phishing links.",
            fix="Double-check who runs this site before trusting downloads or forms.",
            key=f"suspicious-tld:{tld}:{host}",
        )
    return None


BrowseRule = Callable[[str, str, str, set[str]], Finding | None]

BROWSE_RULES: tuple[BrowseRule, ...] = (
    rule_urlhaus,
    rule_raw_ip,
    rule_disguised_link,
    rule_long_subdomain,
    rule_brand_lookalike,
    rule_http_unencrypted,
    rule_suspicious_tld,
)


def evaluate_url(
    raw_url: str,
    urlhaus_domains: set[str],
    rules: tuple[BrowseRule, ...] = BROWSE_RULES,
    trusted_domains: set[str] | None = None,
) -> tuple[str, str, list[Finding]]:
    """Evaluate a URL locally without contacting the target host."""
    scheme, host, netloc = parse_checked_url(raw_url)
    active_trusted = trusted_domains if trusted_domains is not None else load_trusted_domains()
    findings: list[Finding] = []
    for rule in rules:
        if rule is rule_brand_lookalike:
            finding = rule_brand_lookalike(
                scheme,
                host,
                netloc,
                urlhaus_domains,
                trusted_domains=active_trusted,
            )
        else:
            finding = rule(scheme, host, netloc, urlhaus_domains)
        if finding is not None:
            findings.append(finding)

    findings.sort(key=lambda f: (-SEVERITY_PRIORITY[f.level], f.id))
    return scheme, host, findings


def get_verdict(findings: list[Finding]) -> tuple[str, str]:
    """Return (verdict_label, rich_color) for a list of browser findings."""
    if any(f.level == Severity.DANGER for f in findings):
        return "DANGEROUS", SEVERITY_COLORS[Severity.DANGER]
    if any(f.level == Severity.WARNING for f in findings):
        return "SUSPICIOUS", SEVERITY_COLORS[Severity.WARNING]
    return "SAFE-LOOKING", SEVERITY_COLORS[Severity.INFO]


def run_browse_check(
    url: str,
    as_json: bool = False,
    blocklist_dir: Path | None = None,
) -> int:
    """Run local URL safety checks and return 0 (no DANGER), 1 (DANGER), or 2 (invalid URL)."""
    msg_console = Console(stderr=True) if as_json else console
    try:
        scheme, host, _ = parse_checked_url(url)
    except ValueError as exc:
        msg_console.print(Text(f"Error: {exc}", style=SEVERITY_COLORS[Severity.DANGER]))
        return 2

    update_urlhaus(force=False, blocklist_dir=blocklist_dir, use_stderr=as_json)
    urlhaus_domains = load_urlhaus_domains(blocklist_dir=blocklist_dir)
    _, _, findings = evaluate_url(url, urlhaus_domains=urlhaus_domains)
    verdict, verdict_color = get_verdict(findings)

    dangers = sum(1 for f in findings if f.level == Severity.DANGER)
    if as_json:
        payload = {
            "host": host,
            "scheme": scheme,
            "verdict": verdict,
            "note": "No findings does not guarantee a site is safe.",
            "findings": [f.to_dict() for f in findings],
        }
        print(json.dumps(payload, indent=2))
        return 1 if dangers > 0 else 0

    console.print(
        Text(f"Verdict: {verdict} ({host})", style=f"bold {verdict_color}")
    )
    if findings:
        table = Table(title="URL Check Findings")
        table.add_column("ID", style="cyan", no_wrap=True)
        table.add_column("Level", no_wrap=True)
        table.add_column("Finding", style="bold", overflow="fold")
        table.add_column("Explanation / Action", overflow="fold")
        for item in findings:
            table.add_row(
                item.id,
                format_flag(item.level),
                item.title,
                f"{item.detail} {item.fix}".strip(),
            )
        console.print(table)

    console.print("No findings does not guarantee a site is safe.")
    return 1 if dangers > 0 else 0


def find_history_files(home: Path | None = None) -> list[tuple[str, Path]]:
    """Locate Chrome/Chromium/Brave/Edge History and Firefox places.sqlite files."""
    user_home = home if home is not None else resolve_user_home()
    patterns: list[tuple[str, list[Path]]] = []

    if sys.platform == "win32":
        local_app = Path(os.environ.get("LOCALAPPDATA", str(user_home / "AppData" / "Local")))
        roaming_app = Path(os.environ.get("APPDATA", str(user_home / "AppData" / "Roaming")))
        patterns.extend(
            [
                ("chrome", [local_app / "Google" / "Chrome" / "User Data"]),
                ("chrome", [local_app / "BraveSoftware" / "Brave-Browser" / "User Data"]),
                ("chrome", [local_app / "Microsoft" / "Edge" / "User Data"]),
                ("firefox", [roaming_app / "Mozilla" / "Firefox" / "Profiles"]),
            ]
        )
    elif sys.platform == "darwin":
        app_sup = user_home / "Library" / "Application Support"
        patterns.extend(
            [
                ("chrome", [app_sup / "Google" / "Chrome"]),
                ("chrome", [app_sup / "BraveSoftware" / "Brave-Browser"]),
                ("chrome", [app_sup / "Microsoft Edge"]),
                ("firefox", [app_sup / "Firefox" / "Profiles"]),
            ]
        )
    else:
        patterns.extend(
            [
                (
                    "chrome",
                    [
                        user_home / ".config" / "google-chrome",
                        user_home / ".config" / "chromium",
                        user_home / ".config" / "BraveSoftware" / "Brave-Browser",
                        user_home / ".config" / "microsoft-edge",
                        user_home / "snap" / "chromium" / "common" / "chromium",
                        user_home / "snap" / "brave" / "current" / ".config" / "BraveSoftware" / "Brave-Browser",
                        user_home / ".var" / "app" / "org.chromium.Chromium" / "config" / "chromium",
                        user_home / ".var" / "app" / "com.google.Chrome" / "config" / "google-chrome",
                        user_home / ".var" / "app" / "com.brave.Browser" / "config" / "BraveSoftware" / "Brave-Browser",
                        user_home / ".var" / "app" / "com.microsoft.Edge" / "config" / "microsoft-edge",
                    ],
                ),
                (
                    "firefox",
                    [
                        user_home / ".mozilla" / "firefox",
                        user_home / "snap" / "firefox" / "common" / ".mozilla" / "firefox",
                        user_home / ".var" / "app" / "org.mozilla.firefox" / ".mozilla" / "firefox",
                    ],
                ),
            ]
        )

    found: list[tuple[str, Path]] = []
    seen_paths: set[Path] = set()
    for browser_kind, base_dirs in patterns:
        filename = "History" if browser_kind == "chrome" else "places.sqlite"
        for base_dir in base_dirs:
            try:
                if not base_dir.is_dir():
                    continue
                for candidate in sorted(base_dir.glob(f"*/{filename}")):
                    if candidate.is_file() and candidate not in seen_paths:
                        seen_paths.add(candidate)
                        found.append((browser_kind, candidate))
            except OSError:
                continue
    return found


def _chrome_time_to_unix(chrome_micros: int | float) -> float:
    """Convert Chrome timestamp (microseconds since 1601) to Unix seconds."""
    return (float(chrome_micros) / 1_000_000.0) - CHROME_EPOCH_DIFF_SECONDS


def _firefox_time_to_unix(firefox_micros: int | float) -> float:
    """Convert Firefox timestamp (microseconds since 1970) to Unix seconds."""
    return float(firefox_micros) / 1_000_000.0


def _read_history_db_copy(
    browser_kind: str,
    db_path: Path,
    cutoff_unix: float,
    row_limit: int = MAX_HISTORY_ROWS,
) -> list[tuple[str, float]]:
    """Copy SQLite history DB to a temp file, query read-only, and delete the copy."""
    temp_dir = Path(tempfile.mkdtemp(prefix="guard_hist_"))
    temp_copy = temp_dir / db_path.name
    conn: sqlite3.Connection | None = None
    entries: list[tuple[str, float]] = []

    try:
        shutil.copy2(db_path, temp_copy)
        uri = f"file:{temp_copy.as_posix()}?mode=ro"
        conn = sqlite3.connect(uri, uri=True)
        if browser_kind == "chrome":
            sql = (
                "SELECT url, last_visit_time FROM urls "
                "WHERE last_visit_time > 0 ORDER BY last_visit_time DESC LIMIT ?"
            )
            convert_ts = _chrome_time_to_unix
        else:
            sql = (
                "SELECT url, last_visit_date FROM moz_places "
                "WHERE last_visit_date IS NOT NULL AND last_visit_date > 0 "
                "ORDER BY last_visit_date DESC LIMIT ?"
            )
            convert_ts = _firefox_time_to_unix

        for raw_url, raw_ts in conn.execute(sql, (row_limit,)):
            if not isinstance(raw_url, str) or not raw_ts:
                continue
            unix_ts = convert_ts(raw_ts)
            if unix_ts < cutoff_unix:
                continue
            parsed = urlparse(raw_url)
            if parsed.scheme not in ("http", "https") or not parsed.hostname:
                continue
            entries.append((parsed.hostname.lower(), unix_ts))
    except (sqlite3.Error, OSError):
        return []
    finally:
        if conn is not None:
            try:
                conn.close()
            except sqlite3.Error:
                pass
        shutil.rmtree(temp_dir, ignore_errors=True)

    return entries


def scan_history(
    days: int = 7,
    history_files: list[tuple[str, Path]] | None = None,
    blocklist_dir: Path | None = None,
    use_stderr: bool = False,
) -> tuple[list[HistoryHit], int]:
    """Scan local browser history files and return flagged domains (WARNING/DANGER only)."""
    files = find_history_files() if history_files is None else history_files
    if not files:
        return [], 0

    update_urlhaus(force=False, blocklist_dir=blocklist_dir, use_stderr=use_stderr)
    urlhaus_domains = load_urlhaus_domains(blocklist_dir=blocklist_dir)
    trusted_domains = load_trusted_domains()
    cutoff_unix = time.time() - (days * 86400)

    domain_visits: dict[str, int] = {}
    domain_latest: dict[str, float] = {}
    total_rows = 0

    for browser_kind, db_path in files:
        remaining = MAX_HISTORY_ROWS - total_rows
        if remaining <= 0:
            break
        rows = _read_history_db_copy(browser_kind, db_path, cutoff_unix, row_limit=remaining)
        total_rows += len(rows)
        for domain, visit_ts in rows:
            domain_visits[domain] = domain_visits.get(domain, 0) + 1
            prev_ts = domain_latest.get(domain, 0.0)
            if visit_ts > prev_ts:
                domain_latest[domain] = visit_ts

    hits: list[HistoryHit] = []
    for domain, visits in domain_visits.items():
        _, _, findings = evaluate_url(
            f"https://{domain}/",
            urlhaus_domains=urlhaus_domains,
            trusted_domains=trusted_domains,
        )
        warn_or_danger = [f for f in findings if f.level in (Severity.WARNING, Severity.DANGER)]
        if not warn_or_danger:
            continue
        highest = max(warn_or_danger, key=lambda f: SEVERITY_PRIORITY[f.level]).level
        hits.append(
            HistoryHit(
                domain=domain,
                visits=visits,
                last_visit_ts=domain_latest[domain],
                level=highest,
                reasons=[f.title for f in warn_or_danger],
                findings=warn_or_danger,
            )
        )

    hits.sort(
        key=lambda h: (
            -SEVERITY_PRIORITY[h.level],
            -h.visits,
            h.domain,
        )
    )
    return hits, len(files)


def run_browse_history(
    days: int = 7,
    as_json: bool = False,
    history_files: list[tuple[str, Path]] | None = None,
    blocklist_dir: Path | None = None,
) -> int:
    """Analyze browser history locally and print flagged domains (never full URLs)."""
    hits, file_count = scan_history(
        days=days,
        history_files=history_files,
        blocklist_dir=blocklist_dir,
        use_stderr=as_json,
    )

    if file_count == 0:
        if as_json:
            print(json.dumps({"history_files": 0, "flagged_domains": []}, indent=2))
        else:
            console.print("No browser history files found.")
        return 0

    if as_json:
        payload = {
            "days": days,
            "history_files": file_count,
            "flagged_domains": [h.to_dict() for h in hits],
        }
        print(json.dumps(payload, indent=2))
        return 1 if any(h.level == Severity.DANGER for h in hits) else 0

    if not hits:
        console.print(
            Text(
                f"Checked {file_count} browser history file(s) (last {days} days): no risky domains found.",
                style=SEVERITY_COLORS[Severity.INFO],
            )
        )
        return 0

    table = Table(title=f"Flagged Domains in Browser History (last {days} days)")
    table.add_column("Domain", style="bold", no_wrap=True)
    table.add_column("Visits", justify="right", no_wrap=True)
    table.add_column("Last Visit", no_wrap=True)
    table.add_column("Level", no_wrap=True)
    table.add_column("Reason", overflow="fold")

    for hit in hits:
        table.add_row(
            hit.domain,
            str(hit.visits),
            hit.formatted_last_visit(),
            format_flag(hit.level),
            "; ".join(hit.reasons),
        )
    console.print(table)
    return 1 if any(h.level == Severity.DANGER for h in hits) else 0

