"""Shared helpers for console output, severity levels, and safe path/secret helpers."""

from __future__ import annotations

import os
import re
import shutil
from enum import Enum
from pathlib import Path

from rich.console import Console
from rich.text import Text

# Shared Rich console instance for consistent terminal output.
console = Console()

_SECRET_LITERAL_RE = re.compile(
    r"(\b[A-Za-z0-9_]*(?:password|passwd|secret|api_key|apikey|token|private_key)[A-Za-z0-9_]*\b"
    r"\s*[:=]\s*['\"])([^'\"\n]{5,})(['\"])",
    re.IGNORECASE,
)
_SECRET_UNQUOTED_RE = re.compile(
    r"(\b[A-Za-z0-9_]*(?:password|passwd|secret|api_key|apikey|token|private_key)[A-Za-z0-9_]*\b"
    r"\s*[:=]\s*)([^\s'\",;]{5,})",
    re.IGNORECASE,
)
_KNOWN_TOKEN_RE = re.compile(
    r"\b(AKIA[0-9A-Z]{16}|ghp_[A-Za-z0-9]{20,})\b"
)


class Severity(str, Enum):
    """Severity levels used when flagging system health and security findings."""

    INFO = "INFO"
    WARNING = "WARNING"
    DANGER = "DANGER"


# Rich color names mapped to each severity level.
SEVERITY_COLORS: dict[Severity, str] = {
    Severity.INFO: "green",
    Severity.WARNING: "yellow",
    Severity.DANGER: "red",
}

# Numeric priority used to pick the highest severity when multiple rules match.
SEVERITY_PRIORITY: dict[Severity, int] = {
    Severity.INFO: 0,
    Severity.WARNING: 1,
    Severity.DANGER: 2,
}


def get_severity_color(severity: Severity) -> str:
    """Return the Rich color name associated with a severity level."""
    return SEVERITY_COLORS[severity]


def format_flag(severity: Severity, reason: str = "") -> Text:
    """Format a severity level and optional reason as styled Rich text."""
    color = get_severity_color(severity)
    label = f"{severity.value}: {reason}" if reason else severity.value
    return Text(label, style=color)


def resolve_user_home() -> Path:
    """Return the real user's home directory, respecting SUDO_USER when run via sudo."""
    sudo_user = os.environ.get("SUDO_USER", "").strip()
    if sudo_user and sudo_user != "root":
        try:
            import pwd

            return Path(pwd.getpwnam(sudo_user).pw_dir)
        except (ImportError, KeyError):
            expanded = Path(f"~{sudo_user}").expanduser()
            if str(expanded) != f"~{sudo_user}":
                return expanded
    return Path.home()


def mask_secrets_in_text(text: str) -> str:
    """Mask any secret-like tokens or assignments in text (keep at most 4 chars)."""
    if not text:
        return ""

    def _mask_assign(match: re.Match[str]) -> str:
        val = match.group(2)
        if val.endswith("****"):
            return match.group(0)
        return f"{match.group(1)}{val[:4]}****{match.group(3)}"

    def _mask_unquoted(match: re.Match[str]) -> str:
        val = match.group(2)
        if val.endswith("****"):
            return match.group(0)
        return f"{match.group(1)}{val[:4]}****"

    def _mask_token(match: re.Match[str]) -> str:
        tok = match.group(1)
        return f"{tok[:4]}****"

    masked = _SECRET_LITERAL_RE.sub(_mask_assign, text)
    masked = _SECRET_UNQUOTED_RE.sub(_mask_unquoted, masked)
    return _KNOWN_TOKEN_RE.sub(_mask_token, masked)


def sudo_scan_hint(area: str | None = None) -> str:
    """Return a sudo scan command hint using installed 'guard' if present."""
    if shutil.which("guard"):
        if area:
            return f"sudo $(which guard) scan --area {area}"
        return "sudo $(which guard) scan"
    return "sudo $(which python) guard.py scan"

