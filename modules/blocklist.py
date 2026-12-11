"""Blocklist download and caching helpers for the guard CLI tool."""

from __future__ import annotations

import time
from pathlib import Path

import requests
from rich.console import Console
from rich.text import Text

from modules.utils import SEVERITY_COLORS, Severity, console, resolve_user_home

FEODO_URL = "https://feodotracker.abuse.ch/downloads/ipblocklist.txt"
FEODO_FILENAME = "feodo.txt"
MAX_CACHE_AGE_SECONDS = 24 * 60 * 60  # 24 hours
REQUEST_TIMEOUT_SECONDS = 10


def get_blocklist_dir() -> Path:
    """Return ~/.guard/blocklists/ (respecting SUDO_USER) and create it if missing."""
    blocklist_dir = resolve_user_home() / ".guard" / "blocklists"
    blocklist_dir.mkdir(parents=True, exist_ok=True)
    return blocklist_dir


def update_blocklist(
    force: bool = False,
    blocklist_dir: Path | None = None,
    use_stderr: bool = False,
) -> Path | None:
    """Download the Feodo Tracker IP list if missing, older than 24 hours, or forced."""
    target_dir = blocklist_dir if blocklist_dir is not None else get_blocklist_dir()
    target_dir.mkdir(parents=True, exist_ok=True)
    feodo_path = target_dir / FEODO_FILENAME

    # Keep the cached file if it is less than 24 hours old unless force=True.
    if not force and feodo_path.exists():
        age_seconds = time.time() - feodo_path.stat().st_mtime
        if age_seconds < MAX_CACHE_AGE_SECONDS:
            return feodo_path

    out_console = Console(stderr=True) if use_stderr else console
    fallback_note = (
        "Using cached blocklist."
        if feodo_path.exists()
        else "No cached blocklist available."
    )

    try:
        response = requests.get(FEODO_URL, timeout=REQUEST_TIMEOUT_SECONDS)
        status_code = getattr(response, "status_code", None)
        if status_code in (401, 403, 410):
            out_console.print(
                Text(
                    f"Warning: Feodo returned HTTP {status_code} (unavailable). {fallback_note}",
                    style=SEVERITY_COLORS[Severity.WARNING],
                )
            )
            return feodo_path if feodo_path.exists() else None
        response.raise_for_status()
        feodo_path.write_text(response.text, encoding="utf-8")
        return feodo_path
    except requests.HTTPError as exc:
        err_status = getattr(exc.response, "status_code", None) if exc.response is not None else None
        if err_status in (401, 403, 410):
            out_console.print(
                Text(
                    f"Warning: Feodo returned HTTP {err_status} (unavailable). {fallback_note}",
                    style=SEVERITY_COLORS[Severity.WARNING],
                )
            )
        else:
            out_console.print(
                Text(
                    f"Warning: Could not download blocklist ({exc}). {fallback_note}",
                    style=SEVERITY_COLORS[Severity.WARNING],
                )
            )
        return feodo_path if feodo_path.exists() else None
    except (requests.RequestException, OSError) as exc:
        out_console.print(
            Text(
                f"Warning: Could not download blocklist ({exc}). {fallback_note}",
                style=SEVERITY_COLORS[Severity.WARNING],
            )
        )
        return feodo_path if feodo_path.exists() else None


def load_blocklist(blocklist_dir: Path | None = None) -> set[str]:
    """Read all .txt files in the blocklist folder and return a set of IP strings."""
    target_dir = blocklist_dir if blocklist_dir is not None else get_blocklist_dir()
    if not target_dir.exists():
        return set()

    ips: set[str] = set()
    for txt_file in sorted(target_dir.glob("*.txt")):
        # Keep URLhaus domain blocklist separate from the IP blocklist.
        if txt_file.name == "urlhaus.txt":
            continue
        try:
            with txt_file.open("r", encoding="utf-8", errors="ignore") as handle:
                for raw_line in handle:
                    line = raw_line.strip()
                    if not line or line.startswith("#"):
                        continue
                    # Ignore any text after a comma or whitespace.
                    tokens = line.split(",", 1)[0].split()
                    if tokens:
                        ips.add(tokens[0])
        except OSError:
            continue

    return ips

