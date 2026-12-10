"""Shared helpers for console output and severity levels."""

from enum import Enum

from rich.console import Console
from rich.text import Text

# Shared Rich console instance for consistent terminal output.
console = Console()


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

