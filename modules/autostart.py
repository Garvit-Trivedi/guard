"""Manage user-level systemd autostart for 'guard watch' (Linux only)."""

from __future__ import annotations

import shutil
import subprocess
import sys
from pathlib import Path

from rich.panel import Panel
from rich.text import Text

from modules.utils import SEVERITY_COLORS, Severity, console, resolve_user_home
from modules.watch import _is_live_python_process

AUTOSTART_ACTIONS: tuple[str, ...] = ("enable", "disable", "status")
SERVICE_NAME = "guard-watch.service"
SYSTEMCTL_TIMEOUT_SECONDS = 15


def get_unit_path(home: Path | None = None) -> Path:
    """Return ~/.config/systemd/user/guard-watch.service respecting SUDO_USER."""
    user_home = home if home is not None else resolve_user_home()
    return user_home / ".config" / "systemd" / "user" / SERVICE_NAME


def get_guard_data_dir(home: Path | None = None) -> Path:
    """Return ~/.guard respecting SUDO_USER."""
    user_home = home if home is not None else resolve_user_home()
    return user_home / ".guard"


def render_unit_file(guard_exe: str) -> str:
    """Build the systemd user unit file text for guard-watch.service."""
    exec_bin = f'"{guard_exe}"' if " " in guard_exe else guard_exe
    return (
        "[Unit]\n"
        "Description=Guard personal security watcher\n"
        "\n"
        "[Service]\n"
        f"ExecStart={exec_bin} watch --interval 30 --quiet --notify\n"
        "Restart=on-failure\n"
        "RestartSec=30\n"
        "Nice=10\n"
        "NoNewPrivileges=yes\n"
        "\n"
        "[Install]\n"
        "WantedBy=default.target\n"
    )


def _check_systemd_supported() -> bool:
    """Verify Linux + systemctl exist; otherwise print platform advice and return False."""
    if sys.platform == "win32":
        console.print(
            Text(
                "Autostart via systemd is Linux-only. On Windows, create a Task Scheduler task for 'guard watch --interval 30 --quiet --notify'.",
                style=SEVERITY_COLORS[Severity.INFO],
            )
        )
        return False

    if sys.platform == "darwin":
        console.print(
            Text(
                "Autostart via systemd is Linux-only. On macOS, configure a LaunchAgent plist in ~/Library/LaunchAgents/ running 'guard watch --interval 30 --quiet --notify'.",
                style=SEVERITY_COLORS[Severity.INFO],
            )
        )
        return False

    if not sys.platform.startswith("linux") or not shutil.which("systemctl"):
        console.print(
            Text(
                "systemctl is not available on this system. Run 'guard watch --interval 30 --quiet --notify' in tmux/screen or your desktop autostart settings instead.",
                style=SEVERITY_COLORS[Severity.INFO],
            )
        )
        return False

    return True


def _get_live_watch_pid(guard_dir: Path) -> int | None:
    """Return live manual guard watch PID from watch.pid if running."""
    pidfile = guard_dir / "watch.pid"
    if not pidfile.is_file():
        return None
    try:
        pid = int(pidfile.read_text(encoding="utf-8").strip())
    except (ValueError, OSError):
        return None
    return pid if _is_live_python_process(pid) else None


def _run_systemctl(args: list[str]) -> subprocess.CompletedProcess[str] | None:
    """Execute systemctl safely without sudo or shell=True."""
    cmd = ["systemctl", "--user", *args]
    try:
        return subprocess.run(
            cmd,
            capture_output=True,
            text=True,
            timeout=SYSTEMCTL_TIMEOUT_SECONDS,
            check=False,
        )
    except subprocess.TimeoutExpired:
        console.print(
            Text(
                f"Warning: {' '.join(cmd)} timed out after {SYSTEMCTL_TIMEOUT_SECONDS}s.",
                style=SEVERITY_COLORS[Severity.WARNING],
            )
        )
        return None
    except OSError as exc:
        console.print(
            Text(
                f"Warning: Could not run {' '.join(cmd)} ({exc}).",
                style=SEVERITY_COLORS[Severity.WARNING],
            )
        )
        return None


def _confirm(prompt_text: str) -> bool:
    """Ask user for y/yes confirmation."""
    try:
        answer = input(prompt_text).strip().lower()
    except EOFError:
        return False
    return answer in ("y", "yes")


def _enable_autostart(yes: bool = False, home: Path | None = None) -> int:
    """Create ~/.config/systemd/user/guard-watch.service and enable+start it."""
    guard_exe = shutil.which("guard")
    if not guard_exe:
        console.print(
            Text(
                "Error: 'guard' executable not found on PATH. Run pip install -e . first.",
                style=SEVERITY_COLORS[Severity.DANGER],
            )
        )
        return 2

    unit_path = get_unit_path(home=home)
    unit_text = render_unit_file(guard_exe)
    console.print(f"Unit file path: {unit_path}")
    console.print(Panel(unit_text.rstrip("\n"), title=SERVICE_NAME, expand=False))

    live_pid = _get_live_watch_pid(get_guard_data_dir(home=home))
    if live_pid is not None:
        console.print(
            Text(
                f"Warning: Manual 'guard watch' is running (PID {live_pid}). "
                "The systemd service will refuse to start until the manual watcher is stopped.",
                style=SEVERITY_COLORS[Severity.WARNING],
            )
        )

    if not yes and not _confirm("Create and enable this? [y/N] "):
        console.print("Cancelled; no files or services changed.")
        return 0

    expected_dir = (home if home is not None else resolve_user_home()) / ".config" / "systemd" / "user"
    expected_dir.mkdir(parents=True, exist_ok=True)
    # Never write outside ~/.config/systemd/user.
    if unit_path.resolve().parent != expected_dir.resolve() or unit_path.name != SERVICE_NAME:
        console.print(Text("Error: Unsafe unit file destination refused.", style=SEVERITY_COLORS[Severity.DANGER]))
        return 2

    unit_path.write_text(unit_text, encoding="utf-8")

    reload_res = _run_systemctl(["daemon-reload"])
    if reload_res is None or reload_res.returncode != 0:
        err = reload_res.stderr.strip() if reload_res and reload_res.stderr else "systemctl daemon-reload failed"
        console.print(Text(f"Error: {err}", style=SEVERITY_COLORS[Severity.DANGER]))
        return 1

    enable_res = _run_systemctl(["enable", "--now", SERVICE_NAME])
    if enable_res is None or enable_res.returncode != 0:
        err = enable_res.stderr.strip() if enable_res and enable_res.stderr else "systemctl enable failed"
        console.print(Text(f"Error: {err}", style=SEVERITY_COLORS[Severity.WARNING]))
        return 1

    console.print(
        Text(
            f"Enabled and started {SERVICE_NAME}.",
            style=SEVERITY_COLORS[Severity.INFO],
        )
    )
    return 0


def _disable_autostart(yes: bool = False, home: Path | None = None) -> int:
    """Disable guard-watch.service and remove only its unit file after confirmation."""
    unit_path = get_unit_path(home=home)
    if not yes and not _confirm(f"Disable {SERVICE_NAME} and delete {unit_path}? [y/N] "):
        console.print("Cancelled; service left unchanged.")
        return 0

    disable_res = _run_systemctl(["disable", "--now", SERVICE_NAME])
    if disable_res is not None and disable_res.returncode != 0 and disable_res.stderr:
        console.print(
            Text(
                f"Note: systemctl disable reported: {disable_res.stderr.strip()}",
                style=SEVERITY_COLORS[Severity.WARNING],
            )
        )

    expected_dir = (home if home is not None else resolve_user_home()) / ".config" / "systemd" / "user"
    if (
        unit_path.is_file()
        and unit_path.resolve().parent == expected_dir.resolve()
        and unit_path.name == SERVICE_NAME
    ):
        unit_path.unlink()
        _run_systemctl(["daemon-reload"])
        console.print(
            Text(
                f"Disabled {SERVICE_NAME} and removed {unit_path}.",
                style=SEVERITY_COLORS[Severity.INFO],
            )
        )
    else:
        console.print(
            Text(
                f"Disabled {SERVICE_NAME} (unit file already absent).",
                style=SEVERITY_COLORS[Severity.INFO],
            )
        )
    return 0


def _status_autostart(home: Path | None = None) -> int:
    """Show systemctl is-active/is-enabled and the last 5 lines of watch.log."""
    active_res = _run_systemctl(["is-active", SERVICE_NAME])
    enabled_res = _run_systemctl(["is-enabled", SERVICE_NAME])

    active_state = (active_res.stdout or active_res.stderr or "unknown").strip() if active_res else "unknown"
    enabled_state = (enabled_res.stdout or enabled_res.stderr or "unknown").strip() if enabled_res else "unknown"

    console.print(f"Service: {SERVICE_NAME}")
    console.print(f"  is-active:  {active_state}")
    console.print(f"  is-enabled: {enabled_state}")

    guard_dir = get_guard_data_dir(home=home)
    live_pid = _get_live_watch_pid(guard_dir)
    if live_pid is not None:
        console.print(
            Text(
                f"Note: guard watch process is running (PID {live_pid}).",
                style=SEVERITY_COLORS[Severity.INFO],
            )
        )

    log_path = guard_dir / "watch.log"
    if not log_path.is_file():
        console.print("Recent watch.log: (no log file yet)")
        return 0

    try:
        lines = [line for line in log_path.read_text(encoding="utf-8", errors="ignore").splitlines() if line]
    except OSError as exc:
        console.print(Text(f"Could not read watch.log ({exc}).", style=SEVERITY_COLORS[Severity.WARNING]))
        return 0

    tail = lines[-5:]
    if not tail:
        console.print("Recent watch.log: (empty)")
    else:
        console.print("Recent watch.log (last 5 lines):")
        for line in tail:
            console.print(f"  {line}")
    return 0


def run_autostart(action: str, yes: bool = False, home: Path | None = None) -> int:
    """Dispatch guard autostart {enable,disable,status}."""
    if not _check_systemd_supported():
        return 0

    if action == "enable":
        return _enable_autostart(yes=yes, home=home)
    if action == "disable":
        return _disable_autostart(yes=yes, home=home)
    if action == "status":
        return _status_autostart(home=home)
    return 2
