"""Read-only system health and security checks for the guard CLI tool."""

from __future__ import annotations

import re
import subprocess
import sys
from collections.abc import Callable
from pathlib import Path

import psutil

from modules.findings import Finding, create_finding
from modules.utils import Severity, sudo_scan_hint

COMMAND_TIMEOUT_SECONDS = 5
APT_TIMEOUT_SECONDS = 20

ROOT_ERROR_MARKERS = (
    "need to be root",
    "must be root",
    "operation not permitted",
    "permission denied",
    "not authorized",
)
SKIP_DISK_MARKERS = ("snap", "loop", "squashfs")


def _run_readonly_cmd(cmd: list[str], timeout: int) -> subprocess.CompletedProcess[str] | None:
    """Run a read-only command safely, returning None if missing or timed out."""
    try:
        return subprocess.run(
            cmd,
            capture_output=True,
            text=True,
            timeout=timeout,
            check=False,
        )
    except (FileNotFoundError, subprocess.TimeoutExpired, OSError):
        return None


def _needs_root(result: subprocess.CompletedProcess[str]) -> bool:
    """Return True if a command failed due to insufficient privileges."""
    if result.returncode == 0:
        return False
    combined = f"{result.stdout}\n{result.stderr}".lower()
    return any(marker in combined for marker in ROOT_ERROR_MARKERS)


def check_firewall_linux() -> list[Finding]:
    """1. Check Linux firewall status via ufw, firewall-cmd, or nft."""
    if not sys.platform.startswith("linux"):
        return []

    saw_root_error = False
    saw_checked_tool = False

    ufw = _run_readonly_cmd(["ufw", "status"], COMMAND_TIMEOUT_SECONDS)
    if ufw is not None:
        if "status: active" in ufw.stdout.lower():
            return []
        if _needs_root(ufw):
            saw_root_error = True
        else:
            saw_checked_tool = True

    firewalld = _run_readonly_cmd(["firewall-cmd", "--state"], COMMAND_TIMEOUT_SECONDS)
    if firewalld is not None:
        if firewalld.returncode == 0 and "running" in firewalld.stdout.lower():
            return []
        if _needs_root(firewalld):
            saw_root_error = True
        else:
            saw_checked_tool = True

    nft = _run_readonly_cmd(["nft", "list", "ruleset"], COMMAND_TIMEOUT_SECONDS)
    if nft is not None:
        nft_out = nft.stdout.lower()
        if nft.returncode == 0 and ("table " in nft_out or "chain " in nft_out):
            return []
        if _needs_root(nft):
            saw_root_error = True
        elif nft.returncode == 0:
            saw_checked_tool = True

    if saw_checked_tool:
        return [
            create_finding(
                area="system",
                prefix="FW",
                level=Severity.WARNING,
                title="No active firewall found",
                detail="ufw, firewalld, and nftables did not report an active firewall",
                fix="sudo ufw enable",
                key="firewall",
            )
        ]

    if saw_root_error:
        return [
            create_finding(
                area="system",
                prefix="FW",
                level=Severity.INFO,
                title="Could not check firewall (run with sudo)",
                detail="Firewall check requires root privileges",
                fix=sudo_scan_hint("system"),
                key="firewall",
            )
        ]

    return []


def check_updates_linux() -> list[Finding]:
    """2. Check pending package updates on Linux via apt or dnf."""
    if not sys.platform.startswith("linux"):
        return []

    apt_res = _run_readonly_cmd(["apt", "list", "--upgradable"], APT_TIMEOUT_SECONDS)
    if apt_res is not None and apt_res.returncode == 0:
        pending = [
            line
            for line in apt_res.stdout.splitlines()
            if line.strip()
            and not line.startswith("Listing...")
            and "/" in line
        ]
        count = len(pending)
        if count > 20:
            return [
                create_finding(
                    area="system",
                    level=Severity.WARNING,
                    title=f"{count} pending package updates",
                    detail="More than 20 apt packages are waiting for updates",
                    fix="sudo apt update && sudo apt upgrade",
                    key="pending-updates",
                )
            ]
        if count > 0:
            return [
                create_finding(
                    area="system",
                    level=Severity.INFO,
                    title=f"{count} pending package updates",
                    detail=f"{count} apt package(s) can be upgraded",
                    fix="sudo apt update && sudo apt upgrade",
                    key="pending-updates",
                )
            ]
        return []

    dnf_res = _run_readonly_cmd(["dnf", "check-update", "-q"], COMMAND_TIMEOUT_SECONDS)
    if dnf_res is not None and dnf_res.returncode in (0, 100):
        pending = [
            line
            for line in dnf_res.stdout.splitlines()
            if line.strip()
            and not line.startswith(("Obsoleting ", "Security:"))
        ]
        count = len(pending)
        if count > 20:
            return [
                create_finding(
                    area="system",
                    level=Severity.WARNING,
                    title=f"{count} pending package updates",
                    detail="More than 20 dnf packages are waiting for updates",
                    fix="sudo apt update && sudo apt upgrade",
                    key="pending-updates",
                )
            ]
        if count > 0:
            return [
                create_finding(
                    area="system",
                    level=Severity.INFO,
                    title=f"{count} pending package updates",
                    detail=f"{count} dnf package(s) can be upgraded",
                    fix="sudo apt update && sudo apt upgrade",
                    key="pending-updates",
                )
            ]
    return []


def check_reboot_required(reboot_file: Path | None = None) -> list[Finding]:
    """3. Check whether /var/run/reboot-required exists."""
    target = reboot_file if reboot_file is not None else Path("/var/run/reboot-required")
    try:
        if target.exists():
            return [
                create_finding(
                    area="system",
                    level=Severity.INFO,
                    title="Reboot required",
                    detail=f"{target} exists",
                    fix="Reboot the system when convenient",
                    key="reboot-required",
                )
            ]
    except OSError:
        return []
    return []


def check_disk_usage() -> list[Finding]:
    """4. Check mounted disks for >90% (WARNING) or >95% (DANGER), skipping snap/loop/squashfs."""
    findings: list[Finding] = []
    try:
        partitions = psutil.disk_partitions(all=False)
    except OSError:
        return findings

    for part in partitions:
        meta = f"{part.fstype} {part.device} {part.mountpoint}".lower()
        if any(skip in meta for skip in SKIP_DISK_MARKERS):
            continue

        try:
            usage = psutil.disk_usage(part.mountpoint)
        except (PermissionError, OSError):
            continue

        if usage.percent > 95:
            findings.append(
                create_finding(
                    area="system",
                    level=Severity.DANGER,
                    title=f"Disk critically full on {part.mountpoint} ({usage.percent:.1f}%)",
                    detail=f"device={part.device}, mount={part.mountpoint}, used={usage.percent:.1f}%",
                    fix=f"Free up disk space on {part.mountpoint}",
                    key=f"disk-{part.mountpoint}",
                )
            )
        elif usage.percent > 90:
            findings.append(
                create_finding(
                    area="system",
                    level=Severity.WARNING,
                    title=f"Disk space low on {part.mountpoint} ({usage.percent:.1f}%)",
                    detail=f"device={part.device}, mount={part.mountpoint}, used={usage.percent:.1f}%",
                    fix=f"Clean up unused files on {part.mountpoint}",
                    key=f"disk-{part.mountpoint}",
                )
            )
    return findings


def check_memory_usage() -> list[Finding]:
    """5. Check RAM (>90% WARNING) and swap (>50% INFO) usage."""
    findings: list[Finding] = []
    try:
        vm = psutil.virtual_memory()
        if vm.percent > 90:
            findings.append(
                create_finding(
                    area="system",
                    level=Severity.WARNING,
                    title=f"High RAM usage ({vm.percent:.1f}%)",
                    detail=f"virtual_memory={vm.percent:.1f}%",
                    fix="Close unused memory-heavy applications",
                    key="ram-high",
                )
            )
    except OSError:
        pass

    try:
        swap = psutil.swap_memory()
        if swap.total > 0 and swap.percent > 50:
            findings.append(
                create_finding(
                    area="system",
                    level=Severity.INFO,
                    title=f"High swap usage ({swap.percent:.1f}%)",
                    detail=f"swap={swap.percent:.1f}%",
                    fix="Check if applications are using excessive memory",
                    key="swap-high",
                )
            )
    except OSError:
        pass

    return findings


def check_ssh_config(sshd_config_path: Path | None = None) -> list[Finding]:
    """6. Check /etc/ssh/sshd_config for insecure PermitRootLogin or PasswordAuthentication."""
    target = (
        sshd_config_path
        if sshd_config_path is not None
        else Path("/etc/ssh/sshd_config")
    )
    try:
        if not target.is_file():
            return []
        content = target.read_text(encoding="utf-8", errors="ignore")
    except (PermissionError, OSError):
        return []

    findings: list[Finding] = []
    seen_options: set[str] = set()
    for raw_line in content.splitlines():
        line = raw_line.split("#", 1)[0].strip()
        if not line:
            continue
        parts = line.split()
        if len(parts) < 2:
            continue
        key = parts[0].lower()
        val = parts[1].lower()
        if key == "permitrootlogin" and val == "yes" and key not in seen_options:
            seen_options.add(key)
            findings.append(
                create_finding(
                    area="system",
                    level=Severity.WARNING,
                    title="SSH allows root login (PermitRootLogin yes)",
                    detail=f"Found uncommented 'PermitRootLogin yes' in {target}",
                    fix="Set 'PermitRootLogin no' in /etc/ssh/sshd_config and reload sshd",
                    key="ssh-permit-root-login",
                )
            )
        elif key == "passwordauthentication" and val == "yes" and key not in seen_options:
            seen_options.add(key)
            findings.append(
                create_finding(
                    area="system",
                    level=Severity.WARNING,
                    title="SSH allows password login (PasswordAuthentication yes)",
                    detail=f"Found uncommented 'PasswordAuthentication yes' in {target}",
                    fix="Set 'PasswordAuthentication no' and use SSH keys",
                    key="ssh-password-auth",
                )
            )
    return findings


def check_uid_zero_users(passwd_path: Path | None = None) -> list[Finding]:
    """7. Check /etc/passwd for any account other than root with UID 0."""
    target = passwd_path if passwd_path is not None else Path("/etc/passwd")
    try:
        if not target.is_file():
            return []
        content = target.read_text(encoding="utf-8", errors="ignore")
    except (PermissionError, OSError):
        return []

    findings: list[Finding] = []
    for raw_line in content.splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#"):
            continue
        fields = line.split(":")
        if len(fields) < 3:
            continue
        username = fields[0].strip()
        uid_str = fields[2].strip()
        if uid_str == "0" and username != "root":
            findings.append(
                create_finding(
                    area="system",
                    level=Severity.DANGER,
                    title=f"Non-root user '{username}' has UID 0",
                    detail=f"Found UID 0 account '{username}' in {target}",
                    fix="Inspect /etc/passwd and remove or change UID 0 for this account",
                    key=f"uid0-{username}",
                )
            )
    return findings


def check_windows_security() -> list[Finding]:
    """8. Check Windows Defender and Windows Firewall status when running on Windows."""
    if sys.platform != "win32":
        return []

    findings: list[Finding] = []
    defender = _run_readonly_cmd(
        ["powershell", "-NoProfile", "-Command", "Get-MpComputerStatus"],
        COMMAND_TIMEOUT_SECONDS,
    )
    if defender is not None and defender.returncode == 0:
        out = defender.stdout
        if re.search(r"RealTimeProtectionEnabled\s*:\s*False", out, re.I) or re.search(
            r"AntivirusEnabled\s*:\s*False", out, re.I
        ):
            findings.append(
                create_finding(
                    area="system",
                    level=Severity.WARNING,
                    title="Windows Defender protection is off",
                    detail="Get-MpComputerStatus reported protection disabled",
                    fix="Enable Real-time protection in Windows Security",
                    key="windows-defender-off",
                )
            )

    fw = _run_readonly_cmd(
        ["netsh", "advfirewall", "show", "allprofiles"],
        COMMAND_TIMEOUT_SECONDS,
    )
    if fw is not None and fw.returncode == 0:
        if re.search(r"\bState\s+OFF\b", fw.stdout, re.I):
            findings.append(
                create_finding(
                    area="system",
                    prefix="FW",
                    level=Severity.WARNING,
                    title="Windows Firewall is off on a profile",
                    detail="netsh advfirewall reported State OFF",
                    fix="netsh advfirewall set allprofiles state on",
                    key="windows-firewall-off",
                )
            )

    return findings


SystemCheck = Callable[[], list[Finding]]

SYSTEM_CHECKS: list[SystemCheck] = [
    check_firewall_linux,
    check_updates_linux,
    check_reboot_required,
    check_disk_usage,
    check_memory_usage,
    check_ssh_config,
    check_uid_zero_users,
    check_windows_security,
]


def collect_findings() -> list[Finding]:
    """Run all system health checks safely and return the collected findings."""
    findings: list[Finding] = []
    for check_fn in SYSTEM_CHECKS:
        try:
            findings.extend(check_fn())
        except Exception:
            continue
    return findings

