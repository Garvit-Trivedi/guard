"""Network connection analysis module for the guard CLI tool."""

from __future__ import annotations

import ipaddress
import json
import socket
from collections import Counter
from collections.abc import Callable
from dataclasses import dataclass

import psutil
from rich.console import Console
from rich.table import Table
from rich.text import Text

from modules.blocklist import load_blocklist, update_blocklist
from modules.findings import Finding, create_finding
from modules.procs import is_temp_path
from modules.utils import (
    SEVERITY_COLORS,
    SEVERITY_PRIORITY,
    Severity,
    console,
    format_flag,
)

# Ports commonly associated with backdoors, reverse shells, or C2 traffic.
SUSPICIOUS_PORTS = {4444, 1337, 31337, 6667, 5555, 9001, 12345}

# Maximum connections to a single remote IP before flagging a warning.
TOO_MANY_CONNECTIONS_THRESHOLD = 50


@dataclass(slots=True)
class ConnectionRecord:
    """Summary of one active ESTABLISHED network connection."""

    program: str
    pid: int | None
    exe: str
    remote_ip: str
    remote_port: int
    status: str
    owner_unknown: bool
    remote_ip_count: int = 1
    severity: Severity = Severity.INFO
    reason: str = ""

    def to_dict(self) -> dict[str, str | int | None]:
        """Convert this connection record into a JSON-serializable dictionary."""
        return {
            "program": self.program,
            "pid": self.pid,
            "remote_ip": self.remote_ip,
            "remote_port": self.remote_port,
            "status": self.status,
            "flag": self.severity.value,
            "reason": self.reason,
        }


@dataclass(slots=True)
class ListeningRecord:
    """Summary of one local LISTEN socket."""

    program: str
    pid: int | None
    local_ip: str
    local_port: int
    status: str
    protocol: str = "tcp"
    severity: Severity = Severity.INFO
    reason: str = ""

    def to_dict(self) -> dict[str, str | int | None]:
        """Convert this listening record into a JSON-serializable dictionary."""
        return {
            "program": self.program,
            "pid": self.pid,
            "local_ip": self.local_ip,
            "local_port": self.local_port,
            "status": self.status,
            "flag": self.severity.value,
            "reason": self.reason,
        }


@dataclass(slots=True)
class NetSummary:
    """Counts collected during a network scan."""

    total_connections: int = 0
    warnings: int = 0
    dangers: int = 0
    blocklist_ips: int = 0

    def to_dict(self) -> dict[str, int]:
        """Convert this summary into a JSON-serializable dictionary."""
        return {
            "total_connections": self.total_connections,
            "warnings": self.warnings,
            "dangers": self.dangers,
            "blocklist_ips": self.blocklist_ips,
        }


# Type alias for a network rule function.
NetRule = Callable[[ConnectionRecord, set[str]], tuple[Severity, str] | None]


def _unwrap_ip(ip_str: str) -> ipaddress.IPv4Address | ipaddress.IPv6Address | None:
    """Parse an IP string (stripping any zone ID) and unwrap IPv4-mapped IPv6."""
    clean = ip_str.split("%", 1)[0].strip()
    if not clean:
        return None
    try:
        parsed = ipaddress.ip_address(clean)
    except ValueError:
        return None
    mapped = getattr(parsed, "ipv4_mapped", None)
    return mapped if mapped is not None else parsed


def _is_local_or_private_ip(ip_str: str) -> bool:
    """Return True for loopback (127.x, ::1), private LAN, or link-local addresses."""
    ip_obj = _unwrap_ip(ip_str)
    if ip_obj is None:
        return False
    return ip_obj.is_loopback or ip_obj.is_private or ip_obj.is_link_local


def _is_loopback_ip(ip_str: str) -> bool:
    """Return True if the IP is a loopback address such as 127.0.0.1 or ::1."""
    ip_obj = _unwrap_ip(ip_str)
    if ip_obj is None:
        return False
    return ip_obj.is_loopback


def _ip_lookup_candidates(ip_str: str) -> tuple[str, ...]:
    """Return candidate IP strings for blocklist lookup (handles IPv4-mapped IPv6)."""
    clean = ip_str.split("%", 1)[0].strip()
    unwrapped = _unwrap_ip(clean)
    if unwrapped is not None and str(unwrapped) != clean:
        return (clean, str(unwrapped))
    return (clean,)


def _resolve_process_info(
    pid: int | None,
    cache: dict[int, tuple[str, str, bool]],
) -> tuple[str, str, bool]:
    """Return (program_name, exe_path, owner_unknown) safely for a PID."""
    if pid is None:
        return ("?", "", True)
    if pid in cache:
        return cache[pid]

    try:
        proc = psutil.Process(pid)
        try:
            name = proc.name() or "?"
        except psutil.AccessDenied:
            name = "?"

        try:
            exe = proc.exe() or ""
        except psutil.AccessDenied:
            exe = ""

        owner_unknown = name == "?"
        info = (name, exe, owner_unknown)
    except (psutil.ZombieProcess, psutil.NoSuchProcess):
        info = ("?", "", True)
    except psutil.AccessDenied:
        info = ("?", "", True)

    cache[pid] = info
    return info


def rule_blocklist(
    conn: ConnectionRecord,
    blocklist: set[str],
) -> tuple[Severity, str] | None:
    """Flag connections whose remote IP is in the threat blocklist."""
    if any(candidate in blocklist for candidate in _ip_lookup_candidates(conn.remote_ip)):
        return (Severity.DANGER, "Known malware server (blocklist)")
    return None


def rule_suspicious_port(
    conn: ConnectionRecord,
    blocklist: set[str],
) -> tuple[Severity, str] | None:
    """Flag connections to commonly abused remote ports."""
    if conn.remote_port in SUSPICIOUS_PORTS:
        return (Severity.WARNING, "Suspicious port")
    return None


def rule_temp_program(
    conn: ConnectionRecord,
    blocklist: set[str],
) -> tuple[Severity, str] | None:
    """Flag programs running from a Temp folder (unless allowlisted)."""
    if is_temp_path(conn.exe):
        return (Severity.WARNING, "Temp-folder program is using the internet")
    return None


def rule_too_many_connections(
    conn: ConnectionRecord,
    blocklist: set[str],
) -> tuple[Severity, str] | None:
    """Flag when more than 50 connections target the same remote IP."""
    if conn.remote_ip_count > TOO_MANY_CONNECTIONS_THRESHOLD:
        return (Severity.WARNING, "Too many connections to one IP")
    return None


def rule_owner_unknown(
    conn: ConnectionRecord,
    blocklist: set[str],
) -> tuple[Severity, str] | None:
    """Note connections whose owning process could not be identified."""
    if conn.owner_unknown:
        return (Severity.INFO, "Owner unknown (try running with sudo / as admin)")
    return None


# Ordered list of connection inspection rules. Add new rule functions here.
NET_RULES: list[NetRule] = [
    rule_blocklist,
    rule_suspicious_port,
    rule_temp_program,
    rule_too_many_connections,
    rule_owner_unknown,
]


def evaluate_connection(
    conn: ConnectionRecord,
    blocklist: set[str],
    rules: list[NetRule] = NET_RULES,
) -> None:
    """Apply all rules to a ConnectionRecord and store highest severity and reasons."""
    highest = Severity.INFO
    reasons: list[str] = []

    for rule in rules:
        result = rule(conn, blocklist)
        if result is None:
            continue
        severity, reason = result
        if SEVERITY_PRIORITY[severity] > SEVERITY_PRIORITY[highest]:
            highest = severity
        if reason and reason not in reasons:
            reasons.append(reason)

    conn.severity = highest
    conn.reason = "; ".join(reasons)


def _read_inet_connections(use_stderr: bool = False) -> list:
    """Read active inet connections safely, returning an empty list on AccessDenied."""
    try:
        return list(psutil.net_connections(kind="inet"))
    except psutil.AccessDenied:
        out_console = Console(stderr=True) if use_stderr else console
        out_console.print(
            Text(
                "Warning: Access denied reading network connections (try running with sudo / as admin).",
                style=SEVERITY_COLORS[Severity.WARNING],
            )
        )
        return []


def scan_connections(
    show_all: bool = False,
    blocklist: set[str] | None = None,
    rules: list[NetRule] = NET_RULES,
    use_stderr: bool = False,
) -> tuple[list[ConnectionRecord], NetSummary]:
    """Inspect ESTABLISHED network connections and return sorted records plus summary."""
    active_blocklist = blocklist if blocklist is not None else load_blocklist()
    proc_cache: dict[int, tuple[str, str, bool]] = {}
    records: list[ConnectionRecord] = []
    ip_counts: Counter[str] = Counter()

    for conn in _read_inet_connections(use_stderr=use_stderr):
        if conn.status != psutil.CONN_ESTABLISHED or not conn.raddr:
            continue

        remote_ip = getattr(conn.raddr, "ip", None) or conn.raddr[0]
        remote_port = int(getattr(conn.raddr, "port", None) or conn.raddr[1])

        if not show_all and _is_local_or_private_ip(remote_ip):
            continue

        program, exe, owner_unknown = _resolve_process_info(conn.pid, proc_cache)
        ip_counts[remote_ip] += 1
        records.append(
            ConnectionRecord(
                program=program,
                pid=conn.pid,
                exe=exe,
                remote_ip=remote_ip,
                remote_port=remote_port,
                status=conn.status,
                owner_unknown=owner_unknown,
            )
        )

    summary = NetSummary(
        total_connections=len(records),
        blocklist_ips=len(active_blocklist),
    )

    for record in records:
        record.remote_ip_count = ip_counts[record.remote_ip]
        evaluate_connection(record, blocklist=active_blocklist, rules=rules)
        if record.severity == Severity.WARNING:
            summary.warnings += 1
        elif record.severity == Severity.DANGER:
            summary.dangers += 1

    # Sort with DANGER first, then WARNING, then INFO.
    records.sort(
        key=lambda r: (
            -SEVERITY_PRIORITY[r.severity],
            r.program.lower(),
            r.remote_ip,
            r.remote_port,
        )
    )
    return records, summary


def scan_listening(
    blocklist: set[str] | None = None,
    use_stderr: bool = False,
) -> tuple[list[ListeningRecord], NetSummary]:
    """Inspect LISTEN sockets and flag interfaces reachable from the network."""
    active_blocklist = blocklist if blocklist is not None else load_blocklist()
    proc_cache: dict[int, tuple[str, str, bool]] = {}
    records: list[ListeningRecord] = []

    for conn in _read_inet_connections(use_stderr=use_stderr):
        if conn.status != psutil.CONN_LISTEN or not conn.laddr:
            continue

        local_ip = getattr(conn.laddr, "ip", None) or conn.laddr[0]
        local_port = int(getattr(conn.laddr, "port", None) or conn.laddr[1])
        protocol = "udp" if getattr(conn, "type", None) == socket.SOCK_DGRAM else "tcp"
        program, _, _ = _resolve_process_info(conn.pid, proc_cache)

        if _is_loopback_ip(local_ip):
            severity = Severity.INFO
            reason = "Localhost only"
        elif local_ip in ("0.0.0.0", "::"):
            severity = Severity.WARNING
            reason = "Listens on all interfaces (reachable from network)"
        else:
            severity = Severity.WARNING
            reason = "Listens on network interface"

        records.append(
            ListeningRecord(
                program=program,
                pid=conn.pid,
                local_ip=local_ip,
                local_port=local_port,
                status=conn.status,
                protocol=protocol,
                severity=severity,
                reason=reason,
            )
        )

    summary = NetSummary(
        total_connections=len(records),
        warnings=sum(1 for r in records if r.severity == Severity.WARNING),
        dangers=sum(1 for r in records if r.severity == Severity.DANGER),
        blocklist_ips=len(active_blocklist),
    )

    records.sort(
        key=lambda r: (
            -SEVERITY_PRIORITY[r.severity],
            r.local_port,
            r.program.lower(),
        )
    )
    return records, summary


def _print_summary(summary: NetSummary) -> None:
    """Print the final network scan summary line."""
    console.print(
        f"Summary: [bold]Total connections:[/bold] {summary.total_connections} | "
        f"[{SEVERITY_COLORS[Severity.WARNING]}]Warnings: {summary.warnings}[/] | "
        f"[{SEVERITY_COLORS[Severity.DANGER]}]Dangers: {summary.dangers}[/] | "
        f"[bold]Blocklist IPs:[/bold] {summary.blocklist_ips}"
    )


def render_connections_table(
    records: list[ConnectionRecord],
    summary: NetSummary,
) -> None:
    """Print ESTABLISHED connections as a Rich table followed by a summary."""
    table = Table(title="Active Network Connections")
    table.add_column("Program", style="bold", overflow="fold")
    table.add_column("PID", justify="right", style="cyan", no_wrap=True)
    table.add_column("Remote IP", overflow="fold")
    table.add_column("Remote Port", justify="right", no_wrap=True)
    table.add_column("Status", no_wrap=True)
    table.add_column("Flag", overflow="fold")

    for rec in records:
        table.add_row(
            rec.program,
            str(rec.pid) if rec.pid is not None else "-",
            rec.remote_ip,
            str(rec.remote_port),
            rec.status,
            format_flag(rec.severity, rec.reason),
        )

    console.print(table)
    _print_summary(summary)


def render_listening_table(
    records: list[ListeningRecord],
    summary: NetSummary,
) -> None:
    """Print LISTEN ports as a Rich table followed by a summary."""
    table = Table(title="Listening Ports")
    table.add_column("Program", style="bold", overflow="fold")
    table.add_column("PID", justify="right", style="cyan", no_wrap=True)
    table.add_column("Local IP", overflow="fold")
    table.add_column("Local Port", justify="right", no_wrap=True)
    table.add_column("Status", no_wrap=True)
    table.add_column("Flag", overflow="fold")

    for rec in records:
        table.add_row(
            rec.program,
            str(rec.pid) if rec.pid is not None else "-",
            rec.local_ip,
            str(rec.local_port),
            rec.status,
            format_flag(rec.severity, rec.reason),
        )

    console.print(table)
    _print_summary(summary)


def _connection_fix_advice(reason: str) -> str:
    """Return suggested fix advice for a flagged network connection."""
    lower = reason.lower()
    if "blocklist" in lower:
        return "Block this remote IP in your firewall and investigate the program."
    if "suspicious port" in lower:
        return "Verify why this program is connecting to a suspicious port."
    if "temp-folder" in lower:
        return "Stop the process and delete the temporary executable if untrusted."
    if "too many connections" in lower:
        return "Inspect why this program opened so many connections to one IP."
    return "Inspect this network connection."


def collect_findings(use_stderr: bool = False) -> list[Finding]:
    """Scan active connections and listening ports, returning WARNING/DANGER findings."""
    update_blocklist(force=False, use_stderr=use_stderr)
    blocklist = load_blocklist()
    findings: list[Finding] = []

    connections, _ = scan_connections(
        show_all=False,
        blocklist=blocklist,
        use_stderr=use_stderr,
    )
    for rec in connections:
        if rec.severity not in (Severity.WARNING, Severity.DANGER):
            continue
        title = f"{rec.program} -> {rec.remote_ip}:{rec.remote_port} ({rec.reason})"
        detail = f"pid={rec.pid if rec.pid is not None else '?'}, status={rec.status}"
        findings.append(
            create_finding(
                area="network",
                level=rec.severity,
                title=title,
                detail=detail,
                fix=_connection_fix_advice(rec.reason),
                key=f"{rec.program}:{rec.remote_ip}:{rec.remote_port}:{rec.reason}",
            )
        )

    listeners, _ = scan_listening(blocklist=blocklist, use_stderr=use_stderr)
    for rec in listeners:
        if rec.severity not in (Severity.WARNING, Severity.DANGER):
            continue
        title = f"{rec.program} listening on {rec.local_ip}:{rec.local_port} ({rec.reason})"
        detail = f"pid={rec.pid if rec.pid is not None else '?'}, status={rec.status}"
        findings.append(
            create_finding(
                area="network",
                level=rec.severity,
                title=title,
                detail=detail,
                fix="Bind the service to 127.0.0.1 if external network access is not needed.",
                key=f"{rec.protocol}:{rec.local_port}",
            )
        )

    return findings


def run_net(
    as_json: bool = False,
    show_all: bool = False,
    listening: bool = False,
    refresh_blocklist: bool = False,
) -> None:
    """Run network connection analysis or refresh the threat blocklist."""
    if refresh_blocklist:
        updated_path = update_blocklist(force=True, use_stderr=as_json)
        blocklist = load_blocklist()
        if as_json:
            print(
                json.dumps(
                    {
                        "updated": updated_path is not None,
                        "blocklist_ips": len(blocklist),
                    },
                    indent=2,
                )
            )
            return
        console.print(
            Text(
                f"Blocklist ready: {len(blocklist)} IPs loaded.",
                style=SEVERITY_COLORS[Severity.INFO],
            )
        )
        return

    update_blocklist(force=False, use_stderr=as_json)
    blocklist = load_blocklist()

    if listening:
        records, summary = scan_listening(blocklist=blocklist, use_stderr=as_json)
        if as_json:
            payload = {
                "connections": [rec.to_dict() for rec in records],
                "summary": summary.to_dict(),
            }
            print(json.dumps(payload, indent=2))
            return
        render_listening_table(records=records, summary=summary)
        return

    records, summary = scan_connections(
        show_all=show_all,
        blocklist=blocklist,
        use_stderr=as_json,
    )
    if as_json:
        payload = {
            "connections": [rec.to_dict() for rec in records],
            "summary": summary.to_dict(),
        }
        print(json.dumps(payload, indent=2))
        return
    render_connections_table(records=records, summary=summary)
