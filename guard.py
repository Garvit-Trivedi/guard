#!/usr/bin/env python3
"""Entry point for the guard personal security and system health CLI."""

from __future__ import annotations

import argparse
from collections.abc import Sequence

from modules.net import run_net
from modules.procs import run_procs
from modules.scan import SCAN_AREAS, run_scan
from modules.startup import run_startup
from modules.web import WEB_STACKS, run_web

PLACEHOLDER_COMMANDS: tuple[tuple[str, str], ...] = (
    ("code", "Inspect local code for security issues"),
    ("watch", "Monitor system activity"),
    ("explain", "Explain security findings"),
    ("fix", "Apply recommended fixes"),
)


def positive_int(value: str) -> int:
    """Parse a positive integer (>= 1) for CLI arguments."""
    parsed = int(value)
    if parsed < 1:
        raise argparse.ArgumentTypeError("value must be at least 1")
    return parsed


def build_parser() -> argparse.ArgumentParser:
    """Create the top-level argument parser and all subcommands."""
    parser = argparse.ArgumentParser(
        prog="guard",
        description="Personal security and system health CLI.",
    )
    subparsers = parser.add_subparsers(dest="command", metavar="COMMAND")

    # Implemented subcommand: procs
    procs_parser = subparsers.add_parser(
        "procs",
        help="Analyze running processes",
    )
    procs_parser.add_argument(
        "--top",
        type=positive_int,
        default=10,
        metavar="N",
        help="Number of top processes to display (default: 10)",
    )
    procs_parser.add_argument(
        "--sort",
        choices=("ram", "cpu"),
        default="ram",
        help="Sort processes by 'ram' or 'cpu' (default: ram)",
    )
    procs_parser.add_argument(
        "--json",
        action="store_true",
        dest="as_json",
        help="Output results as JSON instead of a table",
    )

    # Implemented subcommand: net
    net_parser = subparsers.add_parser(
        "net",
        help="Inspect active network connections",
    )
    net_parser.add_argument(
        "--json",
        action="store_true",
        dest="as_json",
        help="Output results as JSON instead of a table",
    )
    net_parser.add_argument(
        "--all",
        action="store_true",
        dest="show_all",
        help="Include loopback and private LAN connections",
    )
    net_parser.add_argument(
        "--listening",
        action="store_true",
        help="Show listening ports instead of active connections",
    )
    net_parser.add_argument(
        "--update-blocklist",
        action="store_true",
        dest="refresh_blocklist",
        help="Force a blocklist refresh and exit",
    )

    # Implemented subcommand: startup
    startup_parser = subparsers.add_parser(
        "startup",
        help="Inspect startup programs and services",
    )
    startup_parser.add_argument(
        "--json",
        action="store_true",
        dest="as_json",
        help="Output results as JSON instead of a table",
    )
    startup_parser.add_argument(
        "--all",
        action="store_true",
        dest="show_all",
        help="Include plain INFO items with no findings",
    )

    # Implemented subcommand: scan
    scan_parser = subparsers.add_parser(
        "scan",
        help="Run a full read-only security and system health scan",
    )
    scan_parser.add_argument(
        "--json",
        action="store_true",
        dest="as_json",
        help="Output scan report as JSON",
    )
    scan_parser.add_argument(
        "--save",
        action="store_true",
        help="Save JSON report to ~/.guard/reports/",
    )
    scan_parser.add_argument(
        "--area",
        choices=SCAN_AREAS,
        default=None,
        help="Scan only one area (process, network, startup, system)",
    )

    # Implemented subcommand: web
    web_parser = subparsers.add_parser(
        "web",
        help="Analyze web and browser security (passive)",
    )
    web_parser.add_argument(
        "url",
        metavar="URL",
        help="Target URL to check",
    )
    web_parser.add_argument(
        "--json",
        action="store_true",
        dest="as_json",
        help="Output web scan report as JSON",
    )
    web_parser.add_argument(
        "--save",
        action="store_true",
        help="Save JSON report to ~/.guard/reports/",
    )
    web_parser.add_argument(
        "--timeout",
        type=positive_int,
        default=8,
        help="HTTP/TLS request timeout in seconds (default: 8)",
    )
    web_parser.add_argument(
        "--stack",
        choices=WEB_STACKS,
        default=None,
        help="Server framework for tailored fix snippets",
    )
    web_parser.add_argument(
        "--yes-i-own-this",
        action="store_true",
        dest="yes_i_own_this",
        help="Confirm ownership before scanning non-local hosts",
    )

    # Placeholder subcommands for future modules.
    for name, help_text in PLACEHOLDER_COMMANDS:
        subparsers.add_parser(name, help=help_text)

    return parser


def main(argv: Sequence[str] | None = None) -> int:
    """Parse CLI arguments and dispatch to the selected subcommand."""
    parser = build_parser()
    args = parser.parse_args(argv)

    if args.command is None:
        parser.print_help()
        return 0

    if args.command == "procs":
        run_procs(top=args.top, sort_by=args.sort, as_json=args.as_json)
        return 0

    if args.command == "net":
        run_net(
            as_json=args.as_json,
            show_all=args.show_all,
            listening=args.listening,
            refresh_blocklist=args.refresh_blocklist,
        )
        return 0

    if args.command == "startup":
        run_startup(as_json=args.as_json, show_all=args.show_all)
        return 0

    if args.command == "scan":
        return run_scan(
            as_json=args.as_json,
            save=args.save,
            area=args.area,
        )

    if args.command == "web":
        return run_web(
            url=args.url,
            as_json=args.as_json,
            save=args.save,
            timeout=args.timeout,
            stack=args.stack,
            yes_i_own_this=args.yes_i_own_this,
        )

    # All placeholder subcommands print "Not implemented yet".
    print("Not implemented yet")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

