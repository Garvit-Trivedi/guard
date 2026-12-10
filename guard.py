#!/usr/bin/env python3
"""Entry point for the guard personal security and system health CLI."""

from __future__ import annotations

import argparse
from collections.abc import Sequence

from modules.net import run_net
from modules.procs import run_procs

PLACEHOLDER_COMMANDS: tuple[tuple[str, str], ...] = (
    ("startup", "Inspect startup programs and services"),
    ("scan", "Scan files and folders for threats"),
    ("web", "Analyze web and browser security"),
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

    # All placeholder subcommands print "Not implemented yet".
    print("Not implemented yet")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

