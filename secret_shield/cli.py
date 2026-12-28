"""Command-line interface for secret-shield."""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

from . import __version__
from .git_hook import install_hook, uninstall_hook
from .reporter import report_findings
from .scanner import scan_path, scan_staged


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="secret-shield",
        description="Scan files and staged Git changes for leaked secrets.",
    )
    commands = parser.add_subparsers(dest="command", required=True)
    scan_command = commands.add_parser("scan", help="scan a file or directory")
    scan_command.add_argument("path", nargs="?", default=".", type=Path)
    commands.add_parser("staged", help="scan newly added staged Git lines")
    commands.add_parser("install-hook", help="install the Git pre-commit hook")
    commands.add_parser("uninstall-hook", help="remove only the managed Git hook")
    commands.add_parser("version", help="show the installed version")
    return parser


def main(argv: list[str] | None = None) -> int:
    args = _parser().parse_args(argv)
    try:
        if args.command == "version":
            print(f"secret-shield {__version__}")
            return 0
        if args.command == "install-hook":
            print(f"Installed secret-shield pre-commit hook at {install_hook()}")
            return 0
        if args.command == "uninstall-hook":
            if uninstall_hook():
                print("Removed the secret-shield pre-commit hook.")
            else:
                print("No secret-shield hook was installed.")
            return 0
        result = scan_staged() if args.command == "staged" else scan_path(args.path)
        report_findings(result.findings)
        if not result.findings:
            print(f"Scanned {result.files_scanned} file(s).")
        return 1 if result.findings else 0
    except (OSError, RuntimeError, ValueError) as error:
        print(f"secret-shield: error: {error}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
