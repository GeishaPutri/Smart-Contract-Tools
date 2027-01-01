"""Command-line interface for SolGuard."""

from __future__ import annotations

import argparse
from getpass import getpass
import sys
import time
import tempfile
from pathlib import Path

from . import __version__
from .analyzer import RULES, analyze_paths
from .config import config_path, get_api_key, set_api_key
from .report import render_csv, render_json, render_sarif, render_terminal, write_report
from .github import clone_github_repository
from .integrations import run_external_tools


SEVERITY_RANK = {"critical": 0, "high": 1, "medium": 2, "low": 3, "informational": 4}

LOGO = r"""
███████╗ ██████╗ ██╗      ██████╗ ██╗   ██╗ █████╗ ██████╗ ██████╗
██╔════╝██╔═══██╗██║     ██╔════╝ ██║   ██║██╔══██╗██╔══██╗██╔══██╗
███████╗██║   ██║██║     ██║  ███╗██║   ██║███████║██████╔╝██║  ██║
╚════██║██║   ██║██║     ██║   ██║██║   ██║██╔══██║██╔══██╗██║  ██║
███████║╚██████╔╝███████╗╚██████╔╝╚██████╔╝██║  ██║██║  ██║██████╔╝
╚══════╝ ╚═════╝ ╚══════╝ ╚═════╝  ╚═════╝ ╚═╝  ╚═╝╚═╝  ╚═╝╚═════╝
"""


def print_banner() -> None:
    print(LOGO.strip("\n"))
    print("SolGuard  |  Smart-contract security console")
    print("Terminal-only  |  80 rules  |  Local static analysis")
    print()


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="solguard",
        description="Cross-platform heuristic security scanner for Solidity smart contracts.",
    )
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    sub = parser.add_subparsers(dest="command", required=True)

    scan = sub.add_parser("scan", help="Scan Solidity files or a project directory")
    scan.add_argument("paths", nargs="+", help="Solidity file(s) or directory/directories")
    scan.add_argument("-f", "--format", choices=("terminal", "json", "csv", "sarif"), default="terminal")
    scan.add_argument("-o", "--output", help="Write report to this path")
    scan.add_argument("--exclude", action="append", default=[], help="Exclude path part (repeatable)")
    scan.add_argument("--severity", choices=("critical", "high", "medium", "low", "informational"),
                      help="Only show findings at or above this severity")
    scan.add_argument("--fail-on", choices=("critical", "high", "medium", "low", "informational"),
                      help="Return exit code 2 when findings meet this threshold")
    scan.add_argument("--with-tools", action="store_true",
                      help="Also run installed Slither/Mythril analyzers")

    github = sub.add_parser("scan-github", help="Clone and scan a public GitHub smart-contract repository")
    github.add_argument("url", help="Public https://github.com/owner/repository URL")
    github.add_argument("-f", "--format", choices=("terminal", "json", "csv", "sarif"), default="terminal")
    github.add_argument("-o", "--output", help="Write report to this path")
    github.add_argument("--exclude", action="append", default=[], help="Exclude path part (repeatable)")
    github.add_argument("--severity", choices=("critical", "high", "medium", "low", "informational"),
                        help="Only show findings at or above this severity")
    github.add_argument("--fail-on", choices=("critical", "high", "medium", "low", "informational"),
                        help="Return exit code 2 when findings meet this threshold")
    github.add_argument("--with-tools", action="store_true",
                        help="Also run installed Slither/Mythril analyzers")

    sub.add_parser("rules", help="List built-in detection rules")

    config = sub.add_parser("config", help="Manage local configuration")
    config_sub = config.add_subparsers(dest="config_command", required=True)
    key = config_sub.add_parser("set-api-key", help="Store an optional API key")
    key.add_argument("provider", help="Provider name, for example openai")
    key.add_argument("--key", help="API key (prompted securely if omitted)")
    status = config_sub.add_parser("status", help="Show configuration status")
    status.add_argument("--provider", default="openai")
    return parser


def run_scan(args: argparse.Namespace) -> int:
    started = time.monotonic()
    paths = [Path(p) for p in args.paths]
    findings, errors = analyze_paths(paths, args.exclude)
    if args.with_tools:
        tool_findings, tool_errors = run_external_tools(paths)
        findings.extend(tool_findings)
        errors.extend(tool_errors)
    if args.severity:
        threshold = SEVERITY_RANK[args.severity]
        findings = [f for f in findings if SEVERITY_RANK[f.severity] <= threshold]
    elapsed = time.monotonic() - started
    if args.format == "json":
        content = render_json(findings)
    elif args.format == "csv":
        content = render_csv(findings)
    elif args.format == "sarif":
        content = render_sarif(findings)
    else:
        content = render_terminal(findings, elapsed)
    if args.output:
        write_report(Path(args.output), content)
        print(f"Report written to {args.output}")
    else:
        print(content)
    for error in errors:
        print(f"ERROR: {error}", file=sys.stderr)
    if args.fail_on:
        threshold = SEVERITY_RANK[args.fail_on]
        if any(SEVERITY_RANK[f.severity] <= threshold for f in findings):
            return 2
    return 1 if errors else 0


def run_github_scan(args: argparse.Namespace) -> int:
    started = time.monotonic()
    try:
        with tempfile.TemporaryDirectory(prefix="solguard-") as directory:
            repository = clone_github_repository(args.url, Path(directory))
            findings, errors = analyze_paths([repository], args.exclude)
            if args.with_tools:
                tool_findings, tool_errors = run_external_tools([repository])
                findings.extend(tool_findings)
                errors.extend(tool_errors)
            elapsed = time.monotonic() - started
            if args.severity:
                threshold = SEVERITY_RANK[args.severity]
                findings = [f for f in findings if SEVERITY_RANK[f.severity] <= threshold]
            if args.format == "json":
                content = render_json(findings)
            elif args.format == "csv":
                content = render_csv(findings)
            elif args.format == "sarif":
                content = render_sarif(findings)
            else:
                content = render_terminal(findings, elapsed)
            if args.output:
                write_report(Path(args.output), content)
                print(f"Report written to {args.output}")
            else:
                print(content)
            for error in errors:
                print(f"ERROR: {error}", file=sys.stderr)
            if args.fail_on:
                threshold = SEVERITY_RANK[args.fail_on]
                if any(SEVERITY_RANK[f.severity] <= threshold for f in findings):
                    return 2
            return 1 if errors else 0
    except (OSError, RuntimeError, ValueError) as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 1


def run_rules() -> int:
    print("Built-in rules")
    print("=" * 14)
    for rule in RULES:
        print(f"{rule[0]} [{rule[2].upper()}] {rule[1]} ({rule[3]} confidence)")
    print("\nSolGuard is heuristic-based. Confirm findings with tests and manual review.")
    return 0


def run_config(args: argparse.Namespace) -> int:
    if args.config_command == "set-api-key":
        api_key = args.key or getpass(f"{args.provider} API key: ")
        if not api_key.strip():
            print("API key cannot be empty.", file=sys.stderr)
            return 2
        set_api_key(args.provider, api_key.strip())
        print(f"API key stored locally for provider '{args.provider}' in {config_path()}")
        print("The key is optional and is not required for local static scanning.")
        return 0
    if args.config_command == "status":
        present = get_api_key(args.provider) is not None
        print(f"Configuration: {config_path()}")
        print(f"{args.provider} API key configured: {'yes' if present else 'no'}")
        print("Static scanning: available without an API key")
        return 0
    return 2


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    print_banner()
    if args.command == "scan":
        return run_scan(args)
    if args.command == "scan-github":
        return run_github_scan(args)
    if args.command == "rules":
        return run_rules()
    if args.command == "config":
        return run_config(args)
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
