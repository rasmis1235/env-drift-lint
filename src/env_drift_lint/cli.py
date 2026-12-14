"""Command-line interface for env-drift-lint."""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

from env_drift_lint import __version__
from env_drift_lint.formatters import format_github, format_json, format_sarif, format_text
from env_drift_lint.scanner import apply_missing_keys_fix, scan_project


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="env-drift-lint",
        description="Compare .env.example against Python, JS/TS, GitHub Actions, and Docker Compose env usages.",
    )
    parser.add_argument(
        "path",
        nargs="?",
        default=".",
        help="Repository or file path to scan (default: current directory).",
    )
    parser.add_argument(
        "--template",
        default=None,
        help="Path to env template file relative to root (default: auto-detect .env.example/.env.template/.env.sample).",
    )
    parser.add_argument(
        "--format",
        choices=("text", "json", "sarif", "github"),
        default="text",
        help="Output format (default: text).",
    )
    parser.add_argument(
        "--strict",
        action="store_true",
        help="Treat warnings as errors and fail with exit code 1 on any warning or error.",
    )
    parser.add_argument(
        "--ignore",
        default="",
        help="Comma-separated rule codes to ignore (e.g., EDL003,EDL006).",
    )
    parser.add_argument(
        "--ignore-key",
        default="",
        help="Comma-separated env variable names to ignore (e.g., DEBUG,PORT).",
    )
    parser.add_argument(
        "--include-system-vars",
        action="store_true",
        help="Do not ignore default OS and GitHub runner variables such as PATH or GITHUB_SHA.",
    )
    parser.add_argument(
        "--fix",
        action="store_true",
        help="Append missing keys with empty values to the env template file.",
    )
    parser.add_argument(
        "--version",
        action="version",
        version=f"env-drift-lint {__version__}",
    )
    return parser


def _split_csv(value: str) -> set[str]:
    return {item.strip() for item in value.split(",") if item.strip()}


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    try:
        report = scan_project(
            Path(args.path),
            template_arg=args.template,
            ignored_rules=_split_csv(args.ignore),
            ignored_keys=_split_csv(args.ignore_key),
            include_system_vars=args.include_system_vars,
        )
    except (FileNotFoundError, ValueError) as exc:
        print(f"env-drift-lint error: {exc}", file=sys.stderr)
        return 2

    if args.fix and report.missing_template_keys:
        target, added = apply_missing_keys_fix(report)
        if added:
            report = scan_project(
                Path(args.path),
                template_arg=str(target.relative_to(report.root)) if args.template is None else args.template,
                ignored_rules=_split_csv(args.ignore),
                ignored_keys=_split_csv(args.ignore_key),
                include_system_vars=args.include_system_vars,
            )

    if args.format == "json":
        output = format_json(report, strict=args.strict)
    elif args.format == "sarif":
        output = format_sarif(report, strict=args.strict)
    elif args.format == "github":
        output = format_github(report, strict=args.strict)
    else:
        output = format_text(report, strict=args.strict)

    if output:
        print(output)

    errors, _ = report.count_by_severity(strict=args.strict)
    return 1 if errors > 0 else 0
