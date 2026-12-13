"""repoguard command-line interface.

Exit codes: 0 = clean (below --fail-on), 1 = findings at/above --fail-on, 2 = usage/runtime error.
"""

from __future__ import annotations

import argparse
import os
import sys
from pathlib import Path

from . import __version__
from .config import load_config
from .models import Severity
from .report import render_json, render_markdown, render_sarif, render_text
from .scanner import STATIC_RULES, ScanOptions, load_baseline, run_scan, write_baseline

FAIL_LEVELS = ["critical", "high", "medium", "low", "none"]
RENDERERS = {"json": render_json, "sarif": render_sarif, "markdown": render_markdown}


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="repoguard",
        description="Find leaked secrets, vulnerable dependencies and insecure configuration.",
    )
    parser.add_argument("--version", action="version", version=f"repoguard {__version__}")
    sub = parser.add_subparsers(dest="command", required=True)

    scan = sub.add_parser("scan", help="scan a repository")
    scan.add_argument("path", nargs="?", default=".", type=Path)
    scan.add_argument("-f", "--format", choices=["text", *RENDERERS], default="text")
    scan.add_argument("-o", "--output", type=Path, help="write the main report to a file")
    scan.add_argument("--sarif-output", type=Path, help="also write SARIF to this file")
    scan.add_argument("--json-output", type=Path, help="also write JSON to this file")
    scan.add_argument("--markdown-output", type=Path,
                      help="also write Markdown (appended if it is $GITHUB_STEP_SUMMARY)")  # fmt: skip
    scan.add_argument("--fail-on", choices=FAIL_LEVELS,
                      help="exit 1 if any finding is at least this severe (default: high)")  # fmt: skip
    scan.add_argument("--offline", action="store_true", help="skip the OSV dependency check")
    scan.add_argument(
        "--history", action="store_true", help="also scan all git history for secrets"
    )
    scan.add_argument("--exclude", action="append", default=[], metavar="GLOB")
    scan.add_argument("--disable", action="append", default=[], metavar="RULE_OR_CATEGORY")
    scan.add_argument("--config", type=Path, help="config file (default: <path>/.repoguard.toml)")
    scan.add_argument("--baseline", type=Path, help="ignore findings recorded in this baseline")
    scan.add_argument("--write-baseline", type=Path, metavar="FILE",
                      help="record current findings as accepted and exit 0")  # fmt: skip
    scan.add_argument("--no-color", action="store_true")
    scan.add_argument("-v", "--verbose", action="store_true",
                      help="list every advisory instead of grouping per package")  # fmt: skip

    sub.add_parser("rules", help="list the built-in rules")
    return parser


def _write(path: Path, content: str) -> None:
    summary = os.environ.get("GITHUB_STEP_SUMMARY")
    mode = "a" if summary and Path(summary).resolve() == path.resolve() else "w"
    with path.open(mode, encoding="utf-8") as fh:
        fh.write(content)


def _use_color(args: argparse.Namespace) -> bool:
    if args.no_color or os.environ.get("NO_COLOR") or args.output:
        return False
    return sys.stdout.isatty() or bool(os.environ.get("FORCE_COLOR"))


def cmd_rules() -> int:
    for rule in STATIC_RULES:
        print(f"{rule.id:<8} {rule.severity.name:<8} {rule.category:<15} {rule.name}")
    print("OSV IDs  (varies)  dependencies    Known-vulnerable dependency (live from OSV.dev)")
    return 0


def cmd_scan(args: argparse.Namespace) -> int:
    root: Path = args.path
    if not root.is_dir():
        print(f"error: not a directory: {root}", file=sys.stderr)
        return 2
    config = load_config(root, args.config)
    fail_on = args.fail_on or config.fail_on or "high"
    if fail_on not in FAIL_LEVELS:
        raise ValueError(f"invalid fail_on: {fail_on}")

    options = ScanOptions(
        offline=args.offline,
        history=args.history,
        exclude=[*config.exclude, *args.exclude],
        disable=[*config.disable, *args.disable],
        ignore_vulns=config.ignore_vulns,
        baseline=load_baseline(args.baseline) if args.baseline else set(),
    )
    result = run_scan(root, options)

    if args.write_baseline:
        write_baseline(args.write_baseline, result)
        print(f"Baseline with {len(result.findings)} finding(s) written to {args.write_baseline}")
        return 0

    if args.format == "text":
        report = render_text(result, color=_use_color(args), verbose=args.verbose)
    else:
        report = RENDERERS[args.format](result)
    if args.output:
        _write(args.output, report)
    else:
        sys.stdout.write(report)
    for path, renderer in (
        (args.sarif_output, render_sarif),
        (args.json_output, render_json),
        (args.markdown_output, render_markdown),
    ):
        if path:
            _write(path, renderer(result))

    if args.output and args.format != "text":
        print(render_text(result).splitlines()[-1], file=sys.stderr)  # one-line summary
    if fail_on == "none":
        return 0
    threshold = Severity.parse(fail_on)
    return 1 if any(f.severity >= threshold for f in result.findings) else 0


def main(argv: list[str] | None = None) -> int:
    # Emoji/ellipsis must never crash output on legacy Windows code pages.
    for stream in (sys.stdout, sys.stderr):
        if hasattr(stream, "reconfigure"):
            stream.reconfigure(errors="replace")
    args = build_parser().parse_args(argv)
    try:
        return cmd_rules() if args.command == "rules" else cmd_scan(args)
    except (ValueError, OSError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
