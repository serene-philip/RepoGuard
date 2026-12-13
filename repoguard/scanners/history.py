"""Scan every line ever *added* in git history for secrets.

Deleting a secret in a later commit does not remove it: anyone who clones the
repository can still read it. This streams ``git log -p`` (constant memory) and
runs the secret rules over added lines only, tracking file path and line number
from the diff headers.
"""

from __future__ import annotations

import re
import subprocess
from collections.abc import Callable, Iterable, Iterator
from pathlib import Path

from ..files import git_executable
from ..models import Finding
from . import secrets

COMMIT_MARKER = "\x1erepoguard-commit:"
HUNK_RE = re.compile(r"^@@ -\d+(?:,\d+)? \+(\d+)(?:,\d+)? @@")


def parse_log(lines: Iterable[str]) -> Iterator[tuple[str, str, int, str]]:
    """Yield (commit, path, line_number, added_line) from ``git log -p -U0`` output."""
    commit = path = None
    lineno = 0
    prev = ""
    for raw in lines:
        line = raw.rstrip("\n")
        is_header = line.startswith("+++ ") and prev.startswith("--- ")
        prev = line
        if line.startswith(COMMIT_MARKER):
            commit, path = line[len(COMMIT_MARKER) :], None
        elif is_header:
            target = line[4:]
            path = target[2:] if target.startswith("b/") else None  # /dev/null = deletion
        elif line.startswith("@@"):
            m = HUNK_RE.match(line)
            lineno = int(m.group(1)) if m else 0
        elif line.startswith("+") and commit and path:
            yield commit, path, lineno, line[1:]
            lineno += 1


def scan_history(
    root: Path, is_excluded: Callable[[str], bool] = lambda _p: False
) -> list[Finding]:
    git = git_executable()
    if git is None:
        raise RuntimeError("git is not installed")
    cmd = [
        git, "-C", str(root), "-c", "core.quotepath=off", "log", "--all", "-p", "-U0",
        "--no-color", "--no-ext-diff", "--no-renames", f"--format={COMMIT_MARKER}%H",
    ]  # fmt: skip
    findings: list[Finding] = []
    with subprocess.Popen(  # noqa: S603 - fixed argv, no shell
        cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, encoding="utf-8", errors="replace"
    ) as proc:
        assert proc.stdout is not None
        for commit, path, lineno, text in parse_log(proc.stdout):
            if is_excluded(path):
                continue
            for pattern, value in secrets.scan_line(text):
                findings.append(secrets.make_finding(pattern, value, path, lineno, commit))
        stderr = proc.stderr.read() if proc.stderr else ""
    if proc.returncode not in (0, None):
        raise RuntimeError(f"git log failed: {stderr.strip()}")
    return findings
