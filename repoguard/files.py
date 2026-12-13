"""Enumerate and read repository files.

Inside a git repository we ask git for the file list, so ``.gitignore`` is
respected and we scan exactly what would be committed. Elsewhere we walk the
tree and skip well-known dependency/build directories.
"""

from __future__ import annotations

import fnmatch
import os
import shutil
import subprocess
from collections.abc import Iterable
from pathlib import Path

MAX_FILE_BYTES = 2 * 1024 * 1024
SKIP_DIRS = {
    ".git", "node_modules", ".venv", "venv", "__pycache__", ".tox", ".mypy_cache",
    ".pytest_cache", ".ruff_cache", ".next", "dist", "build", "target", ".terraform",
}  # fmt: skip


def git_executable() -> str | None:
    return shutil.which("git")


def is_git_repo(root: Path) -> bool:
    return (root / ".git").exists() and git_executable() is not None


def list_files(root: Path, excludes: Iterable[str] = ()) -> list[str]:
    files = _git_files(root) if is_git_repo(root) else None
    if files is None:
        files = _walk(root)
    patterns = list(excludes)
    return sorted(f for f in files if not is_excluded(f, patterns))


def _git_files(root: Path) -> list[str] | None:
    try:
        proc = subprocess.run(  # noqa: S603 - fixed argv, no shell
            [git_executable(), "-C", str(root), "ls-files", "-z", "--cached", "--others",
             "--exclude-standard"],
            capture_output=True, check=True, timeout=120,
        )  # fmt: skip
    except (subprocess.SubprocessError, OSError):
        return None
    paths = [p for p in proc.stdout.decode("utf-8", "surrogateescape").split("\0") if p]
    return [p for p in paths if (root / p).is_file()]  # drop deleted-but-staged files


def _walk(root: Path) -> list[str]:
    out = []
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = [d for d in dirnames if d not in SKIP_DIRS]
        rel_dir = Path(dirpath).relative_to(root)
        for name in filenames:
            out.append((rel_dir / name).as_posix())
    return out


def is_excluded(path: str, patterns: Iterable[str]) -> bool:
    """Glob match; a pattern naming a directory excludes everything under it.

    Note fnmatch's ``*`` also matches ``/``, so ``*.min.js`` matches at any depth.
    """
    for raw in patterns:
        pat = raw.strip().strip("/")
        if not pat:
            continue
        for p in {pat, pat.removeprefix("**/")}:
            if fnmatch.fnmatchcase(path, p) or fnmatch.fnmatchcase(path, p + "/*"):
                return True
    return False


class FileReader:
    """Reads text files once, skipping binaries and very large files."""

    def __init__(self, root: Path):
        self.root = root
        self._cache: dict[str, str | None] = {}

    def text(self, rel: str) -> str | None:
        if rel not in self._cache:
            self._cache[rel] = self._load(rel)
        return self._cache[rel]

    def _load(self, rel: str) -> str | None:
        path = self.root / rel
        try:
            if path.stat().st_size > MAX_FILE_BYTES:
                return None
            data = path.read_bytes()
        except OSError:
            return None
        if b"\0" in data[:8192]:
            return None  # binary
        return data.decode("utf-8", errors="replace")
