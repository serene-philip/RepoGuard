from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path

from ..files import FileReader

IGNORE_MARKER = "repoguard:ignore"


@dataclass
class ScanContext:
    root: Path
    files: list[str]
    reader: FileReader
