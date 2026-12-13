"""Optional ``.repoguard.toml`` at the repository root.

exclude = ["tests/fixtures/**", "*.min.js"]   # glob patterns to skip
disable = ["GHA003", "docker"]                # rule IDs or whole categories
ignore_vulns = ["GHSA-xxxx-xxxx-xxxx"]        # accepted advisories (IDs or CVE aliases)
fail_on = "high"                              # critical | high | medium | low | none
"""

from __future__ import annotations

import tomllib
from dataclasses import dataclass, field
from pathlib import Path

CONFIG_NAME = ".repoguard.toml"


@dataclass
class Config:
    exclude: list[str] = field(default_factory=list)
    disable: list[str] = field(default_factory=list)
    ignore_vulns: list[str] = field(default_factory=list)
    fail_on: str | None = None


def load_config(root: Path, explicit: Path | None = None) -> Config:
    path = explicit or root / CONFIG_NAME
    if not path.is_file():
        if explicit:
            raise ValueError(f"config file not found: {explicit}")
        return Config()
    try:
        data = tomllib.loads(path.read_text(encoding="utf-8"))
    except tomllib.TOMLDecodeError as exc:
        raise ValueError(f"{path.name}: {exc}") from exc

    config = Config()
    for key, value in data.items():
        if key in ("exclude", "disable", "ignore_vulns"):
            if not (isinstance(value, list) and all(isinstance(v, str) for v in value)):
                raise ValueError(f"{path.name}: `{key}` must be a list of strings")
            setattr(config, key, value)
        elif key == "fail_on":
            if not isinstance(value, str):
                raise ValueError(f"{path.name}: `fail_on` must be a string")
            config.fail_on = value
        else:
            raise ValueError(f"{path.name}: unknown setting `{key}`")
    return config
