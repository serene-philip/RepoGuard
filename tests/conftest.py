from __future__ import annotations

import subprocess
from pathlib import Path

import pytest


def tok(prefix: str, body: str, length: int) -> str:
    """Build a fake secret at runtime so this repo never contains secret-shaped literals."""
    return prefix + (body * length)[:length]


GH_TOKEN = tok("gh" + "p_", "Zx9Qw2Er7Ty4Ui1Op3As", 36)
STRIPE = tok("sk" + "_live_", "4eRt7YuI9oP2", 24)
AWS_ID = "AK" + "IA" + "Q4ZT7M2X9K3W8P5R"
AWS_SECRET = tok("", "wJalrXUtnFEMIK7MDENGbPxRfiCYk3y9", 40)
SLACK = tok("xo" + "xb-", "2471-9902-AbXyQwErTy", 40)
GOOGLE = tok("AI" + "za", "SyD8f3Kq_9-xL2mN7pQ", 35)
NPM = tok("np" + "m_", "a1B2c3D4e5F6g7H8", 36)
ANTHROPIC = tok("sk-ant-" + "api03-", "Qx7-Lm2_Zp9Kd4Vb", 95)
PRIVATE_KEY_HEADER = "-----BEGIN " + "RSA PRIVATE KEY-----"


def write(root: Path, files: dict[str, str]) -> Path:
    for rel, content in files.items():
        path = root / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(content, encoding="utf-8")
    return root


def git(repo: Path, *args: str) -> str:
    return subprocess.run(
        ["git", "-C", str(repo), "-c", "user.name=t", "-c", "user.email=t@example.com",
         "-c", "commit.gpgsign=false", *args],
        check=True, capture_output=True, text=True,
    ).stdout  # fmt: skip


class FakeOSV:
    """In-memory OSV transport: {(ecosystem, name, version): [advisory, ...]}."""

    def __init__(self, db: dict[tuple[str, str, str], list[dict]]):
        self.db = db
        self.calls: list[tuple[str, str]] = []

    def __call__(self, method: str, url: str, body: dict | None) -> dict:
        self.calls.append((method, url))
        if url.endswith("/querybatch"):
            results = []
            for q in body["queries"]:
                key = (q["package"]["ecosystem"], q["package"]["name"], q["version"])
                results.append({"vulns": [{"id": v["id"]} for v in self.db.get(key, [])]})
            return {"results": results}
        vid = url.rsplit("/", 1)[1]
        for vulns in self.db.values():
            for v in vulns:
                if v["id"] == vid:
                    return v
        raise KeyError(vid)


@pytest.fixture
def repo(tmp_path) -> Path:
    root = tmp_path / "repo"
    root.mkdir()
    return root
