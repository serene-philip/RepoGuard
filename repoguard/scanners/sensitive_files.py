"""Files that should almost never be committed, judged by name (and light content checks)."""

from __future__ import annotations

import posixpath
import re

from ..models import Finding, Rule, Severity
from . import ScanContext

R_FILE = Rule(
    "FILE001", "Sensitive file committed", Severity.HIGH, "files",
    "This file type typically contains credentials or private keys.",
    "Remove it from the repository (and from history with git filter-repo), rotate anything it "
    "contained, and add it to .gitignore.",
)  # fmt: skip
RULES = [R_FILE]

ENV_TEMPLATES = (".example", ".sample", ".template", ".dist", ".defaults", ".test")
SSH_KEYS = {"id_rsa", "id_dsa", "id_ecdsa", "id_ed25519"}
KEYSTORES = (".p12", ".pfx", ".jks", ".keystore", ".ppk")


def classify(path: str, read) -> str | None:
    """Return a reason string if ``path`` is sensitive. ``read`` lazily loads text."""
    base = posixpath.basename(path)
    low = base.lower()
    if low == ".env" or (low.startswith(".env.") and not low.endswith(ENV_TEMPLATES)):
        return "environment file with application secrets"
    if low in SSH_KEYS:
        return "SSH private key"
    if low.endswith(KEYSTORES):
        return "certificate/key store"
    if low.endswith(".tfstate") or low.endswith(".tfstate.backup"):
        return "Terraform state (stores resource secrets in plain text)"
    if low in (".git-credentials", ".htpasswd"):
        return "stored credentials"
    if path.endswith(".aws/credentials") or path == ".aws/credentials":
        return "AWS credentials file"
    if low in (".npmrc", ".pypirc"):
        text = read() or ""
        if re.search(r"(?i)(_authToken|_auth|password)\s*[=:]\s*\S", text):
            return f"{low} with registry credentials"
    return None


def scan(ctx: ScanContext) -> list[Finding]:
    findings = []
    for rel in ctx.files:
        reason = classify(rel, lambda rel=rel: ctx.reader.text(rel))
        if reason:
            findings.append(Finding(R_FILE, rel, None, f"Committed {reason}: {rel}", identity=rel))
    return findings
