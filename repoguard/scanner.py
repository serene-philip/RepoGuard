"""Run all scanners and apply suppressions (config, baseline, dedupe)."""

from __future__ import annotations

import json
from collections.abc import Iterable
from dataclasses import dataclass, field
from pathlib import Path

from .files import FileReader, is_excluded, is_git_repo, list_files
from .models import Finding, Rule, ScanResult
from .osv import OSVClient
from .scanners import (
    ScanContext,
    dependencies,
    dockerfile,
    history,
    secrets,
    sensitive_files,
    workflows,
)

STATIC_RULES: list[Rule] = [
    *secrets.RULES,
    *dockerfile.RULES,
    *workflows.RULES,
    *sensitive_files.RULES,
]


@dataclass
class ScanOptions:
    offline: bool = False
    history: bool = False
    exclude: list[str] = field(default_factory=list)
    disable: list[str] = field(default_factory=list)
    ignore_vulns: list[str] = field(default_factory=list)
    baseline: set[str] = field(default_factory=set)


def run_scan(root: Path, options: ScanOptions, osv: OSVClient | None = None) -> ScanResult:
    root = root.resolve()
    result = ScanResult(root=root)
    files = list_files(root, options.exclude)
    result.files_scanned = len(files)
    ctx = ScanContext(root=root, files=files, reader=FileReader(root))

    findings: list[Finding] = []
    findings += secrets.scan(ctx)
    findings += dockerfile.scan(ctx)
    findings += workflows.scan(ctx)
    findings += sensitive_files.scan(ctx)
    if not options.offline:
        findings += dependencies.scan(ctx, osv or OSVClient(), result.errors)
    if options.history:
        if is_git_repo(root):
            try:
                findings += history.scan_history(root, lambda p: is_excluded(p, options.exclude))
            except RuntimeError as exc:
                result.errors.append(f"history scan failed: {exc}")
        else:
            result.errors.append("--history requested but the target is not a git repository")

    kept = _dedupe(findings)
    filtered = [f for f in kept if not _suppressed(f, options)]
    result.suppressed = len(kept) - len(filtered)
    result.findings = sorted(filtered, key=lambda f: (-f.severity, f.path, f.line or 0, f.rule.id))
    return result


def _dedupe(findings: Iterable[Finding]) -> list[Finding]:
    """One finding per fingerprint; a working-tree hit beats the same secret in history."""
    best: dict[str, Finding] = {}
    for f in findings:
        current = best.get(f.fingerprint)
        if current is None or (current.commit and not f.commit):
            best[f.fingerprint] = f
    return list(best.values())


def _suppressed(finding: Finding, options: ScanOptions) -> bool:
    rule = finding.rule
    disabled = {d.upper() for d in options.disable}
    if rule.id.upper() in disabled or rule.category.upper() in disabled:
        return True
    ignored_vulns = {v.upper() for v in options.ignore_vulns}
    if {rule.id.upper(), *(a.upper() for a in rule.aliases)} & ignored_vulns:
        return True
    return finding.fingerprint in options.baseline


# --- baselines ----------------------------------------------------------------


def load_baseline(path: Path) -> set[str]:
    data = json.loads(path.read_text(encoding="utf-8"))
    return {entry["fingerprint"] for entry in data.get("findings", [])}


def write_baseline(path: Path, result: ScanResult) -> None:
    entries = [
        {"fingerprint": f.fingerprint, "rule": f.rule.id, "path": f.path} for f in result.findings
    ]
    payload = {"version": 1, "findings": entries}
    path.write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")
