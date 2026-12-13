"""Output formats: terminal text, JSON, SARIF 2.1.0 and GitHub-flavoured Markdown."""

from __future__ import annotations

import json
from collections import Counter

from . import __version__
from .models import Finding, Rule, ScanResult, Severity

REPO_URL = "https://github.com/serene-philip/RepoGuard"

_COLORS = {
    Severity.CRITICAL: "\033[1;97;41m",
    Severity.HIGH: "\033[1;31m",
    Severity.MEDIUM: "\033[33m",
    Severity.LOW: "\033[36m",
}
_DIM, _BOLD, _RESET = "\033[2m", "\033[1m", "\033[0m"


def _summary_line(result: ScanResult) -> str:
    counts = result.counts()
    parts = [f"{counts[s]} {s.name.lower()}" for s in sorted(Severity, reverse=True)]
    total = len(result.findings)
    return f"{total} finding{'s' if total != 1 else ''} ({', '.join(parts)})"


# --- text ---------------------------------------------------------------------


def _dependency_groups(findings: list[Finding]) -> dict[tuple, list[Finding]]:
    groups: dict[tuple, list[Finding]] = {}
    for f in findings:
        if f.rule.category == "dependencies":
            groups.setdefault((f.path, f.line, f.identity), []).append(f)
    return groups


def render_text(result: ScanResult, color: bool = False, verbose: bool = False) -> str:
    def c(code: str, text: str) -> str:
        return f"{code}{text}{_RESET}" if color else text

    def header(severity: Severity, rule_id: str, location: str) -> str:
        label = f" {severity.name:<8} " if color else f"{severity.name:<8}"
        return f"{c(_COLORS[severity], label)} {c(_BOLD, rule_id)}  {location}"

    out = [c(_BOLD, f"RepoGuard {__version__}") + f" - scanned {result.files_scanned} files in "
           f"{result.root}", ""]  # fmt: skip
    # Unless verbose, one block per vulnerable package instead of one per advisory.
    groups = {} if verbose else _dependency_groups(result.findings)
    printed: set[tuple] = set()
    for f in result.findings:
        key = (f.path, f.line, f.identity)
        if key in groups and len(groups[key]) > 1:
            if key in printed:
                continue
            printed.add(key)
            vulns = groups[key]  # already sorted most severe first
            ecosystem, _, pkg = f.identity.partition(":")
            name, _, version = pkg.rpartition("@")
            by_sev = Counter(v.severity for v in vulns)
            breakdown = ", ".join(
                f"{by_sev[s]} {s.name.lower()}" for s in sorted(by_sev, reverse=True)
            )
            out.append(header(f.severity, "DEPENDENCY", f.location))
            out.append(f"          {name} {version} ({ecosystem}): {len(vulns)} known "
                       f"vulnerabilities ({breakdown})")  # fmt: skip
            for v in vulns[:3]:
                out.append(f"            - {v.rule.id}: {v.rule.description}")
            if len(vulns) > 3:
                out.append(f"            - ...and {len(vulns) - 3} more (use --verbose)")
            out.append(c(_DIM, f"          fix: upgrade {name} to the latest release; "
                               f"see https://osv.dev/list?ecosystem={ecosystem}&q={name}"))  # fmt: skip
            out.append("")
            continue
        out.append(header(f.severity, f.rule.id, f.location))
        out.append(f"          {f.message}")
        out.append(c(_DIM, f"          fix: {f.rule.remediation}"))
        out.append("")
    if not result.findings:
        out.append(c("\033[32m", "No issues found.") + "\n")
    for err in result.errors:
        out.append(c(_COLORS[Severity.MEDIUM], f"warning: {err}"))
    if result.suppressed:
        out.append(c(_DIM, f"{result.suppressed} finding(s) suppressed by config/baseline"))
    out.append(c(_BOLD, _summary_line(result)))
    return "\n".join(out) + "\n"


# --- json ---------------------------------------------------------------------


def finding_dict(f: Finding) -> dict:
    return {
        "rule_id": f.rule.id,
        "title": f.rule.name,
        "category": f.rule.category,
        "severity": f.severity.name.lower(),
        "path": f.path,
        "line": f.line,
        "commit": f.commit,
        "message": f.message,
        "remediation": f.rule.remediation,
        "help_uri": f.rule.help_uri or None,
        "fingerprint": f.fingerprint,
    }


def render_json(result: ScanResult) -> str:
    payload = {
        "tool": {"name": "repoguard", "version": __version__},
        "files_scanned": result.files_scanned,
        "summary": {s.name.lower(): n for s, n in result.counts().items()},
        "findings": [finding_dict(f) for f in result.findings],
        "errors": result.errors,
    }
    return json.dumps(payload, indent=2) + "\n"


# --- SARIF --------------------------------------------------------------------


def _sarif_rule(rule: Rule, severity: Severity) -> dict:
    entry = {
        "id": rule.id,
        "name": rule.id,
        "shortDescription": {"text": rule.name},
        "fullDescription": {"text": rule.description},
        "help": {
            "text": f"{rule.description}\n\nRemediation: {rule.remediation}",
            "markdown": f"{rule.description}\n\n**Remediation:** {rule.remediation}",
        },
        "defaultConfiguration": {"level": severity.sarif_level},
        "properties": {
            "tags": ["security", rule.category],
            "security-severity": severity.security_score,
            "precision": "high" if rule.category != "secrets" else "medium",
        },
    }
    if rule.help_uri:
        entry["helpUri"] = rule.help_uri
    return entry


def render_sarif(result: ScanResult) -> str:
    rules: list[dict] = []
    index: dict[str, int] = {}
    results = []
    for f in result.findings:
        if f.rule.id not in index:
            index[f.rule.id] = len(rules)
            rules.append(_sarif_rule(f.rule, f.severity))
        location = {
            "physicalLocation": {
                "artifactLocation": {"uri": f.path, "uriBaseId": "%SRCROOT%"},
                "region": {"startLine": f.line or 1},
            }
        }
        results.append(
            {
                "ruleId": f.rule.id,
                "ruleIndex": index[f.rule.id],
                "level": f.severity.sarif_level,
                "message": {"text": f"{f.message}\nFix: {f.rule.remediation}"},
                "locations": [location],
                "partialFingerprints": {"repoguard/v1": f.fingerprint},
            }
        )
    sarif = {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "RepoGuard",
                        "version": __version__,
                        "semanticVersion": __version__,
                        "informationUri": REPO_URL,
                        "rules": rules,
                    }
                },
                "results": results,
            }
        ],
    }
    return json.dumps(sarif, indent=2) + "\n"


# --- Markdown (GitHub job summary / PR comment) ---------------------------------

_EMOJI = {Severity.CRITICAL: "🟥", Severity.HIGH: "🟧", Severity.MEDIUM: "🟨", Severity.LOW: "🟦"}


def _md_cell(text: str) -> str:
    return text.replace("|", "\\|").replace("\n", " ")


def render_markdown(result: ScanResult, limit: int = 100) -> str:
    out = ["## 🛡️ RepoGuard security audit", ""]
    counts = result.counts()
    out.append(
        " ".join(
            f"{_EMOJI[s]} **{counts[s]}** {s.name.lower()}" for s in sorted(Severity, reverse=True)
        )
    )
    out.append("")
    if not result.findings:
        out.append("✅ No issues found.")
    else:
        out += ["| Severity | Rule | Location | Finding |", "|---|---|---|---|"]
        for f in result.findings[:limit]:
            out.append(
                f"| {_EMOJI[f.severity]} {f.severity.name.title()} | `{f.rule.id}` "
                f"| `{_md_cell(f.location)}` | {_md_cell(f.message)} |"
            )
        if len(result.findings) > limit:
            out.append(f"\n…and {len(result.findings) - limit} more.")
    for err in result.errors:
        out.append(f"\n> ⚠️ {_md_cell(err)}")
    return "\n".join(out) + "\n"
