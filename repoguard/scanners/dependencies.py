"""Find dependencies with known vulnerabilities.

Parses lockfiles/manifests for exact versions, then checks every package
against OSV.dev, which aggregates GitHub Security Advisories, PyPA, RustSec,
the Go vulnerability database and more.
"""

from __future__ import annotations

import json
import posixpath
import re
import tomllib
from collections.abc import Callable
from dataclasses import dataclass

from ..cvss import base_score, severity_for_score
from ..models import Finding, Rule, Severity
from ..osv import OSVClient
from . import ScanContext


@dataclass(frozen=True)
class Package:
    ecosystem: str
    name: str
    version: str
    path: str
    line: int | None


# --- parsers ------------------------------------------------------------------


def _pypi_name(name: str) -> str:
    return re.sub(r"[-_.]+", "-", name).lower()  # PEP 503 normalization


def _line_of(text: str, needle: str) -> int | None:
    idx = text.find(needle)
    return None if idx < 0 else text.count("\n", 0, idx) + 1


REQ_RE = re.compile(
    r"([A-Za-z0-9][A-Za-z0-9._-]*)\s*(?:\[[^\]]*\])?\s*===?\s*([A-Za-z0-9][A-Za-z0-9.+!_-]*)"
)


def parse_requirements(path: str, text: str) -> list[Package]:
    out = []
    for lineno, raw in enumerate(text.splitlines(), 1):
        line = raw.split(" #", 1)[0].split(" --", 1)[0].split(";", 1)[0]
        line = line.rstrip("\\").strip()
        if not line or line.startswith(("#", "-")) or "://" in line:
            continue
        m = REQ_RE.fullmatch(line)
        if m:
            out.append(Package("PyPI", _pypi_name(m[1]), m[2], path, lineno))
    return out


def parse_poetry_lock(path: str, text: str) -> list[Package]:
    data = tomllib.loads(text)
    return [
        Package(
            "PyPI",
            _pypi_name(p["name"]),
            p["version"],
            path,
            _line_of(text, f'name = "{p["name"]}"'),
        )
        for p in data.get("package", [])
        if "name" in p and "version" in p
    ]


def parse_pipfile_lock(path: str, text: str) -> list[Package]:
    data = json.loads(text)
    out = []
    for section in ("default", "develop"):
        for name, info in data.get(section, {}).items():
            version = str(info.get("version", ""))
            if version.startswith("=="):
                out.append(
                    Package(
                        "PyPI", _pypi_name(name), version[2:], path, _line_of(text, f'"{name}"')
                    )
                )
    return out


def parse_package_lock(path: str, text: str) -> list[Package]:
    data = json.loads(text)
    out = []
    packages = data.get("packages")
    if isinstance(packages, dict):  # lockfileVersion 2 / 3
        for key, info in packages.items():
            if "node_modules/" not in key or info.get("link") or "version" not in info:
                continue
            name = info.get("name") or key.rsplit("node_modules/", 1)[1]
            out.append(Package("npm", name, info["version"], path, _line_of(text, f'"{key}"')))
        return out

    def walk(deps: dict) -> None:  # lockfileVersion 1
        for name, info in deps.items():
            if "version" in info:
                out.append(Package("npm", name, info["version"], path, _line_of(text, f'"{name}"')))
            walk(info.get("dependencies", {}))

    walk(data.get("dependencies", {}))
    return out


def parse_cargo_lock(path: str, text: str) -> list[Package]:
    data = tomllib.loads(text)
    return [
        Package("crates.io", p["name"], p["version"], path, _line_of(text, f'name = "{p["name"]}"'))
        for p in data.get("package", [])
        if p.get("source", "").startswith("registry+")  # skip local workspace crates
    ]


GO_REQ_RE = re.compile(r"^\s*(?:require\s+)?([^\s()]+\.[^\s()]+)\s+(v\d[^\s]*)")


def parse_go_mod(path: str, text: str) -> list[Package]:
    out = []
    in_block = False
    for lineno, line in enumerate(text.splitlines(), 1):
        stripped = line.strip()
        if stripped.startswith("require ("):
            in_block = True
            continue
        if in_block and stripped == ")":
            in_block = False
            continue
        if in_block or stripped.startswith("require "):
            m = GO_REQ_RE.match(stripped)
            if m:
                out.append(Package("Go", m[1], m[2], path, lineno))
    return out


Parser = Callable[[str, str], list[Package]]
PARSERS: dict[str, Parser] = {
    "poetry.lock": parse_poetry_lock,
    "Pipfile.lock": parse_pipfile_lock,
    "package-lock.json": parse_package_lock,
    "npm-shrinkwrap.json": parse_package_lock,
    "Cargo.lock": parse_cargo_lock,
    "go.mod": parse_go_mod,
}


def parser_for(path: str) -> Parser | None:
    base = posixpath.basename(path)
    if base in PARSERS:
        return PARSERS[base]
    if re.fullmatch(r"requirements.*\.txt", base) or (
        base.endswith(".txt") and "/requirements/" in f"/{path}"
    ):
        return parse_requirements
    return None


def collect_packages(ctx: ScanContext, errors: list[str]) -> list[Package]:
    packages = []
    for rel in ctx.files:
        parser = parser_for(rel)
        text = ctx.reader.text(rel) if parser else None
        if parser is None or text is None:
            continue
        try:
            packages.extend(parser(rel, text))
        except (ValueError, KeyError, TypeError, tomllib.TOMLDecodeError) as exc:
            errors.append(f"could not parse {rel}: {exc}")
    return packages


# --- advisories -> findings -----------------------------------------------------

_SEVERITY_WORDS = {"CRITICAL": Severity.CRITICAL, "HIGH": Severity.HIGH,
                   "MODERATE": Severity.MEDIUM, "MEDIUM": Severity.MEDIUM, "LOW": Severity.LOW}  # fmt: skip


def advisory_severity(vuln: dict) -> Severity:
    """Prefer a computed CVSS v3 score, then the database's own label, else MEDIUM."""
    for entry in vuln.get("severity", []):
        if entry.get("type") == "CVSS_V3":
            try:
                return severity_for_score(base_score(entry["score"]))
            except (KeyError, ValueError):
                pass
    labels = [vuln.get("database_specific", {}).get("severity")]
    for affected in vuln.get("affected", []):
        labels.append(affected.get("database_specific", {}).get("severity"))
        labels.append(affected.get("ecosystem_specific", {}).get("severity"))
    for label in labels:
        if isinstance(label, str) and label.upper() in _SEVERITY_WORDS:
            return _SEVERITY_WORDS[label.upper()]
    return Severity.MEDIUM


def fixed_versions(vuln: dict, pkg: Package) -> list[str]:
    def norm(n: str) -> str:
        return _pypi_name(n) if pkg.ecosystem == "PyPI" else n

    fixed: list[str] = []
    for affected in vuln.get("affected", []):
        ap = affected.get("package", {})
        if ap.get("ecosystem") != pkg.ecosystem or norm(ap.get("name", "")) != norm(pkg.name):
            continue
        for rng in affected.get("ranges", []):
            for event in rng.get("events", []):
                if "fixed" in event and event["fixed"] not in fixed:
                    fixed.append(event["fixed"])
    return fixed


def vuln_finding(pkg: Package, vuln: dict) -> Finding:
    vid = vuln["id"]
    aliases = tuple(vuln.get("aliases", []))
    summary = (vuln.get("summary") or vuln.get("details", "").split("\n")[0] or vid).strip()
    fixed = fixed_versions(vuln, pkg)
    cves = [a for a in aliases if a.startswith("CVE-")]
    remediation = (
        f"Upgrade {pkg.name} to {' or '.join(fixed)} or later."
        if fixed
        else "No fixed version is published; consider an alternative package or mitigate."
    )
    rule = Rule(
        id=vid,
        name=f"Vulnerable dependency: {summary}"[:200],
        severity=advisory_severity(vuln),
        category="dependencies",
        description=summary,
        remediation=remediation,
        help_uri=f"https://osv.dev/vulnerability/{vid}",
        aliases=aliases,
    )
    ids = ", ".join([vid, *cves])
    return Finding(
        rule=rule,
        path=pkg.path,
        line=pkg.line,
        message=f"{pkg.name} {pkg.version} ({pkg.ecosystem}): {summary} [{ids}]",
        snippet=f"{pkg.name}=={pkg.version}",
        identity=f"{pkg.ecosystem}:{pkg.name}@{pkg.version}",
    )


def scan(ctx: ScanContext, client: OSVClient, errors: list[str]) -> list[Finding]:
    packages = collect_packages(ctx, errors)
    if not packages:
        return []
    unique = list(dict.fromkeys((p.ecosystem, p.name, p.version) for p in packages))
    try:
        ids_per_package = dict(zip(unique, client.query(unique), strict=True))
        all_ids = [i for ids in ids_per_package.values() for i in ids]
        advisories = client.vulns(all_ids)
    except Exception as exc:  # network errors must not crash the whole scan
        errors.append(f"dependency check skipped: could not reach OSV.dev ({exc})")
        return []

    findings = []
    for pkg in packages:
        seen: set[str] = set()  # OSV often returns the same issue as GHSA + PYSEC + CVE
        for vid in ids_per_package[(pkg.ecosystem, pkg.name, pkg.version)]:
            vuln = advisories[vid]
            names = {vid, *vuln.get("aliases", [])}
            if vuln.get("withdrawn") or names & seen:
                continue
            seen |= names
            findings.append(vuln_finding(pkg, vuln))
    return findings
