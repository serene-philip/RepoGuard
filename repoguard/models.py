from __future__ import annotations

import hashlib
from dataclasses import dataclass, field
from enum import IntEnum
from pathlib import Path


class Severity(IntEnum):
    LOW = 1
    MEDIUM = 2
    HIGH = 3
    CRITICAL = 4

    @classmethod
    def parse(cls, value: str) -> Severity:
        try:
            return cls[value.strip().upper()]
        except KeyError:
            raise ValueError(f"unknown severity: {value!r}") from None

    @property
    def sarif_level(self) -> str:
        if self >= Severity.HIGH:
            return "error"
        return "warning" if self == Severity.MEDIUM else "note"

    @property
    def security_score(self) -> str:
        """Numeric score GitHub code scanning uses to bucket alerts (critical/high/...)."""
        return {Severity.CRITICAL: "9.5", Severity.HIGH: "8.0", Severity.MEDIUM: "5.5"}.get(
            self, "3.0"
        )


@dataclass(frozen=True)
class Rule:
    id: str
    name: str
    severity: Severity
    category: str  # secrets | dependencies | docker | github-actions | files
    description: str
    remediation: str
    help_uri: str = ""
    aliases: tuple[str, ...] = ()


@dataclass
class Finding:
    rule: Rule
    path: str  # POSIX path relative to the scan root
    line: int | None
    message: str
    severity: Severity = None  # type: ignore[assignment]  # defaults to rule.severity
    snippet: str = ""
    commit: str | None = None
    # Stable detail (e.g. a hash of the secret, or pkg@version) so fingerprints
    # survive code moving to a different line. Used for baselines and dedupe.
    identity: str = ""

    def __post_init__(self) -> None:
        if self.severity is None:
            self.severity = self.rule.severity

    @property
    def fingerprint(self) -> str:
        basis = f"{self.rule.id}|{self.path}|{self.identity or self.message}"
        return hashlib.sha256(basis.encode("utf-8")).hexdigest()[:32]

    @property
    def location(self) -> str:
        loc = self.path + (f":{self.line}" if self.line else "")
        return f"{loc} @ {self.commit[:10]}" if self.commit else loc


@dataclass
class ScanResult:
    root: Path
    findings: list[Finding] = field(default_factory=list)
    errors: list[str] = field(default_factory=list)
    files_scanned: int = 0
    suppressed: int = 0

    def counts(self) -> dict[Severity, int]:
        out = dict.fromkeys(Severity, 0)
        for f in self.findings:
            out[f.severity] += 1
        return out
