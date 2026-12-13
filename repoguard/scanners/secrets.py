"""Hard-coded credential detection.

Two layers:
1. Provider-specific patterns (AWS, GitHub, Stripe...) with near-zero false positives.
2. A generic ``secret_name = "value"`` rule gated by Shannon entropy and a
   placeholder filter, to catch custom credentials without drowning users in noise.

Matched values are never printed in full: reports show a redacted prefix only.
"""

from __future__ import annotations

import hashlib
import math
import re
from collections import Counter
from collections.abc import Iterator
from dataclasses import dataclass

from ..models import Finding, Rule, Severity
from . import IGNORE_MARKER, ScanContext

C, H, M = Severity.CRITICAL, Severity.HIGH, Severity.MEDIUM
ROTATE = "Revoke/rotate this credential now (it must be considered leaked), then load it from an environment variable or secret manager."


@dataclass(frozen=True)
class SecretPattern:
    rule: Rule
    regex: re.Pattern[str]
    group: int = 0
    placeholder_check: bool = False
    min_entropy: float = 0.0
    redact: bool = True


def _rule(rid: str, name: str, sev: Severity, desc: str, fix: str = ROTATE) -> Rule:
    return Rule(rid, name, sev, "secrets", desc, fix)


PATTERNS: list[SecretPattern] = [
    SecretPattern(
        _rule("SEC001", "AWS access key ID", H, "An AWS access key ID was found."),
        re.compile(r"\b((?:AKIA|ASIA)[0-9A-Z]{16})\b"),
        group=1,
        placeholder_check=True,
    ),
    SecretPattern(
        _rule("SEC002", "AWS secret access key", C, "An AWS secret access key was found."),
        re.compile(r"(?i)aws.{0,20}?(?:secret|private).{0,20}?['\"]([A-Za-z0-9/+=]{40})['\"]"),
        group=1,
        placeholder_check=True,
    ),
    SecretPattern(
        _rule("SEC003", "GitHub token", C, "A GitHub personal access / OAuth / app token."),
        re.compile(r"\b(gh[pousr]_[A-Za-z0-9]{36,255}|github_pat_[A-Za-z0-9_]{80,})\b"),
        group=1,
    ),
    SecretPattern(
        _rule("SEC004", "GitLab token", C, "A GitLab personal access token."),
        re.compile(r"\b(glpat-[A-Za-z0-9_-]{20,})\b"),
        group=1,
    ),
    SecretPattern(
        _rule("SEC005", "Slack token", H, "A Slack bot/user/app token."),
        re.compile(r"\b(xox[abposr]-[A-Za-z0-9-]{10,})\b"),
        group=1,
    ),
    SecretPattern(
        _rule("SEC006", "Slack webhook URL", M, "A Slack incoming-webhook URL; anyone can post."),
        re.compile(r"https://hooks\.slack\.com/services/T[A-Z0-9]+/B[A-Z0-9]+/[A-Za-z0-9]{20,}"),
    ),
    SecretPattern(
        _rule("SEC007", "Stripe live secret key", C, "A Stripe live-mode secret/restricted key."),
        re.compile(r"\b((?:sk|rk)_live_[A-Za-z0-9]{20,})\b"),
        group=1,
    ),
    SecretPattern(
        _rule("SEC008", "Google API key", H, "A Google Cloud / Firebase API key."),
        re.compile(r"\b(AIza[0-9A-Za-z_-]{35})\b"),
        group=1,
    ),
    SecretPattern(
        _rule("SEC009", "OpenAI API key", C, "An OpenAI API key."),
        re.compile(
            r"\b(sk-(?:proj|svcacct|admin)-[A-Za-z0-9_-]{40,}|sk-[A-Za-z0-9]{20}T3BlbkFJ[A-Za-z0-9]{20})\b"
        ),
        group=1,
    ),
    SecretPattern(
        _rule("SEC010", "Anthropic API key", C, "An Anthropic API key."),
        re.compile(r"\b(sk-ant-(?:api|admin)\d{2}-[A-Za-z0-9_-]{80,})"),
        group=1,
    ),
    SecretPattern(
        _rule("SEC011", "npm access token", C, "An npm registry access token."),
        re.compile(r"\b(npm_[A-Za-z0-9]{36})\b"),
        group=1,
    ),
    SecretPattern(
        _rule("SEC012", "Private key", C, "A PEM-encoded private key."),
        re.compile(
            r"-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP |ENCRYPTED )?PRIVATE KEY(?: BLOCK)?-----"
        ),
        redact=False,
    ),
    SecretPattern(
        _rule(
            "SEC013",
            "Credentials in connection string",
            H,
            "A database/broker URL with an embedded password.",
        ),
        re.compile(
            r"(?i)\b(?:postgres(?:ql)?|mysql|mariadb|mongodb(?:\+srv)?|rediss?|amqps?|mssql)"
            r"://[^\s:@/'\"]+:([^\s:@/'\"]{3,})@"
        ),
        group=1,
        placeholder_check=True,
    ),
    SecretPattern(
        _rule("SEC014", "JSON Web Token", M, "A JWT, which may be a valid session or API token."),
        re.compile(r"\b(eyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,})"),
        group=1,
    ),
    SecretPattern(
        _rule(
            "SEC100",
            "Generic hard-coded secret",
            M,
            "A high-entropy value assigned to a secret-looking variable.",
        ),
        re.compile(
            r"(?i)\b[a-z0-9_.-]*(?:api[_-]?key|secret|token|passwd|password|pwd|auth[_-]?key"
            r"|access[_-]?key|client[_-]?secret)[a-z0-9_.-]*['\"]?\s*(?::=|=>|[:=])\s*"
            r"['\"]([^'\"\s]{8,})['\"]"
        ),
        group=1,
        placeholder_check=True,
        min_entropy=3.0,
    ),
]

RULES = [p.rule for p in PATTERNS]

PLACEHOLDER_MARKERS = (
    "example", "changeme", "change_me", "change-me", "placeholder", "your_", "your-", "yourpass",
    "xxxx", "dummy", "sample", "fake", "redacted", "test", "<", ">", "${", "{{", "%(", "****",
    "...", "process.env", "os.environ", "getenv",
)  # fmt: skip
TRIVIAL_PASSWORDS = {"password", "pass", "secret", "postgres", "root", "admin", "user", "guest"}


def shannon_entropy(value: str) -> float:
    if not value:
        return 0.0
    n = len(value)
    return -sum(c / n * math.log2(c / n) for c in Counter(value).values())


def is_placeholder(value: str) -> bool:
    low = value.lower()
    if "{" in value and "}" in value:  # f-string / template interpolation
        return True
    return low in TRIVIAL_PASSWORDS or any(m in low for m in PLACEHOLDER_MARKERS)


def redact(value: str) -> str:
    if len(value) <= 8:
        return "*" * len(value)
    return f"{value[:4]}...({len(value)} chars)"


def _secret_hash(value: str) -> str:
    return hashlib.sha256(value.encode("utf-8")).hexdigest()[:16]


def scan_line(line: str) -> Iterator[tuple[SecretPattern, str]]:
    if IGNORE_MARKER in line:
        return
    claimed: list[tuple[int, int]] = []  # spans already reported by a more specific rule
    for pattern in PATTERNS:
        for match in pattern.regex.finditer(line):
            value = match.group(pattern.group)
            start, end = match.span(pattern.group)
            if any(s < end and start < e for s, e in claimed):
                continue
            if pattern.placeholder_check and is_placeholder(value):
                continue
            if pattern.min_entropy and shannon_entropy(value) < pattern.min_entropy:
                continue
            claimed.append((start, end))
            yield pattern, value


def scan_text(path: str, text: str, commit: str | None = None, line_offset: int = 0):
    findings = []
    for lineno, line in enumerate(text.splitlines(), 1):
        for pattern, value in scan_line(line):
            findings.append(make_finding(pattern, value, path, lineno + line_offset, commit))
    return findings


def make_finding(
    pattern: SecretPattern, value: str, path: str, line: int, commit: str | None = None
) -> Finding:
    shown = redact(value) if pattern.redact else value
    where = f" in commit {commit[:10]} (still in git history)" if commit else ""
    return Finding(
        rule=pattern.rule,
        path=path,
        line=line,
        message=f"{pattern.rule.name} found{where}: {shown}",
        snippet=shown,
        commit=commit,
        identity=_secret_hash(value),
    )


def scan(ctx: ScanContext) -> list[Finding]:
    findings = []
    for rel in ctx.files:
        text = ctx.reader.text(rel)
        if text is not None:
            findings.extend(scan_text(rel, text))
    return findings
