"""Dockerfile hardening checks."""

from __future__ import annotations

import posixpath
import re
from collections.abc import Iterator

from ..models import Finding, Rule, Severity
from . import IGNORE_MARKER, ScanContext

R_ROOT = Rule(
    "DKR001", "Container runs as root", Severity.MEDIUM, "docker",
    "The final image stage never switches to a non-root USER, so a compromise of the "
    "app gives root inside the container (and makes container escapes easier).",
    "Create an unprivileged user and add `USER <name>` before the CMD/ENTRYPOINT.",
)  # fmt: skip
R_TAG = Rule(
    "DKR002", "Unpinned base image", Severity.LOW, "docker",
    "The base image has no tag or uses `latest`, so builds are not reproducible and can "
    "silently pull in a compromised or breaking image.",
    "Pin a specific version tag, ideally with a digest: `FROM python:3.12-slim@sha256:...`.",
)  # fmt: skip
R_PIPE = Rule(
    "DKR003", "Remote script piped to shell", Severity.MEDIUM, "docker",
    "`curl | sh` runs whatever the server returns at build time, with no integrity check.",
    "Download to a file, verify a checksum or signature, then execute it.",
)  # fmt: skip
R_ENV_SECRET = Rule(
    "DKR004", "Secret baked into image", Severity.HIGH, "docker",
    "A secret-looking ENV/ARG has a value in the Dockerfile. It is stored in the image "
    "layers and visible to anyone who can pull the image (`docker history`).",
    "Use BuildKit secrets (`RUN --mount=type=secret,id=...`) or inject it at runtime.",
)  # fmt: skip
R_ARG_SECRET = Rule(
    "DKR005", "Secret passed as build argument", Severity.LOW, "docker",
    "Build arguments are recorded in image metadata, so secrets passed with "
    "`--build-arg` leak through `docker history`.",
    "Use BuildKit secrets (`RUN --mount=type=secret,id=...`) instead of ARG.",
)  # fmt: skip
R_ADD_URL = Rule(
    "DKR006", "ADD from remote URL", Severity.LOW, "docker",
    "ADD downloads remote files without verifying their integrity.",
    "Use `ADD --checksum=sha256:...` or download with curl and verify a checksum.",
)  # fmt: skip

RULES = [R_ROOT, R_TAG, R_PIPE, R_ENV_SECRET, R_ARG_SECRET, R_ADD_URL]

SECRET_NAME = re.compile(
    r"(?i)^[A-Z0-9_]*(?:PASSWORD|PASSWD|SECRET|TOKEN|API_?KEY|PRIVATE_?KEY|ACCESS_?KEY)[A-Z0-9_]*$"
)
PIPE_TO_SHELL = re.compile(r"\b(?:curl|wget)\b[^|;&]*\|\s*(?:sudo\s+)?(?:ba|z|da)?sh\b")


# `Dockerfile.prod` is a Dockerfile; `dockerfile.py` is source code.
SOURCE_EXTS = {".py", ".js", ".ts", ".go", ".rs", ".java", ".rb", ".md", ".txt", ".json", ".yml",
               ".yaml", ".toml", ".sh", ".html"}  # fmt: skip


def is_dockerfile(path: str) -> bool:
    base = posixpath.basename(path).lower()
    return (
        base in ("dockerfile", "containerfile")
        or (base.startswith("dockerfile.") and posixpath.splitext(base)[1] not in SOURCE_EXTS)
        or (base.endswith(".dockerfile"))
    )


def instructions(text: str) -> Iterator[tuple[int, str, str, bool]]:
    """Yield (line, KEYWORD, arguments, ignored) with line continuations joined."""
    buf: list[str] = []
    start = 0
    ignored = False
    for lineno, raw in enumerate(text.splitlines(), 1):
        stripped = raw.strip()
        if stripped.startswith("#") or (not stripped and not buf):
            continue
        if not buf:
            start, ignored = lineno, False
        ignored = ignored or IGNORE_MARKER in raw
        if stripped.endswith("\\"):
            buf.append(stripped[:-1].strip())
            continue
        buf.append(stripped)
        keyword, _, args = " ".join(buf).partition(" ")
        buf = []
        yield start, keyword.upper(), args.strip(), ignored
    if buf:
        keyword, _, args = " ".join(buf).partition(" ")
        yield start, keyword.upper(), args.strip(), ignored


def _kv_pairs(args: str) -> list[tuple[str, str | None]]:
    """Parse `ENV A=1 B=2`, legacy `ENV A 1`, and `ARG A` / `ARG A=1`."""
    tokens = args.split()
    if not tokens:
        return []
    if "=" not in tokens[0]:
        return [(tokens[0], " ".join(tokens[1:]) or None)]
    return [(k, v.strip("\"'")) for k, _, v in (t.partition("=") for t in tokens if "=" in t)]


def scan_dockerfile(path: str, text: str) -> list[Finding]:
    findings: list[Finding] = []
    stage_users: dict[str, str | None] = {}  # alias -> USER at the end of that stage
    current_alias: str | None = None
    final_from: tuple[int, str, bool] | None = None
    final_user: str | None = None

    def add(rule: Rule, line: int, message: str, identity: str) -> None:
        findings.append(Finding(rule, path, line, message, identity=identity))

    for line, keyword, args, ignored in instructions(text):
        if keyword == "FROM":
            tokens = [t for t in args.split() if not t.startswith("--")]
            if not tokens:
                continue
            if current_alias:
                stage_users[current_alias] = final_user
            image = tokens[0]
            is_stage = image.lower() in stage_users
            # A stage built FROM an earlier stage inherits that stage's USER.
            final_user = stage_users.get(image.lower()) if is_stage else None
            current_alias = (
                tokens[2].lower() if len(tokens) >= 3 and tokens[1].lower() == "as" else None
            )
            if current_alias:
                stage_users.setdefault(current_alias, None)
            final_from = (line, image, ignored)
            if ignored or is_stage or image == "scratch" or "$" in image or "@sha256:" in image:
                continue
            name = image.rsplit("/", 1)[-1]
            tag = name.split(":", 1)[1] if ":" in name else None
            if tag in (None, "latest"):
                add(R_TAG, line, f"Base image `{image}` is not pinned to a version.", image)
        elif ignored:
            continue
        elif keyword == "USER":
            final_user = args.split()[0] if args else None
        elif keyword == "RUN" and PIPE_TO_SHELL.search(args):
            add(R_PIPE, line, "Remote script is piped directly into a shell.", args[:80])
        elif (
            keyword == "ADD" and re.search(r"(?:^|\s)https?://", args) and "--checksum" not in args
        ):
            add(R_ADD_URL, line, "ADD fetches a remote URL without a checksum.", args[:80])
        elif keyword in ("ENV", "ARG"):
            for key, value in _kv_pairs(args):
                if not SECRET_NAME.match(key):
                    continue
                if value and not value.startswith("$"):
                    add(R_ENV_SECRET, line, f"{keyword} `{key}` hard-codes a secret value.", key)
                elif keyword == "ARG":
                    add(R_ARG_SECRET, line, f"Build argument `{key}` looks like a secret.", key)
                else:
                    add(R_ENV_SECRET, line, f"ENV `{key}` persists a secret into the image.", key)

    if final_from:
        line, image, ignored = final_from
        user = (final_user or "").split(":")[0]
        if (
            not ignored
            and user in ("", "root", "0")
            and image != "scratch"
            and "nonroot" not in image
        ):
            add(R_ROOT, line, "The final stage runs as root (no non-root USER).", "root")
    return findings


def scan(ctx: ScanContext) -> list[Finding]:
    findings = []
    for rel in ctx.files:
        if is_dockerfile(rel) and (text := ctx.reader.text(rel)) is not None:
            findings.extend(scan_dockerfile(rel, text))
    return findings
