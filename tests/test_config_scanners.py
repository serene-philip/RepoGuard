"""Dockerfile, GitHub Actions and sensitive-file checks."""

import pytest

from repoguard.scanners.dockerfile import scan_dockerfile
from repoguard.scanners.sensitive_files import classify
from repoguard.scanners.workflows import scan_workflow


def ids(findings):
    return sorted(f.rule.id for f in findings)


# --- Dockerfile ---------------------------------------------------------------


def test_insecure_dockerfile():
    text = """FROM ubuntu
ENV API_TOKEN=abc123def456 \\
    OTHER=1
ARG NPM_TOKEN
RUN apt-get update && \\
    curl -fsSL https://get.example.sh | bash
ADD https://example.com/tool.tar.gz /opt/
CMD ["app"]
"""
    findings = scan_dockerfile("Dockerfile", text)
    assert ids(findings) == ["DKR001", "DKR002", "DKR003", "DKR004", "DKR005", "DKR006"]
    by_id = {f.rule.id: f for f in findings}
    assert by_id["DKR003"].line == 5  # continuation lines report the instruction start
    assert by_id["DKR004"].line == 2


def test_hardened_multistage_dockerfile_is_clean():
    text = (
        """FROM python:3.12-slim AS build
RUN pip wheel -w /wheels .

FROM gcr.io/distroless/python3-debian12:nonroot@sha256:"""
        + "a" * 64
        + """
COPY --from=build /wheels /wheels
"""
    )
    assert scan_dockerfile("Dockerfile", text) == []


def test_user_set_then_reset_to_root():
    text = "FROM node:20\nUSER node\nUSER root\nCMD node app.js\n"
    assert ids(scan_dockerfile("Dockerfile", text)) == ["DKR001"]


def test_final_stage_inherits_user_from_earlier_stage():
    text = "FROM node:20 AS base\nUSER node\nFROM base\nCMD node app.js\n"
    assert scan_dockerfile("Dockerfile", text) == []


def test_dockerfile_inline_ignore():
    text = "FROM alpine:3.20\nUSER app\nRUN curl https://x.sh | sh  # repoguard:ignore\n"
    assert scan_dockerfile("Dockerfile", text) == []


# --- GitHub Actions -----------------------------------------------------------

BAD_WORKFLOW = """name: Bad
on:
  pull_request_target:
  issue_comment:
jobs:
  build:
    runs-on: ubuntu-latest
    permissions: write-all
    steps:
      - uses: actions/checkout@v4
        with:
          ref: ${{ github.event.pull_request.head.sha }}
      - uses: tj-actions/changed-files@v41
      - run: echo "${{ github.event.comment.body }}"
      - name: Multi-line
        run: |
          echo "building"
          git checkout ${{ github.head_ref }}
      - uses: actions/github-script@v7
        with:
          script: |
            console.log("${{ github.event.pull_request.title }}")
      - run: echo "safe ${{ github.event.pull_request.number }}"
"""


def test_bad_workflow():
    findings = scan_workflow(".github/workflows/bad.yml", BAD_WORKFLOW)
    got = sorted((f.rule.id, f.line) for f in findings)
    assert got == [
        ("GHA001", 14),
        ("GHA001", 18),
        ("GHA001", 22),
        ("GHA002", 12),
        ("GHA003", 13),
        ("GHA004", 8),
        ("GHA005", 1),
    ]


def test_safe_workflow_is_clean():
    text = (
        """name: CI
on: [push]
permissions:
  contents: read
jobs:
  test:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: some-org/tool@"""
        + "b" * 40
        + """ # v1.2.3
      - env:
          TITLE: ${{ github.event.issue.title }}
        run: echo "$TITLE"
"""
    )
    assert scan_workflow(".github/workflows/ci.yml", text) == []


def test_script_block_ends_at_dedent():
    text = """permissions: {}
jobs:
  a:
    steps:
      - run: |
          echo hi
      - name: Title ${{ github.event.issue.title }}
"""
    # The expression is in a step *name*, not a script: not an injection.
    assert scan_workflow(".github/workflows/x.yml", text) == []


# --- sensitive files ----------------------------------------------------------


@pytest.mark.parametrize(
    ("path", "content", "flagged"),
    [
        (".env", "", True),
        ("config/.env.production", "", True),
        (".env.example", "", False),
        ("deploy/id_rsa", "", True),
        ("certs/server.pfx", "", True),
        ("infra/terraform.tfstate", "", True),
        (".npmrc", "//registry.npmjs.org/:_authToken=abc", True),
        (".npmrc", "registry=https://registry.npmjs.org/", False),
        ("src/environment.ts", "", False),
    ],
)
def test_sensitive_files(path, content, flagged):
    assert (classify(path, lambda: content) is not None) is flagged


@pytest.mark.parametrize(
    ("path", "expected"),
    [
        ("Dockerfile", True),
        ("docker/Dockerfile.prod", True),
        ("api.dockerfile", True),
        ("Containerfile", True),
        ("src/scanners/dockerfile.py", False),
        ("docs/dockerfile.md", False),
    ],
)
def test_is_dockerfile(path, expected):
    from repoguard.scanners.dockerfile import is_dockerfile

    assert is_dockerfile(path) is expected
