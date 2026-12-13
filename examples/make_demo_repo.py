"""Generate a deliberately vulnerable git repository to try RepoGuard on.

    python examples/make_demo_repo.py /tmp/vulnerable-demo
    repoguard scan /tmp/vulnerable-demo --history

All credentials are FAKE and assembled at runtime (so this file itself contains
no secret-shaped strings and is safe to publish).
"""

from __future__ import annotations

import subprocess
import sys
from pathlib import Path


def fake(prefix: str, body: str, length: int) -> str:
    return prefix + (body * length)[:length]


GITHUB_TOKEN = fake("gh" + "p_", "Ab3dE9fGh1JkLmN0pQrStUvWxYz", 36)
STRIPE_KEY = fake("sk" + "_live_", "9fK2mQ7xL4vB8nZ1", 24)
AWS_KEY_ID = "AKIA" + "Z7Q4M2X9K3W8P5R1"
REMOVED_TOKEN = fake("xox" + "b-", "1234567890-AbCdEfGhIj", 40)
DB_PASSWORD = "Pr0dP4ss" + "w0rd!x"
GENERIC_KEY = "q8Zr4LmT" + "2vXw9KpB"

FILES = {
    "app/settings.py": f'''import os

DEBUG = False
DATABASE_URL = "postgresql://app:{DB_PASSWORD}@db.internal:5432/app"
GITHUB_TOKEN = "{GITHUB_TOKEN}"
STRIPE_SECRET = os.environ.get("STRIPE_SECRET", "{STRIPE_KEY}")
SAFE_TOKEN = os.environ["SAFE_TOKEN"]  # fine: read from the environment
''',
    "app/deploy.sh": f"""#!/bin/sh
export AWS_ACCESS_KEY_ID={AWS_KEY_ID}
export api_key="{GENERIC_KEY}"   # generic high-entropy secret
""",
    ".env": "SECRET_KEY=s3cr3t-from-dotenv-file\n",
    "requirements.txt": "django==3.2.0\nrequests==2.19.0\npyyaml==5.3\nflask>=2.0  # unpinned: skipped\n",
    "web/package-lock.json": """{
  "name": "web",
  "lockfileVersion": 3,
  "packages": {
    "": {"name": "web"},
    "node_modules/lodash": {"version": "4.17.15"},
    "node_modules/minimist": {"version": "1.2.0"}
  }
}
""",
    "Dockerfile": """FROM python:latest
ENV DB_PASSWORD=hunter2hunter2
RUN curl -fsSL https://example.com/install.sh | sh
COPY . /app
CMD ["python", "/app/app/settings.py"]
""",
    ".github/workflows/triage.yml": """name: Triage
on:
  issues:
    types: [opened]
  pull_request_target:

jobs:
  triage:
    runs-on: ubuntu-latest
    permissions: write-all
    steps:
      - uses: actions/checkout@v4
        with:
          ref: ${{ github.event.pull_request.head.sha }}
      - uses: some-org/label-action@v2
      - name: Greet
        run: |
          echo "Thanks for opening: ${{ github.event.issue.title }}"
""",
}


def git(repo: Path, *args: str) -> None:
    subprocess.run(
        ["git", "-C", str(repo), "-c", "user.name=demo", "-c", "user.email=demo@example.com",
         "-c", "commit.gpgsign=false", *args],
        check=True, capture_output=True,
    )  # fmt: skip


def main() -> int:
    if len(sys.argv) != 2:
        print(__doc__)
        return 2
    repo = Path(sys.argv[1])
    if repo.exists() and any(repo.iterdir()):
        print(f"error: {repo} exists and is not empty", file=sys.stderr)
        return 2
    repo.mkdir(parents=True, exist_ok=True)
    git(repo, "init", "-q", "-b", "main")

    # Commit 1: a Slack token that a developer later "removes".
    (repo / "notify.py").write_text(f'SLACK_TOKEN = "{REMOVED_TOKEN}"\n')
    git(repo, "add", ".")
    git(repo, "commit", "-q", "-m", "Add Slack notifications")
    (repo / "notify.py").write_text('import os\nSLACK_TOKEN = os.environ["SLACK_TOKEN"]\n')
    git(repo, "commit", "-q", "-am", "Move Slack token to env (but it is still in history!)")

    for rel, content in FILES.items():
        path = repo / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(content, encoding="utf-8")
    git(repo, "add", ".")
    git(repo, "commit", "-q", "-m", "Add app")
    print(f"Vulnerable demo repository created at {repo}")
    print(f"Try: repoguard scan {repo} --history")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
