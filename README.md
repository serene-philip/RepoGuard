# 🛡️ RepoGuard

**One command to audit a repository for leaked secrets, vulnerable dependencies and insecure Docker / GitHub Actions configuration, with results in GitHub's Security tab.**

[![CI](https://github.com/serene-philip/RepoGuard/actions/workflows/ci.yml/badge.svg)](https://github.com/serene-philip/RepoGuard/actions/workflows/ci.yml)
![Python](https://img.shields.io/badge/python-3.11%2B-blue)
![Dependencies](https://img.shields.io/badge/runtime%20dependencies-0-brightgreen)
![License](https://img.shields.io/badge/license-MIT-green)

![RepoGuard scanning a deliberately vulnerable repository](docs/demo.png)

Most breaches of small projects aren't clever exploits. They come from a token committed two years ago, a dependency with a public CVE, or a CI workflow that runs attacker-controlled text as shell code. RepoGuard checks for all of these in one pass, gives clear fix instructions, and plugs into CI as a GitHub Action.

## What it finds

| Category | Checks |
|---|---|
| **Secrets** | 15 rules: AWS, GitHub, GitLab, Slack, Stripe, Google, OpenAI, Anthropic and npm tokens, private keys, DB connection strings, JWTs, plus a **Shannon-entropy-gated generic rule** for custom secrets. Placeholders like `changeme`, `${VAR}` and `{{ template }}` are filtered out. |
**Git history** | `--history` streams `git log -p` and finds secrets that were "deleted" but are still in old commits, so anyone who clones the repo can still read them. |
**Vulnerable dependencies** | Parses `requirements*.txt`, `poetry.lock`, `Pipfile.lock`, `package-lock.json` (v1–v3), `Cargo.lock` and `go.mod`, then checks every package against **[OSV.dev](https://osv.dev)** (GitHub advisories, PyPA, RustSec, Go vulndb). Severity is computed by a built-in **CVSS v3.1 calculator**, and duplicate advisories (GHSA, PYSEC and CVE for the same issue) are merged. |
**Dockerfile** | Runs as root (multi-stage aware), unpinned or `:latest` base images, `curl \| sh`, secrets baked into `ENV`/`ARG`, `ADD` from URLs without a checksum. |
**GitHub Actions** | **Script injection** (`${{ github.event.issue.title }}` inside `run:`/`script:`), **"pwn requests"** (`pull_request_target` + checkout of PR code), third-party actions not pinned to a SHA, `write-all` and missing `permissions:`. |
**Sensitive files** | `.env`, SSH keys, `.pfx`/`.jks` keystores, Terraform state, `.npmrc`/`.pypirc` containing credentials. |

Run `repoguard rules` to list every rule.

## Quick start

```bash
pip install git+https://github.com/serene-philip/RepoGuard
repoguard scan .                 # scan the current repo
repoguard scan . --history       # ...including every past commit
```

Try it on a deliberately vulnerable demo repository:

```bash
python examples/make_demo_repo.py /tmp/vulnerable-demo
repoguard scan /tmp/vulnerable-demo --history
```

## Use in GitHub Actions

```yaml
# .github/workflows/security.yml
name: Security
on: [push, pull_request]
permissions:
  contents: read
  security-events: write   # lets RepoGuard publish to the Security tab
jobs:
  repoguard:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
        with:
          fetch-depth: 0       # needed for history scanning
      - uses: serene-philip/RepoGuard@v1
        with:
          fail-on: high        # critical | high | medium | low | none
          history: true
```

Findings appear as **code-scanning alerts** (SARIF), as inline PR annotations, and as a Markdown table in the job summary. The action follows its own advice: inputs reach the script only through environment variables.

As a **pre-commit hook**:

```yaml
# .pre-commit-config.yaml
repos:
  - repo: https://github.com/serene-philip/RepoGuard
    rev: v0.1.0
    hooks:
      - id: repoguard
```

## CLI reference

```
repoguard scan [PATH] [options]
  -f, --format {text,json,sarif,markdown}   report on stdout (default: text)
  -o, --output FILE                         write the report to a file instead
  --sarif-output / --json-output / --markdown-output FILE   extra reports
  --fail-on {critical,high,medium,low,none} exit 1 at or above this (default: high)
  --history                                 scan all git history for secrets
  --offline                                 skip the OSV.dev lookup
  --exclude GLOB / --disable RULE_OR_CATEGORY
  --baseline FILE / --write-baseline FILE   accept existing findings, fail only on new ones
  -v, --verbose                             list every advisory (not grouped per package)
```

Exit codes: `0` passed · `1` findings at or above `--fail-on` · `2` usage/runtime error.

### Configuration and suppressions

```toml
# .repoguard.toml
exclude = ["tests/fixtures/**", "*.min.js"]
disable = ["GHA003"]                 # rule IDs or whole categories ("docker")
ignore_vulns = ["CVE-2020-28500"]    # accepted advisories (any ID or alias)
fail_on = "medium"
```

- Add `# repoguard:ignore` to a line to suppress findings on it.
- **Baselines** make it practical to adopt RepoGuard on an existing codebase. Run `repoguard scan --write-baseline .repoguard-baseline.json` once and commit the file. After that, `--baseline .repoguard-baseline.json` fails only on *new* issues. Fingerprints come from the rule, the file and a hash of the secret, not the line number, so they survive code being moved around.

## Design notes

- **Zero runtime dependencies.** Only the standard library (`urllib`, `tomllib`, `subprocess`), so installing it in CI is fast and it adds nothing new to your dependency tree.
- **Secrets are never printed.** Output shows a redacted prefix (`ghp_...(40 chars)`), and fingerprints use a SHA-256 hash of the value.
- **Respects `.gitignore`.** Inside a git repository, files come from `git ls-files`, so it scans what would be committed. Binary files and files over 2 MB are skipped.
- **Network failures don't break builds.** If OSV.dev is unreachable, you get a warning and the other scanners still run.
- **Tested.** 90+ tests cover every rule, true-negative cases (placeholders, templates, safe workflows), the CVSS reference vectors, git-history scanning, baselines, all output formats, and the CLI exit codes. The test fixtures assemble secrets at runtime, so this repo contains no secret-shaped strings, and CI **runs RepoGuard on itself**.

```
repoguard/
├── cli.py, scanner.py, report.py   # CLI, orchestration, text/JSON/SARIF/Markdown output
├── cvss.py, osv.py                 # CVSS v3.1 calculator, OSV.dev client
├── files.py, config.py, models.py
└── scanners/
    ├── secrets.py   history.py   dependencies.py
    └── dockerfile.py   workflows.py   sensitive_files.py
action.yml                          # composite GitHub Action
```

## Limitations

- Regex and entropy secret detection can't verify whether a credential is *live*. A future version could check tokens against provider APIs, opt-in.
- Workflow analysis is line-based rather than a full YAML/expression parser, so very unusual formatting may be missed.
- Dependency checks only cover packages with exact versions (lockfiles or `==` pins). Version ranges like `>=2.0` are skipped.

## Roadmap

- [ ] Secret validity checks (opt-in) for GitHub/Slack/Stripe tokens
- [ ] `yarn.lock`, `pnpm-lock.yaml`, `Gemfile.lock`, `composer.lock`
- [ ] Kubernetes manifests & Terraform misconfiguration rules
- [ ] Suggest the minimal safe upgrade version per package

## License

MIT
