import json
import shutil

import pytest
from conftest import GH_TOKEN, SLACK, STRIPE, git, write

from repoguard.cli import main
from repoguard.files import is_excluded, list_files
from repoguard.scanner import ScanOptions, run_scan

needs_git = pytest.mark.skipif(shutil.which("git") is None, reason="git not installed")


def cli(*args: str) -> int:
    return main(["scan", "--offline", "--no-color", *args])


# --- file discovery -----------------------------------------------------------


def test_skips_binary_and_vendor_dirs(repo):
    write(repo, {"node_modules/x/key.js": f'k="{STRIPE}"', "a.py": f'k="{STRIPE}"'})
    (repo / "blob.bin").write_bytes(b"\0\0" + STRIPE.encode())
    result = run_scan(repo, ScanOptions(offline=True))
    assert [f.path for f in result.findings] == ["a.py"]


@needs_git
def test_respects_gitignore(repo):
    git(repo, "init", "-q")
    write(repo, {".gitignore": "secrets.txt\n", "secrets.txt": f"t={GH_TOKEN}", "ok.txt": "hi"})
    assert list_files(repo) == [".gitignore", "ok.txt"]


@pytest.mark.parametrize(
    ("path", "pattern", "excluded"),
    [
        ("tests/fixtures/a.py", "tests/fixtures/**", True),
        ("tests/fixtures/a.py", "tests", True),
        ("src/tests/fixtures/a.py", "**/fixtures/**", True),
        ("web/app.min.js", "*.min.js", True),
        ("src/app.py", "tests", False),
        ("testsuite/a.py", "tests", False),
    ],
)
def test_exclude_patterns(path, pattern, excluded):
    assert is_excluded(path, [pattern]) is excluded


# --- git history ----------------------------------------------------------------


@needs_git
def test_history_finds_removed_secret(repo):
    git(repo, "init", "-q")
    write(repo, {"app.py": "x = 1\n"})
    git(repo, "add", ".")
    git(repo, "commit", "-qm", "init")
    write(repo, {"app.py": f'x = 1\nSLACK = "{SLACK}"\n'})
    git(repo, "commit", "-qam", "add token")
    leaked_commit = git(repo, "rev-parse", "HEAD").strip()
    write(repo, {"app.py": "x = 1\n"})
    git(repo, "commit", "-qam", "remove token")

    assert run_scan(repo, ScanOptions(offline=True)).findings == []
    (finding,) = run_scan(repo, ScanOptions(offline=True, history=True)).findings
    assert finding.rule.id == "SEC005"
    assert finding.commit == leaked_commit
    assert finding.line == 2
    assert "still in git history" in finding.message


@needs_git
def test_history_and_tree_hits_are_deduplicated(repo):
    git(repo, "init", "-q")
    write(repo, {"a.py": f'S = "{STRIPE}"\n'})
    git(repo, "add", ".")
    git(repo, "commit", "-qm", "c")
    findings = run_scan(repo, ScanOptions(offline=True, history=True)).findings
    assert len(findings) == 1 and findings[0].commit is None  # working tree wins


def test_history_on_non_git_dir_is_a_warning(repo):
    result = run_scan(repo, ScanOptions(offline=True, history=True))
    assert any("not a git repository" in e for e in result.errors)


# --- CLI behaviour --------------------------------------------------------------


def test_exit_codes(repo, capsys):
    write(repo, {"a.py": f'S = "{STRIPE}"\n', "Dockerfile": "FROM alpine:3.20\nUSER app\n"})
    assert cli(str(repo)) == 1  # critical >= default "high"
    assert cli(str(repo), "--fail-on", "none") == 0
    assert cli(str(repo), "--disable", "secrets") == 0
    assert main(["scan", "/definitely/not/here"]) == 2
    out = capsys.readouterr().out
    assert STRIPE not in out  # never print the secret itself


def test_fail_on_threshold(repo):
    write(repo, {"Dockerfile": "FROM alpine:3.20\nCMD sh\n"})  # DKR001 = medium
    assert cli(str(repo)) == 0
    assert cli(str(repo), "--fail-on", "medium") == 1


def test_config_file(repo):
    write(
        repo,
        {
            ".repoguard.toml": 'exclude = ["fixtures"]\ndisable = ["DKR001"]\nfail_on = "medium"\n',
            "fixtures/leak.py": f'S = "{STRIPE}"',
            "Dockerfile": "FROM alpine:3.20\nCMD sh\n",
        },
    )
    assert cli(str(repo)) == 0


def test_bad_config_is_a_usage_error(repo, capsys):
    write(repo, {".repoguard.toml": "unknown_key = 1\n"})
    assert cli(str(repo)) == 2
    assert "unknown setting" in capsys.readouterr().err


def test_baseline_workflow(repo, tmp_path):
    write(repo, {"old.py": f'S = "{STRIPE}"\n'})
    baseline = tmp_path / "baseline.json"
    assert cli(str(repo), "--write-baseline", str(baseline)) == 0
    assert cli(str(repo), "--baseline", str(baseline)) == 0  # accepted

    write(repo, {"new.py": f'T = "{GH_TOKEN}"\n'})
    assert cli(str(repo), "--baseline", str(baseline)) == 1  # new leak still fails


# --- report formats -------------------------------------------------------------


@pytest.fixture
def report_repo(repo):
    return write(
        repo,
        {
            "a.py": f'S = "{STRIPE}"\n',
            ".github/workflows/ci.yml": "on: push\njobs: {}\n",
        },
    )


def test_json_report(report_repo, capsys):
    cli(str(report_repo), "--format", "json")
    data = json.loads(capsys.readouterr().out)
    assert data["summary"]["critical"] == 1
    assert {f["rule_id"] for f in data["findings"]} == {"SEC007", "GHA005"}
    assert all(len(f["fingerprint"]) == 32 for f in data["findings"])


def test_sarif_report(report_repo, tmp_path):
    out = tmp_path / "out.sarif"
    cli(str(report_repo), "--format", "sarif", "--output", str(out))
    sarif = json.loads(out.read_text(encoding="utf-8"))
    assert sarif["version"] == "2.1.0"
    run = sarif["runs"][0]
    rules = run["tool"]["driver"]["rules"]
    for result in run["results"]:
        rule = rules[result["ruleIndex"]]
        assert rule["id"] == result["ruleId"]
        assert float(rule["properties"]["security-severity"]) > 0
        loc = result["locations"][0]["physicalLocation"]
        assert loc["region"]["startLine"] >= 1
        assert not loc["artifactLocation"]["uri"].startswith("/")
        assert STRIPE not in result["message"]["text"]
    levels = {r["ruleId"]: r["level"] for r in run["results"]}
    assert levels == {"SEC007": "error", "GHA005": "note"}


def test_markdown_appends_to_step_summary(report_repo, tmp_path, monkeypatch):
    summary = tmp_path / "summary.md"
    summary.write_text("# Existing\n", encoding="utf-8")
    monkeypatch.setenv("GITHUB_STEP_SUMMARY", str(summary))
    cli(str(report_repo), "--markdown-output", str(summary), "--fail-on", "none")
    text = summary.read_text(encoding="utf-8")
    assert text.startswith("# Existing\n")
    assert "RepoGuard security audit" in text and "`SEC007`" in text


def test_rules_command(capsys):
    assert main(["rules"]) == 0
    assert "GHA002" in capsys.readouterr().out
