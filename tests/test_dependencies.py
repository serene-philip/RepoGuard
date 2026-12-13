import json

import pytest
from conftest import FakeOSV, write

from repoguard.cvss import base_score, severity_for_score
from repoguard.models import Severity
from repoguard.osv import OSVClient
from repoguard.scanner import ScanOptions, run_scan
from repoguard.scanners import dependencies as deps

# --- parsers ------------------------------------------------------------------


def test_parse_requirements():
    text = """
# comment
Django==3.2.0
requests[socks] == 2.19.0 ; python_version > "3.6"
PyYAML===5.3  # pinned
flask>=2.0
numpy==1.26.4 \\
    --hash=sha256:abc
-r other.txt
git+https://github.com/x/y.git#egg=y
"""
    pkgs = deps.parse_requirements("requirements.txt", text)
    assert [(p.name, p.version, p.line) for p in pkgs] == [
        ("django", "3.2.0", 3),
        ("requests", "2.19.0", 4),
        ("pyyaml", "5.3", 5),
        ("numpy", "1.26.4", 7),
    ]


def test_parse_package_lock_v3_and_v1():
    v3 = json.dumps(
        {
            "lockfileVersion": 3,
            "packages": {
                "": {"name": "root"},
                "node_modules/lodash": {"version": "4.17.15"},
                "node_modules/a/node_modules/@scope/b": {"version": "1.0.0"},
                "node_modules/linked": {"link": True},
            },
        },
        indent=2,
    )
    assert {(p.name, p.version) for p in deps.parse_package_lock("package-lock.json", v3)} == {
        ("lodash", "4.17.15"),
        ("@scope/b", "1.0.0"),
    }
    v1 = json.dumps(
        {"dependencies": {"a": {"version": "1.0.0", "dependencies": {"b": {"version": "2.0.0"}}}}}
    )
    assert {(p.name, p.version) for p in deps.parse_package_lock("x", v1)} == {
        ("a", "1.0.0"),
        ("b", "2.0.0"),
    }


def test_parse_poetry_and_cargo_and_pipfile():
    poetry = '[[package]]\nname = "Jinja2"\nversion = "2.10"\n'
    assert deps.parse_poetry_lock("poetry.lock", poetry)[0].name == "jinja2"

    cargo = (
        '[[package]]\nname = "time"\nversion = "0.1.43"\n'
        'source = "registry+https://github.com/rust-lang/crates.io-index"\n\n'
        '[[package]]\nname = "my-local-crate"\nversion = "0.1.0"\n'
    )
    assert [(p.name, p.version) for p in deps.parse_cargo_lock("Cargo.lock", cargo)] == [
        ("time", "0.1.43")
    ]

    pipfile = json.dumps({"default": {"urllib3": {"version": "==1.24.1"}}, "develop": {}})
    assert deps.parse_pipfile_lock("Pipfile.lock", pipfile)[0].version == "1.24.1"


def test_parse_go_mod():
    text = """module example.com/app

go 1.21

require github.com/gin-gonic/gin v1.6.0

require (
\tgolang.org/x/net v0.7.0 // indirect
\tgithub.com/pkg/errors v0.9.1
)
"""
    assert [(p.name, p.version, p.line) for p in deps.parse_go_mod("go.mod", text)] == [
        ("github.com/gin-gonic/gin", "v1.6.0", 5),
        ("golang.org/x/net", "v0.7.0", 8),
        ("github.com/pkg/errors", "v0.9.1", 9),
    ]


@pytest.mark.parametrize(
    ("path", "expected"),
    [
        ("requirements.txt", True),
        ("requirements-dev.txt", True),
        ("requirements/prod.txt", True),
        ("sub/package-lock.json", True),
        ("notes.txt", False),
        ("package.json", False),
    ],
)
def test_parser_for(path, expected):
    assert (deps.parser_for(path) is not None) is expected


# --- CVSS ---------------------------------------------------------------------


@pytest.mark.parametrize(
    ("vector", "score"),
    [
        ("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", 9.8),
        ("CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N", 6.1),  # classic reflected XSS
        ("CVSS:3.0/AV:L/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N", 5.5),
        ("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H", 10.0),
        ("CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:N/I:N/A:N", 0.0),
    ],
)
def test_cvss_base_score(vector, score):
    assert base_score(vector) == score


def test_cvss_rejects_garbage():
    with pytest.raises(ValueError):
        base_score("CVSS:3.1/AV:X")
    with pytest.raises(ValueError):
        base_score("CVSS:4.0/AV:N")


def test_severity_buckets():
    assert severity_for_score(9.8) == Severity.CRITICAL
    assert severity_for_score(7.0) == Severity.HIGH
    assert severity_for_score(6.9) == Severity.MEDIUM
    assert severity_for_score(0.1) == Severity.LOW


# --- end-to-end with a fake OSV -------------------------------------------------

LODASH_VULN = {
    "id": "GHSA-35jh-r3h4-6jhm",
    "aliases": ["CVE-2021-23337"],
    "summary": "Command Injection in lodash",
    "severity": [{"type": "CVSS_V3", "score": "CVSS:3.1/AV:N/AC:L/PR:H/UI:N/S:U/C:H/I:H/A:H"}],
    "affected": [
        {
            "package": {"ecosystem": "npm", "name": "lodash"},
            "ranges": [{"type": "SEMVER", "events": [{"introduced": "0"}, {"fixed": "4.17.21"}]}],
        }
    ],
}
DJANGO_GHSA = {
    "id": "GHSA-xpfp-f569-q3p2",
    "aliases": ["CVE-2021-35042", "PYSEC-2021-109"],
    "summary": "SQL Injection in Django",
    "database_specific": {"severity": "CRITICAL"},
    "affected": [
        {
            "package": {"ecosystem": "PyPI", "name": "django"},
            "ranges": [
                {"type": "ECOSYSTEM", "events": [{"introduced": "3.2"}, {"fixed": "3.2.5"}]}
            ],
        }
    ],
}
DJANGO_PYSEC_DUPLICATE = {"id": "PYSEC-2021-109", "aliases": ["CVE-2021-35042"], "summary": "dup"}
WITHDRAWN = {"id": "GHSA-dead-dead-dead", "withdrawn": "2024-01-01T00:00:00Z", "summary": "x"}

DB = {
    ("npm", "lodash", "4.17.15"): [LODASH_VULN],
    ("PyPI", "django", "3.2.0"): [DJANGO_GHSA, DJANGO_PYSEC_DUPLICATE, WITHDRAWN],
}


def make_repo(repo):
    return write(
        repo,
        {
            "requirements.txt": "Django==3.2.0\nsafe-lib==1.0\n",
            "web/package-lock.json": json.dumps(
                {"lockfileVersion": 3, "packages": {"node_modules/lodash": {"version": "4.17.15"}}},
                indent=2,
            ),
        },
    )


def scan(repo, transport):
    return run_scan(repo, ScanOptions(), OSVClient(transport=transport))


def test_vulnerable_dependencies_reported(repo):
    result = scan(make_repo(repo), FakeOSV(DB))
    by_id = {f.rule.id: f for f in result.findings}
    assert set(by_id) == {"GHSA-35jh-r3h4-6jhm", "GHSA-xpfp-f569-q3p2"}  # dupes/withdrawn dropped

    lodash = by_id["GHSA-35jh-r3h4-6jhm"]
    assert lodash.severity == Severity.HIGH  # computed from CVSS vector = 7.2
    assert lodash.path == "web/package-lock.json"
    assert "4.17.21" in lodash.rule.remediation
    assert "CVE-2021-23337" in lodash.message

    django = by_id["GHSA-xpfp-f569-q3p2"]
    assert django.severity == Severity.CRITICAL  # from database_specific label
    assert django.line == 1


def test_network_failure_is_reported_not_fatal(repo):
    def broken(*_):
        raise OSError("connection refused")

    result = scan(make_repo(repo), broken)
    assert result.findings == []
    assert any("OSV.dev" in e for e in result.errors)


def test_offline_skips_network(repo):
    fake = FakeOSV(DB)
    run_scan(make_repo(repo), ScanOptions(offline=True), OSVClient(transport=fake))
    assert fake.calls == []


def test_ignore_vulns_by_alias(repo):
    options = ScanOptions(ignore_vulns=["cve-2021-23337"])
    result = run_scan(make_repo(repo), options, OSVClient(transport=FakeOSV(DB)))
    assert "GHSA-35jh-r3h4-6jhm" not in {f.rule.id for f in result.findings}
    assert result.suppressed == 1


def test_unparseable_lockfile_reported(repo):
    write(repo, {"package-lock.json": "{not json"})
    result = scan(repo, FakeOSV({}))
    assert any("could not parse package-lock.json" in e for e in result.errors)


@pytest.mark.network
def test_live_osv_lookup():
    """Smoke test against the real API (lodash 4.17.15 has well-known advisories)."""
    ids = OSVClient().query([("npm", "lodash", "4.17.15")])[0]
    assert "GHSA-35jh-r3h4-6jhm" in ids
