import pytest
from conftest import (
    ANTHROPIC,
    AWS_ID,
    AWS_SECRET,
    GH_TOKEN,
    GOOGLE,
    NPM,
    PRIVATE_KEY_HEADER,
    SLACK,
    STRIPE,
)

from repoguard.scanners.secrets import is_placeholder, redact, scan_text, shannon_entropy


def rule_ids(text: str) -> list[str]:
    return [f.rule.id for f in scan_text("f.py", text)]


@pytest.mark.parametrize(
    ("text", "expected"),
    [
        (f'key_id = "{AWS_ID}"', "SEC001"),
        (f'aws_secret_access_key = "{AWS_SECRET}"', "SEC002"),
        (f"token: {GH_TOKEN}", "SEC003"),
        (f"SLACK={SLACK}", "SEC005"),
        (f'stripe.api_key = "{STRIPE}"', "SEC007"),
        (f"maps_key = {GOOGLE}", "SEC008"),
        (f"//registry.npmjs.org/:_authToken={NPM}", "SEC011"),
        (f"ANTHROPIC_API_KEY={ANTHROPIC}", "SEC010"),
        (PRIVATE_KEY_HEADER, "SEC012"),
        ("DATABASE_URL=postgres://app:Xk9vQ2mPz7@db:5432/app", "SEC013"),  # repoguard:ignore
        ('client_secret = "Tq8vN3kLz5Wp1Rx7"', "SEC100"),  # repoguard:ignore
    ],
)
def test_detects_known_secret_types(text, expected):
    assert expected in rule_ids(text)


def test_specific_rule_wins_over_generic():
    # The generic `token = "..."` rule must not double-report a GitHub token.
    assert rule_ids(f'github_token = "{GH_TOKEN}"') == ["SEC003"]


@pytest.mark.parametrize(
    "text",
    [
        'password = "changeme123"',
        'api_key = "your_api_key_here"',
        'secret = "${SECRET_FROM_ENV}"',
        'token = "aaaaaaaaaaaa"',  # low entropy
        'password = "short"',  # too short
        "DATABASE_URL=postgres://user:password@localhost/db",  # docs placeholder
        "AWS_ACCESS_KEY_ID=AKIA" + "IOSFODNN7EXAMPLE",  # AWS's documented example key
        'token = os.environ["TOKEN"]',
    ],
)
def test_ignores_placeholders_and_noise(text):
    assert rule_ids(text) == []


def test_inline_ignore_marker():
    assert rule_ids(f'token = "{GH_TOKEN}"  # repoguard:ignore') == []


def test_secret_is_redacted_everywhere():
    (finding,) = scan_text("config.py", f'TOKEN = "{GH_TOKEN}"')
    assert GH_TOKEN not in finding.message
    assert GH_TOKEN not in finding.snippet
    assert finding.message.endswith("ghp_...(40 chars)")


def test_line_numbers():
    findings = scan_text("a.txt", f"line one\nline two\nkey={STRIPE}\n")
    assert [f.line for f in findings] == [3]


def test_fingerprint_stable_across_line_moves():
    a = scan_text("a.py", f'K = "{STRIPE}"')[0]
    b = scan_text("a.py", f'\n\n\nK = "{STRIPE}"')[0]
    assert a.line != b.line
    assert a.fingerprint == b.fingerprint


def test_entropy():
    assert shannon_entropy("aaaa") == 0
    assert shannon_entropy("abcd") == 2
    assert shannon_entropy("") == 0


def test_helpers():
    assert redact("abc") == "***"
    assert redact("abcdefghijkl") == "abcd...(12 chars)"
    assert is_placeholder("<YOUR_TOKEN>")
    assert not is_placeholder("Tq8vN3kLz5Wp1Rx7")


def test_template_interpolation_is_not_a_secret():
    assert rule_ids('token = "{GITHUB_TOKEN}"') == []
    assert rule_ids('password = "{{ vault_db_password }}"') == []
