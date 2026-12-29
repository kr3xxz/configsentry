"""Secret detection unit tests: masking, name heuristics, placeholders, known formats.

Token-shaped strings are assembled from pieces at run time so that this file itself does not
contain anything that looks like a live credential.
"""

from __future__ import annotations

import pytest

from configsentry.config import Config
from configsentry.rules.builtin.secrets import (
    find_known_secrets,
    is_placeholder,
    is_suspicious_name,
    looks_like_secret,
    repeats_its_name,
    shannon_entropy,
)
from configsentry.sanitize import mask_secret
from configsentry.scanner import scan
from helpers import FIXTURES

FAKE_AWS_KEY = "AKIA" + "FIXTUREFIXTURE01"
FAKE_AWS_SECRET = "FiXtUrEsEcReTkEy" + "0123456789abcdefABCDEF/+"
SEC_001 = FIXTURES / "terraform" / "CS-SEC-001" / "fail"


def test_mask_secret_shows_at_most_four_characters() -> None:
    masked = mask_secret(FAKE_AWS_KEY)
    assert masked.startswith("AKIA")
    assert FAKE_AWS_KEY[4:] not in masked
    assert set(masked[4:]) == {"*"}
    assert mask_secret("short") == "********"
    assert mask_secret("") == "********"
    assert "\x1b" not in mask_secret("\x1b[31mredsecretvalue")


@pytest.mark.parametrize(
    "name",
    [
        "password",
        "db_password",
        "DB_PASSWORD",
        "master_password",
        "DB_PASS",
        "passwd",
        "secret",
        "client_secret",
        "secret_key",
        "aws_secret_access_key",
        "access_key",
        "token",
        "auth_token",
        "GITHUB_TOKEN",
        "api_key",
        "apikey",
        "API-KEY",
        "private_key",
        "encryption_key",
        "signing-key",
        "credentials",
        "secret_string",
        "app.datasource.password",
    ],
)
def test_suspicious_names(name: str) -> None:
    assert is_suspicious_name(name)


@pytest.mark.parametrize(
    "name",
    [
        "password_length",
        "password_policy",
        "secret_name",
        "secret_arn",
        "secret_id",
        "token_ttl",
        "TOKEN_ENDPOINT",
        "API_KEY_SSM_PATH",
        "access_key_id",
        "kms_key_id",
        "key_name",
        "sort_key",
        "partition_key",
        "bypass",
        "compass",
        "tokenizer",
        "description",
        "name",
    ],
)
def test_names_that_only_mention_a_secret_word(name: str) -> None:
    assert not is_suspicious_name(name)


@pytest.mark.parametrize(
    "value",
    [
        "",
        "changeme",
        "CHANGE_ME",
        "password",
        "<your-password-here>",
        "<REPLACE_ME>",
        "postgres://app:<db password>@db.internal/app",
        "prefix-<token>-suffix",
        "${DB_PASSWORD}",
        "{{ .Values.password }}",
        "$(DB_PASSWORD)",
        "REPLACE_WITH_REAL_VALUE",
        "xxxxxxxxxxxx",
        "************",
        "example-password",
        "/run/secrets/db_password",
        "arn:aws:secretsmanager:eu-west-1:123456789012:secret:db-AbCdEf",
        "alias/app-key",
        "id_rsa.pem",
        "{{resolve:secretsmanager:prod/db:SecretString:password}}",
        "https://auth.example.org/oauth/token",
        "true",
        "null",
    ],
)
def test_placeholders_and_references_are_not_secrets(value: str) -> None:
    assert is_placeholder(value)
    assert not looks_like_secret(value)


@pytest.mark.parametrize(
    "value",
    [
        "S3cure-Fixture-Pa55",
        "Winter2026!rds",
        "q8Zr2mVx7LpT",
        "admin123",
        # angle brackets inside a password do not make it a placeholder
        "Tr0ub4dor&3-<b>pw</b>",
        # JSON ends in braces; that is not a template expression
        '{"auths":{"registry.internal.test":{"auth":"Zml4dHVyZTpmaXh0dXJlLXBhc3M="}}}',
        "p4ss>w0rd<X9",
        "k<7!Zq2>mVx",
    ],
)
def test_literal_values_that_look_like_secrets(value: str) -> None:
    assert not is_placeholder(value)
    assert looks_like_secret(value)


@pytest.mark.parametrize("value", ["abc", "aaaaaaaaaaaa", "1111"])
def test_too_short_or_too_uniform_values_are_not_reported(value: str) -> None:
    assert not looks_like_secret(value)


def test_shannon_entropy_orders_values() -> None:
    assert shannon_entropy("") == 0.0
    assert shannon_entropy("aaaaaaaa") == 0.0
    assert shannon_entropy("abababab") == pytest.approx(1.0)
    assert shannon_entropy("q8Zr2mVx7LpT") > shannon_entropy("password") > shannon_entropy("aaaabbbb")


@pytest.mark.parametrize(
    ("label", "token"),
    [
        ("AWS access key ID", FAKE_AWS_KEY),
        ("AWS access key ID", "ASIA" + "FIXTUREFIXTURE09"),
        ("GitHub token", "ghp_" + "FIXTUREfixtureFIXTUREfixtureFIXTURE0"),
        ("GitHub token", "github_pat_" + "FIXTURE0_" * 8),
        ("Slack token", "xoxb-" + "1234567890-FIXTUREFIXTURE"),
        ("Stripe live key", "sk_" + "live_" + "FIXTUREfixture0123456789"),
        ("Google API key", "AIza" + "FIXTUREfixtureFIXTUREfixtureFIXTURE"),
        ("package registry (npm) token", "npm_" + "FIXTUREfixtureFIXTUREfixtureFIXTURE0"),
        (
            "JSON Web Token",
            "eyJ" + "hbGciOiJIUzI1NiJ9" + ".eyJ" + "zdWIiOiJmaXh0dXJlIn0" + "." + "Zml4dHVyZXNpZ25hdHVyZQ",
        ),
        ("private key", "-----BEGIN " + "RSA PRIVATE KEY-----"),
        ("private key", "-----BEGIN " + "OPENSSH PRIVATE KEY-----"),
        ("private key", "-----BEGIN " + "PRIVATE KEY-----"),
    ],
)
def test_known_formats_are_found_inside_longer_text(label: str, token: str) -> None:
    text = f"export SOMETHING={token}\necho done"
    found = find_known_secrets(text)
    assert [(item.label, item.value) for item in found] == [(label, token)]


@pytest.mark.parametrize(
    "text",
    [
        "AKIA" + "IOSFODNN7EXAMPLE",  # the key used throughout the AWS documentation
        "AIDA" + "FIXTUREFIXTURE01",  # an IAM user id, not an access key
        "akia" + "fixturefixture01",
        "XAKIA" + "FIXTUREFIXTURE01",
        "AKIA" + "SHORT",
        "ghp_short",
        "sk_" + "test_" + "FIXTUREfixture0123456789",
        "-----BEGIN PUBLIC KEY-----",
        "-----BEGIN CERTIFICATE-----",
        "the PRIVATE KEY is kept in the vault",
    ],
)
def test_look_alikes_are_not_reported(text: str) -> None:
    assert find_known_secrets(text) == []


def test_raw_secret_never_appears_in_a_finding() -> None:
    result = scan(SEC_001, Config(), strict=True)
    secret_findings = [f for f in result.findings if f.rule_id.startswith("CS-SEC-")]
    assert secret_findings
    for finding in result.findings:
        blob = " ".join([finding.message, finding.evidence, finding.fingerprint, finding.path])
        assert FAKE_AWS_KEY not in blob
    assert any("AKIA********" in f.evidence for f in secret_findings)
    assert FAKE_AWS_KEY in result.secrets  # kept in memory only, so that reports can redact excerpts


def test_one_secret_is_reported_by_exactly_one_rule() -> None:
    result = scan(SEC_001, Config(), strict=True)
    provider = [f for f in result.findings if f.resource == "provider.aws" and f.status == "fail"]
    assert [f.rule_id for f in provider if f.path == "access_key"] == ["CS-SEC-001"]


@pytest.mark.parametrize(
    ("name", "value", "expected"),
    [
        ("GOOGLE_API_KEY", "GOOGLE_API_KEY_VAL", True),
        ("api_key", "<api-key>", True),
        ("DB_PASSWORD", "db-password-here", True),
        ("sessionSecret", "SESSION_SECRET_VALUE", True),
        ("GOOGLE_API_KEY", "AIzaSyFixtureFixtureFixtureFixture0000", False),
        ("password", "Winter2026!rds", False),
        ("key", "key-9f2c81d0a7b34e56", False),  # a name of three letters proves nothing
        # Phase 8: a one-word name inside a value proves nothing either, and digits are not a slot
        ("password", "Password123!", False),
        ("password", "MyPasswordIsLong", False),
        ("token", "fixture-token-9f3b1c2d4e5f6a7b", False),
        ("DB_PASSWORD", "db_password_8f3k2j1", False),
        ("API_KEY", "prod-api-key-for-the-billing-service-do-not-share", False),
        ("", "anything-goes-here", False),
    ],
)
def test_a_value_that_repeats_its_own_name_is_a_placeholder(name: str, value: str, expected: bool) -> None:
    assert repeats_its_name(name, value) is expected
