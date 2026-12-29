"""SARIF 2.1.0 output, validated against the official schema bundled in tests/schemas."""

from __future__ import annotations

import hashlib
import json
from functools import cache
from pathlib import Path
from typing import Any

import jsonschema
import pytest

from configsentry.config import Config, IgnoreEntry
from configsentry.output import sarif
from configsentry.output.report import build_report
from configsentry.scanner import scan
from configsentry.suppress import write_baseline
from helpers import FIXTURES

SCHEMA_FILE = Path(__file__).parent / "schemas" / "sarif-schema-2.1.0.json"
SCHEMA_SHA256 = "c3b4bb2d6093897483348925aaa73af03b3e3f4bd4ca38cef26dcb4212a2682e"
DATABASES = FIXTURES / "risk" / "aws_databases"
EXPOSED = FIXTURES / "risk" / "k8s_exposed"
UNKNOWN_SSH = """\
variable "ssh_cidr" {}

resource "aws_security_group" "maybe" {
  name = "maybe"

  ingress {
    from_port   = 22
    to_port     = 22
    protocol    = "tcp"
    cidr_blocks = [var.ssh_cidr]
  }
}

module "remote" {
  source = "terraform-aws-modules/vpc/aws"
}
"""


@cache
def _schema() -> dict[str, Any]:
    schema: dict[str, Any] = json.loads(SCHEMA_FILE.read_text(encoding="utf-8"))
    return schema


def _validate(document: dict[str, Any]) -> None:
    jsonschema.Draft4Validator(_schema()).validate(document)


def _sarif(path: Path, config: Config | None = None) -> dict[str, Any]:
    config = config or Config()
    text = sarif.render(build_report(scan(path, config, strict=True), config))
    assert text.endswith("\n") and text.isascii()
    document: dict[str, Any] = json.loads(text)
    return document


def test_bundled_schema_is_the_official_file() -> None:
    data = SCHEMA_FILE.read_bytes()
    assert hashlib.sha256(data).hexdigest() == SCHEMA_SHA256
    schema = _schema()
    assert schema["title"] == "Static Analysis Results Format (SARIF) Version 2.1.0 JSON Schema"
    assert schema["id"].startswith("https://docs.oasis-open.org/sarif/sarif/v2.1.0/")
    jsonschema.Draft4Validator.check_schema(schema)


@pytest.mark.parametrize(
    "path",
    [DATABASES, EXPOSED, FIXTURES / "risk" / "aws_instances", FIXTURES / "risk" / "k8s_admin", FIXTURES / "parsers"],
    ids=lambda p: p.name,
)
def test_sarif_validates_against_the_official_schema(path: Path) -> None:
    document = _sarif(path)
    _validate(document)
    assert document["version"] == "2.1.0"
    assert document["$schema"] == "https://json.schemastore.org/sarif-2.1.0.json"
    assert len(document["runs"]) == 1


def test_the_validator_really_rejects_invalid_sarif() -> None:
    document = _sarif(DATABASES)
    document["runs"][0]["results"][0]["level"] = "fatal"
    with pytest.raises(jsonschema.ValidationError):
        _validate(document)
    document = _sarif(DATABASES)
    del document["runs"][0]["tool"]["driver"]["name"]
    with pytest.raises(jsonschema.ValidationError):
        _validate(document)


def test_rule_metadata() -> None:
    result = scan(DATABASES, Config(), strict=True)
    run = _sarif(DATABASES)["runs"][0]
    driver = run["tool"]["driver"]
    assert driver["name"] == "ConfigSentry" and driver["version"] == result.tool_version
    rules = driver["rules"]
    assert [rule["id"] for rule in rules] == sorted({f.rule_id for f in result.findings})
    by_id = {rule["id"]: rule for rule in rules}
    public = by_id["CS-AWS-020"]
    assert public["shortDescription"]["text"] == "RDS instance is publicly accessible"
    assert public["name"] == "RdsInstanceIsPubliclyAccessible"
    assert public["fullDescription"]["text"].strip()
    assert "Why it matters" in public["help"]["text"] and "How to fix" in public["help"]["text"]
    assert "publicly_accessible" in public["help"]["text"], "the help text carries the fix snippet"
    assert "```" in public["help"]["markdown"]
    assert public["defaultConfiguration"] == {"level": "error"}
    assert public["properties"]["severity"] == "HIGH" and public["properties"]["security-severity"] == "8.0"
    assert public["properties"]["category"] and "security" in public["properties"]["tags"]
    assert by_id["CS-AWS-021"]["defaultConfiguration"] == {"level": "warning"}
    assert by_id["CS-RISK-004"]["properties"]["security-severity"] == "9.5"
    for index, entry in enumerate(run["results"]):
        assert rules[entry["ruleIndex"]]["id"] == entry["ruleId"], index


def test_results_carry_location_resource_and_fingerprint() -> None:
    result = scan(DATABASES, Config(), strict=True)
    run = _sarif(DATABASES)["runs"][0]
    assert len(run["results"]) == len(result.findings)
    for finding, entry in zip(result.findings, run["results"], strict=True):
        assert entry["ruleId"] == finding.rule_id
        assert entry["message"]["text"].startswith(finding.message)
        (location,) = entry["locations"]
        physical = location["physicalLocation"]
        assert physical["artifactLocation"] == {"uri": "main.tf", "uriBaseId": "%SRCROOT%"}
        assert physical["region"]["startLine"] == finding.location.start_line
        (logical,) = location["logicalLocations"]
        assert logical == {"name": finding.resource, "fullyQualifiedName": finding.resource_id, "kind": "resource"}
        assert entry["partialFingerprints"] == {"configsentry/v1": finding.fingerprint}
        assert entry["kind"] == "fail"
        assert entry["level"] == {"CRITICAL": "error", "HIGH": "error", "MEDIUM": "warning"}[finding.severity.value]
        assert entry["properties"]["severity"] == finding.severity.value
        assert "suppressions" not in entry and "baselineState" not in entry
    combined = next(entry for entry in run["results"] if entry["ruleId"] == "CS-RISK-004")
    assert len(combined["properties"]["parts"]) == 2


def test_unknown_findings_are_review_results_and_notices_are_notifications(tmp_path: Path) -> None:
    (tmp_path / "main.tf").write_text(UNKNOWN_SSH, encoding="utf-8")
    document = _sarif(tmp_path)
    _validate(document)
    run = document["runs"][0]
    review = [entry for entry in run["results"] if entry["kind"] == "review"]
    assert [entry["ruleId"] for entry in review] == ["CS-AWS-010"]
    assert review[0]["level"] == "none" and review[0]["properties"]["state"] == "needs_review"
    (invocation,) = run["invocations"]
    assert invocation["executionSuccessful"] is True
    notifications = invocation["toolExecutionNotifications"]
    remote = next(n for n in notifications if n["descriptor"]["id"] == "not_scanned")
    assert "remote module" in remote["message"]["text"] and remote["level"] == "note"
    assert remote["locations"][0]["physicalLocation"]["artifactLocation"]["uri"] == "main.tf"
    assert remote["locations"][0]["physicalLocation"]["region"]["startLine"] == 14


def test_suppressed_and_baselined_results(tmp_path: Path) -> None:
    project = tmp_path / "project"
    project.mkdir()
    bucket = 'resource "aws_s3_bucket" "site" {\n  bucket = "site"\n  acl    = "public-read"{comment}\n}\n'
    (project / "main.tf").write_text(bucket.replace("{comment}", ""), encoding="utf-8")
    baseline = tmp_path / "known.json"
    write_baseline(baseline, scan(project, Config(), strict=True))
    comment = ' # configsentry:ignore CS-AWS-001 reason="public website"'
    (project / "main.tf").write_text(bucket.replace("{comment}", comment), encoding="utf-8")
    (project / "new.tf").write_text('resource "aws_s3_bucket" "extra" {\n  bucket = "extra"\n}\n', encoding="utf-8")
    config = Config(baseline=str(baseline), ignore=[IgnoreEntry(rule="CS-AWS-005", reason="no versioning needed")])
    document = _sarif(project, config)
    _validate(document)
    results = document["runs"][0]["results"]
    inline = next(entry for entry in results if entry["ruleId"] == "CS-AWS-001")
    assert inline["suppressions"] == [{"kind": "inSource", "status": "accepted", "justification": "public website"}]
    external = [entry for entry in results if entry["ruleId"] == "CS-AWS-005"]
    assert external and all(
        entry["suppressions"] == [{"kind": "external", "status": "accepted", "justification": "no versioning needed"}]
        for entry in external
    )
    states = {
        entry["properties"]["resource"]: entry["baselineState"] for entry in results if "suppressions" not in entry
    }
    assert states == {"aws_s3_bucket.site": "unchanged", "aws_s3_bucket.extra": "new"}


def test_file_names_become_relative_uri_references(tmp_path: Path) -> None:
    folder = tmp_path / "my stack"
    folder.mkdir()
    (folder / "a b&c#1.tf").write_text('resource "aws_s3_bucket" "x" {\n  bucket = "x"\n}\n', encoding="utf-8")
    document = _sarif(tmp_path)
    _validate(document)
    uris = {
        entry["locations"][0]["physicalLocation"]["artifactLocation"]["uri"] for entry in document["runs"][0]["results"]
    }
    assert uris == {"my%20stack/a%20b%26c%231.tf"}


def test_sarif_of_a_clean_scan_is_valid_and_empty(tmp_path: Path) -> None:
    (tmp_path / "main.tf").write_text('variable "name" {\n  default = "x"\n}\n', encoding="utf-8")
    document = _sarif(tmp_path)
    _validate(document)
    run = document["runs"][0]
    assert run["results"] == [] and run["tool"]["driver"]["rules"] == []
    assert run["properties"]["gate"]["failed"] is False
