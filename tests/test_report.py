"""The report model every output format is written from, and the JSON format."""

from __future__ import annotations

import json
from collections import Counter
from functools import cache
from pathlib import Path
from typing import Any

import jsonschema
import pytest

from configsentry.config import Config, IgnoreEntry
from configsentry.models import SEVERITIES, ScanResult, Severity
from configsentry.output import json_out
from configsentry.output.report import SCHEMA_VERSION, build_report, gate, load_schema, redact
from configsentry.scanner import scan
from configsentry.suppress import write_baseline
from helpers import FIXTURES

DATABASES = FIXTURES / "risk" / "aws_databases"
EXPOSED = FIXTURES / "risk" / "k8s_exposed"
FAKE_KEY = "AKIAFIXTUREREPORT042"
ENV_SECRET = f"""\
apiVersion: v1
kind: Pod
metadata:
  name: leaky
  namespace: tools
spec:
  containers:
    - name: app
      image: registry.example.com/app:1.0.0
      env:
        - name: AWS_ACCESS_KEY_ID
          value: {FAKE_KEY}
"""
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
"""


@cache
def _result(path: Path) -> ScanResult:
    return scan(path, Config(), strict=True)


def _write(tmp_path: Path, name: str, text: str) -> Path:
    (tmp_path / name).write_text(text, encoding="utf-8")
    return tmp_path


# --------------------------------------------------------------------------- gate


def test_gate_uses_the_threshold() -> None:
    result = _result(DATABASES)
    highest = max(f.severity.rank for f in result.active_findings)
    assert highest == Severity.CRITICAL.rank
    assert {f.severity for f in gate(result, Config(fail_on=Severity.CRITICAL))} == {Severity.CRITICAL}
    at_high = gate(result, Config(fail_on=Severity.HIGH))
    assert at_high and all(f.severity.rank >= Severity.HIGH.rank for f in at_high)
    assert len(gate(result, Config(fail_on=Severity.INFO))) == len(result.active_findings)
    assert gate(result, Config(fail_on=None)) == []


def test_gate_ignores_suppressed_and_baselined_findings(tmp_path: Path) -> None:
    everything = [
        IgnoreEntry(rule=rule, reason="accepted") for rule in {f.rule_id for f in _result(DATABASES).findings}
    ]
    accepted = scan(DATABASES, Config(ignore=everything), strict=True)
    assert accepted.findings and gate(accepted, Config(fail_on=Severity.INFO)) == []
    baseline = tmp_path / "known.json"
    write_baseline(baseline, _result(DATABASES))
    known = scan(DATABASES, Config(baseline=str(baseline)), strict=True)
    assert known.findings and gate(known, Config(fail_on=Severity.INFO)) == []


def test_unknown_findings_fail_the_gate_only_on_request(tmp_path: Path) -> None:
    result = scan(_write(tmp_path, "main.tf", UNKNOWN_SSH), Config(), strict=True)
    unknown = [f for f in result.findings if f.status == "unknown"]
    assert unknown and unknown[0].rule_id == "CS-AWS-010"
    assert not any(f.status == "unknown" for f in gate(result, Config(fail_on=Severity.INFO)))
    with_unknown = gate(result, Config(fail_on=Severity.INFO, unknown_fails=True))
    assert any(f.status == "unknown" for f in with_unknown)
    assert not any(f.status == "unknown" for f in gate(result, Config(fail_on=None, unknown_fails=True)))


# --------------------------------------------------------------------------- report model


def test_summary_counts_match_the_findings() -> None:
    result = _result(DATABASES)
    report = build_report(result, Config())
    summary = report["summary"]
    assert summary["open"] == len(result.active_findings) > 0
    assert summary["total"] == len(result.findings)
    assert list(summary["by_severity"]) == [s.value for s in SEVERITIES]
    assert summary["by_severity"] == {
        s.value: sum(1 for f in result.active_findings if f.severity == s) for s in SEVERITIES
    }
    assert summary["by_category"] == dict(sorted(Counter(f.category for f in result.active_findings).items()))
    assert summary["needs_review"] == len(result.needs_review)
    assert summary["suppressed"] == 0 and summary["baselined"] == 0
    assert summary["highest_risk"] == max(r.score for r in result.risks) == 83.1
    assert report["gate"] == {
        "fail_on": "HIGH",
        "unknown_fails": False,
        "failed": True,
        "failing_findings": len(gate(result, Config())),
    }
    assert report["scan"]["files"] == 1 and report["scan"]["resources"] == len(result.resources)
    assert report["schema_version"] == SCHEMA_VERSION
    assert report["tool"] == {"name": "configsentry", "version": result.tool_version}


def test_every_finding_carries_what_the_user_needs() -> None:
    report = build_report(_result(DATABASES), Config())
    assert len(report["findings"]) == len(_result(DATABASES).findings)
    for finding in report["findings"]:
        for key in ("rule_id", "title", "severity", "category", "resource", "file", "message", "why", "remediation"):
            assert isinstance(finding[key], str) and finding[key].strip(), (finding["rule_id"], key)
        assert finding["line"] >= 1 and finding["end_line"] >= finding["line"]
        assert finding["fix_snippet"].strip(), finding["rule_id"]
        assert finding["references"], finding["rule_id"]
        assert finding["state"] in {"open", "needs_review", "suppressed", "baselined"}
        assert len(finding["fingerprint"]) == 32
    combined = next(f for f in report["findings"] if f["rule_id"] == "CS-RISK-004")
    assert combined["severity"] == "CRITICAL" and combined["fails_gate"] is True
    assert len(combined["parts"]) == 2 and combined["parts"][0].startswith("exposure: ")


def test_states_and_gate_flags(tmp_path: Path) -> None:
    ignore = IgnoreEntry(rule="CS-AWS-021", resource="aws_db_instance.private_db", reason="test data only")
    report = build_report(scan(DATABASES, Config(ignore=[ignore]), strict=True), Config(ignore=[ignore]))
    states = Counter(f["state"] for f in report["findings"])
    assert states["suppressed"] == 1 == report["summary"]["suppressed"]
    suppressed = next(f for f in report["findings"] if f["state"] == "suppressed")
    assert suppressed["suppression_reason"] == "test data only" and suppressed["suppressed_by"] == "config"
    assert suppressed["fails_gate"] is False
    assert all(
        f["fails_gate"] == (f["severity"] in {"CRITICAL", "HIGH"}) for f in report["findings"] if f["state"] == "open"
    )

    result = scan(_write(tmp_path, "main.tf", UNKNOWN_SSH), Config(), strict=True)
    review = build_report(result, Config())
    assert review["summary"]["needs_review"] >= 1
    assert {f["state"] for f in review["findings"] if f["status"] == "unknown"} == {"needs_review"}


def test_report_lists_resources_by_risk_and_the_rules_that_fired() -> None:
    result = _result(DATABASES)
    report = build_report(result, Config())
    scores = [r["score"] for r in report["resources"]]
    assert scores == sorted(scores, reverse=True) and scores[0] == 83.1
    top = report["resources"][0]
    assert top["resource"] == "aws_db_instance.public_db" and top["exposure"] == "internet"
    assert "aws_security_group.db_open" in top["exposure_path"] and top["file"] == "main.tf" and top["line"] >= 1
    assert {r["id"] for r in report["rules"]} == {f.rule_id for f in result.findings}
    assert [r["id"] for r in report["rules"]] == sorted(r["id"] for r in report["rules"])
    for rule in report["rules"]:
        assert rule["why"].strip() and rule["remediation"].strip() and rule["findings"] >= 1
    assert report["scan"]["rules"] == len(result.rules) > len(report["rules"])


def test_report_is_deterministic() -> None:
    first = build_report(scan(EXPOSED, Config(), strict=True), Config())
    second = build_report(scan(EXPOSED, Config(), strict=True), Config())
    for report in (first, second):
        report["scan"].pop("started_at")
        report["scan"].pop("duration_s")
    assert first == second


# --------------------------------------------------------------------------- secrets and excerpts


def test_redact_masks_every_occurrence_longest_first() -> None:
    secrets = {"hunter2hunter2", "hunter2hunter2-and-more"}
    text = 'password = "hunter2hunter2-and-more" # was hunter2hunter2'
    masked = redact(text, secrets)
    assert "hunter2hunter2" not in masked
    assert masked == 'password = "hunt********" # was hunt********'
    assert redact("nothing here", secrets) == "nothing here"
    assert redact('key = "a\\"b-secret-value"', {'a"b-secret-value'}) == 'key = "a\\"b********"'


def test_excerpts_show_the_lines_around_a_finding_with_secrets_masked(tmp_path: Path) -> None:
    result = scan(_write(tmp_path, "pod.yaml", ENV_SECRET), Config(), strict=True)
    assert FAKE_KEY in result.secrets
    report = build_report(result, Config(), excerpts=True)
    finding = next(f for f in report["findings"] if f["rule_id"] == "CS-K8S-020")
    assert finding["line"] == 12
    assert [row["line"] for row in finding["excerpt"]] == [10, 11, 12]
    assert [row["hit"] for row in finding["excerpt"]] == [False, False, True]
    assert finding["excerpt"][2]["text"] == "          value: AKIA********"
    assert FAKE_KEY not in json.dumps(report)
    assert "excerpt" not in build_report(result, Config())["findings"][0]


def test_excerpt_is_empty_when_the_source_is_not_available() -> None:
    result = _result(DATABASES).model_copy(update={"sources": {}})
    report = build_report(result, Config(), excerpts=True)
    assert all(f["excerpt"] == [] for f in report["findings"])


# --------------------------------------------------------------------------- JSON format


def _validate(document: dict[str, Any]) -> None:
    schema = load_schema()
    jsonschema.Draft202012Validator.check_schema(schema)
    jsonschema.Draft202012Validator(schema).validate(document)


@pytest.mark.parametrize("path", [DATABASES, EXPOSED, FIXTURES / "risk" / "aws_instances", FIXTURES / "parsers"])
def test_json_report_matches_its_schema(path: Path) -> None:
    text = json_out.render(build_report(_result(path), Config()))
    assert text.endswith("\n") and text.isascii()
    document = json.loads(text)
    assert document["schema_version"] == SCHEMA_VERSION == "1.0"
    _validate(document)
    assert list(document)[:3] == ["schema_version", "tool", "scan"]


def test_json_schema_rejects_a_broken_report() -> None:
    document = json.loads(json_out.render(build_report(_result(DATABASES), Config())))
    document["findings"][0]["severity"] = "SEVERE"
    with pytest.raises(jsonschema.ValidationError):
        _validate(document)
    document = json.loads(json_out.render(build_report(_result(DATABASES), Config())))
    del document["findings"][0]["fingerprint"]
    with pytest.raises(jsonschema.ValidationError):
        _validate(document)
    document = json.loads(json_out.render(build_report(_result(DATABASES), Config())))
    document["surprise"] = 1
    with pytest.raises(jsonschema.ValidationError):
        _validate(document)


def test_json_report_with_suppressions_baseline_and_notices_matches_the_schema(tmp_path: Path) -> None:
    project = tmp_path / "project"
    project.mkdir()
    (project / "main.tf").write_text(
        UNKNOWN_SSH + '\nmodule "remote" {\n  source = "terraform-aws-modules/vpc/aws"\n}\n', encoding="utf-8"
    )
    (project / "pod.yaml").write_text(ENV_SECRET, encoding="utf-8")
    baseline = tmp_path / "known.json"
    write_baseline(baseline, scan(project, Config(), strict=True))
    (project / "extra.tf").write_text(
        'resource "aws_s3_bucket" "new" {\n  bucket = "new"\n  acl    = "public-read" '
        '# configsentry:ignore CS-AWS-001 reason="public site"\n}\n',
        encoding="utf-8",
    )
    config = Config(baseline=str(baseline))
    result = scan(project, config, strict=True)
    document = json.loads(json_out.render(build_report(result, config)))
    _validate(document)
    assert document["scan"]["baseline"] is True
    assert {f["state"] for f in document["findings"]} == {"open", "suppressed", "baselined"}
    assert document["summary"]["baselined"] >= 1 and document["summary"]["suppressed"] == 1
    assert any(n["kind"] == "not_scanned" for n in document["notices"])
    assert FAKE_KEY not in json.dumps(document)


PASSWORD_DB = """\
resource "aws_db_instance" "db" {
  identifier          = "db"
  password            = "Sup3rS3cretPassw0rd!"
  publicly_accessible = true
}
"""


def test_secrets_are_masked_even_when_the_secret_rules_are_disabled(tmp_path: Path) -> None:
    secret_rules = [f"CS-SEC-00{n}" for n in range(1, 6)] + ["CS-AWS-080", "CS-K8S-020", "CS-K8S-033"]
    config = Config(disabled_rules=secret_rules)
    (tmp_path / "pod.yaml").write_text(ENV_SECRET, encoding="utf-8")
    result = scan(_write(tmp_path, "main.tf", PASSWORD_DB), config, strict=True)
    assert not {f.rule_id for f in result.findings} & set(secret_rules)
    report = build_report(result, config, excerpts=True)
    public = next(f for f in report["findings"] if f["rule_id"] == "CS-AWS-020")
    assert [row["text"].strip() for row in public["excerpt"] if "password" in row["text"]] == [
        'password            = "Sup3********"'
    ]
    text = json.dumps(report)
    assert "Sup3rS3cretPassw0rd!" not in text and FAKE_KEY not in text
