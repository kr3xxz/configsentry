"""The command line: formats, configuration, baseline and the exit-code matrix."""

from __future__ import annotations

import json
import os
import subprocess
import sys
import xml.etree.ElementTree as ET
from pathlib import Path

import pytest
from typer.testing import CliRunner

import configsentry
from configsentry import cli
from configsentry.cli import app
from configsentry.config import Config
from configsentry.engine import load_builtin_rules
from configsentry.models import Severity
from configsentry.output.report import gate
from configsentry.scanner import scan
from helpers import FIXTURES
from htmldom import parse

DATABASES = FIXTURES / "risk" / "aws_databases"
CLEAN = 'variable "name" {\n  default = "x"\n}\n'
PUBLIC_DB = """\
resource "aws_db_instance" "db" {
  identifier          = "db"
  engine              = "postgres"
  instance_class      = "db.t3.micro"
  publicly_accessible = true
  storage_encrypted   = true
}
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
BAD_RULE = "id: not-a-rule\ntitle: broken\n"

runner = CliRunner()


def _project(tmp_path: Path, text: str, name: str = "main.tf") -> Path:
    folder = tmp_path / "project"
    folder.mkdir(exist_ok=True)
    (folder / name).write_text(text, encoding="utf-8")
    return folder


def _run(*args: object) -> tuple[int, str, str]:
    result = runner.invoke(app, [str(arg) for arg in args])
    return result.exit_code, result.stdout, result.stderr


# --------------------------------------------------------------------------- exit codes 0 and 1


def test_clean_project_exits_zero(tmp_path: Path) -> None:
    code, out, _ = _run("scan", _project(tmp_path, CLEAN))
    assert code == 0
    assert "No open findings." in out and "Result: PASS - no findings at or above HIGH" in out


def test_findings_at_or_above_the_default_threshold_exit_one(tmp_path: Path) -> None:
    project = _project(tmp_path, PUBLIC_DB)
    highest = max(f.severity.rank for f in scan(project, Config()).active_findings)
    assert highest == Severity.HIGH.rank, "the example must have HIGH as its worst finding"
    code, out, _ = _run("scan", project)
    assert code == 1
    assert "CS-AWS-020" in out and "main.tf:5" in out and "Result: FAIL - " in out


@pytest.mark.parametrize("level", ["critical", "high", "medium", "low", "info", "none"])
def test_fail_on_threshold_matrix(tmp_path: Path, level: str) -> None:
    project = _project(tmp_path, PUBLIC_DB)
    threshold = None if level == "none" else Severity.parse(level)
    expected = 1 if gate(scan(project, Config()), Config(fail_on=threshold)) else 0
    assert expected == {"critical": 0, "high": 1, "medium": 1, "low": 1, "info": 1, "none": 0}[level]
    assert _run("scan", project, "--fail-on", level)[0] == expected
    assert _run("scan", project, "--fail-on", level.upper())[0] == expected, "the level is not case sensitive"


def test_unknown_findings_change_the_exit_code_only_with_the_flag(tmp_path: Path) -> None:
    project = _project(tmp_path, UNKNOWN_SSH)
    code, out, _ = _run("scan", project)
    assert code == 0 and "Needs review (1)" in out
    assert _run("scan", project, "--unknown-fails")[0] == 1
    assert _run("scan", project, "--unknown-fails", "--fail-on", "critical")[0] == 0
    (project / ".configsentry.yaml").write_text("unknown_fails: true\n", encoding="utf-8")
    assert _run("scan", project)[0] == 1
    assert _run("scan", project, "--no-unknown-fails")[0] == 0


def test_suppressed_findings_do_not_fail_the_scan(tmp_path: Path) -> None:
    suppressed = PUBLIC_DB.replace(
        "publicly_accessible = true", 'publicly_accessible = true # configsentry:ignore CS-AWS-020 reason="demo"'
    )
    code, out, _ = _run("scan", _project(tmp_path, suppressed))
    assert code == 0 and "suppressed: 1" in out


def test_baseline_create_then_only_new_findings_fail(tmp_path: Path) -> None:
    project = _project(tmp_path, PUBLIC_DB)
    baseline = tmp_path / "baseline.json"
    code, out, _ = _run("baseline", "create", project, "--output", baseline)
    assert code == 0 and "findings" in out and baseline.name in out
    recorded = json.loads(baseline.read_text(encoding="utf-8"))
    assert len(recorded["findings"]) == len(scan(project, Config()).findings) > 0

    code, out, _ = _run("scan", project, "--baseline", baseline)
    assert code == 0 and "Summary: 0 open" in out and f"in baseline: {len(recorded['findings'])}" in out

    (project / "new.tf").write_text(PUBLIC_DB.replace('"db"', '"second"'), encoding="utf-8")
    code, out, _ = _run("scan", project, "--baseline", baseline)
    listed = out.split("Highest-risk resources")[0]
    assert code == 1 and "aws_db_instance.second" in listed
    assert "aws_db_instance.db " not in listed, "known findings are not listed again"
    assert "aws_db_instance.db " in out, "but the resource keeps its place in the risk ranking"


def test_baseline_create_writes_to_the_scan_root_by_default(tmp_path: Path) -> None:
    project = _project(tmp_path, PUBLIC_DB)
    code, _, _ = _run("baseline", "create", project)
    assert code == 0 and (project / ".configsentry-baseline.json").is_file()
    (project / ".configsentry.yaml").write_text("baseline: .configsentry-baseline.json\n", encoding="utf-8")
    assert _run("scan", project)[0] == 0, "the config file can name the baseline"
    code, _, _ = _run("baseline", "create", project)
    recorded = json.loads((project / ".configsentry-baseline.json").read_text(encoding="utf-8"))
    assert code == 0 and recorded["findings"], "re-creating the baseline keeps the known findings"


# --------------------------------------------------------------------------- exit code 2


def test_usage_errors_exit_two(tmp_path: Path) -> None:
    project = _project(tmp_path, PUBLIC_DB)
    assert _run("scan", tmp_path / "missing")[0] == 2
    assert _run("scan", project, "--format", "pdf")[0] == 2
    assert _run("scan", project, "--fail-on", "urgent")[0] == 2
    assert _run("scan", project, "--no-such-option")[0] == 2
    assert _run("scan")[0] == 2
    assert _run("scan", project, "--config", tmp_path / "missing.yaml")[0] == 2
    assert _run("scan", project, "--baseline", tmp_path / "missing.json")[0] == 2
    assert _run("scan", project, "--rules-dir", tmp_path / "missing-rules")[0] == 2
    assert _run("frobnicate")[0] == 2


@pytest.mark.parametrize("command", [("scan",), ("baseline", "create")])
def test_a_file_that_cannot_be_scanned_exits_two(tmp_path: Path, command: tuple[str, ...]) -> None:
    """It used to say "0 files" and PASS: a gate that names the wrong file would never fail."""
    project = _project(tmp_path, PUBLIC_DB)
    (project / "tfplan").write_bytes(b"PK" + bytes(200))
    code, out, err = _run(*command, project / "tfplan")
    assert code == 2 and out == ""
    assert "tfplan" in err and ".tf, .tfvars, .yaml, .yml" in err
    assert sorted(path.name for path in project.iterdir()) == ["main.tf", "tfplan"], "no baseline was written"


@pytest.mark.parametrize(
    ("content", "expected"),
    [
        ("fail_on: urgent\n", "fail_on"),
        ("surprise: 1\n", "surprise"),
        ("fail_on: [oops\n", "YAML"),
        ("rules_dir: ../x\n", "rules_dir"),
    ],
)
def test_invalid_config_file_exits_two_and_names_the_problem(tmp_path: Path, content: str, expected: str) -> None:
    project = _project(tmp_path, PUBLIC_DB)
    (project / ".configsentry.yaml").write_text(content, encoding="utf-8")
    code, out, err = _run("scan", project)
    assert code == 2 and out == ""
    assert "error:" in err and expected in err and ".configsentry.yaml" in err
    assert _run("scan", project, "--no-config")[0] == 1, "--no-config ignores the broken file"


def test_invalid_baseline_and_rules_exit_two(tmp_path: Path) -> None:
    project = _project(tmp_path, PUBLIC_DB)
    broken = tmp_path / "broken.json"
    broken.write_text("{}", encoding="utf-8")
    code, _, err = _run("scan", project, "--baseline", broken)
    assert code == 2 and "broken.json" in err
    rules = tmp_path / "rules"
    rules.mkdir()
    (rules / "bad.yaml").write_text(BAD_RULE, encoding="utf-8")
    code, _, err = _run("scan", project, "--rules-dir", rules)
    assert code == 2 and "bad.yaml" in err


# --------------------------------------------------------------------------- exit code 3


def test_unwritable_output_exits_three(tmp_path: Path) -> None:
    project = _project(tmp_path, PUBLIC_DB)
    code, _, err = _run("scan", project, "--format", "json", "--output", tmp_path)
    assert code == 3 and "cannot write" in err
    code, _, err = _run("scan", project, "--output", tmp_path / "no" / "such" / "folder" / "report.txt")
    assert code == 3 and "cannot write" in err
    code, _, err = _run("baseline", "create", project, "--output", tmp_path)
    assert code == 3 and "cannot write" in err


def test_internal_error_exits_three_without_a_traceback(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    def explode(*_args: object, **_kwargs: object) -> None:
        raise RuntimeError("boom " + chr(0x1B) + "[31m")

    monkeypatch.setattr(cli, "scan", explode)
    code, out, err = _run("scan", _project(tmp_path, PUBLIC_DB))
    assert code == 3 and out == ""
    assert "scan failed" in err and "RuntimeError" in err and "boom" in err
    assert "Traceback" not in err and chr(0x1B) not in err


# --------------------------------------------------------------------------- formats and output


def test_json_on_stdout_is_exactly_the_document(tmp_path: Path) -> None:
    code, out, err = _run("scan", _project(tmp_path, PUBLIC_DB), "--format", "json")
    assert code == 1
    document = json.loads(out)
    assert document["schema_version"] == "1.0" and document["gate"]["failed"] is True
    assert "FAIL" in err, "the verdict goes to stderr so that stdout stays machine readable"


def test_every_format_can_be_written_to_a_file(tmp_path: Path) -> None:
    project = _project(tmp_path, PUBLIC_DB)
    for fmt, suffix in (("table", "txt"), ("json", "json"), ("sarif", "sarif"), ("junit", "xml"), ("html", "html")):
        target = tmp_path / f"report.{suffix}"
        code, out, err = _run("scan", project, "--format", fmt, "--output", target)
        assert code == 1 and out == "", fmt
        assert str(target.name) in err and "FAIL" in err
        data = target.read_bytes()
        assert data and b"\r" not in data and data.decode("ascii"), fmt
    assert "CS-AWS-020" in (tmp_path / "report.txt").read_text(encoding="utf-8")
    assert json.loads((tmp_path / "report.json").read_text(encoding="utf-8"))["summary"]["open"] > 0
    sarif = json.loads((tmp_path / "report.sarif").read_text(encoding="utf-8"))
    assert sarif["version"] == "2.1.0" and sarif["runs"][0]["results"]
    junit = ET.fromstring((tmp_path / "report.xml").read_text(encoding="utf-8"))  # noqa: S314 - our own output
    assert int(junit.get("failures", "0")) >= 1
    dom = parse((tmp_path / "report.html").read_text(encoding="utf-8"))
    assert dom.by_id("gate").attrs["data-result"] == "fail"
    assert dom.find_all("pre", "excerpt"), "the HTML report has code excerpts"


def test_formats_on_stdout(tmp_path: Path) -> None:
    project = _project(tmp_path, PUBLIC_DB)
    assert json.loads(_run("scan", project, "--format", "sarif")[1])["version"] == "2.1.0"
    assert _run("scan", project, "--format", "junit")[1].startswith("<?xml")
    assert _run("scan", project, "--format", "html")[1].startswith("<!DOCTYPE html>")
    table = _run("scan", project, "--format", "table")[1]
    assert "HIGH (" in table and "HIGH (" in _run("scan", project)[1], "table is the default format"
    assert chr(0x1B) not in table, "no colour codes when the output is not a terminal"


def test_a_single_file_can_be_scanned(tmp_path: Path) -> None:
    project = _project(tmp_path, PUBLIC_DB)
    code, out, _ = _run("scan", project / "main.tf")
    assert code == 1 and "main.tf:5" in out


# --------------------------------------------------------------------------- configuration


def test_config_file_in_the_scan_root_is_used_and_flags_win(tmp_path: Path) -> None:
    project = _project(tmp_path, PUBLIC_DB)
    (project / ".configsentry.yaml").write_text("fail_on: critical\n", encoding="utf-8")
    assert _run("scan", project)[0] == 0
    assert _run("scan", project, "--fail-on", "high")[0] == 1, "a flag overrides the file"
    assert _run("scan", project, "--no-config")[0] == 1
    other = tmp_path / "other.yaml"
    other.write_text("disabled_rules: [CS-AWS-020]\nfail_on: high\n", encoding="utf-8")
    code, out, _ = _run("scan", project, "--config", other)
    assert code == 0 and "CS-AWS-020" not in out


def test_custom_rules_directory(tmp_path: Path) -> None:
    project = _project(tmp_path, PUBLIC_DB)
    rules = tmp_path / "rules"
    rules.mkdir()
    (rules / "team.yaml").write_text(
        "id: CS-TEAM-001\ntitle: Database must be in the eu region class\nseverity: critical\n"
        "category: Availability/Hygiene\nsource: terraform\nresource_types: [aws_db_instance]\n"
        "description: Team rule.\nrationale: Team policy.\nremediation: Use db.m6g instances.\n"
        'fix_snippet: |\n  instance_class = "db.m6g.large"\nreferences: [Team handbook]\n'
        "fail_when:\n  path: instance_class\n  equals: db.t3.micro\n",
        encoding="utf-8",
    )
    code, out, _ = _run("scan", project, "--rules-dir", rules, "--fail-on", "critical")
    assert code == 1 and "CS-TEAM-001" in out and "CRITICAL (1)" in out


# --------------------------------------------------------------------------- other commands


def test_rules_command_lists_the_catalogue() -> None:
    code, out, _ = _run("rules")
    assert code == 0 and out.isascii()
    lines = [line for line in out.splitlines() if line.startswith("CS-")]
    assert len(lines) == len(load_builtin_rules()) >= 97
    assert any(line.startswith("CS-AWS-001") and "HIGH" in line for line in lines)
    code, out, _ = _run("rules", "--format", "json")
    listed = json.loads(out)
    assert code == 0 and len(listed) == len(load_builtin_rules())
    assert {"id", "title", "severity", "category", "source", "description", "remediation"} <= set(listed[0])


def test_version_and_help() -> None:
    code, out, _ = _run("--version")
    assert code == 0 and out.strip() == f"configsentry {configsentry.__version__}"
    code, out, _ = _run("--help")
    assert code == 0 and "scan" in out and "baseline" in out and "rules" in out and out.isascii()
    code, out, _ = _run("scan", "--help")
    assert code == 0 and out.isascii()
    for option in (
        "--format",
        "--output",
        "--fail-on",
        "--baseline",
        "--config",
        "--no-config",
        "--rules-dir",
        "--unknown-fails",
        "--jobs",
    ):
        assert option in out, option
    assert "Exit codes" in out
    code, out, _ = _run("baseline", "create", "--help")
    assert code == 0 and "--jobs" in out and out.isascii()


def test_python_api_is_exported() -> None:
    result = configsentry.scan(DATABASES, configsentry.Config())
    assert isinstance(result, configsentry.ScanResult) and result.findings
    assert configsentry.scan(str(DATABASES)).findings, "a string path and the default configuration work"


def test_module_and_console_script_run_in_a_real_process(tmp_path: Path) -> None:
    project = _project(tmp_path, PUBLIC_DB)
    environment = {**os.environ, "PYTHONIOENCODING": "cp1252", "NO_COLOR": "1"}
    module = subprocess.run(
        [sys.executable, "-m", "configsentry", "scan", str(project), "--format", "json"],
        capture_output=True,
        env=environment,
        timeout=120,
        check=False,
    )
    assert module.returncode == 1 and json.loads(module.stdout)["gate"]["failed"] is True
    table = subprocess.run(
        [sys.executable, "-m", "configsentry", "scan", str(project)],
        capture_output=True,
        env=environment,
        timeout=120,
        check=False,
    )
    assert table.returncode == 1 and b"Result: FAIL" in table.stdout and b"\x1b" not in table.stdout
    missing = subprocess.run(
        [sys.executable, "-m", "configsentry", "scan", str(tmp_path / "nope")],
        capture_output=True,
        env=environment,
        timeout=120,
        check=False,
    )
    assert missing.returncode == 2 and missing.stdout == b""


@pytest.mark.parametrize("fmt", ["table", "colour", "json", "html"])
@pytest.mark.parametrize(("text", "expected"), [(PUBLIC_DB, 1), (CLEAN, 0)])
def test_a_reader_that_stops_early_does_not_change_the_exit_code(
    tmp_path: Path, fmt: str, text: str, expected: int
) -> None:
    """`configsentry scan . | head -1` closes the pipe before the report is written."""
    environment = {**os.environ, "FORCE_COLOR": "1"} if fmt == "colour" else None
    chosen = "table" if fmt == "colour" else fmt
    process = subprocess.Popen(
        [sys.executable, "-m", "configsentry", "scan", str(_project(tmp_path, text)), "--format", chosen],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        env=environment,
    )
    assert process.stdout is not None and process.stderr is not None
    process.stdout.close()
    said = process.stderr.read().decode("ascii")
    process.stderr.close()
    assert process.wait(timeout=120) == expected, said
    assert "Exception" not in said and "error" not in said.lower()


def test_no_config_leaves_out_the_file_of_the_repository_and_keeps_the_one_that_is_named(tmp_path: Path) -> None:
    """The way docs/SECURITY.md recommends for code from other people: their file must not count, yours must."""
    project = _project(tmp_path, PUBLIC_DB)
    (project / ".configsentry.yaml").write_text("disabled_rules: [CS-AWS-020]\n", encoding="utf-8")
    settings = tmp_path / "settings.yaml"
    settings.write_text("disabled_rules: [CS-AWS-022]\n", encoding="utf-8")
    code, out, _ = _run("scan", project, "--config", settings, "--no-config", "--format", "json")
    found = {finding["rule_id"] for finding in json.loads(out)["findings"]}
    assert code == 1
    assert "CS-AWS-020" in found, "the file in the repository would have switched it off"
    assert "CS-AWS-022" not in found, "the file that was named switches it off"
