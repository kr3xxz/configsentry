"""Terminal table output."""

from __future__ import annotations

import re
from pathlib import Path

from configsentry.config import Config, IgnoreEntry
from configsentry.models import Severity
from configsentry.output import table
from configsentry.output.report import build_report, gate
from configsentry.scanner import scan
from configsentry.suppress import write_baseline
from helpers import FIXTURES

DATABASES = FIXTURES / "risk" / "aws_databases"
ESCAPE = chr(0x1B)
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


def _table(path: Path, config: Config | None = None, **options: object) -> str:
    config = config or Config()
    return table.render(build_report(scan(path, config, strict=True), config), **options)  # type: ignore[arg-type]


def _flat(text: str) -> str:
    """The output with table borders and line folding removed, for content checks."""
    return re.sub(r"\s+", " ", re.sub(r"[|+\-]{2,}|\|", " ", text))


def test_findings_are_grouped_by_severity_in_order() -> None:
    result = scan(DATABASES, Config(), strict=True)
    text = _table(DATABASES)
    headings = re.findall(r"^(CRITICAL|HIGH|MEDIUM|LOW|INFO) \((\d+)\)$", text, flags=re.MULTILINE)
    expected = [
        (severity.value, str(sum(1 for f in result.active_findings if f.severity == severity)))
        for severity in (Severity.CRITICAL, Severity.HIGH, Severity.MEDIUM, Severity.LOW, Severity.INFO)
    ]
    assert headings == [pair for pair in expected if pair[1] != "0"]
    assert [name for name, _ in headings][:3] == ["CRITICAL", "HIGH", "MEDIUM"]


def test_every_open_finding_shows_rule_resource_and_file_line() -> None:
    result = scan(DATABASES, Config(), strict=True)
    flat = _flat(_table(DATABASES, width=200))
    for finding in result.active_findings:
        assert finding.rule_id in flat
        assert finding.resource in flat
        assert f"{finding.location.file}:{finding.location.start_line}" in flat
        assert finding.message in flat
    assert "Fix: " in flat


def test_summary_and_result_lines_match_the_gate() -> None:
    result = scan(DATABASES, Config(), strict=True)
    text = _table(DATABASES)
    lines = text.rstrip("\n").split("\n")
    counts = {s.value: sum(1 for f in result.active_findings if f.severity == s) for s in Severity}
    assert (
        f"Summary: {len(result.active_findings)} open ({counts['CRITICAL']} critical, {counts['HIGH']} high, "
        f"{counts['MEDIUM']} medium, {counts['LOW']} low, {counts['INFO']} info) | needs review: 0 | suppressed: 0 | "
        "in baseline: 0" in text
    )
    assert lines[-1] == f"Result: FAIL - {len(gate(result, Config()))} findings at or above HIGH"
    relaxed = _table(DATABASES, Config(fail_on=None))
    assert relaxed.rstrip("\n").split("\n")[-1] == "Result: PASS - the gate is off (fail_on: none)"
    header = lines[0]
    assert header.startswith("ConfigSentry ") and "1 file, " in lines[1] and " rules" in lines[1]


def test_clean_scan(tmp_path: Path) -> None:
    (tmp_path / "main.tf").write_text('variable "name" {\n  default = "x"\n}\n', encoding="utf-8")
    text = _table(tmp_path)
    assert "No open findings." in text
    assert text.rstrip("\n").split("\n")[-1] == "Result: PASS - no findings at or above HIGH"
    assert "Summary: 0 open (0 critical, 0 high, 0 medium, 0 low, 0 info)" in text


def test_needs_review_and_notices_have_their_own_sections(tmp_path: Path) -> None:
    (tmp_path / "main.tf").write_text(UNKNOWN_SSH, encoding="utf-8")
    text = _table(tmp_path)
    flat = _flat(text)
    assert re.search(r"^Needs review \(1\)$", text, flags=re.MULTILINE)
    assert "CS-AWS-010" in flat and "main.tf:10" in flat
    assert re.search(r"^Notices \(1\)$", text, flags=re.MULTILINE)
    assert "not scanned" in flat and "main.tf:14" in flat
    assert "needs review: 1" in text
    assert text.rstrip("\n").split("\n")[-1].startswith("Result: PASS")
    failing = _table(tmp_path, Config(unknown_fails=True, fail_on=Severity.LOW))
    assert failing.rstrip("\n").split("\n")[-1].startswith("Result: FAIL - 1 finding at or above LOW")


def test_suppressed_and_baselined_findings_are_counted_not_listed(tmp_path: Path) -> None:
    baseline = tmp_path / "known.json"
    write_baseline(baseline, scan(DATABASES, Config(), strict=True))
    config = Config(baseline=str(baseline), ignore=[IgnoreEntry(rule="CS-AWS-020", reason="reviewed")])
    result = scan(DATABASES, config, strict=True)
    text = _table(DATABASES, config)
    suppressed = len(result.suppressed_findings)
    baselined = sum(1 for f in result.findings if f.baselined)
    assert suppressed and baselined
    assert (
        "Summary: 0 open (0 critical, 0 high, 0 medium, 0 low, 0 info) | needs review: 0 | "
        f"suppressed: {suppressed} | in baseline: {baselined}" in text
    )
    assert "CS-AWS-021" not in text and "No open findings." in text


def test_highest_risk_resources_are_listed() -> None:
    text = _table(DATABASES, width=200)
    assert re.search(r"^Highest-risk resources$", text, flags=re.MULTILINE)
    row = next(line for line in text.split("\n") if "aws_db_instance.public_db" in line and "83.1" in line)
    assert "internet" in row and "aws_security_group.db_open" in row


def test_plain_output_has_no_escape_codes_and_colour_output_has() -> None:
    # One report rendered twice: two scans would print two different durations.
    report = build_report(scan(DATABASES, Config(), strict=True), Config())
    plain = table.render(report)
    assert ESCAPE not in plain and plain.isascii()
    coloured = table.render(report, color=True)
    assert ESCAPE + "[" in coloured
    assert re.sub(re.escape(ESCAPE) + r"\[[0-9;]*m", "", coloured) == plain


def test_width_is_respected() -> None:
    for width in (80, 120, 200):
        text = _table(DATABASES, width=width)
        assert max(len(line) for line in text.split("\n")) <= width


def test_hostile_names_cannot_inject_markup_or_escape_codes(tmp_path: Path) -> None:
    backslash = chr(0x5C)
    name = f"[bold red]x[/bold red] {backslash}e[2J{backslash}e]0;owned{backslash}a caf{chr(0xE9)}"
    manifest = (
        "apiVersion: v1\nkind: Pod\nmetadata:\n"
        f'  name: "{name}"\n  namespace: tools\n'
        "spec:\n  containers:\n    - name: app\n      image: registry.example.com/app:1.0.0\n"
        "      securityContext:\n        privileged: true\n"
    )
    (tmp_path / "pod.yaml").write_text(manifest, encoding="utf-8")
    for color in (False, True):
        text = _table(tmp_path, width=220, color=color)
        assert text.isascii()
        assert "[bold red]x[/bold red]" in text, "rich markup from a file is printed, not interpreted"
        assert "caf\\xe9" in text, "non-ASCII text is shown as an escape"
        assert ESCAPE + "[2J" not in text and ESCAPE + "]0;" not in text and chr(0x07) not in text
        if not color:
            assert ESCAPE not in text
