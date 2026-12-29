"""JUnit XML output for CI dashboards."""

from __future__ import annotations

import xml.etree.ElementTree as ET
from pathlib import Path

from configsentry.config import Config, IgnoreEntry
from configsentry.models import Severity
from configsentry.output import junit
from configsentry.output.report import build_report, gate
from configsentry.scanner import scan
from configsentry.suppress import write_baseline
from helpers import FIXTURES

DATABASES = FIXTURES / "risk" / "aws_databases"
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


def _junit(path: Path, config: Config | None = None) -> ET.Element:
    config = config or Config()
    text = junit.render(build_report(scan(path, config, strict=True), config))
    assert text.startswith('<?xml version="1.0" encoding="UTF-8"?>\n') and text.endswith("\n")
    assert text.isascii()
    return ET.fromstring(text)  # noqa: S314 - our own output, produced a line above


def _cases(root: ET.Element) -> list[ET.Element]:
    return root.findall("./testsuite/testcase")


def _kind(case: ET.Element) -> str:
    for name in ("failure", "skipped", "error"):
        if case.find(name) is not None:
            return name
    return "passed"


def test_document_structure_and_counts() -> None:
    result = scan(DATABASES, Config(), strict=True)
    failing = gate(result, Config())
    root = _junit(DATABASES)
    assert root.tag == "testsuites" and root.get("name") == "configsentry"
    (suite,) = root.findall("testsuite")
    cases = _cases(root)
    assert len(cases) == len(result.findings) + 1, "one case per finding plus the scan itself"
    for element in (root, suite):
        assert element.get("tests") == str(len(cases))
        assert element.get("failures") == str(len(failing)) == str(sum(1 for c in cases if _kind(c) == "failure"))
        assert element.get("errors") == "0" and element.get("skipped") == "0"
        assert float(element.get("time", "x")) >= 0
    first = cases[0]
    assert first.get("classname") == "configsentry.scan" and _kind(first) == "passed"
    assert "1 file" in (first.get("name") or "") and f"{len(result.resources)} resources" in (first.get("name") or "")
    properties = {p.get("name"): p.get("value") for p in suite.findall("./properties/property")}
    assert properties["fail_on"] == "HIGH" and properties["tool_version"] == result.tool_version


def test_failing_finding_is_a_failure_with_everything_needed_to_fix_it() -> None:
    root = _junit(DATABASES)
    case = next(c for c in _cases(root) if (c.get("name") or "").startswith("CS-AWS-020 "))
    assert case.get("classname") == "main.tf" and case.get("file") == "main.tf"
    assert case.get("line") and "aws_db_instance." in (case.get("name") or "")
    failure = case.find("failure")
    assert failure is not None and failure.get("type") == "HIGH"
    assert "publicly accessible" in (failure.get("message") or "")
    body = failure.text or ""
    for expected in ("Rule: CS-AWS-020", "Severity: HIGH", "Location: main.tf:", "Why it matters:", "How to fix:"):
        assert expected in body, expected
    assert "publicly_accessible  = false" in body, "the fix snippet is part of the failure text"


def test_finding_below_the_threshold_is_reported_but_passes() -> None:
    root = _junit(DATABASES)
    below = [c for c in _cases(root) if (c.get("name") or "").startswith("CS-AWS-021 ")]
    assert below and all(_kind(c) == "passed" for c in below)
    assert "below the fail-on threshold" in (below[0].findtext("system-out") or "")
    strict = _junit(DATABASES, Config(fail_on=Severity.MEDIUM))
    again = [c for c in _cases(strict) if (c.get("name") or "").startswith("CS-AWS-021 ")]
    assert again and all(_kind(c) == "failure" for c in again)
    relaxed = _junit(DATABASES, Config(fail_on=None))
    assert relaxed.get("failures") == "0"


def test_needs_review_is_skipped_unless_unknown_fails(tmp_path: Path) -> None:
    (tmp_path / "main.tf").write_text(UNKNOWN_SSH, encoding="utf-8")
    root = _junit(tmp_path)
    case = next(c for c in _cases(root) if (c.get("name") or "").startswith("CS-AWS-010 "))
    skipped = case.find("skipped")
    assert skipped is not None and (skipped.get("message") or "").startswith("needs review: ")
    assert int(root.get("skipped", "0")) >= 1
    failing = _junit(tmp_path, Config(unknown_fails=True))
    case = next(c for c in _cases(failing) if (c.get("name") or "").startswith("CS-AWS-010 "))
    assert _kind(case) == "failure"


def test_suppressed_and_baselined_findings_are_skipped(tmp_path: Path) -> None:
    baseline = tmp_path / "known.json"
    write_baseline(baseline, scan(DATABASES, Config(), strict=True))
    ignore = IgnoreEntry(rule="CS-AWS-020", reason="reviewed <by> security & ops")
    root = _junit(DATABASES, Config(baseline=str(baseline), ignore=[ignore]))
    kinds = {_kind(c) for c in _cases(root)[1:]}
    assert kinds == {"skipped"} and root.get("failures") == "0"
    messages = [c.find("skipped").get("message") or "" for c in _cases(root)[1:]]  # type: ignore[union-attr]
    assert any(m == "suppressed: reviewed <by> security & ops" for m in messages)
    assert any(m.startswith("in the baseline: ") for m in messages)


def test_clean_scan_still_has_one_passing_case(tmp_path: Path) -> None:
    (tmp_path / "main.tf").write_text('variable "name" {\n  default = "x"\n}\n', encoding="utf-8")
    root = _junit(tmp_path)
    assert root.get("tests") == "1" and root.get("failures") == "0"
    assert [_kind(c) for c in _cases(root)] == ["passed"]


def test_markup_and_characters_that_xml_forbids_do_not_break_the_document(tmp_path: Path) -> None:
    # YAML refuses these characters raw, so they arrive through double-quoted escapes.
    backslash = chr(0x5C)
    noncharacter = backslash + "u" + "FFFE"
    escape = backslash + "e"
    quote = backslash + '"'
    name = f"x]]><script>alert({quote}1{quote})</script>&amp;{noncharacter}{escape}[31m"
    manifest = (
        "apiVersion: v1\nkind: Pod\nmetadata:\n"
        f'  name: "{name}"\n  namespace: tools\n'
        "spec:\n  containers:\n    - name: app\n      image: registry.example.com/app:1.0.0\n"
        "      securityContext:\n        privileged: true\n"
    )
    (tmp_path / "pod.yaml").write_text(manifest, encoding="utf-8")
    config = Config(fail_on=Severity.LOW)
    text = junit.render(build_report(scan(tmp_path, config, strict=True), config))
    assert "<script>" not in text and chr(0x1B) not in text and chr(0xFFFE) not in text
    root = ET.fromstring(text)  # noqa: S314 - our own output
    names = [c.get("name") or "" for c in _cases(root)]
    assert any('x]]><script>alert("1")</script>&amp;[31m' in n for n in names), "the text survives as text"
