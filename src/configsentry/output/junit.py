"""JUnit XML report for CI dashboards.

One test case per finding, plus one for the scan itself so that a clean scan is not an empty
report. The verdicts follow the gate, so the report and the exit code always agree:

- `failure`  a finding that fails the scan (at or above `fail_on`);
- `skipped`  a suppressed finding, a finding in the baseline, or one that needs review;
- passed     an open finding below the threshold (its text is in `system-out`).
"""

from __future__ import annotations

import re
from typing import Any

__all__ = ["render"]

# Characters XML 1.0 allows. Everything else is dropped. Written as numbers so that this file
# contains no unusual characters itself.
_XML_RANGES = ((0x09, 0x0A), (0x0D, 0x0D), (0x20, 0xD7FF), (0xE000, 0xFFFD), (0x10000, 0x10FFFF))
_NOT_XML = re.compile("[^" + "".join(f"\\U{low:08x}-\\U{high:08x}" for low, high in _XML_RANGES) + "]")


def _text(value: Any) -> str:
    """Escaped element content."""
    return _NOT_XML.sub("", str(value)).replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")


def _attr(value: Any) -> str:
    """Escaped attribute value, including the quotes around it."""
    escaped = _text(value).replace('"', "&quot;").replace("\n", "&#10;").replace("\r", "&#13;").replace("\t", "&#9;")
    return f'"{escaped}"'


def _count(number: int, noun: str) -> str:
    return f"{number} {noun}" if number == 1 else f"{number} {noun}s"


def _details(finding: dict[str, Any]) -> str:
    lines = [
        f"Rule: {finding['rule_id']} - {finding['title']}",
        f"Severity: {finding['severity']}",
        f"Category: {finding['category']}",
        f"Resource: {finding['resource']} ({finding['resource_type']})",
        f"Location: {finding['file']}:{finding['line']}",
        f"Message: {finding['message']}",
    ]
    if finding["evidence"]:
        lines.append(f"Evidence: {finding['evidence']}")
    lines.extend(f"Part: {part}" for part in finding["parts"])
    lines.extend(f"Note: {note}" for note in finding["notes"])
    if finding["why"]:
        lines.append(f"Why it matters: {finding['why']}")
    if finding["remediation"]:
        lines.append(f"How to fix: {finding['remediation']}")
    if finding["fix_snippet"]:
        lines.append("Example:")
        lines.extend(f"    {line}" for line in finding["fix_snippet"].split("\n"))
    if finding["references"]:
        lines.append("References:")
        lines.extend(f"    - {reference}" for reference in finding["references"])
    lines.append(f"Fingerprint: {finding['fingerprint']}")
    return "\n".join(lines)


def _case(finding: dict[str, Any], fail_on: str) -> tuple[str, str]:
    """XML of one test case and its verdict (`failure`, `skipped` or `passed`)."""
    name = f"{finding['rule_id']} {finding['resource']}: {finding['title']} (line {finding['line']})"
    opening = (
        f"    <testcase classname={_attr(finding['file'])} name={_attr(name)} "
        f'file={_attr(finding["file"])} line="{finding["line"]}" time="0">'
    )
    if finding["fails_gate"]:
        verdict = "failure"
        inner = (
            f"      <failure type={_attr(finding['severity'])} message={_attr(finding['message'])}>"
            f"{_text(_details(finding))}</failure>"
        )
    elif finding["state"] == "suppressed":
        verdict = "skipped"
        inner = f"      <skipped message={_attr('suppressed: ' + (finding['suppression_reason'] or ''))}/>"
    elif finding["state"] == "baselined":
        verdict = "skipped"
        inner = f"      <skipped message={_attr('in the baseline: ' + finding['message'])}/>"
    elif finding["state"] == "needs_review":
        verdict = "skipped"
        inner = f"      <skipped message={_attr('needs review: ' + finding['message'])}/>"
    else:
        verdict = "passed"
        reason = "the gate is off" if fail_on == "none" else f"below the fail-on threshold ({fail_on})"
        note = "{} finding, {}: {}".format(finding["severity"], reason, finding["message"])
        inner = f"      <system-out>{_text(note)}</system-out>"
    return f"{opening}\n{inner}\n    </testcase>", verdict


def render(report: dict[str, Any]) -> str:
    """The report as a JUnit XML document (ASCII, other characters as numeric references)."""
    scan = report["scan"]
    gate = report["gate"]
    summary_name = (
        f"scan completed: {_count(scan['files'], 'file')}, {_count(scan['resources'], 'resource')}, "
        f"{_count(scan['rules'], 'rule')}"
    )
    cases = [f'    <testcase classname="configsentry.scan" name={_attr(summary_name)} time="{scan["duration_s"]}"/>']
    verdicts = {"failure": 0, "skipped": 0, "passed": 1}
    for finding in report["findings"]:
        xml, verdict = _case(finding, gate["fail_on"])
        cases.append(xml)
        verdicts[verdict] += 1
    counts = (
        f'tests="{len(cases)}" failures="{verdicts["failure"]}" errors="0" skipped="{verdicts["skipped"]}" '
        f'time="{scan["duration_s"]}"'
    )
    properties = {
        "tool_version": report["tool"]["version"],
        "scan_root": scan["root"],
        "fail_on": gate["fail_on"],
        "unknown_fails": str(gate["unknown_fails"]).lower(),
        **({"terraform_plan": scan["plan"]} if scan.get("plan") else {}),
    }
    lines = [
        '<?xml version="1.0" encoding="UTF-8"?>',
        f'<testsuites name="configsentry" {counts}>',
        f'  <testsuite name="configsentry" {counts} timestamp={_attr(scan["started_at"])}>',
        "    <properties>",
        *(f"      <property name={_attr(name)} value={_attr(value)}/>" for name, value in properties.items()),
        "    </properties>",
        *cases,
        "  </testsuite>",
        "</testsuites>",
    ]
    return ("\n".join(lines) + "\n").encode("ascii", "xmlcharrefreplace").decode("ascii")
