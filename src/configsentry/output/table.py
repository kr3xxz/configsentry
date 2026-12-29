"""Terminal report: findings grouped by severity, the riskiest resources, notices and a summary.

The output is plain ASCII (other characters are shown as escapes), so it prints on any Windows
console, and every value from the scanned files is printed as text: Rich markup inside a resource
name is not interpreted, and control characters were already removed by the report model.
"""

from __future__ import annotations

import io
from typing import Any

from rich import box
from rich.console import Console
from rich.table import Table
from rich.text import Text

__all__ = ["DEFAULT_WIDTH", "render", "write"]

DEFAULT_WIDTH = 120
MAX_NOTICES = 25
TOP_RESOURCES = 5
_SEVERITIES = ("CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO")
_STYLE = {"CRITICAL": "bold red", "HIGH": "red", "MEDIUM": "yellow", "LOW": "cyan", "INFO": "dim"}
_NOTICE_LABEL = {
    "parse_error": "parse error",
    "not_scanned": "not scanned",
    "skipped": "skipped",
    "warning": "warning",
}


def _ascii(value: Any) -> str:
    return str(value).encode("ascii", "backslashreplace").decode("ascii")


def _text(value: Any, style: str = "") -> Text:
    """Literal text: nothing in it is treated as markup."""
    return Text(_ascii(value), style=style)


def _count(number: int, noun: str) -> str:
    return f"{number} {noun}" if number == 1 else f"{number} {noun}s"


def _findings_table(findings: list[dict[str, Any]], *, with_severity: bool = False) -> Table:
    grid = Table(box=box.ASCII, header_style="bold", show_lines=True)
    if with_severity:
        grid.add_column("Severity", no_wrap=True)
    grid.add_column("Rule", no_wrap=True)
    grid.add_column("Resource", overflow="fold")
    grid.add_column("Location", overflow="fold")
    grid.add_column("Finding", overflow="fold")
    for finding in findings:
        detail = _text(finding["message"])
        if finding["remediation"]:
            detail.append("\n")
            detail.append(_ascii(f"Fix: {' '.join(finding['remediation'].split())}"), style="dim")
        row = [
            _text(finding["rule_id"]),
            _text(finding["resource"]),
            _text(f"{finding['file']}:{finding['line']}"),
            detail,
        ]
        if with_severity:
            row.insert(0, _text(finding["severity"], _STYLE[finding["severity"]]))
        grid.add_row(*row)
    return grid


def _resources_table(resources: list[dict[str, Any]]) -> Table:
    grid = Table(box=box.ASCII, header_style="bold")
    grid.add_column("Score", justify="right", no_wrap=True)
    grid.add_column("Exposure", no_wrap=True)
    grid.add_column("Resource", overflow="fold")
    grid.add_column("Why", overflow="fold")
    for resource in resources:
        reasons = [resource["exposure_path"]] if resource["exposure_path"] else []
        if resource["sensitive"]:
            reasons.append(f"sensitive: {resource['sensitivity_reason']}")
        grid.add_row(
            _text(f"{resource['score']:.1f}"),
            _text(resource["exposure"], "red" if resource["exposure"] == "internet" else ""),
            _text(resource["resource"]),
            _text("; ".join(reasons)),
        )
    return grid


def _result_line(gate: dict[str, Any]) -> Text:
    if gate["fail_on"] == "none":
        return _text("Result: PASS - the gate is off (fail_on: none)", "bold green")
    if gate["failed"]:
        note = " (needs-review findings count)" if gate["unknown_fails"] else ""
        return _text(
            f"Result: FAIL - {_count(gate['failing_findings'], 'finding')} at or above {gate['fail_on']}{note}",
            "bold red",
        )
    return _text(f"Result: PASS - no findings at or above {gate['fail_on']}", "bold green")


def write(report: dict[str, Any], console: Console) -> None:
    """Print the report to a Rich console."""
    scan = report["scan"]
    summary = report["summary"]
    console.print(_text(f"ConfigSentry {report['tool']['version']} - {scan['root']}", "bold"))
    console.print(
        _text(
            f"{_count(scan['files'], 'file')}, {_count(scan['resources'], 'resource')}, "
            f"{_count(scan['rules'], 'rule')}, {scan['duration_s']} s"
            + (f", Terraform plan {scan['plan']}" if scan.get("plan") else "")
        )
    )
    console.print()

    open_findings = [finding for finding in report["findings"] if finding["state"] == "open"]
    if not open_findings:
        console.print(_text("No open findings."))
        console.print()
    for severity in _SEVERITIES:
        group = [finding for finding in open_findings if finding["severity"] == severity]
        if group:
            console.print(_text(f"{severity} ({len(group)})", _STYLE[severity]))
            console.print(_findings_table(group))
            console.print()

    review = [finding for finding in report["findings"] if finding["state"] == "needs_review"]
    if review:
        console.print(_text(f"Needs review ({len(review)})", "bold"))
        console.print(_findings_table(review, with_severity=True))
        console.print()

    risky = [resource for resource in report["resources"] if resource["score"] > 0][:TOP_RESOURCES]
    if risky:
        console.print(_text("Highest-risk resources", "bold"))
        console.print(_resources_table(risky))
        console.print()

    notices = report["notices"]
    if notices:
        console.print(_text(f"Notices ({len(notices)})", "bold"))
        for notice in notices[:MAX_NOTICES]:
            place = f"{notice['file']}:{notice['line']}" if notice["line"] else notice["file"]
            label = _NOTICE_LABEL.get(notice["kind"], notice["kind"])
            # A notice about the settings belongs to no file.
            console.print(
                _text(f"  {label}: {place}  {notice['message']}" if place else f"  {label}: {notice['message']}")
            )
        if len(notices) > MAX_NOTICES:
            console.print(_text(f"  ... and {len(notices) - MAX_NOTICES} more (see the JSON or HTML report)"))
        console.print()

    counts = ", ".join(f"{summary['by_severity'][severity]} {severity.lower()}" for severity in _SEVERITIES)
    console.print(
        _text(
            f"Summary: {summary['open']} open ({counts}) | needs review: {summary['needs_review']} | "
            f"suppressed: {summary['suppressed']} | in baseline: {summary['baselined']}"
        )
    )
    console.print(_result_line(report["gate"]))


def render(report: dict[str, Any], *, color: bool = False, width: int = DEFAULT_WIDTH) -> str:
    """The terminal report as a string, with ANSI colours only when `color` is set."""
    buffer = io.StringIO()
    console = Console(
        file=buffer,
        width=width,
        force_terminal=color,
        color_system="standard" if color else None,
        no_color=not color,
        highlight=False,
        markup=False,
        emoji=False,
        legacy_windows=False,
        safe_box=True,
    )
    write(report, console)
    return buffer.getvalue()
