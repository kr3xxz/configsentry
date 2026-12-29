"""The report model: one plain-data view of a scan that every output format is written from.

Everything that comes out of the scanned files passes through here exactly once: control
characters are removed, known secret values are masked, and the gate decision (which findings make
the scan fail) is taken. The writers only arrange and escape this data for their format.
"""

from __future__ import annotations

import json
from collections import Counter
from collections.abc import Iterable
from functools import cache
from importlib import resources
from typing import Any

from configsentry.config import Config
from configsentry.models import SEVERITIES, Finding, Rule, ScanResult
from configsentry.redact import Redactor, SourceMasker
from configsentry.rules.secret_search import mask_text
from configsentry.sanitize import clean, clean_line

__all__ = ["SCHEMA_VERSION", "TOOL_NAME", "build_report", "gate", "load_schema", "redact", "state_of"]

SCHEMA_VERSION = "1.0"
TOOL_NAME = "configsentry"
EXCERPT_CONTEXT = 2
MAX_EXCERPT_LINES = 12
MAX_EXCERPT_WIDTH = 240


def gate(result: ScanResult, config: Config) -> list[Finding]:
    """The findings that make the scan fail: open, at or above `fail_on`.

    A "needs review" finding counts only when `unknown_fails` is set. Suppressed and baselined
    findings never count, and `fail_on: none` switches the gate off.
    """
    if config.fail_on is None:
        return []
    threshold = config.fail_on.rank
    return [
        finding
        for finding in result.findings
        if not finding.suppressed
        and not finding.baselined
        and finding.severity.rank >= threshold
        and (finding.status == "fail" or config.unknown_fails)
    ]


def state_of(finding: Finding) -> str:
    """`suppressed`, `baselined`, `needs_review` or `open` (in that order of precedence)."""
    if finding.suppressed:
        return "suppressed"
    if finding.baselined:
        return "baselined"
    return "needs_review" if finding.status == "unknown" else "open"


def redact(text: str, secrets: Iterable[str]) -> str:
    """`text` with every occurrence of a known secret value replaced by its masked form."""
    return Redactor(secrets)(text)


class _Sources:
    """Line access to the scanned files for code excerpts."""

    def __init__(self, texts: dict[str, str], masker: SourceMasker) -> None:
        self._texts = texts
        self._masker = masker
        self._lines: dict[str, list[str]] = {}

    def excerpt(self, file: str, start: int, end: int) -> list[dict[str, Any]]:
        if file not in self._texts:
            return []
        if file not in self._lines:
            lines = self._texts[file].split("\n")
            if lines and lines[-1] == "":
                lines.pop()
            self._lines[file] = lines
        lines = self._lines[file]
        first = max(1, start - EXCERPT_CONTEXT)
        last = min(len(lines), max(end, start) + EXCERPT_CONTEXT, first + MAX_EXCERPT_LINES - 1)
        rows: list[dict[str, Any]] = []
        for number in range(first, last + 1):
            text = clean(self._masker.line(file, lines, number)).rstrip()
            if len(text) > MAX_EXCERPT_WIDTH:
                text = text[: MAX_EXCERPT_WIDTH - 3] + "..."
            rows.append({"line": number, "text": text, "hit": start <= number <= max(end, start)})
        return rows


def _block(text: str) -> str:
    """Multi-line text from a rule: control characters removed, outer blank space trimmed."""
    return clean(text).strip()


def _finding_entry(
    finding: Finding, rule: Rule | None, fails: bool, redactor: Redactor, sources: _Sources | None
) -> dict[str, Any]:
    def shown(text: str, limit: int) -> str:  # masked first: half a secret would not be recognised
        return clean_line(redactor(text), limit)

    start = max(1, finding.location.start_line)
    end = max(start, finding.location.end_line)
    entry: dict[str, Any] = {
        "rule_id": clean_line(finding.rule_id),
        "title": clean_line(finding.title),
        "severity": finding.severity.value,
        "category": clean_line(finding.category),
        "status": finding.status,
        "state": state_of(finding),
        "fails_gate": fails,
        "resource": shown(finding.resource, 300),
        "resource_id": shown(finding.resource_id, 500),
        "resource_type": clean_line(finding.resource_type, 200),
        "source": finding.source,
        "file": clean_line(finding.location.file, 500),
        "line": start,
        "end_line": end,
        "path": shown(finding.path, 500),
        "message": shown(finding.message, 600),
        "evidence": shown(finding.evidence, 900),
        "why": _block(rule.rationale) if rule is not None else "",
        "remediation": _block(finding.remediation),
        "fix_snippet": clean(finding.fix_snippet).strip("\n"),
        "references": [clean_line(reference, 500) for reference in finding.references],
        "fingerprint": finding.fingerprint,
        "suppression_reason": shown(finding.suppression_reason, 300)
        if finding.suppression_reason is not None
        else None,
        "suppressed_by": finding.suppressed_by,
        "notes": [shown(note, 500) for note in finding.notes],
        "parts": [shown(part, 500) for part in finding.parts],
    }
    if sources is not None:
        entry["excerpt"] = sources.excerpt(finding.location.file, start, end)
    return entry


def _rule_entry(rule: Rule, count: int) -> dict[str, Any]:
    return {
        "id": rule.id,
        "title": clean_line(rule.title),
        "severity": rule.severity.value,
        "category": clean_line(rule.category),
        "source": rule.source,
        "description": _block(rule.description),
        "why": _block(rule.rationale),
        "remediation": _block(rule.remediation),
        "fix_snippet": clean(rule.fix_snippet).strip("\n"),
        "references": [clean_line(reference, 500) for reference in rule.references],
        "findings": count,
    }


def build_report(result: ScanResult, config: Config | None = None, *, excerpts: bool = False) -> dict[str, Any]:
    """Sanitised plain data for the writers. `excerpts` adds the source lines around each finding."""
    config = config or Config()
    redactor = Redactor(result.secrets)
    masker = SourceMasker(redactor, result.secret_lines, result.hidden_lines)
    sources = _Sources(result.sources, masker) if excerpts else None
    rules = {rule.id: rule for rule in result.rules}
    failing = {id(finding) for finding in gate(result, config)}

    findings = [
        _finding_entry(finding, rules.get(finding.rule_id), id(finding) in failing, redactor, sources)
        for finding in result.findings
    ]
    open_findings = [finding for finding in result.findings if finding.active]
    by_severity = Counter(finding.severity for finding in open_findings)
    by_category = Counter(clean_line(finding.category) for finding in open_findings)
    fired = Counter(finding.rule_id for finding in result.findings)
    stats = result.stats

    return {
        "schema_version": SCHEMA_VERSION,
        "tool": {"name": TOOL_NAME, "version": result.tool_version},
        "scan": {
            "root": clean_line(result.root, 500),
            "started_at": result.started_at,
            "duration_s": result.duration_s,
            "files": int(stats.get("files", 0)),
            "terraform_files": int(stats.get("terraform_files", 0)),
            "kubernetes_files": int(stats.get("kubernetes_files", 0)),
            "resources": int(stats.get("resources", len(result.resources))),
            "rules": int(stats.get("rules", len(result.rules))),
            "baseline": bool(stats.get("baseline", False)),
            **({"plan": clean_line(str(stats["plan"]), 300)} if stats.get("plan") else {}),
        },
        "gate": {
            "fail_on": config.fail_on.value if config.fail_on is not None else "none",
            "unknown_fails": config.unknown_fails,
            "failed": bool(failing),
            "failing_findings": len(failing),
        },
        "summary": {
            "open": len(open_findings),
            "by_severity": {severity.value: by_severity.get(severity, 0) for severity in SEVERITIES},
            "by_category": dict(sorted(by_category.items())),
            "needs_review": len(result.needs_review),
            "suppressed": len(result.suppressed_findings),
            "baselined": sum(1 for finding in result.findings if finding.baselined),
            "total": len(result.findings),
            "highest_risk": max((risk.score for risk in result.risks), default=0.0),
            "internet_exposed": sum(1 for risk in result.risks if risk.exposure == "internet"),
        },
        "findings": findings,
        "resources": [
            {
                "resource": clean_line(redactor(risk.resource), 300),
                "resource_id": clean_line(redactor(risk.resource_id), 500),
                "resource_type": clean_line(risk.resource_type, 200),
                "file": clean_line(risk.location.file, 500),
                "line": max(1, risk.location.start_line),
                "score": risk.score,
                "exposure": risk.exposure,
                "exposure_path": clean_line(redactor(risk.exposure_path), 600),
                "sensitive": risk.sensitive,
                "sensitivity_reason": clean_line(risk.sensitivity_reason, 300),
                "factors": [clean_line(factor, 300) for factor in risk.factors],
                "findings": risk.findings,
            }
            for risk in result.risks
        ],
        "rules": [_rule_entry(rules[rule_id], fired[rule_id]) for rule_id in sorted(fired) if rule_id in rules],
        "notices": [
            {
                "kind": notice.kind,
                "file": clean_line(notice.file, 500),
                "line": notice.line,
                "message": clean_line(mask_text(redactor(notice.message)), 600),
            }
            for notice in result.notices
        ],
    }


@cache
def _schema_text() -> str:
    return resources.files("configsentry.output").joinpath("schemas", "report.schema.json").read_text("utf-8")


def load_schema() -> dict[str, Any]:
    """The JSON Schema of the JSON report (`output/schemas/report.schema.json`)."""
    schema: dict[str, Any] = json.loads(_schema_text())
    return schema
