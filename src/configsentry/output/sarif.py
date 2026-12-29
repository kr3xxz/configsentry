"""SARIF 2.1.0 report for code-scanning dashboards.

Mapping:

- every rule that produced a result is described in `tool.driver.rules` (title, description, help
  with the reason and the fix, default level, severity properties);
- a finding is a `result` with its file, line, resource (logical location) and a fingerprint that
  does not depend on line numbers;
- CRITICAL and HIGH map to `error`, MEDIUM to `warning`, LOW and INFO to `note`;
- a "needs review" finding has `kind: review` and `level: none`, because it is not a failure;
- a suppressed finding keeps its result and gets a `suppressions` entry with the reason;
- with a baseline, `baselineState` is `unchanged` for known findings and `new` for the others;
- notices (parse errors, skipped files, remote modules) are tool execution notifications.
"""

from __future__ import annotations

import json
import re
from typing import Any
from urllib.parse import quote

__all__ = ["SARIF_SCHEMA_URI", "SARIF_VERSION", "render"]

SARIF_VERSION = "2.1.0"
SARIF_SCHEMA_URI = "https://json.schemastore.org/sarif-2.1.0.json"
SOURCE_ROOT = "%SRCROOT%"
FINGERPRINT_KEY = "configsentry/v1"

_LEVEL = {"CRITICAL": "error", "HIGH": "error", "MEDIUM": "warning", "LOW": "note", "INFO": "note"}
# The 0-10 scale that code-scanning dashboards sort by (critical >= 9, high >= 7, medium >= 4).
_SECURITY_SEVERITY = {"CRITICAL": "9.5", "HIGH": "8.0", "MEDIUM": "5.5", "LOW": "3.0", "INFO": "1.0"}
_NOTICE_LEVEL = {"parse_error": "warning", "warning": "warning", "not_scanned": "note", "skipped": "note"}
_WORD = re.compile(r"[A-Za-z0-9]+")


def _pascal(title: str) -> str:
    """`RDS instance is publicly accessible` -> `RdsInstanceIsPubliclyAccessible`."""
    return "".join(word[:1].upper() + word[1:].lower() for word in _WORD.findall(title))


def _tag(text: str) -> str:
    return "-".join(word.lower() for word in _WORD.findall(text))


def _fence(code: str) -> str:
    """A Markdown fence that the code itself cannot close."""
    longest = max((len(run) for run in re.findall(r"`+", code)), default=0)
    return "`" * max(3, longest + 1)


def _help(rule: dict[str, Any]) -> dict[str, str]:
    text = [f"Why it matters: {rule['why']}", f"How to fix: {rule['remediation']}"]
    markdown = [f"**Why it matters**\n\n{rule['why']}", f"**How to fix**\n\n{rule['remediation']}"]
    if rule["fix_snippet"]:
        fence = _fence(rule["fix_snippet"])
        text.append(f"Example:\n{rule['fix_snippet']}")
        markdown.append(f"{fence}\n{rule['fix_snippet']}\n{fence}")
    if rule["references"]:
        listed = "\n".join(f"- {reference}" for reference in rule["references"])
        text.append(f"References:\n{listed}")
        markdown.append(f"**References**\n\n{listed}")
    return {"text": "\n\n".join(text), "markdown": "\n\n".join(markdown)}


def _rule(rule: dict[str, Any]) -> dict[str, Any]:
    tags = ["security", _tag(rule["category"]), rule["source"]]
    descriptor: dict[str, Any] = {
        "id": rule["id"],
        "name": _pascal(rule["title"]),
        "shortDescription": {"text": rule["title"]},
        "fullDescription": {"text": rule["description"] or rule["title"]},
        "help": _help(rule),
        "defaultConfiguration": {"level": _LEVEL[rule["severity"]]},
        "properties": {
            "category": rule["category"],
            "severity": rule["severity"],
            "security-severity": _SECURITY_SEVERITY[rule["severity"]],
            "tags": list(dict.fromkeys(tag for tag in tags if tag)),
        },
    }
    links = [reference for reference in rule["references"] if reference.startswith("https://")]
    if links:
        descriptor["helpUri"] = links[0]
    return descriptor


def _physical(file: str, line: int | None, end_line: int | None = None) -> dict[str, Any]:
    location: dict[str, Any] = {"artifactLocation": {"uri": quote(file, safe="/"), "uriBaseId": SOURCE_ROOT}}
    if line:
        region = {"startLine": line}
        if end_line and end_line > line:
            region["endLine"] = end_line
        location["region"] = region
    return location


def _result(finding: dict[str, Any], rule_index: dict[str, int], with_baseline: bool) -> dict[str, Any]:
    message = finding["message"]
    if finding["evidence"] and finding["evidence"] not in message:
        message = f"{message} Evidence: {finding['evidence']}"
    review = finding["status"] == "unknown"
    properties: dict[str, Any] = {
        "severity": finding["severity"],
        "category": finding["category"],
        "state": finding["state"],
        "failsGate": finding["fails_gate"],
        "resource": finding["resource"],
        "resourceType": finding["resource_type"],
    }
    for key, name in (("path", "attributePath"), ("evidence", "evidence"), ("notes", "notes"), ("parts", "parts")):
        if finding[key]:
            properties[name] = finding[key]
    entry: dict[str, Any] = {
        "ruleId": finding["rule_id"],
        "kind": "review" if review else "fail",
        "level": "none" if review else _LEVEL[finding["severity"]],
        "message": {"text": message},
        "locations": [
            {
                "physicalLocation": _physical(finding["file"], finding["line"], finding["end_line"]),
                "logicalLocations": [
                    {
                        "name": finding["resource"],
                        "fullyQualifiedName": finding["resource_id"],
                        "kind": "resource",
                    }
                ],
            }
        ],
        "partialFingerprints": {FINGERPRINT_KEY: finding["fingerprint"]},
        "properties": properties,
    }
    if finding["rule_id"] in rule_index:
        entry["ruleIndex"] = rule_index[finding["rule_id"]]
    if finding["state"] == "suppressed":
        entry["suppressions"] = [
            {
                "kind": "external" if finding["suppressed_by"] == "config" else "inSource",
                "status": "accepted",
                "justification": finding["suppression_reason"] or "",
            }
        ]
    elif with_baseline:
        entry["baselineState"] = "unchanged" if finding["state"] == "baselined" else "new"
    return entry


def _notification(notice: dict[str, Any]) -> dict[str, Any]:
    entry: dict[str, Any] = {
        "descriptor": {"id": notice["kind"]},
        "level": _NOTICE_LEVEL.get(notice["kind"], "note"),
        "message": {"text": notice["message"]},
    }
    if notice["file"]:
        entry["locations"] = [{"physicalLocation": _physical(notice["file"], notice["line"])}]
    return entry


def _utc(timestamp: str) -> str:
    """`2026-01-31T10:00:00+00:00` -> `2026-01-31T10:00:00Z` (the spelling SARIF asks for)."""
    return timestamp[: -len("+00:00")] + "Z" if timestamp.endswith("+00:00") else timestamp


def render(report: dict[str, Any]) -> str:
    """The report as a SARIF 2.1.0 log with one run."""
    rules = [_rule(rule) for rule in report["rules"]]
    rule_index = {rule["id"]: index for index, rule in enumerate(rules)}
    with_baseline = bool(report["scan"]["baseline"])
    invocation: dict[str, Any] = {
        "executionSuccessful": True,
        "toolExecutionNotifications": [_notification(notice) for notice in report["notices"]],
    }
    if report["scan"]["started_at"]:
        invocation["startTimeUtc"] = _utc(report["scan"]["started_at"])
    document = {
        "$schema": SARIF_SCHEMA_URI,
        "version": SARIF_VERSION,
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "ConfigSentry",
                        "version": report["tool"]["version"],
                        "semanticVersion": report["tool"]["version"],
                        "shortDescription": {
                            "text": "Offline misconfiguration scanner for Terraform (AWS) and Kubernetes manifests."
                        },
                        "rules": rules,
                    }
                },
                "invocations": [invocation],
                "results": [_result(finding, rule_index, with_baseline) for finding in report["findings"]],
                "properties": {"gate": report["gate"], "summary": report["summary"]},
            }
        ],
    }
    return json.dumps(document, indent=2, ensure_ascii=True) + "\n"
