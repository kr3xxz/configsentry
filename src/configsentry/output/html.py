"""HTML report: one self-contained file with inline CSS, JavaScript and SVG.

Safety comes from three layers:

1. every value reaches the page through Jinja2 autoescaping (the report model already removed
   control characters and masked secrets);
2. the page's own Content-Security-Policy allows nothing but the one style sheet and the one script
   that ship with ConfigSentry (by hash), so injected markup could not run or load anything;
3. the script builds no HTML from data: it only toggles visibility and copies existing nodes.

Charts follow the dataviz method used for this project: ranked single-hue bars for the nominal
categories, a one-hue ordinal ramp for severity (validated for both themes, see docs), status
colours only for the gate verdict and for exposure, and a table twin for every chart (the twin of
the exposure map is the Resources tab).
"""

from __future__ import annotations

import base64
import datetime as _dt
import hashlib
import re
from collections import Counter
from functools import cache
from importlib import resources
from typing import Any

from jinja2 import Environment, PackageLoader, StrictUndefined
from markupsafe import Markup

__all__ = ["render"]

SEVERITIES = ("CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO")
_LEVEL = {"CRITICAL": 4, "HIGH": 3, "MEDIUM": 2, "LOW": 1, "INFO": 0}
_STATE_LABEL = {"open": "", "needs_review": "Needs review", "suppressed": "Suppressed", "baselined": "In baseline"}
_NOTICE_LABEL = {
    "parse_error": "Parse error",
    "not_scanned": "Not scanned",
    "skipped": "Skipped",
    "warning": "Warning",
}
# A reference becomes a link only when the whole text is a plain https URL.
_HTTPS = re.compile(r"https://[A-Za-z0-9.-]+(?::\d+)?(?:/[A-Za-z0-9._~!$&'()*+,;=:@%/?#-]*)?\Z")

# The category chart has no width of its own: its card decides. Only the bars are drawn, each as an
# SVG whose width is its share of the track in per cent, so a bar grows with the card while the
# names and the numbers, which are text of the page, keep their size.
BAR_HEIGHT = 14
MIN_BAR = 0.6  # per cent of the track: the smallest drawn bar
MIN_SEGMENT = 1.5  # per cent: the smallest drawn share in the severity bar

# The exposure map: one band per exposure, the risk score from left to right. Scores that are close
# share a cell, and the dots of a cell are stacked. Horizontal positions are per cent, so the map is
# as wide as its card; vertical ones are pixels, so a dot stays a circle. The number of cells and of
# dots is bounded, however many resources a scan has.
MAP_CELLS = 20
MAP_STACK = 6  # dots drawn in one cell; the rest is said as a number
MAP_ROWS = 3  # a band has room for this many dots even when it needs less
DOT_PITCH = 12
_EXPOSURES = (("internet", "Internet"), ("unknown", "Unknown"), ("internal", "Internal"))


@cache
def _asset(name: str) -> str:
    return resources.files("configsentry.output").joinpath("templates", name).read_text("utf-8")


@cache
def _environment() -> Environment:
    return Environment(
        loader=PackageLoader("configsentry.output", "templates"),
        autoescape=True,
        undefined=StrictUndefined,
        trim_blocks=True,
        lstrip_blocks=True,
    )


def _csp_hash(text: str) -> str:
    digest = hashlib.sha256(text.encode("utf-8")).digest()
    return "sha256-" + base64.b64encode(digest).decode("ascii")


def _count(number: int, noun: str) -> str:
    return f"{number} {noun}" if number == 1 else f"{number} {noun}s"


def _number(value: float) -> str:
    return f"{value:.4f}".rstrip("0").rstrip(".")


def _split(counts: dict[str, int]) -> str:
    parts = [f"{counts[severity]} {severity.lower()}" for severity in SEVERITIES if counts.get(severity)]
    return ", ".join(parts)


def _segments(by_severity: dict[str, int]) -> list[dict[str, Any]]:
    """Shares of the open findings per severity as x/width percentages that add up to 100."""
    present = [(severity, by_severity[severity]) for severity in SEVERITIES if by_severity.get(severity)]
    total = sum(count for _, count in present)
    if not total:
        return []
    shares = [max(MIN_SEGMENT, 100 * count / total) for _, count in present]
    scale = 100 / sum(shares)
    segments: list[dict[str, Any]] = []
    x = 0.0
    for (severity, count), share in zip(present, shares, strict=True):
        width = share * scale
        segments.append(
            {
                "severity": severity,
                "count": count,
                "x": f"{x:.4f}%",
                "width": f"{width:.4f}%",
                "title": f"{severity.capitalize()}: {count} ({100 * count / total:.0f}%)",
            }
        )
        x += width
    return segments


def _category_chart(open_findings: list[dict[str, Any]]) -> dict[str, Any] | None:
    counts = Counter(finding["category"] for finding in open_findings)
    if not counts:
        return None
    by_severity: dict[str, Counter[str]] = {}
    for finding in open_findings:
        by_severity.setdefault(finding["category"], Counter())[finding["severity"]] += 1
    ordered = sorted(counts.items(), key=lambda item: (-item[1], item[0]))
    top = ordered[0][1]
    rows = [
        {
            "category": category,
            "count": count,
            "width": f"{_number(max(MIN_BAR, 100 * count / top))}%",
            "split": _split(by_severity[category]),
            "by": ",".join(str(by_severity[category].get(severity, 0)) for severity in SEVERITIES),
            "by_severity": {severity: by_severity[category].get(severity, 0) for severity in SEVERITIES},
        }
        for category, count in ordered
    ]
    return {"rows": rows, "bar_height": BAR_HEIGHT}


def _exposure_map(resources: list[dict[str, Any]]) -> dict[str, Any] | None:
    """Every resource with a counted finding as a dot: how far the internet gets against the risk score."""
    risky = [resource for resource in resources if resource["findings"]]
    if not risky:
        return None
    size = 100 / MAP_CELLS
    cells: dict[tuple[str, int], list[dict[str, Any]]] = {}
    for resource in risky:
        place = min(int(resource["score"] / size), MAP_CELLS - 1)
        cells.setdefault((resource["exposure"], place), []).append(resource)
    bands: list[dict[str, Any]] = []
    for exposure, label in _EXPOSURES:
        places = sorted(place for name, place in cells if name == exposure)
        tallest = max((len(cells[exposure, place]) for place in places), default=0)
        height = DOT_PITCH * max(MAP_ROWS, min(tallest, MAP_STACK)) + 8 + (14 if tallest > MAP_STACK else 0)
        row: list[dict[str, Any]] = []
        for place in places:
            members = sorted(cells[exposure, place], key=lambda item: (-item["score"], item["resource"]))
            drawn = min(len(members), MAP_STACK)
            names = [f"{item['resource']} ({item['score']:.1f})" for item in members[:3]]
            if len(members) > len(names):
                names.append(f"and {len(members) - len(names)} more")
            row.append(
                {
                    "low": _number(place * size),
                    "high": _number((place + 1) * size),
                    "x": f"{_number(place * size)}%",
                    "middle": f"{_number((place + 0.5) * size)}%",
                    "width": f"{_number(size)}%",
                    "count": len(members),
                    "names": ", ".join(names),
                    "dots": [height - 8 - DOT_PITCH * index for index in range(drawn)],
                    "more": len(members) - drawn,
                    "top": height - 8 - DOT_PITCH * drawn + 2,
                    "step": place * 10 // MAP_CELLS,
                }
            )
        bands.append(
            {
                "exposure": exposure,
                "label": label,
                "height": height,
                "count": sum(cell["count"] for cell in row),
                "cells": row,
            }
        )
    return {"bands": bands, "count": len(risky), "first": next((b["exposure"] for b in bands if b["cells"]), "")}


def _scanned(timestamp: str) -> str:
    try:
        moment = _dt.datetime.fromisoformat(timestamp)
    except ValueError:
        return timestamp
    return moment.astimezone(_dt.UTC).strftime("%Y-%m-%d %H:%M UTC")


def _gate_text(gate: dict[str, Any]) -> tuple[str, str]:
    if gate["fail_on"] == "none":
        return "pass", "the gate is off (fail_on: none)"
    if gate["failed"]:
        note = " (needs-review findings count)" if gate["unknown_fails"] else ""
        return "fail", f"{_count(gate['failing_findings'], 'finding')} at or above {gate['fail_on']}{note}"
    return "pass", f"no findings at or above {gate['fail_on']}"


def _view(report: dict[str, Any]) -> dict[str, Any]:
    """Everything the template needs that is not already in the report model."""
    findings = report["findings"]
    summary = report["summary"]
    scan = report["scan"]
    open_findings = [finding for finding in findings if finding["state"] == "open"]
    result, verdict = _gate_text(report["gate"])
    by_resource: dict[str, list[dict[str, Any]]] = {}
    for finding in findings:
        by_resource.setdefault(finding["resource_id"], []).append(finding)
    return {
        "level": _LEVEL,
        "state_label": _STATE_LABEL,
        "notice_label": _NOTICE_LABEL,
        "scanned": _scanned(scan["started_at"]),
        "scope": ", ".join(
            [
                _count(scan["files"], "file"),
                _count(scan["resources"], "resource"),
                _count(scan["rules"], "rule"),
            ]
        ),
        "files_split": f"{scan['terraform_files']} Terraform, {scan['kubernetes_files']} Kubernetes",
        "gate_result": result,
        "gate_text": verdict,
        "tiles": [
            {"severity": severity, "label": severity.capitalize(), "count": summary["by_severity"][severity]}
            for severity in SEVERITIES
        ],
        "segments": _segments(summary["by_severity"]),
        "severity_summary": ", ".join(f"{summary['by_severity'][s]} {s.lower()}" for s in SEVERITIES),
        "chart": _category_chart(open_findings),
        "map": _exposure_map(report["resources"]),
        "categories": sorted({finding["category"] for finding in findings}),
        "files": sorted({finding["file"] for finding in findings}),
        "by_resource": by_resource,
        "numbers": {resource["resource_id"]: number for number, resource in enumerate(report["resources"], 1)},
        "paths": {
            resource["resource_id"]: [step for step in resource["exposure_path"].split(" <- ") if step]
            for resource in report["resources"]
        },
        "links": {reference for rule in report["rules"] for reference in rule["references"] if _HTTPS.match(reference)},
        "tab_counts": {
            "findings": summary["open"],
            "review": summary["needs_review"],
            "suppressed": summary["suppressed"],
            "resources": len(report["resources"]),
            "rules": len(report["rules"]),
            "notices": len(report["notices"]),
        },
        "finding_word": lambda number: _count(number, "finding"),
    }


def render(report: dict[str, Any]) -> str:
    """The report as one HTML document. Build the report model with `excerpts=True` for code excerpts."""
    style = _asset("report.css")
    script = _asset("report.js")
    page = (
        _environment()
        .get_template("report.html.j2")
        .render(
            report=report,
            view=_view(report),
            style=Markup(style),  # noqa: S704 - our own static stylesheet, no data in it
            script=Markup(script),  # noqa: S704 - our own static script, no data in it
            style_hash=_csp_hash(style),
            script_hash=_csp_hash(script),
        )
    )
    # ASCII with numeric character references: the file reads the same in any encoding.
    return _compact(page).encode("ascii", "xmlcharrefreplace").decode("ascii")


_VERBATIM = re.compile(r"<(pre|style|script)\b")


def _compact(page: str) -> str:
    """Drop template indentation and blank lines, but never inside <pre>, <style> or <script>.

    Values cannot open such an element (they are escaped), so the markers come from the template only.
    The style and script text must stay byte for byte as hashed for the Content-Security-Policy.
    """
    lines: list[str] = []
    inside: str | None = None
    for line in page.split("\n"):
        if inside is not None:
            lines.append(line)
            if f"</{inside}>" in line:
                inside = None
            continue
        opened = None
        for match in _VERBATIM.finditer(line):
            opened = match
        if opened is not None and f"</{opened.group(1)}>" not in line[opened.end() :]:
            lines.append(line.lstrip())
            inside = opened.group(1)
            continue
        stripped = line.strip()
        if stripped:
            lines.append(stripped)
    return "\n".join(lines) + "\n"
