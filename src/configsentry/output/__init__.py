"""Report writers: table, JSON, SARIF, JUnit and HTML, all written from one report model."""

from __future__ import annotations

from configsentry.config import Config
from configsentry.models import ScanResult
from configsentry.output.report import build_report

__all__ = ["FORMATS", "render"]

FORMATS = ("table", "json", "sarif", "junit", "html")


def render(fmt: str, result: ScanResult, config: Config | None = None) -> str:
    """The scan result in one of `FORMATS`, as text (the table without colours)."""
    report = build_report(result, config, excerpts=fmt == "html")
    if fmt == "table":
        from configsentry.output import table

        return table.render(report)
    if fmt == "json":
        from configsentry.output import json_out

        return json_out.render(report)
    if fmt == "sarif":
        from configsentry.output import sarif

        return sarif.render(report)
    if fmt == "junit":
        from configsentry.output import junit

        return junit.render(report)
    if fmt == "html":
        from configsentry.output import html

        return html.render(report)
    raise ValueError(f"unknown format {fmt!r} (use one of: {', '.join(FORMATS)})")
