"""JSON report: the report model as it is, with a schema version.

The document is described by `schemas/report.schema.json`. It is written as ASCII (other characters
are JSON escapes), so it survives any console or file encoding.
"""

from __future__ import annotations

import json
from typing import Any

__all__ = ["render"]


def render(report: dict[str, Any]) -> str:
    """The report as an indented JSON document that ends with a newline."""
    return json.dumps(report, indent=2, ensure_ascii=True) + "\n"
