"""Write docs/RULES_CATALOG.md from the rule metadata.

Usage (from the project root):  .venv\\Scripts\\python.exe scripts\\gen_rules_catalog.py
"""

from __future__ import annotations

from pathlib import Path

from configsentry.engine import load_builtin_rules
from configsentry.rules.catalog import render_catalog

TARGET = Path(__file__).resolve().parents[1] / "docs" / "RULES_CATALOG.md"


def main() -> None:
    rules = load_builtin_rules()
    TARGET.write_bytes(render_catalog(rules).encode("utf-8"))
    print(f"wrote {TARGET} ({len(rules)} rules)")


if __name__ == "__main__":
    main()
