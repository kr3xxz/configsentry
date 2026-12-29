"""docs/RULES_CATALOG.md is generated from rule metadata and must never drift from it."""

from __future__ import annotations

import re
from pathlib import Path

from configsentry.engine import load_builtin_rules
from configsentry.models import SEVERITIES
from configsentry.rules.catalog import CATEGORY_ORDER, render_catalog

ROOT = Path(__file__).resolve().parents[1]
CATALOG = ROOT / "docs" / "RULES_CATALOG.md"


def test_catalog_file_is_up_to_date() -> None:
    expected = render_catalog(load_builtin_rules())
    actual = CATALOG.read_text(encoding="utf-8")
    assert actual == expected, "run: .venv\\Scripts\\python.exe scripts\\gen_rules_catalog.py"


def test_catalog_lists_every_rule_exactly_once() -> None:
    text = render_catalog(load_builtin_rules())
    headed = re.findall(r"^### (CS-[A-Z0-9]+-\d{3}) ", text, flags=re.MULTILINE)
    assert sorted(headed) == sorted(rule.id for rule in load_builtin_rules())
    assert len(headed) == len(set(headed))


def test_catalog_is_grouped_by_category_then_severity() -> None:
    text = render_catalog(load_builtin_rules())
    categories = re.findall(r"^## (.+)$", text, flags=re.MULTILINE)
    listed = [c for c in categories if c in CATEGORY_ORDER]
    assert listed == [c for c in CATEGORY_ORDER if c in listed]
    by_id = {rule.id: rule for rule in load_builtin_rules()}
    rank = {severity: index for index, severity in enumerate(SEVERITIES)}
    for section in re.split(r"^## ", text, flags=re.MULTILINE)[1:]:
        ids = re.findall(r"^### (CS-[A-Z0-9]+-\d{3}) ", section, flags=re.MULTILINE)
        order = [(rank[by_id[rule_id].severity], rule_id) for rule_id in ids]
        assert order == sorted(order)


def test_catalog_shows_fix_snippet_and_references() -> None:
    text = render_catalog(load_builtin_rules())
    rule = next(r for r in load_builtin_rules() if r.id == "CS-AWS-010")
    section = text.split("### CS-AWS-010 ", 1)[1].split("\n### ", 1)[0]
    assert rule.title in section
    assert "cidr_blocks" in section and "```hcl" in section
    for reference in rule.references:
        assert reference in section
    assert rule.rationale in section and rule.remediation in section


def test_catalog_is_deterministic() -> None:
    assert render_catalog(load_builtin_rules()) == render_catalog(list(reversed(load_builtin_rules())))
