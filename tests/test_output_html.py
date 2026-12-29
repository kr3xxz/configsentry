"""The self-contained HTML report."""

from __future__ import annotations

import base64
import hashlib
import re
from collections import Counter
from functools import cache
from pathlib import Path

from configsentry.config import Config
from configsentry.models import SEVERITIES, ScanResult
from configsentry.output import html
from configsentry.output.report import build_report, gate
from configsentry.scanner import scan
from configsentry.suppress import write_baseline
from helpers import FIXTURES
from htmldom import Node, parse

DATABASES = FIXTURES / "risk" / "aws_databases"
EXPOSED = FIXTURES / "risk" / "k8s_exposed"
FAKE_KEY = "AKIAFIXTUREHTMLRPT01"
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

module "remote" {
  source = "terraform-aws-modules/vpc/aws"
}
"""


@cache
def _result(path: Path) -> ScanResult:
    return scan(path, Config(), strict=True)


def _render(result: ScanResult, config: Config | None = None) -> str:
    config = config or Config()
    return html.render(build_report(result, config, excerpts=True))


@cache
def _page(path: Path) -> tuple[str, Node]:
    text = _render(_result(path))
    return text, parse(text)


def _csp_hash(text: str) -> str:
    return "sha256-" + base64.b64encode(hashlib.sha256(text.encode("utf-8")).digest()).decode("ascii")


# --------------------------------------------------------------------------- one safe file


def test_report_is_one_self_contained_file() -> None:
    text, dom = _page(DATABASES)
    assert text.startswith("<!DOCTYPE html>\n") and text.endswith("</html>\n") and text.isascii()
    assert dom.find("html").attrs["lang"] == "en"
    assert dom.find("meta", charset="utf-8")
    assert not dom.find_all("link") and not dom.find_all("iframe") and not dom.find_all("object")
    assert not dom.find_all("img"), "icons and charts are inline SVG"
    for node in dom.walk():
        assert "src" not in node.attrs, f"<{node.tag}> loads something"
        assert "style" not in node.attrs, f"<{node.tag}> has an inline style (blocked by the page's own policy)"
        assert not [name for name in node.attrs if name.startswith("on")], f"<{node.tag}> has an event handler"
    for link in dom.find_all("a"):
        href = link.attrs["href"]
        assert href.startswith("#") or href.startswith("https://"), href
        if not href.startswith("#"):
            assert link.attrs.get("rel") == "noopener noreferrer"
    style = dom.find("style").raw_text
    assert "@import" not in style and "url(" not in style


def test_content_security_policy_only_allows_the_reports_own_style_and_script() -> None:
    _, dom = _page(DATABASES)
    policy = dom.find("meta", http_equiv="Content-Security-Policy").attrs["content"]
    directives = dict(part.strip().split(" ", 1) for part in policy.split(";") if part.strip())
    assert directives["default-src"] == "'none'"
    assert directives["script-src"] == f"'{_csp_hash(dom.find('script').raw_text)}'"
    assert directives["style-src"] == f"'{_csp_hash(dom.find('style').raw_text)}'"
    assert directives["base-uri"] == "'none'" and directives["form-action"] == "'none'"
    assert "unsafe-inline" not in policy and "unsafe-eval" not in policy
    script = dom.find("script").raw_text
    for forbidden in (
        "innerHTML",
        "outerHTML",
        "insertAdjacentHTML",
        "document.write",
        "eval(",
        "fetch(",
        "XMLHttpRequest",
    ):
        assert forbidden not in script, forbidden


def test_document_is_well_formed_with_unique_ids() -> None:
    _, dom = _page(DATABASES)
    ids = [node.attrs["id"] for node in dom.walk() if "id" in node.attrs]
    assert len(ids) == len(set(ids)), [name for name, count in Counter(ids).items() if count > 1][:5]
    for node in dom.walk():
        for attribute in ("aria-controls", "for"):
            if attribute in node.attrs:
                assert node.attrs[attribute] in ids, f"{attribute}={node.attrs[attribute]} points nowhere"
        if node.tag in {"a", "use"} and node.attrs["href"].startswith("#"):
            assert node.attrs["href"][1:] in ids, node.attrs["href"]
    assert {node.attrs["href"] for node in dom.find_all("use")} <= {
        "#sev-critical",
        "#sev-high",
        "#sev-medium",
        "#sev-low",
        "#sev-info",
    }
    for symbol in dom.find_all("symbol"):
        level = ["sev-info", "sev-low", "sev-medium", "sev-high", "sev-critical"].index(symbol.attrs["id"])
        assert len(symbol.find_all("rect", "on")) == level and len(symbol.find_all("rect")) == 4


# --------------------------------------------------------------------------- header and summary


def test_header_shows_scan_time_path_and_tool_version() -> None:
    result = _result(DATABASES)
    _, dom = _page(DATABASES)
    assert dom.find("head").find("title").text == "ConfigSentry report"
    meta = dom.by_id("scan-meta").text
    assert result.root in meta
    assert f"ConfigSentry {result.tool_version}" in meta
    stamp = dom.by_id("scan-meta").find("time")
    assert stamp.attrs["datetime"] == result.started_at
    assert re.fullmatch(r"\d{4}-\d{2}-\d{2} \d{2}:\d{2} UTC", stamp.text)
    assert "1 file" in meta and f"{len(result.resources)} resources" in meta and f"{len(result.rules)} rules" in meta


def test_summary_cards_show_the_real_counts() -> None:
    result = _result(DATABASES)
    _, dom = _page(DATABASES)
    assert dom.by_id("count-open").text == str(len(result.active_findings))
    assert dom.by_id("count-needs-review").text == "0"
    assert dom.by_id("count-suppressed").text == "0" and dom.by_id("count-baselined").text == "0"
    assert dom.by_id("count-internet").text == str(sum(1 for r in result.risks if r.exposure == "internet"))
    assert dom.by_id("count-highest-risk").text == "83.1"
    tiles = dom.find_all("button", "sev-tile")
    assert [tile.attrs["data-severity"] for tile in tiles] == [s.value for s in SEVERITIES]
    for tile in tiles:
        expected = sum(1 for f in result.active_findings if f.severity.value == tile.attrs["data-severity"])
        assert tile.attrs["data-count"] == str(expected)
        assert tile.find("span", "value").text == str(expected)
        assert tile.find("span", "label").text == tile.attrs["data-severity"].capitalize()
        assert tile.find_all("svg", "sev-icon"), "severity is never shown by colour alone"
    banner = dom.by_id("gate")
    assert banner.attrs["data-result"] == "fail"
    assert f"{len(gate(result, Config()))} findings at or above HIGH" in banner.text and "FAIL" in banner.text


def test_severity_bar_and_category_chart_are_inline_svg_with_a_table_twin() -> None:
    result = _result(DATABASES)
    _, dom = _page(DATABASES)
    by_severity = Counter(f.severity.value for f in result.active_findings)
    segments = dom.by_id("severity-bar").find_all("rect", "seg")
    assert {s.attrs["data-severity"]: int(s.attrs["data-count"]) for s in segments} == dict(by_severity)
    widths = [float(s.attrs["width"].rstrip("%")) for s in segments]
    assert abs(sum(widths) - 100) < 0.01 and all(s.attrs["width"].endswith("%") for s in segments)
    assert "by severity" in dom.by_id("severity-bar").attrs["aria-label"]

    by_category = Counter(f.category for f in result.active_findings)
    chart = dom.by_id("category-chart")
    assert chart.attrs["role"] == "group" and "bars" in chart.classes
    rows = chart.find_all("div", "bar-row")
    ordered = sorted(by_category.items(), key=lambda item: (-item[1], item[0]))
    assert [(r.attrs["data-category"], int(r.attrs["data-count"])) for r in rows] == ordered
    top = ordered[0][1]
    for row in rows:
        (bar,) = row.find_all("svg")
        assert bar.find_all("rect", "bar"), "every bar is inline SVG"
        share = float(bar.attrs["width"].rstrip("%"))
        assert bar.attrs["width"].endswith("%") and abs(share - 100 * int(row.attrs["data-count"]) / top) < 0.01
        assert row.find("span", "name").text == row.attrs["data-category"]
        assert row.find("span", "value").text == row.attrs["data-count"]
        assert row.attrs["tabindex"] == "0" and row.attrs["data-count"] in row.attrs["aria-label"]
    assert re.search(r"\.bar-row \{[^}]*min-height: (?:2[4-9]|[3-9]\d)px", dom.find("style").raw_text), (
        "the hover target is bigger than the bar"
    )
    table = dom.by_id("category-table")
    listed = {r.find_all("th")[0].text: int(r.find_all("td")[0].text) for r in table.find("tbody").find_all("tr")}
    assert listed == dict(by_category)
    assert table.find_all("th", scope="col")[:2] and "Critical" in table.find("thead").text


# --------------------------------------------------------------------------- findings


def test_findings_table_lists_every_finding_with_filter_hooks() -> None:
    result = _result(DATABASES)
    _, dom = _page(DATABASES)
    rows = dom.find_all("tr", "finding")
    assert len(rows) == len(result.findings)
    for finding, row in zip(result.findings, rows, strict=True):
        assert row.attrs["data-severity"] == finding.severity.value
        assert row.attrs["data-category"] == finding.category
        assert row.attrs["data-state"] == "open" and row.attrs["data-file"] == finding.location.file
        assert row.attrs["data-rule"] == finding.rule_id
        text = row.text
        for expected in (finding.rule_id, finding.resource, finding.message):
            assert expected in text
        assert row.find("td", "loc").raw_text == f"{finding.location.file}:{finding.location.start_line}"
        assert row.find("td", "sev").find_all("svg", "sev-icon")
        button = row.find("button", "expand")
        assert button.attrs["aria-expanded"] == "false"
        assert dom.by_id(button.attrs["aria-controls"]).classes >= {"detail"}

    filters = dom.by_id("finding-filters")
    assert filters.find("input", id="q").attrs["type"] == "search"
    assert [box.attrs["value"] for box in filters.find_all("input", name="severity")] == [s.value for s in SEVERITIES]
    categories = [option.attrs["value"] for option in filters.find("select", id="f-category").find_all("option")]
    assert categories == ["", *sorted({f.category for f in result.findings})]
    statuses = [option.attrs["value"] for option in filters.find("select", id="f-status").find_all("option")]
    assert statuses == ["open", "needs_review", "suppressed", "baselined", "all"]
    files = [option.attrs["value"] for option in filters.find("select", id="f-file").find_all("option")]
    assert files == ["", "main.tf"]
    assert filters.find("button", id="reset") and dom.by_id("shown")


def test_tabs_and_their_counts() -> None:
    result = _result(DATABASES)
    _, dom = _page(DATABASES)
    tabs = dom.find("div", role="tablist").find_all("button", role="tab")
    assert [tab.attrs["data-tab"] for tab in tabs] == [
        "findings",
        "review",
        "suppressed",
        "resources",
        "rules",
        "notices",
    ]
    counts = {tab.attrs["data-tab"]: tab.find("span", "count").text for tab in tabs}
    assert counts == {
        "findings": str(len(result.active_findings)),
        "review": "0",
        "suppressed": "0",
        "resources": str(len(result.risks)),
        "rules": str(len({f.rule_id for f in result.findings})),
        "notices": "0",
    }
    for tab in tabs:
        assert dom.by_id(tab.attrs["aria-controls"]).attrs["role"] == "tabpanel"


def test_detail_panel_has_the_code_excerpt_and_points_to_the_rule() -> None:
    result = _result(DATABASES)
    _, dom = _page(DATABASES)
    index = next(i for i, f in enumerate(result.findings) if f.rule_id == "CS-AWS-020")
    finding = result.findings[index]
    row = dom.find_all("tr", "finding")[index]
    detail = dom.by_id(row.find("button", "expand").attrs["aria-controls"])
    lines = detail.find("pre", "excerpt").find_all("span", "ln")
    numbers = [int(line.attrs["data-n"]) for line in lines]
    assert numbers == list(range(finding.location.start_line - 2, finding.location.start_line + 3))
    (hit,) = [line for line in lines if "hit" in line.classes]
    assert hit.attrs["data-n"] == str(finding.location.start_line)
    assert hit.raw_text.startswith("  publicly_accessible ") and hit.raw_text.endswith("= true")
    assert finding.evidence in detail.text and finding.fingerprint in detail.text
    assert row.find("td", "loc").find_all("wbr") == [], "a file in the scan root has no folder to break after"
    slot = detail.find("div", "rule-slot")
    assert slot.attrs["data-rule"] == "CS-AWS-020"
    assert slot.find("a").attrs["href"] == "#rule-CS-AWS-020"
    combined = dom.find_all("tr", "finding", data_rule="CS-RISK-004")[0]
    parts = dom.by_id(combined.find("button", "expand").attrs["aria-controls"]).find("ul", "parts").find_all("li")
    assert len(parts) == 2 and parts[0].text.startswith("exposure: ")
    combined_detail = dom.by_id(combined.find("button", "expand").attrs["aria-controls"])
    assert not combined_detail.find_all("p", "evidence"), "the parts are the evidence of a combined finding"


def test_rule_cards_carry_reason_fix_snippet_and_references() -> None:
    result = _result(DATABASES)
    _, dom = _page(DATABASES)
    cards = dom.find_all("article", "rule-card")
    assert [card.attrs["data-rule"] for card in cards] == sorted({f.rule_id for f in result.findings})
    card = dom.by_id("rule-CS-AWS-020")
    text = card.text
    assert "RDS instance is publicly accessible" in text and "2 findings" in text
    for heading in ("What it checks", "Why it matters", "How to fix", "References"):
        assert heading in [h.text for h in card.find_all("h4")], heading
    snippet = card.find("pre", "snippet")
    assert (
        "publicly_accessible  = false" in snippet.raw_text
        and 'resource "aws_db_instance" "example" {' in snippet.raw_text
    )
    assert card.find("button", "copy")
    assert card.find("ul", "refs").find_all("li")
    assert card.find("div", "rule-body"), "the script copies this block into an opened finding"


# --------------------------------------------------------------------------- other tabs


def test_resources_tab_is_sorted_by_risk_and_shows_the_exposure_path() -> None:
    result = _result(DATABASES)
    _, dom = _page(DATABASES)
    rows = dom.by_id("panel-resources").find_all("tr", "resource")
    assert [row.attrs["data-score"] for row in rows] == [f"{r.score:.1f}" for r in result.risks]
    scores = [float(row.attrs["data-score"]) for row in rows]
    assert scores == sorted(scores, reverse=True) and scores[0] == 83.1
    top = rows[0]
    assert top.attrs["data-exposure"] == "internet" and "aws_db_instance.public_db" in top.text
    meter = top.find("svg", "meter")
    assert meter.find("rect", "fill").attrs["width"] == "83.1%" and "83.1" in meter.attrs["aria-label"]
    assert top.find("span", "num").text == "83.1"
    detail = dom.by_id(top.find("button", "expand").attrs["aria-controls"])
    path = detail.find("ol", "path").find_all("li")
    assert [step.text for step in path] == [
        "aws_db_instance.public_db (publicly_accessible = true)",
        "aws_security_group.db_open (0.0.0.0/0 on tcp 5432)",
    ]
    assert "internet exposure x1.5" in detail.find("ul", "factors").text
    listed = [item.find("code").text for item in detail.find("ul", "resource-findings").find_all("li")]
    assert listed == ["CS-RISK-004", "CS-AWS-020", "CS-AWS-021"]
    assert detail.find("button", "show-findings").attrs["data-resource"] == "aws_db_instance.public_db"


def test_needs_review_suppressed_baseline_and_notices(tmp_path: Path) -> None:
    project = tmp_path / "project"
    project.mkdir()
    (project / "main.tf").write_text(UNKNOWN_SSH, encoding="utf-8")
    bucket = 'resource "aws_s3_bucket" "site" {\n  bucket = "site"\n  acl    = "public-read"{comment}\n}\n'
    (project / "bucket.tf").write_text(bucket.replace("{comment}", ""), encoding="utf-8")
    baseline = tmp_path / "known.json"
    write_baseline(baseline, scan(project, Config(), strict=True))
    comment = ' # configsentry:ignore CS-AWS-001 reason="public <b>website</b>" expires=2099-01-01'
    (project / "bucket.tf").write_text(bucket.replace("{comment}", comment), encoding="utf-8")
    (project / "new.tf").write_text('resource "aws_s3_bucket" "extra" {\n  bucket = "extra"\n}\n', encoding="utf-8")
    config = Config(baseline=str(baseline))
    result = scan(project, config, strict=True)
    text = _render(result, config)
    dom = parse(text)

    states = Counter(row.attrs["data-state"] for row in dom.find_all("tr", "finding"))
    assert states["suppressed"] == 1 and states["baselined"] >= 2 and states["open"] >= 1
    assert "needs_review" not in states, "the unknown finding is in the baseline here"
    suppressed = dom.find("tr", "finding", data_state="suppressed")
    assert "Suppressed" in suppressed.find("span", "state").text
    assert "public <b>website</b>" in suppressed.text and "<b>website</b>" not in text
    assert (
        "ignore comment at line 3 until 2099-01-01"
        in dom.by_id(suppressed.find("button", "expand").attrs["aria-controls"]).text
    )
    tabs = {tab.attrs["data-tab"]: tab.find("span", "count").text for tab in dom.find_all("button", role="tab")}
    assert tabs["suppressed"] == "1" and tabs["notices"] == "1"
    assert dom.by_id("count-baselined").text == str(states["baselined"])
    assert "Yes" in dom.by_id("scan-meta").find("span", "baseline").text
    (notice,) = dom.by_id("panel-notices").find_all("tr", "notice")
    assert notice.attrs["data-kind"] == "not_scanned" and "main.tf:14" in notice.text and "remote module" in notice.text

    fresh = parse(_render(scan(project, Config(), strict=True)))
    review = fresh.find("tr", "finding", data_state="needs_review")
    assert review.attrs["data-rule"] == "CS-AWS-010" and "Needs review" in review.find("span", "state").text
    assert fresh.by_id("count-needs-review").text == "1"
    assert {tab.attrs["data-tab"]: tab.find("span", "count").text for tab in fresh.find_all("button", role="tab")}[
        "review"
    ] == "1"


def test_empty_scan_still_renders(tmp_path: Path) -> None:
    (tmp_path / "main.tf").write_text('variable "name" {\n  default = "x"\n}\n', encoding="utf-8")
    dom = parse(_render(scan(tmp_path, Config(), strict=True)))
    assert dom.by_id("count-open").text == "0"
    assert dom.by_id("gate").attrs["data-result"] == "pass"
    assert not dom.find_all("tr", "finding") and not dom.find_all(id="category-chart")
    assert "No findings" in dom.by_id("panel-findings").text
    assert all(tile.attrs["data-count"] == "0" for tile in dom.find_all("button", "sev-tile"))


# --------------------------------------------------------------------------- hostile input


def test_hostile_names_and_values_are_escaped(tmp_path: Path) -> None:
    backslash = chr(0x5C)
    quote = backslash + '"'
    # A YAML double-quoted scalar: the name contains a real double quote and a real escape character.
    name = f"x{quote}><script>alert(1)</script><img src=x onerror=alert(2)>{backslash}e[31m"
    manifest = (
        "apiVersion: v1\nkind: Pod\nmetadata:\n"
        f'  name: "{name}"\n  namespace: "</style></script><svg onload=alert(3)>"\n'
        '  labels:\n    note: "javascript:alert(4)"\n'
        "spec:\n  containers:\n    - name: \"app' onmouseover='alert(5)\"\n"
        '      image: "registry.example.com/app:1.0.0<!--"\n'
        "      securityContext:\n        privileged: true\n"
        "      env:\n        - name: AWS_ACCESS_KEY_ID\n"
        f"          value: {FAKE_KEY}\n"
    )
    (tmp_path / "pod &amp; it's=x.yaml").write_text(manifest, encoding="utf-8")
    result = scan(tmp_path, Config(), strict=True)
    assert result.findings and any("<script>" in f.resource for f in result.findings)
    text = _render(result)
    dom = parse(text)

    assert len(dom.find_all("script")) == 1 and len(dom.find_all("style")) == 1
    assert not dom.find_all("img") and not [n for n in dom.walk() if n.tag == "svg" and "onload" in n.attrs]
    assert "<script>alert(1)" not in text and "<img" not in text and "<svg onload" not in text
    assert "&lt;script&gt;alert(1)&lt;/script&gt;" in text and "&lt;img src=x onerror=alert(2)&gt;" in text
    assert chr(0x1B) not in text
    for node in dom.walk():
        assert not [attribute for attribute in node.attrs if attribute.startswith("on")]
        if node.tag == "a":
            assert not node.attrs["href"].lower().startswith("javascript:")
    row = dom.find_all("tr", "finding")[0]
    assert "<script>alert(1)</script>" in row.text, "the name is shown as text"
    assert row.attrs["data-file"] == "pod &amp; it's=x.yaml"
    assert FAKE_KEY not in text and "AKIA********" in text


def test_secrets_are_masked_in_excerpts(tmp_path: Path) -> None:
    (tmp_path / "main.tf").write_text(
        'resource "aws_db_instance" "db" {\n  identifier          = "db"\n'
        '  password            = "Sup3rS3cretPassw0rd!"\n  publicly_accessible = true\n}\n',
        encoding="utf-8",
    )
    text = _render(scan(tmp_path, Config(), strict=True))
    assert "Sup3rS3cretPassw0rd!" not in text
    assert "Sup3********" in text


# --------------------------------------------------------------------------- look and behaviour hooks


def test_theme_toggle_dark_mode_and_print_styles_exist() -> None:
    _, dom = _page(DATABASES)
    style = dom.find("style").raw_text
    assert dom.by_id("theme-toggle").tag == "button"
    assert '[data-theme="dark"]' in style and "prefers-color-scheme: dark" in style
    assert "@media print" in style
    script = dom.find("script").raw_text
    assert "data-theme" in script and "localStorage" in script


# --------------------------------------------------------------------------- design and motion (Phase 11)
#
# What the page looks like is checked in a browser. These tests hold the parts of the design that
# can be read from the file: the hooks the stylesheet and the script need, and the rules that
# motion must not break (it can be switched off, it ends, and it never decides what is shown).


def test_motion_can_be_switched_off_and_never_runs_for_ever() -> None:
    _, dom = _page(DATABASES)
    style = dom.find("style").raw_text
    assert style.count("@keyframes") >= 5, "the page builds up, bars grow, a finding opens"
    assert "infinite" not in style, "nothing in a report keeps moving"
    reduced = style.split("@media (prefers-reduced-motion: reduce)")
    assert len(reduced) == 2, "one place switches all motion off"
    for needed in (
        "animation-duration: 0.01ms !important",
        "animation-delay: 0s !important",
        "transition-duration: 0.01ms !important",
        "scroll-behavior: auto !important",
    ):
        assert needed in reduced[1][:700], needed
    printed = style.split("@media print")[1]
    assert "animation: none !important" in printed and "transition: none !important" in printed
    script = dom.find("script").raw_text
    assert "prefers-reduced-motion" in script, "the script asks before it scrolls smoothly or sweeps the theme"
    assert '[data-rows="many"]' in style and "data-rows" in script, "a long report skips what would touch every row"


def test_the_page_builds_up_only_for_a_person_who_is_looking() -> None:
    """An entrance starts from "not yet visible". A capture taken right after loading must not catch that.

    So the build-up needs a class that only the script sets, and the script sets it only when the
    page is visible and no program drives the browser. Every other animation is started by
    something a person does.
    """
    _, dom = _page(DATABASES)
    script = dom.find("script").raw_text
    assert "navigator.webdriver" in script and "doc.hidden" in script and '"js enter"' in script
    # Headless Edge 158 says neither "webdriver" nor "hidden" when it takes a screenshot. What gives
    # it away: no focus, a window without an outer size, and "Headless" in its name.
    assert "doc.hasFocus()" in script and "window.outerWidth > 0" in script and "/Headless/" in script
    style = re.sub(r"/\*.*?\*/", "", dom.find("style").raw_text, flags=re.DOTALL)
    by_a_person = (
        ".arrive",
        ".open ",
        ".closing ",
        ".dirty",
        ".tick",
        ".refresh",
        ".done",
        ".tooltip",
        ".view-note",
        ".rule-slot",
        "::view-transition",
        ".live ",  # set together with .enter, see below
    )
    animated = 0
    for selector, body in re.findall(r"([^{}]+)\{([^{}]*)\}", style):
        if "animation:" not in body or body.split("animation:")[1].split(";")[0].strip().startswith("none"):
            continue
        for part in selector.split(","):
            animated += 1
            assert part.strip().startswith(".enter ") or any(mark in part for mark in by_a_person), part.strip()
    assert animated >= 20


def test_summary_numbers_are_the_real_ones_from_the_first_byte() -> None:
    """No count-up from zero: the script never writes into a number of the summary."""
    result = _result(DATABASES)
    _, dom = _page(DATABASES)
    script = dom.find("script").raw_text
    for name in ("open", "needs-review", "suppressed", "baselined", "internet", "highest-risk"):
        assert f"count-{name}" not in script
    assert dom.by_id("count-open").text == str(len(result.active_findings))


def test_bar_at_the_top_repeats_the_verdict_and_holds_the_theme_switch() -> None:
    result = _result(DATABASES)
    _, dom = _page(DATABASES)
    bar = dom.by_id("bar")
    assert bar.tag == "header" and bar.find("h1").text == "ConfigSentry report"
    assert bar.find_all("svg", "brand"), "a mark next to the name"
    small = dom.by_id("bar-verdict")
    assert small.attrs["data-result"] == dom.by_id("gate").attrs["data-result"] == "fail"
    assert small.text == f"FAIL {len(gate(result, Config()))} findings at or above HIGH"
    assert small.attrs["href"] == "#gate", "it leads back to the full verdict"
    toggle = bar.find("button", id="theme-toggle")
    assert len(toggle.find_all("svg")) == 2, "a sun and a moon; the stylesheet shows the one that applies"
    assert dom.by_id("theme-label").text == "Switch to dark theme" and "sr" in dom.by_id("theme-label").classes
    script = dom.find("script").raw_text
    assert "IntersectionObserver" in script, "the small verdict appears when the large one is out of sight"
    assert "startViewTransition" in script and "::view-transition" in dom.find("style").raw_text


def test_the_theme_changes_at_once_whether_or_not_the_sweep_can_run() -> None:
    """The sweep is decoration, and the change must not wait for it.

    Seen in Phase 11: a browser that was not drawing called the function handed to the view
    transition 3.4 s after the click, and the theme changed that late. So the sweep is left out
    where nobody would see it or where it costs too much, and a timer makes the change if the
    browser has not.
    """
    _, dom = _page(DATABASES)
    script = dom.find("script").raw_text
    handler = script.split('themeButton.addEventListener("click"')[1].split("labelTheme();")[0]
    plain, swept = handler.split("return;", 1)
    for reason in ("!doc.startViewTransition", "calm()", "many", "!doc.hasFocus()"):
        assert reason in plain, f"no sweep when {reason}"
    assert "setTheme(next);" in plain
    assert swept.count("doc.startViewTransition(change)") == 1
    assert "window.setTimeout(change, 250)" in swept, "the change does not wait for a browser that is not drawing"
    assert "setTheme(next)" in swept.split("function change()")[1].split("}")[1], "and it is made once"


def test_colours_do_not_ease_while_the_theme_changes() -> None:
    """Seen in a frame of the theme sweep: tiles that ease their background were grey inside the
    circle of the new theme, half way between the dark value and the light one.

    While the theme changes nothing eases. The class that says so is set before the attribute
    that changes the colours, and taken away again afterwards.
    """
    _, dom = _page(DATABASES)
    style = re.sub(r"/\*.*?\*/", "", dom.find("style").raw_text, flags=re.DOTALL)
    assert ".theming *, .theming *::before, .theming *::after { transition: none !important; }" in style
    script = dom.find("script").raw_text
    body = script.split("function setTheme(next) {")[1].split("\n    }\n")[0]
    assert body.index('root.classList.add("theming")') < body.index('root.setAttribute("data-theme", next)')
    assert 'root.classList.remove("theming")' in body


def test_tab_bar_has_a_marker_that_the_script_moves() -> None:
    _, dom = _page(DATABASES)
    marker = dom.find("div", role="tablist").find("span", "tab-ink")
    assert marker.attrs["aria-hidden"] == "true" and marker.children == []
    script = dom.find("script").raw_text
    assert "--ink-x" in script and "--ink-w" in script
    assert "var(--ink-x" in dom.find("style").raw_text


def test_every_detail_row_has_the_wrapper_that_lets_it_open_and_close() -> None:
    _, dom = _page(DATABASES)
    details = dom.find_all("tr", "detail")
    assert len(details) == len(dom.find_all("tr", "finding")) + len(dom.find_all("tr", "resource")) > 10
    for row in details:
        (cell,) = row.find_all("td")
        (wrap,) = [child for child in cell.children if isinstance(child, Node)]
        assert wrap.classes == {"detail-wrap"} and wrap.find("div", "detail-grid")
    assert "detail-open" in dom.find("style").raw_text and "closing" in dom.find("script").raw_text
    for row in [*dom.find_all("tr", "finding"), *dom.find_all("tr", "resource")]:
        assert "needs-js" in row.find("button", "expand").classes, (
            "without the script every detail is open, and a button that does nothing is not shown"
        )


def test_search_shortcut_empty_state_and_the_way_back_up() -> None:
    _, dom = _page(DATABASES)
    script = dom.find("script").raw_text
    for filters, field in (("finding-filters", "q"), ("resource-filters", "rq")):
        box = dom.by_id(filters).find("label", "search")
        assert box.find("input", id=field).attrs["type"] == "search"
        assert box.find("kbd").text == "/" and box.find_all("svg", "i-search")
    assert 'event.key === "/"' in script and 'event.key === "Escape"' in script
    for empty, scope in (("no-match", "findings"), ("r-no-match", "resources")):
        button = dom.by_id(empty).find("button", "clear-filters")
        assert button.attrs["data-scope"] == scope and "needs-js" in button.classes
    top = dom.by_id("to-top")
    assert top.tag == "button" and "needs-js" in top.classes and top.attrs["aria-label"] == "Back to the top"


def test_what_is_marked_hidden_stays_hidden_whatever_the_width() -> None:
    """Rows are filtered out, and "nothing matches" is kept back, with the hidden attribute.

    A rule that gives such an element a display value shows it again. Seen in Phase 11 on upright
    paper and on a narrow screen, where rows are laid out as cards: "No findings match these
    filters." under a full list. So the stylesheet says once that hidden means hidden, and the only
    rules stronger than that sentence, the ones that bring back the controls of the script, are
    followed by one of their own.
    """
    _, dom = _page(DATABASES)
    style = re.sub(r"/\*.*?\*/", "", dom.find("style").raw_text, flags=re.DOTALL)
    guard = "[hidden] { display: none !important; }"
    assert f"\n{guard}\n" in style, "one rule on a line of its own, for every element at every width"
    own = ".js .needs-js[hidden] { display: none !important; }"
    assert own in style
    stronger = [
        selector.strip()
        for selector, body in re.findall(r"([^{}]+)\{([^{}]*)\}", style)
        if re.search(r"display:\s*(?!none)[a-z-]+\s*!important", body)
    ]
    assert stronger, "the controls of the script come back with !important"
    for selector in stronger:
        assert all("needs-js" in part for part in selector.split(",")), selector
        assert style.index(selector) < style.index(own), "the rule for hidden controls comes after them"
    for name in ("no-match", "r-no-match", "tooltip", "view-note"):
        assert "hidden" in dom.by_id(name).attrs, f"#{name} starts hidden"


def test_category_bars_stretch_with_their_card_and_the_text_keeps_its_size() -> None:
    """The chart used to be one drawing in pixel units, 560 wide: it could shrink, and its labels
    with it, and it could not grow. Now only the bars are drawn, each as wide as its share of the
    room the card gives it, and the names and the numbers are ordinary text of the page.
    """
    _, dom = _page(DATABASES)
    chart = dom.by_id("category-chart")
    assert chart.tag == "div" and "width" not in chart.attrs
    rows = chart.find_all("div", "bar-row")
    bars = chart.find_all("svg")
    assert bars and len(bars) == len(rows)
    widths = [bar.attrs["width"] for bar in bars]
    assert all(width.endswith("%") for width in widths) and widths[0] == "100%", "the longest bar fills its track"
    assert [float(width.rstrip("%")) for width in widths] == sorted(
        (float(w.rstrip("%")) for w in widths), reverse=True
    )
    for bar in bars:
        assert "viewbox" not in bar.attrs, "nothing is scaled"
        assert bar.attrs["aria-hidden"] == "true" and "class" not in bar.attrs
    assert not chart.find_all("text"), "names and numbers are text of the page, at the size the stylesheet gives them"
    for row in rows:
        plot = row.find("span", "plot")
        assert [child.tag for child in plot.children if isinstance(child, Node)] == ["svg", "span"], (
            "the number follows the end of its bar"
        )


def test_the_page_takes_the_whole_width_and_uses_it() -> None:
    """Asked for by the owner after the redesign: on a screen about 2,000 pixels wide the report sat
    in a column of 1,280 with empty margins ("would be best if it covers full screen").

    Nothing limits the width of the page any more and the side margins grow with the screen. From
    1,700 pixels on the room is used: the six numbers stand beside the two charts, a detail shows
    its four parts in one row, and the rule cards stand in columns. Lines of prose stay short.
    """
    _, dom = _page(DATABASES)
    style = re.sub(r"/\*.*?\*/", "", dom.find("style").raw_text, flags=re.DOTALL)
    screen = style.split("@media print")[0]
    assert "1280px" not in screen, "no fixed page width"
    assert re.search(r"--gutter: clamp\(\d+px, [\d.]+vw, \d+px\);", screen), "side margins that grow with the screen"
    for selector in (".page", ".bar-in", ".tabs-wrap"):
        (body,) = re.findall(rf"(?m)^{re.escape(selector)} \{{([^}}]*)\}}", screen)
        assert "var(--gutter)" in body and "max-width" not in body, selector
    wide = screen.split("@media (min-width: 1700px)")[1]
    for needed in (".summary {", ".kpis {", ".detail-grid {", "repeat(4, minmax(0, 1fr))"):
        assert needed in wide[:1600], needed
    assert "rule-list" in dom.by_id("panel-rules").classes
    assert re.search(r"(?m)^\.rule-list \{[^}]*repeat\(auto-fill, minmax\(min\(\d+px, 100%\), 1fr\)\)", screen), (
        "rule cards in as many columns as fit, and never wider than a narrow screen"
    )
    assert "max-width: 75ch" in screen, "prose keeps a readable line length however wide the column is"


# --------------------------------------------------------------------------- blueprint and pencil (Phase 13)


def _script(dom: Node) -> str:
    return re.sub(r"/\*.*?\*/", "", dom.find("script").raw_text, flags=re.DOTALL)


def _css(dom: Node) -> str:
    return re.sub(r"/\*.*?\*/", "", dom.find("style").raw_text, flags=re.DOTALL)


def test_the_map_shows_every_resource_with_a_finding_once() -> None:
    """Three bands (how far the internet gets) against the risk score, one dot for each resource."""
    for path in (DATABASES, EXPOSED, FIXTURES):
        result = _result(path)
        report = build_report(result, Config(), excerpts=True)
        _, dom = _page(path)
        risky = [resource for resource in report["resources"] if resource["findings"]]
        chart = dom.by_id("exposure-map")
        bands = chart.find_all("div", "band")
        assert [band.attrs["data-exposure"] for band in bands] == ["internet", "unknown", "internal"], (
            "all three are always there: an empty first band is good news"
        )
        for band in bands:
            exposure = band.attrs["data-exposure"]
            here = [resource for resource in risky if resource["exposure"] == exposure]
            assert band.find("span", "band-name").text == exposure.capitalize()
            assert band.find("span", "band-count").text == str(len(here))
            cells = band.find_all("g", "cell")
            assert sum(int(cell.attrs["data-count"]) for cell in cells) == len(here)
            height = float(band.find("svg").attrs["height"])
            for cell in cells:
                low, high = float(cell.attrs["data-low"]), float(cell.attrs["data-high"])
                inside = [r for r in here if low <= r["score"] and (r["score"] < high or high == 100)]
                assert len(inside) == int(cell.attrs["data-count"])
                dots = cell.find_all("circle", "dot")
                assert len(dots) == min(len(inside), html.MAP_STACK)
                for dot in dots:
                    assert low <= float(dot.attrs["cx"].rstrip("%")) <= high
                    assert 0 < float(dot.attrs["cy"]) < height
                more = [node.text for node in cell.find_all("text")]
                assert more == ([f"+{len(inside) - len(dots)}"] if len(inside) > len(dots) else [])
                highest = max(inside, key=lambda r: r["score"])
                assert f"{highest['score']:.1f}" in cell.attrs["data-names"], "the tooltip starts with the worst"
                assert cell.attrs["role"] == "button" and str(len(inside)) in cell.attrs["aria-label"]
        stops = [cell.attrs["tabindex"] for cell in chart.find_all("g", "cell")]
        assert stops == ["0"] + ["-1"] * (len(stops) - 1), "one stop for the Tab key; arrow keys move inside"


def test_a_scan_without_findings_has_no_map_and_says_so(tmp_path: Path) -> None:
    (tmp_path / "main.tf").write_text('variable "name" {\n  default = "x"\n}\n', encoding="utf-8")
    dom = parse(_render(scan(tmp_path, Config(), strict=True)))
    assert not dom.find_all(id="exposure-map")
    assert "No resource has a finding" in dom.find("section", "map-card").text


def test_the_verdict_leads_and_is_marked_with_the_pencil() -> None:
    _, dom = _page(DATABASES)
    summary = dom.find("section", "summary")
    gate_box = summary.find("div", id="gate")
    assert gate_box.find("strong").text == "FAIL"
    (pencil,) = gate_box.find_all("svg", "pencil")
    assert pencil.attrs["aria-hidden"] == "true", "the word says it; the mark only repeats it"
    assert summary.find("dl", id="scan-meta"), "what was scanned stands with the verdict"
    order = [node.attrs.get("id") for node in summary.walk() if node.attrs.get("id")]
    assert order.index("gate") < order.index("scan-meta") < order.index("count-open") < order.index("exposure-map")


def test_pointing_at_a_severity_shows_its_share_in_every_category() -> None:
    result = _result(DATABASES)
    _, dom = _page(DATABASES)
    for row in dom.by_id("category-chart").find_all("div", "bar-row"):
        by = [int(part) for part in row.attrs["data-by"].split(",")]
        expected = Counter(f.severity.value for f in result.active_findings if f.category == row.attrs["data-category"])
        assert by == [expected.get(severity.value, 0) for severity in SEVERITIES]
        assert sum(by) == int(row.attrs["data-count"])
        assert len(row.find("svg").find_all("rect", "part")) == 1
    assert "data-by" in _script(dom) and "--part" in _script(dom)
    style = _css(dom)
    assert "scaleX(var(--part, 0))" in style
    for severity in SEVERITIES:
        assert f'.cards[data-focus="{severity.value}"]' in style, "the share wears the colour of its severity"


def test_scripted_motion_goes_through_one_door() -> None:
    """The stylesheet can switch its own animations off in one place. The script needs the same:
    one function starts everything it animates, and that function refuses for a person who asked
    for less motion, in a page nobody sees, and in a browser that cannot do it.
    """
    _, dom = _page(DATABASES)
    script = _script(dom)
    assert script.count(".animate(") == 1
    body = script.split("function move(")[1].split("\n    }\n")[0]
    assert ".animate(" in body
    before = body.split(".animate(")[0]
    for reason in ("!node.animate", "calm()", "doc.hidden"):
        assert reason in before, reason
    assert 'fill: "backwards"' in body, "when it ends, the stylesheet decides again"
    assert "requestAnimationFrame(tick" not in script and "setInterval" not in script, "nothing runs on its own"


def test_rows_that_stay_glide_and_a_long_list_is_not_measured() -> None:
    _, dom = _page(DATABASES)
    body = _script(dom).split("function glide(")[1].split("\n    }\n")[0]
    assert "many" in body.split("getBoundingClientRect")[0], "above 400 rows no position is read"
    assert body.index("getBoundingClientRect") < body.index("change()"), "positions are read before the change"


def test_the_build_up_never_holds_a_person_back() -> None:
    _, dom = _page(DATABASES)
    script = _script(dom)
    assert 'root.classList.add("live")' in script.split("if (watched) {")[1].split("}")[0]
    for event in ("pointerdown", "keydown", "wheel", "touchstart"):
        assert f'"{event}"' in script.split("function settle(")[1][:600], event
    assert 'root.classList.remove("enter")' in script.split("function settle(")[1][:300]


def test_motion_tied_to_scrolling_is_only_for_people_who_want_motion() -> None:
    """A scroll-driven animation has no duration, so the 0.01 ms of the reduced-motion block do not
    end it. It must not exist there in the first place."""
    style = _css(_page(DATABASES)[1])
    assert style.count("animation-timeline: view()") >= 1
    allowed = style.split("@media (prefers-reduced-motion: no-preference)")
    assert len(allowed) == 2 and "animation-timeline: view()" not in allowed[0]
    block = allowed[1].split("\n}\n")[0]
    assert style.count("animation-timeline: view()") == block.count("animation-timeline: view()")
    for selector in re.findall(r"([^{}]+)\{[^{}]*animation-timeline: view\(\);", block):
        assert selector.strip().startswith(".live "), selector


def _tokens(block: str) -> dict[str, str]:
    return dict(re.findall(r"(--[\w-]+):\s*([^;]+);", block))


def _contrast(first: str, second: str) -> float:
    def luminance(colour: str) -> float:
        parts = [int(colour[index : index + 2], 16) / 255 for index in (1, 3, 5)]
        linear = [part / 12.92 if part <= 0.04045 else ((part + 0.055) / 1.055) ** 2.4 for part in parts]
        return 0.2126 * linear[0] + 0.7152 * linear[1] + 0.0722 * linear[2]

    light, dark = sorted((luminance(first), luminance(second)), reverse=True)
    return (light + 0.05) / (dark + 0.05)


def test_text_is_readable_in_both_themes_and_the_two_dark_blocks_agree() -> None:
    style = _css(_page(DATABASES)[1])
    light = _tokens(style.split(":root {")[1].split("}")[0])
    system = _tokens(style.split(':root:where(:not([data-theme="light"])) {')[1].split("}")[0])
    chosen = _tokens(style.split(':root[data-theme="dark"] {')[1].split("}")[0])
    assert system == chosen, "the theme of the system and the one of the switch are the same theme"
    for name, theme in (("light", light), ("dark", {**light, **chosen})):
        for ink in ("--ink", "--ink-2"):
            for ground in ("--page", "--surface", "--surface-2", "--surface-3"):
                assert _contrast(theme[ink], theme[ground]) >= 4.5, (name, ink, ground)
        for mark in ("--critical", "--good", "--series-1", "--dot-internal", "--warning"):
            assert _contrast(theme[mark], theme["--surface"]) >= 3, (name, mark)
        assert _contrast(theme["--pencil"], theme["--page"]) >= 4.5, name
        assert _contrast(theme["--pencil-good"], theme["--page"]) >= 4.5, name


def test_rendering_is_deterministic() -> None:
    report = build_report(_result(EXPOSED), Config(), excerpts=True)
    assert html.render(report) == html.render(report)


def test_references_become_links_only_when_they_are_https_urls() -> None:
    report = build_report(_result(DATABASES), Config(), excerpts=True)
    report["rules"][0]["references"] = [
        "https://example.com/guide?a=1&b=2",
        "javascript:alert(1)",
        "http://example.com/plain",
        "CIS Benchmark 2.3.3",
        'https://example.com/"onclick="alert(1)',
    ]
    dom = parse(html.render(report))
    card = dom.find_all("article", "rule-card")[0]
    links = card.find("ul", "refs").find_all("a")
    assert [link.attrs["href"] for link in links] == ["https://example.com/guide?a=1&b=2"]
    assert len(card.find("ul", "refs").find_all("li")) == 5


def test_whole_fixture_tree_renders_and_stays_compact() -> None:
    """Definition of done: the report for tests/fixtures is complete; markup per finding stays small."""
    result = _result(FIXTURES)
    text = _render(result)
    dom = parse(text)
    assert len(dom.find_all("tr", "finding")) == len(result.findings) > 1000
    assert len(dom.by_id("panel-resources").find_all("tr", "resource")) == len(result.risks)
    assert dom.by_id("count-open").text == str(len(result.active_findings))
    snippet = dom.by_id("rule-CS-AWS-020").find("pre", "snippet").raw_text
    assert "\n  publicly_accessible  = false\n" in snippet, "indentation inside code blocks survives"
    assert len(text) / len(result.findings) < 3000, f"{len(text) / len(result.findings):.0f} bytes per finding"


def test_a_panel_that_slides_in_never_widens_the_page() -> None:
    """A panel comes from the side of its tab. While it does, it stands partly outside the page;
    without the clip the page would be wider than the screen for that moment."""
    page_rule = re.search(r"^\.page \{([^}]*)\}", _css(_page(DATABASES)[1]), re.MULTILINE)
    assert page_rule is not None
    assert "overflow-x: clip" in page_rule.group(1)
    assert "overflow-x: hidden" not in page_rule.group(1), "it would stop the bars from sticking"


def test_the_headline_number_is_never_cut_off() -> None:
    """The box of the large number clips what sticks out, so its column must be at least as wide
    as the number: "2064" that shows as "206" is a wrong result, not a layout fault."""
    style = _css(_page(DATABASES)[1])
    columns = re.findall(r"\.kpis \{[^}]*?grid-template-columns: ([^;]*);", style)
    beside_the_others = [value for value in columns if not value.startswith("repeat(")]
    assert len(beside_the_others) == 2, "from 1101 px and from 1700 px"
    for value in beside_the_others:
        assert value.startswith("minmax(max-content, "), value


def test_a_report_with_very_large_numbers_gets_smaller_figures() -> None:
    report = build_report(_result(DATABASES), Config(), excerpts=True)
    assert "long" not in parse(html.render(report)).find("div", "kpis").attrs["class"].split()
    for key in ("open", "needs_review", "suppressed", "baselined", "internet_exposed"):
        report["summary"][key], before = 10_000, report["summary"][key]
        box = parse(html.render(report)).find("div", "kpis")
        assert "long" in box.attrs["class"].split(), key
        report["summary"][key] = 9_999
        box = parse(html.render(report)).find("div", "kpis")
        assert "long" not in box.attrs["class"].split(), key
        report["summary"][key] = before
    style = _css(_page(DATABASES)[1])
    assert ".kpis.long .hero-value {" in style and ".kpis.long .value {" in style


def test_a_long_panel_does_not_slide() -> None:
    """A panel of 2,000 rows is one layer more than 100,000 px tall, and moving it was measured to
    cost a fourth of the whole tab change. There only its first rows move."""
    script = _script(_page(DATABASES)[1])
    body = script.split("function arrive(")[1].split("\n    }\n")[0]
    slide = next(line for line in body.splitlines() if "translateX(" in line)
    assert slide.strip().startswith("if (!many) { move(panel, "), slide
    assert "cascade(rows)" in body


def test_high_contrast_keeps_the_level_of_a_severity_mark() -> None:
    """The number of filled bars is the level. With forced colours the rules with an id won over
    the forced ones and "off" bars became as bright as "on" bars: Low looked like Critical."""
    style = _css(_page(DATABASES)[1])
    block = style.split("@media (forced-colors: active) {")[1].split("\n}\n")[0]
    assert "GrayText" not in block, "in some themes it is as bright as the text"
    assert re.search(r"symbol rect\.on[^{]*\{ fill: CanvasText !important; \}", block)
    assert re.search(r"symbol rect\.off[^{]*\{ fill: CanvasText; opacity: 0\.\d+; \}", block)
    assert ".dot { forced-color-adjust: none; }" in block


def test_a_finding_of_a_long_report_opens_without_moving_the_rows_below_step_by_step() -> None:
    """Seen in a real window: unfolding the height laid out 2,000 rows again for every frame, which
    took about 60 ms each. There the detail has its height at once and only its parts move."""
    style = _css(_page(DATABASES)[1])
    layout = {
        name
        for name, body in re.findall(r"@keyframes ([a-z-]+) \{(.*?\})\s*\}", style, re.S)
        if re.search(r"(grid-template|padding|margin|height|width|inset|(?<!-)top|(?<!-)left)[a-z-]*:", body)
        and name != "scan"
    }
    assert layout == {"detail-open", "detail-close", "detail-pad", "detail-unpad"}
    used = set(re.findall(r"^\.js (tr\.detail\.(?:open|closing) \.[a-z-]+) \{ animation: detail-", style, re.M))
    assert len(used) == 4
    for selector in used:
        rule = re.search(
            r':root\[data-rows="many"\] ' + re.escape(selector) + r"(?:, [^{]*)? \{ animation: ([a-z-]+)", style
        )
        assert rule, f"{selector} still changes the layout of a long report"
        assert rule[1] not in layout


def test_a_screen_reader_can_tell_the_buttons_and_tables_apart() -> None:
    """Found in the accessibility tree of a browser: 82 buttons in a row were all called "Details",
    no table had a name, and there was no main part to jump to."""
    dom = _page(DATABASES)[1]
    for kind in ("finding", "resource"):
        rows = dom.find_all("tr", kind)
        names = [row.find("button", "expand").attrs.get("aria-label", "Details") for row in rows]
        assert len(rows) > 1
        assert len(set(names)) == len(rows), "every button says what it opens"
        for row, name in zip(rows, names, strict=True):
            assert name.startswith("Details: ") and row.find("span", "res-name").text in name
    named = {table.attrs.get("aria-label") for table in dom.find_all("table", "grid")}
    assert named >= {"Findings", "Resources"} and None not in named
    main = dom.find_all("main")
    assert len(main) == 1
    assert {"panel-findings", "panel-resources"} <= {part.attrs.get("id") for part in main[0].find_all("section")}
    assert not main[0].find_all("footer"), "inside main a footer is no longer the footer of the page"
    # the word at the front is the one that is seen on the button, so it can be said to a computer
    script = _script(dom)
    toggle = script.split("function toggleDetail(")[1].split("\n    }\n")[0]
    assert 'var word = open ? "Hide" : "Details";' in toggle
    assert 'button.setAttribute("aria-label", word + button.getAttribute("aria-label").slice(' in toggle


def test_a_number_that_counts_open_findings_leads_to_open_findings() -> None:
    """Found in Phase 14: a severity count clicked on the "Needs review" tab led to an empty list."""
    script = _script(_page(DATABASES)[1])
    tile = script.split('contains("sev-tile")) {')[1].split("jumpToFindings()")[0]
    bar = script.split("function filterByCategory(")[1].split("jumpToFindings()")[0]
    for handler in (tile, bar):
        assert re.search(r"^\s*status\.value = \"open\";$", handler, re.M), "whatever tab was open before"


def test_show_these_leads_to_the_findings_of_that_resource_and_no_other(tmp_path: Path) -> None:
    """Found in Phase 14: it was a text search, so `db` also listed what was found on `db_copy`."""
    database = 'resource "aws_db_instance" "{}" {{\n  engine              = "mysql"\n  publicly_accessible = true\n}}\n'
    (tmp_path / "main.tf").write_text(database.format("db") + database.format("db_copy"), encoding="utf-8")
    (tmp_path / "two").mkdir()
    (tmp_path / "two" / "main.tf").write_text(database.format("db"), encoding="utf-8")
    result = scan(tmp_path, Config(), strict=True)
    dom = parse(_render(result))
    owners = {risk.resource_id for risk in result.risks}
    assert len(owners) == 3, "two of them have the same address"
    buttons = dom.find_all("button", "show-findings")
    assert len({button.attrs["data-on"] for button in buttons}) == len(buttons) == 3
    listed = Counter(row.attrs["data-on"] for row in dom.find_all("tr", "finding"))
    for button in buttons:
        detail = dom.by_id(f"rd{button.attrs['data-on']}")
        assert button in detail.find_all("button", "show-findings")
        assert listed[button.attrs["data-on"]] == len(detail.find("ul", "resource-findings").find_all("li")) > 0
    script = _script(dom)
    handler = script.split('contains("show-findings")) {')[1].split("jumpToFindings()")[0]
    assert 'only = button.getAttribute("data-on");' in handler
    condition = script.split("function applyFilters(")[1].split("row.hidden = !ok")[0]
    assert '(only ? row.getAttribute("data-on") === only : ' in condition, "the search text does not decide"
    assert 'only = "";' in script.split("function resetFilters(")[1].split("\n    }\n")[0]
    assert re.search(r'search\.addEventListener\("input", function \(\) \{ only = ""; ', script), (
        "typing searches again"
    )
    escape = script.split('event.key === "Escape"')[1].split("applyResourceFilters()")[0]
    assert 'if (target === search) { only = ""; applyFilters(); }' in escape, "and so does emptying the field"
