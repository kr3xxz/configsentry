"""A hostile repository: markup, script, terminal escapes and secrets in names and values.

Every output format must show this content as inert text (or not at all) and must never show a
secret value. The project is built at run time so that no unusual character is stored in the
repository.
"""

from __future__ import annotations

import json
import re
import xml.etree.ElementTree as ET
from functools import cache
from pathlib import Path

import jsonschema
import pytest

from configsentry.config import Config, IgnoreEntry
from configsentry.models import ScanResult
from configsentry.output import FORMATS, render
from configsentry.output.report import load_schema
from configsentry.scanner import scan
from htmldom import parse

BACKSLASH = chr(0x5C)
ESCAPE = chr(0x1B)
BELL = chr(0x07)
RTL_OVERRIDE = chr(0x202E)
ZERO_WIDTH = chr(0x200B)
SCRIPT = "<script>alert(1)</script>"
AWS_KEY = "AKIAHOSTILEFIXTURE01"
DB_PASSWORD = "Tr0ub4dor&3-<b>pw</b>"
TOKEN = "ghp_" + "h0st1leF1xtureT0ken0123456789abcdefAB"
SARIF_SCHEMA = Path(__file__).parent / "schemas" / "sarif-schema-2.1.0.json"

# Terraform: markup in a label and in values, an escape written as an HCL unicode escape, a raw
# escape character and a raw bidi override inside strings, and two secrets.
TERRAFORM = f"""\
resource "aws_s3_bucket" "site&<b>x</b>" {{
  bucket = "{SCRIPT}"
  acl    = "public-read" # configsentry:ignore CS-AWS-001 reason="<img src=x onerror=alert(2)> {ESCAPE}[31mred"

  tags = {{
    Note    = "{BACKSLASH}u001b[2J{BACKSLASH}u001b]0;owned{BACKSLASH}u0007"
    Display = "abc{RTL_OVERRIDE}fdp.exe{ZERO_WIDTH}"
    "</td></tr><script>alert(3)</script>" = "x"
  }}
}}

resource "aws_db_instance" "db" {{
  identifier          = "{ESCAPE}[1;31mprod{ESCAPE}[0m"
  password            = "{DB_PASSWORD}"
  publicly_accessible = true
}}

provider "aws" {{
  access_key = "{AWS_KEY}"
}}
"""

# Kubernetes: the same through YAML double-quoted escapes, plus markup in keys and a token in env.
KUBERNETES = f"""\
apiVersion: v1
kind: Pod
metadata:
  name: "x{BACKSLASH}"'>{SCRIPT}{BACKSLASH}e[31m{BACKSLASH}a"
  namespace: "</style></script><svg onload=alert(4)>"
  annotations:
    "onmouseover=alert(5)": "javascript:alert(6)"
    configsentry.io/ignore: "CS-K8S-013: <iframe src=//evil.example></iframe> {BACKSLASH}e[5m"
spec:
  hostNetwork: true
  containers:
    - name: "[bold red]rich[/bold red] {{{{ 7*7 }}}} ${{jndi:x}} %s %n"
      image: "evil.example/app:latest<!--"
      securityContext:
        privileged: true
      env:
        - name: GITHUB_TOKEN
          value: {TOKEN}
"""


@cache
def _hostile(base: Path) -> tuple[ScanResult, Config]:
    folder = base / "it's & co"
    folder.mkdir(parents=True)
    (folder / "main.tf").write_text(TERRAFORM, encoding="utf-8")
    (folder / "pod;echo.yaml").write_text(KUBERNETES, encoding="utf-8")
    config = Config(ignore=[IgnoreEntry(rule="CS-K8S-007", reason=f"<u>accepted</u> {ESCAPE}[7m{SCRIPT}")])
    return scan(base, config, strict=True), config


@pytest.fixture(scope="module")
def hostile(tmp_path_factory: pytest.TempPathFactory) -> tuple[ScanResult, Config]:
    return _hostile(tmp_path_factory.mktemp("hostile"))


def test_the_hostile_project_is_really_scanned(hostile: tuple[ScanResult, Config]) -> None:
    result, _ = hostile
    resources = {resource.address for resource in result.resources}
    assert any(SCRIPT in address for address in resources), "the pod with markup in its name was parsed"
    assert any("<b>x</b>" in address for address in resources), "the bucket with markup in its label was parsed"
    rules = {finding.rule_id for finding in result.findings}
    assert {"CS-AWS-001", "CS-AWS-020", "CS-K8S-001", "CS-K8S-007", "CS-K8S-013"} <= rules
    assert {AWS_KEY, DB_PASSWORD, TOKEN} <= result.secrets
    suppressed = {finding.rule_id for finding in result.suppressed_findings}
    assert {"CS-AWS-001", "CS-K8S-007", "CS-K8S-013"} <= suppressed, "all three kinds of suppression applied"
    for finding in result.findings:
        for text in (finding.resource, finding.message, finding.evidence, finding.suppression_reason or ""):
            assert ESCAPE not in text and BELL not in text and RTL_OVERRIDE not in text and ZERO_WIDTH not in text


@pytest.mark.parametrize("fmt", FORMATS)
def test_no_control_characters_and_no_secrets_in_any_format(hostile: tuple[ScanResult, Config], fmt: str) -> None:
    result, config = hostile
    text = render(fmt, result, config)
    assert text.isascii(), "every format is written as ASCII"
    controls = sorted({character for character in text if ord(character) < 32 and character not in "\n\t"})
    assert not controls, [hex(ord(character)) for character in controls]
    assert chr(0x7F) not in text
    for secret in (AWS_KEY, DB_PASSWORD, TOKEN, "Tr0ub4dor", TOKEN[8:]):
        assert secret not in text, f"{fmt} shows a secret"
    # the same check on the decoded content of the machine formats
    if fmt in {"json", "sarif"}:
        decoded = json.dumps(json.loads(text), ensure_ascii=False)
        assert ESCAPE not in decoded and RTL_OVERRIDE not in decoded and ZERO_WIDTH not in decoded
        assert DB_PASSWORD not in decoded and AWS_KEY not in decoded and TOKEN not in decoded
    if fmt != "table":  # the table prints the message only; the other formats also carry the evidence
        assert "AKIA********" in text and "ghp_********" in text and "Tr0u********" in text, "masked forms are shown"


def test_json_and_sarif_stay_valid_documents(hostile: tuple[ScanResult, Config]) -> None:
    result, config = hostile
    document = json.loads(render("json", result, config))
    jsonschema.Draft202012Validator(load_schema()).validate(document)
    assert any(SCRIPT in finding["resource"] for finding in document["findings"]), "the name is kept as plain text"
    files = {finding["file"] for finding in document["findings"]}
    assert files == {"it's & co/main.tf", "it's & co/pod;echo.yaml"}
    sarif = json.loads(render("sarif", result, config))
    jsonschema.Draft4Validator(json.loads(SARIF_SCHEMA.read_text(encoding="utf-8"))).validate(sarif)
    uris = {
        entry["locations"][0]["physicalLocation"]["artifactLocation"]["uri"] for entry in sarif["runs"][0]["results"]
    }
    assert uris == {"it%27s%20%26%20co/main.tf", "it%27s%20%26%20co/pod%3Becho.yaml"}
    justifications = [
        entry["suppressions"][0]["justification"] for entry in sarif["runs"][0]["results"] if "suppressions" in entry
    ]
    assert any("<img src=x onerror=alert(2)>" in text for text in justifications)


def test_junit_stays_well_formed(hostile: tuple[ScanResult, Config]) -> None:
    result, config = hostile
    text = render("junit", result, config)
    assert "<script>" not in text and "<img" not in text and "<iframe" not in text and "<svg" not in text
    root = ET.fromstring(text)  # noqa: S314 - our own output
    names = [case.get("name") or "" for case in root.iter("testcase")]
    assert any(SCRIPT in name for name in names), "the markup is there as text"
    assert {element.tag for element in root.iter()} <= {
        "testsuites",
        "testsuite",
        "properties",
        "property",
        "testcase",
        "failure",
        "skipped",
        "system-out",
    }


def test_table_prints_markup_as_text(hostile: tuple[ScanResult, Config]) -> None:
    result, config = hostile
    text = render("table", result, config)
    flat = re.sub(r"\s+", " ", re.sub(r"[|+\-]{2,}|\|", " ", text))
    assert "[bold red]rich[/bold red]" in flat or "[bold" in flat, "rich markup is not interpreted"
    assert "{{ 7*7 }}" in flat and "49" not in flat.split("Summary:")[0].split("{{ 7*7 }}")[0][-20:]
    assert "[31m" in flat or "[2J" in flat or "[1;31m" in flat, "what is left of an escape sequence is harmless text"


def test_html_keeps_everything_inert(hostile: tuple[ScanResult, Config]) -> None:
    result, config = hostile
    text = render("html", result, config)
    dom = parse(text)
    assert len(dom.find_all("script")) == 1 and len(dom.find_all("style")) == 1
    for tag in ("img", "iframe", "object", "embed", "link", "base", "form", "u", "b"):
        assert not dom.find_all(tag), f"<{tag}> was created from scanned content"
    # Every <svg> is one the template wrote: marks, charts, and the fixed drawings of the page.
    svg_classes = {"defs", "sev-icon", "pencil", "map", "ring", "meter", "brand", "i-sun", "i-moon", "i-search", ""}
    for node in dom.walk():
        assert not [name for name in node.attrs if name.startswith("on")], node.attrs
        assert "style" not in node.attrs and "srcdoc" not in node.attrs
        if node.tag == "a":
            assert node.attrs["href"].startswith("#") or node.attrs["href"].startswith("https://")
        if node.tag == "svg":
            assert node.attrs.get("id") in {None, "severity-bar"}
            assert set(node.attrs.get("class", "").split()) <= svg_classes
    assert "&lt;script&gt;alert(1)&lt;/script&gt;" in text
    assert "{{ 7*7 }}" in text and "javascript:alert(6)" not in [a.attrs.get("href") for a in dom.find_all("a")]
    rows = dom.find_all("tr", "finding")
    assert any(SCRIPT in row.text for row in rows), "the name is visible as text"
    assert any(row.attrs["data-file"] == "it's & co/pod;echo.yaml" for row in rows)
    suppressed = [row for row in rows if row.attrs["data-state"] == "suppressed"]
    reasons = " ".join(row.text for row in suppressed)
    assert "<img src=x onerror=alert(2)>" in reasons and "<u>accepted</u>" in reasons and "<iframe" in reasons
    excerpts = " ".join(node.raw_text for node in dom.find_all("pre", "excerpt"))
    assert "password" in excerpts and "Tr0u********" in excerpts and DB_PASSWORD not in excerpts
