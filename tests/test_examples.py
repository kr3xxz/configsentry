"""The CI examples in `examples/` are valid YAML and say what the README promises.

Running the workflow on GitHub and the hook under pre-commit is NOT VERIFIED here; these tests
check syntax and the properties that can be read from the files.
"""

from __future__ import annotations

from pathlib import Path
from typing import Any

from ruamel.yaml import YAML

from configsentry.cli import app

EXAMPLES = Path(__file__).resolve().parents[1] / "examples"


def _load(name: str) -> Any:
    return YAML(typ="safe", pure=True).load((EXAMPLES / name).read_text(encoding="utf-8"))


def _commands() -> set[str]:
    return {command.name for command in app.registered_commands if command.name}


def test_pre_commit_hook_definition() -> None:
    hooks = _load(".pre-commit-hooks.yaml")
    assert isinstance(hooks, list) and len(hooks) == 1
    hook = hooks[0]
    assert hook["id"] == "configsentry" and hook["language"] == "python"
    assert hook["name"] and hook["description"]
    entry = hook["entry"].split()
    assert entry[0] == "configsentry" and entry[1] in _commands(), "the hook starts a command that exists"
    assert hook["pass_filenames"] is False, "the whole tree is scanned: findings depend on other files"
    assert "tf" in hook["files"] and "ya?ml" in hook["files"]
    assert hook["require_serial"] is True


def test_github_actions_workflow() -> None:
    text = (EXAMPLES / "github-actions.yml").read_text(encoding="utf-8")
    workflow = _load("github-actions.yml")
    triggers = workflow.get("on", workflow.get(True))  # YAML 1.1 loaders read the key `on` as true
    assert "pull_request" in triggers and "push" in triggers
    assert workflow["permissions"] == {"contents": "read"}, "nothing is granted by default"
    (job,) = workflow["jobs"].values()
    assert job["permissions"] == {"contents": "read", "security-events": "write"}
    steps = job["steps"]
    uses = [step.get("uses", "") for step in steps]
    runs = "\n".join(step.get("run", "") for step in steps)
    assert any(action.startswith("actions/checkout@") for action in uses)
    assert any(action.startswith("actions/setup-python@") for action in uses)
    assert any(action.startswith("github/codeql-action/upload-sarif@") for action in uses)
    assert "pip install ." in runs, "ConfigSentry is installed from the repository itself"
    assert "configsentry scan" in runs and "--format sarif" in runs and "--output" in runs
    assert job["runs-on"] == "windows-latest", "the only system the test suite has been run on"
    scan_path = workflow["env"]["SCAN_PATH"]
    assert (EXAMPLES.parent / scan_path).is_dir(), "the default scan path exists in this repository"
    assert runs.count('configsentry scan "${{ env.SCAN_PATH }}"') == 2, "the scan path is named in one place"
    assert "configsentry scan ." not in runs, "the whole checkout would include the insecure test fixtures"
    upload = next(step for step in steps if step.get("uses", "").startswith("github/codeql-action/upload-sarif@"))
    assert upload["if"] == "always()", "the report is uploaded even when the scan fails the job"
    assert "secrets." not in text and "password" not in text.lower(), "the built-in token is enough"
    checkout = next(step for step in steps if step.get("uses", "").startswith("actions/checkout@"))
    assert checkout["with"]["persist-credentials"] is False


def test_example_files_are_plain_ascii() -> None:
    files = sorted(path for path in EXAMPLES.rglob("*") if path.is_file())
    assert len(files) >= 4
    for path in files:
        data = path.read_bytes()
        assert data.isascii() and b"\r" not in data and b"\t" not in data, path.name


def test_run_all_script_is_valid_powershell() -> None:
    """Syntax only. The script is run for real on a fresh copy in Phase 9 (see docs/PROGRESS.md)."""
    import os
    import shutil
    import subprocess

    import pytest

    script = EXAMPLES.parent / "scripts" / "run_all.ps1"
    text = script.read_text(encoding="utf-8")
    assert text.isascii()
    for step in ("ruff check", "ruff format --check", "mypy", "pytest", "--cov-fail-under=85", "configsentry scan"):
        assert step in text, step
    assert "exit 1" in text and text.rstrip().endswith("exit 0")
    shell = shutil.which("powershell") or shutil.which("pwsh")
    if shell is None:
        pytest.skip("no PowerShell on this machine")
    command = (
        "$errors = $null; "
        "$parser = [System.Management.Automation.Language.Parser]; "
        "[void]$parser::ParseFile($env:CONFIGSENTRY_SCRIPT, [ref]$null, [ref]$errors); "
        "if ($errors.Count -gt 0) { $errors | ForEach-Object { $_.Message }; exit 1 }; exit 0"
    )
    done = subprocess.run(
        [shell, "-NoProfile", "-NonInteractive", "-Command", command],
        env={**os.environ, "CONFIGSENTRY_SCRIPT": str(script)},
        capture_output=True,
        text=True,
        timeout=120,
        check=False,
    )
    assert done.returncode == 0, done.stdout + done.stderr


# --------------------------------------------------------------------------- the README stays true

README = EXAMPLES.parent / "README.md"
DEMO = EXAMPLES / "demo"


def _block_after(marker: str) -> list[str]:
    """The lines of the first fenced code block that follows a marker comment in the README."""
    text = README.read_text(encoding="utf-8")
    rest = text[text.index(marker) :]
    start = rest.index("```")
    body_start = rest.index("\n", start) + 1
    return rest[body_start : rest.index("```", body_start)].rstrip("\n").split("\n")


def test_readme_sample_output_is_what_the_demo_scan_prints() -> None:
    from configsentry import Config, scan
    from configsentry.output import render

    real = render("table", scan(DEMO, Config()), Config()).split("\n")
    quoted = _block_after("<!-- sample-output -->")
    assert len(quoted) > 30
    # The first two lines carry the path of the machine the README was written on and a duration.
    assert quoted[0].startswith("ConfigSentry ") and quoted[0].endswith("/examples/demo")
    assert quoted[1].startswith("2 files, 4 resources, ") and " rules, " in quoted[1]
    for line in quoted[2:]:
        if line != "...":
            assert line in real, f"README shows a line the scan does not print: {line!r}"
    assert quoted[-1] == real[-2] if real[-1] == "" else quoted[-1] == real[-1], "the result line is the last line"


def test_readme_rule_and_counts_are_real(tmp_path: Path) -> None:
    from collections import Counter

    from configsentry import Config, scan
    from configsentry.engine import load_builtin_rules

    rules = tmp_path / "rules"
    rules.mkdir()
    (rules / "org.yaml").write_text("\n".join(_block_after("<!-- custom-rule -->")) + "\n", encoding="utf-8")
    result = scan(DEMO, Config(rules_dir=str(rules)), strict=True)
    mine = [finding for finding in result.findings if finding.rule_id == "CS-ORG-001"]
    assert [finding.resource for finding in mine] == ["aws_s3_bucket.logs"], "the README's custom rule works"

    text = README.read_text(encoding="utf-8")
    builtin = load_builtin_rules()
    groups = Counter(
        "combined" if rule.combined else "secrets" if rule.id.startswith("CS-SEC") else rule.id.split("-")[1]
        for rule in builtin
    )
    expected = (
        f"{len(builtin)} rules: {groups['AWS']} for AWS in Terraform, {groups['K8S']} for Kubernetes, "
        f"{groups['secrets']} for secrets in either, and\n  {groups['combined']} combined-risk rules"
    )
    assert expected in text
    yaml_rules = sum(1 for rule in builtin if rule.origin.endswith(".yaml"))
    assert f"the {yaml_rules} built-in YAML rules" in text
    for target in (
        "docs/RULES_CATALOG.md",
        "docs/RISK_MODEL.md",
        "docs/OUTPUTS.md",
        "docs/SUPPRESSIONS.md",
        "docs/VALIDATION.md",
        "docs/SECURITY.md",
        "docs/TECHNICAL_DESIGN.md",
        "docs/img/report.png",
        "examples/github-actions.yml",
        "examples/.pre-commit-hooks.yaml",
    ):
        assert f"({target})" in text and (EXAMPLES.parent / target).is_file(), target
