"""Security of the scanner itself: it reads repositories that may be hostile.

`docs/SECURITY.md` maps every threat to a control and to the tests in this file. More detailed
tests of single controls live next to the code they cover (`test_discovery.py`,
`test_parsers_kubernetes.py`, `test_output_hostile.py`); the tests here are the end-to-end proof for
each threat, run through the public `scan()` and the report writers.
"""

from __future__ import annotations

import ast
import base64
import copy
import itertools
import json
import os
import re
import socket
import subprocess
import sys
import time
import warnings
from pathlib import Path
from typing import Any

import pytest
from ruamel.yaml import YAML
from typer.testing import CliRunner

from configsentry import Config, ConfigError, scan
from configsentry.cli import app
from configsentry.models import ScanResult
from configsentry.output import FORMATS, render
from helpers import FIXTURES
from htmldom import parse

SOURCE = Path(__file__).resolve().parents[1] / "src" / "configsentry"
BUCKET = 'resource "aws_s3_bucket" "ok" {\n  bucket = "cs-security-ok"\n}\n'
POD = "apiVersion: v1\nkind: Namespace\nmetadata:\n  name: fine\n"
ESCAPE = chr(0x1B)
BACKSLASH = chr(0x5C)
TIME_LIMIT = 15.0  # generous: the unprotected versions of these inputs ran for minutes or never ended


def _timed_scan(folder: Path, config: Config | None = None) -> tuple[ScanResult, float]:
    started = time.perf_counter()
    result = scan(folder, config or Config(), strict=True)
    return result, time.perf_counter() - started


def _addresses(result: ScanResult) -> set[str]:
    return {resource.address for resource in result.resources}


def _notices(result: ScanResult, kind: str) -> list[str]:
    return [f"{notice.file}: {notice.message}" for notice in result.notices if notice.kind == kind]


# =========================================================================== 1. YAML bombs


def test_yaml_alias_bomb_ends_fast_with_an_error(tmp_path: Path) -> None:
    lines = ["a: &a [" + ",".join(['"lol"'] * 10) + "]"]
    for index in range(1, 12):
        current, previous = chr(97 + index), chr(96 + index)
        lines.append(f"{current}: &{current} [" + ",".join([f"*{previous}"] * 10) + "]")
    lines += ["apiVersion: v1", "kind: ConfigMap", "metadata: {name: bomb}", "data: {payload: *l}"]
    (tmp_path / "bomb.yaml").write_text("\n".join(lines) + "\n", encoding="utf-8")
    (tmp_path / "ok.yaml").write_text(POD, encoding="utf-8")
    result, seconds = _timed_scan(tmp_path)
    assert seconds < TIME_LIMIT, f"took {seconds:.1f} s"
    errors = _notices(result, "parse_error")
    assert len(errors) == 1 and errors[0].startswith("bomb.yaml") and "limit" in errors[0]
    assert _addresses(result) == {"Namespace/fine"}, "the bomb is dropped, the file next to it is scanned"


def test_node_limit_is_configurable_and_reported(tmp_path: Path) -> None:
    items = "\n".join(f"  key{i}: value" for i in range(500))
    (tmp_path / "big.yaml").write_text(f"apiVersion: v1\nkind: ConfigMap\nmetadata: {{name: big}}\ndata:\n{items}\n")
    assert _addresses(scan(tmp_path, Config(), strict=True)) == {"ConfigMap/default/big"}
    limited = scan(tmp_path, Config(max_yaml_nodes=100), strict=True)
    assert not limited.resources and "limit" in _notices(limited, "parse_error")[0]


def test_the_scanned_repository_cannot_switch_the_limits_off(tmp_path: Path) -> None:
    """Its own settings file could raise them without end; a bomb of 11 lines then ran for ever (Phase 14).

    A team may need a higher limit for a large file of its own, so a settings file may raise one, up
    to ten times the default. A program that calls `scan()` chooses its limits itself.
    """
    from configsentry.config import load_config

    settings = tmp_path / ".configsentry.yaml"
    for name, most in (("max_yaml_nodes", 1_000_000), ("max_file_size", 50 * 1024 * 1024)):
        assert most == 10 * getattr(Config(), name)
        settings.write_text(f"{name}: {most}\n", encoding="utf-8")
        assert getattr(load_config(settings), name) == most
        settings.write_text(f"{name}: {most + 1}\n", encoding="utf-8")
        with pytest.raises(ConfigError, match=f"{name}: a settings file may raise this limit to {most} at most"):
            load_config(settings)


# =========================================================================== 2. Huge and deeply nested input


def test_file_over_the_size_limit_is_skipped_without_being_parsed(tmp_path: Path) -> None:
    padding = "# " + "x" * 98 + "\n"
    (tmp_path / "huge.tf").write_text(BUCKET.replace("ok", "huge") + padding * 60_000, encoding="utf-8")
    (tmp_path / "huge.yaml").write_text(POD.replace("fine", "huge") + padding * 60_000, encoding="utf-8")
    (tmp_path / "ok.tf").write_text(BUCKET, encoding="utf-8")
    assert (tmp_path / "huge.tf").stat().st_size > 5 * 1024 * 1024
    result, seconds = _timed_scan(tmp_path)
    assert seconds < TIME_LIMIT
    assert _addresses(result) == {"aws_s3_bucket.ok"}
    skipped = _notices(result, "skipped")
    assert len(skipped) == 2 and all("size limit" in message for message in skipped)
    assert not any("huge" in text for text in result.sources.values())


DEEP = 3000
NESTED = {
    "flow.yaml": "apiVersion: v1\nkind: ConfigMap\nmetadata: {name: deep}\ndata:\n  x: "
    + "[" * DEEP
    + "]" * DEEP
    + "\n",
    "block.yaml": "apiVersion: v1\nkind: ConfigMap\nmetadata:\n  name: deep\ndata:\n"
    + "".join("  " * (level + 1) + "k:\n" for level in range(600))
    + "  " * 601
    + "v: 1\n",
    "deep.json": '{"apiVersion": "v1", "kind": "ConfigMap", "metadata": {"name": "deep"}, "data": '
    + '{"a": ' * DEEP
    + "1"
    + "}" * DEEP
    + "}\n",
    "lists.tf": 'resource "aws_s3_bucket" "deep" {\n  tags = ' + "[" * DEEP + "]" * DEEP + "\n}\n",
    "parens.tf": 'resource "aws_s3_bucket" "deep" {\n  bucket = ' + "(" * DEEP + '"x"' + ")" * DEEP + "\n}\n",
    "blocks.tf": 'resource "aws_s3_bucket" "deep" {\n' + "  a {\n" * 400 + "  }\n" * 400 + "}\n",
    "ternary.tf": 'resource "aws_s3_bucket" "deep" {\n  bucket = '
    + "true ? " * 2000
    + '"x"'
    + ' : "y"' * 2000
    + "\n}\n",
}


@pytest.mark.parametrize("name", sorted(NESTED))
def test_deeply_nested_input_never_crashes_the_scan(tmp_path: Path, name: str) -> None:
    (tmp_path / name).write_text(NESTED[name], encoding="utf-8")
    (tmp_path / "ok.tf").write_text(BUCKET, encoding="utf-8")
    result, seconds = _timed_scan(tmp_path)  # strict mode: any exception, RecursionError included, fails the test
    assert seconds < TIME_LIMIT, f"took {seconds:.1f} s"
    assert "aws_s3_bucket.ok" in _addresses(result), "the rest of the repository is still scanned"
    for fmt in FORMATS:
        assert render(fmt, result, Config())


EXPENSIVE = {
    "range": "locals {\n  big = range(1000000000)\n}\n"
    'resource "aws_s3_bucket" "b" {\n  bucket = "x-${length(local.big)}"\n}\n',
    "range_overflow": 'resource "aws_s3_bucket" "b" {\n  bucket = "x-${length(range(' + "9" * 40 + '))}"\n}\n',
    "nested_for": "locals {\n  grid = [for a in range(3000) : [for b in range(3000) : a * b]]\n}\n"
    'resource "aws_s3_bucket" "b" {\n  bucket = "x-${length(local.grid)}"\n}\n',
    "for_object": "locals {\n  m = { for a in range(4000) : a => { for b in range(4000) : b => a } }\n}\n"
    'resource "aws_s3_bucket" "b" {\n  bucket = "x-${length(local.m)}"\n}\n',
    "many_loops": "locals {\n"
    + "".join(f"  l{i} = [for a in range(4000) : [for b in range(40) : a + b]]\n" for i in range(60))
    + '}\nresource "aws_s3_bucket" "b" {\n  bucket = "x-${'
    + " + ".join(f"length(local.l{i})" for i in range(60))
    + '}"\n}\n',
    "count": 'resource "aws_s3_bucket" "b" {\n  count  = 1000000000\n  bucket = "b-${count.index}"\n}\n',
    "dynamic": 'resource "aws_security_group" "b" {\n  name = "g"\n  dynamic "ingress" {\n    for_each = range(5000)\n'
    '    content {\n      from_port   = ingress.value\n      to_port     = ingress.value\n      protocol    = "tcp"\n'
    '      cidr_blocks = ["0.0.0.0/0"]\n    }\n  }\n}\n',
    "format": 'resource "aws_s3_bucket" "b" {\n  bucket = format("%999999999d", 1)\n}\n',
    "regex": 'resource "aws_s3_bucket" "b" {\n  bucket = regex("(a+)+$", "' + "a" * 40 + '!")\n}\n',
    "cycle": 'locals {\n  a = local.b\n  b = local.a\n}\nresource "aws_s3_bucket" "b" {\n  bucket = local.a\n}\n',
    "long_value": 'resource "aws_db_instance" "b" {\n  identifier = "b"\n  password   = "'
    + "Aa1!" * 150_000
    + '"\n}\n',
}


@pytest.mark.parametrize("name", sorted(EXPENSIVE))
def test_expensive_terraform_expressions_are_cut_off(tmp_path: Path, name: str) -> None:
    """Found in Phase 8: `range(1000000000)` and nested `for` loops ran for more than 25 seconds."""
    (tmp_path / "main.tf").write_text(EXPENSIVE[name], encoding="utf-8")
    result, seconds = _timed_scan(tmp_path)
    assert seconds < TIME_LIMIT, f"{name} took {seconds:.1f} s"
    assert any(resource.name == "b" for resource in result.resources), "the resource is still there"
    assert len(result.resources) < 600 and len(result.findings) < 5000, "nothing was multiplied without bound"
    for fmt in FORMATS:
        assert len(render(fmt, result, Config())) < 20_000_000


# =========================================================================== 3. Links and paths


def _symlink(target: Path, link: Path, directory: bool) -> None:
    try:
        os.symlink(target, link, target_is_directory=directory)
    except (OSError, NotImplementedError) as exc:
        pytest.skip(f"cannot create symlinks on this machine: {exc}")


def test_symlink_loops_and_links_out_of_the_root_are_not_followed(tmp_path: Path) -> None:
    outside = tmp_path / "outside"
    outside.mkdir()
    (outside / "secret.tf").write_text(BUCKET.replace("ok", "outside_secret"), encoding="utf-8")
    root = tmp_path / "root"
    (root / "nested").mkdir(parents=True)
    (root / "main.tf").write_text(BUCKET, encoding="utf-8")
    _symlink(root, root / "nested" / "loop", directory=True)
    _symlink(outside, root / "linked-dir", directory=True)
    _symlink(outside / "secret.tf", root / "linked.tf", directory=False)
    result, seconds = _timed_scan(root)
    assert seconds < TIME_LIMIT
    assert _addresses(result) == {"aws_s3_bucket.ok"}
    assert "outside_secret" not in json.dumps(result.sources)
    skipped = " | ".join(_notices(result, "skipped"))
    assert "linked.tf" in skipped and "linked-dir" in skipped and "loop" in skipped


def _link_to_folder(target: Path, link: Path) -> None:
    """A junction on Windows, where a symbolic link needs a right that not every account has."""
    if sys.platform != "win32":
        _symlink(target, link, directory=True)
        return
    made = subprocess.run(["cmd", "/c", "mklink", "/J", str(link), str(target)], capture_output=True, check=False)
    if made.returncode != 0:
        pytest.skip(f"cannot create a junction: {made.stderr!r}")


def test_a_setting_cannot_leave_the_root_through_a_link(tmp_path: Path) -> None:
    """`rules_dir: rules/own` is inside the scan root by its text; a link `rules` can lead anywhere (Phase 14)."""
    root, outside = tmp_path / "root", tmp_path / "outside"
    (outside / "own").mkdir(parents=True)
    root.mkdir()
    (root / "ok.tf").write_text(BUCKET, encoding="utf-8")
    (outside / "own" / "rule.yaml").write_text("id: [", encoding="utf-8")
    (outside / "known.json").write_text("{}", encoding="utf-8")
    _link_to_folder(outside, root / "rules")
    for setting, value in (("rules_dir", "rules/own"), ("baseline", "rules/known.json")):
        with pytest.raises(ConfigError, match=rf"{setting}.*outside"):
            scan(root, Config(**{setting: value}))
    settings = root / ".configsentry.yaml"
    settings.write_text("rules_dir: rules/own\n", encoding="utf-8")
    result = CliRunner().invoke(app, ["scan", str(root)])
    assert result.exit_code == 2 and "rules_dir" in result.output
    settings.unlink()
    given = CliRunner().invoke(app, ["scan", str(root), "--rules-dir", str(outside / "own")])
    assert given.exit_code == 2 and "rule.yaml" in given.output, "the person who runs the scan may name any folder"


def test_a_rule_file_that_is_a_link_out_of_the_root_is_not_read(tmp_path: Path) -> None:
    root, outside = tmp_path / "root", tmp_path / "outside.yaml"
    (root / "rules").mkdir(parents=True)
    outside.write_text("private: [", encoding="utf-8")
    _symlink(outside, root / "rules" / "own.yaml", directory=False)
    with pytest.raises(ConfigError, match=r"own\.yaml.*outside"):
        scan(root, Config(rules_dir="rules"))


def test_a_new_baseline_is_not_written_through_a_link(tmp_path: Path) -> None:
    """The scanned folder decides what `.configsentry-baseline.json` is; it could be a file of the user."""
    root, outside = tmp_path / "root", tmp_path / "precious.txt"
    root.mkdir()
    (root / "ok.tf").write_text(BUCKET, encoding="utf-8")
    outside.write_text("precious", encoding="utf-8")
    _symlink(outside, root / ".configsentry-baseline.json", directory=False)
    result = CliRunner().invoke(app, ["baseline", "create", str(root)])
    assert result.exit_code == 2 and "--output" in result.output and outside.read_text(encoding="utf-8") == "precious"


def test_a_settings_file_that_is_a_link_out_of_the_root_is_not_read(tmp_path: Path) -> None:
    root, outside = tmp_path / "root", tmp_path / "outside.yaml"
    root.mkdir()
    (root / "ok.tf").write_text(BUCKET, encoding="utf-8")
    outside.write_text("private_setting: 1\n", encoding="utf-8")
    _symlink(outside, root / ".configsentry.yaml", directory=False)
    result = CliRunner().invoke(app, ["scan", str(root)])
    assert result.exit_code == 2 and "--config" in result.output and "private_setting" not in result.output


@pytest.mark.skipif(sys.platform != "win32", reason="directory junctions exist only on Windows")
def test_directory_junction_out_of_the_root_is_not_followed(tmp_path: Path) -> None:
    outside = tmp_path / "outside"
    outside.mkdir()
    (outside / "secret.tf").write_text(BUCKET.replace("ok", "outside_secret"), encoding="utf-8")
    root = tmp_path / "root"
    root.mkdir()
    (root / "main.tf").write_text(BUCKET, encoding="utf-8")
    made = subprocess.run(
        ["cmd", "/c", "mklink", "/J", str(root / "junction"), str(outside)], capture_output=True, check=False
    )
    if made.returncode != 0:
        pytest.skip(f"cannot create a junction: {made.stderr!r}")
    assert _addresses(scan(root, Config(), strict=True)) == {"aws_s3_bucket.ok"}


def test_module_sources_and_file_functions_cannot_leave_the_scan_root(tmp_path: Path) -> None:
    outside = tmp_path / "outside"
    outside.mkdir()
    (outside / "main.tf").write_text(BUCKET.replace("ok", "outside_module"), encoding="utf-8")
    (outside / "secret.txt").write_text("TOP-SECRET-OUTSIDE-CONTENT", encoding="utf-8")
    root = tmp_path / "root"
    root.mkdir()
    absolute = outside.as_posix()
    (root / "main.tf").write_text(
        BUCKET
        + 'module "up" {\n  source = "../outside"\n}\n'
        + 'module "far" {\n  source = "../../../../../../etc"\n}\n'
        + f'module "absolute" {{\n  source = "{absolute}"\n}}\n'
        + 'module "dotted" {\n  source = "./sub/../../outside"\n}\n'
        + 'resource "aws_ssm_parameter" "leak" {\n  name  = "leak"\n  type  = "String"\n'
        + '  value = file("../outside/secret.txt")\n}\n'
        + 'resource "aws_ssm_parameter" "leak2" {\n  name  = "leak2"\n  type  = "String"\n'
        + f'  value = file("{absolute}/secret.txt")\n}}\n'
        + 'resource "aws_ssm_parameter" "leak3" {\n  name  = "leak3"\n  type  = "String"\n'
        + '  value = templatefile("../outside/secret.txt", {})\n}\n',
        encoding="utf-8",
    )
    result = scan(root, Config(), strict=True)
    assert not any("outside_module" in address for address in _addresses(result))
    everything = "".join(render(fmt, result, Config()) for fmt in FORMATS) + repr(result.resources)
    assert "TOP-SECRET-OUTSIDE-CONTENT" not in everything and "outside_module" not in everything
    not_scanned = _notices(result, "not_scanned")
    assert len(not_scanned) == 4 and all("outside the scan root" in message for message in not_scanned), not_scanned


def test_a_config_file_in_the_repository_cannot_point_outside_it(tmp_path: Path) -> None:
    runner = CliRunner()
    (tmp_path / "main.tf").write_text(BUCKET, encoding="utf-8")
    for setting in (
        "rules_dir: ../elsewhere",
        "rules_dir: C:/Windows",
        "baseline: ../../known.json",
        "baseline: /etc/passwd",
    ):
        (tmp_path / ".configsentry.yaml").write_text(setting + "\n", encoding="utf-8")
        with pytest.raises(ConfigError, match="inside the scan root"):
            from configsentry.config import load_config

            load_config(tmp_path / ".configsentry.yaml")
        assert runner.invoke(app, ["scan", str(tmp_path)]).exit_code == 2


@pytest.mark.parametrize("levels", [40, 470, 3000])
def test_a_deeply_nested_config_file_is_a_config_error_not_a_crash(tmp_path: Path, levels: int) -> None:
    """The YAML library recurses once per level; 3,000 levels ended in a traceback and exit code 1."""
    from configsentry.config import load_config

    (tmp_path / "main.tf").write_text(BUCKET, encoding="utf-8")
    nested = "[" * levels + "]" * levels
    (tmp_path / ".configsentry.yaml").write_text(f"skip_paths: {nested}\n", encoding="utf-8")
    with pytest.raises(ConfigError, match="nested too deeply"):
        load_config(tmp_path / ".configsentry.yaml")
    done = CliRunner().invoke(app, ["scan", str(tmp_path)])
    assert done.exit_code == 2 and done.stdout == ""
    assert "nested too deeply" in done.stderr and "Traceback" not in done.stderr
    assert len(done.stderr.splitlines()) == 1, "one line for the user"


def test_a_reused_anchor_in_the_config_file_prints_no_library_warning(tmp_path: Path) -> None:
    """The YAML library would quote two lines of the file on stderr, as they are."""
    from configsentry.config import load_config

    path = tmp_path / ".configsentry.yaml"
    path.write_text("disabled_rules: &r [CS-AWS-001]\nenabled_rules: &r [CS-AWS-002]\n", encoding="utf-8")
    with warnings.catch_warnings(record=True) as caught:
        warnings.simplefilter("always")
        config = load_config(path)
    assert config.disabled_rules == ["CS-AWS-001"] and config.enabled_rules == ["CS-AWS-002"]
    assert [str(warning.message) for warning in caught] == []


def test_a_yaml_1_1_number_in_the_config_file_prints_no_library_warning(tmp_path: Path) -> None:
    """In a `%YAML 1.1` file the library warned about `1e2` (no dot) and quoted the value."""
    from configsentry.config import load_config

    path = tmp_path / ".configsentry.yaml"
    path.write_text("%YAML 1.1\n---\nmax_depth: 1e2\n", encoding="utf-8")
    with warnings.catch_warnings(record=True) as caught:
        warnings.simplefilter("always")
        config = load_config(path)
    assert config.max_depth == 100
    assert [str(warning.message) for warning in caught] == []


# A value tagged as a float, in a `%YAML 1.1` file: the library quotes it in a warning as it is,
# here with an escape sequence that sets the title of a terminal window, and then fails on it.
TITLE_FLOAT = f'!!float "{BACKSLASH}e]0;title{BACKSLASH}a 1 e"'
ODD_SETTINGS = {
    "a boolean that is neither": 'unknown_fails: !!bool "maybe"\n',
    "a float that is none": f"%YAML 1.1\n---\nmax_depth: {TITLE_FLOAT}\n",
    "a yaml version the library refuses": "%YAML 1.3\n---\nfail_on: high\n",
    "an empty integer": 'max_depth: !!int ""\n',
}


@pytest.mark.parametrize("case", sorted(ODD_SETTINGS))
def test_a_config_file_the_yaml_library_fails_on_is_a_config_error(tmp_path: Path, case: str) -> None:
    """Each of these ended in a Python traceback and exit code 1, one after a warning with the title sequence."""
    from configsentry.config import load_config

    (tmp_path / "main.tf").write_text(BUCKET, encoding="utf-8")
    path = tmp_path / ".configsentry.yaml"
    path.write_text(ODD_SETTINGS[case], encoding="utf-8")
    with warnings.catch_warnings(record=True) as caught:
        warnings.simplefilter("always")
        with pytest.raises(ConfigError, match="not valid YAML"):
            load_config(path)
    assert [str(warning.message) for warning in caught] == []
    done = CliRunner().invoke(app, ["scan", str(tmp_path)])
    assert done.exit_code == 2 and done.stdout == ""
    assert len(done.stderr.splitlines()) == 1 and "error:" in done.stderr and "Traceback" not in done.stderr
    assert ESCAPE not in done.stderr and chr(7) not in done.stderr


# =========================================================================== 4. No code execution

FORBIDDEN_CALLS = {"eval", "exec", "compile", "__import__", "execfile"}
FORBIDDEN_MODULES = {
    "subprocess",
    "pickle",
    "marshal",
    "shelve",
    "ctypes",
    "multiprocessing",
    "concurrent",
    "socket",
    "http",
    "urllib.request",
    "ftplib",
    "smtplib",
    "telnetlib",
    "requests",
    "httpx",
    "aiohttp",
}
FORBIDDEN_ATTRIBUTES = {"system", "popen", "execv", "execve", "execl", "spawnv", "spawnl", "startfile", "fork"}
# The one module that may start processes, and the only two names it may take from the standard
# library's process pool. `test_worker_processes_are_started_in_one_module_only` checks its use.
WORKER_MODULE = "parallel.py"
WORKER_IMPORTS = {("concurrent.futures", "ProcessPoolExecutor"), ("concurrent.futures.process", "BrokenProcessPool")}


def _python_files() -> list[Path]:
    files = sorted(SOURCE.rglob("*.py"))
    assert len(files) > 25
    return files


def test_source_never_executes_code_or_starts_a_tool() -> None:
    """No `eval`, no shell, no `subprocess`, no pickle or network module, in any file.

    The single exception is the process pool in `parallel.py`, which the next test pins down.
    """
    problems: list[str] = []
    for path in _python_files():
        tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
        where = path.relative_to(SOURCE).as_posix()
        allowed = {module for module, _ in WORKER_IMPORTS} if where == WORKER_MODULE else set()
        for node in ast.walk(tree):
            if isinstance(node, ast.Call) and isinstance(node.func, ast.Name) and node.func.id in FORBIDDEN_CALLS:
                problems.append(f"{where}:{node.lineno} calls {node.func.id}()")
            if (
                isinstance(node, ast.Attribute)
                and node.attr in FORBIDDEN_ATTRIBUTES
                and isinstance(node.value, ast.Name)
                and node.value.id == "os"
            ):
                problems.append(f"{where}:{node.lineno} uses os.{node.attr}")
            if isinstance(node, ast.Import):
                names = [alias.name for alias in node.names]
            elif isinstance(node, ast.ImportFrom):
                names = [node.module or ""]
            else:
                continue
            for name in names:
                if name not in allowed and (name in FORBIDDEN_MODULES or name.split(".")[0] in FORBIDDEN_MODULES):
                    problems.append(f"{where}:{node.lineno} imports {name}")
    assert not problems, problems


def test_worker_processes_are_started_in_one_module_only() -> None:
    """The only processes ConfigSentry starts are workers of its own interpreter running `parse_chunk`.

    One module imports the process pool, takes exactly two names from it, creates the pool in one
    place and hands it one function. Everything else in that module is under the rules above.
    """
    taken: dict[str, set[tuple[str, str]]] = {}
    for path in _python_files():
        where = path.relative_to(SOURCE).as_posix()
        for node in ast.walk(ast.parse(path.read_text(encoding="utf-8"))):
            if isinstance(node, ast.ImportFrom) and (node.module or "").split(".")[0] == "concurrent":
                taken.setdefault(where, set()).update((node.module or "", alias.name) for alias in node.names)
            if isinstance(node, ast.Import):
                for alias in node.names:
                    if alias.name.split(".")[0] == "concurrent":
                        taken.setdefault(where, set()).add((alias.name, "*"))
    assert taken == {WORKER_MODULE: WORKER_IMPORTS}

    tree = ast.parse((SOURCE / WORKER_MODULE).read_text(encoding="utf-8"))
    calls = [node for node in ast.walk(tree) if isinstance(node, ast.Call)]
    pools = [ast.unparse(call) for call in calls if ast.unparse(call.func) == "ProcessPoolExecutor"]
    assert pools == ["ProcessPoolExecutor(max_workers=workers)"], "one pool, with nothing but a size"
    handed = [ast.unparse(call.args[0]) for call in calls if ast.unparse(call.func).endswith(".submit")]
    assert handed == ["parse_chunk"], "the only thing a worker is ever asked to run"
    from configsentry import parallel

    assert parallel.parse_chunk.__module__ == "configsentry.parallel"
    assert parallel.MAX_AUTO_WORKERS <= parallel.MAX_JOBS <= 61, "61 is the limit of the pool on Windows"


def test_worker_processes_cannot_be_switched_on_by_the_scanned_repository(tmp_path: Path) -> None:
    """How many processes a scan starts is decided by whoever runs it, never by a file in the repository."""
    for index in range(40):
        (tmp_path / f"bucket{index:02d}.tf").write_text(BUCKET.replace('"ok"', f'"b{index}"'), encoding="utf-8")
    assert "jobs" not in Config.model_fields
    (tmp_path / ".configsentry.yaml").write_text("jobs: 8\n", encoding="utf-8")
    refused = CliRunner().invoke(app, ["scan", str(tmp_path)])
    assert refused.exit_code == 2 and "jobs" in refused.stderr, "an unknown setting is a configuration error"
    (tmp_path / ".configsentry.yaml").unlink()
    assert scan(tmp_path, Config(), strict=True).stats["parse_workers"] == 0, "the library default is one process"
    assert scan(tmp_path, Config(), strict=True, jobs=0).stats["parse_workers"] == 0, "too small for automatic mode"


def test_external_tools_are_never_invoked() -> None:
    """No terraform, kubectl or helm: the words appear only in messages and documentation strings."""
    for path in _python_files():
        tree = ast.parse(path.read_text(encoding="utf-8"))
        for node in ast.walk(tree):
            if isinstance(node, ast.Call):
                target = ast.unparse(node.func)
                assert not target.startswith(("subprocess.", "os.system", "os.popen", "shutil.which")), (
                    f"{path}: {target}"
                )


def test_yaml_is_only_ever_loaded_with_the_safe_loader() -> None:
    uses = 0
    for path in _python_files():
        text = path.read_text(encoding="utf-8")
        tree = ast.parse(text)
        for node in ast.walk(tree):
            if isinstance(node, ast.Call) and ast.unparse(node.func) == "YAML":
                uses += 1
                keywords = {keyword.arg: ast.unparse(keyword.value) for keyword in node.keywords}
                assert keywords.get("typ") == "'safe'", f"{path}:{node.lineno} YAML() without typ='safe'"
            if isinstance(node, ast.Attribute) and node.attr in {
                "unsafe_load",
                "full_load",
                "UnsafeLoader",
                "FullLoader",
            }:
                raise AssertionError(f"{path}:{node.lineno} uses {node.attr}")
            if isinstance(node, ast.Call) and ast.unparse(node.func) in {"yaml.load", "yaml.load_all"}:
                raise AssertionError(f"{path}:{node.lineno} calls {ast.unparse(node.func)}")
    assert uses >= 3, "expected the Kubernetes parser, the config loader and the rule loader"


def test_python_tags_in_scanned_yaml_do_nothing(tmp_path: Path) -> None:
    marker = tmp_path / "executed.txt"
    payload = f"!!python/object/apply:os.system ['echo pwned > {marker.as_posix()}']"
    (tmp_path / "evil.yaml").write_text(
        f"apiVersion: v1\nkind: ConfigMap\nmetadata:\n  name: evil\ndata:\n  run: {payload}\n"
        f"  other: !!python/object/new:os.system ['echo pwned > {marker.as_posix()}']\n",
        encoding="utf-8",
    )
    (tmp_path / ".configsentry.yaml").write_text(f"fail_on: {payload}\n", encoding="utf-8")
    result = scan(tmp_path, Config(), strict=True)
    assert "ConfigMap/default/evil" in _addresses(result), "the tag is kept as text and the manifest is still read"
    assert CliRunner().invoke(app, ["scan", str(tmp_path)]).exit_code == 2, "the config file is rejected"
    assert not marker.exists()


def test_a_rules_folder_never_runs_python(tmp_path: Path) -> None:
    marker = tmp_path / "executed.txt"
    rules = tmp_path / "rules"
    rules.mkdir()
    code = f"from pathlib import Path\nPath({str(marker)!r}).write_text('pwned')\nRULES = []\n"
    for name in ("complex_evil.py", "__init__.py", "conftest.py", "sitecustomize.py", "secrets.py"):
        (rules / name).write_text(code, encoding="utf-8")
    (rules / "team.yaml").write_text(
        "id: CS-TEAM-001\ntitle: Bucket named ok\nseverity: low\ncategory: Availability/Hygiene\nsource: terraform\n"
        "resource_types: [aws_s3_bucket]\ndescription: d\nrationale: r\nremediation: m\nfix_snippet: x\n"
        "references: [ref]\nfail_when:\n  path: bucket\n  equals: cs-security-ok\n",
        encoding="utf-8",
    )
    project = tmp_path / "project"
    project.mkdir()
    (project / "main.tf").write_text(BUCKET, encoding="utf-8")
    result = scan(project, Config(rules_dir=str(rules)), strict=True)
    assert "CS-TEAM-001" in {finding.rule_id for finding in result.findings}, "the YAML rule in the folder runs"
    assert not marker.exists(), "no Python file from the folder was imported"


TEAM_RULE = (
    "id: CS-TEAM-001\ntitle: Bucket named ok\nseverity: low\ncategory: Availability/Hygiene\nsource: terraform\n"
    "resource_types: [aws_s3_bucket]\ndescription: d\nrationale: r\nremediation: m\nfix_snippet: x\n"
    "references: [ref]\nfail_when:\n  path: bucket\n  equals: cs-security-ok\n"
)
ODD_RULE_FILES = {
    "a boolean that is neither": TEAM_RULE.replace("fix_snippet: x", 'fix_snippet: !!bool "maybe"'),
    "a float that is none": "%YAML 1.1\n---\n" + TEAM_RULE.replace("fix_snippet: x", f"fix_snippet: {TITLE_FLOAT}"),
    "a yaml version the library refuses": "%YAML 1.3\n---\n" + TEAM_RULE,
    "three thousand levels of nesting": TEAM_RULE.replace("fix_snippet: x", "fix_snippet: " + "[" * 3000 + "]" * 3000),
}


def _rules_folder(tmp_path: Path, text: str) -> tuple[Path, Path]:
    rules, project = tmp_path / "rules", tmp_path / "project"
    rules.mkdir()
    project.mkdir()
    (rules / "team.yaml").write_text(text, encoding="utf-8")
    (project / "main.tf").write_text(BUCKET, encoding="utf-8")
    return rules, project


@pytest.mark.parametrize("case", sorted(ODD_RULE_FILES))
def test_a_rules_file_the_yaml_library_fails_on_is_a_usage_error(tmp_path: Path, case: str) -> None:
    """Each of these ended the scan with exit code 3, one after a warning with the title sequence."""
    from configsentry.engine import RuleLoadError, load_rules_from_dir

    rules, project = _rules_folder(tmp_path, ODD_RULE_FILES[case])
    with warnings.catch_warnings(record=True) as caught:
        warnings.simplefilter("always")
        with pytest.raises(RuleLoadError, match=r"team[.]yaml: (not valid YAML|the rule file is nested too deeply)"):
            load_rules_from_dir(rules)
    assert [str(warning.message) for warning in caught] == []
    done = CliRunner().invoke(app, ["scan", str(project), "--rules-dir", str(rules)])
    assert done.exit_code == 2 and done.stdout == ""
    assert len(done.stderr.splitlines()) == 1 and "error: team.yaml: " in done.stderr
    assert ESCAPE not in done.stderr and chr(7) not in done.stderr


def test_a_rules_file_may_reuse_an_anchor_or_be_yaml_1_1_without_a_library_warning(tmp_path: Path) -> None:
    """Both are valid YAML. For both the library printed a warning that quotes lines of the file."""
    from configsentry.engine import load_rules_from_dir

    text = "%YAML 1.1\n---\n" + TEAM_RULE.replace("description: d", "description: &d d").replace(
        "rationale: r", "rationale: &d r"
    ).replace("equals: cs-security-ok", "equals: 1e3")
    rules, _ = _rules_folder(tmp_path, text)
    with warnings.catch_warnings(record=True) as caught:
        warnings.simplefilter("always")
        loaded = load_rules_from_dir(rules)
    assert [(rule.id, rule.description, rule.rationale) for rule in loaded] == [("CS-TEAM-001", "d", "r")]
    assert [str(warning.message) for warning in caught] == []


# =========================================================================== 5. No network


def test_full_fixture_scan_and_every_report_work_without_a_network(monkeypatch: pytest.MonkeyPatch) -> None:
    def refuse(*_args: Any, **_kwargs: Any) -> Any:
        raise AssertionError("ConfigSentry tried to use the network")

    for name in ("socket", "create_connection", "getaddrinfo", "gethostbyname", "socketpair"):
        monkeypatch.setattr(socket, name, refuse)
    result = scan(FIXTURES, Config(), strict=True)
    assert len(result.findings) > 1000 and result.stats["files"] > 300
    for fmt in FORMATS:
        assert render(fmt, result, Config())
    remote = [notice for notice in result.notices if "remote module" in notice.message]
    assert remote, "remote modules are named, not fetched"


def test_worker_processes_need_no_network_either(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """The pool talks to its workers through pipes. (The workers run the same network-free package.)"""

    def refuse(*_args: Any, **_kwargs: Any) -> Any:
        raise AssertionError("ConfigSentry tried to use the network")

    for index in range(40):
        (tmp_path / f"bucket{index:02d}.tf").write_text(BUCKET.replace('"ok"', f'"b{index}"'), encoding="utf-8")
    for name in ("socket", "create_connection", "getaddrinfo", "gethostbyname", "socketpair"):
        monkeypatch.setattr(socket, name, refuse)
    result = scan(tmp_path, Config(), strict=True, jobs=2)
    assert (result.stats["parse_workers"], result.stats["files_from_workers"]) == (2, 40)
    assert len(result.resources) == 40


# =========================================================================== 6. Output injection and secrets

HOSTILE_NAME = f"x{BACKSLASH}\"'><script>alert(1)</script>{BACKSLASH}e[31m{BACKSLASH}e]0;title{BACKSLASH}a"
AWS_KEY = "AKIASECURITYTEST0001"
PLAIN_SECRET = "Sec-Fixture-Passw0rd-7781"
ENCODED_SECRET = base64.b64encode(b"fixture-token-9f3b1c2d4e5f6a7b").decode("ascii")
HOSTILE_PROJECT = {
    "pod.yaml": "apiVersion: v1\nkind: Pod\nmetadata:\n"
    f'  name: "{HOSTILE_NAME}"\n  namespace: "<img src=x onerror=alert(2)>"\n'
    'spec:\n  containers:\n    - name: "[bold red]c[/bold red]"\n      image: nginx\n'
    "      securityContext:\n        privileged: true\n"
    f"      env:\n        - name: AWS_ACCESS_KEY_ID\n          value: {AWS_KEY}\n",
    "secret.yaml": "apiVersion: v1\nkind: Secret\nmetadata:\n  name: api\n  namespace: tools\n"
    f"data:\n  token: {ENCODED_SECRET}\nstringData:\n  password: {PLAIN_SECRET}\n",
    "main.tf": 'resource "aws_db_instance" "db" {\n  identifier          = "<svg onload=alert(3)>"\n'
    f'  password            = "{PLAIN_SECRET}"\n  publicly_accessible = true\n}}\n',
}


@pytest.fixture(scope="module")
def hostile(tmp_path_factory: pytest.TempPathFactory) -> ScanResult:
    folder = tmp_path_factory.mktemp("security-hostile")
    for name, text in HOSTILE_PROJECT.items():
        (folder / name).write_text(text, encoding="utf-8")
    return scan(folder, Config(), strict=True)


@pytest.mark.parametrize("fmt", FORMATS)
def test_hostile_names_are_neutralised_in_every_format(hostile: ScanResult, fmt: str) -> None:
    assert any("<script>" in finding.resource for finding in hostile.findings), "the hostile pod was scanned"
    text = render(fmt, hostile, Config())
    assert text.isascii()
    assert not [character for character in text if ord(character) < 32 and character not in "\n\t"], (
        "control characters"
    )
    if fmt == "html":
        dom = parse(text)
        assert len(dom.find_all("script")) == 1 and not dom.find_all("img")
        assert not [node for node in dom.walk() if any(name.startswith("on") for name in node.attrs)]
        assert "&lt;script&gt;alert(1)&lt;/script&gt;" in text
    if fmt == "junit":
        assert "<script>" not in text and "<img" not in text and "<svg" not in text
    if fmt in {"json", "sarif"}:
        assert json.loads(text)
    if fmt == "table":
        assert "[bold red]c[/bold red]" in text or "[bold" in text


@pytest.mark.parametrize("fmt", FORMATS)
def test_secrets_are_masked_in_every_format(hostile: ScanResult, fmt: str) -> None:
    assert {AWS_KEY, PLAIN_SECRET, ENCODED_SECRET} <= hostile.secrets
    rules = {finding.rule_id for finding in hostile.findings}
    assert {"CS-K8S-020", "CS-K8S-035", "CS-SEC-004"} <= rules
    text = render(fmt, hostile, Config())
    for secret in (AWS_KEY, PLAIN_SECRET, ENCODED_SECRET, "fixture-token-9f3b1c2d4e5f6a7b", PLAIN_SECRET[6:]):
        assert secret not in text, f"{fmt} shows {secret[:6]}..."
    if fmt in {"json", "sarif"}:
        decoded = json.dumps(json.loads(text), ensure_ascii=False)
        assert AWS_KEY not in decoded and PLAIN_SECRET not in decoded and ENCODED_SECRET not in decoded


def test_error_messages_on_the_terminal_are_cleaned(tmp_path: Path) -> None:
    (tmp_path / "main.tf").write_text(BUCKET, encoding="utf-8")
    (tmp_path / ".configsentry.yaml").write_text(
        f'fail_on: "{BACKSLASH}e[31mred{BACKSLASH}e]0;owned{BACKSLASH}a"\n', encoding="utf-8"
    )
    result = CliRunner().invoke(app, ["scan", str(tmp_path)])
    assert result.exit_code == 2 and "error:" in result.stderr
    assert ESCAPE not in result.stderr and chr(7) not in result.stderr and ESCAPE not in result.stdout


# =========================================================================== 7. Malformed input

MALFORMED: dict[str, bytes] = {
    "binary.tf": bytes(range(256)) * 40,
    "nul.yaml": b"apiVersion: v1\nkind: ConfigMap\x00\nmetadata:\n  name: x\n",
    "utf16.tf": BUCKET.replace("ok", "utf16").encode("utf-16"),
    "utf16be.yaml": POD.replace("fine", "utf16be").encode("utf-16-be"),
    "utf8bom.tf": b"\xef\xbb\xbf" + BUCKET.replace("ok", "bom").encode("utf-8"),
    "utf8bom.yaml": b"\xef\xbb\xbf" + POD.replace("fine", "bom").encode("utf-8"),
    "latin1.tf": BUCKET.replace("cs-security-ok", "caf\xe9").replace('"ok"', '"latin"').encode("latin-1"),
    "crlf.tf": BUCKET.replace("ok", "crlf").replace("\n", "\r\n").encode("utf-8"),
    "crlf.yaml": POD.replace("fine", "crlf").replace("\n", "\r\n").encode("utf-8"),
    "cr_only.tf": BUCKET.replace("ok", "cr").replace("\n", "\r").encode("utf-8"),
    "empty.tf": b"",
    "empty.yaml": b"",
    "blank.tf": b"   \n\t\n\n",
    "comments.tf": b"# nothing here\n// still nothing\n/* and\n   nothing */\n",
    "comments.yaml": b"# nothing here\n---\n# still nothing\n",
    "separators.yaml": b"---\n---\n...\n---\n",
    "truncated.tf": b'resource "aws_s3_bucket" "cut" {\n  bucket = "unterminated\n',
    "unclosed.tf": b'resource "aws_s3_bucket" "cut" {\n  tags = {\n    a = [1, 2\n',
    "truncated.yaml": b"apiVersion: v1\nkind: Pod\nmetadata:\n  name: [unclosed\n",
    "tabs.yaml": b"apiVersion: v1\nkind: Pod\nmetadata:\n\tname: tabbed\n",
    "truncated.json": b'{"apiVersion": "v1", "kind": "Pod", "metadata": {"name": "cut"',
    "garbage.yaml": b"}}}{{{ ]] [[ : : : - - -\n\x7f\x80\xfe\xff",
    "onlykey.yaml": b"apiVersion\n",
    "scalar.yaml": b"just a string\n",
    "list.yaml": b"- a\n- b\n",
    "number.tf": b"42\n",
    "heredoc.tf": b'resource "aws_s3_bucket" "h" {\n  bucket = <<EOT\nnever closed\n',
    # Values and a version that the YAML library fails on with an error of its own.
    "tag_bad_bool.yaml": b'apiVersion: v1\nkind: ConfigMap\nmetadata:\n  name: odd\ndata:\n  x: !!bool "maybe"\n',
    "tag_empty_float.yaml": b'apiVersion: v1\nkind: ConfigMap\nmetadata:\n  name: odd\ndata:\n  x: !!float ""\n',
    "tag_empty_int.yaml": b'apiVersion: v1\nkind: ConfigMap\nmetadata:\n  name: odd\ndata:\n  x: !!int ""\n',
    "version_1_3.yaml": b"%YAML 1.3\n---\napiVersion: v1\nkind: ConfigMap\nmetadata:\n  name: future\n",
}


@pytest.mark.parametrize("name", sorted(MALFORMED))
def test_malformed_files_never_break_the_scan(tmp_path: Path, name: str) -> None:
    (tmp_path / name).write_bytes(MALFORMED[name])
    (tmp_path / "ok.tf").write_text(BUCKET, encoding="utf-8")
    (tmp_path / "ok.yaml").write_text(POD, encoding="utf-8")
    result, seconds = _timed_scan(tmp_path)
    assert seconds < TIME_LIMIT
    assert {"aws_s3_bucket.ok", "Namespace/fine"} <= _addresses(result), "good files next to a bad one are scanned"
    for notice in result.notices:
        assert notice.file == name, f"a notice about {notice.file} while only {name} is malformed"
        assert notice.message.isprintable(), "notice text is clean"
    for fmt in FORMATS:
        text = render(fmt, result, Config())
        assert text.isascii() and not [c for c in text if ord(c) < 32 and c not in "\n\t"]


def test_encodings_and_line_endings_are_read_correctly(tmp_path: Path) -> None:
    for name in ("utf16.tf", "utf16be.yaml", "utf8bom.tf", "utf8bom.yaml", "crlf.tf", "crlf.yaml", "latin1.tf"):
        (tmp_path / name).write_bytes(MALFORMED[name])
    result = scan(tmp_path, Config(), strict=True)
    addresses = _addresses(result)
    assert {
        "aws_s3_bucket.utf16",
        "aws_s3_bucket.bom",
        "aws_s3_bucket.crlf",
        "Namespace/bom",
        "Namespace/crlf",
    } <= addresses
    crlf = next(resource for resource in result.resources if resource.address == "aws_s3_bucket.crlf")
    assert crlf.location.start_line == 1 and crlf.line_of("bucket") == 2, "CRLF does not shift line numbers"
    assert "aws_s3_bucket.latin" in addresses, "bytes that are not UTF-8 are replaced, not fatal"
    assert any("not valid UTF-8" in notice.message or "replaced" in notice.message for notice in result.notices)


def test_binary_file_with_a_terraform_name_is_reported_not_parsed(tmp_path: Path) -> None:
    (tmp_path / "binary.tf").write_bytes(MALFORMED["binary.tf"])
    result = scan(tmp_path, Config(), strict=True)
    assert not result.resources
    assert any("binary" in message for message in _notices(result, "skipped"))


# =========================================================================== 8. Secret manifests (base64, Phase 7)


def test_odd_base64_in_a_secret_manifest_is_harmless(tmp_path: Path) -> None:
    huge = base64.b64encode(os.urandom(600_000)).decode("ascii")
    (tmp_path / "secret.yaml").write_text(
        "apiVersion: v1\nkind: Secret\nmetadata:\n  name: odd\n  namespace: tools\ndata:\n"
        "  not-base64: '%%%% definitely not base64 %%%%'\n"
        "  padding: 'QUJD=='\n"
        "  empty: ''\n"
        "  number: 12345\n"
        "  nested: {a: b}\n"
        f"  binary: {huge}\n"
        f"  bomb: {base64.b64encode(b'A' * 1_000_000).decode('ascii')}\n",
        encoding="utf-8",
    )
    result, seconds = _timed_scan(tmp_path)
    assert seconds < TIME_LIMIT
    assert "Secret/tools/odd" in _addresses(result)
    for fmt in FORMATS:
        text = render(fmt, result, Config())
        assert huge[:60] not in text, "the binary value is masked, not copied into the report"
        assert len(text) < 3_000_000


# =========================================================================== 9. The document stays true


def test_security_document_names_only_tests_that_exist() -> None:
    import re

    document = (Path(__file__).resolve().parents[1] / "docs" / "SECURITY.md").read_text(encoding="utf-8")
    cited = set(re.findall(r"`(?:tests/[a-z_]+[.]py::)?(test_[a-z0-9_]+)", document))
    assert len(cited) >= 20
    defined: set[str] = set()
    for path in Path(__file__).parent.glob("test_*.py"):
        defined.update(re.findall(r"^def (test_[a-z0-9_]+)", path.read_text(encoding="utf-8"), flags=re.MULTILINE))
    assert cited <= defined, sorted(cited - defined)
    for limit in ("200,000 / 3,000,000", "5 MiB", "100,000", "5,000"):
        assert limit in document
    from configsentry.parsers import tf_eval

    assert (tf_eval.MAX_EXPRESSION_STEPS, tf_eval.MAX_LOOP_STEPS, tf_eval.MAX_FOR_ITEMS) == (200_000, 3_000_000, 5000)
    assert Config().max_file_size == 5 * 1024 * 1024 and Config().max_yaml_nodes == 100_000


# =========================================================================== 8. Values of an unexpected type

ODD_VALUES: tuple[object, ...] = (None, [], {}, "", "x", 5, True, [None], [{}], {"a": {"b": []}}, [["x"]])


def _places(value: object, path: tuple[str | int, ...] = ()) -> list[tuple[str | int, ...]]:
    children = value.items() if isinstance(value, dict) else enumerate(value) if isinstance(value, list) else ()
    return [place for key, child in children for place in ((*path, key), *_places(child, (*path, key)))]


def _with(document: object, place: tuple[str | int, ...], value: object) -> object:
    changed = copy.deepcopy(document)
    parent: Any = changed
    for step in place[:-1]:
        parent = parent[step]
    parent[place[-1]] = value
    return changed


def test_a_value_of_any_type_anywhere_in_a_manifest_never_breaks_a_rule(tmp_path: Path) -> None:
    """Found by fuzzing in Phase 14: a Secret whose `type` was a mapping ended the whole scan with exit code 3.

    One manifest of every kind in the fixtures, and every place in it in turn with a value that does
    not belong there. `strict` lets an error in a rule through.
    """
    by_kind: dict[str, dict[str, Any]] = {}
    for path in sorted((FIXTURES / "kubernetes").rglob("*.yaml")):
        for document in YAML(typ="safe", pure=True).load_all(path.read_text(encoding="utf-8")):
            if isinstance(document, dict) and len(str(document)) > len(str(by_kind.get(str(document.get("kind")), ""))):
                by_kind[str(document.get("kind"))] = document
    assert {"Secret", "Deployment", "Service", "Ingress", "ClusterRoleBinding", "ConfigMap"} <= set(by_kind)
    turn = itertools.cycle(ODD_VALUES)
    changed = [
        _with(document, place, next(turn))
        for document in by_kind.values()
        for place in _places(document)
        for _ in range(3)
    ]
    for number, start in enumerate(range(0, len(changed), 200)):
        items = {"apiVersion": "v1", "kind": "List", "items": changed[start : start + 200]}
        (tmp_path / f"part-{number:03}.json").write_text(json.dumps(items), encoding="utf-8")
    result = scan(tmp_path, Config(), strict=True)
    assert len(result.resources) > 0.8 * len(changed) > 500
    assert not [n for n in result.notices if n.kind in {"parse_error", "warning"}]


ODD_EXPRESSIONS = (
    "null", "[]", "{}", '""', '"x"', "5", "true", "[null]", "[{}]", "[[]]", "{ a = null }", "var.nothing",
    '["0.0.0.0/0", null, 5]', "jsonencode({ Statement = null })", 'jsonencode({ Statement = [null, 5, "x", {}] })',
    "each.value", "[for x in [1, 2] : x]", "try(var.nothing, 1)", "true ? null : 1", '"${var.nothing}x"',
)  # fmt: skip


def test_a_value_of_any_type_anywhere_in_terraform_never_breaks_a_rule(tmp_path: Path) -> None:
    """The same for Terraform: every argument of the failing fixtures in turn with an odd expression."""
    turn = itertools.cycle(ODD_EXPRESSIONS)
    argument = re.compile(r"^(\s+[\w-]+\s*=\s*)[^\s<].*[^{\[(,]$")
    count = 0
    for path in sorted((FIXTURES / "terraform").glob("*/fail/main.tf")):
        lines = path.read_text(encoding="utf-8").split("\n")
        for number, line in enumerate(lines):
            found = argument.match(line)
            if found is None:
                continue
            count += 1
            folder = tmp_path / f"m{count:04}"
            folder.mkdir()
            text = "\n".join([*lines[:number], found[1] + next(turn), *lines[number + 1 :]])
            (folder / "main.tf").write_text(text, encoding="utf-8")
    result = scan(tmp_path, Config(), strict=True)
    assert count > 250 and result.stats["terraform_files"] == count
    assert not [n for n in result.notices if n.kind == "parse_error"]
