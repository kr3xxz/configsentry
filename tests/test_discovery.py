"""File discovery tests: skip folders, config skips, size and symlink guards."""

from __future__ import annotations

import builtins
import json
import os
import re
import subprocess
import sys
from pathlib import Path
from typing import Any

import pytest

from configsentry.config import Config, ConfigError
from configsentry.discovery import discover

TF = 'resource "aws_s3_bucket" "b" {\n  bucket = "b"\n}\n'
POD = "apiVersion: v1\nkind: Pod\nmetadata: {name: p}\nspec: {containers: [{name: c, image: nginx}]}\n"


def _write(path: Path, text: str) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8")
    return path


def _rels(root: Path, config: Config | None = None) -> list[str]:
    files, _ = discover(root, config or Config())
    return [f.rel for f in files]


def test_finds_terraform_and_yaml_and_sorts_them(tmp_path: Path) -> None:
    _write(tmp_path / "z.tf", TF)
    _write(tmp_path / "a" / "pod.yaml", POD)
    _write(tmp_path / "a" / "pod2.yml", POD)
    _write(tmp_path / "notes.txt", "ignored")
    files, notices = discover(tmp_path, Config())
    assert [f.rel for f in files] == ["a/pod.yaml", "a/pod2.yml", "z.tf"]
    assert [f.kind for f in files] == ["kubernetes", "kubernetes", "terraform"]
    assert not notices


@pytest.mark.parametrize("folder", [".terraform", ".git", "node_modules", ".venv"])
def test_skips_tooling_folders(tmp_path: Path, folder: str) -> None:
    _write(tmp_path / folder / "inner" / "x.tf", TF)
    _write(tmp_path / "keep.tf", TF)
    assert _rels(tmp_path) == ["keep.tf"]


def test_own_config_and_baseline_files_are_not_input(tmp_path: Path) -> None:
    _write(tmp_path / "main.tf", TF)
    _write(tmp_path / ".configsentry.yaml", "fail_on: low\n")
    _write(tmp_path / "sub" / ".configsentry.yml", "fail_on: low\n")
    _write(tmp_path / ".configsentry-baseline.json", '{"version": 1, "tool": "configsentry", "findings": []}\n')
    files, notices = discover(tmp_path, Config())
    assert [f.rel for f in files] == ["main.tf"]
    assert notices == []


def test_skip_paths_from_config(tmp_path: Path) -> None:
    _write(tmp_path / "vendor" / "x.tf", TF)
    _write(tmp_path / "envs" / "dev" / "main.tf", TF)
    _write(tmp_path / "envs" / "prod" / "main.tf", TF)
    _write(tmp_path / "generated.yaml", POD)
    config = Config(skip_paths=["vendor", "envs/dev/*", "generated.*"])
    assert _rels(tmp_path, config) == ["envs/prod/main.tf"]


def test_a_named_file_that_the_settings_skip_is_named_in_a_notice(tmp_path: Path) -> None:
    """Otherwise `scan generated.yaml` would say "0 files, PASS" without a word why."""
    target = _write(tmp_path / "generated.yaml", POD)
    files, notices = discover(target, Config(skip_paths=["generated.*"]))
    assert files == []
    assert [(n.kind, n.file) for n in notices] == [("skipped", "generated.yaml")]
    assert "skip_paths" in notices[0].message


def test_oversize_file_is_skipped_with_a_notice(tmp_path: Path) -> None:
    _write(tmp_path / "big.yaml", POD + "# " + "x" * 2000 + "\n")
    _write(tmp_path / "small.yaml", POD)
    files, notices = discover(tmp_path, Config(max_file_size=1024))
    assert [f.rel for f in files] == ["small.yaml"]
    assert len(notices) == 1
    assert notices[0].kind == "skipped" and notices[0].file == "big.yaml"
    assert "size limit" in notices[0].message


def test_single_file_scan_uses_the_parent_as_root(tmp_path: Path) -> None:
    target = _write(tmp_path / "infra" / "main.tf", TF)
    _write(tmp_path / "infra" / "other.tf", TF)
    files, _ = discover(target, Config())
    assert [f.rel for f in files] == ["main.tf"]


def test_missing_path_raises_file_not_found(tmp_path: Path) -> None:
    with pytest.raises(FileNotFoundError):
        discover(tmp_path / "nope", Config())


def test_symlinked_file_pointing_outside_the_root_is_not_followed(tmp_path: Path) -> None:
    outside = _write(tmp_path / "outside" / "secret.tf", TF)
    root = tmp_path / "root"
    _write(root / "main.tf", TF)
    try:
        os.symlink(outside, root / "link.tf")
    except (OSError, NotImplementedError) as exc:
        pytest.skip(f"cannot create symlinks on this machine: {exc}")
    files, notices = discover(root, Config())
    assert [f.rel for f in files] == ["main.tf"]
    assert any(n.file == "link.tf" and "outside the scan root" in n.message for n in notices)


def test_symlinked_directory_is_not_followed(tmp_path: Path) -> None:
    outside = tmp_path / "outside"
    _write(outside / "x.tf", TF)
    root = tmp_path / "root"
    _write(root / "main.tf", TF)
    try:
        os.symlink(outside, root / "linkdir", target_is_directory=True)
    except (OSError, NotImplementedError) as exc:
        pytest.skip(f"cannot create symlinks on this machine: {exc}")
    files, notices = discover(root, Config())
    assert [f.rel for f in files] == ["main.tf"]
    assert any(n.file == "linkdir" and "not followed" in n.message for n in notices)


@pytest.mark.skipif(sys.platform != "win32", reason="directory junctions exist only on Windows")
def test_directory_junction_pointing_outside_the_root_is_not_followed(tmp_path: Path) -> None:
    outside = tmp_path / "outside"
    _write(outside / "x.tf", TF)
    root = tmp_path / "root"
    _write(root / "main.tf", TF)
    made = subprocess.run(
        ["cmd", "/c", "mklink", "/J", str(root / "junction"), str(outside)], capture_output=True, check=False
    )
    if made.returncode != 0:
        pytest.skip(f"cannot create a junction: {made.stderr!r}")
    files, notices = discover(root, Config())
    assert [f.rel for f in files] == ["main.tf"]
    assert any(n.file == "junction" and "not followed" in n.message for n in notices)


def test_symlink_loop_does_not_hang(tmp_path: Path) -> None:
    root = tmp_path / "root"
    _write(root / "a" / "main.tf", TF)
    try:
        os.symlink(root, root / "a" / "loop", target_is_directory=True)
    except (OSError, NotImplementedError) as exc:
        pytest.skip(f"cannot create symlinks on this machine: {exc}")
    assert _rels(root) == ["a/main.tf"]


@pytest.mark.parametrize(
    ("pattern", "left"),
    [
        ("./examples", ["deep/examples/a.tf", "main.tf", "x/test/b.tf"]),
        ("**/examples", ["main.tf", "x/test/b.tf"]),
        ("**/examples/**", ["main.tf", "x/test/b.tf"]),
        ("x/**/test", ["deep/examples/a.tf", "examples/a.tf", "main.tf"]),
        ("**/x/**/*.tf", ["deep/examples/a.tf", "examples/a.tf", "main.tf"]),
        ("**/**/**/**/**/**/**/**/nothing", ["deep/examples/a.tf", "examples/a.tf", "main.tf", "x/test/b.tf"]),
    ],
)
def test_two_stars_stand_for_any_number_of_folders_and_a_leading_dot_for_the_root(
    tmp_path: Path, pattern: str, left: list[str]
) -> None:
    for rel in ("main.tf", "examples/a.tf", "deep/examples/a.tf", "x/test/b.tf"):
        _write(tmp_path / rel, TF)
    assert _rels(tmp_path, Config(skip_paths=[pattern])) == left


@pytest.mark.parametrize("first", ["apiVersion", "spec"])
def test_a_json_manifest_is_found_wherever_its_keys_stand(tmp_path: Path, first: str) -> None:
    spec = {"containers": [{"name": "c", "image": "nginx", "command": ["x" * 9000]}]}
    keys = {"apiVersion": "v1", "spec": spec, "metadata": {"name": "p"}, "kind": "Pod"}
    ordered = {first: keys[first], **{name: value for name, value in keys.items() if name != first}}
    _write(tmp_path / "pod.json", json.dumps(ordered))
    assert _rels(tmp_path) == ["pod.json"]


def test_a_large_json_file_that_only_mentions_the_keys_is_not_a_manifest(tmp_path: Path) -> None:
    schema = {"padding": "x" * 9000, "properties": {"apiVersion": {"type": "string"}, "kind": {"type": "string"}}}
    _write(tmp_path / "schema.json", json.dumps(schema))
    files, notices = discover(tmp_path, Config())
    assert (files, notices) == ([], [])


def test_a_folder_that_cannot_be_listed_is_named(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    _write(tmp_path / "open" / "a.tf", TF)
    _write(tmp_path / "closed" / "b.tf", TF)
    listed = os.scandir

    def scandir(path: str) -> object:
        if str(path).endswith("closed"):
            raise PermissionError(13, "Permission denied", str(path))
        return listed(path)

    monkeypatch.setattr(os, "scandir", scandir)
    files, notices = discover(tmp_path, Config())
    assert [f.rel for f in files] == ["open/a.tf"]
    assert [(n.kind, n.file, n.message) for n in notices] == [
        ("skipped", "closed", "cannot read folder: Permission denied")
    ]


def test_a_json_file_that_cannot_be_opened_is_named(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """To know whether a JSON file is a manifest it has to be read, so the answer is not "no"."""
    _write(tmp_path / "main.tf", TF)
    closed = _write(tmp_path / "locked.json", '{"apiVersion": "v1", "kind": "Pod"}')
    opened = builtins.open

    def refuse(file: object, *args: Any, **kwargs: Any) -> object:
        if str(file).endswith("locked.json"):
            raise PermissionError(13, "Permission denied", str(file))
        return opened(file, *args, **kwargs)  # type: ignore[call-overload]

    monkeypatch.setattr(builtins, "open", refuse)
    files, notices = discover(tmp_path, Config())
    assert [f.rel for f in files] == ["main.tf"]
    assert [(n.kind, n.file, n.message) for n in notices] == [
        ("skipped", "locked.json", "cannot read file: Permission denied")
    ]
    with pytest.raises(ConfigError, match=r"cannot read locked\.json: Permission denied"):
        discover(closed, Config())


def test_terraform_in_json_syntax_is_named_because_it_is_not_scanned(tmp_path: Path) -> None:
    _write(tmp_path / "main.tf", TF)
    _write(tmp_path / "net" / "groups.tf.json", '{"resource": {}}')
    files, notices = discover(tmp_path, Config())
    assert [f.rel for f in files] == ["main.tf"]
    assert [(n.kind, n.file) for n in notices] == [("not_scanned", "net/groups.tf.json")]
    assert "JSON syntax" in notices[0].message


@pytest.mark.parametrize(
    ("name", "text"),
    [
        ("readme.md", "# hello\n"),
        ("tfplan", "PK"),
        ("package.json", '{"name": "x"}'),
        ("main.tf.json", '{"resource": {}}'),
        ("prod.auto", 'a = "b"\n'),
    ],
)
def test_a_file_that_cannot_be_scanned_is_an_error_when_it_is_the_target(tmp_path: Path, name: str, text: str) -> None:
    """Reading nothing and saying PASS would let a gate pass because of a typing mistake."""
    with pytest.raises(ConfigError, match=re.escape(name)):
        discover(_write(tmp_path / name, text), Config())


@pytest.mark.skipif(sys.platform != "win32", reason="directory junctions exist only on Windows")
def test_a_file_as_target_says_nothing_about_the_folders_beside_it(tmp_path: Path) -> None:
    outside = tmp_path / "outside"
    _write(outside / "x.tf", TF)
    target = _write(tmp_path / "root" / "main.tf", TF)
    made = subprocess.run(
        ["cmd", "/c", "mklink", "/J", str(tmp_path / "root" / "junction"), str(outside)],
        capture_output=True,
        check=False,
    )
    if made.returncode != 0:
        pytest.skip(f"cannot create a junction: {made.stderr!r}")
    files, notices = discover(target, Config())
    assert [f.rel for f in files] == ["main.tf"] and notices == []
