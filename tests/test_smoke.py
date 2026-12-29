"""Phase 0 smoke tests: the package imports, the CLI starts, the pins match what is installed."""

from __future__ import annotations

import re
import shutil
import subprocess
import sys
from importlib import metadata
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def test_package_imports_and_has_version() -> None:
    import configsentry

    assert re.fullmatch(r"\d+\.\d+\.\d+", configsentry.__version__)
    assert configsentry.__version__ == metadata.version("configsentry")


def test_cli_help_lists_scan_command() -> None:
    from typer.testing import CliRunner

    from configsentry.cli import app

    result = CliRunner().invoke(app, ["--help"])
    assert result.exit_code == 0
    assert "scan" in result.output


def test_module_entry_point_runs() -> None:
    proc = subprocess.run(
        [sys.executable, "-m", "configsentry", "--help"],
        capture_output=True,
        text=True,
        timeout=120,
        check=False,
    )
    assert proc.returncode == 0, proc.stderr
    assert "scan" in proc.stdout


def test_console_script_is_installed() -> None:
    exe = shutil.which("configsentry", path=str(Path(sys.executable).parent))
    assert exe is not None, "console script 'configsentry' not found next to the interpreter"
    proc = subprocess.run([exe, "--version"], capture_output=True, text=True, timeout=120, check=False)
    assert proc.returncode == 0, proc.stderr
    assert metadata.version("configsentry") in proc.stdout


def test_every_data_file_in_the_package_is_declared_as_package_data() -> None:
    """A plain `pip install .` copies only declared data files; the editable install hides a gap."""
    import tomllib

    package = ROOT / "src" / "configsentry"
    project = tomllib.loads((ROOT / "pyproject.toml").read_text(encoding="utf-8"))
    patterns = project["tool"]["setuptools"]["package-data"]["configsentry"]
    declared = {path for pattern in patterns for path in package.glob(pattern) if path.is_file()}
    present = {
        path
        for path in package.rglob("*")
        if path.is_file() and path.suffix not in {".py", ".pyc"} and "__pycache__" not in path.parts
    }
    assert len(present) >= 20, "rules, templates and the report schema are data files"
    undeclared = sorted(path.relative_to(package).as_posix() for path in present - declared)
    assert not undeclared, f"data files that a normal install would leave out: {undeclared}"
    for pattern in patterns:
        assert any(package.glob(pattern)), f"pattern {pattern!r} in pyproject.toml matches nothing"


def test_declared_dependencies_cover_every_third_party_import() -> None:
    """`pip install .` installs what pyproject.toml names, not what the requirements files pin."""
    import ast
    import tomllib

    project = tomllib.loads((ROOT / "pyproject.toml").read_text(encoding="utf-8"))["project"]
    declared = {re.split(r"[<>=!~ ]", requirement, maxsplit=1)[0].lower() for requirement in project["dependencies"]}
    provides = {"hcl2": "python-hcl2", "ruamel": "ruamel.yaml"}
    # Imported directly, installed as a requirement of a declared package (its API is used with it).
    comes_with = {"lark": "python-hcl2", "markupsafe": "jinja2"}
    imported: set[str] = set()
    for path in (ROOT / "src" / "configsentry").rglob("*.py"):
        for node in ast.walk(ast.parse(path.read_text(encoding="utf-8"))):
            if isinstance(node, ast.Import):
                imported.update(alias.name.split(".")[0] for alias in node.names)
            elif isinstance(node, ast.ImportFrom) and node.level == 0 and node.module:
                imported.add(node.module.split(".")[0])
    third_party = {name for name in imported if name not in sys.stdlib_module_names and name != "configsentry"}
    assert len(third_party) >= 8
    for name in sorted(third_party):
        package = comes_with.get(name) or provides.get(name, name)
        assert package.lower() in declared, f"'{name}' is imported but '{package}' is not a declared dependency"
    for name, owner in comes_with.items():
        required = {re.split(r"[<>=!~;\[ ]", item, maxsplit=1)[0].lower() for item in metadata.requires(owner) or []}
        assert name in required, f"'{owner}' no longer requires '{name}'; declare it in pyproject.toml"


def test_requirements_are_pinned_to_installed_versions() -> None:
    checked = 0
    for name in ("requirements.txt", "requirements-dev.txt"):
        for raw in (ROOT / name).read_text(encoding="utf-8").splitlines():
            line = raw.strip()
            if not line or line.startswith(("#", "-r")):
                continue
            assert "==" in line, f"{name}: '{line}' is not pinned with =="
            package, version = line.split("==", 1)
            assert metadata.version(package) == version, f"{name}: {package} pin differs from installed"
            checked += 1
    assert checked >= 20
