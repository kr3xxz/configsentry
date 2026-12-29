"""Scan settings: defaults, limits and `.configsentry.yaml` loading."""

from __future__ import annotations

import datetime as _dt
import re
from pathlib import Path
from typing import Any

from pydantic import BaseModel, ConfigDict, Field, ValidationError, field_validator
from ruamel.yaml import YAML
from ruamel.yaml.composer import MaxDepthExceededError
from ruamel.yaml.error import YAMLError

from configsentry.models import Severity
from configsentry.paths import is_within
from configsentry.sanitize import library_warnings_off, yaml_problem

__all__ = [
    "CONFIG_FILE_NAMES",
    "DEFAULT_SKIP_DIRS",
    "Config",
    "ConfigError",
    "IgnoreEntry",
    "find_config",
    "load_config",
]

CONFIG_FILE_NAMES = (".configsentry.yaml", ".configsentry.yml")
_RULE_ID = re.compile(r"CS-[A-Z0-9]+-\d{3}\Z")
_ABSOLUTE = re.compile(r"([A-Za-z]:|[/\\])")
_PATH_SETTINGS = ("rules_dir", "baseline")
_MAX_NESTING = 32  # a settings file is three or four levels deep
# What a settings file may raise a limit to. It can come from the repository that is scanned, and that
# one must not be able to switch off what protects the scanner (docs/SECURITY.md, section 1).
_MOST = {"max_file_size": 50 * 1024 * 1024, "max_yaml_nodes": 1_000_000}

# Folders that never hold first-party IaC.
DEFAULT_SKIP_DIRS = frozenset(
    {
        ".terraform",
        ".git",
        "node_modules",
        ".venv",
        "venv",
        "__pycache__",
        ".tox",
        ".mypy_cache",
        ".pytest_cache",
        ".ruff_cache",
    }
)


class ConfigError(Exception):
    """The configuration file or a command-line setting is invalid (exit code 2)."""


class IgnoreEntry(BaseModel):
    """One suppression from the config file. `resource` and `path` are glob patterns."""

    model_config = ConfigDict(extra="forbid")

    rule: str
    reason: str
    resource: str | None = None
    path: str | None = None
    expires: _dt.date | None = None

    @field_validator("rule")
    @classmethod
    def _rule_id(cls, value: str) -> str:
        if not _RULE_ID.match(value.strip().upper()):
            raise ValueError("must be a rule id such as CS-AWS-001")
        return value.strip().upper()

    @field_validator("reason")
    @classmethod
    def _reason_not_blank(cls, value: str) -> str:
        if not value.strip():
            raise ValueError("a suppression needs a non-empty reason")
        return value.strip()


class Config(BaseModel):
    """Scan settings. Every field has a default, so `Config()` is a valid configuration."""

    model_config = ConfigDict(extra="forbid")

    fail_on: Severity | None = Severity.HIGH
    unknown_fails: bool = False
    enabled_rules: list[str] | None = None
    disabled_rules: list[str] = Field(default_factory=list)
    severity_overrides: dict[str, Severity] = Field(default_factory=dict)
    skip_paths: list[str] = Field(default_factory=list)
    trusted_registries: list[str] = Field(default_factory=list)
    ignore: list[IgnoreEntry] = Field(default_factory=list)
    rules_dir: str | None = None
    baseline: str | None = None

    # Limits that protect the scanner from hostile input.
    max_file_size: int = Field(default=5 * 1024 * 1024, gt=0)
    max_yaml_nodes: int = Field(default=100_000, gt=0)
    max_depth: int = Field(default=100, gt=0)
    max_module_depth: int = Field(default=8, gt=0)

    @field_validator("fail_on", mode="before")
    @classmethod
    def _parse_fail_on(cls, value: Any) -> Any:
        if isinstance(value, str):
            if value.strip().lower() in {"none", "never", "off"}:
                return None
            return Severity.parse(value)
        return value

    @field_validator("severity_overrides", mode="before")
    @classmethod
    def _parse_overrides(cls, value: Any) -> Any:
        if isinstance(value, dict):
            return {str(k).strip().upper(): Severity.parse(v) if isinstance(v, str) else v for k, v in value.items()}
        return value

    @field_validator("enabled_rules", "disabled_rules")
    @classmethod
    def _rule_ids(cls, value: list[str] | None) -> list[str] | None:
        return None if value is None else [rule_id.strip().upper() for rule_id in value]

    @field_validator("enabled_rules")
    @classmethod
    def _some_rule(cls, value: list[str] | None) -> list[str] | None:
        if value is not None and not value:
            raise ValueError("the list is empty, so no rule would run; leave the setting out to run them all")
        return value


def find_config(root: Path) -> Path | None:
    """The config file in the scan root, if there is one."""
    for name in CONFIG_FILE_NAMES:
        candidate = root / name
        if candidate.is_file():
            if not is_within(candidate, root):
                raise ConfigError(f"{candidate} is a link that leads outside the scanned folder; name it with --config")
            return candidate
    return None


def _confined(value: Any) -> bool:
    """True for a relative path without `..` segments (it cannot leave the scan root)."""
    if not isinstance(value, str) or not value.strip():
        return False
    text = value.strip()
    if _ABSOLUTE.match(text):
        return False
    return ".." not in re.split(r"[/\\]", text)


def load_config(path: Path) -> Config:
    """Read and validate a config file. Any problem raises ConfigError naming the file and field.

    The file may come from the repository being scanned, so it is parsed with the safe YAML
    loader and the paths it names (`rules_dir`, `baseline`) must stay inside the scan root.
    """
    try:
        text = path.read_text(encoding="utf-8-sig")
    except (OSError, UnicodeDecodeError) as exc:
        raise ConfigError(f"cannot read config file {path}: {exc}") from exc
    safe_loader = YAML(typ="safe", pure=True)
    # The library recurses once per level of nesting; unlimited, a file nested thousands of levels
    # deep ended in Python's recursion limit and a traceback.
    safe_loader.max_depth = _MAX_NESTING
    try:
        # The library warns about an anchor that is defined twice and about `1e2` in a
        # `%YAML 1.1` file by quoting the file on stderr, as it is.
        with library_warnings_off():
            data = safe_loader.load(text)
    except (MaxDepthExceededError, RecursionError) as exc:
        raise ConfigError(f"{path}: the settings are nested too deeply (more than {_MAX_NESTING} levels)") from exc
    except YAMLError as exc:
        line, reason = yaml_problem(exc)
        raise ConfigError(f"{path}: not valid YAML: {f'line {line}: ' if line else ''}{reason}") from exc
    except Exception as exc:
        # The library has no error of its own for every value it cannot read: `!!bool maybe` ends
        # in a KeyError, an empty `!!int` in an IndexError, `%YAML 1.3` in an assertion.
        raise ConfigError(f"{path}: not valid YAML ({type(exc).__name__})") from exc
    if data is None:
        return Config()
    if not isinstance(data, dict):
        raise ConfigError(f"{path}: the top level must be a mapping of settings")
    if "fail_on" in data and data["fail_on"] is None:
        # Read as a value, a blank would be the same as "none" and switch the gate off.
        raise ConfigError(f"{path}: fail_on: has no value; write critical, high, medium, low, info or none")
    for name in _PATH_SETTINGS:
        if data.get(name) is not None and not _confined(data[name]):
            raise ConfigError(f"{path}: {name} must be a relative path inside the scan root, without '..'")
    try:
        config = Config.model_validate(data)
    except ValidationError as exc:
        problems = "; ".join(
            f"{'.'.join(str(p) for p in error['loc'])}: {error['msg'].removeprefix('Value error, ')}"
            for error in exc.errors()
        )
        raise ConfigError(f"{path}: {problems}") from exc
    for name, most in _MOST.items():
        if getattr(config, name) > most:
            raise ConfigError(f"{path}: {name}: a settings file may raise this limit to {most} at most")
    return config
