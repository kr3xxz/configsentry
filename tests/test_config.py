"""`.configsentry.yaml` loading and validation."""

from __future__ import annotations

import datetime as dt
from pathlib import Path

import pytest

from configsentry.config import Config, ConfigError, find_config, load_config
from configsentry.models import Severity

FULL = """\
fail_on: medium
unknown_fails: true
disabled_rules: [CS-K8S-018, CS-K8S-030]
severity_overrides:
  CS-AWS-004: medium
skip_paths:
  - examples
  - "vendor/**"
trusted_registries:
  - registry.example.com
rules_dir: policy/rules
baseline: .configsentry-baseline.json
max_file_size: 1048576
ignore:
  - rule: CS-AWS-001
    resource: aws_s3_bucket_acl.site
    reason: public website bucket, reviewed by security
    expires: 2027-06-30
  - rule: CS-K8S-015
    path: "legacy/*.yaml"
    reason: legacy stack, to be removed
"""


def _write(tmp_path: Path, text: str, name: str = ".configsentry.yaml") -> Path:
    path = tmp_path / name
    path.write_text(text, encoding="utf-8")
    return path


def test_full_config_file_is_loaded(tmp_path: Path) -> None:
    config = load_config(_write(tmp_path, FULL))
    assert config.fail_on == Severity.MEDIUM
    assert config.unknown_fails is True
    assert config.disabled_rules == ["CS-K8S-018", "CS-K8S-030"]
    assert config.severity_overrides == {"CS-AWS-004": Severity.MEDIUM}
    assert config.skip_paths == ["examples", "vendor/**"]
    assert config.trusted_registries == ["registry.example.com"]
    assert config.rules_dir == "policy/rules"
    assert config.baseline == ".configsentry-baseline.json"
    assert config.max_file_size == 1048576
    first, second = config.ignore
    assert (first.rule, first.resource, first.expires) == ("CS-AWS-001", "aws_s3_bucket_acl.site", dt.date(2027, 6, 30))
    assert (second.rule, second.path, second.expires) == ("CS-K8S-015", "legacy/*.yaml", None)


def test_empty_and_comment_only_files_give_the_defaults(tmp_path: Path) -> None:
    assert load_config(_write(tmp_path, "")) == Config()
    assert load_config(_write(tmp_path, "# nothing set\n")) == Config()


def test_defaults() -> None:
    config = Config()
    assert config.fail_on == Severity.HIGH and config.unknown_fails is False
    assert config.max_file_size == 5 * 1024 * 1024
    assert config.ignore == [] and config.baseline is None


@pytest.mark.parametrize("word", ["none", "never", "off"])
def test_fail_on_none_means_never_fail(tmp_path: Path, word: str) -> None:
    assert load_config(_write(tmp_path, f"fail_on: {word}\n")).fail_on is None


@pytest.mark.parametrize(
    ("text", "expected"),
    [
        ("fail_on: urgent\n", "fail_on"),
        ("fail_on:\n", "fail_on"),
        ("fail_on: ~\nunknown_fails: true\n", "fail_on"),
        ("unknown_key: 1\n", "unknown_key"),
        ("severity_overrides:\n  CS-AWS-001: severe\n", "severity_overrides"),
        ("ignore:\n  - rule: CS-AWS-001\n", "reason"),
        ("ignore:\n  - rule: CS-AWS-001\n    reason: '   '\n", "reason"),
        ("ignore:\n  - rule: CS-AWS-001\n    reason: ok\n    expires: next week\n", "expires"),
        ("ignore:\n  - rule: not-a-rule-id\n    reason: ok\n", "rule"),
        ("max_file_size: -5\n", "max_file_size"),
        ("disabled_rules: CS-AWS-001\n", "disabled_rules"),
        ("- just\n- a list\n", "mapping"),
        ("fail_on: [unclosed\n", "YAML"),
    ],
)
def test_invalid_config_is_rejected_with_file_name_and_field(tmp_path: Path, text: str, expected: str) -> None:
    path = _write(tmp_path, text)
    with pytest.raises(ConfigError) as error:
        load_config(path)
    assert ".configsentry.yaml" in str(error.value)
    assert expected in str(error.value)


@pytest.mark.parametrize("field", ["rules_dir", "baseline"])
@pytest.mark.parametrize("value", ["C:/somewhere/else", "/etc/passwd", "../outside", "a/../../outside"])
def test_paths_in_a_config_file_must_stay_inside_the_scan_root(tmp_path: Path, field: str, value: str) -> None:
    with pytest.raises(ConfigError, match=field):
        load_config(_write(tmp_path, f"{field}: {value}\n"))


def test_missing_config_file_is_an_error(tmp_path: Path) -> None:
    with pytest.raises(ConfigError, match="cannot read"):
        load_config(tmp_path / "nope.yaml")


def test_find_config_prefers_yaml_over_yml(tmp_path: Path) -> None:
    assert find_config(tmp_path) is None
    yml = _write(tmp_path, "fail_on: low\n", ".configsentry.yml")
    assert find_config(tmp_path) == yml
    yaml = _write(tmp_path, "fail_on: low\n", ".configsentry.yaml")
    assert find_config(tmp_path) == yaml


def test_config_file_is_not_executed_or_constructed(tmp_path: Path) -> None:
    marker = tmp_path / "ran.txt"
    text = f"fail_on: !!python/object/apply:os.system ['echo x > {marker.as_posix()}']\n"
    with pytest.raises(ConfigError):
        load_config(_write(tmp_path, text))
    assert not marker.exists()


# --------------------------------------------------------------------------- rule ids (Phase 14)


def test_rule_ids_may_be_written_in_lower_case(tmp_path: Path) -> None:
    text = """\
enabled_rules: [cs-aws-001, " CS-AWS-002 "]
disabled_rules: [cs-aws-003]
severity_overrides: {cs-aws-001: low}
ignore: [{rule: cs-aws-002, reason: website}]
"""
    config = load_config(_write(tmp_path, text))
    assert config.enabled_rules == ["CS-AWS-001", "CS-AWS-002"] and config.disabled_rules == ["CS-AWS-003"]
    assert config.severity_overrides == {"CS-AWS-001": Severity.LOW} and config.ignore[0].rule == "CS-AWS-002"


def test_an_empty_list_of_rules_is_refused(tmp_path: Path) -> None:
    """No rule would run, and the gate would pass whatever is in the files."""
    with pytest.raises(ConfigError, match="enabled_rules"):
        load_config(_write(tmp_path, "enabled_rules: []\n"))
    assert load_config(_write(tmp_path, "enabled_rules:\n")).enabled_rules is None


@pytest.mark.parametrize(
    ("text", "said"),
    [
        ("fail_on: high\nbaseline: a.json\nfail_on: low\n", 'line 3: duplicate key "fail_on"'),
        ("fail_on: high\n\tbaseline: a.json\n", "line 2: "),
        ("fail_on: high\ndisabled_rules: [CS-AWS-001\nskip_paths: []\n", "line 3: "),
        ("fail_on: high\nbaseline: *hunter2\n", "line 2: undefined alias"),
    ],
)
def test_broken_yaml_in_the_settings_is_said_with_line_and_reason(tmp_path: Path, text: str, said: str) -> None:
    """It said "while constructing a mapping", which helps nobody to find the mistake."""
    path = tmp_path / ".configsentry.yaml"
    path.write_text(text, encoding="utf-8")
    with pytest.raises(ConfigError) as error:
        load_config(path)
    message = str(error.value)
    assert f"not valid YAML: {said}" in message and "\n" not in message


def test_broken_yaml_in_the_settings_is_said_without_the_values(tmp_path: Path) -> None:
    path = tmp_path / ".configsentry.yaml"
    path.write_text("baseline: hunter2-first\nbaseline: hunter2-second\n", encoding="utf-8")
    with pytest.raises(ConfigError) as error:
        load_config(path)
    assert "baseline" in str(error.value) and "hunter2" not in str(error.value)
