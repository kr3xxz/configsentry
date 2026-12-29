"""Command-line interface.

Exit codes: 0 = no failing findings at or above --fail-on, 1 = findings at or above the
threshold, 2 = usage or configuration error, 3 = scan error (internal failure, output not writable).

The report goes to stdout (or to --output); messages and the verdict line go to stderr, so
`configsentry scan . --format json | jq` works.
"""

from __future__ import annotations

import contextlib
import errno
import json
import os
import sys
from enum import StrEnum
from pathlib import Path
from typing import Annotated, Any, NoReturn, TextIO

import typer
from rich.console import Console

from configsentry import __version__
from configsentry.config import Config, ConfigError, find_config, load_config
from configsentry.engine import select_rules
from configsentry.models import ScanResult, Severity
from configsentry.output import render
from configsentry.output.report import build_report
from configsentry.output.table import DEFAULT_WIDTH
from configsentry.output.table import write as write_table
from configsentry.parallel import MAX_JOBS
from configsentry.paths import is_within, scan_base
from configsentry.rules.dsl import RuleLoadError
from configsentry.sanitize import clean_line
from configsentry.scanner import scan
from configsentry.suppress import write_baseline

__all__ = ["app", "main"]

EXIT_OK = 0
EXIT_FINDINGS = 1
EXIT_USAGE = 2
EXIT_ERROR = 3
_READER_GONE = frozenset({errno.EPIPE, errno.EINVAL})  # Windows reports a closed pipe as EINVAL
DEFAULT_BASELINE_NAME = ".configsentry-baseline.json"
_EXIT_CODES = (
    "Exit codes: 0 = no failing findings at or above --fail-on; 1 = findings at or above the "
    "threshold; 2 = usage or configuration error; 3 = scan error."
)

app = typer.Typer(
    name="configsentry",
    help="Offline misconfiguration scanner for Terraform (AWS) and Kubernetes manifests.",
    no_args_is_help=True,
    add_completion=False,
    rich_markup_mode=None,
    pretty_exceptions_enable=False,
)
baseline_app = typer.Typer(
    help="Record the current findings so that later scans report only new ones.",
    no_args_is_help=True,
    rich_markup_mode=None,
)
app.add_typer(baseline_app, name="baseline")


class Format(StrEnum):
    TABLE = "table"
    JSON = "json"
    SARIF = "sarif"
    HTML = "html"
    JUNIT = "junit"


class FailOn(StrEnum):
    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    INFO = "info"
    NONE = "none"


class ListFormat(StrEnum):
    TABLE = "table"
    JSON = "json"


# --------------------------------------------------------------------------- shared option types

PathArgument = Annotated[
    Path,
    typer.Argument(exists=True, readable=True, metavar="PATH", help="File or directory to scan.", show_default=False),
]
ConfigOption = Annotated[
    Path | None,
    typer.Option(
        "--config",
        exists=True,
        dir_okay=False,
        readable=True,
        help="Configuration file. Default: .configsentry.yaml in the scanned directory, if there is one.",
        show_default=False,
    ),
]
NoConfigOption = Annotated[bool, typer.Option("--no-config", help="Ignore any .configsentry.yaml file.")]
RulesDirOption = Annotated[
    Path | None,
    typer.Option(
        "--rules-dir",
        exists=True,
        file_okay=False,
        readable=True,
        help="Folder with additional YAML rules.",
        show_default=False,
    ),
]
PlanOption = Annotated[
    Path | None,
    typer.Option(
        "--plan",
        exists=True,
        dir_okay=False,
        readable=True,
        help="Terraform plan in JSON (terraform show -json <plan file>) made from the scanned folder. "
        "Its values replace what the files leave open.",
        show_default=False,
    ),
]
JobsOption = Annotated[
    int,
    typer.Option(
        "--jobs",
        "-j",
        min=0,
        max=MAX_JOBS,
        help="Worker processes for parsing files: 0 decides from the size of the scan, 1 uses none.",
    ),
]


# --------------------------------------------------------------------------- helpers


def _send(stream: TextIO, text: str) -> OSError | None:
    """Write to stdout or stderr and return what went wrong, if anything did.

    A stream that failed is pointed at the null device. Python would try once more when it exits,
    complain and change the exit code.
    """
    try:
        stream.write(text)
        stream.flush()
    except OSError as error:
        with contextlib.suppress(OSError, ValueError):  # not a real file: nothing is left to flush
            os.dup2(os.open(os.devnull, os.O_WRONLY), stream.fileno())
        return error
    return None


def _emit(text: str) -> None:
    """Write a result to stdout. A reader that stops early (`| head -5`) is not an error."""
    error = _send(sys.stdout, text)
    if error is not None and error.errno not in _READER_GONE:
        _fail(EXIT_ERROR, f"cannot write to stdout: {error.strerror or type(error).__name__}")


def _say(message: str) -> None:
    """A message for the user on stderr: one line, ASCII, no control characters."""
    text = clean_line(message, 600).encode("ascii", "backslashreplace").decode("ascii")
    _send(sys.stderr, f"configsentry: {text}\n")


def _fail(code: int, message: str) -> NoReturn:
    _say(f"error: {message}")
    raise typer.Exit(code)


def _configuration(
    path: Path,
    config_file: Path | None,
    no_config: bool,
    rules_dir: Path | None,
    **overrides: Any,
) -> Config:
    """Settings from the config file (if any) with the command-line flags applied on top."""
    try:
        if config_file is not None:
            config = load_config(config_file)
        else:
            found = None if no_config else find_config(scan_base(path))
            config = load_config(found) if found is not None else Config()
    except ConfigError as error:
        _fail(EXIT_USAGE, str(error))
    updates = {name: value for name, value in overrides.items() if value is not ...}
    if rules_dir is not None:
        updates["rules_dir"] = str(rules_dir.resolve())
    return config.model_copy(update=updates)


def _scan(path: Path, config: Config, jobs: int, plan: Path | None = None) -> ScanResult:
    try:
        return scan(path, config, jobs=jobs, plan=plan)
    except (ConfigError, RuleLoadError) as error:
        _fail(EXIT_USAGE, str(error))
    except Exception as error:  # the user gets one line, not a traceback
        _fail(EXIT_ERROR, f"scan failed ({type(error).__name__}): {error}")


def _write(target: Path, text: str) -> None:
    try:
        target.write_text(text, encoding="utf-8", newline="\n")
    except OSError as error:
        _fail(EXIT_ERROR, f"cannot write {target}: {error.strerror or type(error).__name__}")


def _show_table(report: dict[str, Any]) -> None:
    console = Console(file=sys.stdout, highlight=False, markup=False, emoji=False, safe_box=True)
    if sys.stdout.isatty():
        write_table(report, console)
        return
    if not console.is_terminal:  # it can be one: FORCE_COLOR asks for the look of a terminal
        console.width = DEFAULT_WIDTH
    with console.capture() as captured:
        write_table(report, console)
    _emit(captured.get())


def _verdict(report: dict[str, Any]) -> str:
    gate = report["gate"]
    summary = report["summary"]
    counts = f"{summary['open']} open, {summary['needs_review']} need review"
    if gate["fail_on"] == "none":
        return f"PASS - the gate is off ({counts})"
    if gate["failed"]:
        return f"FAIL - {gate['failing_findings']} at or above {gate['fail_on']} ({counts})"
    return f"PASS - nothing at or above {gate['fail_on']} ({counts})"


# --------------------------------------------------------------------------- commands


def _version_callback(value: bool) -> None:
    if value:
        typer.echo(f"configsentry {__version__}")
        raise typer.Exit(EXIT_OK)


@app.callback()
def _root(
    version: Annotated[
        bool,
        typer.Option("--version", callback=_version_callback, is_eager=True, help="Show the version and exit."),
    ] = False,
) -> None:
    """ConfigSentry reads IaC files only: no cloud access, no network, no code execution."""


@app.command("scan", epilog=_EXIT_CODES)
def scan_command(
    path: PathArgument,
    output_format: Annotated[
        Format, typer.Option("--format", "-f", case_sensitive=False, help="Report format.")
    ] = Format.TABLE,
    output: Annotated[
        Path | None,
        typer.Option("--output", "-o", help="Write the report to this file instead of stdout.", show_default=False),
    ] = None,
    fail_on: Annotated[
        FailOn | None,
        typer.Option(
            "--fail-on",
            case_sensitive=False,
            help="Lowest severity that makes the scan fail. Default: high, or the value in the config file.",
            show_default=False,
        ),
    ] = None,
    baseline: Annotated[
        Path | None,
        typer.Option(
            "--baseline",
            exists=True,
            dir_okay=False,
            readable=True,
            help="Baseline file: findings recorded in it are not reported as new.",
            show_default=False,
        ),
    ] = None,
    config_file: ConfigOption = None,
    no_config: NoConfigOption = False,
    rules_dir: RulesDirOption = None,
    unknown_fails: Annotated[
        bool | None,
        typer.Option(
            "--unknown-fails/--no-unknown-fails",
            help="Let 'needs review' findings fail the scan too. Default: no, or the value in the config file.",
            show_default=False,
        ),
    ] = None,
    jobs: JobsOption = 0,
    plan: PlanOption = None,
) -> None:
    """Scan a file or directory and report misconfigurations. PATH may also be a Terraform plan in JSON."""
    threshold: Any = ...
    if fail_on is not None:
        threshold = None if fail_on is FailOn.NONE else Severity.parse(fail_on.value)
    config = _configuration(
        path,
        config_file,
        no_config,
        rules_dir,
        fail_on=threshold,
        unknown_fails=... if unknown_fails is None else unknown_fails,
        baseline=... if baseline is None else str(baseline.resolve()),
    )
    result = _scan(path, config, jobs, plan)
    report = build_report(result, config)
    if output is None and output_format is Format.TABLE:
        _show_table(report)
    else:
        text = render(output_format.value, result, config)
        if output is None:
            _emit(text)
        else:
            _write(output, text)
            _say(f"wrote the {output_format.value} report to {output}")
        _say(_verdict(report))
    raise typer.Exit(EXIT_FINDINGS if report["gate"]["failed"] else EXIT_OK)


@baseline_app.command("create")
def baseline_create(
    path: PathArgument,
    output: Annotated[
        Path | None,
        typer.Option(
            "--output",
            "-o",
            help=f"Baseline file to write. Default: {DEFAULT_BASELINE_NAME} in the scanned directory.",
            show_default=False,
        ),
    ] = None,
    config_file: ConfigOption = None,
    no_config: NoConfigOption = False,
    rules_dir: RulesDirOption = None,
    jobs: JobsOption = 0,
    plan: PlanOption = None,
) -> None:
    """Write every current finding that is not suppressed to a baseline file."""
    config = _configuration(path, config_file, no_config, rules_dir, baseline=None)
    target = output if output is not None else scan_base(path) / DEFAULT_BASELINE_NAME
    if output is None and not is_within(target, target.parent):
        _fail(EXIT_USAGE, f"{target} is a link that leads outside the scanned folder; name a file with --output")
    result = _scan(path, config, jobs, plan)
    try:
        count = write_baseline(target, result)
    except OSError as error:
        _fail(EXIT_ERROR, f"cannot write {target}: {error.strerror or type(error).__name__}")
    plural = "finding" if count == 1 else "findings"
    wrote = f"Wrote {count} {plural} to {target}".encode("ascii", "backslashreplace").decode("ascii")
    _emit(f"{wrote}\nUse it with: configsentry scan <path> --baseline <file>\n")


@app.command("rules")
def rules_command(
    output_format: Annotated[
        ListFormat, typer.Option("--format", "-f", case_sensitive=False, help="Output format.")
    ] = ListFormat.TABLE,
    rules_dir: RulesDirOption = None,
) -> None:
    """List the rules (built in, plus those in --rules-dir)."""
    config = Config(rules_dir=str(rules_dir.resolve()) if rules_dir is not None else None)
    try:
        rules = sorted(select_rules(config)[0], key=lambda rule: rule.id)
    except (ConfigError, RuleLoadError) as error:
        _fail(EXIT_USAGE, str(error))
    if output_format is ListFormat.JSON:
        listed = [
            {
                "id": rule.id,
                "title": rule.title,
                "severity": rule.severity.value,
                "category": rule.category,
                "source": rule.source,
                "resource_types": list(rule.resource_types),
                "description": rule.description,
                "rationale": rule.rationale,
                "remediation": rule.remediation,
                "fix_snippet": rule.fix_snippet,
                "references": list(rule.references),
                "origin": rule.origin,
            }
            for rule in rules
        ]
        _emit(json.dumps(listed, indent=2, ensure_ascii=True) + "\n")
        return
    width = max((len(rule.category) for rule in rules), default=8)
    lines = [f"{'ID':<12} {'SEVERITY':<9} {'SOURCE':<11} {'CATEGORY':<{width}} TITLE"]
    for rule in rules:
        line = f"{rule.id:<12} {rule.severity.value:<9} {rule.source:<11} {rule.category:<{width}} {rule.title}"
        lines.append(clean_line(line).encode("ascii", "backslashreplace").decode("ascii"))
    _emit("\n".join([*lines, f"{len(rules)} rules"]) + "\n")


def main() -> None:
    """Console-script entry point."""
    app()
