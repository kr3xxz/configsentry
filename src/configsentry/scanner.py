"""The scan pipeline: discovery -> parse -> graph -> rules -> suppressions -> risk -> baseline."""

from __future__ import annotations

import datetime as _dt
import time
from dataclasses import dataclass, field
from pathlib import Path

from configsentry import __version__
from configsentry.config import Config, ConfigError
from configsentry.discovery import DiscoveredFile, discover, is_within, scan_base
from configsentry.engine import run_rules, select_rules, sort_findings
from configsentry.graph import ResourceGraph
from configsentry.models import Notice, Resource, ScanResult
from configsentry.parallel import MAX_JOBS, parse_ahead
from configsentry.parsers.kubernetes import parse_kubernetes
from configsentry.parsers.plan import Plan, merge_with_source, read_plan
from configsentry.parsers.terraform import parse_terraform
from configsentry.risk import assess
from configsentry.suppress import Suppressor, apply_baseline, baseline_path, load_baseline

__all__ = ["LoadResult", "load_resources", "scan"]


@dataclass
class LoadResult:
    """Parsed input of one scan: resources, notices and the text of every file read."""

    root: Path
    files: list[DiscoveredFile] = field(default_factory=list)
    resources: list[Resource] = field(default_factory=list)
    notices: list[Notice] = field(default_factory=list)
    sources: dict[str, str] = field(default_factory=dict)
    workers: int = 0  # worker processes that were started
    from_workers: int = 0  # files whose parse result came from one of them
    plan: str = ""  # the Terraform plan that was read, as it is shown
    supplied: set[str] = field(default_factory=set)  # texts a plan handed in from outside the files
    secrets: set[str] = field(default_factory=set)  # texts a plan marks as sensitive


def _shown(path: Path, base: Path) -> str:
    """A plan's name in findings: relative to the scanned folder when it lies inside it."""
    if is_within(path, base):
        return Path(path).resolve().relative_to(base.resolve()).as_posix()
    return path.name


def load_resources(target: Path, config: Config, *, jobs: int = 1, plan: Path | None = None) -> LoadResult:
    """Discover and parse everything under `target` (a directory or a single file).

    `jobs` and `plan` are explained at `scan`. Files that no worker process delivered are parsed here.
    """
    files, notices = discover(target, config, plan)
    base = scan_base(target)
    terraform_files = [f for f in files if f.kind == "terraform"]
    kubernetes_files = [f for f in files if f.kind == "kubernetes"]
    given = read_plan(plan, _shown(plan, base)) if plan is not None else None
    alone = [read_plan(f.path, f.rel) for f in files if f.kind == "plan"]
    ahead = parse_ahead(base, [*terraform_files, *kubernetes_files], config, jobs)
    variables = given.variables if given is not None else None
    tf_resources, tf_notices, tf_sources = parse_terraform(base, terraform_files, config, ahead.files, variables)
    plans: list[Plan] = [*alone]
    if given is not None:
        tf_resources, tf_notices = _with_plan(given, tf_resources, tf_notices)
        plans.append(given)
    for found in alone:
        tf_resources = [*tf_resources, *found.resources, *found.declarations]
        tf_notices = [*tf_notices, *found.notices]
    k8s_resources, k8s_notices, k8s_sources = parse_kubernetes(base, kubernetes_files, config, ahead.files)
    resources = sorted([*tf_resources, *k8s_resources], key=lambda r: (r.location.file, r.location.start_line, r.id))
    all_notices = sorted([*notices, *tf_notices, *k8s_notices], key=lambda n: (n.file, n.line or 0, n.kind, n.message))
    return LoadResult(
        root=base,
        files=files,
        resources=resources,
        notices=all_notices,
        sources={**tf_sources, **k8s_sources},
        workers=ahead.workers,
        from_workers=len(ahead.files),
        plan=plans[0].name if plans else "",
        supplied={text for found in plans for text in found.supplied},
        secrets={text for found in plans for text in found.sensitive},
    )


def _with_plan(plan: Plan, resources: list[Resource], notices: list[Notice]) -> tuple[list[Resource], list[Notice]]:
    """The folder's own module as the plan has it. A module the plan resolved is not "not scanned"."""
    calls = {r.address: r.location for r in resources if r.root == "." and r.kind == "module"}
    merged, resolved, misfit = merge_with_source(plan, resources)
    done = {(calls[a].file, calls[a].start_line) for a in resolved if a in calls}
    kept = [n for n in notices if not (n.kind == "not_scanned" and (n.file, n.line) in done)]
    return merged, [*kept, *plan.notices, *misfit]


def _check_plan_target(target: Path) -> None:
    if not target.is_dir():
        raise ConfigError(
            f"--plan needs the folder of the Terraform module the plan was made from, not a file: {target}"
        )
    if not any(path.suffix.lower() == ".tf" and path.is_file() for path in target.iterdir()):
        raise ConfigError(
            f"--plan needs the folder of the Terraform module the plan was made from; {target} has no .tf file"
        )


def scan(
    target: str | Path,
    config: Config | None = None,
    *,
    strict: bool = False,
    jobs: int = 1,
    plan: str | Path | None = None,
) -> ScanResult:
    """Scan a file or directory and return every finding, resource and notice.

    `strict=True` re-raises an exception from a faulty rule instead of turning it into a notice
    (used by the test suite).

    `jobs` says where files are parsed: 1 (the default) in this process; a larger number in up
    to that many worker processes; 0 lets ConfigSentry decide from the size of the scan. The
    result is the same in every case. Where Python starts a worker by importing the main module
    again (Windows, macOS), a program that asks for workers must call `scan` from under
    `if __name__ == "__main__":`, as with any use of `multiprocessing`.

    `plan` is a Terraform plan in JSON (`terraform show -json <plan file>`) made from the module in
    `target`, which must be that module's folder. Its values replace what the files leave open;
    file and line still come from the files. A plan can also be scanned on its own as `target`.
    A plan that cannot be read raises `ConfigError`.
    """
    if not 0 <= jobs <= MAX_JOBS:
        raise ValueError(f"jobs must be between 0 and {MAX_JOBS} (0: decide automatically, 1: no worker processes)")
    started_at = _dt.datetime.now(_dt.UTC).replace(microsecond=0).isoformat()
    started = time.perf_counter()
    config = config or Config()
    if plan is not None:
        _check_plan_target(Path(target))
    base = scan_base(Path(target))
    # Settings are checked before any file is read: a bad baseline or rules folder fails fast.
    baseline_file = baseline_path(config, base)
    known = load_baseline(baseline_file) if baseline_file is not None else None
    rules, setting_notices, rule_ids = select_rules(config, base=base)
    loaded = load_resources(Path(target), config, jobs=jobs, plan=Path(plan) if plan is not None else None)
    graph = ResourceGraph(loaded.resources)
    output = run_rules(
        rules,
        loaded.resources,
        graph,
        config,
        strict=strict,
        sources=loaded.sources,
        supplied=loaded.supplied,
        secrets=loaded.secrets,
    )
    # Order matters: accepted findings must not feed the risk score or a combined-risk finding,
    # and the baseline only hides findings from the result; it does not lower the risk.
    suppressor = Suppressor(config, loaded.sources, loaded.resources, known=rule_ids)
    suppressor.apply(output.findings)
    risks, combined = assess(
        loaded.resources, graph, output.findings, rules, config, loaded.sources, suppress=suppressor.apply_one
    )
    findings = sort_findings([*output.findings, *combined])
    if known is not None:
        apply_baseline(findings, known)
    notices = sorted(
        [*setting_notices, *loaded.notices, *output.notices, *suppressor.notices],
        key=lambda n: (n.file, n.line or 0, n.kind, n.message),
    )
    return ScanResult(
        root=loaded.root.as_posix(),
        tool_version=__version__,
        started_at=started_at,
        duration_s=round(time.perf_counter() - started, 3),
        findings=findings,
        resources=loaded.resources,
        risks=risks,
        notices=notices,
        stats={
            "files": len(loaded.files),
            "terraform_files": sum(1 for f in loaded.files if f.kind in {"terraform", "plan"}),
            "kubernetes_files": sum(1 for f in loaded.files if f.kind == "kubernetes"),
            "resources": len(loaded.resources),
            "rules": len(rules),
            "rule_timings": output.timings,
            "baseline": known is not None,
            "parse_workers": loaded.workers,
            "files_from_workers": loaded.from_workers,
            "plan": loaded.plan,
        },
        rules=rules,
        sources=loaded.sources,
        secrets=output.secrets,
        secret_lines=output.secret_lines,
        hidden_lines=output.hidden_lines,
    )
