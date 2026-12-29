"""Parsing in worker processes: the same result as in one process, whatever happens to the workers.

The per-file functions tested first are what both modes run. The tests that start real worker
processes also assert how many files came from them: a silent fall-back to this process would
otherwise let every "same result" comparison pass without a single worker having run.
"""

from __future__ import annotations

import concurrent.futures
import gc
import json
import pickle
import subprocess
import sys
from concurrent.futures.process import BrokenProcessPool
from pathlib import Path
from typing import Any

import pytest
from typer.testing import CliRunner

from configsentry import Config, cli, scan
from configsentry.cli import app
from configsentry.discovery import DiscoveredFile, discover, scan_base
from configsentry.models import ScanResult, Unknown
from configsentry.output import FORMATS, render
from configsentry.output.report import build_report
from configsentry.parsers import kubernetes as k8s_parser
from configsentry.parsers import terraform as tf_parser
from helpers import FIXTURES, PARSER_FIXTURES

runner = CliRunner()


def _bucket(name: str) -> str:
    return f'resource "aws_s3_bucket" "{name}" {{\n  bucket = "cs-{name}"\n  acl    = "public-read"\n}}\n'


def _pod(name: str) -> str:
    return (
        f"apiVersion: v1\nkind: Pod\nmetadata:\n  name: {name}\nspec:\n  containers:\n"
        "    - name: app\n      image: nginx\n      securityContext:\n        privileged: true\n"
    )


def _tree(root: Path, folders: int) -> Path:
    """`folders` directories, each with one Terraform file and one manifest (insecure on purpose)."""
    for number in range(folders):
        folder = root / f"stack{number:02d}"
        folder.mkdir(parents=True)
        (folder / "main.tf").write_text(_bucket(f"b{number:02d}"), encoding="utf-8")
        (folder / "pod.yaml").write_text(_pod(f"p{number:02d}"), encoding="utf-8")
    return root


def _plain(value: Any) -> Any:
    """Comparable copy of a value: `Unknown` by content, mappings as ordered pairs."""
    if isinstance(value, Unknown):
        return ("unknown", value.reason, value.ref, value.parts, _plain(value.partial), value.error)
    if isinstance(value, dict):
        return [(key, _plain(item)) for key, item in value.items()]
    if isinstance(value, list | tuple):
        return [_plain(item) for item in value]
    return value


def _everything(result: ScanResult) -> dict[str, Any]:
    """All a scan produced that does not depend on the clock, in the order it was produced."""
    counts = ("files", "terraform_files", "kubernetes_files", "resources", "rules", "baseline")
    return {
        "findings": [finding.model_dump() for finding in result.findings],
        "resources": [_plain(resource.model_dump()) for resource in result.resources],
        "risks": [risk.model_dump() for risk in result.risks],
        "notices": [notice.model_dump() for notice in result.notices],
        "sources": list(result.sources.items()),
        "secrets": sorted(result.secrets),
        "counts": {name: result.stats[name] for name in counts},
    }


def _from_workers(result: ScanResult) -> tuple[int, int, int]:
    return result.stats["parse_workers"], result.stats["files_from_workers"], result.stats["files"]


# --------------------------------------------------------------------------- one file at a time


def test_terraform_file_gives_its_text_and_blocks(tmp_path: Path) -> None:
    path = tmp_path / "main.tf"
    path.write_text(_bucket("logs"), encoding="utf-8")
    parsed = tf_parser.parse_file(path, "main.tf", Config())
    assert parsed.text == _bucket("logs") and parsed.notices == []
    assert parsed.body is not None
    blocks = [(b.type, b.labels, b.line, b.end_line, b.file) for b in parsed.body.blocks]
    assert blocks == [("resource", ["aws_s3_bucket", "logs"], 1, 4, "main.tf")]
    assert sorted(parsed.body.blocks[0].body.attrs) == ["acl", "bucket"]


def test_broken_terraform_file_gives_its_text_and_the_notice_of_a_scan(tmp_path: Path) -> None:
    path = tmp_path / "bad.tf"
    path.write_text('resource "aws_s3_bucket" "x" {\n  bucket = \n}\n', encoding="utf-8")
    parsed = tf_parser.parse_file(path, "bad.tf", Config())
    assert parsed.body is None and parsed.text == path.read_text(encoding="utf-8")
    assert [notice.kind for notice in parsed.notices] == ["parse_error"]
    assert parsed.notices == scan(tmp_path, Config()).notices, "exactly what a scan reports for this file"


def test_binary_terraform_file_gives_no_text(tmp_path: Path) -> None:
    path = tmp_path / "binary.tf"
    path.write_bytes(b"resource" + bytes(20))
    parsed = tf_parser.parse_file(path, "binary.tf", Config())
    assert parsed.text is None and parsed.body is None
    assert [(notice.kind, notice.message) for notice in parsed.notices] == [("skipped", "binary file, not scanned")]


def test_manifest_file_gives_its_text_and_resources(tmp_path: Path) -> None:
    path = tmp_path / "pods.yaml"
    path.write_text(_pod("one") + "---\n" + _pod("two"), encoding="utf-8")
    item = DiscoveredFile(path=path, rel="pods.yaml", kind="kubernetes")
    parsed = k8s_parser.parse_file(tmp_path, item, Config())
    assert parsed.text == path.read_text(encoding="utf-8") and parsed.notices == []
    found = [(resource.id, resource.location.start_line) for resource in parsed.resources]
    assert found == [("pods.yaml:Pod/default/one", 1), ("pods.yaml:Pod/default/two", 12)]


def test_helm_template_is_recognised_one_file_at_a_time(tmp_path: Path) -> None:
    chart = tmp_path / "chart"
    (chart / "templates").mkdir(parents=True)
    (chart / "Chart.yaml").write_text("apiVersion: v2\nname: demo\nversion: 0.1.0\n", encoding="utf-8")
    template = chart / "templates" / "pod.yaml"
    template.write_text("apiVersion: v1\nkind: Pod\nmetadata:\n  name: {{ .Release.Name }}\n", encoding="utf-8")
    item = DiscoveredFile(path=template, rel="chart/templates/pod.yaml", kind="kubernetes")
    parsed = k8s_parser.parse_file(tmp_path, item, Config())
    assert parsed.resources == [] and parsed.text is not None
    assert [(notice.kind, notice.message) for notice in parsed.notices] == [("not_scanned", k8s_parser.HELM_MESSAGE)]


def test_a_terraform_file_parsed_ahead_is_not_read_again(tmp_path: Path) -> None:
    path = tmp_path / "main.tf"
    path.write_text(_bucket("before"), encoding="utf-8")
    files, _ = discover(tmp_path, Config())
    ahead = {"main.tf": tf_parser.parse_file(path, "main.tf", Config())}
    path.write_text(_bucket("after"), encoding="utf-8")
    resources, notices, sources = tf_parser.parse_terraform(scan_base(tmp_path), files, Config(), ahead)
    assert [resource.address for resource in resources] == ["aws_s3_bucket.before"]
    assert sources == {"main.tf": _bucket("before")} and notices == []


def test_a_manifest_parsed_ahead_is_not_read_again(tmp_path: Path) -> None:
    path = tmp_path / "pod.yaml"
    path.write_text(_pod("before"), encoding="utf-8")
    files, _ = discover(tmp_path, Config())
    base = scan_base(tmp_path)
    ahead = {"pod.yaml": k8s_parser.parse_file(base, files[0], Config())}
    path.write_text(_pod("after"), encoding="utf-8")
    resources, notices, sources = k8s_parser.parse_kubernetes(base, files, Config(), ahead)
    assert [resource.address for resource in resources] == ["Pod/default/before"]
    assert sources == {"pod.yaml": _pod("before")} and notices == []


@pytest.mark.parametrize("folder", ["tf_basic", "tf_module", "tf_exprs", "tf_broken", "k8s"])
def test_per_file_results_survive_the_trip_between_processes(folder: str) -> None:
    """A process pool pickles what a worker returns: the copy must give the same resources."""
    root = PARSER_FIXTURES / folder
    config = Config()
    files, _ = discover(root, config)
    base = scan_base(root)
    terraform = [item for item in files if item.kind == "terraform"]
    manifests = [item for item in files if item.kind == "kubernetes"]
    assert files, folder
    ahead: dict[str, Any] = {item.rel: tf_parser.parse_file(item.path, item.rel, config) for item in terraform}
    ahead.update({item.rel: k8s_parser.parse_file(base, item, config) for item in manifests})
    copy = pickle.loads(pickle.dumps(ahead))  # noqa: S301 - written one line above
    for parse, group in ((tf_parser.parse_terraform, terraform), (k8s_parser.parse_kubernetes, manifests)):
        direct = parse(base, group, config)
        copied = parse(base, group, config, {rel: copy[rel] for rel in ahead})
        assert [_plain(resource.model_dump()) for resource in copied[0]] == [
            _plain(resource.model_dump()) for resource in direct[0]
        ]
        assert copied[1] == direct[1] and list(copied[2].items()) == list(direct[2].items())


def test_discovery_records_the_size_of_every_file(tmp_path: Path) -> None:
    _tree(tmp_path, 2)
    files, _ = discover(tmp_path, Config())
    assert [item.size for item in files] == [item.path.stat().st_size for item in files]
    assert all(item.size > 0 for item in files) and len(files) == 4


# --------------------------------------------------------------------------- how many workers


def _files(count: int, size: int) -> list[DiscoveredFile]:
    return [
        DiscoveredFile(path=Path(f"f{n}.tf"), rel=f"f{n:05d}.tf", kind="terraform", size=size) for n in range(count)
    ]


def test_one_job_means_no_worker_processes() -> None:
    from configsentry import parallel

    assert parallel.worker_count(1, _files(5000, 4096), cpus=16) == 0


def test_a_single_file_is_parsed_in_this_process() -> None:
    from configsentry import parallel

    assert parallel.worker_count(8, _files(1, 4_000_000), cpus=16) == 0
    assert parallel.worker_count(0, _files(1, 4_000_000), cpus=16) == 0


def test_an_explicit_job_count_is_the_callers_choice_up_to_one_worker_per_chunk() -> None:
    from configsentry import parallel

    assert parallel.worker_count(4, _files(1000, 2048), cpus=2) == 4
    assert parallel.worker_count(8, _files(parallel.CHUNK_FILES + 4, 100), cpus=16) == 2


def test_automatic_mode_starts_workers_only_for_a_large_input() -> None:
    from configsentry import parallel

    small = _files(10, parallel.AUTO_MIN_BYTES // 10 - 1)
    large = _files(1000, 2300)  # the size of the performance corpus
    assert parallel.worker_count(0, small, cpus=16) == 0
    assert parallel.worker_count(0, large, cpus=16) == parallel.MAX_AUTO_WORKERS
    assert parallel.worker_count(0, large, cpus=2) == 2
    assert parallel.worker_count(0, large, cpus=1) == 0, "one processor: workers would only take turns"


def test_chunks_hold_every_file_once_in_order_and_a_large_file_alone() -> None:
    from configsentry import parallel

    large = DiscoveredFile(path=Path("large.tf"), rel="large.tf", kind="terraform", size=parallel.CHUNK_BYTES * 3)
    files = [*_files(50, 3000), large, *_files(5, 10)]
    chunks = parallel.chunks(files)
    assert [item for chunk in chunks for item in chunk] == files
    assert all(0 < len(chunk) <= parallel.CHUNK_FILES for chunk in chunks)
    assert [large] in chunks
    assert all(sum(item.size for item in chunk) <= parallel.CHUNK_BYTES for chunk in chunks if chunk != [large])


@pytest.mark.parametrize("jobs", [-1, 33, 1000])
def test_scan_rejects_a_job_count_out_of_range(tmp_path: Path, jobs: int) -> None:
    _tree(tmp_path, 1)
    with pytest.raises(ValueError, match="jobs"):
        scan(tmp_path, Config(), jobs=jobs)


# --------------------------------------------------------------------------- real worker processes


@pytest.fixture(scope="module")
def in_one_process() -> ScanResult:
    return scan(FIXTURES, Config(), strict=True)


@pytest.fixture(scope="module")
def with_workers() -> ScanResult:
    return scan(FIXTURES, Config(), strict=True, jobs=2)


def test_scan_with_worker_processes_gives_the_same_result(in_one_process: ScanResult, with_workers: ScanResult) -> None:
    workers, from_workers, files = _from_workers(with_workers)
    assert workers == 2 and from_workers == files > 300, "every file was parsed by a worker"
    assert _from_workers(in_one_process) == (0, 0, files)
    assert len(with_workers.findings) > 1000
    assert _everything(with_workers) == _everything(in_one_process)


def test_reports_are_identical_with_and_without_workers(in_one_process: ScanResult, with_workers: ScanResult) -> None:
    """All five writers are fed by one report model: equal models, equal reports."""
    same_clock = with_workers.model_copy(
        update={"started_at": in_one_process.started_at, "duration_s": in_one_process.duration_s}
    )
    assert build_report(same_clock, Config()) == build_report(in_one_process, Config())
    assert set(FORMATS) == {"table", "json", "sarif", "junit", "html"}
    for fmt in ("json", "sarif", "junit"):
        assert render(fmt, same_clock, Config()) == render(fmt, in_one_process, Config()), fmt


def test_a_small_scan_in_automatic_mode_starts_no_worker(tmp_path: Path) -> None:
    result = scan(_tree(tmp_path, 3), Config(), jobs=0)
    assert _from_workers(result) == (0, 0, 6)


def _deep_tree(root: Path) -> Path:
    _tree(root, 24)
    deep = root / "deep"
    deep.mkdir()
    lists = "[" * 400 + "1" + "]" * 400
    (deep / "deep.tf").write_text(f'resource "aws_s3_bucket" "deep" {{\n  tags = {lists}\n}}\n', encoding="utf-8")
    flow = "[" * 150 + "]" * 150  # over the limit of 100 levels: a notice, also when a worker parses it
    (deep / "flow.yaml").write_text(
        f"apiVersion: v1\nkind: ConfigMap\nmetadata:\n  name: deep\ndata:\n  x: {flow}\n", encoding="utf-8"
    )
    return root


def test_a_file_nested_too_deeply_to_send_back_is_parsed_in_this_process(tmp_path: Path) -> None:
    """python-hcl2 parses 400 nested lists; pickling that tree hits the recursion limit in the worker."""
    tree = _deep_tree(tmp_path)
    alone = scan(tree, Config(), strict=True)
    shared = scan(tree, Config(), strict=True, jobs=2)
    workers, from_workers, files = _from_workers(shared)
    assert workers == 2 and files == 50
    assert 0 < from_workers < files, "the chunk with the deep file fell back, the other chunks did not"
    assert "aws_s3_bucket.deep" in {resource.address for resource in shared.resources}
    assert [notice.file for notice in shared.notices if notice.kind == "parse_error"] == ["deep/flow.yaml"]
    assert _everything(shared) == _everything(alone)


class _NoProcesses:
    def __init__(self, *_args: Any, **_kwargs: Any) -> None:
        raise OSError("this system cannot start a process")


def test_scan_still_works_when_no_process_can_be_started(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    tree = _tree(tmp_path, 20)
    alone = scan(tree, Config(), strict=True)
    monkeypatch.setattr(concurrent.futures, "ProcessPoolExecutor", _NoProcesses)
    shared = scan(tree, Config(), strict=True, jobs=4)
    assert _from_workers(shared) == (0, 0, 40)
    assert _everything(shared) == _everything(alone)


class _BreakingPool:
    """Stands in for the process pool: runs chunks in this process until it 'breaks'."""

    breaks_at = 2  # the third chunk is the first one that is lost
    refuses_at = 99

    def __init__(self, *_args: Any, **_kwargs: Any) -> None:
        self.submitted = 0

    def submit(self, function: Any, *args: Any) -> concurrent.futures.Future[Any]:
        if self.submitted >= self.refuses_at:
            raise BrokenProcessPool("the pool is broken")
        future: concurrent.futures.Future[Any] = concurrent.futures.Future()
        if self.submitted >= self.breaks_at:
            future.set_exception(BrokenProcessPool("a worker process died"))
        else:
            future.set_result(function(*args))
        self.submitted += 1
        return future

    def shutdown(self, wait: bool = True, *, cancel_futures: bool = False) -> None:
        return None


@pytest.mark.parametrize("refuses_at", [99, 3])
def test_scan_recovers_when_the_worker_pool_breaks(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, refuses_at: int
) -> None:
    """Chunks whose result is lost, and chunks the broken pool no longer accepts, are parsed here."""
    from configsentry import parallel

    tree = _tree(tmp_path, 40)
    alone = scan(tree, Config(), strict=True)
    monkeypatch.setattr(_BreakingPool, "refuses_at", refuses_at)
    monkeypatch.setattr(concurrent.futures, "ProcessPoolExecutor", _BreakingPool)
    shared = scan(tree, Config(), strict=True, jobs=4)
    workers, from_workers, files = _from_workers(shared)
    assert (workers, files) == (4, 80)
    assert from_workers == 2 * parallel.CHUNK_FILES, "only the two chunks delivered before the break"
    assert _everything(shared) == _everything(alone)


@pytest.mark.parametrize("pool", [None, _NoProcesses, _BreakingPool])
@pytest.mark.parametrize("enabled", [True, False])
def test_the_garbage_collector_is_left_as_it_was_found(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, pool: Any, enabled: bool
) -> None:
    tree = _tree(tmp_path, 20)
    if pool is not None:
        monkeypatch.setattr(concurrent.futures, "ProcessPoolExecutor", pool)
    was_enabled = gc.isenabled()
    try:
        if enabled:
            gc.enable()
        else:
            gc.disable()
        scan(tree, Config(), jobs=2)
        assert gc.isenabled() is enabled
    finally:
        if was_enabled:
            gc.enable()
        else:
            gc.disable()


# --------------------------------------------------------------------------- real main modules

GUARDED = """\
import json
import sys

from configsentry import Config, scan

{guard}
    result = scan(sys.argv[1], Config(), jobs=2)
    stats = result.stats
    print(json.dumps([stats["parse_workers"], stats["files_from_workers"], stats["files"], len(result.findings)]))
"""


def _run_script(tmp_path: Path, guard: str, tree: Path) -> subprocess.CompletedProcess[bytes]:
    script = tmp_path / "caller.py"
    script.write_text(GUARDED.format(guard=guard), encoding="utf-8")
    return subprocess.run([sys.executable, str(script), str(tree)], capture_output=True, timeout=180, check=False)


def test_a_script_with_a_main_guard_gets_its_files_from_workers(tmp_path: Path) -> None:
    """Windows starts a worker by importing the caller's main module again; the guard keeps that harmless."""
    tree = _tree(tmp_path / "tree", 20)
    done = _run_script(tmp_path, 'if __name__ == "__main__":', tree)
    assert done.returncode == 0, done.stderr.decode("utf-8", "replace")
    assert json.loads(done.stdout) == [2, 40, 40, len(scan(tree, Config()).findings)]
    assert done.stderr == b""


def test_a_script_without_a_main_guard_still_gets_the_right_result(tmp_path: Path) -> None:
    """Without the guard every worker runs the script again and fails to start workers of its own.

    That is how Python behaves where workers are started by importing the main module (Windows,
    macOS). What ConfigSentry adds is the fall-back: the calling process parses everything itself.
    Where workers are forked instead (Linux) the guard is not needed and they simply work.
    """
    tree = _tree(tmp_path / "tree", 20)
    done = _run_script(tmp_path, "if True:", tree)
    assert done.returncode == 0, done.stderr.decode("utf-8", "replace")
    lines = [json.loads(line) for line in done.stdout.decode("utf-8").splitlines() if line.strip()]
    expected = len(scan(tree, Config()).findings)
    assert lines[-1][2:] == [40, expected], "the calling process finished the scan"
    if lines[-1][1] == 0:
        assert b"RuntimeError" in done.stderr, "the workers said why they could not start"
    else:
        assert lines[-1][:2] == [2, 40] and done.stderr == b""


# --------------------------------------------------------------------------- command line


def _json_report(*args: object) -> dict[str, Any]:
    result = runner.invoke(app, [str(arg) for arg in args])
    assert result.exit_code == 1, result.stderr
    document: dict[str, Any] = json.loads(result.stdout)
    for clock in ("started_at", "duration_s"):
        assert clock in document["scan"], clock
        del document["scan"][clock]
    return document


def test_command_line_report_is_the_same_with_workers(tmp_path: Path) -> None:
    tree = _tree(tmp_path, 20)
    assert _json_report("scan", tree, "--format", "json", "--jobs", 2) == _json_report(
        "scan", tree, "--format", "json", "--jobs", 1
    )


def test_jobs_option_reaches_the_scan_and_defaults_to_automatic(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    tree = _tree(tmp_path / "tree", 1)
    seen: list[dict[str, Any]] = []
    real = cli.scan

    def spy(path: Path, config: Config, **options: Any) -> ScanResult:
        seen.append(options)
        return real(path, config, **options)

    monkeypatch.setattr(cli, "scan", spy)
    assert runner.invoke(app, ["scan", str(tree), "--jobs", "3"]).exit_code == 1
    assert runner.invoke(app, ["scan", str(tree)]).exit_code == 1
    created = runner.invoke(app, ["baseline", "create", str(tree), "-o", str(tmp_path / "b.json"), "--jobs", "2"])
    assert created.exit_code == 0
    assert [options["jobs"] for options in seen] == [3, 0, 2]


@pytest.mark.parametrize("value", ["-1", "33", "many"])
def test_jobs_option_rejects_values_out_of_range(tmp_path: Path, value: str) -> None:
    tree = _tree(tmp_path, 1)
    result = runner.invoke(app, ["scan", str(tree), "--jobs", value])
    assert result.exit_code == 2 and result.stdout == ""
    assert "Invalid value for '--jobs'" in result.stderr, "the option exists and names what is wrong"


# --------------------------------------------------------------------------- what the workers cost


def _ahead(tree: Path, jobs: int = 2) -> tuple[Any, int]:
    """Parse a tree in workers; returns what they delivered and the collector's youngest count."""
    from configsentry import parallel

    files, _ = discover(tree, Config())
    ahead = parallel.parse_ahead(scan_base(tree), files, Config(), jobs)
    return ahead, gc.get_count()[0]


def test_results_from_workers_are_not_left_in_the_youngest_generation(tmp_path: Path) -> None:
    """Left there, the collector walks every one of them three times while the scan goes on.

    On the 1,000-file corpus that made the evaluation of the Terraform files take 1.2 s instead of
    0.25 s (docs/VALIDATION.md section 9.2).
    """
    tree = _tree(tmp_path, 100)
    frozen, full_collections = gc.get_freeze_count(), gc.get_stats()[2]["collections"]
    ahead, young = _ahead(tree)
    assert len(ahead.files) == 200 and ahead.workers == 2
    assert young < 1000, "one collection moved the results to the oldest generation"
    assert gc.get_stats()[2]["collections"] > full_collections
    assert gc.get_freeze_count() == frozen, "what the program (or Python itself) keeps frozen is not touched"


def test_a_caller_that_switched_the_collector_off_gets_no_collection(tmp_path: Path) -> None:
    tree = _tree(tmp_path, 100)
    was_enabled = gc.isenabled()
    gc.disable()
    try:
        full_collections = gc.get_stats()[2]["collections"]
        ahead, _ = _ahead(tree)
        assert len(ahead.files) == 200
        assert gc.get_stats()[2]["collections"] == full_collections and not gc.isenabled()
    finally:
        if was_enabled:
            gc.enable()


def test_a_worker_does_not_load_what_only_the_main_process_needs() -> None:
    """Every worker pays for its imports before it parses its first file."""
    code = (
        "import sys\nimport configsentry.parallel\n"
        "print(sorted(name for name in sys.modules if name.split('.')[0] in "
        "{'configsentry', 'networkx', 'jinja2', 'jsonschema', 'typer', 'rich'}))"
    )
    done = subprocess.run([sys.executable, "-c", code], capture_output=True, timeout=120, check=True)
    loaded = set(json.loads(done.stdout.decode("ascii").replace("'", '"')))
    assert {"configsentry.parallel", "configsentry.parsers.terraform", "configsentry.parsers.kubernetes"} <= loaded
    unwanted = {name for name in loaded if name.split(".")[0] != "configsentry"}
    unwanted |= loaded & {"configsentry.scanner", "configsentry.engine", "configsentry.graph", "configsentry.risk"}
    unwanted |= {name for name in loaded if name.startswith(("configsentry.rules", "configsentry.output"))}
    assert not unwanted, sorted(unwanted)


def test_the_package_still_offers_its_names_without_loading_them_first() -> None:
    code = (
        "import configsentry\n"
        "from configsentry import Config, ConfigError, Finding, ResourceRisk, ScanResult, Severity, scan\n"
        "assert configsentry.scan is scan and configsentry.Config is Config\n"
        "listed = sorted(name for name in dir(configsentry) if name in configsentry.__all__)\n"
        "assert sorted(configsentry.__all__) == listed, listed\n"
        "try:\n    configsentry.no_such_name\nexcept AttributeError as error:\n    print(error)\n"
    )
    done = subprocess.run([sys.executable, "-c", code], capture_output=True, timeout=120, check=False)
    assert done.returncode == 0, done.stderr.decode("utf-8", "replace")
    assert done.stdout.decode("ascii").strip() == "module 'configsentry' has no attribute 'no_such_name'"


def test_an_unknown_name_of_the_package_is_an_attribute_error() -> None:
    import configsentry

    with pytest.raises(AttributeError, match="no attribute 'no_such_name'"):
        _ = configsentry.no_such_name
    assert {"Config", "scan", "ScanResult"} <= set(dir(configsentry))


# --------------------------------------------------------------------------- deeply nested YAML


def _band_tree(root: Path) -> Path:
    """YAML nested 462 to 490 levels: the band in which the first version depended on the call stack.

    The YAML library used to run into Python's recursion limit somewhere in this band, earlier or
    later depending on how deep the stack already was, and a worker process calls the parser from
    a different depth than the command line does. Each file starts with a manifest that has
    findings, so that a difference would show in the findings and not only in a notice. Lists
    nested in lists were the second input that behaved that way.
    """
    _tree(root, 24)
    (root / "deep").mkdir()
    for levels in range(462, 491):
        flow = "[" * levels + "]" * levels
        deep = f"---\napiVersion: v1\nkind: ConfigMap\nmetadata:\n  name: deep{levels}\ndata:\n  x: {flow}\n"
        (root / "deep" / f"band{levels}.yaml").write_text(_pod(f"first{levels}") + deep, encoding="utf-8")
    (root / "lists").mkdir()
    for count in (60, 190, 200, 210, 220):
        inner = "{apiVersion: v1, kind: ConfigMap, metadata: {name: inner}}"
        for _ in range(count):
            inner = "{apiVersion: v1, kind: List, items: [" + inner + "]}"
        (root / "lists" / f"lists{count}.yaml").write_text(inner + "\n", encoding="utf-8")
    return root


def test_deeply_nested_yaml_gives_the_same_json_report_with_and_without_workers(tmp_path: Path) -> None:
    """The whole report, findings and notices, for `--jobs 1` and `--jobs 4`."""
    tree = _band_tree(tmp_path)
    one = _json_report("scan", tree, "--format", "json", "--jobs", 1)
    four = _json_report("scan", tree, "--format", "json", "--jobs", 4)
    assert four == one
    assert [notice["file"] for notice in one["notices"]] == sorted(
        [f"deep/band{levels}.yaml" for levels in range(462, 491)]
        + [f"lists/lists{count}.yaml" for count in (60, 190, 200, 210, 220)]
    )
    assert {(notice["kind"], notice["line"], notice["message"]) for notice in one["notices"]} == {
        ("parse_error", None, "document is nested deeper than the limit of 100 levels")
    }
    with_findings = {finding["file"] for finding in one["findings"]}
    assert len(with_findings) == 48 and all(name.startswith("stack") for name in with_findings), (
        "a file with a document past the limit is dropped as a whole, its first document included"
    )


def test_deeply_nested_yaml_really_goes_through_the_workers(tmp_path: Path) -> None:
    tree = _band_tree(tmp_path)
    shared = scan(tree, Config(), strict=True, jobs=4)
    assert _from_workers(shared) == (4, 82, 82), "every file was parsed in a worker, none fell back"
    assert _everything(shared) == _everything(scan(tree, Config(), strict=True))


def test_everything_the_command_line_prints_is_the_same_with_workers(tmp_path: Path) -> None:
    """Report on stdout and messages on stderr of real processes, for `--jobs 1` and `--jobs 4`.

    Workers share the terminal of the main process, so anything one of them prints would show.
    The YAML library printed a warning of its own, once per process, for a file that defines an
    anchor twice and for a `%YAML 1.1` file with a number like `1e3`.
    """
    tree = _band_tree(tmp_path)
    (tree / "anchors").mkdir()
    (tree / "old").mkdir()
    for number in range(40):
        text = f"a: &x one\nb: &x two\napiVersion: v1\nkind: ConfigMap\nmetadata:\n  name: again{number}\n"
        (tree / "anchors" / f"again{number:02d}.yaml").write_text(text, encoding="utf-8")
        head = f"%YAML 1.1\n---\napiVersion: v1\nkind: ConfigMap\nmetadata:\n  name: old{number}\n"
        (tree / "old" / f"old{number:02d}.yaml").write_text(head + f"data:\n  x: 1e{number}\n", encoding="utf-8")
    printed = {}
    for jobs in ("1", "4"):
        done = subprocess.run(
            [sys.executable, "-m", "configsentry", "scan", str(tree), "--format", "json", "--jobs", jobs],
            capture_output=True,
            timeout=300,
            check=False,
        )
        assert done.returncode == 1, done.stderr.decode("utf-8", "replace")
        document = json.loads(done.stdout)
        del document["scan"]["started_at"], document["scan"]["duration_s"]
        printed[jobs] = (document, done.stderr.decode("ascii").splitlines())
    assert printed["4"] == printed["1"]
    document, messages = printed["1"]
    assert len(messages) == 1 and messages[0].startswith("configsentry: FAIL - "), messages
    assert len(document["notices"]) == 34 and document["scan"]["files"] == 162
