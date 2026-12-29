"""Check that a scan gives the same result with and without worker processes.

    python scripts/compare_jobs.py [<path> ...] [--jobs 4]

Every path is scanned twice, once in this process and once with worker processes, and everything
the two scans produced is compared in the order it was produced: findings, resources with their
attribute values and line maps, risk entries, notices, the text of every file and the detected
secrets. One line is printed per path; the exit code is 1 if any pair differs or if the workers
did not deliver a single file (a comparison that proves nothing).

One more tree is always compared, written for the purpose into `scratch/` of this project and
removed afterwards: YAML files nested 462 to 490 levels deep, and `kind: List` documents nested
in each other. These are the inputs for which the two modes once disagreed. A YAML library that
recurses runs into Python's recursion limit sooner or later depending on how deep the call stack
already is, and a worker process calls the parser from a different depth than this script does.
Each of the files starts with a manifest that has findings, so a difference shows in the findings
and not only in a notice.
"""

from __future__ import annotations

import argparse
import shutil
import tempfile
from pathlib import Path
from typing import Any

from configsentry import Config, ScanResult, scan
from configsentry.models import Unknown

PARTS = ("findings", "resources", "risks", "notices", "sources", "secrets", "counts")
DEPTH_BAND = range(462, 491)
NESTED_LISTS = (60, 150, 180, 190, 200, 210, 220, 240)
POD = (
    "apiVersion: v1\nkind: Pod\nmetadata:\n  name: {name}\nspec:\n  containers:\n"
    "    - name: app\n      image: nginx\n      securityContext:\n        privileged: true\n"
)


def plain(value: Any) -> Any:
    """Comparable copy of a value: `Unknown` by content, mappings as ordered pairs."""
    if isinstance(value, Unknown):
        return ("unknown", value.reason, value.ref, value.parts, plain(value.partial), value.error)
    if isinstance(value, dict):
        return [(key, plain(item)) for key, item in value.items()]
    if isinstance(value, list | tuple):
        return [plain(item) for item in value]
    return value


def everything(result: ScanResult) -> dict[str, Any]:
    counts = ("files", "terraform_files", "kubernetes_files", "resources", "rules", "baseline")
    return {
        "findings": [finding.model_dump() for finding in result.findings],
        "resources": [plain(resource.model_dump()) for resource in result.resources],
        "risks": [risk.model_dump() for risk in result.risks],
        "notices": [notice.model_dump() for notice in result.notices],
        "sources": list(result.sources.items()),
        "secrets": sorted(result.secrets),
        "counts": {name: result.stats[name] for name in counts},
    }


def write_deeply_nested_tree(root: Path) -> None:
    """The inputs described at the top of this file."""
    for levels in DEPTH_BAND:
        brackets = "[" * levels + "]" * levels
        deep = f"---\napiVersion: v1\nkind: ConfigMap\nmetadata:\n  name: deep{levels}\ndata:\n  x: {brackets}\n"
        (root / f"nested{levels}.yaml").write_text(POD.format(name=f"first{levels}") + deep, encoding="utf-8")
    for lists in NESTED_LISTS:
        inner = "{apiVersion: v1, kind: ConfigMap, metadata: {name: inner}}"
        for _ in range(lists):
            inner = "{apiVersion: v1, kind: List, items: [" + inner + "]}"
        (root / f"lists{lists}.yaml").write_text(
            POD.format(name=f"before{lists}") + "---\n" + inner + "\n", encoding="utf-8"
        )


def compare(label: str, target: Path, jobs: int) -> bool:
    """Scan `target` in both modes, print one line, return True when the results are identical."""
    alone = scan(target, Config())
    shared = scan(target, Config(), jobs=jobs)
    first, second = everything(alone), everything(shared)
    different = [part for part in PARTS if first[part] != second[part]]
    stats = shared.stats
    delivered = f"{stats['parse_workers']} workers delivered {stats['files_from_workers']} of {stats['files']} files"
    summary = f"{len(shared.findings)} findings, {len(shared.resources)} resources, {len(shared.notices)} notices"
    if different:
        verdict = "DIFFERENT in " + ", ".join(different)
    elif stats["files_from_workers"] == 0:
        verdict = "NOT COMPARED (no file came from a worker)"
    else:
        verdict = "identical"
    print(f"{label}: {verdict}; {summary}; {delivered}")
    return verdict == "identical"


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("targets", nargs="*", type=Path)
    parser.add_argument("--jobs", type=int, default=4, help="worker processes for the second scan (default 4)")
    arguments = parser.parse_args()

    results = [compare(target.as_posix(), target, arguments.jobs) for target in arguments.targets]

    scratch = Path(__file__).resolve().parents[1] / "scratch"
    scratch.mkdir(exist_ok=True)
    generated = Path(tempfile.mkdtemp(prefix="compare-jobs-", dir=scratch))
    try:
        write_deeply_nested_tree(generated)
        label = f"generated: YAML nested {DEPTH_BAND[0]} to {DEPTH_BAND[-1]} levels and lists in lists"
        results.append(compare(label, generated, arguments.jobs))
    finally:
        shutil.rmtree(generated, ignore_errors=True)
    return 0 if all(results) else 1


if __name__ == "__main__":
    raise SystemExit(main())
