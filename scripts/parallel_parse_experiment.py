"""Experiment for docs/VALIDATION.md section 9.1: would parsing in worker processes pay off?

    python scripts/parallel_parse_experiment.py scratch/perf-corpus <workers>     (0 = this process)

It parses every `.tf` and `.yaml` file of a tree with the two parsers ConfigSentry uses, either in
this process or in a pool of worker processes that send the parse trees back, and prints how long
the parsing and the unpacking of the results take.

It is kept as the record behind the table of section 9.1. Its "unpack" column is misleading: the
time it shows is mostly Python's cyclic garbage collector, which runs while the trees are
unpickled (section 9.2). The worker processes the package itself uses since Phase 10 are in
`src/configsentry/parallel.py`; this script is not part of them.
"""

from __future__ import annotations

import pickle
import sys
import time
from concurrent.futures import ProcessPoolExecutor
from pathlib import Path


def parse_terraform(text: str) -> bytes | str:
    import hcl2

    try:
        return pickle.dumps(hcl2.parses_to_tree(text), protocol=5)
    except Exception as exc:
        return repr(exc)


def parse_yaml(text: str) -> bytes | str:
    from ruamel.yaml import YAML

    try:
        return pickle.dumps(list(YAML(typ="safe", pure=True).compose_all(text)), protocol=5)
    except Exception as exc:
        return repr(exc)


def main() -> int:
    root = Path(sys.argv[1])
    workers = int(sys.argv[2])
    started = time.perf_counter()
    terraform = [path.read_text(encoding="utf-8") for path in sorted(root.rglob("*.tf"))]
    manifests = [path.read_text(encoding="utf-8") for path in sorted(root.rglob("*.yaml"))]
    read = time.perf_counter()
    if workers == 0:
        parsed_terraform = [parse_terraform(text) for text in terraform]
        parsed_manifests = [parse_yaml(text) for text in manifests]
    else:
        with ProcessPoolExecutor(max_workers=workers) as pool:
            first = pool.map(parse_terraform, terraform, chunksize=8)
            second = pool.map(parse_yaml, manifests, chunksize=8)
            parsed_terraform = list(first)
            parsed_manifests = list(second)
    parsed = time.perf_counter()
    results = [item for item in parsed_terraform + parsed_manifests if isinstance(item, bytes)]
    # The pickles were written a moment ago by this script's own worker processes.
    unpacked = [pickle.loads(item) for item in results]  # noqa: S301
    loaded = time.perf_counter()
    errors = len(parsed_terraform) + len(parsed_manifests) - len(results)
    print(
        f"workers={workers} files={len(terraform)}+{len(manifests)} read={read - started:.2f}s "
        f"parse={parsed - read:.2f}s unpack={loaded - parsed:.2f}s total={loaded - started:.2f}s "
        f"transferred={sum(len(item) for item in results) / 1e6:.1f} MB results={len(unpacked)} errors={errors}"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
