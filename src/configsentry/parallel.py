"""Parse files in worker processes, for scans large enough to pay for starting them.

A worker does only what needs one file: read it, decode it, parse it, and for Kubernetes turn its
documents into resources. Everything that needs more than one file (module loading and expression
evaluation with their work budget, the graph, the rules, the risk stage) stays in the calling
process, which also parses every file a worker did not deliver. Both places call the same two
functions, so a result does not depend on where its file was parsed.

This is the only module that starts processes, and the only thing it starts is a pool of workers
of the same Python interpreter that run `parse_chunk` (docs/SECURITY.md, section 2).
"""

from __future__ import annotations

import gc
import os
from collections.abc import Sequence
from dataclasses import dataclass, field
from pathlib import Path

from configsentry.config import Config
from configsentry.discovery import DiscoveredFile
from configsentry.parsers.kubernetes import ManifestFile
from configsentry.parsers.kubernetes import parse_file as parse_manifest_file
from configsentry.parsers.terraform import TerraformFile
from configsentry.parsers.terraform import parse_file as parse_terraform_file

__all__ = [
    "AUTO_BYTES_PER_WORKER",
    "AUTO_MIN_BYTES",
    "CHUNK_BYTES",
    "CHUNK_FILES",
    "MAX_AUTO_WORKERS",
    "MAX_JOBS",
    "ParsedAhead",
    "chunks",
    "parse_ahead",
    "parse_chunk",
    "worker_count",
]

MAX_JOBS = 32  # upper bound of the `jobs` setting
CHUNK_FILES = 16  # files in one task for a worker, at most
CHUNK_BYTES = 64 * 1024  # bytes in one task, unless a single file is larger

# Automatic mode, from the measurements in docs/VALIDATION.md section 9.2. Starting the workers
# costs about as much as parsing 0.45 MB in one process, so smaller scans stay in this process.
# Six workers are where the gain flattens: eight are 3% to 6% faster and need 17% more memory.
AUTO_MIN_BYTES = 512 * 1024
AUTO_BYTES_PER_WORKER = 128 * 1024
MAX_AUTO_WORKERS = 6

ParsedFile = TerraformFile | ManifestFile


@dataclass
class ParsedAhead:
    """What the workers delivered: per-file results by relative path, and how many workers ran."""

    files: dict[str, ParsedFile] = field(default_factory=dict)
    workers: int = 0


def chunks(files: Sequence[DiscoveredFile]) -> list[list[DiscoveredFile]]:
    """Consecutive groups of files, each one task for a worker."""
    groups: list[list[DiscoveredFile]] = []
    current: list[DiscoveredFile] = []
    size = 0
    for item in files:
        if current and (len(current) >= CHUNK_FILES or size + item.size > CHUNK_BYTES):
            groups.append(current)
            current, size = [], 0
        current.append(item)
        size += item.size
    if current:
        groups.append(current)
    return groups


def worker_count(jobs: int, files: Sequence[DiscoveredFile], cpus: int | None = None) -> int:
    """How many worker processes to use for these files; 0 means: parse in this process.

    `jobs` 1 never uses workers. A larger number is the caller's choice and is used up to one
    worker per chunk. 0 decides from the size of the input and the number of processors.
    """
    groups = len(chunks(files))
    if jobs == 1 or groups < 2:
        return 0
    if jobs > 1:
        return min(jobs, groups, MAX_JOBS)
    available = cpus if cpus is not None else (os.cpu_count() or 1)
    total = sum(item.size for item in files)
    if available < 2 or total < AUTO_MIN_BYTES:
        return 0
    return max(2, min(available, MAX_AUTO_WORKERS, groups, total // AUTO_BYTES_PER_WORKER))


def parse_chunk(base: Path, config: Config, chunk: Sequence[DiscoveredFile]) -> list[ParsedFile]:
    """Parse a group of files one by one. This is all a worker process ever runs."""
    chart_dirs: dict[Path, bool] = {}
    results: list[ParsedFile] = []
    for item in chunk:
        if item.kind == "terraform":
            results.append(parse_terraform_file(item.path, item.rel, config))
        else:
            results.append(parse_manifest_file(base, item, config, chart_dirs))
    return results


def parse_ahead(base: Path, files: Sequence[DiscoveredFile], config: Config, jobs: int) -> ParsedAhead:
    """Parse files in worker processes where that pays off.

    A pool that cannot start, a worker that dies and a result that cannot be sent back are not
    errors: the files concerned are missing from the answer and the caller parses them itself.
    """
    ahead = ParsedAhead()
    workers = worker_count(jobs, files)
    if workers == 0:
        return ahead
    # The results arrive as millions of new objects without a single reference cycle. With the
    # cyclic collector running, unpacking them takes five times as long (docs/VALIDATION.md 9.2).
    collector_was_on = gc.isenabled()
    gc.disable()
    try:
        _run_pool(base, config, chunks(files), workers, ahead)
    finally:
        if collector_was_on:
            gc.enable()
            # Left in the youngest generation, the results would be walked once per generation on
            # their way up, in the middle of the scan. One collection now moves them to the oldest
            # generation in a single walk. (`gc.freeze()` would avoid even that walk, but it would
            # also unfreeze what the calling program froze.)
            gc.collect()
    return ahead


def _run_pool(base: Path, config: Config, groups: list[list[DiscoveredFile]], workers: int, ahead: ParsedAhead) -> None:
    try:
        # Imported here: a scan in one process never loads the process machinery.
        from concurrent.futures import ProcessPoolExecutor
        from concurrent.futures.process import BrokenProcessPool

        pool = ProcessPoolExecutor(max_workers=workers)
    except (ImportError, NotImplementedError, OSError, ValueError):
        return  # this system cannot start worker processes
    ahead.workers = workers
    try:
        handed_out = []
        try:
            for group in groups:
                handed_out.append((group, pool.submit(parse_chunk, base, config, group)))
        except (BrokenProcessPool, OSError):
            pass  # the pool broke while it was being filled
        for group, future in handed_out:
            try:
                results = future.result()
            except Exception:  # noqa: S112 - a dead worker, or a result too deeply nested to pickle
                continue
            if len(results) == len(group):
                for item, result in zip(group, results, strict=True):
                    ahead.files[item.rel] = result
    finally:
        pool.shutdown(wait=True, cancel_futures=True)
