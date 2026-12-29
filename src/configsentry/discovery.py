"""Find the files to scan and read them, with skip-folder, symlink, size and encoding guards."""

from __future__ import annotations

import codecs
import fnmatch
import json
import os
import posixpath
import re
from collections.abc import Iterator
from dataclasses import dataclass
from pathlib import Path
from typing import Literal

from configsentry.config import CONFIG_FILE_NAMES, DEFAULT_SKIP_DIRS, Config, ConfigError
from configsentry.models import Notice
from configsentry.parsers.plan import looks_like_plan
from configsentry.paths import is_within, scan_base
from configsentry.sanitize import clean_line

__all__ = [
    "VALUES_SUFFIXES",
    "DiscoveredFile",
    "decode",
    "discover",
    "is_within",
    "matches_skip",
    "read_text",
    "scan_base",
]

VALUES_SUFFIXES = (".tfvars", ".tfvars.json")  # files that give values to the variables of a module
TERRAFORM_SUFFIXES = (".tf", *VALUES_SUFFIXES)
KUBERNETES_SUFFIXES = (".yaml", ".yml")
JSON_SUFFIXES = (".json",)
TERRAFORM_JSON_SUFFIX = ".tf.json"
_JSON_SNIFF_BYTES = 8192
_BINARY_SNIFF_BYTES = 8192
_NUL = bytes([0])
_CR = chr(13)
_LF = chr(10)
_BACKSLASH = chr(92)
_PLAN_START = re.compile(r'\A[\s\ufeff]*\{\s*"(?:format_version|terraform_version)"\s*:')
_JSON_MANIFEST_KEYS = tuple(re.compile(rf'"{key}"\s*:\s*"') for key in ("apiVersion", "kind"))

_BOMS: tuple[tuple[bytes, str], ...] = (
    (codecs.BOM_UTF8, "utf-8-sig"),
    (codecs.BOM_UTF32_LE, "utf-32"),
    (codecs.BOM_UTF32_BE, "utf-32"),
    (codecs.BOM_UTF16_LE, "utf-16"),
    (codecs.BOM_UTF16_BE, "utf-16"),
)


@dataclass(frozen=True)
class DiscoveredFile:
    """A file selected for scanning. `rel` is relative to the scan root with '/' separators.

    `size` is the size in bytes found during discovery (0 when not known); it only decides how
    files are grouped for worker processes.
    """

    path: Path
    rel: str
    kind: Literal["terraform", "kubernetes", "plan"]
    size: int = 0


def matches_skip(rel: str, patterns: list[str]) -> bool:
    """True when a '/'-separated relative path is covered by one of the config skip patterns.

    A pattern covers a path and everything below it. `*` stands for any text, a '/' included, and
    `**/` for any number of folders, none included.
    """
    for raw in patterns:
        pattern = raw.strip().replace(_BACKSLASH, "/").strip("/")
        if not pattern:
            continue
        pattern = posixpath.normpath(pattern)  # `./examples` and `examples` are the same folder
        if rel == pattern or rel.startswith(pattern + "/"):
            return True
        # With every '/' doubled, `**/` may take one slash of each side and so stand for no folder. It
        # stays one pass of fnmatch; trying each `**/` with and without would double the work each time.
        path = _double_slashes(rel)
        wanted = _double_slashes(re.sub(r"(\*\*/)+", "**/", pattern)).replace("//**//", "/**/")
        if fnmatch.fnmatchcase(path, wanted) or fnmatch.fnmatchcase(path, wanted + "//*"):
            return True
    return False


def _double_slashes(rel: str) -> str:
    return "//" + rel.replace("/", "//")


def _is_link(path: str) -> bool:
    is_junction = getattr(os.path, "isjunction", None)
    return os.path.islink(path) or bool(is_junction and is_junction(path))


def _kind_of(name: str) -> Literal["terraform", "kubernetes", "json"] | None:
    lower = name.lower()
    if lower.endswith(TERRAFORM_SUFFIXES):
        return "terraform"
    if lower.endswith(KUBERNETES_SUFFIXES):
        return "kubernetes"
    if lower.endswith(JSON_SUFFIXES) and not lower.endswith(TERRAFORM_JSON_SUFFIX):
        return "json"
    return None


def decode(data: bytes) -> str:
    """Bytes as text: UTF-8, or the encoding its byte order mark names (PowerShell writes UTF-16)."""
    encoding = next((name for bom, name in _BOMS if data.startswith(bom)), None)
    return data.decode(encoding or "utf-8", errors="replace")


def _json_kind(path: str, whole: bool) -> Literal["kubernetes", "plan"] | None:
    """What a JSON file is: a Kubernetes manifest, a Terraform plan (or state), or neither.

    A plan names itself in its first two keys; it may hold manifests (`kubernetes_manifest`), so it
    is recognised first. A plan whose keys were sorted is recognised only when it is scanned on its
    own (`whole`), because then the whole file is read. The keys of a manifest can stand anywhere
    (sorted, `kind` comes after `data`), so the rest of the file decides when its start does not.
    There the keys must have a text as value: a large schema mentions them too.
    """
    with open(path, "rb") as handle:
        data = handle.read(-1 if whole else _JSON_SNIFF_BYTES)
        head = decode(data)
        if _PLAN_START.match(head):
            return "plan"
        top = _top_keys(head) if whole else set()
        if {"format_version", "terraform_version"} <= top:
            return "plan"
        if '"apiVersion"' in head and '"kind"' in head:
            return "kubernetes"
        if looks_like_plan(head):
            return "plan"
        text = decode(data + handle.read())
    return "kubernetes" if all(key.search(text) for key in _JSON_MANIFEST_KEYS) else None


def _top_keys(text: str) -> set[str]:
    """The keys of a JSON object, or nothing for another text."""
    try:
        document = json.loads(text)
    except (ValueError, RecursionError):
        return set()
    return set(document) if isinstance(document, dict) else set()


def _check_file_target(path: Path) -> None:
    """Refuse a file that is not something ConfigSentry scans."""
    kind = _kind_of(path.name)
    try:
        json_kind = _json_kind(str(path), whole=True) if kind == "json" else None
    except OSError as exc:
        raise ConfigError(f"cannot read {path.name}: {exc.strerror or type(exc).__name__}") from exc
    if path.name in CONFIG_FILE_NAMES:
        problem = "it holds the settings of ConfigSentry"
    elif kind is None:
        problem = "ConfigSentry reads .tf, .tfvars, .yaml, .yml and .json files"
        if path.name.lower().endswith(TERRAFORM_JSON_SUFFIX):
            problem = "Terraform in JSON syntax is not supported; a plan made from it is"
    elif kind == "json" and json_kind is None:
        problem = "it is neither a Kubernetes manifest nor a Terraform plan made with `terraform show -json`"
    else:
        return
    raise ConfigError(f"cannot scan {path.name}: {problem}")


def discover(target: Path, config: Config, plan: Path | None = None) -> tuple[list[DiscoveredFile], list[Notice]]:
    """Walk `target` (a directory or one file) and return the files to scan plus notices.

    A Terraform plan is scanned when it is the target itself. Inside a folder it is named in a notice
    instead: scanned together with the folder's own files it would report every resource twice.
    `plan` is a plan given for the folder; it is left out without a notice.

    A target that cannot be scanned at all raises `ConfigError`: with "0 files, PASS" a gate that
    names the wrong file would never fail.
    """
    named_plan = os.path.realpath(plan) if plan is not None else None
    if not target.exists():
        raise FileNotFoundError(f"path does not exist: {target}")
    base = scan_base(target)
    real_target = Path(os.path.realpath(target))
    only = real_target.name if real_target.is_file() else None
    files: list[DiscoveredFile] = []
    notices: list[Notice] = []

    def unreadable(error: OSError) -> None:
        reason = error.strerror or type(error).__name__
        rel = Path(error.filename or base).relative_to(base).as_posix()
        if rel == ".":
            raise ConfigError(f"cannot read folder {target}: {reason}")
        notices.append(Notice(kind="skipped", file=clean_line(rel), message=f"cannot read folder: {reason}"))

    if only is not None:
        _check_file_target(real_target)
    walk: Iterator[tuple[str, list[str], list[str]]] = (
        iter([(str(base), [], [only])]) if only else os.walk(base, onerror=unreadable, followlinks=False)
    )
    for dirpath, dirnames, filenames in walk:
        rel_dir = Path(dirpath).relative_to(base).as_posix()
        kept: list[str] = []
        for name in sorted(dirnames):
            full = os.path.join(dirpath, name)
            rel = name if rel_dir == "." else f"{rel_dir}/{name}"
            if name in DEFAULT_SKIP_DIRS or matches_skip(rel, config.skip_paths):
                continue
            if _is_link(full) or not is_within(full, base):
                notices.append(Notice(kind="skipped", file=clean_line(rel), message="symlinked directory not followed"))
                continue
            kept.append(name)
        dirnames[:] = kept

        for name in sorted(filenames):
            kind = _kind_of(name)
            json_syntax = name.lower().endswith(TERRAFORM_JSON_SUFFIX)
            if name in CONFIG_FILE_NAMES or (kind is None and not json_syntax):  # our settings are no manifest
                continue
            full = os.path.join(dirpath, name)
            rel = name if rel_dir == "." else f"{rel_dir}/{name}"
            if matches_skip(rel, config.skip_paths):
                if only:  # the one file that was asked for: say why nothing was scanned
                    message = "excluded by skip_paths of the settings, not scanned"
                    notices.append(Notice(kind="skipped", file=clean_line(rel), message=message))
                continue
            if kind is None:
                notices.append(
                    Notice(
                        kind="not_scanned",
                        file=clean_line(rel),
                        message="Terraform in JSON syntax (.tf.json) is not scanned; a plan made from it can be",
                    )
                )
                continue
            if kind == "json" and named_plan is not None and os.path.realpath(full) == named_plan:
                continue
            if kind == "json" and only and _json_kind(full, whole=True) == "plan":
                files.append(DiscoveredFile(path=Path(full), rel=rel, kind="plan"))
                continue
            if os.path.islink(full) and not is_within(full, base):
                notices.append(
                    Notice(
                        kind="skipped",
                        file=clean_line(rel),
                        message="symlink points outside the scan root, not followed",
                    )
                )
                continue
            try:
                size = os.path.getsize(full)
                found = _json_kind(full, whole=False) if kind == "json" and size <= config.max_file_size else None
            except OSError as exc:
                notices.append(
                    Notice(kind="skipped", file=clean_line(rel), message=f"cannot read file: {exc.strerror or exc}")
                )
                continue
            if size > config.max_file_size:
                notices.append(
                    Notice(
                        kind="skipped",
                        file=clean_line(rel),
                        message=f"file is {size} bytes, over the size limit of {config.max_file_size} bytes",
                    )
                )
                continue
            if kind == "json":
                if found == "plan":
                    notices.append(
                        Notice(
                            kind="not_scanned",
                            file=clean_line(rel),
                            message="Terraform plan or state: scan it on its own, or name it with --plan "
                            "when scanning the folder of its module",
                        )
                    )
                if found != "kubernetes":
                    continue
                kind = "kubernetes"
            files.append(DiscoveredFile(path=Path(full), rel=rel, kind=kind, size=size))

    files.sort(key=lambda item: item.rel)
    return files, notices


def read_text(path: Path, rel: str, config: Config) -> tuple[str | None, Notice | None]:
    """Read a source file as text with size, binary and encoding guards.

    Returns `(text, notice)`. `text` is None when the file is not scanned. Line endings are
    normalised to LF, so line numbers are the same for LF and CRLF files.
    """
    shown = clean_line(rel)
    try:
        data = path.read_bytes()
    except OSError as exc:
        return None, Notice(kind="skipped", file=shown, message=f"cannot read file: {exc.strerror or exc}")
    if len(data) > config.max_file_size:
        return None, Notice(
            kind="skipped",
            file=shown,
            message=f"file is {len(data)} bytes, over the size limit of {config.max_file_size} bytes",
        )
    encoding = next((name for bom, name in _BOMS if data.startswith(bom)), None)
    if encoding is None and _NUL in data[:_BINARY_SNIFF_BYTES]:
        return None, Notice(kind="skipped", file=shown, message="binary file, not scanned")
    notice: Notice | None = None
    try:
        text = data.decode(encoding or "utf-8")
    except UnicodeDecodeError:
        text = data.decode(encoding or "utf-8", errors="replace")
        notice = Notice(kind="warning", file=shown, message="file is not valid UTF-8; undecodable bytes were replaced")
    return text.replace(_CR + _LF, _LF).replace(_CR, _LF), notice
