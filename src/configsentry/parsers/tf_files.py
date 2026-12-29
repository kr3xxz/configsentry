"""The files of a Terraform module: blocks, override files and files with values for variables."""

from __future__ import annotations

import json
import os
import posixpath
from collections.abc import Iterator, Mapping
from dataclasses import dataclass, field, replace
from pathlib import Path
from typing import Any

from lark import Token, Tree
from lark.exceptions import UnexpectedInput

from configsentry.config import Config
from configsentry.discovery import VALUES_SUFFIXES, DiscoveredFile, is_within, matches_skip, read_text
from configsentry.models import Notice
from configsentry.parsers.hcl_text import needs_rewriting
from configsentry.parsers.tf_eval import Budget, meaningful_trees, parse_hcl, static_string
from configsentry.parsers.tf_values import read_number
from configsentry.sanitize import clean_line

__all__ = ["Attr", "Block", "Body", "Given", "Loader", "ModuleFiles", "TerraformFile", "line_of", "parse_file"]

MAX_BUDGET_NOTICES = 20
_NAME_NODES = frozenset({"identifier", "keyword", "literal_value"})


# --------------------------------------------------------------------------- syntax model


@dataclass
class Attr:
    """An argument inside a block body."""

    name: str
    expr: Tree
    line: int
    file: str


@dataclass
class Given:
    """A value for a variable that is not an expression (from a `.tfvars.json` file)."""

    value: Any


@dataclass
class Block:
    """A block with its labels and body."""

    type: str
    labels: list[str]
    body: Body
    line: int
    end_line: int
    file: str


@dataclass
class Body:
    attrs: dict[str, Attr] = field(default_factory=dict)
    blocks: list[Block] = field(default_factory=list)


def _label_text(node: Tree) -> str:
    if node.data in _NAME_NODES:
        return str(node.children[0])
    return static_string(node) or ""


def line_of(node: Tree | Token, default: int = 1) -> int:
    if isinstance(node, Token):
        return node.line or default
    return getattr(node.meta, "line", default)


def _build_body(tree: Tree, file: str) -> Body:
    """Convert a `body` parse node into attributes and nested blocks (iterative over nesting)."""
    root = Body()
    pending: list[tuple[Tree, Body]] = [(tree, root)]
    while pending:
        node, body = pending.pop()
        for child in node.children:
            if not isinstance(child, Tree):
                continue
            if child.data == "attribute":
                parts = meaningful_trees(child)
                if len(parts) < 2:
                    continue
                name = _label_text(parts[0])
                body.attrs[name] = Attr(name=name, expr=parts[-1], line=line_of(child), file=file)
            elif child.data == "block":
                labels: list[str] = []
                inner: Tree | None = None
                end_line = line_of(child)
                for part in child.children:
                    if isinstance(part, Token):
                        if part.type == "RBRACE":
                            end_line = part.line or end_line
                    elif part.data == "body":
                        inner = part
                    elif part.data != "new_line_or_comment":
                        labels.append(_label_text(part))
                if not labels or inner is None:
                    continue
                block = Block(
                    type=labels[0], labels=labels[1:], body=Body(), line=line_of(child), end_line=end_line, file=file
                )
                body.blocks.append(block)
                pending.append((inner, block.body))
    return root


@dataclass
class TerraformFile:
    """What one `.tf` or `.tfvars` file gives on its own: its text, its blocks, notices about it.

    A `.tfvars.json` file gives `values` instead of blocks. Nothing in it needs a second file, so it
    is the unit of work that can be done in a worker process (`configsentry.parallel`) and sent
    back. Expressions are not evaluated here: that needs the other files of the module and the
    work budget of the scan.
    """

    text: str | None = None
    body: Body | None = None
    values: dict[str, Any] = field(default_factory=dict)
    notices: list[Notice] = field(default_factory=list)

    @property
    def given(self) -> dict[str, Attr | Given]:
        """The values in a file that holds values for variables."""
        written: dict[str, Attr | Given] = dict(self.body.attrs) if self.body is not None else {}
        return written or {name: Given(value) for name, value in self.values.items()}


def parse_file(path: Path, rel: str, config: Config) -> TerraformFile:
    """Read and parse one file. Unusable input gives a notice, never an exception."""
    parsed = TerraformFile()
    parsed.text, notice = read_text(path, rel, config)
    if notice is not None:
        parsed.notices.append(notice)
    if parsed.text is None:
        return parsed
    problem: tuple[int | None, str] | None = None
    if rel.lower().endswith(".json"):
        try:
            document = json.loads(parsed.text, parse_int=read_number, parse_float=read_number)
        except (ValueError, RecursionError) as exc:
            place = exc.lineno if isinstance(exc, json.JSONDecodeError) else None
            message = "file with values for variables is not valid JSON"
            parsed.notices.append(Notice(kind="parse_error", file=clean_line(rel), line=place, message=message))
            document = None
        parsed.values = document if isinstance(document, dict) else {}
        return parsed
    try:
        tree = parse_hcl(parsed.text, rewritten=needs_rewriting(parsed.text))
        parsed.body = _build_body(tree.children[0], rel)
    except UnexpectedInput as exc:
        line, column = getattr(exc, "line", None), getattr(exc, "column", None)
        detail = f"unexpected input at line {line}, column {column}" if line else type(exc).__name__
        problem = (line, f"Terraform syntax error: {clean_line(detail, 200)}")
    except RecursionError:
        problem = (None, "Terraform file is nested too deeply to parse")
    except Exception as exc:  # third-party parser failure on hostile input must not stop the scan
        problem = (None, f"Terraform file could not be parsed ({type(exc).__name__})")
    if problem is not None:
        parsed.notices.append(Notice(kind="parse_error", file=clean_line(rel), line=problem[0], message=problem[1]))
    return parsed


# --------------------------------------------------------------------------- override files


def _is_override(name: str) -> bool:
    return name == "override.tf" or name.endswith("_override.tf")


def _header(block: Block) -> tuple[str, ...]:
    alias = block.body.attrs.get("alias") if block.type == "provider" else None
    return (block.type, *block.labels, (static_string(alias.expr) or "") if alias is not None else "")


def _block_type(block: Block) -> str:
    return block.labels[0] if block.type == "dynamic" and block.labels else block.type


def _override(bases: list[Body], over: Body) -> None:
    """Arguments replace arguments one by one; nested blocks replace all blocks of the same type."""
    for name, attr in over.attrs.items():
        next((base for base in bases if name in base.attrs), bases[0]).attrs[name] = attr
    replaced = {_block_type(block) for block in over.blocks}
    for base in bases:
        base.blocks = [block for block in base.blocks if _block_type(block) not in replaced]
    bases[0].blocks.extend(over.blocks)


def _merge_overrides(blocks: list[Block], overrides: list[Block]) -> list[Block]:
    """The blocks of a module after its `override.tf` and `*_override.tf` files, read last."""
    merged = [replace(block, body=Body(dict(block.body.attrs), list(block.body.blocks))) for block in blocks]
    for over in overrides:
        several = over.type in {"locals", "terraform"}  # these may stand in a module more than once
        bases = [b.body for b in merged if (b.type == over.type if several else _header(b) == _header(over))]
        if bases:
            _override(bases, over.body)
        else:
            merged.append(over)
    return merged


# --------------------------------------------------------------------------- directories


@dataclass
class ModuleFiles:
    """The parsed `.tf` files of one directory."""

    rel: str
    directory: Path
    blocks: list[Block] = field(default_factory=list)
    values: dict[str, Attr | Given] = field(default_factory=dict)  # what Terraform reads from tfvars files
    tfvars: dict[str, TerraformFile] = field(default_factory=dict)  # every such file that is scanned, by path
    has_code: bool = True  # False for a folder with nothing but tfvars files
    complete: bool = True  # False when a file of the module could not be used: names may be missing

    def of_type(self, block_type: str) -> list[Block]:
        return [b for b in self.blocks if b.type == block_type]


class Loader:
    """Reads and parses directories once and collects notices for the whole scan."""

    def __init__(
        self,
        base: Path,
        config: Config,
        discovered: dict[str, list[DiscoveredFile]],
        parsed: Mapping[str, object] | None = None,
        variables: Mapping[str, Any] | None = None,
    ) -> None:
        self.base = base
        self.variables: Mapping[str, Any] = variables or {}
        self.config = config
        self.discovered = discovered
        self.notices: list[Notice] = []
        self.sources: dict[str, str] = {}
        self.budget = Budget()
        self.instances = 0  # evaluated modules
        self.expanded = 0  # bodies made from `dynamic` blocks
        self.size = 0  # values in the attributes of all resources, written out
        self.sinks: list[list[str]] = []  # references found by the expressions that are being evaluated
        self.visited: set[str] = set()  # directories that were scanned as a root or through a call
        self._cache: dict[str, ModuleFiles | None] = {}
        self._parsed: Mapping[str, object] = parsed if parsed is not None else {}
        self._files: dict[str, TerraformFile] = {}
        self._gave_up: set[tuple[str, int]] = set()
        self._spelling = {name.lower(): name for name in discovered} if os.path.normcase("A") == "a" else {}

    # ---- notices

    def notice(self, kind: Any, file: str, line: int | None, message: str) -> None:
        self.notices.append(Notice(kind=kind, file=clean_line(file), line=line, message=message))

    def gave_up(self, file: str, line: int, what: str) -> None:
        """An expression or block that was not evaluated (to the end). Named once, and not without end."""
        if (file, line) in self._gave_up or len(self._gave_up) > MAX_BUDGET_NOTICES:
            return
        self._gave_up.add((file, line))
        if len(self._gave_up) > MAX_BUDGET_NOTICES:
            what = "more values were not evaluated for the same reason; they count as unknown"
        self.notice("warning", file, line, what)

    # ---- files

    def _directory(self, rel_dir: str) -> Path:
        return self.base if rel_dir == "." else self.base / rel_dir

    def _names(self, rel_dir: str) -> list[str]:
        try:
            return sorted(os.listdir(self._directory(rel_dir)))
        except OSError:
            return []

    def _usable(self, rel_dir: str, names: list[str]) -> Iterator[tuple[Path, str]]:
        for name in names:
            rel = name if rel_dir == "." else f"{rel_dir}/{name}"
            full = self._directory(rel_dir) / name
            if not matches_skip(rel, self.config.skip_paths) and full.is_file() and is_within(full, self.base):
                yield full, rel

    def _parse(self, path: Path, rel: str) -> TerraformFile:
        """One file: taken from the results parsed ahead, else parsed now, once per scan."""
        if rel not in self._files:
            ahead = self._parsed.get(rel)
            parsed = ahead if isinstance(ahead, TerraformFile) else parse_file(path, rel, self.config)
            self.notices.extend(parsed.notices)
            if parsed.text is not None:
                self.sources[rel] = parsed.text
            self._files[rel] = parsed
        return self._files[rel]

    def module_files(self, rel_dir: str) -> ModuleFiles | None:
        if rel_dir in self._cache:
            return self._cache[rel_dir]
        files = ModuleFiles(rel=rel_dir, directory=self._directory(rel_dir))
        names = self._names(rel_dir)
        written = [name for name in names if name.lower().endswith((".tf", ".tf.json"))]
        if rel_dir in self.discovered:
            found = self.discovered[rel_dir]
            candidates = [(f.path, f.rel) for f in found if not f.rel.lower().endswith(VALUES_SUFFIXES)]
            files.tfvars = {f.rel: self._parse(f.path, f.rel) for f in found if (f.path, f.rel) not in candidates}
        else:
            candidates = list(self._usable(rel_dir, [name for name in names if name.lower().endswith(".tf")]))
        overrides: list[Block] = []
        read = 0
        for path, rel in candidates:
            body = self._parse(path, rel).body
            if body is not None:
                read += 1
                (overrides if _is_override(posixpath.basename(rel)) else files.blocks).extend(body.blocks)
        if overrides:
            files.blocks = _merge_overrides(files.blocks, overrides)
        files.complete = read >= len(written)
        files.has_code = bool(candidates)
        result: ModuleFiles | None = files if candidates or files.tfvars else None
        if result is not None:
            self._load_values(result, names)
        self._cache[rel_dir] = result
        return result

    def _load_values(self, files: ModuleFiles, names: list[str]) -> None:
        """Values for variables in the order Terraform reads them; a later file wins."""
        first = [name for name in ("terraform.tfvars", "terraform.tfvars.json") if name in names]
        automatic = [name for name in names if name.endswith((".auto.tfvars", ".auto.tfvars.json"))]
        for path, rel in self._usable(files.rel, [*first, *automatic]):
            files.values.update(self._parse(path, rel).given)

    # ---- calls

    def target_of(self, rel_dir: str, source: str) -> str:
        """The directory a local module source names, relative to the scan root."""
        target = posixpath.normpath(posixpath.join(rel_dir, source))
        return self._spelling.get(target.lower(), target)

    def local_module_targets(self, rel_dir: str) -> set[str]:
        """Directories that this directory calls as local modules."""
        files = self.module_files(rel_dir)
        targets: set[str] = set()
        for block in files.of_type("module") if files is not None else []:
            source = block.body.attrs.get("source")
            text = static_string(source.expr) if source else None
            if text and text.startswith(("./", "../")):
                targets.add(self.target_of(rel_dir, text))
        return targets

    def mark_unused(self, rel_dir: str) -> None:
        """A module that is called with no instance, and what only it calls, is not a root of its own."""
        pending = [rel_dir]
        while pending:
            current = pending.pop()
            if current not in self.visited and is_within(self._directory(current), self.base):
                self.visited.add(current)
                pending.extend(self.local_module_targets(current))
