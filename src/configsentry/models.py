"""Core data models: severities, locations, resources, findings, notices and the Unknown sentinel."""

from __future__ import annotations

import copy
import re
from collections.abc import Callable, Iterable
from dataclasses import dataclass
from enum import StrEnum
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field

__all__ = [
    "SEVERITIES",
    "Finding",
    "Location",
    "Match",
    "Notice",
    "Resource",
    "ResourceRisk",
    "Rule",
    "ScanResult",
    "Severity",
    "Unknown",
    "contains_unknown",
    "is_unknown",
    "join_path",
]


class Severity(StrEnum):
    """Finding severity. The one-line definitions live in docs/TECHNICAL_DESIGN.md section 3."""

    CRITICAL = "CRITICAL"
    HIGH = "HIGH"
    MEDIUM = "MEDIUM"
    LOW = "LOW"
    INFO = "INFO"

    @property
    def rank(self) -> int:
        """Higher is more severe (CRITICAL=4 .. INFO=0)."""
        return _RANK[self.value]

    @classmethod
    def parse(cls, value: str) -> Severity:
        """Case-insensitive lookup; raises ValueError for an unknown name."""
        try:
            return cls(value.strip().upper())
        except ValueError as exc:
            raise ValueError(f"unknown severity {value!r} (use critical, high, medium, low or info)") from exc


_RANK = {"CRITICAL": 4, "HIGH": 3, "MEDIUM": 2, "LOW": 1, "INFO": 0}
SEVERITIES: tuple[Severity, ...] = (
    Severity.CRITICAL,
    Severity.HIGH,
    Severity.MEDIUM,
    Severity.LOW,
    Severity.INFO,
)


class Unknown:
    """A value that cannot be determined from the files alone.

    `ref` names the resource a computed attribute belongs to: its id, its ARN, its address range.
    `parts` describes an interpolated string: fixed text pieces with `None` for unknown gaps.
    `partial` holds the known structure of a partly unknown value (for example a `jsonencode`
    argument whose leaves are partly unknown).
    `error` marks a value that would be an error in Terraform (missing attribute, bad index),
    which is what `try()` falls through on.
    `options` are all the values it can have: it is one of them, and nobody knows which.
    `every` says that it stands for all instances of a block at once, and they have different values.
    `seen` holds known values that may have become part of it (the arguments of a function that is
    not evaluated): nothing to judge a setting by, but a password in one of them is in the file.
    `origin` tells where it comes from. Two values with the same origin are the same value.
    """

    __slots__ = ("error", "every", "options", "origin", "partial", "parts", "reason", "ref", "seen")

    def __init__(
        self,
        reason: str,
        *,
        ref: str | None = None,
        parts: tuple[str | None, ...] | None = None,
        partial: Any = None,
        error: bool = False,
        options: tuple[Any, ...] | None = None,
        every: bool = False,
        seen: tuple[Any, ...] = (),
        origin: str | None = None,
    ) -> None:
        self.reason = reason
        self.ref = ref
        self.parts = parts
        self.partial = partial
        self.error = error
        self.options = options
        self.every = every
        self.seen = seen
        self.origin = origin

    def __repr__(self) -> str:
        return f"<unknown: {self.reason}>"

    def but(self, **details: Any) -> Unknown:
        """The same value with other details known about it."""
        other = copy.copy(self)
        for name, detail in details.items():
            setattr(other, name, detail)
        return other

    def could_equal(self, text: str, ignore_case: bool = False) -> bool:
        """False only when what is known about the value rules this text out."""
        if self.options is not None:
            return any(
                option.could_equal(text, ignore_case)
                if isinstance(option, Unknown)
                else _same_text(_as_text(option), text, ignore_case)
                for option in self.options
            )
        if self.parts is None:
            return True
        parts = [part.lower() if part is not None and ignore_case else part for part in self.parts]
        text = text.lower() if ignore_case else text
        if None not in parts:
            return "".join(part or "" for part in parts) == text
        start, end = parts[0] or "", parts[-1] or ""
        if not text.startswith(start) or not text.endswith(end) or len(text) < len(start) + len(end):
            return False
        position, stop = len(start), len(text) - len(end)
        for part in parts[1:-1]:  # each fixed piece at the first place behind the one before it
            if part:
                found = text.find(part, position, stop)
                if found < 0:
                    return False
                position = found + len(part)
        return True


class MaybeBlock(dict[str, Any]):
    """A nested block that may not be there: its `dynamic` block iterates over an unknown collection."""

    __slots__ = ()


def _as_text(value: Any) -> Any:
    return str(value).lower() if isinstance(value, bool) else str(value) if isinstance(value, int | float) else value


def _same_text(value: Any, text: str, ignore_case: bool) -> bool:
    return bool(value.lower() == text.lower() if ignore_case and isinstance(value, str) else value == text)


def is_unknown(value: Any) -> bool:
    """True when the value itself is an Unknown."""
    return isinstance(value, Unknown)


def contains_unknown(value: Any, _depth: int = 0) -> bool:
    """True when the value or anything nested inside it is an Unknown."""
    if isinstance(value, Unknown):
        return True
    if _depth > 64:
        return True
    if isinstance(value, dict):
        return any(contains_unknown(item, _depth + 1) for item in value.values())
    if isinstance(value, list | tuple):
        return any(contains_unknown(item, _depth + 1) for item in value)
    return False


_PLAIN_KEY = re.compile(r"[A-Za-z_][A-Za-z0-9_-]*\Z")


def join_path(prefix: str, key: str) -> str:
    """Append a mapping key to an attribute path (`a.b`, or `a["odd.key"]` for unusual keys)."""
    if _PLAIN_KEY.match(key):
        return f"{prefix}.{key}" if prefix else key
    escaped = key.replace("\\", "\\\\").replace('"', '\\"')
    return f'{prefix}["{escaped}"]'


class Location(BaseModel):
    """A file (relative to the scan root, '/' separators) and a 1-based line range."""

    model_config = ConfigDict(frozen=True)

    file: str
    start_line: int = 1
    end_line: int = 1


class Resource(BaseModel):
    """One Terraform block or one Kubernetes object."""

    model_config = ConfigDict(arbitrary_types_allowed=True)

    id: str
    address: str
    kind: str
    type: str
    name: str
    attributes: dict[str, Any] = Field(default_factory=dict)
    location: Location
    source: Literal["terraform", "kubernetes"]
    module_path: str = ""
    namespace: str | None = None
    root: str = "."
    provider: str = ""
    line_map: dict[str, int] = Field(default_factory=dict, repr=False)
    refs: list[tuple[str, str]] = Field(default_factory=list, repr=False)

    def line_of(self, path: str | None) -> int:
        """Line of an attribute path, else of its nearest parent, else of the resource."""
        current = path or ""
        while current:
            line = self.line_map.get(current)
            if line is not None:
                return line
            cut = max(current.rfind("."), current.rfind("["))
            if cut <= 0:
                break
            current = current[:cut]
        return self.location.start_line


class Finding(BaseModel):
    """One rule result for one resource (or one item inside it)."""

    rule_id: str
    title: str
    severity: Severity
    category: str
    resource_id: str
    resource: str
    resource_type: str
    source: str
    location: Location
    message: str
    evidence: str = ""
    remediation: str = ""
    fix_snippet: str = ""
    references: list[str] = Field(default_factory=list)
    status: Literal["fail", "unknown"] = "fail"
    suppressed: bool = False
    suppression_reason: str | None = None
    suppressed_by: Literal["", "comment", "annotation", "config"] = ""
    baselined: bool = False
    fingerprint: str = ""
    path: str = ""
    notes: list[str] = Field(default_factory=list)
    parts: list[str] = Field(default_factory=list)

    @property
    def active(self) -> bool:
        """A failing finding that is neither suppressed nor already in the baseline."""
        return self.status == "fail" and not self.suppressed and not self.baselined


@dataclass(frozen=True)
class Match:
    """One hit reported by a rule's check function for one resource."""

    status: Literal["fail", "unknown"] = "fail"
    path: str = ""
    message: str = ""
    evidence: str = ""
    key: str = ""
    line: int = 0


@dataclass(frozen=True)
class Rule:
    """A check with its metadata. `check(resource, context)` yields `Match` objects."""

    id: str
    title: str
    severity: Severity
    category: str
    source: Literal["terraform", "kubernetes", "any"]
    resource_types: tuple[str, ...]
    description: str
    rationale: str
    remediation: str
    fix_snippet: str
    references: tuple[str, ...]
    check: Callable[[Resource, Any], Iterable[Match]] | None = None
    origin: str = "builtin"
    combined: bool = False
    needs: tuple[str, ...] = ()  # for a combined rule: the rules whose findings it is built on


class Notice(BaseModel):
    """Something the user should know about the scan itself (not a misconfiguration)."""

    kind: Literal["parse_error", "not_scanned", "skipped", "warning"]
    file: str
    line: int | None = None
    message: str


class ResourceRisk(BaseModel):
    """Exposure and 0-100 risk score of one resource."""

    resource_id: str
    resource: str
    resource_type: str
    location: Location
    score: float = 0.0
    exposure: Literal["internet", "internal", "unknown"] = "internal"
    exposure_path: str = ""
    sensitive: bool = False
    sensitivity_reason: str = ""
    factors: list[str] = Field(default_factory=list)
    findings: int = 0


class ScanResult(BaseModel):
    """Everything one scan produced."""

    model_config = ConfigDict(arbitrary_types_allowed=True)

    root: str
    tool_version: str
    started_at: str
    duration_s: float = 0.0
    findings: list[Finding] = Field(default_factory=list)
    resources: list[Resource] = Field(default_factory=list)
    risks: list[ResourceRisk] = Field(default_factory=list)
    notices: list[Notice] = Field(default_factory=list)
    stats: dict[str, Any] = Field(default_factory=dict)
    rules: list[Rule] = Field(default_factory=list, repr=False, exclude=True)
    sources: dict[str, str] = Field(default_factory=dict, repr=False, exclude=True)
    # What a report must not show: values anywhere, values on one line of a file, and lines that hold
    # a secret in a spelling of their own.
    secrets: set[str] = Field(default_factory=set, repr=False, exclude=True)
    secret_lines: dict[str, dict[int, set[str]]] = Field(default_factory=dict, repr=False, exclude=True)
    hidden_lines: dict[str, set[int]] = Field(default_factory=dict, repr=False, exclude=True)

    @property
    def active_findings(self) -> list[Finding]:
        return [f for f in self.findings if f.active]

    @property
    def needs_review(self) -> list[Finding]:
        return [f for f in self.findings if f.status == "unknown" and not f.suppressed and not f.baselined]

    @property
    def suppressed_findings(self) -> list[Finding]:
        return [f for f in self.findings if f.suppressed]
