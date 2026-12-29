"""Accepted findings: ignore comments, the Kubernetes annotation, config ignores and the baseline.

A suppression always names its rules and gives a reason:

    # configsentry:ignore CS-AWS-012 reason="bastion, reviewed by security" expires=2027-06-30

A trailing comment applies to its own line; a comment on a line of its own applies to the next line
of code. It covers the findings reported on that line and the findings reported inside whatever
starts on that line (a nested block, a list item, or the whole resource when it is the resource's
first line). A suppression that is malformed or past its expiry date is not applied: the finding
stays and carries a note that says why.

The baseline is a list of finding fingerprints. Fingerprints contain no line numbers, so a finding
stays in the baseline when the code around it moves. A finding that was recorded as a question ("needs
review") covers the question only: when the answer turns out to be a misconfiguration, that is new.
"""

from __future__ import annotations

import datetime as _dt
import fnmatch
import json
import re
from collections.abc import Collection, Iterable, Iterator, Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Literal

from configsentry.comments import comments
from configsentry.config import Config, ConfigError
from configsentry.discovery import is_within, matches_skip
from configsentry.models import Finding, Notice, Resource, ScanResult, join_path
from configsentry.parsers.plan import base_address
from configsentry.sanitize import clean_line

__all__ = [
    "ANNOTATION",
    "BASELINE_VERSION",
    "Directive",
    "Suppressor",
    "apply_baseline",
    "baseline_path",
    "create_baseline",
    "load_baseline",
    "parse_annotation",
    "parse_directives",
    "write_baseline",
]

ANNOTATION = "configsentry.io/ignore"
BASELINE_VERSION = 1
MAX_BASELINE_BYTES = 50 * 1024 * 1024

_MARKER = "configsentry:ignore"
_DIRECTIVE = re.compile(r"(?:#+|//+)[ \t]*configsentry:ignore\b")
_WITH_AN_ID = re.compile(r"configsentry:ignore[\s:]+CS-", re.IGNORECASE)
_RULE_ID = re.compile(r"CS-[A-Z0-9]+-\d{3}\Z")
_OPTION = re.compile(r"\b(reason|expires)[ \t]*=[ \t]*", re.IGNORECASE)
_NEXT_EXPIRES = re.compile(r"(?<![\s,;])[\s,;]+expires[ \t]*=", re.IGNORECASE)
_NEXT_COMMENT = re.compile(r"#|//")
_MISPLACED_EXPIRY = re.compile(r"\bexpir\w*[ \t]*(?:=|:[ \t]*[\"']?\d)", re.IGNORECASE)
_TRAILING_EXPIRES = re.compile(r"(?:^|(?<!\s)\s+)expires[ \t]*=[ \t]*(\S*)\s*\Z", re.IGNORECASE)
_ENTRIES = re.compile(r";|\n(?=[ \t]*CS-)", re.IGNORECASE)
_ENTRY_START = re.compile(r"\bCS-[A-Z0-9]+-\d{3}[ \t]*:", re.IGNORECASE)
_DATE = re.compile(r"\d{4}-\d{2}-\d{2}\Z")
_FINGERPRINT = re.compile(r"[0-9a-f]{16,64}\Z")
_HCL_SUFFIXES = (".tf", ".tfvars")
_YAML_SUFFIXES = (".yaml", ".yml")
_NO_REASON = 'it has no reason (add reason="...")'
_NOTHING_FOLLOWS = "nothing follows it that it could be about"
_WRONG_PLACE = "it has to follow directly after the # of a comment"


@dataclass(frozen=True)
class Directive:
    """One suppression read from a file. `problem` says why it cannot be applied, if it cannot.

    `line` is where it is written. `target_line` is the line of code it applies to (0 when there
    is none, and for annotation entries, which apply to their whole resource).
    """

    rules: tuple[str, ...]
    reason: str
    expires: _dt.date | None
    line: int
    target_line: int
    trailing: bool
    problem: str = ""


# --------------------------------------------------------------------------- parsing


def _rule_list(text: str) -> tuple[tuple[str, ...], str]:
    """Rule ids from `CS-A-001, CS-B-002`, and what is wrong with the list (empty when fine)."""
    rules: list[str] = []
    for token in re.split(r"[\s,]+", text.strip()):
        if not token:
            continue
        candidate = token.upper()
        if not _RULE_ID.match(candidate):
            return tuple(rules), f'"{clean_line(token, 40)}" is not a rule id (write the reason as reason="...")'
        if candidate not in rules:
            rules.append(candidate)
    if not rules:
        return (), "it names no rule id"
    return tuple(rules), ""


def _expiry(raw: str | None) -> tuple[_dt.date | None, str]:
    if raw is None:
        return None, ""
    if _DATE.match(raw):
        try:
            return _dt.date.fromisoformat(raw), ""
        except ValueError:
            pass
    return None, "its expires value is not a date (use YYYY-MM-DD)"


def _options(text: str) -> tuple[dict[str, str], str]:
    """`reason="..." expires=...` in either order, and what is wrong with it.

    Whatever is not understood is a mistake of its own. A misspelt `expire=2027-01-31` that is only
    skipped makes a suppression that never ends.
    """
    values: dict[str, str] = {}
    rest = text.strip()
    while rest and not _NEXT_COMMENT.match(rest):
        option = _OPTION.match(rest)
        if option is None:
            return values, f'"{clean_line(rest, 40)}" is not understood (write reason="..." expires=YYYY-MM-DD)'
        name, rest = option.group(1).lower(), rest[option.end() :]
        if name in values:
            return values, f"it gives {name} twice"
        if name == "expires":
            end = after = len(re.split(r"[\s,;]", rest, maxsplit=1)[0])
        elif rest[:1] in {'"', "'"}:
            end = rest.find(rest[0], 1)
            if end == -1:
                return values, "its reason has no closing quote"
            rest, end, after = rest[1:], end - 1, end
        else:
            following = _NEXT_EXPIRES.search(rest)
            end = after = following.start() if following else len(rest)
        values[name], rest = rest[:end].strip(), rest[after:].lstrip(" \t,;")
    return values, ""


def _reason_problem(reason: str, missing: str) -> str:
    if not reason:
        return missing
    if _MISPLACED_EXPIRY.search(reason):
        return "its reason holds an expiry date, which is not read there (write expires=YYYY-MM-DD after the reason)"
    return ""


def _directive(body: str, line: int, target_line: int, trailing: bool) -> Directive:
    option = _OPTION.search(body)
    head, tail = (body[: option.start()], body[option.start() :]) if option else (body, "")
    rules, problem = _rule_list(head)
    values, misread = _options(tail)
    expires, expiry_problem = _expiry(values.get("expires"))
    reason = values.get("reason", "")
    return Directive(
        rules=rules,
        reason=clean_line(reason, 300),
        expires=expires,
        line=line,
        target_line=target_line,
        trailing=trailing,
        problem=problem
        or misread
        or _reason_problem(reason, _NO_REASON)
        or expiry_problem
        or ("" if target_line else _NOTHING_FOLLOWS),
    )


def parse_directives(lines: Sequence[str], *, yaml: bool = False) -> list[Directive]:
    """Every `configsentry:ignore` comment in a file, given as its lines."""
    found: list[Directive] = []
    for comment in comments("\n".join(lines), _MARKER, yaml=yaml):
        marker = _DIRECTIVE.search(comment.text) if comment.kind != "block" else None
        if marker is None:
            if comment.kind != "text" and _WITH_AN_ID.search(comment.text):
                found.append(Directive((), "", None, comment.line, 0, comment.trailing, _WRONG_PLACE))
            continue
        trailing = comment.trailing or (comment.kind == "text" and bool(comment.text[: marker.start()].strip()))
        target = comment.line if trailing else comment.next_line
        while marker is not None:
            following = _DIRECTIVE.search(comment.text, marker.end())
            body = comment.text[marker.end() : following.start() if following else len(comment.text)]
            found.append(_directive(body, comment.line, target, trailing))
            marker = following
    return found


def parse_annotation(value: str, line: int = 0) -> list[Directive]:
    """Entries of a `configsentry.io/ignore` annotation: `RULE: reason [expires=DATE]; RULE: ...`.

    An entry may also begin on a line of its own.
    """
    found: list[Directive] = []
    for entry in _ENTRIES.split(value):
        if not entry.strip():
            continue
        head, _, tail = entry.partition(":")
        rules, problem = _rule_list(head)
        reason = " ".join(tail.split())
        raw_expires: str | None = None
        expiry = _TRAILING_EXPIRES.search(reason)
        if expiry is not None:
            raw_expires = expiry.group(1)
            reason = reason[: expiry.start()].strip()
        expires, expiry_problem = _expiry(raw_expires)
        if _ENTRY_START.search(reason):
            problem = problem or "its reason holds another entry (put a semicolon between two entries)"
        found.append(
            Directive(
                rules=rules,
                reason=clean_line(reason, 300),
                expires=expires,
                line=line,
                target_line=0,
                trailing=False,
                problem=problem or _reason_problem(reason, "it has no reason (write RULE: reason)") or expiry_problem,
            )
        )
    return found


# --------------------------------------------------------------------------- applying


@dataclass(frozen=True)
class _Candidate:
    reason: str
    expires: _dt.date | None
    problem: str
    origin: str
    kind: Literal["comment", "annotation", "config"]


def _annotated(attributes: Mapping[str, Any]) -> Iterator[tuple[str, Any]]:
    """`(path, value)` of the ignore annotation of an object and of every part that has metadata.

    A pod template has metadata of its own; what stands there is about the template.
    """
    waiting: list[tuple[str, Any]] = [("", attributes)]
    while waiting:
        path, value = waiting.pop()
        if isinstance(value, list):
            waiting += [(f"{path}[{index}]", item) for index, item in enumerate(value)]
        elif isinstance(value, dict):
            metadata = value.get("metadata")
            annotations = metadata.get("annotations") if isinstance(metadata, dict) else None
            if isinstance(annotations, dict) and ANNOTATION in annotations:
                yield path, annotations[ANNOTATION]
            waiting += [(join_path(path, str(key)), item) for key, item in value.items() if key != "metadata"]


def _is_inside(path: str, part: str) -> bool:
    return not part or path == part or path.startswith((part + ".", part + "["))


class Suppressor:
    """Marks accepted findings. One instance per scan; `notices` lists suppressions that are broken.

    `known` are the ids of all rules there are. A suppression that names another one is said.
    """

    def __init__(
        self,
        config: Config,
        sources: dict[str, str],
        resources: Iterable[Resource],
        today: _dt.date | None = None,
        known: Collection[str] | None = None,
    ) -> None:
        self.today = today or _dt.date.today()
        self.notices: list[Notice] = []
        self._config = config
        self._known = known
        self._resources: dict[str, Resource] = {}
        self._inline: dict[tuple[str, int], list[Directive]] = {}
        self._annotations: dict[str, list[tuple[str, Directive]]] = {}
        for file in sorted(sources):
            self._read_comments(file, sources[file])
        for resource in resources:
            self._resources[resource.id] = resource
            if resource.source == "kubernetes" and ANNOTATION in sources.get(resource.location.file, ANNOTATION):
                self._read_annotations(resource)

    def _read_comments(self, file: str, text: str) -> None:
        lower = file.lower()
        yaml = lower.endswith(_YAML_SUFFIXES)
        if _MARKER not in text or not (yaml or lower.endswith(_HCL_SUFFIXES)):
            return
        for directive in parse_directives(text.split("\n"), yaml=yaml):
            self._check(file, directive, _MARKER)
            if directive.target_line:
                self._inline.setdefault((file, directive.target_line), []).append(directive)

    def _read_annotations(self, resource: Resource) -> None:
        for path, value in _annotated(resource.attributes):
            line = resource.line_of(join_path(join_path(join_path(path, "metadata"), "annotations"), ANNOTATION))
            if not isinstance(value, str):
                self._warn(resource.location.file, line, f"annotation {ANNOTATION} must be a string; not applied")
                continue
            for entry in parse_annotation(value, line):
                self._check(resource.location.file, entry, f"annotation {ANNOTATION} entry")
                self._annotations.setdefault(resource.id, []).append((path, entry))

    def _check(self, file: str, directive: Directive, what: str) -> None:
        if directive.problem:
            self._warn(file, directive.line, f"{what} was not applied: {directive.problem}")
        missing = [rule for rule in directive.rules if self._known is not None and rule not in self._known]
        if missing:
            self._warn(file, directive.line, f"{what} names {', '.join(missing)}: there is no such rule")

    def _warn(self, file: str, line: int, message: str) -> None:
        self.notices.append(Notice(kind="warning", file=file, line=line or None, message=clean_line(message, 300)))

    def _lines(self, finding: Finding, resource: Resource | None) -> set[int]:
        """Lines a comment may target to cover this finding: its own line and those of its parents."""
        lines = {finding.location.start_line}
        if resource is None:
            return lines
        lines.add(resource.location.start_line)
        current = finding.path
        while current:
            line = resource.line_map.get(current)
            if line is not None:
                lines.add(line)
            cut = max(current.rfind("."), current.rfind("["))
            if cut <= 0:
                break
            current = current[:cut]
        return lines

    def _candidates(self, finding: Finding) -> Iterator[_Candidate]:
        file = finding.location.file
        for line in sorted(self._lines(finding, self._resources.get(finding.resource_id))):
            for directive in self._inline.get((file, line), ()):
                if finding.rule_id in directive.rules:
                    yield _Candidate(
                        directive.reason,
                        directive.expires,
                        directive.problem,
                        f"ignore comment at line {directive.line}",
                        "comment",
                    )
        for part, entry in self._annotations.get(finding.resource_id, ()):
            if finding.rule_id in entry.rules and _is_inside(finding.path, part):
                yield _Candidate(entry.reason, entry.expires, entry.problem, f"annotation {ANNOTATION}", "annotation")
        for ignore in self._config.ignore:
            if ignore.rule != finding.rule_id:
                continue
            if ignore.resource is not None:
                wanted = ignore.resource.replace("[", "[[]")  # `site[0]` is an address, not a set of characters
                names = (finding.resource, finding.resource_id, base_address(finding.resource))
                if not any(fnmatch.fnmatchcase(name, wanted) for name in names):
                    continue
            if ignore.path is not None and not matches_skip(file, [ignore.path]):
                continue
            yield _Candidate(clean_line(ignore.reason, 300), ignore.expires, "", "config ignore", "config")

    def apply_one(self, finding: Finding) -> None:
        """Suppress the finding if a valid suppression covers it; otherwise note why none applied."""
        if finding.suppressed:
            return
        notes: list[str] = []
        for candidate in self._candidates(finding):
            if candidate.problem:
                notes.append(f"{candidate.origin} was not applied: {candidate.problem}")
            elif candidate.expires is not None and candidate.expires < self.today:
                notes.append(
                    f"{candidate.origin} expired on {candidate.expires.isoformat()} "
                    f"({candidate.reason}); the finding is reported again"
                )
            else:
                finding.suppressed = True
                finding.suppression_reason = candidate.reason
                finding.suppressed_by = candidate.kind
                until = f" until {candidate.expires.isoformat()}" if candidate.expires else ""
                finding.notes.append(f"suppressed by {candidate.origin}{until}")
                return
        for note in notes:
            if note not in finding.notes:
                finding.notes.append(note)

    def apply(self, findings: Iterable[Finding]) -> None:
        for finding in findings:
            self.apply_one(finding)


# --------------------------------------------------------------------------- baseline


def baseline_path(config: Config, root: Path) -> Path | None:
    """The configured baseline file; a relative path is taken from the scan root and stays inside it."""
    if not config.baseline:
        return None
    path = Path(config.baseline)
    if path.is_absolute():
        return path
    if not is_within(root / path, root):
        raise ConfigError(f"baseline: {config.baseline} is a link that leads outside the scanned folder")
    return root / path


def create_baseline(result: ScanResult) -> dict[str, Any]:
    """The baseline document for a scan: every finding that is not suppressed, by fingerprint."""
    entries: dict[str, dict[str, str]] = {}
    for finding in result.findings:
        if finding.suppressed:
            continue
        entry = {
            "fingerprint": finding.fingerprint,
            "rule_id": finding.rule_id,
            "resource": finding.resource,
            "file": finding.location.file,
        }
        if finding.status == "unknown":
            entry["status"] = "unknown"
        entries.setdefault(finding.fingerprint, entry)
    return {
        "version": BASELINE_VERSION,
        "tool": "configsentry",
        "findings": [entries[fingerprint] for fingerprint in sorted(entries)],
    }


def write_baseline(path: Path, result: ScanResult) -> int:
    """Write the baseline for a scan and return the number of findings in it."""
    document = create_baseline(result)
    path.write_text(json.dumps(document, indent=2, ensure_ascii=True) + "\n", encoding="utf-8", newline="\n")
    return len(document["findings"])


def load_baseline(path: Path) -> dict[str, str]:
    """The recorded fingerprints: "unknown" for one that covers a question only, "" for the others.

    Anything wrong with the file raises ConfigError.
    """
    try:
        if path.stat().st_size > MAX_BASELINE_BYTES:
            raise ConfigError(f"{path}: baseline file is larger than {MAX_BASELINE_BYTES // (1024 * 1024)} MB")
        text = path.read_text(encoding="utf-8-sig")
    except (OSError, UnicodeDecodeError) as exc:
        reason = (exc.strerror if isinstance(exc, OSError) else None) or type(exc).__name__
        raise ConfigError(f"cannot read baseline file {path}: {reason}") from exc
    try:
        document = json.loads(text)
    except (ValueError, RecursionError) as exc:
        raise ConfigError(f"{path}: baseline file is not valid JSON") from exc
    version = document.get("version") if isinstance(document, dict) else None
    if isinstance(version, bool) or version != BASELINE_VERSION or not isinstance(document.get("findings"), list):
        raise ConfigError(
            f"{path}: not a ConfigSentry baseline (expected version {BASELINE_VERSION} with a findings list)"
        )
    known: dict[str, str] = {}
    for entry in document["findings"]:
        fingerprint = entry.get("fingerprint") if isinstance(entry, dict) else None
        if not isinstance(fingerprint, str) or not _FINGERPRINT.match(fingerprint):
            raise ConfigError(f"{path}: every baseline entry needs a fingerprint")
        status = entry.get("status", "")
        if status not in {"", "unknown"}:
            raise ConfigError(f'{path}: the status of a baseline entry is "unknown" or left out')
        known[fingerprint] = known.get(fingerprint, status) and status
    return known


def apply_baseline(findings: Iterable[Finding], known: Mapping[str, str]) -> int:
    """Mark findings that are already in the baseline; returns how many were marked."""
    marked = 0
    for finding in findings:
        if not finding.suppressed and known.get(finding.fingerprint, "none") in {"", finding.status}:
            finding.baselined = True
            marked += 1
    return marked
