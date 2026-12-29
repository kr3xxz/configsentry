"""Shared pieces for rules written in Python: the rule context and the `python_rule` decorator."""

from __future__ import annotations

from collections.abc import Callable, Iterable
from dataclasses import dataclass, field
from typing import TYPE_CHECKING, Any

from configsentry.config import Config
from configsentry.models import Match, Resource, Rule, Severity
from configsentry.redact import Redactor
from configsentry.rules.secret_search import mask_text
from configsentry.rules.selectors import TYPE_ALIASES

if TYPE_CHECKING:
    from configsentry.graph import ResourceGraph

__all__ = ["CheckFunction", "RuleContext", "python_rule"]


@dataclass
class RuleContext:
    """What a rule may look at besides the resource itself."""

    graph: ResourceGraph
    config: Config
    sources: dict[str, str] = field(default_factory=dict)
    secrets: set[str] = field(default_factory=set)  # values to mask wherever scanned text is shown
    secret_lines: dict[str, dict[int, set[str]]] = field(default_factory=dict)  # file -> line -> values on it
    hidden_lines: dict[str, set[int]] = field(default_factory=dict)  # lines that hold one in another spelling
    supplied: frozenset[str] = frozenset()  # texts that came from outside the files (a plan's variables)
    cache: dict[str, Any] = field(default_factory=dict)

    def redact(self, text: str) -> str:
        """The text without the secrets in it. Do this before a text is cut: half a secret is not recognised."""
        known, redactor = self.cache.get("redactor", (-1, None))
        if known != len(self.secrets):
            redactor = Redactor(self.secrets)
            self.cache["redactor"] = (len(self.secrets), redactor)
        return mask_text(redactor(text))


CheckFunction = Callable[[Resource, Any], Iterable[Match]]


def python_rule(
    *,
    id: str,
    title: str,
    severity: Severity,
    category: str,
    source: str,
    resource_types: Iterable[str],
    description: str,
    rationale: str,
    remediation: str,
    fix_snippet: str,
    references: Iterable[str],
) -> Callable[[CheckFunction], Rule]:
    """Turn a check function into a `Rule`. The module lists its rules in `RULES`."""
    types: list[str] = []
    for name in resource_types:
        types.extend(TYPE_ALIASES.get(name, (name,)))

    def wrap(function: CheckFunction) -> Rule:
        return Rule(
            id=id,
            title=title,
            severity=severity,
            category=category,
            source=source,  # type: ignore[arg-type]
            resource_types=tuple(dict.fromkeys(types)),
            description=" ".join(description.split()),
            rationale=" ".join(rationale.split()),
            remediation=" ".join(remediation.split()),
            fix_snippet=fix_snippet.strip("\n"),
            references=tuple(references),
            check=function,
            origin=f"{function.__module__.rsplit('.', 1)[-1]}.py",
        )

    return wrap
