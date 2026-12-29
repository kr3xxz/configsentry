"""IAM policies as rules see them: one item for each statement, however the policy is written.

A policy stands in the files as JSON text, as `jsonencode(...)` or as an `aws_iam_policy_document`
that other resources refer to. A document is a resource of its own: rules about permissions look at
it there, with its lines, and not again in every resource that uses it.
"""

from __future__ import annotations

import json
import re
from collections.abc import Iterator
from dataclasses import dataclass
from typing import Any

from configsentry.cidr import INTERNET_CIDRS, covers_any, parse_network
from configsentry.models import Resource, Unknown, is_unknown, join_path
from configsentry.parsers.tf_policy import conditions_of, render_policy_document
from configsentry.rules.items import Item, as_json, digest, first_four, in_order
from configsentry.rules.partial import most_addresses, with_gaps
from configsentry.rules.paths import resolve_path

__all__ = ["narrows", "policy_statements"]

DOCUMENT = "data.aws_iam_policy_document"
_LIMITS = frozenset({"aws_organizations_policy", "aws_vpc_endpoint", "aws_vpc_endpoint_policy"})
_ATTACHING = ("policy_arn", "policy_arns", "managed_policy_arns")

# --------------------------------------------------------------------------- conditions

# What a request says about who sends it, and the sender cannot choose. The tags of a role, a user name
# and everything about the connection are up to whoever has an AWS account.
_CALLER_KEYS = frozenset(
    {
        "aws:ec2instancesourcevpc",
        "aws:principalaccount",
        "aws:principalarn",
        "aws:principalorgid",
        "aws:principalorgpaths",
        "aws:principalservicename",
        "aws:principalservicenameslist",
        "aws:sourceaccount",
        "aws:sourcearn",
        "aws:sourceorgid",
        "aws:sourceorgpaths",
        "aws:sourceowner",
        "aws:sourcevpc",
        "aws:sourcevpcarn",
        "aws:sourcevpce",
        "aws:userid",
        "aws:vpceaccount",
        "aws:vpceorgid",
        "aws:vpceorgpaths",
        "ec2:sourceinstancearn",
        "kms:calleraccount",
        "s3:dataaccesspointaccount",
        "s3:dataaccesspointarn",
        "s3:x-amz-server-side-encryption-aws-kms-key-id",
        "sts:externalid",
    }
)
_EXACT = frozenset({"stringequals", "stringequalsignorecase"})
_BY_PATTERN = frozenset({"stringlike", "arnequals", "arnlike"})
_WILDCARDS = re.compile(r"[*?]+")
_BEGINNINGS = frozenset({"", "o-", "vpc-", "vpce-", "arn:", "aroa", "aida"})  # what all of them begin with
_LARGEST_RANGE = {4: 8, 6: 32}  # S3 calls a policy for a larger range of addresses public


def _values(value: Any) -> list[Any]:
    """The values of a policy element, one or several, with every value an unknown one can have."""
    if isinstance(value, list):
        return [one for item in value for one in _values(item)]
    if isinstance(value, Unknown) and value.options is not None:
        return [one for option in value.options for one in _values(option)]
    return [] if value is None else [value]


def _is_caller(pattern: Any) -> bool | None:
    """Whether a pattern for the caller stands for somebody, and not for everybody; None: nobody can tell."""
    if isinstance(pattern, Unknown):
        if pattern.parts is None:
            return True if pattern.ref is not None else None  # the ARN or the id of another resource
        pattern = "".join("x" if part is None else part for part in pattern.parts)
    text = str(pattern).strip()
    fields = text.split(":", 5)
    if len(fields) == 6 and fields[0].lower() == "arn":
        service, account, name = fields[2].lower(), fields[4], fields[5]
        if service == "s3" and not name.startswith("accesspoint"):  # the names of buckets are unique
            return _WILDCARDS.sub("", name.split("/")[0]) != ""
        return _WILDCARDS.sub("", account or name.replace("/", "").replace(":", "")) != ""
    return _WILDCARDS.sub("", text.split("/")[0]).lower() not in _BEGINNINGS


def _are_few_addresses(values: list[Any]) -> bool | None:
    answer: bool | None = True
    for value in values:
        if isinstance(value, Unknown):
            if value.parts is None:
                answer = answer if value.ref is not None else None
            elif any(most_addresses(value.parts, b) > 1 << b - _LARGEST_RANGE[v] for b, v in ((32, 4), (128, 6))):
                answer = None
            continue
        network = parse_network(value)
        if network is not None and network.prefixlen < _LARGEST_RANGE[network.version]:
            return False
    return False if covers_any(values, INTERNET_CIDRS) else answer


def _limits_callers(operator: str, key: str, value: Any) -> bool | None:
    """Whether one test of a condition limits who can use the statement; None: nobody can tell."""
    key, name = key.lower(), operator.lower()
    if name.startswith("forallvalues:"):  # also true for a request that does not say it at all
        return False
    name = name.removeprefix("foranyvalue:")
    if_exists = name.endswith("ifexists")
    name = name.removesuffix("ifexists")
    if key == "aws:sourceip":  # every request has one
        return None if name == "?" else name == "ipaddress" and _are_few_addresses(_values(value))
    if key == "?":
        return None if name == "?" or name in _EXACT | _BY_PATTERN | {"ipaddress"} else False
    if if_exists:
        return False
    if key == "aws:principalisawsservice":
        return None if name == "?" else name == "bool" and all(str(v).lower() == "true" for v in _values(value))
    if key not in _CALLER_KEYS and not key.endswith((":sub", ":aud")):
        return False
    if name == "?":
        return None
    if name not in _BY_PATTERN:
        return name in _EXACT
    answers = [_is_caller(one) for one in _values(value)]
    return False if False in answers else None if None in answers else True


def narrows(condition: Any) -> Any:
    """Whether a condition limits who can use a statement for everybody: true, false or `Unknown`.

    All tests of a condition must be met, so one that tells the callers apart is enough.
    """
    if isinstance(condition, Unknown):
        known = narrows(condition.partial) if isinstance(condition.partial, dict) else False
        return known if known is True else Unknown(f"the condition is not known statically ({condition.reason})")
    if not isinstance(condition, dict):
        return False
    answers: list[bool | None] = []
    for operator, tests in condition.items():
        if isinstance(tests, Unknown):
            known_tests = tests.partial if isinstance(tests.partial, dict) else {}
            answers.append(None)
        else:
            known_tests = tests if isinstance(tests, dict) else {}
        answers += [_limits_callers(str(operator), str(key), value) for key, value in known_tests.items()]
    if True in answers:
        return True
    return Unknown("a test of the condition is not known statically") if None in answers else False


# --------------------------------------------------------------------------- one statement

_JSON_NAMES = {
    "sid": "Sid",
    "effect": "Effect",
    "actions": "Action",
    "not_actions": "NotAction",
    "resources": "Resource",
    "not_resources": "NotResource",
    "principals": "Principal",
    "not_principals": "NotPrincipal",
    "condition": "Condition",
}
_BLOCK_NAMES = {name: name for name in _JSON_NAMES}
_LISTS = ("actions", "not_actions", "resources", "not_resources")
_PASS_ROLE = "iam:passrole"  # noqa: S105 - the name of an action
_STARS = re.compile(r"[*]+")
_EVERY_ACTION = re.compile(r"[*]+(:[*]+)?")
_WHOLE_SERVICE = re.compile(r"[a-z0-9-]+:[*]+", re.IGNORECASE)
_EVERY_RESOURCE = re.compile(r"[*]+|arn:[^:]*:[*]:[*]:[*]:[*]")
_OF_A_SERVICE = re.compile(r"arn:[^:]*:[^:]*:[^:]*:[^:]*:[*/:]*[*]")

Located = list[tuple[Any, str]]  # (value, attribute path it came from)


def _as_list(value: Any) -> list[Any]:
    if value is None:
        return []
    return value if isinstance(value, list) else [value]


def _listed(value: Any, base: str) -> Located:
    """A scalar-or-list policy element as `(value, path)` pairs."""
    if value is None:
        return []
    if isinstance(value, list):
        return [(element, f"{base}[{index}]") for index, element in enumerate(value)]
    return [(value, base)]


def _with_name(value: Any) -> Any:
    """A text such as `arn:aws:s3:::${var.bucket}/*` for a value of which a part is not known.

    What stands in the place of a name is a name: a policy that has a wildcard there says so.
    """
    if not isinstance(value, Unknown):
        return value
    if value.options is not None:
        return value.but(options=tuple(map(_with_name, value.options)))
    return with_gaps(value.parts) if value.parts and any(value.parts) else value


def _principals(value: Any, base: str, blocks: bool) -> Located:
    """Flatten a Principal element (or `principals` blocks) to identifiers with their paths."""
    if value is None:
        return []
    if is_unknown(value) or isinstance(value, str):
        return [(value, base)]
    out: Located = []
    if blocks:
        for index, block in enumerate(_as_list(value)):
            here = f"{base}[{index}]"
            if is_unknown(block):
                out.append((block, here))
            elif isinstance(block, dict):
                if block.get("type") == "*":
                    out.append(("*", f"{here}.type"))
                else:
                    out.extend(_listed(block.get("identifiers"), f"{here}.identifiers"))
        return out
    if isinstance(value, dict):
        for key, identifiers in value.items():
            out.extend(_listed(identifiers, join_path(base, str(key))))
    elif isinstance(value, list):
        for index, element in enumerate(value):
            out.extend(_principals(element, f"{base}[{index}]", False))
    return out


def _passes_roles(action: Any) -> Any:
    """An action that lets its holder pass a role, `Unknown` when it may be one, else None."""
    if isinstance(action, Unknown):
        if action.options is not None:
            answers = [_passes_roles(option) for option in action.options]
            return Unknown(action.reason) if any(answer is not None for answer in answers) else None
        if action.parts is None and action.ref is not None:
            return None  # an attribute of another resource is no name of an action
        begin = _WILDCARDS.split((action.parts or (None,))[0] or "")[0].lower()
        return Unknown(action.reason) if _PASS_ROLE.startswith(begin) else None
    if not isinstance(action, str) or _EVERY_ACTION.fullmatch(action):
        return None
    pattern = "".join({"*": ".*", "?": "."}.get(char, re.escape(char)) for char in _STARS.sub("*", action))
    return action if re.fullmatch(pattern, _PASS_ROLE, re.IGNORECASE) else None


def _some(names: list[Any]) -> str:
    return first_four([name for name in names if isinstance(name, str)]) or "some"


def _granted(actions: list[Any], not_actions: list[Any]) -> str:
    """The wide part of what a statement allows, in words."""
    if not_actions:
        return f"every action except {_some(not_actions)}"
    texts = [action for action in actions if isinstance(action, str)]
    if any(_EVERY_ACTION.fullmatch(text) for text in texts):
        return "every action"
    return first_four([text for text in texts if _WHOLE_SERVICE.fullmatch(text)])


def _scope(resources: list[Any], not_resources: list[Any]) -> str:
    """On what a statement allows it, in words."""
    if not_resources:
        return f"every resource except {_some(not_resources)}"
    texts = [resource for resource in resources if isinstance(resource, str)]
    everything = any(_EVERY_RESOURCE.fullmatch(text) for text in texts)
    of_a_service = not everything and any(_OF_A_SERVICE.fullmatch(text) for text in texts)
    return "every resource of a service" if of_a_service else "every resource"


def _statement(statement: Any, path: str, names: dict[str, str], kind: str, certain: bool = True) -> Item:
    if not isinstance(statement, dict):
        value = statement if is_unknown(statement) else Unknown("policy statement is not an object")
        return Item(value=value, path=path, key=path, label="policy statement")
    located: dict[str, Located] = {
        name: _listed(statement.get(names[name]), f"{path}.{names[name]}") for name in _LISTS
    }
    for name in ("principals", "not_principals"):
        located[name] = _principals(statement.get(names[name]), f"{path}.{names[name]}", names is _BLOCK_NAMES)
    for name in ("resources", "not_resources", "principals", "not_principals"):
        located[name] = [(_with_name(value), origin) for value, origin in located[name]]
    lists = {name: [element for element, _ in pairs] for name, pairs in located.items()}
    located["pass_role_actions"] = [
        (passes, origin) for action, origin in located["actions"] if (passes := _passes_roles(action)) is not None
    ]
    effect, condition = statement.get(names["effect"]), statement.get(names["condition"])
    if names is _BLOCK_NAMES and condition is not None:
        condition = conditions_of(condition)
    value = {
        "sid": statement.get(names["sid"]),
        "effect": "Allow" if effect is None else effect,
        **lists,
        "pass_role_actions": [element for element, _ in located["pass_role_actions"]],
        "has_condition": condition if isinstance(condition, Unknown) else bool(condition),
        "narrowed": narrows(condition),
        "kind": "resource" if lists["principals"] or lists["not_principals"] else kind,
        "granted": _granted(lists["actions"], lists["not_actions"]),
        "scope": _scope(lists["resources"], lists["not_resources"]),
    }
    path_map = {"effect": f"{path}.{names['effect']}", "narrowed": f"{path}.{names['condition']}"}
    path_map["has_condition"] = path_map["narrowed"]
    path_map["pass_role_actions"] = f"{path}.{names['actions']}"
    for name, pairs in located.items():
        path_map.setdefault(name, f"{path}.{names.get(name, name)}")
        for index, (_, origin) in enumerate(pairs):
            path_map[f"{name}[{index}]"] = origin
    # What the statement says is what it is: with only its `Sid` for a key, one that was changed from
    # reading one bucket to everything kept its place in the baseline.
    content = {name: in_order(elements) for name, elements in lists.items() if elements}
    sid = value["sid"] if isinstance(value["sid"], str) else ""
    return Item(
        value=value,
        path=path,
        key=digest(value["effect"], content, in_order(statement.get(names["condition"]) or None)),
        label=f"statement '{sid}'" if sid else "policy statement",
        path_map=path_map,
        certain=certain,
    )


_CONTENT = (*_LISTS, "principals", "not_principals")


def _is_template(statement: Any) -> bool:
    """True for a `dynamic "statement"` whose content is unknown throughout.

    Such a block comes from iterating over a collection that is not in the files. It may not exist
    at all, and nothing in it is known, so no rule can say anything about it.
    """
    if not isinstance(statement, dict):
        return False
    content = [statement[name] for name in _CONTENT if statement.get(name) is not None]
    return bool(content) and all(is_unknown(value) for value in content)


# --------------------------------------------------------------------------- the policies of a resource


@dataclass(frozen=True)
class _Policy:
    """What an attribute holds: the policy as a dict, or `Unknown`, and whether it is the only possible one."""

    document: Any
    path: str
    certain: bool = True


def _read(value: Any) -> Any:
    """A policy attribute value as a dict, an Unknown, or None when it is not a policy at all."""
    if isinstance(value, Unknown):
        return value.partial if isinstance(value.partial, dict) else value
    if isinstance(value, dict):
        return value
    if isinstance(value, str) and value.lstrip().startswith("{"):
        try:
            document = json.loads(value)
        except (ValueError, RecursionError):
            return None
        return document if isinstance(document, dict) else None
    return None


def _possible(value: Any, path: str, certain: bool = True) -> Iterator[tuple[Any, str, bool]]:
    if isinstance(value, Unknown) and value.options is not None:
        for option in value.options:
            yield from _possible(option, path, certain and value.every)
    else:
        yield value, path, certain


class _Documents:
    """The policy documents that a resource refers to: what comes from them is checked there."""

    def __init__(self, resource: Resource, ctx: Any) -> None:
        graph = getattr(ctx, "graph", None)
        self._by_path: dict[str, list[Resource]] = {}
        for path, target in resource.refs:
            document = graph.get(target) if graph is not None else None
            if document is not None and document.type == DOCUMENT:
                self._by_path.setdefault(path, []).append(document)
        self._texts: dict[str, str] = {}

    def _text(self, document: Resource) -> str:
        if document.id not in self._texts:
            self._texts[document.id] = as_json(_read(render_policy_document(document.attributes)))
        return self._texts[document.id]

    def gave(self, value: Any, path: str) -> bool:
        """Whether a value is the text of such a document. A text next to one is not."""
        documents = self._by_path.get(path, [])
        content = _read(value)
        if isinstance(content, Unknown):  # nothing is known, and it comes from there or from somewhere else
            return any(content.origin is None or document.id in content.origin for document in documents)
        return content is not None and as_json(content) in {self._text(document) for document in documents}


def _policies(resource: Resource, ctx: Any, attributes: tuple[str, ...], follow_documents: bool) -> list[_Policy]:
    """The policies in some attributes of a resource. Without `follow_documents`, not those of a document."""
    documents = _Documents(resource, ctx)
    found: list[_Policy] = []
    for attribute in attributes or ("policy",):
        for place in resolve_path(resource.attributes, attribute):
            if not place.complete:
                if follow_documents or not documents.gave(place.value, place.path):
                    found.append(_Policy(place.value, place.path))
                continue
            for value, path, certain in _possible(place.value, place.path):
                content = _read(value)
                if content is not None and (follow_documents or not documents.gave(value, path)):
                    found.append(_Policy(content, path, certain))
    return found


def _in_policy(policy: _Policy, kind: str) -> list[Item]:
    if is_unknown(policy.document):
        return [Item(value=policy.document, path=policy.path, key=policy.path, label="policy")]
    statements = policy.document.get("Statement")
    if isinstance(statements, list):
        return [
            _statement(statement, f"{policy.path}.Statement[{index}]", _JSON_NAMES, kind, policy.certain)
            for index, statement in enumerate(statements)
        ]
    if statements is None:
        return []
    return [_statement(statements, f"{policy.path}.Statement", _JSON_NAMES, kind, policy.certain)]


def _own_statements(resource: Resource, kind: str) -> Iterator[tuple[Item, bool]]:
    statements = resource.attributes.get("statement")
    if is_unknown(statements):
        yield Item(value=statements, path="statement", key="statement", label="policy statements"), True
    for index, statement in enumerate(statements if isinstance(statements, list) else []):
        if not _is_template(statement):
            yield _statement(statement, f"statement[{index}]", _BLOCK_NAMES, kind), True


def _merged_in(resource: Resource, ctx: Any, attributes: tuple[str, str], kind: str) -> Iterator[tuple[Item, bool]]:
    """The statements that a document takes in, and whether to look at them here.

    Those of another document are checked there.
    """
    documents = _Documents(resource, ctx)
    for attribute in attributes:
        for element, path in _listed(resource.attributes.get(attribute), attribute):
            for value, _, certain in _possible(element, path):
                content = _read(value)
                if content is not None:
                    here = not documents.gave(value, attribute)
                    yield from ((item, here) for item in _in_policy(_Policy(content, path, certain), kind))


def _in_document(resource: Resource, ctx: Any, kind: str) -> list[Item]:
    """The statements of a policy document, except those that later ones with the same `sid` replace."""
    merged: dict[object, tuple[Item, bool]] = {}
    for item, here in (
        *_merged_in(resource, ctx, ("source_policy_documents", "source_json"), kind),
        *_own_statements(resource, kind),
        *_merged_in(resource, ctx, ("override_policy_documents", "override_json"), kind),
    ):
        sid = item.value["sid"] if isinstance(item.value, dict) and item.certain else None
        merged[sid if isinstance(sid, str) and sid else len(merged)] = item, here
    return [item for item, here in merged.values() if here]


def _only_limits(resource: Resource, graph: Any, seen: frozenset[str] = frozenset()) -> bool:
    """Whether a policy grants nothing where it is used: it says what others may grant at most.

    That is a service control policy, the policy of a VPC endpoint, or a permissions boundary.
    """
    if resource.type == "aws_iam_policy":
        boundary = graph.referrers(resource.id, via=["permissions_boundary"])
        return bool(boundary) and not graph.referrers(resource.id, via=_ATTACHING)
    seen |= {resource.id}
    users = [u for u in graph.referrers(resource.id) if u.kind in {"resource", "data"} and u.id not in seen]
    return bool(users) and all(
        user.type in _LIMITS or (user.type in {DOCUMENT, "aws_iam_policy"} and _only_limits(user, graph, seen))
        for user in users
    )


def policy_statements(resource: Resource, ctx: Any, args: tuple[str, ...], follow_documents: bool) -> list[Item]:
    """The statements of the policies in some attributes of a resource, or of a policy document."""
    graph = getattr(ctx, "graph", None)
    limits = graph is not None and resource.type in {DOCUMENT, "aws_iam_policy"} and _only_limits(resource, graph)
    kind = "limit" if limits else "identity"
    if resource.type == DOCUMENT:
        return _in_document(resource, ctx, kind)
    return [item for policy in _policies(resource, ctx, args, follow_documents) for item in _in_policy(policy, kind)]
