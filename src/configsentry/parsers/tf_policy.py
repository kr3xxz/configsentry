"""The JSON text of an `aws_iam_policy_document` data source, worked out from its arguments."""

from __future__ import annotations

import json
from typing import Any

from configsentry.models import MaybeBlock, Unknown, contains_unknown, is_unknown

__all__ = ["conditions_of", "render_policy_document"]

_LISTS = (
    ("actions", "Action"),
    ("not_actions", "NotAction"),
    ("resources", "Resource"),
    ("not_resources", "NotResource"),
)


def _blocks(value: Any) -> list[dict[str, Any]]:
    return [block for block in value if isinstance(block, dict)] if isinstance(value, list) else []


def _principals(value: Any) -> Any:
    """`principals` blocks as a policy has them: identifiers by type. A copy, never a list of a local."""
    result: dict[str, list[Any]] = {}
    for block in _blocks(value):
        kind, identifiers = block.get("type"), block.get("identifiers")
        if is_unknown(kind):
            kind = "?"
            identifiers = Unknown("principal type is not known statically")
        if kind == "*":
            return "*"
        result.setdefault(str(kind), []).extend(identifiers if isinstance(identifiers, list) else [identifiers])
    return result or None


def conditions_of(value: Any) -> dict[str, Any] | None:
    """`condition` blocks as a policy has them: values by key by operator, with `?` for what is not known."""
    result: dict[str, Any] = {}
    for block in value if isinstance(value, list) else [value]:
        if is_unknown(block):
            result["?"] = {**result.get("?", {}), "?": block}
        if not isinstance(block, dict):
            continue
        test, variable, values = block.get("test"), block.get("variable"), block.get("values")
        if isinstance(block, MaybeBlock):
            test, values = None, Unknown("a condition that may not be there")
        by_key = result.setdefault(test if isinstance(test, str) else "?", {})
        key = variable if isinstance(variable, str) else "?"
        if isinstance(by_key.get(key), list) and isinstance(values, list):
            by_key[key] = [*by_key[key], *values]
        else:
            by_key[key] = values
    return result or None


def _statement(block: dict[str, Any]) -> dict[str, Any]:
    statement: dict[str, Any] = {}
    if block.get("sid") is not None:
        statement["Sid"] = block["sid"]
    effect = block.get("effect")
    statement["Effect"] = "Allow" if effect is None else effect
    for source, target in _LISTS:
        if block.get(source) is not None:
            statement[target] = block[source]
    for source, target in (("principals", "Principal"), ("not_principals", "NotPrincipal")):
        principals = _principals(block.get(source))
        if principals is not None:
            statement[target] = principals
    conditions = conditions_of(block.get("condition"))
    if conditions is not None:
        statement["Condition"] = conditions
    return statement


def _statements_of(document: Any) -> list[Any]:
    """The statements of another document that is merged in; an unknown one stands for what cannot be read."""
    if document is None or document == "":
        return []
    if is_unknown(document) and not isinstance(document.partial, dict):
        return [Unknown(f"a merged policy document is not known statically ({document.reason})", ref=document.ref)]
    if isinstance(document, str):
        try:
            document = json.loads(document)
        except (ValueError, RecursionError):
            return [Unknown("a merged policy document is no JSON")]
    body = document.partial if is_unknown(document) else document
    found = body.get("Statement") if isinstance(body, dict) else None
    return found if isinstance(found, list) else [] if found is None else [found]


def _documents(attributes: dict[str, Any], several: str, single: str) -> list[Any]:
    value = attributes.get(several)
    found = value if isinstance(value, list) else [] if value is None else [value]
    return [*found, attributes.get(single)]


def render_policy_document(attributes: dict[str, Any]) -> Any:
    """The text of the document, or `Unknown` with the known structure as `partial`.

    Documents are merged as the provider does it: a statement takes the place of an earlier one with
    the same `sid`; the sources come first, then the statements of the block, then the overrides.
    """
    merged: list[Any] = []
    positions: dict[str, int] = {}
    own = [_statement(block) for block in _blocks(attributes.get("statement"))]
    sources = _documents(attributes, "source_policy_documents", "source_json")
    overrides = _documents(attributes, "override_policy_documents", "override_json")
    for statement in [
        *(s for document in sources for s in _statements_of(document)),
        *own,
        *(s for document in overrides for s in _statements_of(document)),
    ]:
        sid = statement.get("Sid") if isinstance(statement, dict) else None
        if isinstance(sid, str) and sid in positions:
            merged[positions[sid]] = statement
            continue
        if isinstance(sid, str) and sid:
            positions[sid] = len(merged)
        merged.append(statement)
    document = {"Version": attributes.get("version") or "2012-10-17", "Statement": merged}
    if contains_unknown(document):
        return Unknown("policy document has parts that are not known statically", partial=document)
    return json.dumps(document, separators=(",", ":"))
