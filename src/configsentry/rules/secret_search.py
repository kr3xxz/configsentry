"""Secrets in texts: names that hold one, values that look like one, credentials of a known format.

Nothing here knows about resources. `search(text)` goes through any text (a script, a settings file,
one line of source code) and gives every secret in it with its position. The secret rules use it on
the values of a resource. The report uses it on the source lines it shows, so what a report hides
does not depend on what a rule reported.

Every pattern is anchored or bounded, so that the time for a text grows with its length and no
faster, whatever is written in it.
"""

from __future__ import annotations

import base64
import binascii
import json
import math
import re
from bisect import bisect_left
from collections import Counter
from collections.abc import Iterator
from dataclasses import dataclass, field
from functools import lru_cache
from typing import Any

from configsentry.sanitize import mask_secret

__all__ = [
    "MAX_TEXT_LENGTH",
    "Found",
    "KnownSecret",
    "decode_text",
    "find_known_secrets",
    "hide",
    "is_aws_secret",
    "is_placeholder",
    "is_public",
    "is_reference",
    "is_strong",
    "is_suspicious_name",
    "looks_like_secret",
    "mask_text",
    "private_key_spans",
    "read_json",
    "repeats_its_name",
    "search",
    "shannon_entropy",
    "spellings",
    "words_of",
]

MAX_TEXT_LENGTH = 200_000  # characters of one value that are looked at
MAX_NAME_LENGTH = 200
MAX_JSON_DEPTH = 100
MIN_SECRET_LENGTH = 6
MIN_ENTROPY = 2.5
MAX_JUDGED = 4096  # characters of a value that decide whether it looks like a secret


def _words(text: str) -> frozenset[str]:
    return frozenset(text.split())


# --------------------------------------------------------------------------- known formats

_AWS_KEY_ID = re.compile(r"(?<![A-Z0-9])(?:AKIA|ASIA)[A-Z0-9]{16}(?![A-Z0-9])")
_PRIVATE_KEY = re.compile(r"-----BEGIN (?:[A-Z0-9]+ )*PRIVATE KEY(?: BLOCK)?-----")
_PRIVATE_KEY_END = re.compile(r"-----END [A-Z0-9 ]*PRIVATE KEY(?: BLOCK)?-----")
_TOKENS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("GitHub token", re.compile(r"\b(?:gh[pousr]_[A-Za-z0-9]{36,}|github_pat_[A-Za-z0-9_]{60,})(?![A-Za-z0-9_])")),
    ("Slack token", re.compile(r"(?<![A-Za-z0-9-])xox[abprs]-[A-Za-z0-9-]{10,}")),
    ("Slack webhook", re.compile(r"https://hooks\.slack\.com/services/T[A-Za-z0-9]+/B[A-Za-z0-9]+/[A-Za-z0-9]{20,}")),
    ("Stripe live key", re.compile(r"\b[sr]k_live_[A-Za-z0-9]{16,}")),
    ("Google API key", re.compile(r"\bAIza[A-Za-z0-9_-]{35}(?![A-Za-z0-9_-])")),
    ("package registry (npm) token", re.compile(r"\bnpm_[A-Za-z0-9]{36}(?![A-Za-z0-9])")),
    (
        "JSON Web Token",
        re.compile(r"(?<![A-Za-z0-9_-])eyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}"),
    ),
)
_AWS_SECRET_VALUE = re.compile(r"[A-Za-z0-9/+=]{40}\Z")
_DOCUMENTATION_ENDINGS = ("EXAMPLE", "EXAMPLEKEY")  # both key pairs of the AWS documentation end so

# --------------------------------------------------------------------------- names

_WORD = re.compile(r"[A-Z]+(?=[A-Z][a-z])|[A-Z]?[a-z]+|[A-Z]+|[0-9]+")
_SECRET_WORDS = _words(
    """
    pass pwd pw psk secret token credential credentials passwords
    storepass keypass dbpass userpass rootpass adminpass mysqlpass requirepass
    apikey secretkey accesskey secretaccesskey privatekey encryptionkey signingkey masterkey authkey sessionkey
    licensekey sharedkey presharedkey accountkey
    """
)
_SECRET_ENDINGS = ("password", "passwd", "passphrase", "passcode", "secret", "token")  # also PGPASSWORD, jwtsecret
_SECRET_PAIRS = {
    "key": _words("api access secret private encryption signing auth session master license shared preshared account"),
    "string": frozenset({"secret"}),
    "binary": frozenset({"secret"}),
}
# Words behind the secret one that say which of several it is: DB_PASSWORD_PROD, password_wo, SECRET_KEY_BASE.
_WHICH_ONE = _words(
    """
    prod production dev development stage staging qa uat live demo sandbox test ci local
    old new current previous primary secondary base main master replica admin root default
    wo value val text plain plaintext raw literal
    """
)
_SERVES_REQUESTS = _words("proxy fastcgi uwsgi scgi grpc memcached")  # `proxy_pass` is a setting of nginx

# --------------------------------------------------------------------------- values

_PLACEHOLDER_WORDS = _words(
    """
    changeme changeit change_me change-me password passwd secret token test testing example dummy sample
    passwords secrets tokens credential credentials passphrase apikey
    placeholder none null nil undefined todo tbd redacted hidden masked removed omitted default string value
    true false yes no on off enabled disabled required optional mandatory missing empty unset unknown invalid
    seconds minutes hours days weeks months
    """
) | {""}
_PLACEHOLDER_MARKERS = (
    "changeme",
    "change_me",
    "change-me",
    "replace",
    "placeholder",
    "example",
    "your-",
    "your_",
    "${",
    "$(",
    "%{",
    "xxxx",
    "****",
)
_DECORATION = "[](){}<>*_-'\" "
# `insert-password-here`, `my-password`, `db_password`: only words a slot is described with.
_SLOT_WORDS = _words(
    """
    my your the a an insert enter put add set type here some any new old real actual own of for
    api access db database user username admin root app application service account private
    password passwd pwd secret token key credential credentials value name
    """
)
_SLOT_NAMES = _words("password passwd pwd secret token key credential credentials")
_LETTERS_ONLY = re.compile(r"[A-Za-z][A-Za-z_.\- ]*\Z")
_SENTENCE = re.compile(r"[A-Za-z][A-Za-z ,.!?'-]{,200}\Z")
_VARIABLE_NAME = re.compile(r"[A-Z][A-Z0-9]*(?:_[A-Z0-9]+)+\Z")
# `<your-password>` or `<db password>` anywhere in the value. A bare `<` or `>` is not enough:
# real passwords contain them.
_ANGLE_PLACEHOLDER = re.compile(r"<[A-Za-z][A-Za-z0-9 _.-]{2,}>")
_PLUGIN_PATH = re.compile(r"<path:[^<>]+>\Z")
# `{{ .Values.password }}`: a template expression. A lone `}}` is not one: JSON ends that way.
_BRACE_TEMPLATE = re.compile(r"[{][{][^{}]*[}][}]")
_PATH_LIKE = re.compile(r"(?:~|\.{1,2}|[A-Za-z]:)?(?:[/\\][\w.@:-]+)+[/\\]?\Z")
_FILE_LIKE = re.compile(
    r"(?:[\w./-]+\.(?:pem|key|crt|cer|pub|json|ya?ml|txt|env|p12|jks)|id_(?:rsa|dsa|ecdsa|ed25519))\Z", re.IGNORECASE
)
_URL = re.compile(r"[a-z][a-z0-9+.-]*://", re.IGNORECASE)
_URL_CREDENTIALS = re.compile(
    r"(?<![A-Za-z0-9+.-])[a-z][a-z0-9+.-]{0,30}://[^\s/:@\"'<>]{0,200}:([^\s/\"'<>]{3,500})@", re.IGNORECASE
)
_URL_USER = re.compile(r"://([^\s/:@\"'<>]{8,500})@")
_REFERENCE_PREFIXES = ("arn:", "alias/", "ssm:", "secretsmanager:", "vault:", "ref+", "sm://", "projects/", "enc[")

_VARIABLE_USE = re.compile(
    r"""(?:
        \$__\w+\{[^}]*\}?       # $__file{...} of Grafana
      | \$[A-Za-z_]\w*          # $NAME
      | \$[0-9@*\#?]            # $1, $@
      | %[A-Za-z_]\w*%          # %NAME% on Windows
      | @[A-Za-z_][\w.-]*@      # @NAME@ of a template
      | \{[A-Za-z_][^{}\s]*\}   # {name} of a format string
      | %(?:\([^()\s]*\))?[a-z](?![A-Za-z0-9])  # %s, %(name)s
      | \#\{[^{}\s]*\}\#?       # #{NAME}# of a pipeline
      | env:[A-Za-z_]\w*        # env:NAME
    )""",
    re.VERBOSE,
)
_YAML_TAG = re.compile(r"![A-Za-z]")
_CALL_OR_INDEX = re.compile(r"[A-Za-z_][\w.]*[(\[]")
_DOTTED = re.compile(r"[A-Za-z_]\w*(?:\.[A-Za-z_]\w*)+\Z")
_NAME_IN_CODE = re.compile(r"[A-Za-z]+(?:_[A-Za-z]+)+\Z")  # token = last_token
_CODE_ROOTS = _words(
    """
    self this config settings os sys process env var local data module each request req args params options opts
    ctx context cfg conf secrets values vault app user options input props state
    """
)


@dataclass(frozen=True)
class KnownSecret:
    """A credential of a well-known format inside a piece of text."""

    kind: str
    label: str
    value: str
    start: int = field(default=0, compare=False)
    end: int = field(default=0, compare=False)


@dataclass(frozen=True)
class Found:
    """One secret in a text. `text[start:end]` is what a report must not show."""

    kind: str  # aws_key_id | aws_secret | private_key | token | generic
    label: str
    name: str  # of the setting or variable it is given to; empty when there is none
    value: str
    start: int
    end: int


def shannon_entropy(text: str) -> float:
    """Bits of entropy per character of the text."""
    if not text:
        return 0.0
    counts = Counter(text)
    total = len(text)
    return -sum((count / total) * math.log2(count / total) for count in counts.values())


# --------------------------------------------------------------------------- names


def words_of(name: str) -> list[str]:
    """The words of a name in lower case: `dbPassword`, `DB_PASSWORD` and `db.password` have the same."""
    return [word.lower() for word in _WORD.findall(name)]


@lru_cache(maxsize=8192)
def is_suspicious_name(name: str) -> bool:
    """True when a name ends in a word that normally holds a secret."""
    if len(name) > MAX_NAME_LENGTH:
        return False
    words = words_of(name)
    while len(words) > 1 and (words[-1].isdigit() or words[-1] in _WHICH_ONE):
        words.pop()
    if not words:
        return False
    last, before = words[-1], words[-2] if len(words) > 1 else ""
    if last == "pass" and before in _SERVES_REQUESTS:
        return False
    return last in _SECRET_WORDS or last.endswith(_SECRET_ENDINGS) or before in _SECRET_PAIRS.get(last, ())


def is_aws_secret(name: str, value: str) -> bool:
    """A name such as `aws_secret_access_key` with 40 characters of the alphabet of such a key."""
    if _AWS_SECRET_VALUE.match(value) is None or value.endswith(_DOCUMENTATION_ENDINGS):
        return False
    return "".join(words_of(name[-MAX_NAME_LENGTH:])).endswith(("secretkey", "secretaccesskey"))


# --------------------------------------------------------------------------- values


def _describes_a_slot(text: str) -> bool:
    """`insert-password-here` and `POSTGRES_PASSWORD` say what belongs there; they are not it."""
    if _VARIABLE_NAME.match(text):
        return is_suspicious_name(text)
    if " " in text and _SENTENCE.match(text):  # "Unknown token", "Please enter a password"
        return not _SLOT_NAMES.isdisjoint(words_of(text))
    if len(text) > 60 or _LETTERS_ONLY.match(text) is None:
        return False
    words = words_of(text)
    return len(words) > 1 and _SLOT_WORDS.issuperset(words) and not _SLOT_NAMES.isdisjoint(words)


def is_placeholder(value: str) -> bool:
    """True for values that stand in for a secret, or point at one, instead of being one."""
    text = value.strip()
    lowered = text.lower()
    if lowered.strip(_DECORATION) in _PLACEHOLDER_WORDS or len(set(text)) <= 1:
        return True
    if any(marker in lowered for marker in _PLACEHOLDER_MARKERS):
        return True
    if _ANGLE_PLACEHOLDER.search(text) or _BRACE_TEMPLATE.search(text) or _PLUGIN_PATH.match(text):
        return True
    if lowered.startswith(_REFERENCE_PREFIXES):
        return True
    if _PATH_LIKE.match(text) or _FILE_LIKE.match(text) or _describes_a_slot(text):
        return True
    return bool(_URL.match(text)) and _URL_CREDENTIALS.search(text) is None


def is_reference(value: str, *, quoted: bool = True) -> bool:
    """True when the value names the place the secret comes from: `$PASSWORD`, `os.environ[...]`.

    Without quotes, `config.password` and `get_secret(...)` are code; inside quotes they are text.
    """
    text = value.strip()
    if _YAML_TAG.match(text) and not quoted:
        return True
    if _VARIABLE_USE.match(text):
        rest = "".join(character for character in _VARIABLE_USE.sub("", text) if character.isalnum())
        if len(rest) < MIN_SECRET_LENGTH or not is_strong(rest):
            return True
    if quoted:
        return False
    if text[:1] in {"(", "[", "{"} or _CALL_OR_INDEX.match(text):
        return True
    if _DOTTED.match(text):
        first, last = text.split(".")[0], text.rsplit(".", 1)[-1]
        return first in _CODE_ROOTS or is_suspicious_name(last) or not any(map(str.isdigit, text))
    return False


def repeats_its_name(name: str, value: str) -> bool:
    """True when the value is its own attribute name plus a few filler words.

    `GOOGLE_API_KEY: GOOGLE_API_KEY_VAL` or `DB_PASSWORD: db-password-here` is a slot to be filled
    in, not a secret. The test is deliberately narrow, because real passwords often contain the
    word "password": the name must have at least two words, and what is left of the value after
    removing the name must be short and free of digits.
    """
    words = [word for word in re.split(r"[^A-Za-z0-9]+|(?<=[a-z0-9])(?=[A-Z])", name) if word]
    wanted = "".join(words).lower()
    plain = re.sub(r"[^a-z0-9]", "", value[:1000].lower())
    if len(words) < 2 or len(wanted) < 6 or wanted not in plain:
        return False
    rest = plain.replace(wanted, "", 1)
    return len(rest) <= 16 and not any(character.isdigit() for character in rest)


def looks_like_secret(value: str) -> bool:
    """Literal, long enough, varied enough and not a placeholder."""
    text = value.strip()[:MAX_JUDGED]
    return len(text) >= MIN_SECRET_LENGTH and not is_placeholder(text) and shannon_entropy(text) >= MIN_ENTROPY


def is_strong(value: str) -> bool:
    """More than one kind of character: what nobody writes as a word of a sentence."""
    value = value[:MAX_JUDGED]
    kinds = (str.islower, str.isupper, str.isdigit)
    found = sum(any(kind(character) for character in value) for kind in kinds)
    return found > 1 or (found == 1 and any(not c.isalnum() and c not in "-_. " for c in value))


_PUBLIC_BLOCK = re.compile(
    r"-----BEGIN ((?:[A-Z0-9]+ )*(?:CERTIFICATE|PUBLIC KEY|CERTIFICATE REQUEST|X509 CRL|DH PARAMETERS))-----"
    r"[A-Za-z0-9+/=\s]*-----END \1-----"
)
_PUBLIC_SSH_KEY = re.compile(r"(?:ssh-(?:rsa|ed25519|dss)|ecdsa-sha2-\S+|sk-\S+) [A-Za-z0-9+/=]+(?: [^\n]*)?\Z")


def is_public(text: str) -> bool:
    """True for certificates and public keys, and nothing else: they are made to be shown."""
    stripped = text.strip()
    if stripped.startswith("-----BEGIN "):
        return not _PUBLIC_BLOCK.sub("", stripped).strip()
    lines = [line.strip() for line in stripped[:MAX_TEXT_LENGTH].split("\n") if line.strip()]
    return bool(lines) and all(_PUBLIC_SSH_KEY.match(line) for line in lines)


# --------------------------------------------------------------------------- text in another form

_BASE64 = re.compile(r"[A-Za-z0-9+/\s]{16,}+={0,2}\s*\Z")


def decode_text(text: str) -> str | None:
    """The readable text behind a base64 value, or None. Line breaks inside base64 have no meaning."""
    if _BASE64.match(text) is None:
        return None
    try:
        plain = base64.b64decode("".join(text.split()), validate=True).decode("utf-8")
    except (binascii.Error, ValueError):
        return None
    sample = plain[:2000]
    return plain if all(character.isprintable() or character in "\r\n\t" for character in sample) else None


def read_json(text: str) -> Any:
    """The structure behind a text that is a JSON object or list, else None."""
    stripped = text.strip()
    if stripped[:1] + stripped[-1:] not in {"{}", "[]"} or not 2 < len(stripped) <= MAX_TEXT_LENGTH:
        return None
    depth = deepest = 0
    for character in stripped if stripped.count("{") + stripped.count("[") > MAX_JSON_DEPTH else "":
        depth += (character in "{[") - (character in "}]")
        deepest = max(deepest, depth)
    if deepest > MAX_JSON_DEPTH:
        return None
    try:
        return json.loads(stripped)
    except (ValueError, RecursionError):
        return None


def spellings(value: str) -> set[str]:
    """The ways a value is commonly written down: as it is, and with the escapes of JSON, Go, HCL and YAML."""
    escaped = json.dumps(value)[1:-1]
    readable = json.dumps(value, ensure_ascii=False)[1:-1]
    as_go = readable.replace("&", "\\u0026").replace("<", "\\u003c").replace(">", "\\u003e")
    as_hcl = readable.replace("${", "$${").replace("%{", "%%{")
    return {value, escaped, readable, as_go, as_hcl, value.replace("'", "''")}


# --------------------------------------------------------------------------- searching a text


def find_known_secrets(text: str) -> list[KnownSecret]:
    """Well-known credential formats anywhere inside the text, in order of appearance."""
    found: list[KnownSecret] = []
    for match in _AWS_KEY_ID.finditer(text):
        if not match.group().endswith(_DOCUMENTATION_ENDINGS):
            found.append(KnownSecret("aws_key_id", "AWS access key ID", match.group(), match.start(), match.end()))
    for match in _PRIVATE_KEY.finditer(text):
        found.append(KnownSecret("private_key", "private key", match.group(), match.start(), match.end()))
    for label, pattern in _TOKENS:
        for match in pattern.finditer(text):
            found.append(KnownSecret("token", label, match.group(), match.start(), match.end()))
    return sorted(found, key=lambda item: item.start)


# The lines of a key that has no last line: base64, and the headers of an encrypted one.
_KEY_BODY = re.compile(
    r"""(?: [\s"'+|,] | \\+[nrt]                       # what joins its lines
          | (?:Proc-Type|DEK-Info|Version|Comment)[ ]?:[^\n\\]*
          | [A-Za-z0-9+/]{16,}+={0,2}
        )*+""",
    re.VERBOSE,
)
_KEY_REST = re.compile(r"[A-Za-z0-9+/]{1,64}+={0,2}(?![\w.:=({\[-])")


def private_key_spans(text: str) -> list[tuple[int, int]]:
    """Start and end of what stands between the header and the last line of every private key."""
    spans: list[tuple[int, int]] = []
    if "PRIVATE KEY" not in text:
        return spans
    headers = [match.span() for match in _PRIVATE_KEY.finditer(text)]
    ends = [match.start() for match in _PRIVATE_KEY_END.finditer(text)]
    for number, (_, start) in enumerate(headers):
        index = bisect_left(ends, start)
        following = headers[number + 1][0] if number + 1 < len(headers) else len(text)
        if index < len(ends) and ends[index] <= following:
            spans.append((start, ends[index]))
            continue
        body = _KEY_BODY.match(text, start, following)
        end = body.end() if body is not None else start
        rest = _KEY_REST.match(text, end, following) if end > start else None
        if rest is not None and (rest.group().endswith("=") or is_strong(rest.group())):
            end = rest.end()
        spans.append((start, end))
    return spans


_HINT = re.compile(r"pass|pwd|pw|psk|secret|token|key|credential", re.IGNORECASE)
_NAME = re.compile(r"[A-Za-z_][A-Za-z0-9_.\-/]*")
_TYPED = re.compile(r":[ \t]*[A-Za-z_][\w.\[\]|<>]{0,40}[ \t]*=[ \t]*(?=[\"'])")
_SEPARATOR = re.compile(r"(?:(\\?[\"'`])\]?)?([ \t]*)(:=|=>|=(?![=~>])|:(?![:=]|//))([ \t]*)")
_NEXT_ITEM = re.compile(r"\\?[\"'][ \t]*,[ \t]*(?=\\?[\"'])")
_VALUE_ATTRIBUTE = re.compile(r"[\"'][ \t]+value[ \t]*=[ \t]*(?=[\"'])", re.IGNORECASE)
_ELEMENT = re.compile(r">([^<>\n]{1,1000})</")
_BLANKS = re.compile(r"[ \t]+(?![-\s])")
_SETS_A_VARIABLE = re.compile(r"(?:^|[\s;&|\"'])(?:set|setx|setenv|ENV)[ \t]+\Z")
_LINE_START = re.compile(r"\s*(?:(?:export|set|env|ENV|ARG|declare|local|readonly|-|\$env:|\$|[\"'])\s*+)*+\Z")
_COMMENT = re.compile(r"\s*(?:#|//|;|--|<!--|/\*|\*)")

_LITERAL_PREFIX = re.compile(r"[bBrRuUfF@$]{1,2}(?=[\"'])")
_QUOTED = {
    '"': re.compile(r'"((?:[^"\\\n]|\\.)*)"'),
    "'": re.compile(r"'((?:[^'\n]|'')*)'"),
    "`": re.compile(r"`([^`\n]*)`"),
}
_BARE = re.compile(r"[^\s\"'`]+")
MAX_VALUES_IN_A_WORD = 50  # assignments looked at in one piece of text without a blank
_MORE = re.compile(r"[^\S\n]*\S")
_BARE_END = re.compile(r";|&&|\|\||</|>>|,(?=[A-Za-z_][\w.-]*[=:])")
_CLOSING = {"}": "{", ")": "(", "]": "["}


@dataclass(frozen=True)
class _Value:
    """What is assigned: `text[start:end]` without its quotes; `whole` ends where a report may go on."""

    text: str
    start: int
    whole: int
    quoted: bool


def _read_value(text: str, position: int, line_end: int) -> _Value | None:
    """The literal at a position of the text: quoted, or up to the next blank."""
    prefix = _LITERAL_PREFIX.match(text, position)
    if prefix is not None:
        position = prefix.end()
    first = text[position : position + 1]
    if text.startswith(('\\"', "\\'"), position):
        end = text.find(text[position : position + 2], position + 2, line_end)
        end = line_end if end < 0 else end
        return _Value(text[position + 2 : end], position + 2, end, True)
    if first in _QUOTED:
        triple = text[position : position + 3] == first * 3
        if triple:
            end = text.find(first * 3, position + 3)
            end = min(len(text), position + 1000) if end < 0 else end
            return _Value(text[position + 3 : end], position + 3, end, True)
        closed = _QUOTED[first].match(text, position)
        if first == "`" and closed is not None and " " in closed.group(1):
            return None  # a command whose output is the value
        if closed is not None:
            return _Value(closed.group(1), closed.start(1), closed.end(1), True)
        return _Value(text[position + 1 : line_end], position + 1, line_end, True)
    bare = _BARE.match(text, position)
    return _Value(bare.group(), bare.start(), bare.end(), False) if bare is not None else None


def _trimmed(value: str, *, query: bool) -> str:
    """An unquoted value without what follows it directly: `;`, `&&`, a comma, a closing bracket."""
    if query:
        value = value.split("&", 1)[0]
    cut = _BARE_END.search(value)
    if cut is not None:
        value = value[: cut.start()]
    value = value.rstrip(",;:")
    while value[-1:] in _CLOSING and value.count(value[-1]) > value.count(_CLOSING[value[-1]]):
        value = value[:-1].rstrip(",;:")
    return value.removesuffix("\\")


@dataclass
class _Assignment:
    """One name and what is given to it. `sure` is false for a form that is also used for other things."""

    name: str
    value: _Value
    direct: bool
    sure: bool = True


def _assignment_at(text: str, start: int, end: int, line_end: int) -> _Assignment | None:
    """What the name `text[start:end]` is set to, if anything."""
    name = text[start:end]
    before = text[start - 1 : start]
    if before == "{" and text[start - 2 : start - 1] == "$":  # ${NAME:-default}
        if text.startswith((":-", ":=", "-"), end):
            begin = end + (1 if text[end] == "-" else 2)
            close = text.find("}", begin, line_end)
            if close > begin:
                return _Assignment(name, _Value(text[begin:close], begin, close, True), True)
        return None
    typed = _TYPED.match(text, end)
    separator = typed or _SEPARATOR.match(text, end)
    if separator is not None and separator.end() <= line_end:
        if typed is None:
            quote, left, _, right = separator.groups()
            if before == "$" and quote:
                return None  # "$PASSWORD" = "x" compares
            direct = not (left or right) or (quote is not None and separator.group(3) == ":")
        else:
            direct = True
        value = _read_value(text, separator.end(), line_end)
        if value is None or (typed is None and separator.group() == ":" and not value.quoted):
            return None  # `auth-token:1.4.2` is an image, `...:secret:app-x1` a part of an ARN
        return _Assignment(name, value, direct)
    if before == "<":
        element = _ELEMENT.match(text, end)
        if element is not None:
            return _Assignment(name, _Value(element.group(1), element.start(1), element.end(1), True), True)
    attribute = _VALUE_ATTRIBUTE.match(text, end)
    if attribute is not None:
        value = _read_value(text, attribute.end(), line_end)
        return _Assignment(name, value, True) if value is not None else None
    option = before == "-"
    item = _NEXT_ITEM.match(text, end) if option or before in {'"', "'"} else None  # not "iam:ChangePassword"
    if item is not None and item.end() <= line_end:
        value = _read_value(text, item.end(), line_end)
        return _Assignment(name, value, True, sure=False) if value is not None and value.text[:1] != "-" else None
    if option or _SETS_A_VARIABLE.search(text[max(0, start - 32) : start]):
        blanks = _BLANKS.match(text, end)
        if blanks is not None:
            value = _read_value(text, blanks.end(), line_end)
            if value is not None and not re.match(r"[a-z]+=", value.text):
                return _Assignment(name, value, True, sure=value.quoted)
    return None


def _assignments(text: str) -> Iterator[Found]:
    """Names that hold a secret and the literal they are set to, anywhere in the text."""
    if _HINT.search(text) is None:
        return
    line_start, line_end, seen_to = 0, -1, 0
    word_end = in_word = 0
    for token in _NAME.finditer(text):
        name = token.group()
        if len(name) > MAX_NAME_LENGTH or name[-1] in "./-" or _HINT.search(name) is None:
            continue
        if not is_suspicious_name(name):
            continue
        start, end = token.span()
        if start < word_end and in_word >= MAX_VALUES_IN_A_WORD:
            continue  # `a=b=c=...`: every name would be given all the rest
        break_before = text.rfind("\n", seen_to, start)
        line_start = break_before + 1 if break_before >= 0 else line_start
        seen_to = start
        if line_end < start:
            line_end = text.find("\n", start)
            line_end = len(text) if line_end < 0 else line_end
        given = _assignment_at(text, start, end, line_end)
        if given is None:
            continue
        if not given.value.quoted:
            in_word = in_word + 1 if given.value.whole == word_end else 1
            word_end = given.value.whole
        before = text[line_start:start] if start - line_start < 80 else "..." + text[start - 1]
        found = _judge(text, given, before, line_end)
        if found is not None:
            yield found


def _judge(text: str, given: _Assignment, before: str, line_end: int) -> Found | None:
    """The secret an assignment holds, or None when the value is a reference, a slot or a plain word."""
    value = given.value
    literal, end = value.text, value.whole
    if not value.quoted:
        at_start = _LINE_START.match(before) is not None
        more = _MORE.match(text, end, line_end) is not None
        literal = _trimmed(literal, query=before[-1:] in {"?", "&"})
        if is_reference(value.text, quoted=False) or is_reference(literal, quoted=False):
            return None
        whole = value.text.rstrip(",;:")
        if len(literal) < MIN_SECRET_LENGTH and literal != whole and at_start and not more:
            literal = whole  # `DB_PASSWORD=a;b!c7` in a file of settings
        if not given.direct:
            if _NAME_IN_CODE.match(literal) or (more and not is_strong(literal)):
                return None  # `password: must be ...` is a sentence
            if not at_start and literal.isalpha():
                return None  # `def login(user: User, password: SecretText)`
            if at_start and more:  # the value of a settings file goes on to the end of the line
                comment = text.find(" #", end, line_end)
                end = comment if comment >= 0 else line_end
    if is_reference(literal) or (not given.sure and (literal.isalpha() or not is_strong(literal))):
        return None  # two names in a list; "use the --password option"
    if is_aws_secret(given.name, literal):
        return Found("aws_secret", "AWS secret access key", given.name, literal, value.start, end)
    if looks_like_secret(literal) and not repeats_its_name(given.name, literal):
        return Found("generic", "hard-coded secret", given.name, literal, value.start, end)
    return None


def _in_comment(text: str, position: int) -> bool:
    line = text[text.rfind("\n", max(0, position - 1000), position) + 1 : position]
    return _COMMENT.match(line) is not None


def _occurrences(text: str) -> tuple[list[Found], list[Found]]:
    """Every place where a secret stands: credentials that show what they are, and assignments."""
    known = [Found(item.kind, item.label, "", item.value, item.start, item.end) for item in find_known_secrets(text)]
    for match in _URL_CREDENTIALS.finditer(text) if "://" in text else ():
        if looks_like_secret(match.group(1)) and not is_reference(match.group(1)):
            known.append(Found("generic", "password inside a URL", "", match.group(1), match.start(1), match.end(1)))
    return known, list(_assignments(text))


def search(text: str) -> list[Found]:
    """Every secret in the text, in order. The same value for the same name is one secret.

    Only the first 200,000 characters are looked at.
    """
    text = text[:MAX_TEXT_LENGTH]
    found, assigned = _occurrences(text)
    claimed = sorted([(item.start, item.end) for item in found] + private_key_spans(text))
    index = 0
    for item in assigned:
        while index < len(claimed) and claimed[index][1] <= item.start:
            index += 1
        if index == len(claimed) or claimed[index][0] >= item.end:  # else: the credential inside is the secret
            found.append(item)
    unique: dict[tuple[str, str, str], Found] = {}
    for item in sorted(found, key=lambda item: item.start):
        key = (item.kind, item.name.lower(), item.value)
        first = unique.get(key)
        if first is None or (_in_comment(text, first.start) and not _in_comment(text, item.start)):
            unique[key] = item
    return sorted(unique.values(), key=lambda item: item.start)


def mask_text(text: str) -> str:
    """The text with every secret that can be recognised in it masked."""
    if len(text) < MIN_SECRET_LENGTH:
        return text
    known, assigned = _occurrences(text)
    spans = [(item.start, item.end) for item in (*known, *assigned) if item.kind != "private_key"]
    for match in _URL_USER.finditer(text) if "://" in text else ():  # https://TOKEN@host
        if is_strong(match.group(1)) and looks_like_secret(match.group(1)):
            spans.append(match.span(1))
    return hide(text, spans)


def hide(text: str, spans: list[tuple[int, int]]) -> str:
    """The text with these parts masked; parts that overlap are masked as one."""
    pieces: list[str] = []
    position = 0
    spans = sorted(spans)
    while spans:
        start, end = spans.pop(0)
        while spans and spans[0][0] < end:
            end = max(end, spans.pop(0)[1])
        pieces.extend((text[position:start], mask_secret(text[start:end])))
        position = end
    return "".join([*pieces, text[position:]]) if pieces else text
