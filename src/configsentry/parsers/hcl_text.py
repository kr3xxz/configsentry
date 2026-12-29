"""Another spelling of the same HCL, for what python-hcl2 cannot read.

The library refuses some valid files: a comment in front of a value, `!!x`, strip markers, a line
break after an opening `${`, letters outside ASCII in a name. And it needs very long for a heredoc
with thousands of blank lines. Such files are few, so a file is read as it is first, and this module
is for the second try. Lines keep their numbers, columns do not.
"""

from __future__ import annotations

import re

from lark import Token, Tree

__all__ = ["heredoc_end", "needs_rewriting", "restore", "rewrite"]

# In code: what is not simply copied. Names may hold any letter; the library knows ASCII only.
_CODE = re.compile(
    r"""
    (?P<comment>\#[^\n]*|//[^\n]*|/\*.*?(?:\*/|\Z))
  | (?P<heredoc><<-?(?P<marker>[^\W\d][\w.-]*)[ \t]*\r?\n)
  | (?P<quote>")
  | (?P<strip>~\})
  | (?P<open>[(\[{])
  | (?P<close>[)\]}])
  | (?P<bangs>!(?:[ \t]*!)+(?!=))
  | (?P<blank>\n[ \t\r\n]*-?)
  | (?P<name>[^\W\d][\w-]*)
    """,
    re.VERBOSE | re.DOTALL,
)
_IN_TEXT = re.compile(r'\\.|\$\$\{|%%\{|\$\{~?|%\{|"|\n', re.DOTALL)
_ESCAPES = {"$${": "\\u0024{", "%%{": "\\u0025{"}
_LONG_BLANK = re.compile(r"(?:[ \t\r]*\n){1000}|[ \t]{20000}")
_MARKER = "CSHEREDOC"
_NAME = "csname"
_CLOSES = {"(": ")", "[": "]", "{": "}"}


def needs_rewriting(text: str) -> bool:
    """True for a text on which the library's pattern for heredocs would run for minutes."""
    return "<<" in text and _LONG_BLANK.search(text) is not None


def heredoc_end(text: str, body: int, marker: str) -> tuple[int, int] | None:
    """Where the line that closes a heredoc starts and where its marker ends; `body` is a start of a line."""
    at = text.find(marker, body)
    while at != -1:
        start = text.rfind("\n", 0, at) + 1
        stop = text.find("\n", at)
        stop = len(text) if stop == -1 else stop
        if text[start:stop].strip() == marker:
            return start, at + len(marker)
        at = text.find(marker, stop)
    return None


def _blanked(comment: str) -> str:
    return "".join("\n" if char == "\n" else " " for char in comment)


class _Writer:
    def __init__(self, text: str) -> None:
        self.text = text
        self.out: list[str] = []
        self.names: dict[str, str] = {}
        # What is open: "(", "[", "{" of the code, "$" for `${`, "%" for `%{`, '"' for a text.
        self.stack: list[str] = []

    def _name(self, name: str) -> str:
        if name.isascii():
            return name
        written = f"{_NAME}{len(self.names)}x"
        self.names[written] = name
        return written

    def _last(self) -> str:
        """The last character of the code so far that is not blank."""
        for piece in reversed(self.out):
            shown = piece.rstrip()
            if shown:
                return shown[-1]
        return ""

    def _heredoc(self, start: int, body: int, marker: str) -> int:
        """Write a heredoc with a one-letter line for each of its lines; the text is put back later."""
        end = heredoc_end(self.text, body, marker)
        if end is None:  # an error in Terraform too; looking for the end of each one would take minutes
            self.out.append(self.text[start:])
            return len(self.text)
        written = f"<<{_MARKER}{len(self.names)}"
        original = self.text[start : end[1]] + "\n"
        self.names[written] = original
        self.out.append(f"{written}\n" + ".\n" * self.text.count("\n", body, end[0]) + written[2:])
        return end[1]

    def _code(self, position: int) -> int:
        match = _CODE.search(self.text, position)
        if match is None:
            self.out.append(self.text[position:])
            return len(self.text)
        self.out.append(self.text[position : match.start()])
        kind, found = match.lastgroup, match.group()
        if match["heredoc"] is not None:
            return self._heredoc(match.start(), match.end(), match["marker"])
        if kind == "comment":
            found = _blanked(found)
        elif kind == "quote":
            self.stack.append('"')
        elif kind == "open":
            self.stack.append(found)
        elif kind in ("close", "strip"):
            return self._closed(match)
        elif kind == "bangs":  # an even number of them only turns the value into a truth value
            found = "!" if found.count("!") % 2 else ""
        elif kind == "blank" and found.endswith("-"):
            if self.stack and self.stack[-1] in "([$" and self._last() not in "([{,=+-*/%<>&|!?:$" and self._last():
                found = "-" + found[:-1]  # a line cannot start with a minus: the one before ends with it
        elif kind == "name":
            found = self._name(found)
        self.out.append(found)
        return match.end()

    def _closed(self, match: re.Match[str]) -> int:
        opened = self.stack.pop() if self.stack else ""
        if opened == "$":
            self.out.append(")}")
            if match["strip"] is None:
                return match.end()
            blanks = re.compile(r"[ \t]*").match(self.text, match.end())
            return blanks.end() if blanks else match.end()
        self.out.append(match.group())
        return match.end()

    def _in_text(self, position: int) -> int:
        match = _IN_TEXT.search(self.text, position)
        if match is None:
            self.out.append(self.text[position:])
            return len(self.text)
        self.out.append(self.text[position : match.start()])
        found = match.group()
        if found == '"':
            self.stack.pop()
        elif found in _ESCAPES:
            found = _ESCAPES[found]
        elif found.startswith("${"):
            if found.endswith("~"):
                self.out[-1] = self.out[-1].rstrip(" \t")
            self.stack.append("$")
            found = "${("
        elif found == "%{":
            self.stack.append("%")
        self.out.append(found)
        return match.end()

    def write(self) -> str:
        position = 0
        while position < len(self.text):
            in_text = bool(self.stack) and self.stack[-1] == '"'
            position = self._in_text(position) if in_text else self._code(position)
        return "".join(self.out)


def rewrite(text: str) -> tuple[str, dict[str, str]]:
    """The text in a spelling the library reads, and what `restore` has to put back."""
    writer = _Writer(text)
    return writer.write(), writer.names


def restore(tree: Tree[Token], names: dict[str, str]) -> None:
    """Put the original names and heredocs back into the parse tree."""
    if not names:
        return
    for node in tree.iter_subtrees():
        for index, child in enumerate(node.children):
            if isinstance(child, Token):
                key = str(child).split("\n", 1)[0]
                if key in names:
                    node.children[index] = child.update(value=names[key])
