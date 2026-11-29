"""Safe report filtering (``--where EXPR``).

A report is a list of rows and people want slices of it: "high confidence, score
above 60, on the api host, whose rule is a name rule". Rather than adding a
dozen narrow flags, this accepts a small expression:

    --where "score > 60 and confidence = high"
    --where "host ~= *.api.test and not status = known"
    --where "rule starts_with name- or parameter in file,template"

Grammar, in full::

    expr      := term (('and' | 'or') term)*
    term      := ['not'] comparison
    comparison := field op value | field op value (',' value)*   (in only)
    op        := '=' | '!=' | '>' | '>=' | '<' | '<=' | '~=' | 'in'
               | 'starts_with' | 'ends_with' | 'contains'
    value     := bare-word | "quoted string" | 'quoted string'

``and`` binds tighter than ``or``. There are no parentheses, no functions and
no evaluation: the expression is tokenised and parsed into a small tree, and a
fixed set of field accessors is applied to it. ``eval`` is never used, so a
crafted expression cannot execute anything -- it can only filter rows.

Fields: ``host``, ``resource``, ``parameter``, ``location``, ``rule``,
``confidence``, ``status``, ``method``, ``source``, ``score``, ``occurrences``,
``fingerprint``.

Errors name the position, because a filter that silently matches nothing is how
people conclude the tool is broken.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Dict, List, Optional, Sequence, Tuple

from .detector import Finding


class QueryError(ValueError):
    """Raised when an expression cannot be parsed."""


#: Field names a filter may reference, mapped to how the value is read.
FIELDS: Dict[str, str] = {
    "host": "text",
    "resource": "text",
    "parameter": "text",
    "location": "text",
    "rule": "text",
    "confidence": "text",
    "status": "text",
    "method": "text",
    "source": "text",
    "fingerprint": "text",
    "score": "number",
    "occurrences": "number",
}

TEXT_OPS = ("=", "!=", "~=", "starts_with", "ends_with", "contains", "in", "not_in")
NUMBER_OPS = ("=", "!=", ">", ">=", "<", "<=")

_TOKEN = re.compile(
    r"""
    (?P<space>\s+)
  | (?P<op>>=|<=|!=|~=|=|>|<)
  | (?P<quote>"[^"]*"|'[^']*')
  | (?P<word>[A-Za-z0-9_.*:/?=&%+-]+)
  | (?P<comma>,)
    """,
    re.VERBOSE,
)

_KEYWORDS = ("and", "or", "not", "in", "not_in", "starts_with", "ends_with", "contains")


@dataclass(frozen=True)
class Token:
    kind: str
    text: str
    position: int


@dataclass(frozen=True)
class Comparison:
    field: str
    op: str
    values: Tuple[str, ...]
    position: int

    def describe(self) -> str:
        return f"{self.field} {self.op} {' '.join(self.values)}"


@dataclass(frozen=True)
class Not:
    child: "Node"


@dataclass(frozen=True)
class And:
    children: Tuple["Node", ...]


@dataclass(frozen=True)
class Or:
    children: Tuple["Node", ...]


Node = object  # Comparison | Not | And | Or


def tokenize(text: str) -> List[Token]:
    """Split an expression into tokens, rejecting anything unrecognised."""
    tokens: List[Token] = []
    index = 0
    while index < len(text):
        match = _TOKEN.match(text, index)
        if not match:
            raise QueryError(
                f"unexpected character {text[index]!r} at position {index + 1}"
            )
        kind = match.lastgroup or ""
        value = match.group()
        index = match.end()
        if kind == "space":
            continue
        if kind == "quote":
            tokens.append(Token("value", value[1:-1], match.start() + 1))
            continue
        if kind == "comma":
            tokens.append(Token("comma", ",", match.start() + 1))
            continue
        if kind == "op":
            tokens.append(Token("op", value, match.start() + 1))
            continue
        lowered = value.lower()
        if lowered in ("and", "or", "not"):
            tokens.append(Token(lowered, lowered, match.start() + 1))
        elif lowered in ("in", "not_in", "starts_with", "ends_with", "contains"):
            tokens.append(Token("op", lowered, match.start() + 1))
        else:
            tokens.append(Token("value", value, match.start() + 1))
    return tokens


class _Parser:
    def __init__(self, tokens: Sequence[Token], text: str) -> None:
        self.tokens = list(tokens)
        self.index = 0
        self.text = text

    def peek(self) -> Optional[Token]:
        return self.tokens[self.index] if self.index < len(self.tokens) else None

    def next(self) -> Token:
        token = self.peek()
        if token is None:
            raise QueryError(
                f"expression ended early; expected more after position "
                f"{len(self.text)}"
            )
        self.index += 1
        return token

    def parse(self) -> Node:
        node = self.parse_or()
        leftover = self.peek()
        if leftover is not None:
            raise QueryError(
                f"unexpected '{leftover.text}' at position {leftover.position}"
            )
        return node

    def parse_or(self) -> Node:
        children = [self.parse_and()]
        while True:
            token = self.peek()
            if token is None or token.kind != "or":
                break
            self.next()
            children.append(self.parse_and())
        return children[0] if len(children) == 1 else Or(tuple(children))

    def parse_and(self) -> Node:
        children = [self.parse_term()]
        while True:
            token = self.peek()
            if token is None or token.kind != "and":
                break
            self.next()
            children.append(self.parse_term())
        return children[0] if len(children) == 1 else And(tuple(children))

    def parse_term(self) -> Node:
        token = self.peek()
        if token is not None and token.kind == "not":
            self.next()
            return Not(self.parse_term())
        return self.parse_comparison()

    def parse_comparison(self) -> Node:
        field_token = self.next()
        if field_token.kind != "value":
            raise QueryError(
                f"expected a field name at position {field_token.position}, "
                f"found '{field_token.text}'"
            )
        field = field_token.text.lower()
        if field not in FIELDS:
            raise QueryError(
                f"unknown field '{field_token.text}' at position "
                f"{field_token.position} (known: {', '.join(sorted(FIELDS))})"
            )
        op_token = self.next()
        if op_token.kind != "op":
            raise QueryError(
                f"expected an operator after '{field}' at position "
                f"{op_token.position}, found '{op_token.text}'"
            )
        op = op_token.text
        allowed = NUMBER_OPS if FIELDS[field] == "number" else TEXT_OPS
        if op not in allowed:
            raise QueryError(
                f"operator '{op}' cannot be used with '{field}' at position "
                f"{op_token.position} (allowed: {', '.join(allowed)})"
            )
        values: List[str] = []
        while True:
            value_token = self.next()
            if value_token.kind != "value":
                raise QueryError(
                    f"expected a value at position {value_token.position}, "
                    f"found '{value_token.text}'"
                )
            values.append(value_token.text)
            following = self.peek()
            if following is None or following.kind != "comma":
                break
            self.next()
            if op not in ("in", "not_in"):
                raise QueryError(
                    f"comma lists are only valid with 'in' and 'not_in' "
                    f"(position {following.position})"
                )
        if FIELDS[field] == "number":
            for value in values:
                try:
                    float(value)
                except ValueError:
                    raise QueryError(
                        f"'{field}' is numeric but '{value}' is not a number"
                    ) from None
        return Comparison(field=field, op=op, values=tuple(values), position=field_token.position)


def parse(text: str) -> Node:
    """Parse an expression into a filter tree."""
    if not text or not text.strip():
        raise QueryError("--where needs an expression, e.g. 'score > 60'")
    return _Parser(tokenize(text), text).parse()


def _text(finding: Finding, field: str) -> str:
    if field == "source":
        return finding.source_label or ""
    if field == "method":
        return finding.method or ""
    return str(getattr(finding, field, "") or "")


def _number(finding: Finding, field: str) -> float:
    return float(getattr(finding, field, 0) or 0)


def _wildcard(value: str, pattern: str) -> bool:
    """``~=``: glob match, case-insensitive, ``*`` and ``?`` only."""
    import fnmatch

    return fnmatch.fnmatch(value.lower(), pattern.lower())


def evaluate(node: Node, finding: Finding) -> bool:
    """Apply a parsed filter to one finding."""
    if isinstance(node, Comparison):
        if FIELDS[node.field] == "number":
            actual = _number(finding, node.field)
            wanted = float(node.values[0])
            return {
                "=": actual == wanted,
                "!=": actual != wanted,
                ">": actual > wanted,
                ">=": actual >= wanted,
                "<": actual < wanted,
                "<=": actual <= wanted,
            }[node.op]
        actual = _text(finding, node.field)
        lowered = actual.lower()
        wanted = [value.lower() for value in node.values]
        if node.op == "=":
            return lowered == wanted[0]
        if node.op == "!=":
            return lowered != wanted[0]
        if node.op == "~=":
            return _wildcard(actual, node.values[0])
        if node.op == "starts_with":
            return lowered.startswith(wanted[0])
        if node.op == "ends_with":
            return lowered.endswith(wanted[0])
        if node.op == "contains":
            return wanted[0] in lowered
        if node.op == "in":
            return lowered in wanted
        if node.op == "not_in":
            return lowered not in wanted
        raise QueryError(f"unsupported operator '{node.op}'")  # pragma: no cover
    if isinstance(node, Not):
        return not evaluate(node.child, finding)
    if isinstance(node, And):
        return all(evaluate(child, finding) for child in node.children)
    if isinstance(node, Or):
        return any(evaluate(child, finding) for child in node.children)
    raise QueryError("invalid filter tree")  # pragma: no cover


def filter_findings(findings: Sequence[Finding], node: Node) -> List[Finding]:
    """Return the findings that satisfy ``node``."""
    return [finding for finding in findings if evaluate(node, finding)]


def describe(node: Node) -> str:
    """Human-readable rendering, used in the report header."""
    if isinstance(node, Comparison):
        return node.describe()
    if isinstance(node, Not):
        return f"not ({describe(node.child)})"
    if isinstance(node, And):
        return " and ".join(
            f"({describe(child)})" if not isinstance(child, Comparison) else describe(child)
            for child in node.children
        )
    if isinstance(node, Or):
        return " or ".join(
            f"({describe(child)})" if not isinstance(child, Comparison) else describe(child)
            for child in node.children
        )
    return "?"  # pragma: no cover


def describe_schema() -> Tuple[str, ...]:
    """Lines for ``--help``."""
    return (
        '  --where "score > 60 and confidence = high"',
        "  operators: = != > >= < <= ~= (glob) in starts_with ends_with contains",
        "  combine with and/or/not; numbers and text are never eval'd.",
    )


__all__ = [
    "And",
    "Comparison",
    "FIELDS",
    "Node",
    "Not",
    "Or",
    "QueryError",
    "Token",
    "describe",
    "describe_schema",
    "evaluate",
    "filter_findings",
    "parse",
    "tokenize",
]
