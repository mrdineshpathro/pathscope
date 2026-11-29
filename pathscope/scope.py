"""Authorization scope file (``--scope-file``).

A scan is only meaningful inside the boundary somebody was allowed to name.
This module reads a small JSON file that declares that boundary, and applies it
**before analysis**, so out-of-scope requests are never turned into findings in
the first place:

    {
      "scope": "acme-api assessment",
      "in_scope": ["api.acme.test", "*.acme.test", "acme.test/app/*"],
      "out_of_scope": ["legacy.acme.test", "*.vendor.test"]
    }

Rules, in plain language:

* a pattern with a ``/`` matches against ``host/path``;
* a pattern without one matches only the host;
* ``*`` matches one label or one path segment, ``**`` matches any number;
* ``out_of_scope`` always wins over ``in_scope`` -- doubt resolves to exclusion;
* an empty ``in_scope`` list means "everything not explicitly excluded";
* a file that declares neither list is rejected rather than treated as
  "everything is in scope", because that is the one failure mode that could
  turn a typo into unauthorised work.

The scope file is *not* a security control against a hostile input; it is an
intent control that keeps an honest run honest. It also never authorises
anything: holding a scope file is not permission to test.
"""

from __future__ import annotations

import json
import re
from dataclasses import dataclass, field
from typing import Dict, List, Sequence, Tuple

from .sources import Request

SCOPE_KEYS = ("scope", "description", "in_scope", "out_of_scope", "version")
SCOPE_VERSION = 1

#: Upper bound so a silly file cannot make matching quadratic in practice.
MAX_PATTERNS = 500


class ScopeError(ValueError):
    """Raised when a scope file cannot be read or is not usable."""


def _compile(pattern: str) -> "re.Pattern":
    """Translate a scope glob into an anchored regular expression.

    ``*``  one host label or one path segment (never a ``.`` or ``/``)
    ``**`` anything, including separators

    A single ``*`` must not cross a dot in a host pattern, or ``*.a.test``
    would silently cover ``deep.api.a.test`` -- a much wider boundary than the
    one somebody wrote down.
    """
    single = "[^/]*" if "/" in pattern else "[^/.]*"
    parts: List[str] = []
    index = 0
    while index < len(pattern):
        char = pattern[index]
        if char == "*":
            if index + 1 < len(pattern) and pattern[index + 1] == "*":
                parts.append(".*")
                index += 2
                continue
            parts.append(single)
            index += 1
            continue
        parts.append(re.escape(char))
        index += 1
    return re.compile("^" + "".join(parts) + "$", re.IGNORECASE)


@dataclass(frozen=True)
class Pattern:
    """One in-scope or out-of-scope entry."""

    text: str
    matches_path: bool
    regex: "re.Pattern" = field(repr=False, compare=False)

    def matches(self, host: str, path: str) -> bool:
        subject = f"{host}{path}" if self.matches_path else host
        return bool(self.regex.match(subject))


def _make_pattern(text: str) -> Pattern:
    cleaned = (text or "").strip()
    if not cleaned:
        raise ScopeError("scope patterns must not be empty")
    if cleaned.startswith(("http://", "https://")):
        raise ScopeError(
            f"scope pattern '{cleaned}' must be a host or host/path, not a URL"
        )
    cleaned = cleaned.rstrip("/")
    return Pattern(
        text=cleaned,
        matches_path="/" in cleaned,
        regex=_compile(cleaned),
    )


@dataclass
class Scope:
    """A parsed scope file."""

    name: str = ""
    in_scope: List[Pattern] = field(default_factory=list)
    out_of_scope: List[Pattern] = field(default_factory=list)
    source: str = ""

    def decision(self, host: str, path: str = "/") -> Tuple[bool, str]:
        """``(allowed, reason)`` for one host/path pair."""
        for pattern in self.out_of_scope:
            if pattern.matches(host, path):
                return False, f"matches out-of-scope pattern '{pattern.text}'"
        if not self.in_scope:
            return True, "nothing excluded and no in-scope list given"
        for pattern in self.in_scope:
            if pattern.matches(host, path):
                return True, f"matches in-scope pattern '{pattern.text}'"
        return False, "no in-scope pattern matched"

    def allows(self, host: str, path: str = "/") -> bool:
        return self.decision(host, path)[0]


def load_scope(path: str) -> Scope:
    """Read and validate a scope file. Raises :class:`ScopeError`."""
    try:
        with open(path, "r", encoding="utf-8-sig") as handle:
            raw = handle.read()
    except OSError as exc:
        raise ScopeError(f"cannot read scope file '{path}': {exc.strerror or exc}") from exc
    try:
        payload = json.loads(raw)
    except json.JSONDecodeError as exc:
        raise ScopeError(
            f"scope file '{path}' is not valid JSON: line {exc.lineno}: {exc.msg}"
        ) from exc
    return from_payload(payload, source=path)


def from_payload(payload: object, source: str = "") -> Scope:
    """Validate a decoded scope payload."""
    if not isinstance(payload, dict):
        raise ScopeError("a scope file must be a JSON object")
    unknown = [key for key in payload if key not in SCOPE_KEYS]
    if unknown:
        raise ScopeError(
            "unknown key(s) in scope file: "
            + ", ".join(sorted(unknown))
            + f" (accepted: {', '.join(SCOPE_KEYS)})"
        )
    version = payload.get("version", SCOPE_VERSION)
    if version != SCOPE_VERSION:
        raise ScopeError(f"unsupported scope version {version!r} (expected {SCOPE_VERSION})")

    def patterns(key: str) -> List[Pattern]:
        value = payload.get(key, [])
        if value is None:
            value = []
        if isinstance(value, str):
            raise ScopeError(f"'{key}' must be a list of patterns, not a string")
        if not isinstance(value, list):
            raise ScopeError(f"'{key}' must be a list of patterns")
        if len(value) > MAX_PATTERNS:
            raise ScopeError(f"'{key}' has {len(value)} patterns (limit {MAX_PATTERNS})")
        result: List[Pattern] = []
        for entry in value:
            if not isinstance(entry, str):
                raise ScopeError(f"'{key}' entries must be strings")
            result.append(_make_pattern(entry))
        return result

    scope = Scope(
        name=str(payload.get("scope") or payload.get("description") or ""),
        in_scope=patterns("in_scope"),
        out_of_scope=patterns("out_of_scope"),
        source=source,
    )
    if not scope.in_scope and not scope.out_of_scope:
        raise ScopeError(
            f"scope file '{source or '<inline>'}' declares no in_scope or "
            "out_of_scope patterns; an empty scope would silently mean "
            "'everything', which is not a decision this tool will make for you"
        )
    return scope


def apply_scope(requests: Sequence[Request], scope: Scope) -> Tuple[List[Request], Dict[str, int]]:
    """Split requests into kept and dropped, counting reasons."""
    kept: List[Request] = []
    dropped = 0
    reasons: Dict[str, int] = {}
    for request in requests:
        allowed, reason = scope.decision(request.url.host, request.url.path or "/")
        if allowed:
            kept.append(request)
            continue
        dropped += 1
        reasons[reason] = reasons.get(reason, 0) + 1
    summary = {"kept": len(kept), "dropped": dropped, "total": len(requests)}
    return kept, {**summary, **{f"reason:{k}": v for k, v in reasons.items()}}


def describe_drop(summary: Dict[str, int], scope: Scope) -> str:
    """One-line, never-silent description of what the scope removed."""
    name = f" '{scope.name}'" if scope.name else ""
    return (
        f"scope{name}: kept {summary.get('kept', 0)} of {summary.get('total', 0)} "
        f"request(s); dropped {summary.get('dropped', 0)} out of scope"
    )


def starter_scope() -> str:
    """Contents written by ``--init-scope``."""
    return (
        "{\n"
        '  "scope": "replace with the assessment name",\n'
        '  "version": 1,\n'
        '  "in_scope": ["app.example.test"],\n'
        '  "out_of_scope": ["*.vendor.test", "status.example.test"]\n'
        "}\n"
    )


def describe_schema() -> Tuple[str, ...]:
    """Lines for ``--help``/README."""
    return (
        '  {"scope": "name", "in_scope": ["host", "*.host", "host/path/*"],',
        '   "out_of_scope": ["legacy.host"], "version": 1}',
        "  out_of_scope wins; * is one label or segment; ** is any number.",
        "  a scope file records intent, it does not grant authorisation.",
    )


__all__ = [
    "MAX_PATTERNS",
    "Pattern",
    "SCOPE_KEYS",
    "SCOPE_VERSION",
    "Scope",
    "ScopeError",
    "apply_scope",
    "describe_drop",
    "describe_schema",
    "from_payload",
    "load_scope",
    "starter_scope",
]
