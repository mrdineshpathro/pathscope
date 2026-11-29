"""Shareable custom term packs (``--terms`` / ``--init-terms``).

Custom path terms already exist through the config file's ``name_terms``. That
works for one person; it does not work for a team, because the terms live
inside a config that also carries unrelated settings (thresholds, languages,
decode depth), and merging two people's configs is a recipe for surprises.

A term pack is the term list **on its own**:

.. code-block:: json

    {
      "pack": "acme-api",
      "version": 1,
      "description": "Path-like names used by Acme's document service",
      "terms": ["attachment", "document", "receipt", "scan"],
      "ignore": ["utm_source", "cache_bust"]
    }

Design rules, inherited from the config file and enforced here:

* **No regular expressions.** Every term is a literal, checked against the same
  character and length limits as ``name_terms``. A pack cannot become a
  mini-language, a ReDoS vector, or an unexplainable scorer.
* **No code, no paths, no includes.** A pack is data. Loading one reads a single
  file you named; it never pulls in another file.
* **Strict.** Unknown keys, wrong types and duplicate terms are errors, not
  warnings — a typo in a shared pack should fail loudly for everybody.

Packs merge with the config in a fixed order: config terms first, then each
``--terms`` pack in command-line order, then ``--init-terms`` output round-trips
cleanly. Duplicates are dropped, first occurrence wins, so ordering is stable.
"""

from __future__ import annotations

import json
import os
from dataclasses import dataclass, field
from typing import Dict, List, Sequence, Tuple

from .config import (
    MAX_TERM_COUNT,
    MAX_TERM_LEN,
    ConfigError,
    _validate_terms,
)

#: Schema version written by ``--init-terms`` and accepted by ``--terms``.
PACK_VERSION = 1
#: Keys allowed at the top level of a pack.
ALLOWED_PACK_KEYS = {"pack", "version", "description", "terms", "ignore"}
#: A pack may not be larger than this, so a shared file cannot blow up scoring.
MAX_PACK_TERMS = MAX_TERM_COUNT
MAX_PACK_BYTES = 256 * 1024


class TermPackError(ValueError):
    """Raised when a term pack is missing, malformed, or out of bounds."""


@dataclass
class TermPack:
    """A validated, literal-only bundle of custom terms."""

    name: str
    terms: List[str] = field(default_factory=list)
    ignore: List[str] = field(default_factory=list)
    description: str = ""
    version: int = PACK_VERSION
    source: str = ""

    def as_dict(self) -> Dict[str, object]:
        return {
            "pack": self.name,
            "version": self.version,
            "description": self.description,
            "terms": list(self.terms),
            "ignore": list(self.ignore),
        }

    def to_json(self) -> str:
        return json.dumps(self.as_dict(), indent=2, sort_keys=False) + "\n"


def _require_text(payload: Dict[str, object], key: str, limit: int = 200) -> str:
    value = payload.get(key, "")
    if value is None:
        return ""
    if not isinstance(value, str):
        raise TermPackError(f"'{key}' must be a string")
    if len(value) > limit:
        raise TermPackError(f"'{key}' is longer than {limit} characters")
    return value


def validate_payload(payload: object, source: str = "") -> TermPack:
    """Validate a parsed pack. Raises :class:`TermPackError` on any problem."""
    if not isinstance(payload, dict):
        raise TermPackError(f"{source or 'term pack'} must be a JSON object")
    unknown = set(payload) - ALLOWED_PACK_KEYS
    if unknown:
        raise TermPackError(
            f"unknown key(s) in {source or 'term pack'}: "
            + ", ".join(sorted(unknown))
            + f"; allowed: {', '.join(sorted(ALLOWED_PACK_KEYS))}"
        )
    version = payload.get("version", PACK_VERSION)
    if not isinstance(version, int) or isinstance(version, bool):
        raise TermPackError("'version' must be an integer")
    if version != PACK_VERSION:
        raise TermPackError(
            f"unsupported term pack version {version} (this build reads {PACK_VERSION})"
        )

    raw_terms = payload.get("terms", [])
    if raw_terms is None:
        raw_terms = []
    if not isinstance(raw_terms, list):
        raise TermPackError("'terms' must be an array of strings")
    if len(raw_terms) > MAX_PACK_TERMS:
        raise TermPackError(
            f"'terms' has {len(raw_terms)} entries; the limit is {MAX_PACK_TERMS}"
        )
    try:
        terms = _validate_terms(raw_terms, "terms")
    except ConfigError as exc:
        raise TermPackError(str(exc)) from exc

    duplicates = {
        term for term in terms if terms.count(term) > 1
    } if len(terms) != len(set(terms)) else set()
    if duplicates:
        raise TermPackError(
            "duplicate term(s): " + ", ".join(sorted(duplicates))
        )

    raw_ignore = payload.get("ignore", [])
    if raw_ignore is None:
        raw_ignore = []
    if not isinstance(raw_ignore, list):
        raise TermPackError("'ignore' must be an array of strings")
    if len(raw_ignore) > MAX_PACK_TERMS:
        raise TermPackError(f"'ignore' has {len(raw_ignore)} entries; the limit is {MAX_PACK_TERMS}")
    ignore: List[str] = []
    for entry in raw_ignore:
        if not isinstance(entry, str):
            raise TermPackError("'ignore' entries must be strings")
        text = entry.strip()
        if not text:
            continue
        if len(text) > MAX_TERM_LEN:
            raise TermPackError(f"ignore name '{text[:20]}...' is too long")
        ignore.append(text)
    if len(set(ignore)) != len(ignore):
        raise TermPackError("duplicate entries in 'ignore'")

    return TermPack(
        name=_require_text(payload, "pack", 64) or "unnamed",
        terms=terms,
        ignore=ignore,
        description=_require_text(payload, "description", 500),
        version=version,
        source=source,
    )


def load_pack(path: str) -> TermPack:
    """Read and validate one pack file."""
    if not os.path.exists(path):
        raise TermPackError(f"cannot read term pack '{path}': no such file")
    if os.path.isdir(path):
        raise TermPackError(f"'{path}' is a directory; pass a .json file")
    try:
        size = os.path.getsize(path)
    except OSError as exc:  # pragma: no cover - filesystem edge
        raise TermPackError(f"cannot stat '{path}': {exc.strerror or exc}") from exc
    if size > MAX_PACK_BYTES:
        raise TermPackError(
            f"term pack '{path}' is {size} bytes; the limit is {MAX_PACK_BYTES}"
        )
    try:
        with open(path, "r", encoding="utf-8-sig") as handle:
            payload = json.load(handle)
    except OSError as exc:
        raise TermPackError(f"cannot read '{path}': {exc.strerror or exc}") from exc
    except json.JSONDecodeError as exc:
        raise TermPackError(
            f"'{path}' is not valid JSON: line {exc.lineno}: {exc.msg}"
        ) from exc
    return validate_payload(payload, source=path)


def load_packs(paths: Sequence[str]) -> List[TermPack]:
    """Load several packs in command-line order."""
    return [load_pack(path) for path in paths]


def merge_terms(base: Sequence[str], packs: Sequence[TermPack]) -> Tuple[List[str], List[str]]:
    """Merge config terms and pack terms. Returns ``(terms, ignore)``.

    Order is config first, then packs as given on the command line; duplicates
    keep their first position so the scoring trace stays stable between runs.
    """
    terms: List[str] = []
    ignore: List[str] = []
    for term in list(base):
        if term not in terms:
            terms.append(term)
    for pack in packs:
        for term in pack.terms:
            if term not in terms:
                terms.append(term)
        for name in pack.ignore:
            if name not in ignore:
                ignore.append(name)
    if len(terms) > MAX_TERM_COUNT:
        raise TermPackError(
            f"merging produced {len(terms)} terms; the limit is {MAX_TERM_COUNT}"
        )
    return terms, ignore


def starter_pack(name: str = "my-project") -> TermPack:
    """The pack ``--init-terms`` writes: valid, small, and self-documenting."""
    return TermPack(
        name=name,
        terms=["attachment", "document", "receipt"],
        ignore=["utm_source", "utm_medium", "cache_bust"],
        description=(
            "Literal path-like parameter names for this project. "
            "No regular expressions: add words, not patterns."
        ),
    )


def describe(pack: TermPack) -> str:
    """One-line summary used by ``--list-terms``."""
    return (
        f"{pack.name:<24} {len(pack.terms):>3} term(s) "
        f"{len(pack.ignore):>3} ignore(s)  {pack.description[:60]}"
    )


__all__ = [
    "ALLOWED_PACK_KEYS",
    "MAX_PACK_BYTES",
    "MAX_PACK_TERMS",
    "PACK_VERSION",
    "TermPack",
    "TermPackError",
    "describe",
    "load_pack",
    "load_packs",
    "merge_terms",
    "starter_pack",
    "validate_payload",
]
