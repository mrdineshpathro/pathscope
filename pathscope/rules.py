"""The PathScope rule registry.

Every scoring rule lives here with its default weight, the layer it belongs to
(``name`` or ``value``) and a one-line description. The registry is the single
source of truth used by ``--list-rules``, ``--rules overrides.json``,
``--disable-rule``, ``--explain`` and the README.

Rules are heuristic ranking signals only. None of them is a vulnerability test.
"""

from __future__ import annotations

import json
from dataclasses import dataclass, replace
from typing import Dict, FrozenSet, List, Optional, Sequence, Tuple

#: ``--list-rules`` group order.
LAYER_NAME = "name"
LAYER_VALUE = "value"

# ---------------------------------------------------------------------------
# Default weights
# ---------------------------------------------------------------------------
#: Weight for an exact, strong name term.
STRONG_NAME_WEIGHT = 35
#: Extra weight when a strong term is part of a multiword name (``download_file``).
MULTIWORD_BONUS = 5
#: Discount for ``name-prefix`` and ``name-suffix`` matches.
PREFIX_DISCOUNT = 7
SUFFIX_DISCOUNT = 12
#: Bonus when a generic name (``image``, ``target`` ...) has a path-like value.
GENERIC_BONUS = 10


@dataclass(frozen=True)
class RuleSpec:
    """One rule in the registry."""

    rule: str
    layer: str
    weight: int
    description: str


#: Registry order is the order ``--list-rules`` and ``--explain`` use inside a
#: layer; it is stable so output is deterministic.
DEFAULT_RULES: Tuple[RuleSpec, ...] = (
    # --- name layer -------------------------------------------------------
    RuleSpec(
        "name-custom",
        LAYER_NAME,
        30,
        "exact user-configured term from the configuration file",
    ),
    RuleSpec(
        "name-exact",
        LAYER_NAME,
        STRONG_NAME_WEIGHT,
        "parameter name contains a built-in path-related term (+multiword bonus)",
    ),
    RuleSpec(
        "name-compound",
        LAYER_NAME,
        STRONG_NAME_WEIGHT,
        "the whole name is a known path compound",
    ),
    RuleSpec(
        "name-prefix",
        LAYER_NAME,
        STRONG_NAME_WEIGHT - PREFIX_DISCOUNT,
        "name starts with a path-related term (filedata)",
    ),
    RuleSpec(
        "name-suffix",
        LAYER_NAME,
        STRONG_NAME_WEIGHT - SUFFIX_DISCOUNT,
        "name ends with a path-related term (userfile)",
    ),
    RuleSpec(
        "name-generic",
        LAYER_NAME,
        0,
        "generic name (image/target/ref); only counts with a path-like value",
    ),
    RuleSpec(
        "name-weak",
        LAYER_NAME,
        5,
        "multiword name without a path term (never enough on its own)",
    ),
    RuleSpec(
        "name-folded",
        LAYER_NAME,
        20,
        "name matches a path term only after diacritic/compatibility folding",
    ),
    RuleSpec(
        "name-leet",
        LAYER_NAME,
        12,
        "name matches a path term only after leet expansion (f1le -> file)",
    ),
    RuleSpec(
        "name-i18n",
        LAYER_NAME,
        25,
        "name contains a path term from another language",
    ),
    RuleSpec(
        "name-i18n-fold",
        LAYER_NAME,
        21,
        "non-English term matched only after diacritic folding",
    ),
    # --- value layer ------------------------------------------------------
    RuleSpec(
        "value-traversal",
        LAYER_VALUE,
        30,
        "'..' used as a path segment",
    ),
    RuleSpec(
        "value-encoded-traversal",
        LAYER_VALUE,
        15,
        "'..' segment appears only after percent-decoding",
    ),
    RuleSpec(
        "value-encoded-slash",
        LAYER_VALUE,
        12,
        "encoded slash/backslash (%2f / %5c)",
    ),
    RuleSpec(
        "value-double-encoded",
        LAYER_VALUE,
        10,
        "two or more decoding passes were required",
    ),
    RuleSpec(
        "value-windows-drive",
        LAYER_VALUE,
        15,
        "looks like a Windows drive path (C:\\...)",
    ),
    RuleSpec(
        "value-unc",
        LAYER_VALUE,
        15,
        "looks like a UNC path (\\\\server\\share)",
    ),
    RuleSpec(
        "value-absolute",
        LAYER_VALUE,
        12,
        "starts with a path separator (absolute-looking)",
    ),
    RuleSpec(
        "value-multi-segment",
        LAYER_VALUE,
        6,
        "two or more path separators",
    ),
    RuleSpec(
        "value-extension",
        LAYER_VALUE,
        8,
        "ends with a known file-like extension",
    ),
    RuleSpec(
        "value-path-list",
        LAYER_VALUE,
        5,
        "semicolon/comma separated list of paths",
    ),
    RuleSpec(
        "value-pairs-with-generic-name",
        LAYER_VALUE,
        GENERIC_BONUS,
        "generic parameter name paired with a path-like value",
    ),
    RuleSpec(
        "value-full-url",
        LAYER_VALUE,
        -10,
        "a full URL rather than a local path",
    ),
    # --- value-shape demotion --------------------------------------------
    RuleSpec(
        "value-demote-uuid",
        LAYER_VALUE,
        -20,
        "value is a UUID",
    ),
    RuleSpec(
        "value-demote-hash",
        LAYER_VALUE,
        -18,
        "value is a hex digest or long hex string",
    ),
    RuleSpec(
        "value-demote-jwt",
        LAYER_VALUE,
        -20,
        "value is a JWT (three base64url segments)",
    ),
    RuleSpec(
        "value-demote-base64",
        LAYER_VALUE,
        -12,
        "value is a base64 blob",
    ),
    RuleSpec(
        "value-demote-email",
        LAYER_VALUE,
        -8,
        "value is an e-mail address",
    ),
    RuleSpec(
        "value-demote-ip",
        LAYER_VALUE,
        -10,
        "value is an IP address",
    ),
    RuleSpec(
        "value-demote-scalar",
        LAYER_VALUE,
        -10,
        "value is a bool, number or short enum-like token",
    ),
)

RULE_INDEX: Dict[str, RuleSpec] = {spec.rule: spec for spec in DEFAULT_RULES}
RULE_NAMES: Tuple[str, ...] = tuple(spec.rule for spec in DEFAULT_RULES)

#: Rule ids that may never be overridden to a positive number that inverts
#: their meaning: demotions must stay non-positive.
DEMOTION_PREFIX = "value-demote-"

#: Bounds for a user-supplied weight.
MIN_WEIGHT = -100
MAX_WEIGHT = 100

#: Upper bound on overrides in one file, so a hostile file cannot be huge.
MAX_OVERRIDES = 200


class RuleError(ValueError):
    """Raised when a rule override file is invalid."""


@dataclass(frozen=True)
class RuleBook:
    """The effective weights for one run.

    ``weights`` maps every known rule id to its weight; rules missing from a
    user override file keep their default. ``disabled`` holds rule ids removed
    from scoring entirely (they also disappear from ``--explain``).
    """

    weights: Dict[str, int]
    disabled: FrozenSet[str] = frozenset()
    source: str = ""

    # -- construction -----------------------------------------------------
    @classmethod
    def default(cls) -> "RuleBook":
        return cls(weights={spec.rule: spec.weight for spec in DEFAULT_RULES})

    @classmethod
    def with_overrides(
        cls,
        overrides: Optional[Dict[str, int]] = None,
        disabled: Sequence[str] = (),
        source: str = "",
    ) -> "RuleBook":
        """Validate and apply explicit weights plus a disabled set."""
        book = cls.default()
        weights = dict(book.weights)
        for rule, weight in (overrides or {}).items():
            if rule not in RULE_INDEX:
                raise RuleError(f"unknown rule '{rule}' (see --list-rules)")
            if isinstance(weight, bool) or not isinstance(weight, int):
                raise RuleError(f"weight for '{rule}' must be an integer")
            if not MIN_WEIGHT <= weight <= MAX_WEIGHT:
                raise RuleError(
                    f"weight for '{rule}' must be between {MIN_WEIGHT} and {MAX_WEIGHT}"
                )
            if rule.startswith(DEMOTION_PREFIX) and weight > 0:
                raise RuleError(
                    f"'{rule}' is a demotion rule and may not have a positive weight"
                )
            weights[rule] = weight
        disabled_set = frozenset(name.strip().lower() for name in disabled if name)
        for rule in disabled_set:
            if rule not in RULE_INDEX:
                raise RuleError(f"unknown rule '{rule}' (see --list-rules)")
        return cls(weights=weights, disabled=disabled_set, source=source)

    # -- queries ----------------------------------------------------------
    def weight(self, rule: str) -> int:
        """Effective weight (0 when the rule is disabled or unknown)."""
        if rule in self.disabled:
            return 0
        return self.weights.get(rule, RULE_INDEX[rule].weight if rule in RULE_INDEX else 0)

    def is_disabled(self, rule: str) -> bool:
        return rule in self.disabled

    def default_weight(self, rule: str) -> int:
        spec = RULE_INDEX.get(rule)
        return spec.weight if spec else 0

    def overridden(self) -> List[str]:
        """Rule ids whose effective weight differs from the default."""
        return [
            rule
            for rule in RULE_NAMES
            if rule not in self.disabled and self.weights.get(rule) != self.default_weight(rule)
        ]

    def enabled_specs(self) -> List[RuleSpec]:
        return [spec for spec in DEFAULT_RULES if spec.rule not in self.disabled]

    def as_dict(self) -> Dict[str, int]:
        return {spec.rule: self.weight(spec.rule) for spec in DEFAULT_RULES}

    def clone(self) -> "RuleBook":
        return replace(self, weights=dict(self.weights))


#: The book used when the user passes nothing.
DEFAULT_BOOK = RuleBook.default()


# ---------------------------------------------------------------------------
# --rules FILE parsing
# ---------------------------------------------------------------------------
def parse_rule_payload(payload: object) -> Dict[str, int]:
    """Accept ``{"weights": {...}, "disable": [...]}`` or a bare weight map."""
    if not isinstance(payload, dict):
        raise RuleError("rule overrides must be a JSON object")
    raw_weights = payload.get("weights", None)
    if raw_weights is None:
        # A bare mapping of rule -> weight is also accepted.
        raw_weights = {
            key: value
            for key, value in payload.items()
            if key not in ("disable", "tool", "version", "note")
        }
    if not isinstance(raw_weights, dict):
        raise RuleError("'weights' must be a JSON object of rule -> integer")
    if len(raw_weights) > MAX_OVERRIDES:
        raise RuleError(f"at most {MAX_OVERRIDES} weight overrides are allowed")
    weights: Dict[str, int] = {}
    for rule, weight in raw_weights.items():
        if not isinstance(rule, str):
            raise RuleError("rule ids must be strings")
        weights[rule.strip()] = weight  # validated by RuleBook.with_overrides
    disabled = payload.get("disable", [])
    if isinstance(disabled, str):
        disabled = [disabled]
    if not isinstance(disabled, list) or not all(isinstance(x, str) for x in disabled):
        raise RuleError("'disable' must be an array of rule ids")
    # ``disable`` entries are validated and applied by RuleBook.with_overrides.
    return weights


def load_rule_overrides(path: str) -> Tuple[Dict[str, int], List[str]]:
    """Read a ``--rules`` file. Raises :class:`RuleError`."""
    try:
        with open(path, "r", encoding="utf-8-sig") as handle:
            raw = handle.read()
    except OSError as exc:
        raise RuleError(f"cannot read rule overrides '{path}': {exc.strerror or exc}") from exc
    try:
        payload = json.loads(raw)
    except json.JSONDecodeError as exc:
        raise RuleError(
            f"rule overrides '{path}' are not valid JSON: line {exc.lineno}: {exc.msg}"
        ) from exc
    weights = parse_rule_payload(payload)
    disabled = payload.get("disable", []) if isinstance(payload, dict) else []
    if isinstance(disabled, str):
        disabled = [disabled]
    return weights, [str(item) for item in disabled]


def normalize_rule_id(name: str) -> str:
    """Map a friendly alias onto a rule id (``traversal`` -> ``value-traversal``)."""
    key = (name or "").strip().lower()
    if key in RULE_INDEX:
        return key
    if f"value-{key}" in RULE_INDEX:
        return f"value-{key}"
    if f"name-{key}" in RULE_INDEX:
        return f"name-{key}"
    if f"value-demote-{key}" in RULE_INDEX:
        return f"value-demote-{key}"
    return key


def format_rule_table(book: Optional[RuleBook] = None) -> List[str]:
    """Lines for ``--list-rules``: id, effective weight, default, description."""
    book = book or DEFAULT_BOOK
    lines: List[str] = []
    for layer in (LAYER_NAME, LAYER_VALUE):
        lines.append(f"{layer} rules:")
        for spec in DEFAULT_RULES:
            if spec.layer != layer:
                continue
            effective = book.weight(spec.rule)
            if spec.rule in book.disabled:
                weight = "off"
            elif effective != spec.weight:
                weight = f"{effective:+d} (default {spec.weight:+d})"
            else:
                weight = f"{spec.weight:+d}"
            lines.append(f"  {spec.rule:<28} {weight:<22} {spec.description}")
        lines.append("")
    lines.append("Weights are heuristic ranking points, not exploitability scores.")
    lines.append("Change them with --rules FILE or remove them with --disable-rule RULE.")
    return lines


__all__ = [
    "DEFAULT_RULES",
    "DEFAULT_BOOK",
    "RuleSpec",
    "RuleBook",
    "RuleError",
    "RULE_INDEX",
    "RULE_NAMES",
    "format_rule_table",
    "load_rule_overrides",
    "normalize_rule_id",
    "parse_rule_payload",
    "STRONG_NAME_WEIGHT",
    "MULTIWORD_BONUS",
    "PREFIX_DISCOUNT",
    "SUFFIX_DISCOUNT",
    "GENERIC_BONUS",
    "LAYER_NAME",
    "LAYER_VALUE",
]
