"""Optional JSON configuration for PathScope.

Schema (all keys optional, unknown keys rejected)::

    {
      "extends": "balanced",
      "name_terms": ["download", "media_file"],
      "ignore_params": ["image", "avatar"],
      "min_score": 25,
      "max_decode_passes": 3,
      "weak_names": true,
      "show_values": false
    }

Only literal terms are accepted. Regular expressions are deliberately not
supported: a user-supplied pattern could turn this passive triage tool into a
catastrophic-backtracking hazard, and literal terms keep results explainable.

``extends`` names a base configuration file (relative to the including file)
or a built-in preset (``minimal`` / ``balanced`` / ``noisy`` and their aliases).
At most ``MAX_EXTENDS_DEPTH`` levels are followed, cycles are rejected.
"""

from __future__ import annotations

import json
import os
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional, Sequence, Tuple

from .textutil import MAX_DECODE_PASSES

#: Allowed keys and their validation rules.
_TERM_PATTERN = set("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_-")

MIN_TERM_LEN = 2
MAX_TERM_LEN = 48
MAX_TERM_COUNT = 200
#: ``extends`` may chain this many files deep (the including file is level 1).
MAX_EXTENDS_DEPTH = 4


class ConfigError(ValueError):
    """Raised when a configuration file is missing, unreadable, or invalid."""


@dataclass
class Config:
    """Validated configuration values."""

    name_terms: List[str] = field(default_factory=list)
    ignore_params: List[str] = field(default_factory=list)
    min_score: int = 25
    max_decode_passes: int = MAX_DECODE_PASSES
    weak_names: bool = True
    show_values: bool = False
    source: str = ""
    extends: str = ""
    #: Which keys were present in the file (used so CLI > file > preset).
    explicit: frozenset = field(default_factory=frozenset)

    def is_explicit(self, key: str) -> bool:
        return key in self.explicit

    def merged_terms(self) -> List[str]:
        return list(dict.fromkeys(self.name_terms))

    def merged_ignore(self) -> List[str]:
        return list(dict.fromkeys(self.ignore_params))


ALLOWED_KEYS = {
    "extends",
    "name_terms",
    "ignore_params",
    "min_score",
    "max_decode_passes",
    "weak_names",
    "show_values",
}


def _validate_terms(value: Any, key: str) -> List[str]:
    if not isinstance(value, list):
        raise ConfigError(f"'{key}' must be a JSON array of strings")
    if len(value) > MAX_TERM_COUNT:
        raise ConfigError(f"'{key}' may contain at most {MAX_TERM_COUNT} entries")
    terms: List[str] = []
    for index, item in enumerate(value):
        where = f"'{key}'[{index}]"
        if not isinstance(item, str):
            raise ConfigError(f"{where} must be a string")
        term = item.strip()
        if not (MIN_TERM_LEN <= len(term) <= MAX_TERM_LEN):
            raise ConfigError(
                f"{where} must be {MIN_TERM_LEN}-{MAX_TERM_LEN} characters long"
            )
        if not set(term) <= _TERM_PATTERN:
            raise ConfigError(
                f"{where} may only contain letters, digits, '_' and '-' "
                "(regular expressions and paths are not supported)"
            )
        terms.append(term)
    return terms


def validate_payload(payload: Any) -> Config:
    """Validate an already-parsed JSON payload and return a :class:`Config`."""
    if not isinstance(payload, dict):
        raise ConfigError("configuration must be a JSON object")
    unknown = sorted(set(payload) - ALLOWED_KEYS)
    if unknown:
        raise ConfigError(
            "unknown configuration key(s): "
            + ", ".join(unknown)
            + f" (allowed: {', '.join(sorted(ALLOWED_KEYS))})"
        )

    config = Config(explicit=frozenset(payload))
    if "extends" in payload:
        value = payload["extends"]
        if not isinstance(value, str) or not value.strip():
            raise ConfigError("'extends' must be a non-empty string")
        config.extends = value.strip()
    if "name_terms" in payload:
        config.name_terms = _validate_terms(payload["name_terms"], "name_terms")
    if "ignore_params" in payload:
        config.ignore_params = _validate_terms(payload["ignore_params"], "ignore_params")

    if "min_score" in payload:
        value = payload["min_score"]
        if isinstance(value, bool) or not isinstance(value, int):
            raise ConfigError("'min_score' must be an integer")
        if not 0 <= value <= 100:
            raise ConfigError("'min_score' must be between 0 and 100")
        config.min_score = value

    if "max_decode_passes" in payload:
        value = payload["max_decode_passes"]
        if isinstance(value, bool) or not isinstance(value, int):
            raise ConfigError("'max_decode_passes' must be an integer")
        if not 0 <= value <= 5:
            raise ConfigError("'max_decode_passes' must be between 0 and 5")
        config.max_decode_passes = value

    if "weak_names" in payload:
        value = payload["weak_names"]
        if not isinstance(value, bool):
            raise ConfigError("'weak_names' must be true or false")
        config.weak_names = value

    if "show_values" in payload:
        value = payload["show_values"]
        if not isinstance(value, bool):
            raise ConfigError("'show_values' must be true or false")
        config.show_values = value

    return config


def _read_payload(path: str) -> Dict[str, Any]:
    try:
        with open(path, "r", encoding="utf-8-sig") as handle:
            raw = handle.read()
    except OSError as exc:
        raise ConfigError(
            f"cannot read configuration '{path}': {exc.strerror or exc}"
        ) from exc
    try:
        payload = json.loads(raw)
    except json.JSONDecodeError as exc:
        raise ConfigError(
            f"configuration '{path}' is not valid JSON: line {exc.lineno}, "
            f"column {exc.colno}: {exc.msg}"
        ) from exc
    if not isinstance(payload, dict):
        raise ConfigError(f"configuration '{path}' must be a JSON object")
    return payload


def merge_configs(base: Config, overlay: Config) -> Config:
    """Overlay ``overlay`` onto ``base``: lists append, scalars override."""
    terms: List[str] = []
    for item in list(base.name_terms) + list(overlay.name_terms):
        if item not in terms:
            terms.append(item)
    ignored: List[str] = []
    for item in list(base.ignore_params) + list(overlay.ignore_params):
        if item not in ignored:
            ignored.append(item)
    merged = Config(
        name_terms=terms,
        ignore_params=ignored,
        min_score=overlay.min_score if overlay.is_explicit("min_score") else base.min_score,
        max_decode_passes=(
            overlay.max_decode_passes
            if overlay.is_explicit("max_decode_passes")
            else base.max_decode_passes
        ),
        weak_names=(
            overlay.weak_names if overlay.is_explicit("weak_names") else base.weak_names
        ),
        show_values=(
            overlay.show_values if overlay.is_explicit("show_values") else base.show_values
        ),
        source=overlay.source or base.source,
        extends=overlay.extends or base.extends,
        explicit=frozenset(set(base.explicit) | set(overlay.explicit)),
    )
    return merged


def _load_with_extends(path: str, seen: Sequence[str], depth: int) -> Config:
    """Load ``path``, resolving ``extends`` against files or presets."""
    from .presets import resolve_preset  # local import avoids a cycle

    absolute = os.path.abspath(path)
    if absolute in seen:
        chain = " -> ".join(list(seen) + [absolute])
        raise ConfigError(f"configuration cycle detected: {chain}")
    if depth > MAX_EXTENDS_DEPTH:
        raise ConfigError(
            f"configuration 'extends' chain is deeper than {MAX_EXTENDS_DEPTH} levels"
        )

    payload = _read_payload(path)
    config = validate_payload(payload)
    config.source = path

    if not config.extends:
        return config

    base: Optional[Config] = None
    preset = resolve_preset(config.extends)
    if preset is not None:
        base = Config(
            min_score=preset.min_score,
            weak_names=preset.weak_names,
            explicit=frozenset({"min_score", "weak_names"}),
            source=f"preset:{preset.name}",
        )
    else:
        base_path = config.extends
        if not os.path.isabs(base_path):
            base_path = os.path.join(os.path.dirname(absolute), base_path)
        if not os.path.exists(base_path):
            raise ConfigError(
                f"configuration '{path}': 'extends' refers to unknown preset or "
                f"missing file '{config.extends}'"
            )
        if not base_path.lower().endswith(".json"):
            raise ConfigError(
                f"configuration '{path}': 'extends' file must end with .json"
            )
        base = _load_with_extends(base_path, list(seen) + [absolute], depth + 1)

    merged = merge_configs(base, config)
    merged.source = path
    merged.extends = config.extends
    return merged


def load_config(path: str) -> Config:
    """Read and validate ``path``, following ``extends``. Raises ConfigError."""
    return _load_with_extends(path, (), 1)


def describe_schema() -> Tuple[str, ...]:
    """Human-readable schema lines for ``--help`` and the README."""
    return (
        '  "extends": "balanced"                      base preset or .json file',
        '  "name_terms": ["download", "media_file"]   extra literal name terms',
        '  "ignore_params": ["image", "avatar"]       names to skip entirely',
        '  "min_score": 25                            integer 0-100',
        '  "max_decode_passes": 3                     integer 0-5',
        '  "weak_names": true                         boolean',
        '  "show_values": false                       boolean',
    )


def dump_example() -> Dict[str, object]:
    """Example configuration used in the README and tests."""
    return {
        "name_terms": ["download", "media_file"],
        "ignore_params": ["image", "avatar"],
        "min_score": 25,
        "max_decode_passes": 3,
        "weak_names": True,
        "show_values": False,
    }


def merge_ignore(cli_values: Sequence[str], config: Config) -> List[str]:
    """Combine ``--ignore-param`` flags with the configuration's ignored names."""
    combined: List[str] = []
    for item in list(cli_values) + config.merged_ignore():
        if item and item not in combined:
            combined.append(item)
    return combined
