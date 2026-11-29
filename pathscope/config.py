"""Optional JSON configuration for PathScope.

Schema (all keys optional, unknown keys rejected)::

    {
      "name_terms": ["download", "media_file"],
      "ignore_params": ["image", "avatar"],
      "min_score": 25,
      "max_decode_passes": 3,
      "show_values": false
    }

Only literal terms are accepted. Regular expressions are deliberately not
supported: a user-supplied pattern could turn this passive triage tool into a
catastrophic-backtracking hazard, and literal terms keep results explainable.
"""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from typing import Any, Dict, List, Sequence, Tuple

from .textutil import MAX_DECODE_PASSES

#: Allowed keys and their validation rules.
_TERM_PATTERN = set("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_-")

MIN_TERM_LEN = 2
MAX_TERM_LEN = 48
MAX_TERM_COUNT = 200


class ConfigError(ValueError):
    """Raised when a configuration file is missing, unreadable, or invalid."""


@dataclass
class Config:
    """Validated configuration values."""

    name_terms: List[str] = field(default_factory=list)
    ignore_params: List[str] = field(default_factory=list)
    min_score: int = 25
    max_decode_passes: int = MAX_DECODE_PASSES
    show_values: bool = False
    source: str = ""

    def merged_terms(self) -> List[str]:
        return list(dict.fromkeys(self.name_terms))

    def merged_ignore(self) -> List[str]:
        return list(dict.fromkeys(self.ignore_params))


ALLOWED_KEYS = {
    "name_terms",
    "ignore_params",
    "min_score",
    "max_decode_passes",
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

    config = Config()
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

    if "show_values" in payload:
        value = payload["show_values"]
        if not isinstance(value, bool):
            raise ConfigError("'show_values' must be true or false")
        config.show_values = value

    return config


def load_config(path: str) -> Config:
    """Read and validate ``path``. Raises :class:`ConfigError` on any problem."""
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

    config = validate_payload(payload)
    config.source = path
    return config


def describe_schema() -> Tuple[str, ...]:
    """Human-readable schema lines for ``--help`` and the README."""
    return (
        '  "name_terms": ["download", "media_file"]   extra literal name terms',
        '  "ignore_params": ["image", "avatar"]       names to skip entirely',
        '  "min_score": 25                            integer 0-100',
        '  "max_decode_passes": 3                     integer 0-5',
        '  "show_values": false                       boolean',
    )


def dump_example() -> Dict[str, object]:
    """Example configuration used in the README and tests."""
    return {
        "name_terms": ["download", "media_file"],
        "ignore_params": ["image", "avatar"],
        "min_score": 25,
        "max_decode_passes": 3,
        "show_values": False,
    }


def merge_ignore(cli_values: Sequence[str], config: Config) -> List[str]:
    """Combine ``--ignore-param`` flags with the configuration's ignored names."""
    combined: List[str] = []
    for item in list(cli_values) + config.merged_ignore():
        if item and item not in combined:
            combined.append(item)
    return combined
