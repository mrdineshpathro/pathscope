"""Built-in scoring presets.

Presets only change *reporting* thresholds and the weight of the weakest
name rule. They never invent findings and never claim exploitability.

    minimal   high-signal only: threshold 50, weak names off
    balanced  default posture: threshold 25
    noisy     broad triage: threshold 10, weak names on
"""

from __future__ import annotations

from dataclasses import dataclass, replace
from typing import Dict, Tuple

from .config import Config

PRESET_MINIMAL = "minimal"
PRESET_BALANCED = "balanced"
PRESET_NOISY = "noisy"
PRESET_ALL = "all"

PRESET_NAMES: Tuple[str, ...] = (PRESET_MINIMAL, PRESET_BALANCED, PRESET_NOISY)


@dataclass(frozen=True)
class Preset:
    """Reporting posture applied before a configuration file is merged in."""

    name: str
    min_score: int
    weak_names: bool
    description: str

    def apply(self, config: Config) -> Config:
        """Return ``config`` with this preset's explicit defaults applied.

        A value already set in a configuration file wins over the preset, so
        ``--preset strict`` plus ``"min_score": 40`` means 40.
        """
        if not config.is_explicit("min_score"):
            config = replace(config, min_score=self.min_score)
        if not config.is_explicit("weak_names"):
            config = replace(config, weak_names=self.weak_names)
        return config


PRESETS: Dict[str, Preset] = {
    PRESET_MINIMAL: Preset(
        name=PRESET_MINIMAL,
        min_score=50,
        weak_names=False,
        description="high-signal only (score >= 50, no weak-name evidence)",
    ),
    PRESET_BALANCED: Preset(
        name=PRESET_BALANCED,
        min_score=25,
        weak_names=True,
        description="default posture (score >= 25)",
    ),
    PRESET_NOISY: Preset(
        name=PRESET_NOISY,
        min_score=10,
        weak_names=True,
        description="broad triage (score >= 10, includes weak names)",
    ),
}

#: Aliases accepted on the command line.
PRESET_ALIASES = {
    "strict": PRESET_MINIMAL,
    "high": PRESET_MINIMAL,
    "default": PRESET_BALANCED,
    "loud": PRESET_NOISY,
    "broad": PRESET_NOISY,
}

#: Per-preset starter configuration written by ``--init-config``.
STARTER_CONFIGS = {
    PRESET_MINIMAL: (
        '{\n'
        '  "name_terms": [],\n'
        '  "ignore_params": ["image", "avatar", "thumb", "logo"],\n'
        '  "min_score": 50,\n'
        '  "max_decode_passes": 3,\n'
        '  "weak_names": false,\n'
        '  "name_lang": [],\n'
        '  "fold_names": true,\n'
        '  "demote_shapes": true,\n'
        '  "show_values": false\n'
        '}\n'
    ),
    PRESET_BALANCED: (
        '{\n'
        '  "name_terms": [],\n'
        '  "ignore_params": [],\n'
        '  "min_score": 25,\n'
        '  "max_decode_passes": 3,\n'
        '  "weak_names": true,\n'
        '  "name_lang": [],\n'
        '  "fold_names": true,\n'
        '  "demote_shapes": true,\n'
        '  "show_values": false\n'
        '}\n'
    ),
    PRESET_NOISY: (
        '{\n'
        '  "name_terms": [],\n'
        '  "ignore_params": [],\n'
        '  "min_score": 10,\n'
        '  "max_decode_passes": 3,\n'
        '  "weak_names": true,\n'
        '  "name_lang": [],\n'
        '  "fold_names": true,\n'
        '  "demote_shapes": true,\n'
        '  "show_values": false\n'
        '}\n'
    ),
}


def resolve_preset(name: str | None) -> Preset | None:
    """Return the preset for ``name`` (or ``None`` when unset/unknown)."""
    if not name:
        return None
    key = name.strip().lower()
    key = PRESET_ALIASES.get(key, key)
    return PRESETS.get(key)


def describe_presets() -> Tuple[str, ...]:
    """Lines used in ``--help`` and the README."""
    return tuple(
        f"  {preset.name:<9} {preset.description}" for preset in PRESETS.values()
    )
