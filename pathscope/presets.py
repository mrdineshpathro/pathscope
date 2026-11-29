"""Built-in scoring presets.

Presets only change *reporting* thresholds and the weight of the weakest
name rule. They never invent findings and never claim exploitability.

    minimal   high-signal only: threshold 50, weak names off
    balanced  default posture: threshold 25
    noisy     broad triage: threshold 10, weak names on
"""

from __future__ import annotations

from dataclasses import dataclass, field, replace
from typing import Dict, List, Tuple

from .config import Config

PRESET_MINIMAL = "minimal"
PRESET_BALANCED = "balanced"
PRESET_NOISY = "noisy"
PRESET_ALL = "all"

PRESET_NAMES: Tuple[str, ...] = (PRESET_MINIMAL, PRESET_BALANCED, PRESET_NOISY)

#: Rows printed by ``--compare-presets`` before truncating.
MAX_COMPARE_ROWS = 80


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


# ---------------------------------------------------------------------------
# 2.4: preset comparison
# ---------------------------------------------------------------------------
@dataclass
class PresetDiffRow:
    """One candidate as the presets classify it."""

    host: str
    parameter: str
    location: str
    score: int
    #: preset name -> True when that preset would report this candidate.
    reported: Dict[str, bool] = field(default_factory=dict)

    @property
    def pattern(self) -> str:
        """Compact per-preset marker, e.g. ``-xx`` (hidden, billed, billed)."""
        return "".join("x" if self.reported.get(name) else "-" for name in sorted(self.reported))

    def as_dict(self) -> Dict[str, object]:
        return {
            "host": self.host,
            "parameter": self.parameter,
            "location": self.location,
            "score": self.score,
            "reported": dict(self.reported),
        }


@dataclass
class PresetComparison:
    """How each preset treats the same scored candidate set."""

    rows: List[PresetDiffRow] = field(default_factory=list)
    #: preset name -> number of candidates it reports.
    counts: Dict[str, int] = field(default_factory=dict)
    #: preset name -> threshold used.
    thresholds: Dict[str, int] = field(default_factory=dict)
    #: Candidates that at least one preset reports.
    total_scored: int = 0

    @property
    def minimal_and_above(self) -> List[PresetDiffRow]:
        """Reported by the strictest preset, and therefore by all three."""
        return [row for row in self.rows if row.reported.get(PRESET_MINIMAL)]

    @property
    def noisy_only(self) -> List[PresetDiffRow]:
        """Reported by ``noisy`` alone: what only the loosest threshold shows."""
        return [
            row for row in self.rows
            if row.reported.get(PRESET_NOISY)
            and not row.reported.get(PRESET_BALANCED)
            and not row.reported.get(PRESET_MINIMAL)
        ]

    @property
    def balanced_but_not_minimal(self) -> List[PresetDiffRow]:
        """Reported by balanced and noisy, hidden by minimal."""
        return [
            row for row in self.rows
            if row.reported.get(PRESET_BALANCED) and not row.reported.get(PRESET_MINIMAL)
        ]

    def as_dict(self) -> Dict[str, object]:
        return {
            "presets": list(PRESET_NAMES),
            "thresholds": dict(self.thresholds),
            "counts": dict(self.counts),
            "scored": self.total_scored,
            "candidates": [row.as_dict() for row in self.rows],
        }


def compare_presets(report) -> PresetComparison:
    """Score the report's findings against every preset threshold.

    The detector already scored each candidate; this compares those scores with
    each preset's ``min_score`` and ``weak_names`` setting. It never re-scores,
    so a candidate cannot appear or disappear for any reason other than the
    preset's own threshold — which is exactly the question ``--compare-presets``
    is asked.
    """
    comparison = PresetComparison(total_scored=len(report.findings))
    for name in PRESET_NAMES:
        comparison.thresholds[name] = PRESETS[name].min_score
        comparison.counts[name] = 0

    for finding in report.findings:
        row = PresetDiffRow(
            host=finding.host,
            parameter=finding.parameter,
            location=finding.location,
            score=finding.score,
        )
        for name in PRESET_NAMES:
            preset = PRESETS[name]
            reported = finding.score >= preset.min_score
            if reported and not preset.weak_names:
                # "weak names off" means weak-name-only evidence is not enough.
                reported = bool(finding.score >= preset.min_score) and (
                    "name-weak" not in (finding.rules or ())
                )
            row.reported[name] = reported
            if reported:
                comparison.counts[name] += 1
        comparison.rows.append(row)

    comparison.rows.sort(key=lambda item: (-item.score, item.host, item.parameter))
    return comparison


def render_preset_comparison(comparison: PresetComparison) -> str:
    """Text view of :func:`compare_presets`."""
    lines = ["PathScope preset comparison", "=" * 84]
    lines.append(
        "  preset       threshold  reports   share"
    )
    for name in PRESET_NAMES:
        count = comparison.counts.get(name, 0)
        share = (count / comparison.total_scored * 100) if comparison.total_scored else 0.0
        lines.append(
            f"  {name:<12} {comparison.thresholds.get(name, 0):>9} "
            f"{count:>8}  {share:5.1f}%"
        )
    lines.append("")
    if not comparison.rows:
        lines.append("No candidates were scored, so there is nothing to compare.")
        return "\n".join(lines)

    header = "  score  " + "  ".join(f"{name[:7]:<7}" for name in PRESET_NAMES)
    lines.append(header + "  candidate")
    for row in comparison.rows[: MAX_COMPARE_ROWS]:
        marks = "  ".join(
            f"{('yes' if row.reported.get(name) else '-'):<7}" for name in PRESET_NAMES
        )
        lines.append(
            f"  {row.score:>5}  {marks}  {row.host} {row.location}:{row.parameter}"
        )
    if len(comparison.rows) > MAX_COMPARE_ROWS:
        lines.append(f"  ... {len(comparison.rows) - MAX_COMPARE_ROWS} more")
    lines.append("")
    strict = comparison.counts.get(PRESET_MINIMAL, 0)
    loose = comparison.counts.get(PRESET_NOISY, 0)
    lines.append(
        f"minimal reports {strict}, balanced {comparison.counts.get(PRESET_BALANCED, 0)}, "
        f"noisy {loose}; {max(0, loose - strict)} candidate(s) are shown by a "
        f"looser threshold than minimal."
    )
    lines.append(
        "Choosing a preset changes what is shown, never what is scored; "
        "the underlying evidence is identical."
    )
    return "\n".join(lines)
