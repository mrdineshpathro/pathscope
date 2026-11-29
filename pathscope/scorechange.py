"""Score-change explanation (``--explain-diff OLD.json NEW.json``).

``--baseline`` answers "which findings are new". That is the question CI asks.
The question a maintainer asks after tuning is different: *the finding did not
appear or disappear -- why did its score move?*

Two JSON reports carry enough to answer that: each finding records its score,
its rules and its reasons. Where a reason is a signed contribution, the
difference between the two reason lists names the exact rule whose evidence
changed. Where only rule ids are available, that is all this claims.

    pathscope -i before.har --format json > before.json
    pathscope -i after.har  --format json > after.json
    pathscope --explain-diff before.json after.json

Identity is (host, path, parameter, location), the same tuple that survives
edits to values and source labels. A finding present in both is *tracked*, even
when its rule changed.
"""

from __future__ import annotations

import json
import re
from dataclasses import dataclass, field
from typing import Dict, List, Sequence, Tuple
from urllib.parse import urlsplit

from .heuristics import canonical_name


class ScoreDiffError(ValueError):
    """Raised when a report cannot be read or is not a PathScope JSON report."""


#: ``"... term 'file' (+35)"`` -- the signed contribution at the end of a reason.
_CONTRIBUTION = re.compile(r"\((?P<sign>[+-]\d+)\)\s*$")


@dataclass(frozen=True)
class Reading:
    """One finding as it appears in a saved JSON report."""

    key: Tuple[str, str, str, str]
    host: str
    resource: str
    parameter: str
    location: str
    score: int
    confidence: str
    rule: str
    rules: Tuple[str, ...]
    reasons: Tuple[str, ...]

    @property
    def label(self) -> str:
        path = _path_of(self.resource)
        return f"{self.host}{path} [{self.location}] {self.parameter}"


@dataclass
class Change:
    """A tracked finding whose score moved."""

    before: Reading
    after: Reading
    gained: List[str] = field(default_factory=list)
    lost: List[str] = field(default_factory=list)
    points: int = 0

    @property
    def delta(self) -> int:
        return self.after.score - self.before.score

    def as_dict(self) -> Dict[str, object]:
        return {
            "host": self.after.host,
            "resource": self.after.resource,
            "parameter": self.after.parameter,
            "location": self.after.location,
            "before": self.before.score,
            "after": self.after.score,
            "delta": self.delta,
            "confidence_before": self.before.confidence,
            "confidence_after": self.after.confidence,
            "gained": list(self.gained),
            "lost": list(self.lost),
            "rule_before": self.before.rule,
            "rule_after": self.after.rule,
        }


@dataclass
class ScoreDiff:
    """Everything that changed between two JSON reports."""

    before_label: str = ""
    after_label: str = ""
    before_count: int = 0
    after_count: int = 0
    tracked: int = 0
    changed: List[Change] = field(default_factory=list)
    added: List[Reading] = field(default_factory=list)
    removed: List[Reading] = field(default_factory=list)

    @property
    def unchanged(self) -> int:
        return self.tracked - len(self.changed)

    def as_dict(self) -> Dict[str, object]:
        return {
            "before": {"source": self.before_label, "findings": self.before_count},
            "after": {"source": self.after_label, "findings": self.after_count},
            "tracked": self.tracked,
            "changed": [change.as_dict() for change in self.changed],
            "added": [reading.label for reading in self.added],
            "removed": [reading.label for reading in self.removed],
        }


def _path_of(resource: str) -> str:
    parts = urlsplit(resource or "/")
    if parts.scheme or parts.netloc:
        return parts.path or "/"
    return (resource or "/").split("?", 1)[0] or "/"


def _key(entry: Dict[str, object]) -> Tuple[str, str, str, str]:
    return (
        str(entry.get("host") or "").lower(),
        _path_of(str(entry.get("resource") or "")),
        str(entry.get("location") or ""),
        canonical_name(str(entry.get("parameter") or "")),
    )


def _read(path: str) -> Dict[str, Reading]:
    try:
        with open(path, "r", encoding="utf-8-sig") as handle:
            payload = json.load(handle)
    except OSError as exc:
        raise ScoreDiffError(f"cannot read report '{path}': {exc.strerror or exc}") from exc
    except json.JSONDecodeError as exc:
        raise ScoreDiffError(
            f"report '{path}' is not valid JSON: line {exc.lineno}: {exc.msg}"
        ) from exc
    if not isinstance(payload, dict) or "findings" not in payload:
        raise ScoreDiffError(
            f"'{path}' is not a PathScope JSON report (no 'findings' array). "
            "Produce one with --format json."
        )
    findings = payload.get("findings")
    if not isinstance(findings, list):
        raise ScoreDiffError(f"'{path}' has a non-array 'findings' field")
    readings: Dict[Tuple[str, str, str, str], Reading] = {}
    for entry in findings:
        if not isinstance(entry, dict):
            continue
        key = _key(entry)
        if key in readings:
            # Two rows for one identity: keep the higher score so the diff is
            # about the finding, not about which duplicate came first.
            if int(entry.get("score") or 0) <= readings[key].score:
                continue
        readings[key] = Reading(
            key=key,
            host=str(entry.get("host") or ""),
            resource=str(entry.get("resource") or ""),
            parameter=str(entry.get("parameter") or ""),
            location=str(entry.get("location") or ""),
            score=int(entry.get("score") or 0),
            confidence=str(entry.get("confidence") or ""),
            rule=str(entry.get("rule") or ""),
            rules=tuple(str(rule) for rule in (entry.get("rules") or [])),
            reasons=tuple(str(reason) for reason in (entry.get("reasons") or [])),
        )
    return readings


def _contributions(reasons: Sequence[str]) -> Dict[str, int]:
    """Map reason text (without its score) to the signed contribution."""
    result: Dict[str, int] = {}
    for reason in reasons:
        match = _CONTRIBUTION.search(reason)
        if not match:
            continue
        text = _CONTRIBUTION.sub("", reason).strip()
        result[text] = int(match.group("sign"))
    return result


def compare(before_path: str, after_path: str) -> ScoreDiff:
    """Explain how scores moved between two saved JSON reports."""
    before = _read(before_path)
    after = _read(after_path)
    result = ScoreDiff(
        before_label=before_path,
        after_label=after_path,
        before_count=len(before),
        after_count=len(after),
    )
    for key, old in before.items():
        new = after.get(key)
        if new is None:
            result.removed.append(old)
            continue
        result.tracked += 1
        if old.score == new.score:
            continue
        change = Change(before=old, after=new)
        old_parts = _contributions(old.reasons)
        new_parts = _contributions(new.reasons)
        for text, points in new_parts.items():
            if text not in old_parts:
                change.gained.append(f"{text} ({points:+d})")
                change.points += points
            elif old_parts[text] != points:
                delta = points - old_parts[text]
                change.gained.append(f"{text} ({points:+d}, was {old_parts[text]:+d})")
                change.points += delta
        for text, points in old_parts.items():
            if text not in new_parts:
                change.lost.append(f"{text} ({-points:+d})")
                change.points -= points
        if not old_parts and not new_parts:
            # No signed reasons available: report rule-level movement instead.
            if old.rule != new.rule:
                change.gained.append(f"primary rule changed {old.rule} -> {new.rule}")
            gained_rules = [rule for rule in new.rules if rule not in old.rules]
            lost_rules = [rule for rule in old.rules if rule not in new.rules]
            for rule in gained_rules:
                change.gained.append(f"rule {rule} now contributes")
            for rule in lost_rules:
                change.lost.append(f"rule {rule} no longer contributes")
        result.changed.append(change)
    for key, new in after.items():
        if key not in before:
            result.added.append(new)
    result.changed.sort(key=lambda change: (-abs(change.delta), change.after.host))
    result.added.sort(key=lambda reading: reading.label)
    result.removed.sort(key=lambda reading: reading.label)
    return result


def render_score_diff(diff: ScoreDiff) -> str:
    """``--explain-diff`` as text."""
    lines = ["PathScope score-change explanation", "=" * 84]
    lines.append(f"before : {diff.before_label} ({diff.before_count} finding(s))")
    lines.append(f"after  : {diff.after_label} ({diff.after_count} finding(s))")
    lines.append(
        f"tracked {diff.tracked} finding(s): {len(diff.changed)} changed score, "
        f"{diff.unchanged} unchanged."
    )
    lines.append("")

    if diff.changed:
        for change in diff.changed:
            arrow = f"{change.before.score} -> {change.after.score}"
            lines.append(f"  {change.after.label}: {arrow} ({change.delta:+d})")
            if change.before.confidence != change.after.confidence:
                lines.append(
                    f"    confidence {change.before.confidence} -> "
                    f"{change.after.confidence}"
                )
            for item in change.gained:
                lines.append(f"    + {item}")
            for item in change.lost:
                lines.append(f"    - {item}")
            if not change.gained and not change.lost:
                lines.append(
                    "    the report did not record signed contributions; "
                    "only the score changed"
                )
        lines.append("")
    else:
        lines.append("No tracked finding changed score.")
        lines.append("")

    if diff.added:
        lines.append(f"Only in the new report ({len(diff.added)})")
        for reading in diff.added[:15]:
            lines.append(f"  + {reading.label} ({reading.score})")
        if len(diff.added) > 15:
            lines.append(f"  ... and {len(diff.added) - 15} more")
        lines.append("")
    if diff.removed:
        lines.append(f"Only in the old report ({len(diff.removed)})")
        for reading in diff.removed[:15]:
            lines.append(f"  - {reading.label} ({reading.score})")
        if len(diff.removed) > 15:
            lines.append(f"  ... and {len(diff.removed) - 15} more")
        lines.append("")

    lines.append(
        "This compares saved reports, not captures. It never re-analyses input."
    )
    return "\n".join(lines)


__all__ = [
    "Change",
    "Reading",
    "ScoreDiff",
    "ScoreDiffError",
    "compare",
    "render_score_diff",
]
