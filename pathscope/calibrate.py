"""Ledger-driven score calibration (``--calibrate``).

A threshold is a guess until somebody has actually triaged with it. Once a
ledger holds real decisions, it also holds the evidence needed to check the
threshold:

* every ``accepted`` review is a candidate a human decided was worth caring
  about, and
* every ``false-positive`` review is a candidate a human decided was noise.

Comparing those two labels against the scores PathScope assigned turns the
ledger into a small test set. For each candidate threshold this module reports
how many of each label would have been reported (recall of real decisions) and
how much noise would have been shown (false positives). It then recommends a
threshold with an explicit rule, stated in the output, so the number is
auditable rather than magic.

Only scores and decisions are read. No value, host name inside the ledger, or
note text is printed by ``--calibrate`` unless ``--show-hosts`` is passed.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Dict, List, Optional, Sequence, Tuple

#: Score grid to evaluate. Every integer would be noise; 5-point steps plus the
#: preset thresholds give a readable table without missing a decision boundary.
DEFAULT_GRID: Tuple[int, ...] = (
    0, 5, 10, 15, 20, 25, 30, 35, 40, 45, 50, 55, 60, 65, 70, 75, 80, 90, 100,
)
#: A threshold must keep at least this share of accepted candidates.
DEFAULT_MIN_RECALL = 0.90
#: ... and admit at most this share of false positives.
DEFAULT_MAX_FP_RATE = 0.20
#: Below this many labelled reviews, a recommendation is not worth trusting.
MIN_LABELS = 8


class CalibrationError(RuntimeError):
    """Raised when there is nothing usable to calibrate with."""


@dataclass
class Point:
    """One candidate threshold and how it would have scored the ledger."""

    threshold: int
    reported: int
    accepted_reported: int
    false_positive_reported: int
    accepted_total: int = 0
    false_positive_total: int = 0

    @property
    def recall(self) -> float:
        return (
            self.accepted_reported / self.accepted_total
            if self.accepted_total
            else 0.0
        )

    @property
    def fp_rate(self) -> float:
        return (
            self.false_positive_reported / self.false_positive_total
            if self.false_positive_total
            else 0.0
        )

    def as_dict(self) -> Dict[str, object]:
        return {
            "threshold": self.threshold,
            "reported": self.reported,
            "recall": round(self.recall, 3),
            "false_positive_rate": round(self.fp_rate, 3),
            "accepted_reported": self.accepted_reported,
            "false_positive_reported": self.false_positive_reported,
        }


@dataclass
class Calibration:
    """The full calibration table plus the recommendation."""

    points: List[Point] = field(default_factory=list)
    accepted_total: int = 0
    false_positive_total: int = 0
    other_total: int = 0
    #: Recommended threshold, or ``None`` when the evidence is too thin.
    recommended: Optional[int] = None
    #: Why that threshold was chosen, in one sentence.
    reason: str = ""
    #: What the ledger could not tell us.
    notes: List[str] = field(default_factory=list)
    scores_seen: int = 0

    @property
    def labelled(self) -> int:
        return self.accepted_total + self.false_positive_total

    def best(self) -> Optional[Point]:
        if self.recommended is None:
            return None
        for point in self.points:
            if point.threshold == self.recommended:
                return point
        return None

    def as_dict(self) -> Dict[str, object]:
        return {
            "accepted": self.accepted_total,
            "false_positive": self.false_positive_total,
            "other": self.other_total,
            "recommended": self.recommended,
            "reason": self.reason,
            "notes": list(self.notes),
            "scores_seen": self.scores_seen,
            "points": [point.as_dict() for point in self.points],
        }


# ---------------------------------------------------------------------------
# construction
# ---------------------------------------------------------------------------
def _labels_from_ledger(ledger, threshold_filter: Optional[Sequence[str]] = None) -> Tuple[
    List[int], List[int], int, List[str]
]:
    """Split ledger rows into (accepted scores, false-positive scores, other)."""
    accepted: List[int] = []
    false_positives: List[int] = []
    other = 0
    notes: List[str] = []
    for review in ledger.all_reviews():
        if threshold_filter and review.status not in threshold_filter:
            continue
        score = int(review.score or 0)
        if score <= 0:
            # A 0 score almost always means the row was imported from a 2.1
            # ledger that never stored scores; it cannot calibrate anything.
            notes.append(
                f"{review.fingerprint}: no score recorded; excluded"
            )
            continue
        if review.status == "accepted":
            accepted.append(score)
        elif review.status == "false-positive":
            false_positives.append(score)
        else:
            other += 1
    return accepted, false_positives, other, notes


def calibrate(
    ledger,
    *,
    grid: Sequence[int] = DEFAULT_GRID,
    min_recall: float = DEFAULT_MIN_RECALL,
    max_fp_rate: float = DEFAULT_MAX_FP_RATE,
    min_labels: int = MIN_LABELS,
) -> Calibration:
    """Build the calibration table from a ledger.

    Recommendation rule (stated verbatim in the output):

    * discard thresholds that miss more than ``1 - min_recall`` of accepted
      candidates (we must not hide what humans cared about),
    * among the rest pick the highest threshold whose false-positive rate is at
      most ``max_fp_rate``,
    * if none satisfies the false-positive bound, pick the lowest
      false-positive rate instead and say so.

    With fewer than ``min_labels`` labelled reviews nothing is recommended.
    """
    accepted, false_positives, other, notes = _labels_from_ledger(ledger)
    total = len(accepted) + len(false_positives)
    result = Calibration(
        accepted_total=len(accepted),
        false_positive_total=len(false_positives),
        other_total=other,
        notes=notes,
        scores_seen=total,
    )
    if total == 0:
        raise CalibrationError(
            "the ledger has no accepted or false-positive reviews with scores; "
            "triage some candidates first (--ledger-mark-all --ledger-status ...)"
        )

    points: List[Point] = []
    for threshold in sorted(set(int(value) for value in grid)):
        point = Point(
            threshold=threshold,
            reported=sum(1 for score in accepted if score >= threshold)
            + sum(1 for score in false_positives if score >= threshold),
            accepted_reported=sum(1 for score in accepted if score >= threshold),
            false_positive_reported=sum(
                1 for score in false_positives if score >= threshold
            ),
            accepted_total=len(accepted),
            false_positive_total=len(false_positives),
        )
        points.append(point)
    result.points = points

    if total < min_labels:
        result.reason = (
            f"only {total} labelled review(s); at least {min_labels} are needed "
            "before a threshold is recommended"
        )
        return result

    eligible = [point for point in points if point.recall >= min_recall]
    if not eligible:
        result.reason = (
            f"no threshold keeps {min_recall:.0%} of accepted candidates; "
            "the lowest threshold is the only safe choice"
        )
        result.recommended = points[0].threshold if points else None
        return result

    within_fp = [point for point in eligible if point.fp_rate <= max_fp_rate]
    if within_fp:
        chosen = max(within_fp, key=lambda point: point.threshold)
        result.recommended = chosen.threshold
        result.reason = (
            f"highest threshold keeping recall >= {min_recall:.0%} with a "
            f"false-positive rate <= {max_fp_rate:.0%}"
        )
    else:
        chosen = min(eligible, key=lambda point: (point.fp_rate, -point.threshold))
        result.recommended = chosen.threshold
        result.reason = (
            f"no threshold met the {max_fp_rate:.0%} false-positive bound; "
            "chose the one with the lowest false-positive rate"
        )
    return result


# ---------------------------------------------------------------------------
# rendering
# ---------------------------------------------------------------------------
def render_calibration(calibration: Calibration, *, show_hosts: bool = False) -> str:
    """Text table plus the recommendation and its justification."""
    lines = ["PathScope score calibration (from your review ledger)", "=" * 84]
    lines.append(f"Accepted reviews      : {calibration.accepted_total}")
    lines.append(f"False-positive reviews: {calibration.false_positive_total}")
    if calibration.other_total:
        lines.append(f"Other statuses        : {calibration.other_total}")
    lines.append("")
    if not calibration.points:
        lines.append("No scores to evaluate.")
        return "\n".join(lines)

    lines.append("  threshold  reported  recall  fp-rate")
    for point in calibration.points:
        marker = "  <- recommended" if point.threshold == calibration.recommended else ""
        lines.append(
            f"  {point.threshold:>9}  {point.reported:>8}  "
            f"{point.recall:>6.0%}  {point.fp_rate:>7.0%}{marker}"
        )
    lines.append("")

    if calibration.recommended is None:
        lines.append(f"No recommendation: {calibration.reason}.")
    else:
        lines.append(
            f"Recommended --min-score {calibration.recommended}: {calibration.reason}."
        )
        best = calibration.best()
        if best is not None:
            lines.append(
                f"  At that threshold the ledger would report {best.reported} of "
                f"{calibration.scores_seen} reviewed candidate(s): "
                f"{best.accepted_reported}/{calibration.accepted_total} accepted, "
                f"{best.false_positive_reported}/{calibration.false_positive_total} "
                "false-positive."
            )
    if calibration.recommended is not None and calibration.recommended != 25:
        lines.append(
            f"  Current default is 25; apply with --min-score "
            f"{calibration.recommended} or set it in your config."
        )
    if calibration.notes:
        lines.append("")
        lines.append(f"Excluded ({len(calibration.notes)} row(s) without a score)")
    lines.append("")
    lines.append(
        "Calibration reflects the decisions in your ledger, not ground truth."
    )
    lines.append(
        "A threshold is only as good as the reviews behind it; re-run after triage."
    )
    return "\n".join(lines)


def render_ledger_scores(reviews: Sequence) -> str:
    """``--ledger-scores``: score distribution of the ledger, label by label."""
    by_band: Dict[str, List[int]] = {"accepted": [], "false-positive": [], "other": []}
    for review in reviews:
        score = int(review.score or 0)
        if review.status == "accepted":
            by_band["accepted"].append(score)
        elif review.status == "false-positive":
            by_band["false-positive"].append(score)
        else:
            by_band["other"].append(score)

    lines = ["PathScope ledger scores", "=" * 84]
    for label in ("accepted", "false-positive", "other"):
        scores = sorted(by_band[label])
        if not scores:
            lines.append(f"  {label:<16} 0 review(s)")
            continue
        mean = sum(scores) / len(scores)
        lines.append(
            f"  {label:<16} {len(scores):>3} review(s)  "
            f"mean {mean:5.1f}  min {scores[0]:>3}  max {scores[-1]:>3}"
        )
    lines.append("")
    lines.append("Run --calibrate to turn these scores into a threshold recommendation.")
    return "\n".join(lines)


__all__ = [
    "Calibration",
    "CalibrationError",
    "DEFAULT_GRID",
    "DEFAULT_MAX_FP_RATE",
    "DEFAULT_MIN_RECALL",
    "MIN_LABELS",
    "Point",
    "calibrate",
    "render_calibration",
    "render_ledger_scores",
]
