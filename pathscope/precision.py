"""Per-rule precision (``--rule-precision``).

Every rule in the registry makes a claim: "this bit of evidence is worth
reporting". The ledger records what humans actually decided. Putting the two
together gives each rule a precision:

    precision = accepted / (accepted + false-positive)

for every finding where the rule appears. That number is not a quality score on
its own -- a rule that fires twice and was right both times is not better than
one that fires 400 times and was right 380 -- so the report always shows the
sample size and refuses to rank rules on thin evidence.

What it is for: a rule with 30 labelled findings and 3% precision is costing
reviewers time, and that is a fact about *this* estate, not about the rule in
the abstract. A rule with 5 labels is not evidence of anything.

Only labelled reviews are counted. ``reviewed`` and ``resolved`` rows say
somebody looked, not what they concluded.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Dict, List, Optional, Sequence

#: Below this many labelled findings, precision is reported but never judged.
MIN_LABELS = 5
#: A rule must have at least this precision to be called "earning its weight".
GOOD_PRECISION = 0.70
#: ... and at most this to be called a candidate for demotion.
POOR_PRECISION = 0.30

LABEL_ACCEPTED = "accepted"
LABEL_FALSE_POSITIVE = "false-positive"


@dataclass
class RulePrecision:
    """How one rule has been judged."""

    rule: str
    accepted: int = 0
    false_positives: int = 0
    other: int = 0

    @property
    def labelled(self) -> int:
        return self.accepted + self.false_positives

    @property
    def precision(self) -> Optional[float]:
        return self.accepted / self.labelled if self.labelled else None

    @property
    def verdict(self) -> str:
        if self.labelled < MIN_LABELS:
            return "thin evidence"
        precision = self.precision or 0.0
        if precision >= GOOD_PRECISION:
            return "earning its weight"
        if precision <= POOR_PRECISION:
            return "candidate for demotion"
        return "borderline"

    def as_dict(self) -> Dict[str, object]:
        return {
            "rule": self.rule,
            "accepted": self.accepted,
            "false_positives": self.false_positives,
            "other": self.other,
            "labelled": self.labelled,
            "precision": None if self.precision is None else round(self.precision, 4),
            "verdict": self.verdict,
        }


@dataclass
class PrecisionReport:
    """Per-rule precision across every labelled review."""

    rules: Dict[str, RulePrecision] = field(default_factory=dict)
    reviews_read: int = 0
    reviews_labelled: int = 0

    def ranked(self) -> List[RulePrecision]:
        """Best evidence first: most labels, then best precision."""
        return sorted(
            self.rules.values(),
            key=lambda item: (-item.labelled, -(item.precision or 0.0), item.rule),
        )

    @property
    def actionable(self) -> List[RulePrecision]:
        return [
            item
            for item in self.ranked()
            if item.verdict == "candidate for demotion"
        ]

    def as_dict(self) -> Dict[str, object]:
        return {
            "reviews_read": self.reviews_read,
            "reviews_labelled": self.reviews_labelled,
            "min_labels": MIN_LABELS,
            "rules": [item.as_dict() for item in self.ranked()],
        }


def _rules_of(review) -> List[str]:
    """Every rule id a review can be attributed to.

    Ledgers written before rules were stored fall back to the review's primary
    rule, which is the one PathScope used to produce the finding.
    """
    rules = getattr(review, "rules", None)
    if isinstance(rules, (list, tuple)) and rules:
        return [str(rule) for rule in rules if rule]
    primary = getattr(review, "rule", "") or ""
    return [primary] if primary else []


def rule_precision(reviews: Sequence) -> PrecisionReport:
    """Compute precision per rule from ledger reviews."""
    report = PrecisionReport(reviews_read=len(reviews))
    for review in reviews:
        status = getattr(review, "status", "")
        if status not in (LABEL_ACCEPTED, LABEL_FALSE_POSITIVE):
            continue
        report.reviews_labelled += 1
        for rule in _rules_of(review):
            entry = report.rules.get(rule)
            if entry is None:
                entry = RulePrecision(rule=rule)
                report.rules[rule] = entry
            if status == LABEL_ACCEPTED:
                entry.accepted += 1
            else:
                entry.false_positives += 1
    return report


def render_precision(report: PrecisionReport) -> str:
    """``--rule-precision`` as text."""
    lines = ["PathScope rule precision", "=" * 84]
    if not report.reviews_labelled:
        lines.append(
            f"{report.reviews_read} review(s) read, none labelled. "
            "Precision needs 'accepted' or 'false-positive' decisions; "
            "'reviewed' only says somebody looked."
        )
        return "\n".join(lines)

    lines.append(
        f"{report.reviews_labelled} labelled review(s) of "
        f"{report.reviews_read} read. Precision is per rule, counting every "
        "rule that contributed to a finding."
    )
    lines.append("")
    lines.append(
        f"  {'rule':<26} {'labelled':>8} {'accepted':>8} {'fp':>5} "
        f"{'precision':>9}  verdict"
    )
    for entry in report.ranked():
        precision = (
            f"{entry.precision:.0%}" if entry.precision is not None else "-"
        )
        lines.append(
            f"  {entry.rule:<26} {entry.labelled:>8} {entry.accepted:>8} "
            f"{entry.false_positives:>5} {precision:>9}  {entry.verdict}"
        )
    lines.append("")
    if any(entry.labelled < MIN_LABELS for entry in report.rules.values()):
        lines.append(
            f"Rules with fewer than {MIN_LABELS} labelled findings are reported "
            f"but not judged: a precision from four rows is a coincidence."
        )
        lines.append("")
    if report.actionable:
        names = ", ".join(entry.rule for entry in report.actionable)
        lines.append(
            f"Candidates for demotion on this evidence: {names}."
        )
        lines.append(
            "Check with --simulate before changing a weight: precision says the "
            "rule was wrong, not that its weight is wrong."
        )
    else:
        lines.append("No rule has enough bad evidence to justify demotion.")
    return "\n".join(lines)


__all__ = [
    "GOOD_PRECISION",
    "LABEL_ACCEPTED",
    "LABEL_FALSE_POSITIVE",
    "MIN_LABELS",
    "POOR_PRECISION",
    "PrecisionReport",
    "RulePrecision",
    "render_precision",
    "rule_precision",
]
