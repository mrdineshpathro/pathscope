"""Rule impact (``--rule-impact``).

``--rule-coverage`` answers "did this rule fire at all?". That is a
participation trophy: a rule can fire on 300 findings and contribute nothing to
whether any of them are reported, and another can fire on 12 and be the entire
reason those 12 exist.

Impact measures the second thing. For every rule it reports:

* **appearances** -- findings the rule is part of;
* **deciding** -- findings where removing this rule would drop the finding below
  the reporting threshold. That is the rule's actual contribution;
* **points** -- total weight this rule added across the corpus;
* **share** -- its share of all added points.

The distinction matters because the registry has both kinds. A positive rule
adds evidence; a demotion rule subtracts it, so its "impact" is negative and it
can *cause* a finding to disappear. Both are reported in the same table with
their sign, because pretending demotions have no effect is how a rule book
becomes folklore.

Nothing here changes scoring. It is arithmetic over evidence already recorded.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Dict, List

from .detector import Report
from .rules import DEMOTION_PREFIX


@dataclass
class RuleImpact:
    """Contribution of one rule to a report."""

    rule: str
    appearances: int = 0
    deciding: int = 0
    points: int = 0
    weight: int = 0
    #: Findings where this rule is the highest-weight positive contributor.
    leading: int = 0

    @property
    def is_demotion(self) -> bool:
        return self.rule.startswith(DEMOTION_PREFIX)

    @property
    def mean_points(self) -> float:
        return self.points / self.appearances if self.appearances else 0.0

    def as_dict(self) -> Dict[str, object]:
        return {
            "rule": self.rule,
            "weight": self.weight,
            "appearances": self.appearances,
            "deciding": self.deciding,
            "leading": self.leading,
            "points": self.points,
            "mean_points": round(self.mean_points, 2),
            "demotion": self.is_demotion,
        }


@dataclass
class ImpactReport:
    """Impact across every rule in one report."""

    rules: Dict[str, RuleImpact] = field(default_factory=dict)
    findings: int = 0
    total_points: int = 0

    @property
    def positive_total(self) -> int:
        return sum(item.points for item in self.rules.values() if item.points > 0)

    def ranked(self) -> List[RuleImpact]:
        """Largest absolute contribution first."""
        return sorted(
            self.rules.values(),
            key=lambda item: (-abs(item.points), -item.deciding, item.rule),
        )

    def deciding_rules(self) -> List[RuleImpact]:
        return [item for item in self.ranked() if item.deciding]

    def silent_rules(self) -> List[RuleImpact]:
        return [item for item in self.ranked() if not item.appearances]

    def as_dict(self) -> Dict[str, object]:
        return {
            "findings": self.findings,
            "total_points": self.total_points,
            "positive_points": self.positive_total,
            "rules": [item.as_dict() for item in self.ranked()],
        }


def rule_impact(report: Report, book=None) -> ImpactReport:
    """Compute per-rule impact for ``report``.

    ``book`` supplies effective weights; without it the weights recorded on the
    report are used, falling back to zero for unknown rules.
    """
    weights: Dict[str, int] = {}
    if book is not None:
        weights = book.as_dict()
    elif getattr(report, "rules", None):
        weights = dict(report.rules)

    result = ImpactReport(findings=len(report.findings))
    threshold = report.min_score
    for finding in report.findings:
        rules = list(finding.rules or [])
        for rule in rules:
            entry = result.rules.get(rule)
            if entry is None:
                entry = RuleImpact(rule=rule, weight=weights.get(rule, 0))
                result.rules[rule] = entry
            entry.appearances += 1
            # A demotion already carries a negative weight; do not re-sign it.
            entry.points += entry.weight
            result.total_points += entry.weight
            # Deciding = this rule being gone would drop the finding under the
            # threshold. Computed from the rule's own weight, not its share.
            if finding.score - entry.weight < threshold <= finding.score:
                entry.deciding += 1
        positive = [
            rule for rule in rules if weights.get(rule, 0) > 0
        ]
        if positive:
            leader = max(positive, key=lambda rule: weights.get(rule, 0))
            entry = result.rules.get(leader)
            if entry is not None:
                entry.leading += 1
    return result


def render_impact(report: ImpactReport, threshold: int = 0) -> str:
    """``--rule-impact`` as text."""
    lines = ["PathScope rule impact", "=" * 84]
    if not report.rules:
        lines.append("No rules fired on this input: nothing to measure.")
        return "\n".join(lines)

    lines.append(
        f"{report.findings} finding(s); "
        f"{report.positive_total} positive point(s) contributed in total."
    )
    lines.append(
        f"'deciding' counts findings that would fall below the threshold "
        f"({threshold}) without this rule. 'leading' counts findings where it is "
        "the strongest positive rule."
    )
    lines.append("")
    lines.append(
        f"  {'rule':<28} {'weight':>6} {'seen':>5} {'leading':>7} "
        f"{'deciding':>8} {'points':>7}  share"
    )
    positive_total = report.positive_total or 1
    for entry in report.ranked():
        share = (
            f"{entry.points / positive_total:>6.1%}"
            if entry.points > 0
            else "     -"
        )
        marker = " (demotion)" if entry.is_demotion else ""
        lines.append(
            f"  {entry.rule:<28} {entry.weight:>6} {entry.appearances:>5} "
            f"{entry.leading:>7} {entry.deciding:>8} {entry.points:>7}  {share}{marker}"
        )
    lines.append("")

    deciders = report.deciding_rules()
    if deciders:
        lines.append(
            "Rules that actually decide what you see: "
            + ", ".join(entry.rule for entry in deciders[:8])
            + (" ..." if len(deciders) > 8 else "")
            + "."
        )
        lines.append("")
    chatter = [
        entry
        for entry in report.ranked()
        if entry.appearances >= 20 and not entry.deciding and entry.weight > 0
    ]
    if chatter:
        lines.append(
            "Rules that add points without deciding anything on this corpus: "
            + ", ".join(entry.rule for entry in chatter[:8])
            + ". They may still matter at a different threshold."
        )
        lines.append("")
    demotions = [entry for entry in report.ranked() if entry.is_demotion and entry.appearances]
    if demotions:
        suppressed = sum(entry.points for entry in demotions)
        lines.append(
            f"Demotions removed {abs(suppressed)} point(s) across "
            f"{sum(entry.appearances for entry in demotions)} appearance(s)."
        )
        lines.append("")
    lines.append(
        "Impact is arithmetic over recorded evidence. Use --simulate to test a "
        "weight change before making one."
    )
    return "\n".join(lines)


__all__ = [
    "ImpactReport",
    "RuleImpact",
    "render_impact",
    "rule_impact",
]
