"""Prioritised review queue (``--queue``).

PathScope already sorts by score. That is not a review order: the highest-scoring
row may be the one a human already rejected, and the tenth may be the only
unreviewed one. A queue is the answer to "what should I look at *next*", which
needs three inputs the score alone does not carry:

* **score** -- how much evidence there is,
* **novelty** -- whether a human has already decided this,
* **leverage** -- how many concrete endpoints a decision here would cover.

The third matters because of clustering: accepting one family of forty rows is
worth more than deciding a singleton. The queue never decides anything; it only
orders work.

Nothing here reads a value. It reads scores, statuses, families and ledger
decisions.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Dict, List, Optional, Sequence, Tuple

from .detector import Finding
from .families import Family, cluster

#: Weights for the queue score. They are stated in the output so the ordering
#: is auditable rather than mysterious.
SCORE_WEIGHT = 0.55
LEVERAGE_WEIGHT = 0.30
CONFIDENCE_WEIGHT = 0.15

CONFIDENCE_VALUE = {"high": 1.0, "medium": 0.7, "low": 0.4}

#: Statuses that mean "a human has already decided"; they never enter the queue.
SETTLED = ("known", "reviewed")


class QueueError(ValueError):
    """Raised when a queue cannot be built."""


@dataclass
class QueueItem:
    """One row of the queue: a family to decide, with its reasoning."""

    position: int
    family: Family
    priority: float
    novelty: str
    reasons: List[str] = field(default_factory=list)

    @property
    def finding(self) -> Finding:
        return self.family.best

    def as_dict(self) -> Dict[str, object]:
        return {
            "position": self.position,
            "priority": round(self.priority, 3),
            "novelty": self.novelty,
            "host": self.family.host,
            "route": self.family.route,
            "parameter": self.family.parameter,
            "location": self.finding.location,
            "score": self.family.score,
            "confidence": self.family.confidence,
            "candidates": self.family.count,
            "occurrences": self.family.occurrences,
            "reasons": list(self.reasons),
            "fingerprints": [member.fingerprint for member in self.family.members],
        }


def _leverage(family: Family, ceiling: int) -> float:
    """0..1: how many endpoints a single decision on this family would cover."""
    if ceiling <= 1:
        return 1.0 if family.count > 1 or family.occurrences > 1 else 0.5
    raw = max(family.count, 1) / ceiling
    return min(1.0, raw)


def build_queue(
    findings: Sequence[Finding],
    *,
    limit: int = 0,
    include_known: bool = False,
    families: Optional[Sequence[Family]] = None,
) -> List[QueueItem]:
    """Order unreviewed work. ``limit`` 0 means every family."""
    if limit < 0:
        raise QueueError("queue limit must be 0 (all) or a positive number")

    pending: List[Finding] = []
    for finding in findings:
        if not include_known and finding.status in SETTLED:
            continue
        pending.append(finding)
    if not pending:
        return []

    grouped = list(families) if families is not None else cluster(pending)
    # A family built from a wider set can contain settled rows; keep only the
    # part of it that is still open.
    open_rows: List[Family] = []
    for family in grouped:
        members = [
            member
            for member in family.members
            if include_known or member.status not in SETTLED
        ]
        if not members:
            continue
        if len(members) != len(family.members):
            trimmed = Family(
                key=family.key,
                host=family.host,
                route=family.route,
                parameter=family.parameter,
                members=members,
            )
            open_rows.append(trimmed)
        else:
            open_rows.append(family)
    if not open_rows:
        return []

    ceiling = max(len(family.members) for family in open_rows)
    scored: List[Tuple[float, Family, str, List[str]]] = []
    for family in open_rows:
        best = family.best
        confidence_value = CONFIDENCE_VALUE.get(family.confidence, 0.4)
        priority = (
            SCORE_WEIGHT * (family.score / 100.0)
            + LEVERAGE_WEIGHT * _leverage(family, ceiling)
            + CONFIDENCE_WEIGHT * confidence_value
        )
        novelty = "open" if all(m.status == "new" for m in family.members) else "partial"
        reasons = []
        reasons.append(f"score {family.score}/100")
        if family.count > 1:
            reasons.append(f"{family.count} endpoint(s) in one family")
        if family.occurrences > family.count:
            reasons.append(f"seen {family.occurrences} time(s)")
        if family.confidence == "high":
            reasons.append("high-confidence evidence")
        if novelty == "partial":
            reasons.append("some rows settled")
        reasons.append(f"primary rule {best.rule}")
        scored.append((priority, family, novelty, reasons))

    scored.sort(
        key=lambda item: (
            -item[0],
            -item[1].score,
            -item[1].count,
            item[1].host,
            item[1].route,
        )
    )
    if limit:
        scored = scored[:limit]
    return [
        QueueItem(
            position=index,
            family=family,
            priority=priority,
            novelty=novelty,
            reasons=reasons,
        )
        for index, (priority, family, novelty, reasons) in enumerate(scored, start=1)
    ]


def render_queue(items: Sequence[QueueItem], settled: int = 0, total: int = 0) -> str:
    """``--queue`` as text."""
    lines = ["PathScope review queue", "=" * 84]
    if not items:
        lines.append("Nothing queued: every candidate is either settled or absent.")
        return "\n".join(lines)
    shown = sum(item.family.count for item in items)
    lines.append(
        f"{len(items)} item(s) covering {shown} candidate(s)"
        + (f" of {total}" if total else "")
        + "."
    )
    if settled:
        lines.append(
            f"{settled} candidate(s) already known/reviewed and left out "
            "(use --queue-all to include them)."
        )
    lines.append("")
    for item in items:
        family = item.family
        lines.append(
            f"  {item.position:>3}. [{family.score:>3}] {family.host}{family.route}"
            f"  [{family.location}] {family.parameter}"
            f"  ({family.confidence}, {family.count} row(s))"
        )
        lines.append(f"       priority {item.priority:.2f}  {item.novelty}  "
                     f"-- {', '.join(item.reasons)}")
    lines.append("")
    lines.append(
        f"Ordering = {SCORE_WEIGHT:.2f}*score + {LEVERAGE_WEIGHT:.2f}*leverage "
        f"+ {CONFIDENCE_WEIGHT:.2f}*confidence. Leverage is how many endpoints "
        "one decision covers."
    )
    lines.append("The queue orders work; it never records a decision.")
    return "\n".join(lines)


def as_dict(items: Sequence[QueueItem]) -> List[Dict[str, object]]:
    return [item.as_dict() for item in items]


__all__ = [
    "CONFIDENCE_VALUE",
    "QueueError",
    "QueueItem",
    "SCORE_WEIGHT",
    "LEVERAGE_WEIGHT",
    "CONFIDENCE_WEIGHT",
    "SETTLED",
    "as_dict",
    "build_queue",
    "render_queue",
]
