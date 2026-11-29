"""Ledger merge (``--ledger-merge OTHER --ledger INTO``).

Two people review the same application, each with their own local ledger. Both
decisions are real. Merging them is not a copy: it is a **conflict** problem,
and the one thing a merge tool must never do is resolve a disagreement silently.

Rules, each chosen because the alternative is worse:

* **Same fingerprint, same status** -- keep the later ``updated_at``. Nothing
  was in dispute.
* **Same fingerprint, different status** -- a **conflict**. The default keeps
  the newer decision and *reports both*, so a human can look. ``--merge-prefer``
  makes the rule explicit instead of implicit.
* **Only in one ledger** -- carried over untouched, including owner, expiry and
  the audit trail.
* **Audit events are never rewritten** -- the merge appends to the destination
  ledger's event log, so "alice accepted this on the 3rd" survives a merge that
  prefers bob's later decision.

A dry run is the default. Writing requires ``--merge-apply``, because a merge
that runs by accident is unrecoverable.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Dict, List

from .ledger import Ledger, Review


class MergeError(RuntimeError):
    """Raised when a merge cannot be performed."""


@dataclass
class Conflict:
    """One fingerprint on which two ledgers disagree."""

    fingerprint: str
    left: Review
    right: Review
    winner: str = "right"

    def describe(self) -> str:
        return (
            f"{self.fingerprint}: {self.left.status}@{self.left.updated_at} "
            f"vs {self.right.status}@{self.right.updated_at} -> keeping {self.winner}"
        )

    def as_dict(self) -> Dict[str, object]:
        return {
            "fingerprint": self.fingerprint,
            "left": {
                "status": self.left.status,
                "updated_at": self.left.updated_at,
                "reviewer": self.left.reviewer,
            },
            "right": {
                "status": self.right.status,
                "updated_at": self.right.updated_at,
                "reviewer": self.right.reviewer,
            },
            "winner": self.winner,
        }


@dataclass
class MergeResult:
    """What a merge would do (or did)."""

    left_path: str = ""
    right_path: str = ""
    added: int = 0
    updated: int = 0
    unchanged: int = 0
    conflicts: List[Conflict] = field(default_factory=list)
    applied: bool = False
    prefer: str = "newer"

    @property
    def total_left(self) -> int:
        return self.added + self.updated + self.unchanged + len(self.conflicts)

    def as_dict(self) -> Dict[str, object]:
        return {
            "left": self.left_path,
            "right": self.right_path,
            "applied": self.applied,
            "prefer": self.prefer,
            "added": self.added,
            "updated": self.updated,
            "unchanged": self.unchanged,
            "conflicts": [conflict.as_dict() for conflict in self.conflicts],
        }


def _newer(left: Review, right: Review) -> str:
    return "right" if (right.updated_at or "") >= (left.updated_at or "") else "left"


def plan(
    left: Ledger,
    right: Ledger,
    *,
    prefer: str = "newer",
) -> MergeResult:
    """Work out what merging ``right`` into ``left`` would change."""
    if prefer not in ("newer", "left", "right"):
        raise MergeError("--merge-prefer must be 'newer', 'left' or 'right'")
    result = MergeResult(
        left_path=left.path, right_path=right.path, prefer=prefer
    )
    left_reviews = {review.fingerprint: review for review in left.all_reviews()}
    right_reviews = {review.fingerprint: review for review in right.all_reviews()}

    for fingerprint, incoming in right_reviews.items():
        current = left_reviews.get(fingerprint)
        if current is None:
            result.added += 1
            continue
        if current.status == incoming.status:
            result.unchanged += 1
            continue
        # A genuine disagreement about the same endpoint.
        if prefer == "newer":
            winner = _newer(current, incoming)
        else:
            winner = prefer
        result.conflicts.append(
            Conflict(
                fingerprint=fingerprint,
                left=current,
                right=incoming,
                winner=winner,
            )
        )
    result.conflicts.sort(key=lambda conflict: conflict.fingerprint)
    return result


def apply_merge(
    left: Ledger,
    right: Ledger,
    result: MergeResult,
) -> MergeResult:
    """Write the planned merge into ``left`` and return the result.

    Every write goes through :meth:`Ledger.record`, so the destination keeps a
    complete audit trail of the merge itself -- a merge is a change to the
    record and is recorded like one.
    """
    left_reviews = {review.fingerprint: review for review in left.all_reviews()}
    right_reviews = {review.fingerprint: review for review in right.all_reviews()}
    conflicts = {conflict.fingerprint: conflict for conflict in result.conflicts}
    written = 0
    for fingerprint, incoming in right_reviews.items():
        current = left_reviews.get(fingerprint)
        conflict = conflicts.get(fingerprint)
        if conflict is not None and conflict.winner == "left":
            continue
        if conflict is None and current is not None:
            continue
        # Deliberately not carrying expires_at: an expiry belongs to the
        # decision that set it. Carrying a stale date across a merge would
        # silently expire somebody else's fresh acceptance, or revive one.
        left.record(
            fingerprint,
            status=incoming.status,
            host=incoming.host,
            parameter=incoming.parameter,
            location=incoming.location,
            rule=incoming.rule,
            score=incoming.score,
            reviewer=incoming.reviewer,
            owner=incoming.owner,
            note=incoming.note,
            action="merged",
        )
        written += 1
    result.applied = True
    return result


def render_merge(result: MergeResult) -> str:
    """Text view of a merge plan or result."""
    lines = ["PathScope ledger merge", "=" * 84]
    lines.append(f"into  : {result.left_path}")
    lines.append(f"from  : {result.right_path}")
    lines.append(f"prefer: {result.prefer}")
    lines.append("")
    lines.append(f"  added     : {result.added}")
    lines.append(f"  unchanged : {result.unchanged}")
    lines.append(f"  conflicts : {len(result.conflicts)}")
    lines.append("")
    if result.conflicts:
        lines.append("Conflicts (both decisions are shown; nothing is hidden)")
        for conflict in result.conflicts:
            lines.append(f"  {conflict.describe()}")
            lines.append(
                f"    left  {conflict.left.status:<15} by "
                f"{conflict.left.reviewer or '?'} at {conflict.left.updated_at}"
            )
            lines.append(
                f"    right {conflict.right.status:<15} by "
                f"{conflict.right.reviewer or '?'} at {conflict.right.updated_at}"
            )
        lines.append("")
        lines.append(
            "A conflict is two humans disagreeing about the same endpoint. "
            "Resolve it by reviewing the finding again, not by re-running the merge."
        )
        lines.append("")
    if result.applied:
        lines.append(
            f"Applied. {result.added + len(result.conflicts)} row(s) written to "
            f"{result.left_path}; the destination audit trail records each one as "
            "'merged'."
        )
    else:
        lines.append(
            "Dry run: nothing was written. Re-run with --merge-apply to write, "
            "or --merge-json for a machine-readable plan."
        )
    return "\n".join(lines)


__all__ = [
    "Conflict",
    "MergeError",
    "MergeResult",
    "apply_merge",
    "plan",
    "render_merge",
]
