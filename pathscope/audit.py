"""Suppression audit (``--suppression-audit``).

Every suppression mechanism in PathScope -- baselines, suppression files,
waivers, ledger acceptances -- hides something, and every hiding mechanism rots
in the same three ways:

* **dead** -- it no longer matches anything, because the endpoint was renamed,
  the parameter was removed or the finding changed rule. It is now pure noise
  that looks like coverage;
* **overbroad** -- one entry hides far more than its author meant, usually
  because a waiver named only a host;
* **expired** -- the acceptance outlived the date somebody attached to it.

None of those are visible from a normal run, because a normal run is quiet by
design: suppressed rows are removed before rendering. This module reads the
suppression inputs and says what they are actually doing.

An audit is read-only. It never removes a suppression and never un-hides a
finding; it reports, and a human edits the file.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Dict, List, Optional, Sequence, Set, Tuple

from .detector import Baseline, Finding, Report
from .waivers import WaiverSet, waiver_matches

#: One suppression hiding more than this many findings is called out.
OVERBROAD_THRESHOLD = 10


@dataclass
class EntryUse:
    """How much one suppression entry actually matched."""

    key: str
    label: str
    matched: int = 0
    status: str = "dead"  # live | dead | expired | overbroad

    @property
    def dead(self) -> bool:
        return self.status == "dead"

    def as_dict(self) -> Dict[str, object]:
        return {
            "key": self.key,
            "label": self.label,
            "matched": self.matched,
            "status": self.status,
        }


@dataclass
class AuditReport:
    """Everything the audit found, grouped by suppression source."""

    baseline_entries: List[EntryUse] = field(default_factory=list)
    waiver_entries: List[EntryUse] = field(default_factory=list)
    ledger_entries: List[EntryUse] = field(default_factory=list)
    #: Fingerprints the ledger holds that this run never saw.
    ledger_unmatched: int = 0
    findings_seen: int = 0
    hidden_by_status: Dict[str, int] = field(default_factory=dict)

    @property
    def dead(self) -> List[EntryUse]:
        return [
            entry
            for entry in self.baseline_entries + self.waiver_entries + self.ledger_entries
            if entry.dead
        ]

    @property
    def overbroad(self) -> List[EntryUse]:
        return [
            entry
            for entry in self.baseline_entries + self.waiver_entries + self.ledger_entries
            if entry.status == "overbroad"
        ]

    @property
    def expired(self) -> List[EntryUse]:
        return [
            entry
            for entry in self.baseline_entries + self.waiver_entries + self.ledger_entries
            if entry.status == "expired"
        ]

    def as_dict(self) -> Dict[str, object]:
        return {
            "findings_seen": self.findings_seen,
            "baseline": [entry.as_dict() for entry in self.baseline_entries],
            "waivers": [entry.as_dict() for entry in self.waiver_entries],
            "ledger": [entry.as_dict() for entry in self.ledger_entries],
            "ledger_unmatched": self.ledger_unmatched,
            "dead": len(self.dead),
            "overbroad": len(self.overbroad),
            "expired": len(self.expired),
        }


def audit_baseline(
    findings: Sequence[Finding], baseline: Baseline
) -> List[EntryUse]:
    """Which baseline fingerprints still correspond to something."""
    seen: Set[str] = {finding.fingerprint for finding in findings}
    entries: List[EntryUse] = []
    for fingerprint, note in sorted(baseline.fingerprints.items()):
        label = f"{fingerprint}" + (f" ({note})" if note else "")
        entry = EntryUse(key=fingerprint, label=label)
        if fingerprint in seen:
            entry.matched = 1
            entry.status = "live"
        else:
            entry.status = "dead"
        entries.append(entry)
    return entries


def audit_waivers(
    findings: Sequence[Finding],
    waivers: WaiverSet,
    *,
    today: Optional[str] = None,
) -> List[EntryUse]:
    """How many findings each waiver hides, and what condition it is in."""
    entries: List[EntryUse] = []
    for waiver in waivers.waivers:
        matched = sum(1 for finding in findings if waiver_matches(waiver, finding))
        entry = EntryUse(key=waiver.id, label=waiver.describe())
        entry.matched = matched
        if waiver.expired(today):
            entry.status = "expired"
        elif matched == 0:
            entry.status = "dead"
        elif matched > OVERBROAD_THRESHOLD:
            entry.status = "overbroad"
        else:
            entry.status = "live"
        entries.append(entry)
    return entries


def audit_ledger(
    findings: Sequence[Finding], ledger_reviews: Sequence
) -> Tuple[List[EntryUse], int]:
    """Which ledger reviews still match a finding, and how many match nothing.

    The ledger is keyed by fingerprint, which encodes host, location, parameter,
    rule and resource -- so a renamed parameter or a rule change silently
    orphans the review.
    """
    seen: Set[str] = {finding.fingerprint for finding in findings}
    entries: List[EntryUse] = []
    unmatched = 0
    for review in ledger_reviews:
        fingerprint = getattr(review, "fingerprint", "")
        status = getattr(review, "status", "reviewed")
        entry = EntryUse(
            key=fingerprint,
            label=f"{getattr(review, 'host', '') or '?'} "
            f"{getattr(review, 'parameter', '') or '?'} ({status})",
        )
        if fingerprint in seen:
            entry.matched = 1
            entry.status = "live"
        else:
            unmatched += 1
            entry.status = "dead"
        entries.append(entry)
    return entries, unmatched


def audit(
    report: Report,
    *,
    baseline: Optional[Baseline] = None,
    waivers: Optional[WaiverSet] = None,
    ledger_reviews: Optional[Sequence] = None,
    today: Optional[str] = None,
) -> AuditReport:
    """Audit every suppression input against ``report``'s findings."""
    result = AuditReport(findings_seen=len(report.findings))
    if baseline is not None:
        result.baseline_entries = audit_baseline(report.findings, baseline)
    if waivers is not None:
        result.waiver_entries = audit_waivers(report.findings, waivers, today=today)
    if ledger_reviews is not None:
        result.ledger_entries, result.ledger_unmatched = audit_ledger(
            report.findings, ledger_reviews
        )
    for finding in report.findings:
        status = finding.status or "new"
        result.hidden_by_status[status] = result.hidden_by_status.get(status, 0) + 1
    return result


def render_audit(result: AuditReport) -> str:
    """``--suppression-audit`` as text."""
    lines = ["PathScope suppression audit", "=" * 84]
    lines.append(
        f"Audited against {result.findings_seen} finding(s) in this run "
        f"(before any suppression is applied)."
    )
    lines.append("")

    sections = (
        ("Baseline / suppression files", result.baseline_entries),
        ("Waivers", result.waiver_entries),
        ("Ledger reviews", result.ledger_entries),
    )
    any_entries = False
    for title, entries in sections:
        if not entries:
            continue
        any_entries = True
        lines.append(f"{title} ({len(entries)})")
        for entry in entries:
            marker = {
                "live": "live     ",
                "dead": "DEAD     ",
                "expired": "EXPIRED  ",
                "overbroad": "OVERBROAD",
            }.get(entry.status, entry.status)
            lines.append(
                f"  [{marker}] {entry.label}  -- matched {entry.matched} finding(s)"
            )
        lines.append("")

    if not any_entries:
        lines.append("No baselines, waivers or ledger reviews were supplied.")
        lines.append("")

    dead = result.dead
    overbroad = result.overbroad
    expired = result.expired

    lines.append("Summary")
    lines.append(f"  live       : {len(result.baseline_entries) + len(result.waiver_entries) + len(result.ledger_entries) - len(dead) - len(overbroad) - len(expired)}")
    lines.append(f"  dead       : {len(dead)}")
    lines.append(f"  overbroad  : {len(overbroad)}")
    lines.append(f"  expired    : {len(expired)}")
    lines.append("")

    if dead:
        lines.append(
            "Dead entries are the dangerous ones: they look like coverage in a "
            "review and hide nothing in a run. Delete them, or re-point them at "
            "the finding that replaced them."
        )
        lines.append("")
    if overbroad:
        lines.append(
            f"An entry matching more than {OVERBROAD_THRESHOLD} findings is "
            "usually an accident (a waiver that named only a host). Narrow it "
            "to a path or a parameter."
        )
        lines.append("")
    if expired:
        lines.append(
            "Expired entries no longer hide anything. Either renew them with a "
            "new date and a reason, or remove them and fix the finding."
        )
        lines.append("")
    if not (dead or overbroad or expired):
        lines.append("Every suppression still matches something it was meant to hide.")
        lines.append("")

    lines.append(
        "Suppressions are decisions with a shelf life. An audit is not a cleanup "
        "tool: nothing here is removed automatically."
    )
    return "\n".join(lines)


__all__ = [
    "AuditReport",
    "EntryUse",
    "OVERBROAD_THRESHOLD",
    "audit",
    "audit_baseline",
    "audit_ledger",
    "audit_waivers",
    "render_audit",
]
