"""Owner assignment (``--assign-owners a,b,c`` / ``--assign-by host``).

The review queue orders work. This says **whose** work it is, and writes one
Markdown slice per owner so a team can split a review without a meeting.

Assignment is a **rendezvous hash**: each finding is hashed with each owner and
the owner with the highest score wins. That has three properties a round-robin
does not:

* **deterministic** -- the same finding goes to the same owner on every machine,
  so re-running does not reshuffle a review that is already half done;
* **stable under growth** -- adding findings does not move any existing one;
* **stable under team growth** -- adding an owner only takes a share of the
  existing findings proportional to the new capacity, instead of reassigning
  everything, which is what makes round-robin unusable in practice.

Shares are not forced to be equal. A rendezvous hash is proportional in
expectation, not exactly, and forcing exact balance would break both of the
stability properties above. The output reports the actual split so an uneven
result visible.
"""

from __future__ import annotations

import hashlib
import os
import re
from dataclasses import dataclass, field
from typing import Dict, List, Sequence

from .detector import Finding
from .textutil import display_location

#: Guard against a runaway export.
MAX_OWNERS = 200
MAX_ASSIGNMENTS = 20000

_ASSIGN_BY = ("host", "foundry", "parameter", "rule", "path")
_UNSAFE = re.compile(r"[^A-Za-z0-9._-]+")


class AssignError(ValueError):
    """Raised when owners or the assignment strategy are not usable."""


@dataclass(frozen=True)
class Assignment:
    """One finding and the owner it belongs to."""

    owner: str
    finding: Finding

    @property
    def label(self) -> str:
        return (
            f"{display_location(self.finding.host, self.finding.resource)} "
            f"[{self.finding.location}] {self.finding.parameter}"
        )


@dataclass
class Distribution:
    """The assignment result, grouped by owner."""

    by_owner: Dict[str, List[Assignment]] = field(default_factory=dict)
    strategy: str = "host"

    @property
    def owners(self) -> List[str]:
        return sorted(self.by_owner)

    @property
    def total(self) -> int:
        return sum(len(items) for items in self.by_owner.values())

    def counts(self) -> Dict[str, int]:
        return {owner: len(self.by_owner[owner]) for owner in self.owners}

    def as_dict(self) -> Dict[str, object]:
        return {
            "strategy": self.strategy,
            "total": self.total,
            "counts": self.counts(),
            "owners": {
                owner: [
                    {
                        "host": item.finding.host,
                        "resource": item.finding.resource,
                        "parameter": item.finding.parameter,
                        "location": item.finding.location,
                        "score": item.finding.score,
                    }
                    for item in items
                ]
                for owner, items in sorted(self.by_owner.items())
            },
        }


def parse_owners(spec: str) -> List[str]:
    """Parse ``"a,b,c"`` into a unique, validated owner list."""
    if not spec or not spec.strip():
        raise AssignError("--assign-owners needs at least one name")
    owners: List[str] = []
    for piece in spec.split(","):
        name = piece.strip()
        if not name:
            continue
        if len(name) > 64:
            raise AssignError(f"owner name '{name[:20]}...' is longer than 64 characters")
        if not re.match(r"^[A-Za-z0-9@._-]+$", name):
            raise AssignError(
                f"owner '{name}' may only contain letters, digits, @ . _ - "
                "(it becomes a filename)"
            )
        if name.lower() in {owner.lower() for owner in owners}:
            raise AssignError(f"owner '{name}' is listed twice")
        owners.append(name)
    if not owners:
        raise AssignError("--assign-owners contained no usable names")
    if len(owners) > MAX_OWNERS:
        raise AssignError(f"{len(owners)} owners (limit {MAX_OWNERS})")
    return owners


def _key(finding: Finding, strategy: str) -> str:
    if strategy == "parameter":
        return finding.parameter.lower()
    if strategy == "rule":
        return finding.rule
    if strategy == "path":
        return finding.resource or "/"
    return finding.host.lower()


def _score(owner: str, key: str, salt: str) -> int:
    material = f"{salt}\x1f{owner.lower()}\x1f{key}"
    return int.from_bytes(
        hashlib.sha256(material.encode("utf-8", "surrogatepass")).digest()[:8], "big"
    )


def choose(owners: Sequence[str], key: str, salt: str = "pathscope") -> str:
    """Rendezvous hash: the owner that scores highest for this key."""
    if not owners:
        raise AssignError("no owners to choose from")
    return max(owners, key=lambda owner: (_score(owner, key, salt), owner))


def assign(
    findings: Sequence[Finding],
    owners: Sequence[str],
    *,
    strategy: str = "host",
    salt: str = "pathscope",
) -> Distribution:
    """Assign findings to owners, keeping each stratum on one owner."""
    if strategy not in _ASSIGN_BY:
        raise AssignError(
            f"unknown --assign-by '{strategy}' (choose from {', '.join(_ASSIGN_BY)})"
        )
    if len(findings) > MAX_ASSIGNMENTS:
        raise AssignError(
            f"{len(findings)} findings (limit {MAX_ASSIGNMENTS}); use "
            "--assign-limit or cluster first"
        )
    # One owner per stratum, so nobody shares half of a host's review with
    # somebody else who would reach a different conclusion about the same code.
    stratum_owner: Dict[str, str] = {}
    distribution = Distribution(strategy=strategy)
    for finding in findings:
        key = _key(finding, strategy)
        owner = stratum_owner.get(key)
        if owner is None:
            owner = choose(owners, key, salt)
            stratum_owner[key] = owner
        distribution.by_owner.setdefault(owner, []).append(Assignment(owner, finding))
    return distribution


def _slug(text: str) -> str:
    cleaned = _UNSAFE.sub("-", text).strip("-.")
    return (cleaned or "owner")[:60]


def render_distribution(distribution: Distribution) -> str:
    """``--assign-owners`` as text."""
    lines = ["PathScope owner assignment", "=" * 84]
    if not distribution.total:
        lines.append("No open candidates to assign.")
        return "\n".join(lines)
    lines.append(
        f"{distribution.total} finding(s) across {len(distribution.owners)} "
        f"owner(s), grouped by {distribution.strategy}."
    )
    lines.append("")
    counts = distribution.counts()
    total = distribution.total or 1
    for owner in distribution.owners:
        share = counts[owner] / total
        bar = "#" * max(0, int(round(share * 30)))
        lines.append(f"  {owner:<24} {counts[owner]:>5}  {share:>6.1%}  {bar}")
    lines.append("")
    lines.append(
        "Assignment uses a rendezvous hash: adding an owner takes a proportional "
        "share instead of reshuffling every finding, and adding findings never "
        "moves an existing one."
    )
    lines.append(
        "Shares are proportional in expectation, not forced equal -- exact "
        "balance would break both of those properties."
    )
    return "\n".join(lines)


def render_owner_slice(owner: str, assignments: Sequence[Assignment]) -> str:
    """One owner's Markdown worklist."""
    from .report import DISCLAIMER

    lines = [f"# PathScope worklist: {owner}", ""]
    lines.append(f"*{DISCLAIMER}*")
    lines.append("")
    if not assignments:
        lines.append("Nothing assigned.")
        return "\n".join(lines) + "\n"
    total_score = sum(item.finding.score for item in assignments)
    lines.append(f"{len(assignments)} candidate(s), total score {total_score}.")
    lines.append("")
    lines.append("| score | confidence | host | resource | parameter | location |")
    lines.append("|---:|---|---|---|---|---|")
    for item in sorted(assignments, key=lambda a: -a.finding.score):
        finding = item.finding
        lines.append(
            f"| {finding.score} | {finding.confidence} | {finding.host} | "
            f"{finding.resource} | `{finding.parameter}` | {finding.location} |"
        )
    lines.append("")
    lines.append("## Recording decisions")
    lines.append("")
    lines.append("```sh")
    lines.append(
        "pathscope -i capture.har --ledger reviews.db --ledger-mark-all \\\n"
        f"          --ledger-status accepted --reviewer {owner}"
    )
    lines.append("```")
    lines.append("")
    lines.append(f"{len(assignments)} fingerprint(s):")
    lines.append("")
    for item in sorted(assignments, key=lambda a: a.finding.parameter):
        lines.append(f"- `{item.finding.fingerprint}` {item.label}")
    return "\n".join(lines) + "\n"


def write_slices(directory: str, distribution: Distribution) -> List[str]:
    """Write one Markdown file per owner, plus an index."""
    try:
        os.makedirs(directory, exist_ok=True)
    except OSError as exc:
        raise AssignError(f"cannot create '{directory}': {exc.strerror or exc}") from exc
    written: List[str] = []
    for owner in distribution.owners:
        target = os.path.join(directory, f"{_slug(owner)}.md")
        try:
            with open(target, "w", encoding="utf-8", newline="\n") as handle:
                handle.write(render_owner_slice(owner, distribution.by_owner[owner]))
        except OSError as exc:
            raise AssignError(f"cannot write '{target}': {exc.strerror or exc}") from exc
        written.append(target)
    index = os.path.join(directory, "INDEX.md")
    counts = distribution.counts()
    lines = [
        "# PathScope assignment",
        "",
        f"{distribution.total} finding(s) across {len(counts)} owner(s), "
        f"grouped by {distribution.strategy}.",
        "",
        "| owner | candidates | worklist |",
        "|---|---:|---|",
    ]
    for owner in distribution.owners:
        lines.append(
            f"| {owner} | {counts[owner]} | [`{_slug(owner)}.md`]({_slug(owner)}.md) |"
        )
    lines.append("")
    try:
        with open(index, "w", encoding="utf-8", newline="\n") as handle:
            handle.write("\n".join(lines) + "\n")
    except OSError as exc:
        raise AssignError(f"cannot write '{index}': {exc.strerror or exc}") from exc
    written.append(index)
    return written


__all__ = [
    "Assignment",
    "AssignError",
    "Distribution",
    "MAX_ASSIGNMENTS",
    "MAX_OWNERS",
    "assign",
    "choose",
    "parse_owners",
    "render_distribution",
    "render_owner_slice",
    "write_slices",
]
