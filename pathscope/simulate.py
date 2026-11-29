"""Weight simulation (``--simulate CHANGES``).

Changing a rule weight is a guess unless you can see what it does. Deducting a
rule's share from recorded findings is tempting and wrong: evidence is capped at
100, demotions can take a score to zero, and removing the *leading* rule changes
which rule is primary. So this module does the honest thing -- it **re-analyses**
the same requests under the modified rule book.

    pathscope -i capture.har --simulate "name-weak=-10,value-absolute=+5"

Output is a before/after table: candidates, high/medium/low counts, and which
findings moved. The real report is printed unchanged and the exit code is
untouched, so `--simulate` is safe to run inside a pipeline.

The syntax is deliberately small:

    name-weak=-10             set a weight
    name-weak=off             disable the rule entirely
    name-weak=default         restore the registry default
    name-weak=-10,value-absolute=5

Commas separate changes; a bare ``+5`` or ``5`` both mean "add five".
"""

from __future__ import annotations

from dataclasses import dataclass, field, replace
from typing import Dict, List, Optional, Sequence, Tuple

from .detector import AnalysisOptions, Report
from .heuristics import canonical_name
from .textutil import display_location
from .rules import (
    DEFAULT_BOOK,
    DEMOTION_PREFIX,
    MAX_WEIGHT,
    MIN_WEIGHT,
    RULE_INDEX,
    RuleBook,
    normalize_rule_id,
)


class SimulationError(ValueError):
    """Raised when a simulation spec cannot be parsed or is invalid."""


@dataclass(frozen=True)
class Change:
    """One requested rule change."""

    rule: str
    kind: str  # set | off | default
    value: int = 0

    def describe(self) -> str:
        before = DEFAULT_BOOK.default_weight(self.rule)
        if self.kind == "off":
            return f"{self.rule}: {before} -> disabled"
        if self.kind == "default":
            return f"{self.rule}: {before} (default)"
        return f"{self.rule}: {before} -> {self.value}"


def parse_changes(spec: str) -> List[Change]:
    """Parse ``"a=-10,b=off,c=default"`` into validated changes."""
    if not spec or not spec.strip():
        raise SimulationError("--simulate needs at least one change, e.g. name-weak=-10")
    changes: List[Change] = []
    seen: Dict[str, int] = {}
    for index, piece in enumerate(spec.split(","), start=1):
        text = piece.strip()
        if not text:
            continue
        if "=" not in text:
            raise SimulationError(
                f"change #{index} '{text}' has no '=': use rule=weight, rule=off "
                "or rule=default"
            )
        raw_rule, raw_value = text.split("=", 1)
        rule = normalize_rule_id(raw_rule.strip())
        if rule not in RULE_INDEX:
            raise SimulationError(
                f"unknown rule '{raw_rule.strip()}' (see --list-rules)"
            )
        if rule in seen:
            raise SimulationError(
                f"rule '{rule}' is changed twice (#{seen[rule]} and #{index}); "
                "one change per rule keeps the result unambiguous"
            )
        seen[rule] = index
        value = raw_value.strip().lower()
        if value in ("off", "disable", "disabled", "0", "false"):
            changes.append(Change(rule=rule, kind="off"))
            continue
        if value in ("default", "reset"):
            changes.append(Change(rule=rule, kind="default"))
            continue
        try:
            weight = int(value, 10)
        except ValueError:
            raise SimulationError(
                f"weight for '{rule}' must be an integer, 'off' or 'default', "
                f"got '{raw_value.strip()}'"
            ) from None
        if not MIN_WEIGHT <= weight <= MAX_WEIGHT:
            raise SimulationError(
                f"weight for '{rule}' must be between {MIN_WEIGHT} and {MAX_WEIGHT}"
            )
        if rule.startswith(DEMOTION_PREFIX) and weight > 0:
            raise SimulationError(
                f"'{rule}' is a demotion rule and may not have a positive weight"
            )
        changes.append(Change(rule=rule, kind="set", value=weight))
    if not changes:
        raise SimulationError("--simulate contained no usable changes")
    return changes


def build_book(changes: Sequence[Change], base: Optional[RuleBook] = None) -> RuleBook:
    """Apply ``changes`` on top of ``base`` (default: the registry default)."""
    base = base or DEFAULT_BOOK
    weights: Dict[str, int] = {}
    disabled = set(base.disabled)
    for change in changes:
        if change.kind == "off":
            disabled.add(change.rule)
            continue
        disabled.discard(change.rule)
        if change.kind == "default":
            weights[change.rule] = DEFAULT_BOOK.default_weight(change.rule)
        else:
            weights[change.rule] = change.value
    merged = dict(base.weights)
    merged.update(weights)
    return RuleBook(weights=merged, disabled=frozenset(disabled), source="simulation")


@dataclass
class Move:
    """One finding whose score or status changed."""

    host: str
    resource: str
    parameter: str
    location: str
    before: int
    after: int

    @property
    def delta(self) -> int:
        return self.after - self.before

    def describe(self) -> str:
        sign = f"{self.delta:+d}"
        return (
            f"{display_location(self.host, self.resource)} "
            f"[{self.location}] {self.parameter}: "
            f"{self.before} -> {self.after} ({sign})"
        )

    def as_dict(self) -> Dict[str, object]:
        return {
            "host": self.host,
            "resource": self.resource,
            "parameter": self.parameter,
            "location": self.location,
            "before": self.before,
            "after": self.after,
            "delta": self.delta,
        }


@dataclass
class Simulation:
    """The result of running the corpus twice."""

    changes: List[Change] = field(default_factory=list)
    before: Optional[Report] = None
    after: Optional[Report] = None
    moved: List[Move] = field(default_factory=list)
    appeared: List[str] = field(default_factory=list)
    disappeared: List[str] = field(default_factory=list)

    def counts(self, report: Optional[Report]) -> Dict[str, int]:
        if report is None:
            return {"total": 0, "high": 0, "medium": 0, "low": 0}
        confidence = report.confidence_counts
        return {
            "total": report.candidate_count,
            "high": confidence.get("high", 0),
            "medium": confidence.get("medium", 0),
            "low": confidence.get("low", 0),
        }

    def as_dict(self) -> Dict[str, object]:
        return {
            "changes": [
                {"rule": change.rule, "kind": change.kind, "value": change.value}
                for change in self.changes
            ],
            "before": self.counts(self.before),
            "after": self.counts(self.after),
            "moved": [move.as_dict() for move in self.moved],
            "appeared": list(self.appeared),
            "disappeared": list(self.disappeared),
        }


def _key(finding) -> Tuple[str, str, str, str]:
    return (
        finding.host.lower(),
        finding.resource,
        finding.location,
        canonical_name(finding.parameter),
    )


def simulate(
    requests,
    options: AnalysisOptions,
    changes: Sequence[Change],
) -> Simulation:
    """Analyse ``requests`` under the original and modified rule books."""
    from .detector import analyze_requests

    before = analyze_requests(requests, options)
    new_book = build_book(changes, base=options.book)
    simulated_options = replace(options, book=new_book)
    after = analyze_requests(requests, simulated_options)

    result = Simulation(changes=list(changes), before=before, after=after)
    before_by_key = {_key(finding): finding for finding in before.findings}
    after_by_key = {_key(finding): finding for finding in after.findings}
    for key, old in before_by_key.items():
        new = after_by_key.get(key)
        if new is None:
            result.disappeared.append(
                f"{display_location(old.host, old.resource)} "
                f"[{old.location}] {old.parameter}"
            )
        elif new.score != old.score:
            result.moved.append(
                Move(
                    host=old.host,
                    resource=old.resource,
                    parameter=old.parameter,
                    location=old.location,
                    before=old.score,
                    after=new.score,
                )
            )
    for key, new in after_by_key.items():
        if key not in before_by_key:
            result.appeared.append(
                f"{display_location(new.host, new.resource)} "
                f"[{new.location}] {new.parameter}"
            )
    result.moved.sort(key=lambda move: (-abs(move.delta), move.host, move.parameter))
    result.appeared.sort()
    result.disappeared.sort()
    return result


def render_simulation(result: Simulation) -> str:
    """``--simulate`` as text."""
    lines = ["PathScope weight simulation", "=" * 84]
    lines.append("Nothing below was applied: the report above used the real rule book.")
    lines.append("")
    lines.append("Changes")
    for change in result.changes:
        lines.append(f"  {change.describe()}")
    lines.append("")

    before = result.counts(result.before)
    after = result.counts(result.after)

    def row(label: str, old: int, new: int) -> str:
        delta = new - old
        sign = f"{delta:+d}" if delta else "0"
        return f"  {label:<10} {old:>5}  ->  {new:<5} {sign:>5}"

    lines.append("Candidates")
    lines.append(
        f"  {'':<10} {'before':>5}      {'after':<5} {'delta':>5}"
    )
    for label in ("total", "high", "medium", "low"):
        lines.append(row(label, before[label], after[label]))
    lines.append("")

    if result.moved:
        lines.append(f"Score changes ({len(result.moved)})")
        for move in result.moved[:20]:
            lines.append(f"  {move.describe()}")
        if len(result.moved) > 20:
            lines.append(f"  ... and {len(result.moved) - 20} more")
        lines.append("")
    if result.appeared:
        lines.append(f"Newly reported ({len(result.appeared)})")
        for item in result.appeared[:10]:
            lines.append(f"  + {item}")
        if len(result.appeared) > 10:
            lines.append(f"  ... and {len(result.appeared) - 10} more")
        lines.append("")
    if result.disappeared:
        lines.append(f"No longer reported ({len(result.disappeared)})")
        for item in result.disappeared[:10]:
            lines.append(f"  - {item}")
        if len(result.disappeared) > 10:
            lines.append(f"  ... and {len(result.disappeared) - 10} more")
        lines.append("")

    if not (result.moved or result.appeared or result.disappeared):
        lines.append(
            "These changes had no effect on this corpus. That is a real answer: "
            "the rules you are editing did not decide anything here."
        )
        lines.append("")
    lines.append(
        "To apply a change, put it in a --rules file. Simulation itself never "
        "writes anything."
    )
    return "\n".join(lines)


__all__ = [
    "Change",
    "Move",
    "Simulation",
    "SimulationError",
    "build_book",
    "parse_changes",
    "render_simulation",
    "simulate",
]
