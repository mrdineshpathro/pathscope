"""Policy shadow mode (``--policy-shadow FILE``).

Adopting a policy is a one-way door in most pipelines: the first build that
fails it teaches everyone to add an exception. Shadow mode opens the door
halfway. A candidate policy is evaluated against the current run and its verdict
is **reported**, but the exit code stays 0, so a team can watch a proposed gate
for a week before it starts failing builds.

Two policies can be compared at once:

    pathscope -i capture.har --policy current.json --policy-shadow proposed.json

The output says, for each, what it would have failed on and which findings each
rule would have caught -- so the difference between "it fails" and "it fails on
the thing we care about" is visible.

Shadow evaluation is read-only. It never changes ``finding.status``, never
touches the ledger and never affects the real gate.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import List, Optional, Sequence

from .detector import Report
from .policy import Policy, PolicyResult, evaluate


@dataclass
class ShadowResult:
    """One policy, evaluated for information only."""

    policy: Policy
    result: PolicyResult
    label: str = "shadow"

    @property
    def would_fail(self) -> bool:
        return not self.result.passed

    def as_dict(self) -> dict:
        return {
            "label": self.label,
            "would_fail": self.would_fail,
            "violations": list(self.result.violations),
            "counts": dict(self.result.counts),
            "ignored": self.result.ignored,
            "source": self.policy.source,
        }


def evaluate_shadow(report: Report, policy: Policy, label: str = "shadow") -> ShadowResult:
    """Evaluate ``policy`` without changing anything about the report."""
    return ShadowResult(policy=policy, result=evaluate(report, policy), label=label)


def _caught(report: Report, policy: Policy) -> List:
    """Findings the policy would count against the build."""
    from .policy import _eligible

    return [finding for finding in report.findings if _eligible(finding, policy)]


def render_shadow(
    report: Report,
    shadows: Sequence[ShadowResult],
    actual: Optional[ShadowResult] = None,
) -> str:
    """``--policy-shadow`` as text."""
    lines = ["PathScope policy shadow", "=" * 84]
    lines.append(
        "Shadow evaluation reports what a policy would do. It never changes the "
        "exit code."
    )
    lines.append("")

    rows = list(shadows)
    if actual is not None:
        rows = [actual] + rows

    for shadow in rows:
        source = shadow.policy.source or "(inline)"
        verdict = "WOULD FAIL" if shadow.would_fail else "would pass"
        lines.append(f"{shadow.label}: {source}")
        lines.append(f"  verdict : {verdict}")
        counts = shadow.result.counts
        lines.append(
            f"  counted : {counts.get('total', 0)} finding(s) "
            f"(high {counts.get('high', 0)}, medium {counts.get('medium', 0)}, "
            f"low {counts.get('low', 0)})"
        )
        if shadow.result.violations:
            for violation in shadow.result.violations:
                lines.append(f"  violated: {violation}")
        caught = _caught(report, shadow.policy)
        if caught:
            by_rule: dict = {}
            for finding in caught:
                by_rule[finding.rule] = by_rule.get(finding.rule, 0) + 1
            summary = ", ".join(
                f"{rule} x{count}" for rule, count in sorted(by_rule.items(), key=lambda kv: -kv[1])
            )
            lines.append(f"  by rule : {summary}")
            top = sorted(caught, key=lambda f: -f.score)[:5]
            for finding in top:
                lines.append(
                    f"    - {finding.resource} "
                    f"[{finding.location}] {finding.parameter} ({finding.score})"
                )
            if len(caught) > 5:
                lines.append(f"    ... and {len(caught) - 5} more")
        else:
            lines.append("  by rule : nothing counted")
        lines.append("")

    if actual is not None and shadows:
        # A direct comparison is the whole point of shadowing.
        lines.append("Difference")
        for shadow in shadows:
            if shadow.would_fail == actual.would_fail:
                lines.append(
                    f"  {shadow.label}: same verdict as the active policy "
                    f"({'both fail' if shadow.would_fail else 'both pass'})"
                )
            else:
                lines.append(
                    f"  {shadow.label}: would "
                    f"{'fail' if shadow.would_fail else 'pass'} where the active "
                    f"policy {'fails' if actual.would_fail else 'passes'}"
                )
        lines.append("")
    lines.append(
        "Adopt a policy when you are ready for it to fail builds: rerun without "
        "--policy-shadow."
    )
    return "\n".join(lines)


def as_dict(shadows: Sequence[ShadowResult]) -> List[dict]:
    return [shadow.as_dict() for shadow in shadows]


__all__ = [
    "ShadowResult",
    "as_dict",
    "evaluate_shadow",
    "render_shadow",
]
