"""CI policy evaluation for PathScope.

A policy answers one question: *should this run fail the build?* It is
deliberately separate from ``--fail-on-findings`` (which is "any new candidate").

Policy file (JSON, all keys optional)::

    {
      "max_high": 0,
      "max_medium": 5,
      "max_low": 100,
      "max_total": 25,
      "min_score": 40,
      "fail_on_known": false,
      "ignore_rules": ["name-weak"],
      "ignore_hosts": ["static.example.test"]
    }

Evaluation counts only *new* findings unless ``fail_on_known`` is true, so a
saved baseline keeps a pipeline quiet. Every decision is explainable: the
result carries the rule that fired and the numbers behind it.
"""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from typing import Dict, List, Optional, Sequence

from .detector import Finding, Report

#: Keys accepted in a policy file.
POLICY_KEYS = (
    "max_high",
    "max_medium",
    "max_low",
    "max_total",
    "min_score",
    "fail_on_known",
    "fail_on_reviewed",
    "ignore_rules",
    "ignore_hosts",
    "description",
)

DEFAULT_POLICY = "default"


class PolicyError(ValueError):
    """Raised when a policy file is invalid."""


@dataclass
class Policy:
    """A validated CI gate."""

    max_high: Optional[int] = None
    max_medium: Optional[int] = None
    max_low: Optional[int] = None
    max_total: Optional[int] = None
    min_score: int = 0
    fail_on_known: bool = False
    #: When true, findings already decided in the review ledger still count
    #: toward the gate. Off by default: reviewed triage should stop alerting.
    fail_on_reviewed: bool = False
    ignore_rules: Sequence[str] = ()
    ignore_hosts: Sequence[str] = ()
    description: str = ""
    source: str = ""

    # -- construction -----------------------------------------------------
    @classmethod
    def from_payload(cls, payload: object, source: str = "") -> "Policy":
        if payload is None:
            payload = {}
        if not isinstance(payload, dict):
            raise PolicyError("policy must be a JSON object")
        unknown = sorted(set(payload) - set(POLICY_KEYS))
        if unknown:
            raise PolicyError(
                "unknown policy key(s): " + ", ".join(unknown)
                + f" (allowed: {', '.join(POLICY_KEYS)})"
            )
        policy = cls(source=source)
        for key in ("max_high", "max_medium", "max_low", "max_total"):
            if key in payload:
                value = payload[key]
                if isinstance(value, bool) or not isinstance(value, int) or value < 0:
                    raise PolicyError(f"'{key}' must be a non-negative integer")
                setattr(policy, key, value)
        if "min_score" in payload:
            value = payload["min_score"]
            if isinstance(value, bool) or not isinstance(value, int) or not 0 <= value <= 100:
                raise PolicyError("'min_score' must be an integer between 0 and 100")
            policy.min_score = value
        if "fail_on_known" in payload:
            if not isinstance(payload["fail_on_known"], bool):
                raise PolicyError("'fail_on_known' must be true or false")
            policy.fail_on_known = payload["fail_on_known"]
        if "fail_on_reviewed" in payload:
            if not isinstance(payload["fail_on_reviewed"], bool):
                raise PolicyError("'fail_on_reviewed' must be true or false")
            policy.fail_on_reviewed = payload["fail_on_reviewed"]
        for key in ("ignore_rules", "ignore_hosts"):
            if key in payload:
                value = payload[key]
                if not isinstance(value, list) or not all(isinstance(x, str) for x in value):
                    raise PolicyError(f"'{key}' must be an array of strings")
                if len(value) > 200:
                    raise PolicyError(f"'{key}' may contain at most 200 entries")
                setattr(policy, key, [item.strip() for item in value if item.strip()])
        if "description" in payload:
            if not isinstance(payload["description"], str):
                raise PolicyError("'description' must be a string")
            policy.description = payload["description"][:200]
        return policy

    # -- queries ----------------------------------------------------------
    def is_empty(self) -> bool:
        return (
            self.max_high is None
            and self.max_medium is None
            and self.max_low is None
            and self.max_total is None
            and self.min_score == 0
        )

    def describe(self) -> str:
        parts: List[str] = []
        for key in ("max_high", "max_medium", "max_low", "max_total"):
            value = getattr(self, key)
            if value is not None:
                parts.append(f"{key}={value}")
        if self.min_score:
            parts.append(f"min_score={self.min_score}")
        if self.fail_on_known:
            parts.append("fail_on_known=true")
        if self.ignore_rules:
            parts.append("ignore_rules=" + ",".join(self.ignore_rules))
        if self.ignore_hosts:
            parts.append("ignore_hosts=" + ",".join(self.ignore_hosts))
        return "; ".join(parts) or "no limits"


@dataclass
class PolicyResult:
    """Outcome of applying a policy to one report."""

    passed: bool
    violations: List[str] = field(default_factory=list)
    counts: Dict[str, int] = field(default_factory=dict)
    policy: Optional[Policy] = None
    ignored: int = 0

    @property
    def exit_code(self) -> int:
        return 0 if self.passed else 1

    def describe(self) -> str:
        if self.passed:
            return "policy passed"
        return "policy failed: " + "; ".join(self.violations)


def _eligible(finding: Finding, policy: Policy) -> bool:
    if policy.ignore_rules and finding.rule in policy.ignore_rules:
        return False
    if policy.ignore_hosts and finding.host in policy.ignore_hosts:
        return False
    if policy.min_score and finding.score < policy.min_score:
        return False
    if finding.status == "known" and not policy.fail_on_known:
        return False
    # A ledger decision is a human saying "stop showing me this". It should stop
    # the gate too, unless the policy explicitly asks to keep failing on it.
    if finding.status == "reviewed" and not policy.fail_on_reviewed:
        return False
    # A waiver exists for exactly one reason: to stop this gate from failing on
    # an accepted risk. Honouring it conditionally would make it decorative.
    # `fail_on_reviewed` deliberately does not re-enable waivers -- a waiver is
    # a declared, owned, usually time-limited exception, not a review note.
    if finding.status == "waived":
        return False
    return True


def evaluate(report: Report, policy: Policy) -> PolicyResult:
    """Apply ``policy`` to ``report`` (uses new findings unless told otherwise)."""
    counts = {"high": 0, "medium": 0, "low": 0, "total": 0}
    ignored = 0
    for finding in report.findings:
        if not _eligible(finding, policy):
            if (
                finding.status not in ("known", "reviewed")
                and policy.min_score
                and finding.score < policy.min_score
            ):
                ignored += 1
            continue
        counts[finding.confidence] = counts.get(finding.confidence, 0) + 1
        counts["total"] += 1

    violations: List[str] = []
    checks = (
        ("max_high", counts["high"]),
        ("max_medium", counts["medium"]),
        ("max_low", counts["low"]),
        ("max_total", counts["total"]),
    )
    for key, actual in checks:
        limit = getattr(policy, key)
        if limit is not None and actual > limit:
            violations.append(f"{key}={limit} exceeded ({actual} found)")
    return PolicyResult(
        passed=not violations,
        violations=violations,
        counts=counts,
        policy=policy,
        ignored=ignored,
    )


def load_policy(path: str) -> Policy:
    """Read a policy file. Raises :class:`PolicyError`."""
    try:
        with open(path, "r", encoding="utf-8-sig") as handle:
            raw = handle.read()
    except OSError as exc:
        raise PolicyError(f"cannot read policy '{path}': {exc.strerror or exc}") from exc
    try:
        payload = json.loads(raw)
    except json.JSONDecodeError as exc:
        raise PolicyError(
            f"policy '{path}' is not valid JSON: line {exc.lineno}: {exc.msg}"
        ) from exc
    return Policy.from_payload(payload, source=path)


def starter_policy() -> str:
    """Default policy written by ``--init-policy``."""
    return (
        "{\n"
        '  "description": "PathScope CI gate: no new high-confidence candidates",\n'
        '  "max_high": 0,\n'
        '  "max_medium": 10,\n'
        '  "max_total": 20,\n'
        '  "min_score": 0,\n'
        '  "fail_on_known": false,\n'
        '  "ignore_rules": [],\n'
        '  "ignore_hosts": []\n'
        "}\n"
    )


def parse_inline_policy(text: str) -> Policy:
    """Parse a ``--policy`` value that is JSON rather than a file path."""
    try:
        payload = json.loads(text)
    except json.JSONDecodeError as exc:
        raise PolicyError(f"inline policy is not valid JSON: {exc.msg}") from exc
    return Policy.from_payload(payload)


__all__ = [
    "DEFAULT_POLICY",
    "POLICY_KEYS",
    "Policy",
    "PolicyError",
    "PolicyResult",
    "evaluate",
    "load_policy",
    "parse_inline_policy",
    "starter_policy",
]
