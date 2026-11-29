"""Run history and trend analysis (``--history FILE`` / ``--trend``).

A history file is an append-only JSON document. Each run adds one compact
record: counts, the effective settings, and one entry per reported finding
(fingerprint, host, parameter, rule, score). No values are stored, ever.

Trend analysis answers questions a single run cannot:

* Is the finding count growing or shrinking?
* Which parameters are new, which are stable, which disappeared?
* Did a parameter's score drift between runs?
* When was something first and last seen?
"""

from __future__ import annotations

import json
import os
from dataclasses import dataclass, field
from typing import Dict, List, Optional, Sequence, Tuple

from . import __version__
from .detector import Report

#: History format version, bumped when the record shape changes.
HISTORY_VERSION = 1
#: Hard cap so a long-lived history file cannot grow without bound.
MAX_RUNS = 2000

JSON_INDENT = 2


class HistoryError(ValueError):
    """Raised when a history file is unreadable or malformed."""


# ---------------------------------------------------------------------------
# Reading and writing
# ---------------------------------------------------------------------------
def empty_history() -> Dict[str, object]:
    return {
        "tool": "PathScope",
        "history_version": HISTORY_VERSION,
        "runs": [],
    }


def load_history(path: str) -> Dict[str, object]:
    """Read a history file, returning an empty history when it does not exist."""
    if not os.path.exists(path):
        return empty_history()
    try:
        with open(path, "r", encoding="utf-8-sig") as handle:
            payload = json.load(handle)
    except OSError as exc:
        raise HistoryError(f"cannot read history '{path}': {exc.strerror or exc}") from exc
    except json.JSONDecodeError as exc:
        raise HistoryError(
            f"history '{path}' is not valid JSON: line {exc.lineno}: {exc.msg}"
        ) from exc
    if not isinstance(payload, dict):
        raise HistoryError(f"history '{path}' must be a JSON object")
    runs = payload.get("runs")
    if runs is None:
        payload["runs"] = []
    elif not isinstance(runs, list):
        raise HistoryError(f"history '{path}': 'runs' must be an array")
    payload.setdefault("history_version", HISTORY_VERSION)
    payload.setdefault("tool", "PathScope")
    return payload


def run_record(report: Report, *, label: str = "", settings: Optional[Dict] = None) -> Dict:
    """Build one history entry from a finished report (never stores values)."""
    return {
        "tool_version": __version__,
        "label": label,
        "settings": dict(settings or {}),
        "requests": report.requests_analyzed,
        "parameters": report.parameters_analyzed,
        "candidates": report.candidate_count,
        "bands": dict(report.confidence_counts),
        "mode": report.mode,
        "baseline": report.baseline_source,
        "rules_source": report.rules_source,
        "findings": [
            {
                "fingerprint": finding.fingerprint,
                "host": finding.host,
                "parameter": finding.parameter,
                "location": finding.location,
                "rule": finding.rule,
                "score": finding.score,
                "confidence": finding.confidence,
                "status": finding.status,
            }
            for finding in report.findings
        ],
    }


def append_run(path: str, record: Dict) -> Dict[str, object]:
    """Append ``record`` to ``path`` and return the updated history."""
    history = load_history(path)
    runs = list(history.get("runs") or [])
    runs.append(record)
    if len(runs) > MAX_RUNS:
        runs = runs[-MAX_RUNS:]
    history["runs"] = runs
    history["tool"] = "PathScope"
    history["history_version"] = HISTORY_VERSION
    write_history(path, history)
    return history


def write_history(path: str, history: Dict[str, object]) -> None:
    """Write a history document atomically enough for local use."""
    directory = os.path.dirname(os.path.abspath(path))
    if directory and not os.path.isdir(directory):
        raise HistoryError(f"cannot write history '{path}': no such directory")
    try:
        with open(path, "w", encoding="utf-8", newline="\n") as handle:
            json.dump(history, handle, indent=JSON_INDENT)
            handle.write("\n")
    except OSError as exc:
        raise HistoryError(f"cannot write history '{path}': {exc.strerror or exc}") from exc


# ---------------------------------------------------------------------------
# Trend analysis
# ---------------------------------------------------------------------------
@dataclass
class ParameterTrend:
    """One parameter's life across runs."""

    fingerprint: str
    host: str
    parameter: str
    rule: str
    first_run: int
    last_run: int
    runs_seen: int = 0
    scores: List[int] = field(default_factory=list)

    @property
    def drift(self) -> int:
        """Score change between the first and last appearance."""
        if len(self.scores) < 2:
            return 0
        return self.scores[-1] - self.scores[0]

    @property
    def active(self) -> bool:
        """True when the parameter appeared in the most recent run."""
        return self.last_run == self.runs_seen  # compared with total runs below


@dataclass
class Trend:
    """Aggregate trend over a history file."""

    runs: int = 0
    counts: List[int] = field(default_factory=list)
    new_per_run: List[int] = field(default_factory=list)
    resolved_per_run: List[int] = field(default_factory=list)
    parameters: Dict[str, ParameterTrend] = field(default_factory=dict)
    latest_new: List[str] = field(default_factory=list)
    latest_resolved: List[str] = field(default_factory=list)
    busiest_hosts: List[Tuple[str, int]] = field(default_factory=list)

    def as_dict(self) -> Dict[str, object]:
        return {
            "runs": self.runs,
            "counts": list(self.counts),
            "new_per_run": list(self.new_per_run),
            "resolved_per_run": list(self.resolved_per_run),
            "parameters": [
                {
                    "fingerprint": trend.fingerprint,
                    "host": trend.host,
                    "parameter": trend.parameter,
                    "rule": trend.rule,
                    "first_run": trend.first_run,
                    "last_run": trend.last_run,
                    "runs_seen": trend.runs_seen,
                    "scores": list(trend.scores),
                    "drift": trend.drift,
                }
                for trend in self.parameters.values()
            ],
            "latest_new": list(self.latest_new),
            "latest_resolved": list(self.latest_resolved),
            "busiest_hosts": [{"host": h, "count": c} for h, c in self.busiest_hosts],
        }


def analyze_history(history: Dict[str, object]) -> Trend:
    """Compute a :class:`Trend` from a history document."""
    runs = [run for run in (history.get("runs") or []) if isinstance(run, dict)]
    view = Trend(runs=len(runs))
    seen_before: set = set()
    host_totals: Dict[str, int] = {}

    for index, run in enumerate(runs, start=1):
        findings = [f for f in (run.get("findings") or []) if isinstance(f, dict)]
        view.counts.append(int(run.get("candidates", len(findings)) or 0))
        current = {str(f.get("fingerprint", "")): f for f in findings}
        new = [fp for fp in current if fp and fp not in seen_before]
        resolved = [fp for fp in seen_before if fp and fp not in current]
        view.new_per_run.append(len(new))
        view.resolved_per_run.append(len(resolved))

        for fingerprint, finding in current.items():
            if not fingerprint:
                continue
            entry = view.parameters.get(fingerprint)
            if entry is None:
                entry = ParameterTrend(
                    fingerprint=fingerprint,
                    host=str(finding.get("host", "")),
                    parameter=str(finding.get("parameter", "")),
                    rule=str(finding.get("rule", "")),
                    first_run=index,
                    last_run=index,
                )
                view.parameters[fingerprint] = entry
            entry.last_run = index
            entry.runs_seen += 1
            try:
                entry.scores.append(int(finding.get("score", 0)))
            except (TypeError, ValueError):
                entry.scores.append(0)
            host = str(finding.get("host", ""))
            host_totals[host] = host_totals.get(host, 0) + 1

        if index == len(runs):
            view.latest_new = sorted(current[fp].get("parameter", "") for fp in new if fp in current)
            view.latest_resolved = _describe_resolved(runs[: index - 1], resolved)

        seen_before |= set(current)

    view.busiest_hosts = sorted(host_totals.items(), key=lambda item: (-item[1], item[0]))[:10]
    return view


def _describe_resolved(previous_runs: Sequence[Dict], fingerprints: Sequence[str]) -> List[str]:
    """Look up parameter names for fingerprints that disappeared."""
    wanted = set(fingerprints)
    names: List[str] = []
    for run in reversed(previous_runs):
        for finding in run.get("findings") or []:
            if isinstance(finding, dict) and finding.get("fingerprint") in wanted:
                names.append(str(finding.get("parameter", "")))
                wanted.discard(finding.get("fingerprint"))
        if not wanted:
            break
    return sorted(name for name in names if name)


def sparkline(values: Sequence[int]) -> str:
    """Unicode sparkline for a series of counts (empty string for no data)."""
    if not values:
        return ""
    bars = "▁▂▃▄▅▆▇█"
    low, high = min(values), max(values)
    if high == low:
        return bars[0] * len(values)
    step = (high - low) / (len(bars) - 1)
    return "".join(bars[int(round((value - low) / step))] for value in values)


__all__ = [
    "HISTORY_VERSION",
    "MAX_RUNS",
    "HistoryError",
    "ParameterTrend",
    "Trend",
    "analyze_history",
    "append_run",
    "empty_history",
    "load_history",
    "run_record",
    "sparkline",
    "write_history",
]
