"""Statistics, inventory and cross-source correlation over local captures.

Everything here is computed from the requests PathScope already parsed. No
value is fetched, resolved or opened; names and inert value strings only.

Three views:

``dashboard``
    Totals, score distribution, percentile bands, parameter frequency,
    coverage gaps (hosts with requests but no candidates) and the longest
    parameter names seen.

``inventory``
    "Most consuming endpoints": requests per host/path with the parameter
    names (not values) that appeared on them. Useful to decide where to look
    first and to spot endpoints with unusually many file-like parameters.

``correlate``
    The parameter x source matrix, parameters shared across hosts (a classic
    sign of a shared component), and chained candidates (a path-like
    parameter that also names another path-like parameter, e.g.
    ``?file=/a&template=/b``).
"""

from __future__ import annotations

import math
import re
from collections import Counter, defaultdict
from dataclasses import dataclass, field
from typing import Dict, Iterable, List, Optional, Sequence, Tuple

from .detector import Report
from .heuristics import canonical_name
from .textutil import decode_forms

#: Confidence bands in display order.
BANDS = ("high", "medium", "low")

#: Percentiles offered by ``--percentiles``.
PERCENTILES = (50, 75, 90, 95, 99)

#: A parameter that appears on more hosts than this is called shared.
SHARED_MIN_HOSTS = 2

#: How many rows the text tables print before truncating.
MAX_TABLE_ROWS = 40


def percentile(values: Sequence[int], rank: int) -> Optional[float]:
    """Linear-interpolated percentile (``rank`` in 0..100), or ``None``."""
    if not values:
        return None
    ordered = sorted(values)
    if rank <= 0:
        return float(ordered[0])
    if rank >= 100:
        return float(ordered[-1])
    position = (len(ordered) - 1) * (rank / 100.0)
    lower = math.floor(position)
    upper = math.ceil(position)
    if lower == upper:
        return float(ordered[lower])
    fraction = position - lower
    return ordered[lower] + (ordered[upper] - ordered[lower]) * fraction


# ---------------------------------------------------------------------------
# Dashboard
# ---------------------------------------------------------------------------
@dataclass
class Dashboard:
    """Aggregate numbers about one run."""

    requests: int = 0
    parameters: int = 0
    findings: int = 0
    bands: Dict[str, int] = field(default_factory=dict)
    scores: List[int] = field(default_factory=list)
    percentiles: Dict[int, Optional[float]] = field(default_factory=dict)
    hosts: Dict[str, int] = field(default_factory=dict)
    rules: Dict[str, int] = field(default_factory=dict)
    locations: Dict[str, int] = field(default_factory=dict)
    frequent: List[Tuple[str, int]] = field(default_factory=list)
    coverage_gaps: List[str] = field(default_factory=list)
    longest_names: List[Tuple[str, int]] = field(default_factory=list)
    mean_score: float = 0.0

    def as_dict(self) -> Dict[str, object]:
        return {
            "requests": self.requests,
            "parameters": self.parameters,
            "findings": self.findings,
            "bands": dict(self.bands),
            "percentiles": {str(k): v for k, v in self.percentiles.items()},
            "mean_score": round(self.mean_score, 2),
            "hosts": dict(self.hosts),
            "rules": dict(self.rules),
            "locations": dict(self.locations),
            "frequent": [{"parameter": name, "count": count} for name, count in self.frequent],
            "coverage_gaps": list(self.coverage_gaps),
            "longest_names": [
                {"parameter": name, "length": length} for name, length in self.longest_names
            ],
        }


def dashboard(report: Report, requests: Sequence = ()) -> Dashboard:
    """Build the ``--dashboard`` analytics view for ``report``.

    ``requests`` (optional) lets the coverage-gap section list hosts that were
    analysed but produced no candidate at all.
    """
    view = Dashboard(
        requests=report.requests_analyzed,
        parameters=report.parameters_analyzed,
        findings=report.candidate_count,
        bands={band: report.confidence_counts.get(band, 0) for band in BANDS},
    )
    for finding in report.findings:
        view.scores.append(finding.score)
        view.hosts[finding.host] = view.hosts.get(finding.host, 0) + 1
        view.rules[finding.rule] = view.rules.get(finding.rule, 0) + 1
        view.locations[finding.location] = view.locations.get(finding.location, 0) + 1
    if view.scores:
        view.mean_score = sum(view.scores) / len(view.scores)
        view.percentiles = {rank: percentile(view.scores, rank) for rank in PERCENTILES}

    counts: Counter = Counter()
    seen_hosts: Dict[str, set] = defaultdict(set)
    for finding in report.findings:
        name = canonical_name(finding.parameter)
        counts[name] += finding.occurrences
        seen_hosts[name].add(finding.host)
    view.frequent = counts.most_common(10)

    if requests:
        analysed_hosts = {request.url.display_host for request in requests}
        view.coverage_gaps = coverage_gaps(report, analysed_hosts)

    view.longest_names = sorted(
        ((canonical_name(finding.parameter), len(finding.parameter)) for finding in report.findings),
        key=lambda item: (-item[1], item[0]),
    )[:5]
    return view


def coverage_gaps(report: Report, known_hosts: Iterable[str]) -> List[str]:
    """Hosts (or sources) that were analysed but produced no candidates."""
    reported = {finding.host for finding in report.findings}
    return sorted({host for host in known_hosts if host and host not in reported})


# ---------------------------------------------------------------------------
# Inventory
# ---------------------------------------------------------------------------
@dataclass(frozen=True)
class EndpointEntry:
    """One request path with the parameter names seen on it."""

    host: str
    resource: str
    method: str
    parameters: Tuple[str, ...]

    @property
    def weight(self) -> int:
        """Number of distinct parameters: a rough "consumption" score."""
        return len(self.parameters)


def inventory(requests: Sequence) -> List[EndpointEntry]:
    """Return every request as an endpoint row, busiest first."""
    rows: Dict[Tuple[str, str, str], set] = {}
    order: List[Tuple[str, str, str]] = []
    for request in requests:
        resource = request.url.display_resource
        key = (request.url.display_host, request.method.upper(), resource)
        if key not in rows:
            rows[key] = set()
            order.append(key)
        for parameter in request.parameters:
            rows[key].add(parameter.name)
    entries = [
        EndpointEntry(
            host=key[0],
            method=key[1],
            resource=key[2],
            parameters=tuple(sorted(rows[key])),
        )
        for key in order
    ]
    entries.sort(key=lambda entry: (-entry.weight, entry.host, entry.resource))
    return entries


# ---------------------------------------------------------------------------
# Cross-source correlation
# ---------------------------------------------------------------------------
@dataclass
class Correlation:
    """Parameter x source matrix plus derived relationships."""

    matrix: Dict[str, Dict[str, int]] = field(default_factory=dict)
    shared: List[Tuple[str, List[str]]] = field(default_factory=list)
    chained: List[Tuple[str, str, str]] = field(default_factory=list)
    clusters: Dict[str, List[str]] = field(default_factory=dict)

    def as_dict(self) -> Dict[str, object]:
        return {
            "matrix": {name: dict(row) for name, row in self.matrix.items()},
            "shared_parameters": [
                {"parameter": name, "hosts": hosts} for name, hosts in self.shared
            ],
            "chained": [
                {"parameter": name, "related": related, "host": host}
                for name, related, host in self.chained
            ],
            "clusters": {name: list(members) for name, members in self.clusters.items()},
        }


#: Matches ``name=`` inside a parameter value (a nested query string).
_NESTED_KEY = re.compile(r"(?:^|[?&;])([A-Za-z_][A-Za-z0-9_.-]{0,60})=")


def correlate(report: Report, requests: Sequence = ()) -> Correlation:
    """Build the parameter x host matrix and derived relationships.

    ``requests`` (optional) enables chained-candidate detection: a parameter
    whose *value* embeds another query string, e.g. ``?next=/view?file=/a``.
    Only the key names are read; the values themselves are not reported.
    """
    view = Correlation()
    for finding in report.findings:
        name = canonical_name(finding.parameter)
        row = view.matrix.setdefault(name, {})
        row[finding.host] = row.get(finding.host, 0) + 1

    shared = []
    for name, row in sorted(view.matrix.items()):
        if len(row) >= SHARED_MIN_HOSTS:
            shared.append((name, sorted(row)))
    shared.sort(key=lambda item: (-len(item[1]), item[0]))
    view.shared = shared

    # Chained candidates: one parameter's value embeds another parameter that
    # is itself a candidate on the same host (a nested query string).
    candidate_names = {name for name in view.matrix}
    seen_chains: set = set()
    for request in requests:
        host = request.url.display_host
        names_here = {canonical_name(p.name): p for p in request.parameters}
        for parameter in request.parameters:
            outer = canonical_name(parameter.name)
            if outer not in candidate_names:
                continue
            # Nested keys are usually percent-encoded inside the outer value.
            candidate_text = parameter.value or ""
            try:
                candidate_text = decode_forms(candidate_text, 2)[-1][1]
            except Exception:  # pragma: no cover - malformed escapes are safe
                pass
            for match in _NESTED_KEY.finditer(candidate_text):
                inner = canonical_name(match.group(1))
                if inner in candidate_names and inner != outer:
                    key = (outer, inner, host)
                    if key not in seen_chains:
                        seen_chains.add(key)
                        view.chained.append(key)
    view.chained.sort()

    # Clusters: parameters that always appear on the same host set.
    signature_hosts: Dict[Tuple[str, ...], List[str]] = defaultdict(list)
    for name, row in view.matrix.items():
        signature_hosts[tuple(sorted(row))].append(name)
    view.clusters = {
        "|".join(signature): sorted(members)
        for signature, members in signature_hosts.items()
        if len(members) > 1
    }
    return view


__all__ = [
    "BANDS",
    "Correlation",
    "Dashboard",
    "EndpointEntry",
    "MAX_TABLE_ROWS",
    "PERCENTILES",
    "SHARED_MIN_HOSTS",
    "correlate",
    "coverage_gaps",
    "dashboard",
    "inventory",
    "percentile",
]
