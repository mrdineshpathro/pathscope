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


# ---------------------------------------------------------------------------
# 2.4: value statistics without disclosure
# ---------------------------------------------------------------------------
@dataclass
class ValueStats:
    """A profile of parameter values that never contains a value.

    Every field is a count or a band. The distributions exist so an operator
    can see "most of these are long encoded blobs" without the report
    containing a single secret or path.
    """

    parameters: int = 0
    empty: int = 0
    #: label -> count, from :func:`pathscope.valueshape.shape_label`.
    shapes: Dict[str, int] = field(default_factory=dict)
    #: length bucket -> count ("0", "1-8", "9-24", "25-64", "65-256", "257+").
    lengths: Dict[str, int] = field(default_factory=dict)
    #: encoding depth (0 = plain) -> count.
    encodings: Dict[int, int] = field(default_factory=dict)
    #: number of values containing "..", "/", "\" and "?" respectively.
    separators: Dict[str, int] = field(default_factory=dict)
    #: entropy band -> count ("low" < 3.0, "medium" 3.0-3.8, "high" > 3.8).
    entropy: Dict[str, int] = field(default_factory=dict)
    longest: int = 0
    mean_length: float = 0.0
    #: Parameters whose values are all empty.
    always_empty: List[str] = field(default_factory=list)

    @property
    def disclosed_values(self) -> int:
        """Always zero: this view never carries a value."""
        return 0

    def as_dict(self) -> Dict[str, object]:
        return {
            "parameters": self.parameters,
            "empty": self.empty,
            "shapes": dict(self.shapes),
            "lengths": dict(self.lengths),
            "encodings": {str(key): value for key, value in self.encodings.items()},
            "separators": dict(self.separators),
            "entropy": dict(self.entropy),
            "longest": self.longest,
            "mean_length": round(self.mean_length, 1),
            "always_empty": list(self.always_empty),
            "disclosed_values": 0,
        }


def _length_bucket(length: int) -> str:
    if length == 0:
        return "0"
    if length <= 8:
        return "1-8"
    if length <= 24:
        return "9-24"
    if length <= 64:
        return "25-64"
    if length <= 256:
        return "65-256"
    return "257+"


def _entropy_band(text: str) -> str:
    """Entropy band, using the same maths as secret scrubbing."""
    from .scrub import shannon_entropy

    score = shannon_entropy(text)
    if score < 3.0:
        return "low"
    if score <= 3.8:
        return "medium"
    return "high"


def _encode_depth(text: str) -> int:
    """How many percent-escape layers the value carries (0 when plain)."""
    depth = 0
    probe = text
    while depth < 5 and "%" in probe:
        try:
            from urllib.parse import unquote

            decoded = unquote(probe)
        except Exception:  # pragma: no cover - defensive
            break
        if decoded == probe:
            break
        probe = decoded
        depth += 1
    return depth


def value_stats(requests: Sequence) -> ValueStats:
    """Profile the *shape* of every parameter value across a corpus.

    Reads values only to classify them; nothing is stored on the result, and
    :attr:`ValueStats.disclosed_values` is always zero.
    """
    from .valueshape import shape_label

    stats = ValueStats()
    lengths: List[int] = []
    per_parameter: Dict[str, List[str]] = {}

    for request in requests:
        for parameter in getattr(request, "parameters", ()):
            stats.parameters += 1
            value = parameter.value or ""
            length = len(value)
            lengths.append(length)
            bucket = _length_bucket(length)
            stats.lengths[bucket] = stats.lengths.get(bucket, 0) + 1
            if not value.strip():
                stats.empty += 1
            label = shape_label(value)
            stats.shapes[label] = stats.shapes.get(label, 0) + 1
            if value:
                depth = _encode_depth(value)
                stats.encodings[depth] = stats.encodings.get(depth, 0) + 1
                if ".." in value:
                    stats.separators["dotdot"] = stats.separators.get("dotdot", 0) + 1
                if "/" in value:
                    stats.separators["slash"] = stats.separators.get("slash", 0) + 1
                if "\\" in value:
                    stats.separators["backslash"] = stats.separators.get("backslash", 0) + 1
                if "?" in value:
                    stats.separators["question"] = stats.separators.get("question", 0) + 1
                band = _entropy_band(value)
                stats.entropy[band] = stats.entropy.get(band, 0) + 1
            key = canonical_name(parameter.name)
            per_parameter.setdefault(key, []).append(value)

    if lengths:
        stats.longest = max(lengths)
        stats.mean_length = sum(lengths) / len(lengths)
    stats.always_empty = sorted(
        name for name, values in per_parameter.items()
        if values and all(not value.strip() for value in values)
    )[:50]
    return stats


def render_value_stats(stats: ValueStats) -> str:
    """Text view of :func:`value_stats`."""
    lines = ["PathScope value statistics (no values are shown)", "=" * 84]
    lines.append(f"Parameters analysed : {stats.parameters}")
    lines.append(f"Empty values        : {stats.empty}")
    lines.append(f"Mean length         : {stats.mean_length:.1f} chars")
    lines.append(f"Longest value       : {stats.longest} chars")

    def table(title: str, mapping: Dict[object, int], order: Optional[Sequence] = None) -> None:
        if not mapping:
            return
        lines.append("")
        lines.append(title)
        keys = list(order) if order else sorted(mapping, key=str)
        for key in keys:
            if key not in mapping:
                continue
            count = mapping[key]
            share = (count / stats.parameters * 100) if stats.parameters else 0
            lines.append(f"  {str(key):<16} {count:>6}  {share:5.1f}%")

    table("Value shapes", stats.shapes)
    table(
        "Length buckets",
        stats.lengths,
        order=("0", "1-8", "9-24", "25-64", "65-256", "257+"),
    )
    table("Encoding depth (percent layers)", stats.encodings, order=(0, 1, 2, 3, 4))
    table("Separators present", stats.separators)
    table("Entropy band", stats.entropy, order=("low", "medium", "high"))
    if stats.always_empty:
        lines.append("")
        lines.append("Parameters that are always empty")
        for name in stats.always_empty[:20]:
            lines.append(f"  {name}")
    lines.append("")
    lines.append(
        "This view contains counts and bands only: 0 values are disclosed."
    )
    return "\n".join(lines)


# ---------------------------------------------------------------------------
# 2.4: rule coverage
# ---------------------------------------------------------------------------
@dataclass
class RuleCoverage:
    """Which rules fired, which never did, and what that implies."""

    #: rule id -> number of findings it is the primary rule for.
    fired: Dict[str, int] = field(default_factory=dict)
    #: rule id -> number of findings it appears in (as any contributing rule).
    contributed: Dict[str, int] = field(default_factory=dict)
    #: Rules in the book that never contributed to any finding.
    silent: List[str] = field(default_factory=list)
    #: Rules in the book that are disabled for this run.
    disabled: List[str] = field(default_factory=list)
    #: Rules that are enabled but carry weight 0, so they cannot change a score.
    inert: List[str] = field(default_factory=list)
    #: Rule ids seen in findings that are not in the book (custom/legacy).
    unknown: List[str] = field(default_factory=list)
    #: rule id -> effective weight.
    weights: Dict[str, int] = field(default_factory=dict)
    #: Rules whose weight is 0: present but unable to affect a score.
    zero_weight: List[str] = field(default_factory=list)

    @property
    def active(self) -> int:
        return len([rule for rule in self.weights if rule not in self.silent])

    def as_dict(self) -> Dict[str, object]:
        return {
            "fired": dict(self.fired),
            "contributed": dict(self.contributed),
            "silent": list(self.silent),
            "disabled": list(self.disabled),
            "unknown": list(self.unknown),
            "zero_weight": list(self.zero_weight),
            "inert": list(self.zero_weight),
            "weights": dict(self.weights),
        }


def rule_coverage(report: Report, book=None) -> RuleCoverage:
    """Compare the rule book with the rules that actually produced findings.

    "Silent" is deliberately *not* called "dead": a rule that does not fire on
    today's capture may be exactly the rule doing its job. The report exists so
    a rule book can be reviewed with evidence, and ``--rule-coverage`` says as
    much in its footer.
    """
    from .rules import DEFAULT_BOOK

    book = book or DEFAULT_BOOK
    coverage = RuleCoverage(
        weights=dict(book.as_dict()),
        disabled=sorted(book.disabled),
    )
    for finding in report.findings:
        coverage.fired[finding.rule] = coverage.fired.get(finding.rule, 0) + 1
        for rule in set(finding.rules or (finding.rule,)):
            coverage.contributed[rule] = coverage.contributed.get(rule, 0) + 1
    known = set(coverage.weights)
    coverage.silent = sorted(rule for rule in known if rule not in coverage.contributed)
    # Weight 0 means "cannot move a score". Negative weights are demotions and
    # are perfectly functional, so they are not inert.
    coverage.zero_weight = sorted(
        rule for rule in known
        if coverage.weights.get(rule, 0) == 0 and rule not in coverage.disabled
    )
    coverage.unknown = sorted(set(coverage.contributed) - known)
    return coverage


def render_rule_coverage(coverage: RuleCoverage) -> str:
    """Text view of :func:`rule_coverage`."""
    total_book = len(coverage.weights)
    lines = ["PathScope rule coverage", "=" * 84]
    lines.append(f"Rules in the book   : {total_book}")
    lines.append(f"Rules that fired    : {len(coverage.contributed)}")
    lines.append(f"Rules silent here   : {len(coverage.silent)}")
    if coverage.disabled:
        lines.append(f"Disabled this run   : {', '.join(coverage.disabled)}")

    lines.append("")
    lines.append("Fired (primary rule -> findings)")
    if not coverage.fired:
        lines.append("  none")
    for rule in sorted(coverage.fired, key=lambda name: (-coverage.fired[name], name)):
        lines.append(
            f"  {rule:<28} {coverage.fired[rule]:>4}  "
            f"(weight {coverage.weights.get(rule, '?')})"
        )

    if coverage.silent:
        lines.append("")
        lines.append("Silent rules (did not contribute on this input)")
        for rule in coverage.silent:
            weight = coverage.weights.get(rule, 0)
            if rule in coverage.zero_weight:
                note = "  [weight 0: cannot affect a score]"
            elif weight < 0:
                note = "  (demotion: lowers scores when it matches)"
            else:
                note = ""
            lines.append(f"  {rule:<28} weight {weight}{note}")

    if coverage.unknown:
        lines.append("")
        lines.append("Rules in findings but not in the book (custom or removed?)")
        for rule in coverage.unknown:
            lines.append(f"  {rule}")

    if coverage.zero_weight:
        lines.append("")
        lines.append(
            "Zero-weight rules cannot change any score; set a weight or disable them."
        )

    lines.append("")
    lines.append(
        "A silent rule is not a dead rule: it may simply be the rule that stayed"
    )
    lines.append("quiet on this capture. Review against several corpora before pruning.")
    return "\n".join(lines)
