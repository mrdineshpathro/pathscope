"""Turns parsed requests into ranked, explainable candidate findings.

This module contains no I/O. It receives :class:`pathscope.sources.Request`
objects, analyses their parameters as strings, and returns
:class:`Finding` objects suitable for any renderer.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Dict, Iterable, List, Optional, Sequence, Tuple
from urllib.parse import urlsplit, urlunsplit

from .heuristics import Analysis, analyze_parameter, canonical_name
from .sources import LOCATION_QUERY, Parameter, Request
from .textutil import MAX_DECODE_PASSES, sanitize_text, truncate

#: Default reporting thresholds. A score below this is not reported.
DEFAULT_MIN_SCORE = 25

CONFIDENCE_ORDER = {"high": 0, "medium": 1, "low": 2}


@dataclass(frozen=True)
class AnalysisOptions:
    """Knobs for one analysis run."""

    min_score: int = DEFAULT_MIN_SCORE
    max_decode_passes: int = MAX_DECODE_PASSES
    extra_terms: Tuple[str, ...] = ()
    ignore_params: Tuple[str, ...] = ()
    show_values: bool = False


@dataclass
class Finding:
    """One candidate parameter, ready for any renderer."""

    host: str
    source_type: str
    source_label: str
    method: str
    location: str
    parameter: str
    occurrences: int
    rule: str
    rules: List[str]
    reasons: List[str]
    score: int
    confidence: str
    resource: str
    value: Optional[str] = None
    index: int = 0

    def as_dict(self) -> Dict[str, object]:
        return {
            "index": self.index,
            "host": self.host,
            "source_type": self.source_type,
            "source": self.source_label,
            "method": self.method,
            "location": self.location,
            "parameter": self.parameter,
            "occurrences": self.occurrences,
            "rule": self.rule,
            "rules": list(self.rules),
            "confidence": self.confidence,
            "score": self.score,
            "reasons": list(self.reasons),
            "resource": self.resource,
            "value": self.value,
        }


@dataclass
class Report:
    """Findings plus the metadata every output format needs."""

    findings: List[Finding] = field(default_factory=list)
    requests_analyzed: int = 0
    parameters_analyzed: int = 0
    sources: List[str] = field(default_factory=list)
    warnings: List[str] = field(default_factory=list)
    skipped: int = 0
    min_score: int = DEFAULT_MIN_SCORE
    show_values: bool = False

    @property
    def candidate_count(self) -> int:
        return len(self.findings)

    @property
    def confidence_counts(self) -> Dict[str, int]:
        counts = {"high": 0, "medium": 0, "low": 0}
        for finding in self.findings:
            counts[finding.confidence] = counts.get(finding.confidence, 0) + 1
        return counts


def _mask_userinfo(url: str) -> str:
    """Remove ``user:pass@`` from a URL's authority if present."""
    parts = urlsplit(url)
    if "@" not in parts.netloc:
        return url
    return urlunsplit(
        (parts.scheme, "<credentials>@" + parts.netloc.rsplit("@", 1)[1],
         parts.path, "", "")
    )


def _safe_resource(request: Request) -> str:
    """Scheme, host, port and path only: query strings are never included."""
    return _mask_userinfo(request.url.display_resource)


def _group_parameters(parameters: Sequence[Parameter]) -> List[Tuple[str, List[Parameter]]]:
    """Group repeated parameters by location and canonical name, in order."""
    groups: Dict[Tuple[str, str], List[Parameter]] = {}
    order: List[Tuple[str, str]] = []
    for parameter in parameters:
        key = (parameter.location, canonical_name(parameter.name))
        if key not in groups:
            groups[key] = []
            order.append(key)
        groups[key].append(parameter)
    return [(key[1], groups[key]) for key in order]


def _dedupe_requests(requests: Iterable[Request]) -> List[Request]:
    seen: set = set()
    unique: List[Request] = []
    for request in requests:
        key = request.dedupe_key
        if key in seen:
            continue
        seen.add(key)
        unique.append(request)
    return unique


def analyze_requests(
    requests: Sequence[Request], options: AnalysisOptions
) -> Report:
    """Analyse requests and return a deterministic :class:`Report`."""
    report = Report(
        min_score=options.min_score,
        show_values=options.show_values,
        sources=sorted({request.source_label for request in requests}),
    )
    ignored = {canonical_name(item) for item in options.ignore_params if item}

    findings: List[Finding] = []
    for request in _dedupe_requests(requests):
        report.requests_analyzed += 1
        resource = _safe_resource(request)
        for canonical, occurrences in _group_parameters(request.parameters):
            if canonical in ignored:
                continue
            report.parameters_analyzed += 1

            best: Optional[Analysis] = None
            best_value = ""
            for parameter in occurrences:
                analysis = analyze_parameter(
                    parameter.name,
                    parameter.value,
                    max_decode_passes=options.max_decode_passes,
                    extra_terms=options.extra_terms,
                    ignore=options.ignore_params,
                    min_score=options.min_score,
                )
                if analysis.evidence and (best is None or analysis.score > best.score):
                    best = analysis
                    best_value = parameter.value
            if best is None:
                continue

            first = occurrences[0]
            location = first.location or LOCATION_QUERY
            findings.append(
                Finding(
                    host=request.url.display_host,
                    source_type=request.source_type,
                    source_label=request.source_label,
                    method=request.method,
                    location=location,
                    parameter=first.name,
                    occurrences=len(occurrences),
                    rule=best.primary_rule,
                    rules=list(best.rules),
                    reasons=list(best.reasons),
                    score=best.score,
                    confidence=best.confidence,
                    resource=resource,
                    value=sanitize_text(best_value) if options.show_values else None,
                )
            )

    findings.sort(
        key=lambda item: (
            -item.score,
            item.host,
            item.location,
            canonical_name(item.parameter),
            item.source_label,
            item.method,
            truncate(item.resource, 300),
        )
    )
    for index, finding in enumerate(findings, start=1):
        finding.index = index
    report.findings = findings
    return report


def summarize(report: Report) -> str:
    """One-line summary used by renderers and the CLI stderr trailer."""
    counts = report.confidence_counts
    return (
        f"{report.requests_analyzed} request(s), {report.parameters_analyzed} "
        f"parameter(s), {report.candidate_count} candidate(s) "
        f"(high {counts.get('high', 0)}, medium {counts.get('medium', 0)}, "
        f"low {counts.get('low', 0)}), {report.skipped} input line(s) skipped"
    )
