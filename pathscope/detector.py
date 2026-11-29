"""Turns parsed requests into ranked, explainable candidate findings.

This module contains no I/O. It receives :class:`pathscope.sources.Request`
objects, analyses their parameters as strings, and returns
:class:`Finding` objects suitable for any renderer.
"""

from __future__ import annotations

import hashlib
import time
from dataclasses import dataclass, field, replace
from typing import Dict, Iterable, List, Optional, Sequence, Tuple
from urllib.parse import urlsplit, urlunsplit

from .heuristics import Analysis, analyze_parameter, canonical_name
from .rules import DEFAULT_BOOK, RuleBook
from .sources import LOCATION_QUERY, Parameter, Request
from .textutil import MAX_DECODE_PASSES, sanitize_text, truncate

#: Default reporting thresholds. A score below this is not reported.
DEFAULT_MIN_SCORE = 25

CONFIDENCE_ORDER = {"high": 0, "medium": 1, "low": 2}


#: How repeated findings are collapsed.
DEDUPE_PATH = "path"
DEDUPE_PARAM = "param"
DEDUPE_NONE = "none"
DEDUPE_MODES = (DEDUPE_PATH, DEDUPE_PARAM, DEDUPE_NONE)

LOGICAL_RULE_PREFIXES = ("value-demote-",)


@dataclass(frozen=True)
class AnalysisOptions:
    """Knobs for one analysis run."""

    min_score: int = DEFAULT_MIN_SCORE
    max_decode_passes: int = MAX_DECODE_PASSES
    extra_terms: Tuple[str, ...] = ()
    ignore_params: Tuple[str, ...] = ()
    show_values: bool = False
    weak_names: bool = True
    #: Effective rule weights (see :mod:`pathscope.rules`).
    book: RuleBook = DEFAULT_BOOK
    #: Term-pack languages for the name layer (``()`` = English only).
    name_lang: Tuple[str, ...] = ()
    fold_names: bool = True
    demote_shapes: bool = True
    #: One of ``path`` (default), ``param`` or ``none``.
    dedupe_by: str = DEDUPE_PATH
    #: Maximum number of input entries to analyze (0 = unlimited).
    max_entries: int = 0
    #: Record phase timings on the report (``--stats``).
    measure: bool = False

    def with_book(self, book: RuleBook) -> "AnalysisOptions":
        return replace(self, book=book)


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
    fingerprint: str = ""
    #: One of ``new``, ``known`` (baseline/suppression), ``resolved`` (diff only).
    status: str = "new"
    note: str = ""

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
            "fingerprint": self.fingerprint,
            "status": self.status,
            "note": self.note,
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
    #: "diff" when a baseline or suppression file was applied.
    mode: str = "scan"
    known_count: int = 0
    baseline_source: str = ""
    #: Findings that were reported by the baseline but are no longer present.
    resolved: List[Dict[str, object]] = field(default_factory=list)
    #: Input entries ignored because of ``--max-entries``.
    truncated_entries: int = 0
    #: Phase timings (only filled when ``--stats`` was requested).
    stats: Dict[str, float] = field(default_factory=dict)
    #: Effective rule configuration, for the JSON payload.
    rules: Dict[str, int] = field(default_factory=dict)
    rules_source: str = ""
    name_lang: Tuple[str, ...] = ()
    #: Set by ``--redact-hosts`` so renderers can say hosts are pseudonyms.
    hosts_redacted: bool = False

    @property
    def candidate_count(self) -> int:
        """Candidates shown in this run (i.e. after baseline filtering)."""
        return len(self.findings)

    @property
    def new_count(self) -> int:
        return sum(1 for finding in self.findings if finding.status == "new")

    @property
    def known_findings(self) -> List[Finding]:
        return [finding for finding in self.findings if finding.status == "known"]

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
        rules=options.book.as_dict(),
        rules_source=options.book.source or "defaults",
        name_lang=tuple(options.name_lang),
    )
    ignored = {canonical_name(item) for item in options.ignore_params if item}

    findings: List[Finding] = []
    started = time.perf_counter()
    entries = _dedupe_requests(requests)
    if options.max_entries and len(entries) > options.max_entries:
        entries = entries[: options.max_entries]
        report.truncated_entries = len(_dedupe_requests(requests)) - options.max_entries
        report.warnings.append(
            f"--max-entries={options.max_entries}: analysis truncated; "
            f"{report.truncated_entries} input entr(ies) ignored"
        )
    analyse_started = time.perf_counter()
    for request in entries:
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
                    weak_names=options.weak_names,
                    book=options.book,
                    languages=options.name_lang,
                    fold=options.fold_names,
                    demote=options.demote_shapes,
                )
                if analysis.evidence and (best is None or analysis.score > best.score):
                    best = analysis
                    best_value = parameter.value
            if best is None:
                continue

            first = occurrences[0]
            location = first.location or LOCATION_QUERY
            fp = fingerprint(
                request.url.display_host,
                location,
                first.name,
                best.primary_rule,
                resource,
            )
            findings.append(
                Finding(
                    fingerprint=fp,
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
    if options.dedupe_by != DEDUPE_NONE:
        findings = _collapse_findings(findings, options.dedupe_by)
    for index, finding in enumerate(findings, start=1):
        finding.index = index
    report.findings = findings
    if options.measure:
        report.stats = {
            "parse_seconds": round(report.stats.get("parse_seconds", 0.0), 4),
            "analyze_seconds": round(time.perf_counter() - analyse_started, 4),
            "total_seconds": round(time.perf_counter() - started, 4),
            "input_entries": len(entries),
            "findings": len(findings),
        }
    return report


def _collapse_findings(findings: List[Finding], mode: str) -> List[Finding]:
    """Collapse the same parameter seen on several resources.

    ``path``  one finding per host + location + parameter (default; the
              occurrence count says how many resources mapped to it)
    ``param`` one finding per parameter name, across hosts
    ``none``  every (resource, parameter) pair stays separate
    """
    if mode == DEDUPE_PATH:
        key = lambda f: (f.host, f.location, canonical_name(f.parameter))  # noqa: E731
    elif mode == DEDUPE_PARAM:
        key = lambda f: canonical_name(f.parameter)  # noqa: E731
    else:  # pragma: no cover - guarded by the caller
        return findings

    collapsed: List[Finding] = []
    seen: Dict[Tuple, Finding] = {}
    for finding in findings:
        lookup = key(finding)
        existing = seen.get(lookup)
        if existing is None:
            seen[lookup] = finding
            collapsed.append(finding)
            continue
        existing.occurrences += finding.occurrences
        if finding.resource != existing.resource:
            existing.note = (
                f"also seen on {finding.resource}"
                if not existing.note
                else existing.note
            )
    return collapsed


# ---------------------------------------------------------------------------
# Stable fingerprints, baselines and suppression
# ---------------------------------------------------------------------------
def fingerprint(
    host: str, location: str, parameter: str, rule: str, resource: str = ""
) -> str:
    """Deterministic 16-hex fingerprint for one finding identity.

    Identity = host + parameter location + canonical parameter name + primary
    rule + resource path. Values, scores and source labels are excluded so a
    baseline stays valid when the same parameter reappears with new data or the
    capture is taken from a different file.
    """
    material = "\x1f".join(
        (
            host.lower(),
            location,
            canonical_name(parameter),
            rule,
            resource,
        )
    )
    return hashlib.sha256(material.encode("utf-8")).hexdigest()[:16]


def _finding_identity(finding: Finding) -> Tuple[str, str, str, str, str]:
    return (
        finding.host,
        finding.location,
        canonical_name(finding.parameter),
        finding.rule,
        finding.resource,
    )


@dataclass
class Baseline:
    """A previous run's findings, plus review notes."""

    source: str = ""
    fingerprints: Dict[str, str] = field(default_factory=dict)  # fp -> note
    entries: List[Dict[str, object]] = field(default_factory=list)

    @classmethod
    def from_payload(cls, payload: object, source: str = "") -> "Baseline":
        baseline = cls(source=source)
        if not isinstance(payload, dict):
            raise ValueError("baseline must be a JSON object")
        raw = payload.get("findings", payload.get("suppressions", []))
        if not isinstance(raw, list):
            raise ValueError("baseline 'findings' must be an array")
        for entry in raw:
            if not isinstance(entry, dict):
                continue
            fp = entry.get("fingerprint")
            if not isinstance(fp, str) or not fp:
                continue
            note = entry.get("note")
            baseline.fingerprints[fp] = note if isinstance(note, str) else ""
            baseline.entries.append(entry)
        return baseline


def apply_baseline(report: Report, baseline: Baseline, show_known: bool = False) -> Report:
    """Mark findings present in ``baseline`` as known and (optionally) hide them."""
    report.mode = "diff"
    report.baseline_source = baseline.source
    for finding in report.findings:
        fp = finding.fingerprint
        if fp in baseline.fingerprints:
            finding.status = "known"
            finding.note = baseline.fingerprints.get(fp, "") or ""
            report.known_count += 1
    seen = {finding.fingerprint for finding in report.findings}
    for entry in baseline.entries:
        fp = entry.get("fingerprint")
        if fp not in seen:
            report.resolved.append(dict(entry))
    if not show_known:
        report.findings = [f for f in report.findings if f.status == "new"]
    return report


def summarize(report: Report) -> str:
    """One-line summary used by renderers and the CLI stderr trailer."""
    counts = report.confidence_counts
    text = (
        f"{report.requests_analyzed} request(s), {report.parameters_analyzed} "
        f"parameter(s), {report.candidate_count} candidate(s) "
        f"(high {counts.get('high', 0)}, medium {counts.get('medium', 0)}, "
        f"low {counts.get('low', 0)}), {report.skipped} input line(s) skipped"
    )
    if report.mode == "diff":
        text += (
            f"; diff vs {report.baseline_source or 'baseline'}: "
            f"{report.new_count} new, {report.known_count} known, "
            f"{len(report.resolved)} resolved"
        )
    return text
