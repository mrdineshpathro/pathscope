"""Streaming stdin (``--stream``).

``--stream`` reads a pipe line by line instead of loading it into memory. That
matters when a recon tool or a ``tail -f capture.log`` feeds URLs forever:

* memory stays bounded (no full-text buffer, no accumulating request list),
* candidates are analysed and written incrementally, and
* the input is still parsed exactly like a normal URL list.

Only one pass is made over stdin, so formats that need random access (HAR,
OpenAPI, ...) are rejected up front: streaming is for line-oriented input.

All rendering still happens locally; nothing is requested.
"""

from __future__ import annotations

import sys
from dataclasses import dataclass, field
from typing import Callable, Iterable, List, Optional, TextIO

from .detector import AnalysisOptions, Report
from .sources import SOURCE_STDIN, URLParseError, Request, request_from_url
from .textutil import sanitize_text

#: How many requests to batch between renderings (1 = fully live).
DEFAULT_BATCH = 1
#: Safety cap on total lines accepted (0 = unlimited).
MAX_STREAM_LINES = 5_000_000


class StreamError(RuntimeError):
    """Raised when streaming input is unusable."""


@dataclass
class StreamStats:
    """What the stream saw, for the closing summary."""

    lines: int = 0
    blank: int = 0
    comments: int = 0
    skipped: int = 0
    requests: int = 0
    analysed: int = 0
    batches: int = 0
    warnings: List[str] = field(default_factory=list)

    def summary(self) -> str:
        return (
            f"{self.lines} line(s) read, {self.requests} URL(s), "
            f"{self.skipped} skipped, {self.analysed} candidate(s)"
        )


def iter_url_requests(
    lines: Iterable[str],
    stats: StreamStats,
    *,
    label: str = "stdin",
    max_lines: int = MAX_STREAM_LINES,
) -> Iterable[Request]:
    """Yield :class:`Request` objects from an iterable of lines, one at a time."""
    seen: set = set()
    for raw in lines:
        stats.lines += 1
        if max_lines and stats.lines > max_lines:
            raise StreamError(f"stream exceeded {max_lines} lines")
        line = sanitize_text(raw).strip()
        if not line:
            stats.blank += 1
            continue
        if line.startswith("#"):
            stats.comments += 1
            continue
        if line in seen:
            stats.skipped += 1
            continue
        try:
            request = request_from_url(line, SOURCE_STDIN, label)
        except URLParseError as exc:
            stats.skipped += 1
            if len(stats.warnings) < 20:
                stats.warnings.append(f"{label} line {stats.lines}: skipped ({exc})")
            continue
        seen.add(line)
        stats.requests += 1
        yield request


def stream_report(
    requests: Iterable[Request],
    analyse: Callable[[List[Request]], Report],
    *,
    batch_size: int = DEFAULT_BATCH,
) -> Iterable[Report]:
    """Analyse requests in bounded batches and yield one report per batch."""
    batch: List[Request] = []
    for request in requests:
        batch.append(request)
        if len(batch) >= max(1, batch_size):
            yield analyse(batch)
            batch = []
    if batch:
        yield analyse(batch)


def stream_lines(stream: Optional[TextIO] = None) -> Iterable[str]:
    """Iterate stdin line by line without buffering the whole input."""
    handle = stream if stream is not None else sys.stdin
    if handle is None:  # pragma: no cover - defensive
        raise StreamError("stdin is unavailable")
    try:
        for line in handle:
            yield line
    except (OSError, ValueError) as exc:  # pragma: no cover - pipe errors
        raise StreamError(f"cannot read stdin: {exc}") from exc


@dataclass
class StreamResult:
    """The finished stream: one report, one stats block, one warning list."""

    report: Report
    stats: StreamStats
    warnings: List[str] = field(default_factory=list)
    complete: bool = True

    @property
    def candidates(self) -> int:
        return self.report.candidate_count


def _merge_report(target: Report, batch: Report) -> None:
    """Fold one batch report into the running total (deterministic order)."""
    target.requests_analyzed += batch.requests_analyzed
    target.parameters_analyzed += batch.parameters_analyzed
    target.skipped += batch.skipped
    target.truncated_entries += batch.truncated_entries
    target.warnings.extend(batch.warnings)
    for source in batch.sources:
        if source not in target.sources:
            target.sources.append(source)
    for finding in batch.findings:
        target.findings.append(finding)
    for index, finding in enumerate(target.findings, start=1):
        finding.index = index
    if batch.rules:
        target.rules = dict(batch.rules)
        target.rules_source = batch.rules_source
    if batch.name_lang and not target.name_lang:
        target.name_lang = batch.name_lang


def stream_analysis(
    lines: Iterable[str],
    options: AnalysisOptions,
    *,
    analyse: Optional[Callable[[List[Request], AnalysisOptions], Report]] = None,
    batch_size: int = DEFAULT_BATCH,
    on_batch: Optional[Callable[[int, Report], None]] = None,
    label: str = "stdin",
    max_lines: int = MAX_STREAM_LINES,
) -> StreamResult:
    """Analyse line-oriented input in bounded batches and merge the result.

    ``lines`` is consumed lazily, so nothing but the current batch is held in
    memory. ``on_batch(batch_number, cumulative_report)`` is called after each
    batch so callers can print progress (e.g. ``--stream-json``).
    """
    if analyse is None:  # imported lazily to keep startup light
        from .detector import analyze_requests as analyse  # type: ignore[assignment]

    stats = StreamStats()
    total = Report(min_score=options.min_score, show_values=options.show_values)
    batch_number = 0
    for batch in stream_report(
        iter_url_requests(lines, stats, label=label, max_lines=max_lines),
        lambda requests: analyse(requests, options),
        batch_size=max(1, batch_size),
    ):
        batch_number += 1
        stats.batches = batch_number
        stats.analysed = total.candidate_count + batch.candidate_count
        _merge_report(total, batch)
        if on_batch is not None:
            on_batch(batch_number, total)
    stats.analysed = total.candidate_count
    return StreamResult(report=total, stats=stats, warnings=list(stats.warnings))


def stream_stdin(
    options: AnalysisOptions,
    *,
    batch_size: int = DEFAULT_BATCH,
    on_batch: Optional[Callable[[int, Report], None]] = None,
    stream: Optional[TextIO] = None,
) -> StreamResult:
    """``--stream`` entry point: read the process stdin lazily."""
    return stream_analysis(
        stream_lines(stream),
        options,
        batch_size=batch_size,
        on_batch=on_batch,
        label="stdin",
    )


def stream_text(
    text: str,
    options: AnalysisOptions,
    *,
    batch_size: int = DEFAULT_BATCH,
    on_batch: Optional[Callable[[int, Report], None]] = None,
    label: str = "stdin",
) -> StreamResult:
    """Same as :func:`stream_stdin` for an already-captured string (tests)."""
    return stream_analysis(
        text.splitlines(),
        options,
        batch_size=batch_size,
        on_batch=on_batch,
        label=label,
    )


def render_stream_summary(result: StreamResult, colors=None) -> str:
    """Closing text for ``--stream`` when ``--stream-json`` is not used."""
    paint = getattr(colors, "paint", lambda _style, text: text)
    stats = result.stats
    report = result.report
    lines = [paint("bold", "PathScope streaming summary")]
    lines.append(f"Lines read        : {stats.lines}")
    if stats.blank:
        lines.append(f"Blank lines       : {stats.blank}")
    if stats.comments:
        lines.append(f"Comment lines     : {stats.comments}")
    if stats.skipped:
        lines.append(f"Skipped lines     : {stats.skipped}")
    lines.append(f"URLs analysed     : {report.requests_analyzed}")
    lines.append(f"Parameters        : {report.parameters_analyzed}")
    lines.append(f"Batches           : {stats.batches}")
    lines.append(f"Candidates        : {report.candidate_count}")
    for band in ("high", "medium", "low"):
        lines.append(f"  {band:<7}          : {report.confidence_counts.get(band, 0)}")
    if report.findings:
        lines.append("")
        by_rule: dict = {}
        for finding in report.findings:
            by_rule[finding.rule] = by_rule.get(finding.rule, 0) + 1
        lines.append(paint("bold", "Candidates per rule"))
        for rule in sorted(by_rule):
            lines.append(f"  {rule:<28} {by_rule[rule]}")
    lines.append("")
    lines.append(paint("grey", "Candidates for manual review only."))
    return "\n".join(lines)


def stdin_is_a_pipe() -> bool:
    """True when stdin is piped/redirected rather than an interactive TTY."""
    try:
        return not sys.stdin.isatty()
    except (AttributeError, ValueError):  # pragma: no cover - exotic streams
        return True


def check_streamable(input_format: str) -> None:
    """Reject formats that cannot be streamed in a single pass."""
    streamable = {"auto", "urls", "httpx", "ffuf", "nuclei", "recon"}
    if input_format not in streamable:
        raise StreamError(
            f"--stream works with line-oriented input ({', '.join(sorted(streamable))}); "
            f"'{input_format}' requires a complete document. Drop --stream or pipe URLs."
        )


__all__ = [
    "DEFAULT_BATCH",
    "MAX_STREAM_LINES",
    "StreamError",
    "StreamStats",
    "check_streamable",
    "iter_url_requests",
    "stream_analysis",
    "stream_lines",
    "stream_report",
    "stream_stdin",
    "stdin_is_a_pipe",
    "stream_text",
    "render_stream_summary",
    "StreamResult",
]
