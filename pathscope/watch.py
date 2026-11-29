"""Live re-analysis of a growing capture file (``--watch``).

A proxy or browser keeps appending to a HAR file; this module re-reads it on a
timer and reports **only** candidates that were not reported before. Nothing is
sent, no file is opened beyond the capture the user named, and every iteration
is a normal local parse.

The loop is deliberately synchronous and easy to test: :func:`watch_once`
performs one stable read + diffuse and returns what changed, while
:func:`watch_forever` adds the sleeping and Ctrl-C handling.
"""

from __future__ import annotations

import hashlib
import os
import sys
import time
from dataclasses import dataclass, field
from typing import Callable, List, Optional, Set, TextIO

from .detector import AnalysisOptions, Finding, Report, analyze_requests
from .sources import INPUT_FORMAT_AUTO, InputError, LoadResult, load_file

#: Minimum and maximum accepted polling interval, in seconds.
MIN_INTERVAL = 0.2
MAX_INTERVAL = 3600.0


class WatchError(RuntimeError):
    """Raised when the watched file cannot be read."""


@dataclass
class WatchState:
    """Everything the loop remembers between polls."""

    seen_fingerprints: Set[str] = field(default_factory=set)
    signature: str = ""
    polls: int = 0
    reports: int = 0
    warnings: Set[str] = field(default_factory=set)
    last_report: Optional[Report] = None
    skipped: int = 0
    last_size: int = -1

    def note_size(self, size: int) -> bool:
        """Return True when the file shrank (rotated/replaced) and reset state."""
        shrank = self.last_size >= 0 and size < self.last_size
        if shrank:
            self.seen_fingerprints.clear()
            self.warnings.clear()
        self.last_size = size
        return shrank


def file_signature(path: str) -> str:
    """Cheap content signature (size + mtime), used to skip unchanged polls."""
    try:
        info = os.stat(path)
    except OSError as exc:
        raise WatchError(f"cannot stat '{path}': {exc.strerror or exc}") from exc
    return f"{info.st_size}:{info.st_mtime_ns}"


def _content_hash(requests: List[object]) -> str:
    digest = hashlib.sha256()
    for request in requests:
        digest.update(repr(getattr(request, "dedupe_key", request)).encode("utf-8", "replace"))
    return digest.hexdigest()


def watch_once(
    path: str,
    options: AnalysisOptions,
    state: WatchState,
    input_format: str = INPUT_FORMAT_AUTO,
) -> tuple:
    """One poll. Returns ``(new_findings, warnings, loaded_count, changed)``.

    ``changed`` is false when the file has not moved since the previous poll, in
    which case no parsing happens at all.
    """
    signature = file_signature(path)
    if signature == state.signature:
        return [], [], 0, False
    state.signature = signature
    state.polls += 1
    size = int(signature.split(":", 1)[0])
    rotated = state.note_size(size)
    try:
        loaded: LoadResult = load_file(path, input_format)
    except InputError as exc:
        raise WatchError(str(exc)) from exc
    except Exception as exc:  # noqa: BLE001 - partial writes are normal
        raise WatchError(f"cannot parse '{path}': {exc}") from exc

    state.skipped = loaded.skipped
    report = analyze_requests(loaded.requests, options)
    report.warnings = list(loaded.warnings)
    report.skipped = loaded.skipped
    state.last_report = report

    fresh: List[Finding] = []
    for finding in report.findings:
        if finding.fingerprint in state.seen_fingerprints:
            continue
        state.seen_fingerprints.add(finding.fingerprint)
        fresh.append(finding)
    new_warnings = [w for w in loaded.warnings if w not in state.warnings]
    state.warnings.update(new_warnings)
    if rotated:
        # A replaced capture starts a new baseline: everything in it is new.
        state.seen_fingerprints = {finding.fingerprint for finding in fresh} | {
            finding.fingerprint for finding in report.findings
        }
    if fresh:
        state.reports += 1
    return fresh, new_warnings, len(loaded.requests), True


def format_watch_batch(
    findings: List[Finding], stream: TextIO, color: bool = False
) -> None:
    """Print a compact one-line-per-new-candidate summary to ``stream``."""
    for finding in findings:
        band = finding.confidence.upper()
        if color:
            code = {"HIGH": "31", "MEDIUM": "33", "LOW": "36"}.get(band, "0")
            band = f"\x1b[{code}m{band}\x1b[0m"
        stream.write(
            f"[new] {finding.host:<28} {finding.location:<6} "
            f"{finding.parameter:<20} {band:<10} {finding.score:>3}/100 "
            f"{finding.rule}\n"
        )
    stream.flush()


def watch_forever(
    path: str,
    options: AnalysisOptions,
    *,
    interval: float = 2.0,
    input_format: str = INPUT_FORMAT_AUTO,
    stdout: Optional[TextIO] = None,
    stderr: Optional[TextIO] = None,
    sleep: Callable[[float], None] = time.sleep,
    now: Callable[[], float] = time.monotonic,
    max_polls: Optional[int] = None,
) -> int:
    """Poll ``path`` until interrupted (or ``max_polls`` is reached).

    Returns the number of batches emitted. Ctrl-C is handled by the caller.
    """
    stdout = stdout or sys.stdout
    stderr = stderr or sys.stderr
    interval = max(MIN_INTERVAL, min(MAX_INTERVAL, float(interval)))
    state = WatchState()
    started = now()
    stdout.write(
        f"Watching {path} every {interval:g}s for new candidates. "
        "Press Ctrl-C to stop. No requests are sent.\n"
    )
    stdout.flush()
    poll_count = 0
    shown_waiting = False
    retries = 0
    try:
        while True:
            poll_count += 1
            try:
                fresh, warnings, loaded, changed = watch_once(
                    path, options, state, input_format
                )
            except WatchError as exc:
                retries += 1
                # Transient failures are expected while a proxy is writing;
                # report the first few and then stay quiet until it recovers.
                if retries <= 3:
                    print(f"watch: {exc} (will retry)", file=stderr)
                fresh, warnings, loaded, changed = [], [], 0, True
            else:
                retries = 0
            if changed:
                for warning in warnings:
                    print(f"warning: {warning}", file=stderr)
                if fresh:
                    format_watch_batch(fresh, stdout)
                    shown_waiting = False
                elif not shown_waiting:
                    stdout.write(
                        f"No candidates yet ({loaded} request(s) analyzed). "
                        "Waiting for changes...\n"
                    )
                    stdout.flush()
                    shown_waiting = True
            if max_polls is not None and poll_count >= max_polls:
                break
            sleep(interval)
    except KeyboardInterrupt:
        stdout.write("\n")
    elapsed = now() - started
    stdout.write(
        f"Stopped after {poll_count} poll(s) in {elapsed:.1f}s; "
        f"{len(state.seen_fingerprints)} candidate(s) seen in total.\n"
    )
    stdout.flush()
    return state.reports


__all__ = [
    "MAX_INTERVAL",
    "MIN_INTERVAL",
    "WatchError",
    "WatchState",
    "file_signature",
    "format_watch_batch",
    "watch_forever",
    "watch_once",
]
