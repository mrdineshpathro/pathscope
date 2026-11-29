"""Optional stderr progress reporting (``--progress``).

Progress goes to stderr only, is rate-limited, and never writes to stdout, so
``--format json`` stays machine-readable. Lines are plain ASCII and are erased
in place with ``\\r`` only when stderr is a terminal; otherwise each update is
printed as its own line (CI logs keep a readable history).
"""

from __future__ import annotations

import sys
import time
from typing import Callable, Optional, TextIO

#: Minimum seconds between two updates (rate limit).
MIN_UPDATE_INTERVAL = 0.25


class Progress:
    """A small, dependency-free progress reporter."""

    def __init__(
        self,
        enabled: bool = False,
        stream: Optional[TextIO] = None,
        interval: float = MIN_UPDATE_INTERVAL,
        now: Callable[[], float] = time.monotonic,
    ) -> None:
        self.enabled = enabled
        self.stream = stream if stream is not None else sys.stderr
        self.interval = interval
        self.now = now
        self._last = 0.0
        self._phase = ""
        self._total = 0
        self._count = 0
        self._started = 0.0
        self._interactive = False
        try:
            self._interactive = bool(self.stream.isatty())
        except Exception:  # pragma: no cover - exotic streams
            self._interactive = False

    # -- lifecycle --------------------------------------------------------
    def start(self, phase: str, total: int = 0) -> None:
        if not self.enabled:
            return
        self._phase = phase
        self._total = max(0, total)
        self._count = 0
        self._started = self.now()
        # Backdate so the first update is always shown, then rate-limit.
        self._last = self._started - self.interval
        self._write(self._format(), force=True)

    def update(self, count: int, total: Optional[int] = None) -> None:
        if not self.enabled:
            return
        self._count = count
        if total is not None:
            self._total = max(0, total)
        current = self.now()
        if current - self._last < self.interval:
            return
        self._last = current
        self._write(self._format())

    def advance(self, step: int = 1) -> None:
        self.update(self._count + step)

    def finish(self, note: str = "") -> None:
        if not self.enabled:
            return
        elapsed = max(0.0, self.now() - self._started)
        detail = f" in {elapsed:.2f}s" if elapsed >= 0.01 else ""
        suffix = f" - {note}" if note else ""
        self._write(f"{self._phase}: done{detail}{suffix}", force=True, final=True)

    # -- rendering --------------------------------------------------------
    def _format(self) -> str:
        if self._total:
            percent = min(100, int(self._count * 100 / self._total))
            return f"{self._phase}: {self._count}/{self._total} ({percent}%)"
        return f"{self._phase}: {self._count}"

    def _write(self, text: str, force: bool = False, final: bool = False) -> None:
        if not self.enabled and not force:
            return
        try:
            if self._interactive and not final:
                self.stream.write("\r" + text.ljust(72))
                if final:
                    self.stream.write("\n")
            else:
                self.stream.write(text + "\n")
            self.stream.flush()
        except (OSError, ValueError):  # pragma: no cover - closed stderr
            self.enabled = False


class NullProgress(Progress):
    """A disabled progress reporter (used when ``--progress`` is absent)."""

    def __init__(self) -> None:  # noqa: D107 - trivial
        super().__init__(enabled=False)


__all__ = ["MIN_UPDATE_INTERVAL", "NullProgress", "Progress"]
