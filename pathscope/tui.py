"""A small, dependency-free terminal reviewer (``--tui``).

The TUI is a *viewer + marker*: it never runs a scan, never touches the network
and never writes anything but the reviewed ledger you point it at. It is built
on the standard library's :mod:`curses`, so it works over SSH on any Kali box.

Layout
    ┌ candidates ─────────────┬ details ──────────────────────────┐
    │ #  score  host  param   │ parameter, host, rule, reasons    │
    │ ...                     │ fingerprint, status               │
    └─────────────────────────┴───────────────────────────────────┘
    f filter  c confidence  m mark reviewed  u unmark  s save  ? help  q quit

Because curses needs a real terminal, the screen logic is isolated in
:class:`ReviewScreen` and the pure parts (filtering, navigation, status text)
are ordinary functions that the test suite exercises without a TTY.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import List, Optional, Sequence, Tuple

from .detector import Finding, Report

#: Keys handled by the screen (documented in the help pane).
HELP_LINES = (
    "PathScope reviewer",
    "",
    "  j / down     next candidate",
    "  k / up       previous candidate",
    "  g / G        first / last candidate",
    "  pgup/pgdn    move one page",
    "  /            filter by text (host, parameter, rule)",
    "  c            cycle confidence filter (all -> high -> medium -> low)",
    "  m            mark current candidate reviewed",
    "  u            unmark current candidate",
    "  s            save reviewed set to the ledger",
    "  r            refresh the view",
    "  ?            toggle this help",
    "  q            quit",
    "",
    "Marking only records the fingerprint; no request is ever sent.",
)

BANDS = ("high", "medium", "low")


class TuiUnavailable(RuntimeError):
    """Raised when curses cannot be used (no TTY, dumb terminal)."""


@dataclass
class ReviewState:
    """Everything the reviewer needs, independent of the screen."""

    report: Report
    marked: set = field(default_factory=set)
    filter_text: str = ""
    bands: Tuple[str, ...] = ()          # empty = all confidence levels
    band_index: int = 0                  # 0=all, 1=high, 2=medium, 3=low
    cursor: int = 0
    dirty: bool = False

    # -- filtering --------------------------------------------------------
    def visible(self) -> List[Finding]:
        """Findings after the text and confidence filters, in report order."""
        needle = self.filter_text.lower().strip()
        band = BANDS[self.band_index - 1] if self.band_index else ""
        rows: List[Finding] = []
        for finding in self.report.findings:
            if band and finding.confidence != band:
                continue
            if needle:
                haystack = " ".join(
                    (
                        finding.host,
                        finding.parameter,
                        finding.rule,
                        finding.location,
                        finding.fingerprint,
                    )
                ).lower()
                if needle not in haystack:
                    continue
            rows.append(finding)
        return rows

    # -- navigation -------------------------------------------------------
    def clamp(self) -> None:
        rows = self.visible()
        if not rows:
            self.cursor = 0
        else:
            self.cursor = max(0, min(self.cursor, len(rows) - 1))

    def move(self, delta: int) -> None:
        self.cursor += delta
        self.clamp()

    def first(self) -> None:
        self.cursor = 0

    def last(self) -> None:
        self.cursor = max(0, len(self.visible()) - 1)

    def page(self, size: int) -> None:
        self.move(max(1, size))

    def current(self) -> Optional[Finding]:
        rows = self.visible()
        return rows[self.cursor] if 0 <= self.cursor < len(rows) else None

    # -- filters ----------------------------------------------------------
    def set_filter(self, text: str) -> None:
        self.filter_text = text
        self.cursor = 0
        self.clamp()

    def cycle_band(self) -> str:
        self.band_index = (self.band_index + 1) % (len(BANDS) + 1)
        self.cursor = 0
        self.clamp()
        return self.band_label()

    def band_label(self) -> str:
        return BANDS[self.band_index - 1] if self.band_index else "all"

    # -- marking ----------------------------------------------------------
    def toggle_mark(self) -> bool:
        finding = self.current()
        if finding is None:
            return False
        if finding.fingerprint in self.marked:
            self.marked.discard(finding.fingerprint)
        else:
            self.marked.add(finding.fingerprint)
            self.dirty = True
        return True

    def unmark(self) -> bool:
        finding = self.current()
        if finding is None:
            return False
        self.marked.discard(finding.fingerprint)
        self.dirty = True
        return True

    def status_line(self) -> str:
        rows = self.visible()
        position = f"{self.cursor + 1}/{len(rows)}" if rows else "0/0"
        return (
            f"{self.report.candidate_count} candidate(s) | {position} | "
            f"conf={self.band_label()} | marked={len(self.marked)}"
            + (f" | filter='{self.filter_text}'" if self.filter_text else "")
            + (" | UNSAVED" if self.dirty else "")
        )


def build_state(report: Report, marked: Optional[Sequence[str]] = None) -> ReviewState:
    """Create a :class:`ReviewState` from a report and optional ledger set."""
    return ReviewState(report=report, marked=set(marked or ()))


# ---------------------------------------------------------------------------
# curses screen
# ---------------------------------------------------------------------------
class ReviewScreen:
    """Thin curses wrapper around :class:`ReviewState`."""

    def __init__(self, state: ReviewState) -> None:
        self.state = state
        self.stdscr = None
        self.show_help = False
        self.message = ""

    # -- lifecycle --------------------------------------------------------
    def open(self) -> None:
        try:
            import curses
        except ImportError as exc:  # pragma: no cover - Windows without curses
            raise TuiUnavailable(f"curses is unavailable: {exc}") from exc
        try:
            self.stdscr = curses.initscr()
            curses.noecho()
            curses.cbreak()
            self.stdscr.keypad(True)
            try:
                curses.curs_set(0)
            except curses.error:  # pragma: no cover - some terminals
                pass
        except Exception as exc:  # pragma: no cover - terminal edge cases
            self.close()
            raise TuiUnavailable(f"cannot initialise the terminal: {exc}") from exc

    def close(self) -> None:
        try:
            import curses

            if self.stdscr is not None:
                self.stdscr.keypad(False)
                curses.nocbreak()
                curses.echo()
                curses.endwin()
        except Exception:  # pragma: no cover - best effort restore
            pass
        self.stdscr = None

    # -- drawing ----------------------------------------------------------
    def draw(self) -> None:
        import curses

        screen = self.stdscr
        if screen is None:  # pragma: no cover - defensive
            return
        screen.erase()
        height, width = screen.getmaxyx()
        rows = self.state.visible()

        title = f" PathScope reviewer - {self.state.status_line()} "
        _safe_addstr(screen, 0, 0, title[: width - 1], curses.A_REVERSE)

        if self.show_help:
            for index, line in enumerate(HELP_LINES, start=2):
                if index >= height - 2:
                    break
                _safe_addstr(screen, index, 2, line[: width - 3])
            _footer(screen, height - 1, width, " ? close help   q quit ")
            screen.refresh()
            return

        list_width = max(30, min(60, width // 2))
        _safe_addstr(screen, 1, 1, "Candidates"[: list_width - 2], curses.A_BOLD)
        visible_capacity = max(1, height - 4)
        start = max(0, min(self.state.cursor, max(0, len(rows) - visible_capacity)))
        for offset in range(visible_capacity):
            index = start + offset
            if index >= len(rows):
                break
            finding = rows[index]
            marker = "*" if finding.fingerprint in self.state.marked else " "
            line = (
                f"{marker}{index + 1:>3} {finding.score:>3} "
                f"{finding.confidence[:4]:<4} {finding.parameter[:18]:<18} "
                f"{finding.host[: max(0, list_width - 34)]}"
            )
            attribute = curses.A_REVERSE if index == self.state.cursor else 0
            _safe_addstr(screen, 2 + offset, 0, line.ljust(list_width)[: list_width], attribute)

        _safe_addstr(screen, 1, list_width + 2, "Details"[: width - list_width - 3], curses.A_BOLD)
        finding = self.state.current()
        detail_lines = self._detail_lines(finding) if finding else ["No candidate selected."]
        for offset, line in enumerate(detail_lines[: height - 4]):
            _safe_addstr(screen, 2 + offset, list_width + 2, line[: width - list_width - 4])

        footer = " j/k move  / filter  c confidence  m mark  u unmark  s save  ? help  q quit "
        if self.message:
            footer = f" {self.message} " + footer
        _footer(screen, height - 1, width, footer)
        screen.refresh()

    def _detail_lines(self, finding: Finding) -> List[str]:
        lines = [
            f"#{finding.index} {finding.parameter}",
            f"host        {finding.host}",
            f"location    {finding.location}",
            f"rule        {finding.rule}",
            f"score       {finding.score}/100 ({finding.confidence})",
            f"fingerprint {finding.fingerprint}",
            f"request     {finding.method} {finding.resource}",
            f"marked      {'yes' if finding.fingerprint in self.state.marked else 'no'}",
            "",
            "Why:",
        ]
        lines.extend(f"  - {reason}" for reason in finding.reasons)
        return lines

    # -- input ------------------------------------------------------------
    def handle_key(self, key: int) -> bool:
        """Apply one key. Returns False when the screen should close."""
        import curses

        state = self.state
        page = max(1, (self.stdscr.getmaxyx()[0] if self.stdscr else 24) - 4)
        if key in (ord("q"), 27):
            return False
        if key == ord("?"):
            self.show_help = not self.show_help
        elif key in (ord("j"), curses.KEY_DOWN):
            state.move(1)
        elif key in (ord("k"), curses.KEY_UP):
            state.move(-1)
        elif key == ord("g"):
            state.first()
        elif key == ord("G"):
            state.last()
        elif key == curses.KEY_NPAGE:
            state.page(page)
        elif key == curses.KEY_PPAGE:
            state.page(-page)
        elif key == ord("c"):
            self.message = f"confidence: {state.cycle_band()}"
        elif key == ord("m"):
            if state.toggle_mark():
                self.message = "marked" if state.current() and state.current().fingerprint in state.marked else "unmarked"
        elif key == ord("u"):
            if state.unmark():
                self.message = "unmarked"
        elif key == ord("r"):
            state.clamp()
            self.message = "refreshed"
        elif key == ord("s"):
            self.message = "__SAVE__"
        elif key == ord("/"):
            self.message = "__FILTER__"
        return True

    def prompt(self, label: str, initial: str = "") -> str:
        """Read a single-line string at the bottom of the screen."""
        import curses

        screen = self.stdscr
        if screen is None:  # pragma: no cover - defensive
            return initial
        height, width = screen.getmaxyx()
        try:
            curses.curs_set(1)
        except curses.error:  # pragma: no cover
            pass
        buffer = list(initial)
        while True:
            _footer(screen, height - 1, width, f" {label}: {''.join(buffer)}")
            screen.refresh()
            key = screen.getch()
            if key in (10, 13, curses.KEY_ENTER):
                break
            if key == 27:
                buffer = []
                break
            if key in (curses.KEY_BACKSPACE, 127, 8):
                if buffer:
                    buffer.pop()
                continue
            if 32 <= key < 127:
                buffer.append(chr(key))
        try:
            curses.curs_set(0)
        except curses.error:  # pragma: no cover
            pass
        return "".join(buffer)

    # -- main loop --------------------------------------------------------
    def run(self, save: Optional[callable] = None) -> int:
        """Event loop. Returns the number of fingerprints marked."""
        screen = self.stdscr
        if screen is None:  # pragma: no cover - defensive
            return 0
        while True:
            self.draw()
            key = screen.getch()
            if not self.handle_key(key):
                break
            if self.message == "__SAVE__":
                self.message = ""
                if save is not None:
                    try:
                        count = save(sorted(self.state.marked))
                    except Exception as exc:  # noqa: BLE001 - show, never crash
                        self.message = f"save failed: {exc}"
                    else:
                        self.state.dirty = False
                        self.message = f"saved {count} fingerprint(s)"
            elif self.message == "__FILTER__":
                self.message = ""
                text = self.prompt("filter", self.state.filter_text)
                self.state.set_filter(text)
        return len(self.state.marked)


def _safe_addstr(screen, y: int, x: int, text: str, attribute: int = 0) -> None:
    """``addstr`` that tolerates the bottom-right corner and narrow terminals."""
    try:
        screen.addstr(y, x, text, attribute)
    except Exception:  # noqa: BLE001 - curses raises at the screen edge
        pass


def _footer(screen, y: int, width: int, text: str) -> None:
    try:
        import curses

        screen.addstr(y, 0, text[: width - 1].ljust(width - 1), curses.A_REVERSE)
    except Exception:  # noqa: BLE001
        pass


def available() -> bool:
    """True when a curses screen can probably be opened."""
    import sys

    try:
        import curses  # noqa: F401
    except ImportError:  # pragma: no cover - platform dependent
        return False
    try:
        return bool(sys.stdout.isatty() and sys.stdin.isatty())
    except Exception:  # pragma: no cover - exotic streams
        return False


__all__ = [
    "BANDS",
    "HELP_LINES",
    "ReviewScreen",
    "ReviewState",
    "TuiUnavailable",
    "available",
    "build_state",
]
