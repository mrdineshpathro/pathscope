"""Review ledger backed by SQLite (``--ledger FILE``).

The flat JSON ledgers from 2.1 answer "is this fingerprint reviewed?". A team
eventually needs more: *who* reviewed it, *why*, *when*, and what changed
afterwards. This module stores that in a single local SQLite database using the
standard library's :mod:`sqlite3` module.

Schema
    ``reviews``   one row per reviewed fingerprint: status, reviewer, note,
                  timestamps, first/last score, host, parameter, rule.
    ``events``    append-only audit trail: every state change with its actor
                  and note, so history is never lost.

Nothing here leaves the machine, and no parameter value is ever stored.
"""

from __future__ import annotations

import calendar
import os
import re
import sqlite3
import time
from dataclasses import dataclass
from typing import Dict, Iterable, List, Optional

from .detector import Finding

SCHEMA_VERSION = 2

#: Review statuses accepted on the command line.
STATUS_REVIEWED = "reviewed"
STATUS_ACCEPTED = "accepted"   # reviewed and accepted as-is (risk decision)
STATUS_FALSE_POSITIVE = "false-positive"
STATUS_RESOLVED = "resolved"
STATUSES = (STATUS_REVIEWED, STATUS_ACCEPTED, STATUS_FALSE_POSITIVE, STATUS_RESOLVED)

#: Statuses that count as "known" for a baseline.
KNOWN_STATUSES = frozenset(STATUSES)

SCHEMA = """
CREATE TABLE IF NOT EXISTS meta (
    key TEXT PRIMARY KEY,
    value TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS reviews (
    fingerprint TEXT PRIMARY KEY,
    status TEXT NOT NULL,
    host TEXT NOT NULL DEFAULT '',
    parameter TEXT NOT NULL DEFAULT '',
    leaf TEXT NOT NULL DEFAULT '',
    location TEXT NOT NULL DEFAULT '',
    rule TEXT NOT NULL DEFAULT '',
    score INTEGER NOT NULL DEFAULT 0,
    reviewer TEXT NOT NULL DEFAULT '',
    owner TEXT NOT NULL DEFAULT '',
    note TEXT NOT NULL DEFAULT '',
    expires_at TEXT NOT NULL DEFAULT '',
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS reviews_host ON reviews(host);
CREATE INDEX IF NOT EXISTS reviews_status ON reviews(status);
CREATE INDEX IF NOT EXISTS reviews_parameter ON reviews(parameter);
CREATE TABLE IF NOT EXISTS events (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    fingerprint TEXT NOT NULL,
    action TEXT NOT NULL,
    status TEXT NOT NULL,
    reviewer TEXT NOT NULL DEFAULT '',
    note TEXT NOT NULL DEFAULT '',
    at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS events_fingerprint ON events(fingerprint);
"""


class LedgerError(RuntimeError):
    """Raised when the ledger cannot be opened, written or queried."""


def _now() -> str:
    """UTC timestamp, second precision (deterministic enough for an audit log)."""
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())


#: Accepted ``--ledger-expire`` grammars: ``30d``, ``12h``, ``90m``, ``2w``, ``none``.
_EXPIRE_PATTERN = re.compile(r"^(\d+)\s*([smhdw])$", re.IGNORECASE)
_EXPIRE_UNITS = {"s": 1, "m": 60, "h": 3600, "d": 86400, "w": 604800}


def parse_expiry(spec: str, *, now: Optional[str] = None) -> str:
    """Turn ``30d`` (or ``none``) into an absolute UTC timestamp.

    Returns an empty string for ``none``/``never``, meaning the review does not
    expire. Raises :class:`LedgerError` for anything else, so a typo never
    silently creates a review that lives forever.
    """
    text = (spec or "").strip().lower()
    if text in ("", "none", "never", "no", "off"):
        return ""
    match = _EXPIRE_PATTERN.match(text)
    if not match:
        raise LedgerError(
            f"invalid expiry '{spec}': use Ns/Nm/Nh/Nd/Nw (e.g. 30d) or 'none'"
        )
    amount = int(match.group(1))
    unit = match.group(2).lower()
    seconds = amount * _EXPIRE_UNITS[unit]
    base = _ts_to_epoch(now or _now())
    return _epoch_to_ts(base + seconds)


def _ts_to_epoch(stamp: str) -> float:
    """Parse ``YYYY-MM-DDTHH:MM:SSZ`` (or a bare date) to epoch seconds."""
    text = (stamp or "").strip()
    if not text:
        return time.time()
    for fmt in ("%Y-%m-%dT%H:%M:%SZ", "%Y-%m-%dT%H:%M:%S", "%Y-%m-%d"):
        try:
            return calendar.timegm(time.strptime(text[:19] if "%S" in fmt else text, fmt))
        except ValueError:
            continue
    raise LedgerError(f"invalid timestamp '{stamp}'")


def _epoch_to_ts(epoch: float) -> str:
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(epoch))


def days_until(stamp: str, now: Optional[str] = None) -> Optional[int]:
    """Whole days from ``now`` to ``stamp``; ``None`` for an empty stamp."""
    if not stamp:
        return None
    delta = _ts_to_epoch(stamp) - _ts_to_epoch(now or _now())
    # Floor toward zero so "5 days away" never reads as "6".
    days = int(delta // 86400) if delta >= 0 else -int((-delta + 86399) // 86400)
    return days


@dataclass
class Review:
    """One reviewed fingerprint."""

    fingerprint: str
    status: str
    host: str = ""
    parameter: str = ""
    leaf: str = ""
    location: str = ""
    rule: str = ""
    score: int = 0
    reviewer: str = ""
    owner: str = ""
    note: str = ""
    #: ISO-8601 UTC date/time after which this review is stale. Empty = never.
    expires_at: str = ""
    created_at: str = ""
    updated_at: str = ""

    def is_expired(self, now: Optional[str] = None) -> bool:
        """True when the review carried an expiry that has now passed."""
        if not self.expires_at:
            return False
        return self.expires_at <= (now or _now())

    def expires_in_days(self, now: Optional[str] = None) -> Optional[int]:
        """Whole days until expiry (negative when overdue), or ``None``."""
        remaining = days_until(self.expires_at, now)
        return remaining


#: Columns added after schema 1, with the SQL used to backfill them.
_MIGRATIONS = (
    ("reviews", "owner", "ALTER TABLE reviews ADD COLUMN owner TEXT NOT NULL DEFAULT ''"),
    ("reviews", "expires_at", "ALTER TABLE reviews ADD COLUMN expires_at TEXT NOT NULL DEFAULT ''"),
)


def _columns(connection: sqlite3.Connection, table: str) -> set:
    return {
        row[1]
        for row in connection.execute(f"PRAGMA table_info({table})").fetchall()
    }


def _migrate(connection: sqlite3.Connection) -> None:
    """Bring a ledger written by an older PathScope up to the current schema.

    Old ledgers keep working: missing columns are added with neutral defaults
    (no owner, no expiry), so nothing suddenly becomes stale.
    """
    existing = _columns(connection, "reviews")
    if not existing:  # pragma: no cover - schema just created it
        return
    for table, column, statement in _MIGRATIONS:
        if table == "reviews" and column not in existing:
            connection.execute(statement)
    version = connection.execute(
        "SELECT value FROM meta WHERE key = 'schema_version'"
    ).fetchone()
    if version is not None and str(version[0]) != str(SCHEMA_VERSION):
        connection.execute(
            "UPDATE meta SET value = ? WHERE key = 'schema_version'",
            (str(SCHEMA_VERSION),),
        )


class Ledger:
    """A local SQLite review ledger."""

    def __init__(self, path: str) -> None:
        self.path = path
        self._connection: Optional[sqlite3.Connection] = None

    # -- lifecycle --------------------------------------------------------
    def connect(self) -> sqlite3.Connection:
        if self._connection is not None:
            return self._connection
        try:
            connection = sqlite3.connect(self.path, timeout=5.0)
        except sqlite3.Error as exc:  # pragma: no cover - filesystem edge
            raise LedgerError(f"cannot open ledger '{self.path}': {exc}") from exc
        connection.row_factory = sqlite3.Row
        try:
            connection.executescript(SCHEMA)
            _migrate(connection)
            connection.execute(
                "INSERT OR IGNORE INTO meta(key, value) VALUES('schema_version', ?)",
                (str(SCHEMA_VERSION),),
            )
            connection.execute(
                "INSERT OR IGNORE INTO meta(key, value) VALUES('tool', 'PathScope')",
                (),
            )
            connection.commit()
        except sqlite3.Error as exc:
            raise LedgerError(f"cannot initialise ledger '{self.path}': {exc}") from exc
        self._connection = connection
        return connection

    def close(self) -> None:
        if self._connection is not None:
            self._connection.close()
            self._connection = None

    def __enter__(self) -> "Ledger":
        self.connect()
        return self

    def __exit__(self, *_exc) -> None:
        self.close()

    # -- writes -----------------------------------------------------------
    def record(
        self,
        fingerprint: str,
        *,
        status: str = STATUS_REVIEWED,
        host: str = "",
        parameter: str = "",
        location: str = "",
        rule: str = "",
        score: int = 0,
        reviewer: str = "",
        owner: str = "",
        note: str = "",
        expire: str = "",
        action: str = "marked",
    ) -> Review:
        """Insert or update one review and append an audit event.

        ``expire`` accepts ``30d``-style durations (see :func:`parse_expiry`);
        an existing expiry is kept unless a new one is given.
        """
        if status not in STATUSES:
            raise LedgerError(
                f"unknown status '{status}' (choose from {', '.join(STATUSES)})"
            )
        if not fingerprint:
            raise LedgerError("fingerprint must not be empty")
        connection = self.connect()
        now = _now()
        expires_at = parse_expiry(expire, now=now) if expire else ""
        try:
            existing = connection.execute(
                "SELECT * FROM reviews WHERE fingerprint = ?", (fingerprint,)
            ).fetchone()
            if existing is None:
                connection.execute(
                    "INSERT INTO reviews(fingerprint, status, host, parameter, leaf,"
                    " location, rule, score, reviewer, owner, note, expires_at,"
                    " created_at, updated_at)"
                    " VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                    (
                        fingerprint, status, host, parameter, parameter.lower(),
                        location, rule, int(score), reviewer, owner, note,
                        expires_at, now, now,
                    ),
                )
                action = "marked"
            else:
                connection.execute(
                    "UPDATE reviews SET status=?, host=COALESCE(NULLIF(?, ''), host),"
                    " parameter=COALESCE(NULLIF(?, ''), parameter),"
                    " leaf=COALESCE(NULLIF(?, ''), leaf),"
                    " location=COALESCE(NULLIF(?, ''), location),"
                    " rule=COALESCE(NULLIF(?, ''), rule),"
                    " score=?, reviewer=COALESCE(NULLIF(?, ''), reviewer),"
                    " owner=COALESCE(NULLIF(?, ''), owner),"
                    " note=?, expires_at=COALESCE(NULLIF(?, ''), expires_at),"
                    " updated_at=? WHERE fingerprint=?",
                    (
                        status, host, parameter, parameter.lower(), location, rule,
                        int(score), reviewer, owner, note, expires_at, now,
                        fingerprint,
                    ),
                )
            connection.execute(
                "INSERT INTO events(fingerprint, action, status, reviewer, note, at)"
                " VALUES(?,?,?,?,?,?)",
                (fingerprint, action, status, reviewer, note, now),
            )
            connection.commit()
        except sqlite3.Error as exc:
            raise LedgerError(f"cannot write ledger '{self.path}': {exc}") from exc
        stored = self.get(fingerprint)
        assert stored is not None  # just written
        return stored

    def record_findings(
        self,
        findings: Iterable[Finding],
        *,
        status: str = STATUS_REVIEWED,
        reviewer: str = "",
        owner: str = "",
        note: str = "",
        expire: str = "",
    ) -> int:
        """Mark every finding as reviewed. Returns the number of rows written."""
        count = 0
        for finding in findings:
            self.record(
                finding.fingerprint,
                status=status,
                host=finding.host,
                parameter=finding.parameter,
                location=finding.location,
                rule=finding.rule,
                score=finding.score,
                reviewer=reviewer,
                owner=owner,
                note=note,
                expire=expire,
            )
            count += 1
        return count

    def forget(self, fingerprint: str, *, reviewer: str = "", note: str = "") -> bool:
        """Remove one review (an audit event is still recorded)."""
        connection = self.connect()
        try:
            cursor = connection.execute(
                "DELETE FROM reviews WHERE fingerprint = ?", (fingerprint,)
            )
            if cursor.rowcount:
                connection.execute(
                    "INSERT INTO events(fingerprint, action, status, reviewer, note, at)"
                    " VALUES(?,?,?,?,?,?)",
                    (fingerprint, "forgot", "", reviewer, note, _now()),
                )
            connection.commit()
            return bool(cursor.rowcount)
        except sqlite3.Error as exc:
            raise LedgerError(f"cannot write ledger '{self.path}': {exc}") from exc

    # -- reads ------------------------------------------------------------
    def get(self, fingerprint: str) -> Optional[Review]:
        connection = self.connect()
        row = connection.execute(
            "SELECT * FROM reviews WHERE fingerprint = ?", (fingerprint,)
        ).fetchone()
        return _row_to_review(row) if row else None

    def all_reviews(self) -> List[Review]:
        connection = self.connect()
        rows = connection.execute(
            "SELECT * FROM reviews ORDER BY updated_at DESC, fingerprint"
        ).fetchall()
        return [_row_to_review(row) for row in rows]

    def find(
        self,
        *,
        host: str = "",
        parameter: str = "",
        status: str = "",
        rule: str = "",
        reviewer: str = "",
    ) -> List[Review]:
        """Filter reviews by any combination of columns (literal matches)."""
        clauses: List[str] = []
        values: List[str] = []
        for column, value in (
            ("host", host),
            ("parameter", parameter),
            ("status", status),
            ("rule", rule),
            ("reviewer", reviewer),
        ):
            if value:
                clauses.append(f"{column} = ?")
                values.append(value)
        query = "SELECT * FROM reviews"
        if clauses:
            query += " WHERE " + " AND ".join(clauses)
        query += " ORDER BY updated_at DESC, fingerprint"
        connection = self.connect()
        return [_row_to_review(row) for row in connection.execute(query, values)]

    def fingerprints(self) -> set:
        """All reviewed fingerprints, for baseline/suppression use."""
        connection = self.connect()
        return {
            row[0]
            for row in connection.execute("SELECT fingerprint FROM reviews").fetchall()
        }

    def stale(self, *, now: Optional[str] = None) -> List[Review]:
        """Reviews carrying an expiry that has passed, soonest first."""
        moment = now or _now()
        expired = [
            review
            for review in self.all_reviews()
            if review.expires_at and review.expires_at <= moment
        ]
        expired.sort(key=lambda review: (review.expires_at, review.fingerprint))
        return expired

    def expiring_soon(self, days: int = 7, *, now: Optional[str] = None) -> List[Review]:
        """Reviews expiring within ``days`` (excluding those already stale)."""
        moment = now or _now()
        horizon = _epoch_to_ts(_ts_to_epoch(moment) + max(0, days) * 86400)
        upcoming = [
            review
            for review in self.all_reviews()
            if review.expires_at and moment < review.expires_at <= horizon
        ]
        upcoming.sort(key=lambda review: (review.expires_at, review.fingerprint))
        return upcoming

    def clear_expiry(self, fingerprint: str, *, reviewer: str = "") -> bool:
        """Make one review permanent again (audited as ``extended``)."""
        connection = self.connect()
        try:
            cursor = connection.execute(
                "UPDATE reviews SET expires_at = '', updated_at = ?"
                " WHERE fingerprint = ? AND expires_at != ''",
                (_now(), fingerprint),
            )
            if cursor.rowcount:
                connection.execute(
                    "INSERT INTO events(fingerprint, action, status, reviewer, note, at)"
                    " VALUES(?,?,?,?,?,?)",
                    (fingerprint, "extended", "no-expiry", reviewer, "", _now()),
                )
            connection.commit()
            return bool(cursor.rowcount)
        except sqlite3.Error as exc:
            raise LedgerError(f"cannot write ledger '{self.path}': {exc}") from exc

    def notes(self) -> Dict[str, str]:
        """Fingerprint -> note map, for the ``--show-known`` Status column."""
        connection = self.connect()
        return {
            row["fingerprint"]: row["note"] or row["status"]
            for row in connection.execute(
                "SELECT fingerprint, note, status FROM reviews"
            ).fetchall()
        }

    def events(self, fingerprint: str = "", limit: int = 50) -> List[Dict[str, object]]:
        """Audit trail, newest last (or newest first when limited)."""
        connection = self.connect()
        if fingerprint:
            rows = connection.execute(
                "SELECT * FROM events WHERE fingerprint = ? ORDER BY id DESC LIMIT ?",
                (fingerprint, max(1, int(limit))),
            ).fetchall()
        else:
            rows = connection.execute(
                "SELECT * FROM events ORDER BY id DESC LIMIT ?", (max(1, int(limit)),)
            ).fetchall()
        return [dict(row) for row in rows]

    def stats(self, *, now: Optional[str] = None) -> Dict[str, object]:
        """Counts per status, first/last activity, and how many reviews are stale."""
        connection = self.connect()
        by_status = {
            row["status"]: row["count"]
            for row in connection.execute(
                "SELECT status, COUNT(*) AS count FROM reviews GROUP BY status"
            ).fetchall()
        }
        total = connection.execute("SELECT COUNT(*) FROM reviews").fetchone()[0]
        events = connection.execute("SELECT COUNT(*) FROM events").fetchone()[0]
        first = connection.execute(
            "SELECT MIN(created_at) FROM reviews"
        ).fetchone()[0] or ""
        last = connection.execute(
            "SELECT MAX(updated_at) FROM reviews"
        ).fetchone()[0] or ""
        reviewers = [
            row[0]
            for row in connection.execute(
                "SELECT DISTINCT reviewer FROM reviews WHERE reviewer != ''"
                " ORDER BY reviewer"
            ).fetchall()
        ]
        moment = now or _now()
        stale = connection.execute(
            "SELECT COUNT(*) FROM reviews WHERE expires_at != '' AND expires_at <= ?",
            (moment,),
        ).fetchone()[0]
        with_expiry = connection.execute(
            "SELECT COUNT(*) FROM reviews WHERE expires_at != ''"
        ).fetchone()[0]
        return {
            "total": total,
            "by_status": by_status,
            "events": events,
            "first": first,
            "last": last,
            "reviewers": reviewers,
            "with_expiry": with_expiry,
            "stale": stale,
        }

    # -- interoperability ------------------------------------------------
    def to_baseline_payload(self) -> Dict[str, object]:
        """Export as a ``--baseline``/``--suppress`` compatible document."""
        return {
            "tool": "PathScope",
            "source": "ledger",
            "suppressions": [
                {"fingerprint": review.fingerprint, "note": review.note or review.status}
                for review in self.all_reviews()
            ],
        }

    def import_json_ledger(self, payload: object, *, reviewer: str = "") -> int:
        """Import the flat ``{"suppressions": [...]}`` format from 2.1."""
        entries = payload.get("suppressions") if isinstance(payload, dict) else None
        if not isinstance(entries, list):
            raise LedgerError("expected a JSON object with a 'suppressions' array")
        count = 0
        for entry in entries:
            if not isinstance(entry, dict):
                continue
            fingerprint = entry.get("fingerprint")
            if not isinstance(fingerprint, str) or not fingerprint:
                continue
            note = entry.get("note")
            self.record(
                fingerprint,
                host=str(entry.get("host", "")),
                parameter=str(entry.get("parameter", "")),
                rule=str(entry.get("rule", "")),
                score=int(entry.get("score", 0) or 0),
                reviewer=reviewer,
                note=note if isinstance(note, str) else "",
                action="imported",
            )
            count += 1
        return count


def _row_to_review(row: sqlite3.Row) -> Review:
    return Review(
        fingerprint=row["fingerprint"],
        status=row["status"],
        host=row["host"],
        parameter=row["parameter"],
        leaf=row["leaf"],
        location=row["location"],
        rule=row["rule"],
        score=row["score"],
        reviewer=row["reviewer"],
        owner=row["owner"] if "owner" in row.keys() else "",
        note=row["note"],
        expires_at=row["expires_at"] if "expires_at" in row.keys() else "",
        created_at=row["created_at"],
        updated_at=row["updated_at"],
    )


def open_ledger(path: str) -> Ledger:
    """Open (and initialise) a ledger, translating errors to :class:`LedgerError`."""
    directory = os.path.dirname(os.path.abspath(path))
    if directory and not os.path.isdir(directory):
        raise LedgerError(f"cannot open ledger '{path}': no such directory")
    ledger = Ledger(path)
    ledger.connect()
    return ledger


__all__ = [
    "KNOWN_STATUSES",
    "SCHEMA_VERSION",
    "STATUSES",
    "STATUS_ACCEPTED",
    "STATUS_FALSE_POSITIVE",
    "STATUS_RESOLVED",
    "STATUS_REVIEWED",
    "Ledger",
    "LedgerError",
    "Review",
    "open_ledger",
]
