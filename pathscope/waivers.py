"""Committable waiver files (``--waivers FILE``).

The SQLite ledger is a good review store and a bad review *artefact*: it is
binary, it lives next to the person who ran the scan, and a pull request cannot
show a diff of it. A waiver file is the opposite -- plain JSON, in the
repository, reviewed like code:

    {
      "version": 1,
      "description": "Accepted risks for the acme-api surface",
      "waivers": [
        {
          "host": "api.acme.test",
          "path": "/documents/*",
          "parameter": "file",
          "rule": "name-exact",
          "reason": "values are validated against a signed allow-list upstream",
          "owner": "platform-team",
          "expires": "2027-01-31"
        }
      ]
    }

Design rules, and why each one:

* **Every waiver needs a reason and an owner.** A waiver without either is an
  anonymous permanent exception, which is what this feature exists to prevent.
* **A waiver needs at least one match dimension.** ``{}`` would waive every
  finding in every future run; that is refused rather than honoured.
* **Expiry is a date, not a duration.** A duration restarts every run, so it
  never actually expires.
* **Unknown keys are errors.** A typo in ``expirse`` must not silently produce
  an immortal waiver.
* **Matching is explicit.** A waiver never falls back to a fuzzy match: it
  matches on the fields it names and is silent about the rest.

Waivers are applied after the ledger and before the policy, so every output
(SARIF, JUnit, text, policy) sees the same decision.
"""

from __future__ import annotations

import datetime as _dt
import fnmatch
import json
import re
from dataclasses import dataclass, field
from typing import Dict, List, Optional, Sequence, Tuple

from .detector import Finding

WAIVER_KEYS = (
    "host",
    "path",
    "parameter",
    "rule",
    "location",
    "reason",
    "owner",
    "expires",
    "ticket",
    "id",
)
REQUIRED_KEYS = ("reason", "owner")
#: Fields that, if present, make a waiver selective rather than global.
MATCH_KEYS = ("host", "path", "parameter", "rule", "location")

MAX_WAIVERS = 5000
_DATE = re.compile(r"^\d{4}-\d{2}-\d{2}$")


class WaiverError(ValueError):
    """Raised when a waiver file cannot be read or is not usable."""


@dataclass(frozen=True)
class Waiver:
    """One declared, time-limited acceptance."""

    reason: str
    owner: str
    host: str = ""
    path: str = ""
    parameter: str = ""
    rule: str = ""
    location: str = ""
    expires: str = ""
    ticket: str = ""
    id: str = ""
    line: int = 0

    def expired(self, today: Optional[str] = None) -> bool:
        if not self.expires:
            return False
        return self.expires < (today or _today())

    def days_left(self, today: Optional[str] = None) -> Optional[int]:
        if not self.expires:
            return None
        start = _dt.date.fromisoformat(today or _today())
        end = _dt.date.fromisoformat(self.expires)
        return (end - start).days

    def describe(self) -> str:
        parts = [
            value
            for value in (
                self.host or "*",
                self.path or "*",
                f"[{self.location}]" if self.location else "",
                self.parameter or "*",
                f"rule={self.rule}" if self.rule else "",
            )
            if value
        ]
        return " ".join(parts)

    def as_dict(self) -> Dict[str, object]:
        payload: Dict[str, object] = {
            "host": self.host,
            "path": self.path,
            "parameter": self.parameter,
            "rule": self.rule,
            "location": self.location,
            "reason": self.reason,
            "owner": self.owner,
            "expires": self.expires,
        }
        if self.ticket:
            payload["ticket"] = self.ticket
        if self.id:
            payload["id"] = self.id
        return payload


def _today() -> str:
    return _dt.datetime.now(_dt.timezone.utc).strftime("%Y-%m-%d")


def _path_of(finding: Finding) -> str:
    from urllib.parse import urlsplit

    resource = finding.resource or "/"
    parts = urlsplit(resource)
    return parts.path if (parts.scheme or parts.netloc) else resource.split("?", 1)[0]


def waiver_matches(waiver: Waiver, finding: Finding) -> bool:
    """True when every field the waiver names matches the finding."""
    if waiver.host and not fnmatch.fnmatch(finding.host.lower(), waiver.host.lower()):
        return False
    if waiver.path and not fnmatch.fnmatch(_path_of(finding), waiver.path):
        return False
    if waiver.parameter and not fnmatch.fnmatch(
        finding.parameter.lower(), waiver.parameter.lower()
    ):
        return False
    if waiver.rule and finding.rule != waiver.rule:
        return False
    if waiver.location and finding.location != waiver.location:
        return False
    return True


@dataclass
class WaiverSet:
    """Every waiver in one or more files, plus what they matched."""

    source: str = ""
    waivers: List[Waiver] = field(default_factory=list)
    #: fingerprint -> waiver ids that matched it
    matches: Dict[str, List[str]] = field(default_factory=dict)
    #: waiver id -> number of findings it matched
    counts: Dict[str, int] = field(default_factory=dict)

    def active(self, today: Optional[str] = None) -> List[Waiver]:
        return [waiver for waiver in self.waivers if not waiver.expired(today)]

    def expired(self, today: Optional[str] = None) -> List[Waiver]:
        return [waiver for waiver in self.waivers if waiver.expired(today)]


def _identify(waiver: Waiver, index: int) -> str:
    if waiver.id:
        return waiver.id
    return f"waiver-{index}" if index else "waiver"


def parse_waivers(payload: object, source: str = "") -> WaiverSet:
    """Validate a decoded waiver document."""
    if not isinstance(payload, dict):
        raise WaiverError("a waiver file must be a JSON object")
    unknown = [key for key in payload if key not in ("version", "description", "waivers")]
    if unknown:
        raise WaiverError(
            "unknown top-level key(s): "
            + ", ".join(sorted(unknown))
            + " (accepted: version, description, waivers)"
        )
    version = payload.get("version", 1)
    if version != 1:
        raise WaiverError(f"unsupported waiver version {version!r} (expected 1)")
    raw = payload.get("waivers")
    if not isinstance(raw, list):
        raise WaiverError("'waivers' must be an array")
    if len(raw) > MAX_WAIVERS:
        raise WaiverError(f"{len(raw)} waivers (limit {MAX_WAIVERS})")

    result = WaiverSet(source=source)
    seen_ids: Dict[str, int] = {}
    for index, entry in enumerate(raw, start=1):
        if not isinstance(entry, dict):
            raise WaiverError(f"waiver #{index} must be a JSON object")
        unknown_fields = [key for key in entry if key not in WAIVER_KEYS]
        if unknown_fields:
            raise WaiverError(
                f"waiver #{index} has unknown key(s): "
                + ", ".join(sorted(unknown_fields))
                + f" (accepted: {', '.join(WAIVER_KEYS)})"
            )
        for required in REQUIRED_KEYS:
            value = entry.get(required)
            if not isinstance(value, str) or not value.strip():
                raise WaiverError(
                    f"waiver #{index} needs a non-empty '{required}': an "
                    "exception without one is an anonymous permanent decision"
                )
        if not any(entry.get(key) for key in MATCH_KEYS):
            raise WaiverError(
                f"waiver #{index} names no host, path, parameter, rule or "
                "location, so it would waive every finding in every run"
            )
        expires = entry.get("expires", "")
        if expires:
            if not isinstance(expires, str) or not _DATE.match(expires):
                raise WaiverError(
                    f"waiver #{index} 'expires' must be YYYY-MM-DD, got {expires!r}. "
                    "Durations are refused because they restart every run."
                )
            try:
                _dt.date.fromisoformat(expires)
            except ValueError as exc:
                raise WaiverError(
                    f"waiver #{index} 'expires' is not a real date: {expires}"
                ) from exc
        fields = {
            key: entry.get(key, "")
            for key in WAIVER_KEYS
            if key not in ("reason", "owner")
        }
        waiver = Waiver(
            reason=str(entry["reason"]).strip(),
            owner=str(entry["owner"]).strip(),
            **{key: (value if isinstance(value, str) else "") for key, value in fields.items()},
            line=index,
        )
        waiver = _with_id(waiver, _identify(waiver, len(result.waivers) + 1))
        if waiver.id in seen_ids:
            raise WaiverError(
                f"duplicate waiver id '{waiver.id}' (#{seen_ids[waiver.id]} and #{index})"
            )
        seen_ids[waiver.id] = index
        result.waivers.append(waiver)
    return result


def _with_id(waiver: Waiver, identifier: str) -> Waiver:
    from dataclasses import replace

    return replace(waiver, id=identifier)


def load_waivers(path: str) -> WaiverSet:
    """Read a waiver file from disk. Raises :class:`WaiverError`."""
    try:
        with open(path, "r", encoding="utf-8-sig") as handle:
            raw = handle.read()
    except OSError as exc:
        raise WaiverError(f"cannot read waivers '{path}': {exc.strerror or exc}") from exc
    try:
        payload = json.loads(raw)
    except json.JSONDecodeError as exc:
        raise WaiverError(
            f"waivers '{path}' is not valid JSON: line {exc.lineno}: {exc.msg}"
        ) from exc
    return parse_waivers(payload, source=path)


def merge(sets: Sequence[WaiverSet], source: str = "") -> WaiverSet:
    """Combine several waiver sets, refusing duplicate ids across files."""
    combined = WaiverSet(source=source or ", ".join(
        item.source for item in sets if item.source
    ))
    seen: Dict[str, str] = {}
    for item in sets:
        for waiver in item.waivers:
            if waiver.id in seen:
                raise WaiverError(
                    f"waiver id '{waiver.id}' appears in both {seen[waiver.id]} "
                    f"and {item.source}"
                )
            seen[waiver.id] = item.source
            combined.waivers.append(waiver)
    return combined


def apply_waivers(
    findings: Sequence[Finding],
    waivers: WaiverSet,
    *,
    today: Optional[str] = None,
) -> Tuple[int, int]:
    """Mark waived findings ``status='waived'``; returns ``(waived, expired_skipped)``.

    Expired waivers do **not** hide anything. That is the whole point of an
    expiry: the exception stops applying the day somebody said it would.
    """
    active = waivers.active(today)
    skipped = len(waivers.expired(today))
    waived = 0
    for finding in findings:
        for waiver in active:
            if waiver_matches(waiver, finding):
                finding.status = "waived"
                finding.note = (
                    f"waived by {waiver.id} ({waiver.owner}): {waiver.reason}"
                    + (f"; expires {waiver.expires}" if waiver.expires else "; no expiry")
                )
                waivers.matches.setdefault(finding.fingerprint, []).append(waiver.id)
                waivers.counts[waiver.id] = waivers.counts.get(waiver.id, 0) + 1
                waived += 1
                break
    return waived, skipped


def render_waivers(waivers: WaiverSet, today: Optional[str] = None) -> str:
    """Text view of a waiver set and what it matched."""
    lines = ["PathScope waivers", "=" * 84]
    if not waivers.waivers:
        lines.append("No waivers loaded.")
        return "\n".join(lines)
    active = waivers.active(today)
    expired = waivers.expired(today)
    lines.append(
        f"{len(waivers.waivers)} waiver(s) from {waivers.source or '(inline)'}: "
        f"{len(active)} active, {len(expired)} expired"
    )
    lines.append("")
    for waiver in waivers.waivers:
        state = "EXPIRED" if waiver.expired(today) else "active "
        count = waivers.counts.get(waiver.id, 0)
        lines.append(f"  [{state}] {waiver.id}: {waiver.describe()}")
        lines.append(f"           owner {waiver.owner}; matched {count} finding(s)")
        lines.append(f"           reason: {waiver.reason}")
        if waiver.expires:
            lines.append(f"           expires {waiver.expires}")
        lines.append("")
    if expired:
        lines.append(
            f"{len(expired)} waiver(s) have expired and no longer hide anything. "
            "Renew them, or delete them and fix the finding."
        )
        lines.append("")
    lines.append(
        "A waiver is a recorded, owned decision -- not a finding going away."
    )
    return "\n".join(lines)


def starter_waivers() -> str:
    """Contents written by ``--init-waivers``."""
    return (
        "{\n"
        '  "version": 1,\n'
        '  "description": "Accepted risks for this repository",\n'
        '  "waivers": [\n'
        "    {\n"
        '      "host": "api.example.test",\n'
        '      "path": "/documents/*",\n'
        '      "parameter": "file",\n'
        '      "rule": "name-exact",\n'
        '      "reason": "validated against a signed allow-list upstream",\n'
        '      "owner": "platform-team",\n'
        '      "expires": "2027-01-31",\n'
        '      "ticket": "SEC-1234"\n'
        "    }\n"
        "  ]\n"
        "}\n"
    )


__all__ = [
    "MATCH_KEYS",
    "MAX_WAIVERS",
    "REQUIRED_KEYS",
    "WAIVER_KEYS",
    "Waiver",
    "WaiverError",
    "WaiverSet",
    "apply_waivers",
    "load_waivers",
    "merge",
    "parse_waivers",
    "render_waivers",
    "starter_waivers",
    "waiver_matches",
]
