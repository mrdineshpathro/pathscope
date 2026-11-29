"""Path-family clustering (``--cluster``).

Two hundred candidates is not two hundred decisions. Most of them are the same
parameter appearing on routes that differ only in an identifier:

    /api/v1/documents/8811/view?file=...
    /api/v1/documents/9002/view?file=...
    /api/v1/documents/1450/view?file=...

That is **one** family, not three. Reviewer attention should be spent once per
shape of route, not once per row in a log.

This module groups findings into families by a *route shape*: the resource path
with identifier-looking segments replaced by a placeholder, plus the parameter
name. Grouping is a **view**: it never rewrites findings, never merges
fingerprints and never changes what the ledger records. A review still applies
to one concrete fingerprint, so clustering cannot quietly accept endpoints
nobody looked at.

No value is ever read here; only the resource path and the parameter name.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Dict, List, Sequence, Tuple
from urllib.parse import urlsplit

from .detector import Finding
from .heuristics import canonical_name

#: Placeholder written into a normalised route.
ID_PLACEHOLDER = "{id}"

#: A segment that is an identifier rather than a word.
_ID_PATTERNS: Tuple[re.Pattern, ...] = (
    re.compile(r"^\d+$"),                                   # 8811
    re.compile(r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$"),  # uuid
    re.compile(r"^[0-9a-f]{16,}$"),                         # long hex
    re.compile(r"^[0-9a-f]{8,}-[0-9a-f-]+$"),               # dashed id
    re.compile(r"^v?\d+(\.\d+)?$"),                         # version-ish, kept out of route shape
    re.compile(r"^[A-Za-z0-9_-]{20,}$"),                    # opaque token segment
)


@dataclass
class Family:
    """One route shape plus the parameter candidates seen on it."""

    key: str
    host: str
    route: str
    parameter: str
    members: List[Finding] = field(default_factory=list)

    @property
    def count(self) -> int:
        return len(self.members)

    @property
    def location(self) -> str:
        return self.best.location

    @property
    def best(self) -> Finding:
        return max(self.members, key=lambda f: (f.score, f.occurrences))

    @property
    def score(self) -> int:
        return self.best.score

    @property
    def confidence(self) -> str:
        order = {"high": 0, "medium": 1, "low": 2}
        return min(
            (member.confidence for member in self.members),
            key=lambda c: order.get(c, 3),
        )

    @property
    def rules(self) -> List[str]:
        seen: List[str] = []
        for member in self.members:
            for rule in member.rules:
                if rule not in seen:
                    seen.append(rule)
        return seen

    @property
    def resources(self) -> List[str]:
        return sorted({member.resource for member in self.members})

    @property
    def occurrences(self) -> int:
        return sum(member.occurrences for member in self.members)

    def as_dict(self) -> Dict[str, object]:
        return {
            "key": self.key,
            "host": self.host,
            "route": self.route,
            "parameter": self.parameter,
            "location": self.location,
            "score": self.score,
            "confidence": self.confidence,
            "candidates": self.count,
            "occurrences": self.occurrences,
            "rules": self.rules,
            "resources": self.resources,
            "fingerprints": [member.fingerprint for member in self.members],
        }


def _looks_like_identifier(segment: str) -> bool:
    return any(pattern.match(segment) for pattern in _ID_PATTERNS)


def route_shape(path: str) -> str:
    """Normalise one path into a route shape.

    ``/api/v1/documents/8811/view`` -> ``/api/v1/documents/{id}/view``

    Version prefixes (``v1``, ``v2.1``) are **kept** on purpose: an upgrade is
    a genuinely different surface and burying it would defeat the point.
    """
    segments = [part for part in (path or "/").split("/") if part != ""]
    shaped: List[str] = []
    previous = ""
    for segment in segments:
        if _looks_like_identifier(segment) and not _is_version(segment):
            shaped.append(ID_PLACEHOLDER)
        else:
            shaped.append(segment)
        previous = segment
    del previous
    return "/" + "/".join(shaped) if shaped else "/"


def _is_version(segment: str) -> bool:
    return bool(re.match(r"^v\d+(\.\d+)?$", segment, re.IGNORECASE))


def _path_of(resource: str) -> str:
    """Extract the path component from a resource string (never the query)."""
    if not resource:
        return "/"
    parts = urlsplit(resource)
    if parts.scheme or parts.netloc:
        return parts.path or "/"
    # A bare path was given.
    return resource.split("?", 1)[0] or "/"


def family_key(finding) -> str:
    """The grouping key for one finding (or the key of an existing family).

    Accepting a :class:`Family` as well makes it possible to ask "would these
    two clusters merge?" without reaching into internals.
    """
    if isinstance(finding, Family):
        return "\x1f".join(
            (
                finding.host.lower(),
                finding.route,
                finding.location,
                canonical_name(finding.parameter),
            )
        )
    return "\x1f".join(
        (
            finding.host.lower(),
            route_shape(_path_of(finding.resource)),
            finding.location,
            canonical_name(finding.parameter),
        )
    )


def cluster(findings: Sequence[Finding]) -> List[Family]:
    """Group findings into families, best-scoring family first."""
    grouped: Dict[str, Family] = {}
    order: List[str] = []
    for finding in findings:
        key = family_key(finding)
        family = grouped.get(key)
        if family is None:
            family = Family(
                key=key,
                host=finding.host,
                route=route_shape(_path_of(finding.resource)),
                parameter=finding.parameter,
            )
            grouped[key] = family
            order.append(key)
        family.members.append(finding)
    families = [grouped[key] for key in order]
    families.sort(
        key=lambda fam: (
            -fam.score,
            -fam.count,
            fam.host,
            fam.route,
            canonical_name(fam.parameter),
        )
    )
    return families


def render_clusters(families: Sequence[Family], total: int = 0) -> str:
    """``--cluster`` as text: one line per family plus the collapse ratio."""
    lines = ["PathScope path families", "=" * 84]
    if not families:
        lines.append("No candidates to cluster.")
        return "\n".join(lines)

    lines.append(
        f"{total or sum(fam.count for fam in families)} candidate(s) collapsed "
        f"into {len(families)} family/families."
    )
    lines.append("")
    lines.append(f"  {'#':>3}  {'score':>5}  {'conf':<6}  {'rows':>4}  family")
    for index, family in enumerate(families, start=1):
        lines.append(
            f"  {index:>3}  {family.score:>5}  {family.confidence:<6}  "
            f"{family.count:>4}  {family.host}{family.route}  "
            f"[{family.location}] {family.parameter}"
        )
    lines.append("")
    lines.append(
        "A family is a view, not a merge: each row keeps its own fingerprint and "
        "a review still covers one endpoint."
    )
    lines.append(
        "Review the family once, then decide the pattern -- not every row in it."
    )
    return "\n".join(lines)


def as_dict(families: Sequence[Family]) -> List[Dict[str, object]]:
    return [family.as_dict() for family in families]


__all__ = [
    "Family",
    "ID_PLACEHOLDER",
    "as_dict",
    "cluster",
    "family_key",
    "render_clusters",
    "route_shape",
]
