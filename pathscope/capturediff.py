"""Capture-to-capture diff (``--diff-capture OLD``).

``--baseline`` compares a *report* with a previous report: it answers "which
candidates are new since last time?". That misses a very common case — the
endpoint changed shape. If ``?file=`` becomes ``?document=``, the old
fingerprint disappears and a brand-new one appears, so a report diff reports
"1 new, 1 resolved" when what actually happened is "the parameter was renamed".

This module compares the **captures themselves** at the request level:

* endpoints added, removed, and unchanged,
* parameters added, removed, and **renamed** (same endpoint, a shared name
  token, optionally confirmed by a matching value shape),
* locations that moved (a query parameter that became a form field),
* value *shape* changes for a parameter that still exists (e.g. ``/a/b`` to a
  UUID) — reported as a shape description, never the value.

Everything is computed from what the operator supplied. Nothing is fetched,
resolved, or replayed, and renamed-pair detection never prints a value: it
compares value shape descriptors only.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Dict, Iterable, List, Optional, Sequence, Tuple

from .detector import fingerprint
from .sources import Request, canonical
from .textutil import decode_forms, sanitize_text
from .valueshape import shape_label

#: How many renames to offer for one endpoint before giving up (cheap guard).
MAX_RENAME_SCAN = 40
#: Maximum rows printed per section by the renderer.
MAX_ROWS = 60


class CaptureDiffError(RuntimeError):
    """Raised when the two captures cannot be compared."""


@dataclass(frozen=True)
class Endpoint:
    """An endpoint identity: host + path, without the query string."""

    host: str
    resource: str
    method: str = "GET"

    @property
    def key(self) -> str:
        return f"{self.method} {self.resource}"

    def __str__(self) -> str:
        return self.key


@dataclass
class ParameterChange:
    """One parameter that differs between the two captures."""

    parameter: str
    location: str
    kind: str                      # added | removed | renamed | shape | location
    endpoint: Endpoint
    previous: str = ""             # old parameter name (renames)
    shape_before: str = ""
    shape_after: str = ""

    def describe(self) -> str:
        if self.kind == "renamed":
            return f"{self.previous} -> {self.parameter}"
        if self.kind == "shape":
            return f"{self.parameter}: {self.shape_before} -> {self.shape_after}"
        if self.kind == "location":
            return f"{self.parameter}: {self.shape_before} -> {self.location}"
        return self.parameter


@dataclass
class CaptureDiff:
    """The complete comparison between two captures."""

    #: Endpoints that gained at least one parameter.
    new_endpoints: List[Endpoint] = field(default_factory=list)
    #: Endpoints present before and gone now.
    removed_endpoints: List[Endpoint] = field(default_factory=list)
    #: Endpoint count unchanged and no parameter changes.
    unchanged_endpoints: int = 0
    changes: List[ParameterChange] = field(default_factory=list)

    @property
    def added(self) -> List[ParameterChange]:
        return [change for change in self.changes if change.kind == "added"]

    @property
    def removed(self) -> List[ParameterChange]:
        return [change for change in self.changes if change.kind == "removed"]

    @property
    def renamed(self) -> List[ParameterChange]:
        return [change for change in self.changes if change.kind == "renamed"]

    @property
    def reshaped(self) -> List[ParameterChange]:
        return [change for change in self.changes if change.kind == "shape"]

    @property
    def moved(self) -> List[ParameterChange]:
        return [change for change in self.changes if change.kind == "location"]

    @property
    def has_differences(self) -> bool:
        return bool(
            self.new_endpoints
            or self.removed_endpoints
            or self.changes
        )

    def as_dict(self) -> Dict[str, object]:
        return {
            "new_endpoints": [str(endpoint) for endpoint in self.new_endpoints],
            "removed_endpoints": [str(endpoint) for endpoint in self.removed_endpoints],
            "unchanged_endpoints": self.unchanged_endpoints,
            "added": [self._entry(change) for change in self.added],
            "removed": [self._entry(change) for change in self.removed],
            "renamed": [self._entry(change) for change in self.renamed],
            "reshaped": [self._entry(change) for change in self.reshaped],
            "moved": [self._entry(change) for change in self.moved],
        }

    @staticmethod
    def _entry(change: ParameterChange) -> Dict[str, object]:
        return {
            "endpoint": str(change.endpoint),
            "parameter": change.parameter,
            "previous": change.previous,
            "location": change.location,
            "kind": change.kind,
            "shape_before": change.shape_before,
            "shape_after": change.shape_after,
        }


# ---------------------------------------------------------------------------
# capture model
# ---------------------------------------------------------------------------
def _endpoint_of(request: Request) -> Endpoint:
    return Endpoint(
        host=request.url.host.lower(),
        resource=request.url.display_resource,
        method=(request.method or "GET").upper(),
    )


def _shape_of(value: str) -> str:
    """Describe a value's shape without disclosing it.

    The descriptor is the vocabulary ``valueshape`` already uses for demotion
    (``uuid``, ``hash``, ``absolute-path``, ``scalar`` ...), so the diff reads
    the same way everywhere else in PathScope.
    """
    text = value or ""
    # Values arrive percent-encoded; compare the decoded shape.
    try:
        text = decode_forms(text, 2)[-1][1]
    except Exception:  # pragma: no cover - malformed escapes
        text = text
    return shape_label(text)


@dataclass
class _Capture:
    """Indexed view of one capture."""

    parameters: Dict[Endpoint, Dict[Tuple[str, str], str]]
    order: List[Endpoint]

    def keys(self, endpoint: Endpoint) -> Dict[Tuple[str, str], str]:
        return self.parameters.get(endpoint, {})


def _index(requests: Iterable[Request]) -> _Capture:
    parameters: Dict[Endpoint, Dict[Tuple[str, str], str]] = {}
    order: List[Endpoint] = []
    for request in requests:
        endpoint = _endpoint_of(request)
        if endpoint not in parameters:
            parameters[endpoint] = {}
            order.append(endpoint)
        table = parameters[endpoint]
        for parameter in request.parameters:
            name = canonical(parameter.name)
            key = (name, parameter.location)
            # Keep the first non-empty value seen: enough for a shape compare,
            # and stable regardless of capture ordering.
            if key not in table or (not table[key] and parameter.value):
                table[key] = parameter.value or ""
    return _Capture(parameters=parameters, order=order)


# ---------------------------------------------------------------------------
# comparison
# ---------------------------------------------------------------------------
def _value_is_empty(value: str) -> bool:
    return not (value or "").strip()


def _similar_shapes(left: str, right: str) -> bool:
    """True when two value shapes are close enough to suggest a rename."""
    if not left or not right:
        return False
    if left == right:
        return True
    families = (
        {"absolute-path", "traversal", "windows-path", "path-like", "text"},
        {"uuid", "hash", "base64", "jwt"},
        {"scalar", "boolean", "number"},
    )
    for family in families:
        if left in family and right in family:
            return True
    return False


def _detect_renames(
    gone: List[Tuple[str, str]],
    arrived: List[Tuple[str, str]],
    before: Dict[Tuple[str, str], str],
    after: Dict[Tuple[str, str], str],
) -> Dict[Tuple[str, str], Tuple[str, str]]:
    """Pair removed and added names on the same endpoint that look renamed.

    A pair is a rename only when the two names **share a token**, optionally
    confirmed by a matching value shape. Sharing a token is the part that has
    evidence behind it (``file`` -> ``file_id``, ``doc_path`` -> ``file_path``);
    "the values happen to look alike" is not, and pairing on shape alone
    produced confident nonsense like ``q`` -> ``file`` and ``page`` -> ``offset``.

    ``file`` -> ``document`` is therefore *not* reported as a rename: the two
    names have nothing in common, and guessing would be worse than saying
    "one parameter went, another arrived".
    """
    pairs: Dict[Tuple[str, str], Tuple[str, str]] = {}
    if not gone or not arrived or len(gone) * len(arrived) > MAX_RENAME_SCAN ** 2:
        return pairs

    from .heuristics import tokenize_name

    def tokens(name: str) -> set:
        try:
            return {token for token in tokenize_name(name) if token}
        except Exception:  # pragma: no cover - defensive
            return {name}

    used: set = set()
    for old_key in gone:
        old_name, old_location = old_key
        old_shape = _shape_of(before.get(old_key, ""))
        best: Optional[Tuple[int, Tuple[str, str]]] = None
        for new_key in arrived:
            if new_key in used:
                continue
            new_name, new_location = new_key
            if new_location != old_location:
                continue
            shared = tokens(old_name) & tokens(new_name)
            if not shared:
                continue
            score = 2 + len(shared)
            if _similar_shapes(old_shape, _shape_of(after.get(new_key, ""))):
                score += 2
            if best is None or score > best[0]:
                best = (score, new_key)
        if best is not None:
            used.add(best[1])
            pairs[old_key] = best[1]
    return pairs


def compare(old: Sequence[Request], new: Sequence[Request]) -> CaptureDiff:
    """Compare two captures and return the structural differences."""
    if not old and not new:
        raise CaptureDiffError("both captures are empty; nothing to compare")
    before = _index(old)
    after = _index(new)
    diff = CaptureDiff()

    before_keys = set(before.parameters)
    after_keys = set(after.parameters)

    diff.removed_endpoints = sorted(
        before_keys - after_keys, key=lambda endpoint: (endpoint.host, endpoint.resource)
    )
    diff.new_endpoints = sorted(
        after_keys - before_keys, key=lambda endpoint: (endpoint.host, endpoint.resource)
    )

    for endpoint in sorted(before_keys & after_keys, key=str):
        changes_before = len(diff.changes)
        old_params = before.keys(endpoint)
        new_params = after.keys(endpoint)
        gone = sorted(set(old_params) - set(new_params))
        arrived = sorted(set(new_params) - set(old_params))
        unchanged = set(old_params) & set(new_params)

        renames = _detect_renames(gone, arrived, old_params, new_params)
        renamed_old = set(renames)
        renamed_new = set(renames.values())

        for old_key, new_key in sorted(renames.items()):
            diff.changes.append(
                ParameterChange(
                    parameter=new_key[0],
                    location=new_key[1],
                    kind="renamed",
                    endpoint=endpoint,
                    previous=old_key[0],
                    shape_before=_shape_of(old_params.get(old_key, "")),
                    shape_after=_shape_of(new_params.get(new_key, "")),
                )
            )

        for key in gone:
            if key in renamed_old:
                continue
            # A location move (query -> body) with the same name is its own kind.
            moved = [
                other for other in arrived
                if other[0] == key[0] and other not in renamed_new
            ]
            if moved:
                renamed_new.add(moved[0])
                diff.changes.append(
                    ParameterChange(
                        parameter=key[0],
                        location=moved[0][1],
                        kind="location",
                        endpoint=endpoint,
                        shape_before=key[1],
                        shape_after=moved[0][1],
                    )
                )
                continue
            diff.changes.append(
                ParameterChange(
                    parameter=key[0],
                    location=key[1],
                    kind="removed",
                    endpoint=endpoint,
                    shape_before=_shape_of(old_params.get(key, "")),
                )
            )

        for key in arrived:
            if key in renamed_new:
                continue
            diff.changes.append(
                ParameterChange(
                    parameter=key[0],
                    location=key[1],
                    kind="added",
                    endpoint=endpoint,
                    shape_after=_shape_of(new_params.get(key, "")),
                )
            )

        for key in sorted(unchanged):
            old_shape = _shape_of(old_params.get(key, ""))
            new_shape = _shape_of(new_params.get(key, ""))
            if _value_is_empty(old_params.get(key, "")) or _value_is_empty(
                new_params.get(key, "")
            ):
                continue
            if old_shape and new_shape and old_shape != new_shape:
                diff.changes.append(
                    ParameterChange(
                        parameter=key[0],
                        location=key[1],
                        kind="shape",
                        endpoint=endpoint,
                        shape_before=old_shape,
                        shape_after=new_shape,
                    )
                )

        if len(diff.changes) == changes_before:
            diff.unchanged_endpoints += 1

    diff.changes.sort(key=lambda change: (str(change.endpoint), change.kind, change.parameter))
    return diff


# ---------------------------------------------------------------------------
# rendering
# ---------------------------------------------------------------------------
def render_diff(diff: CaptureDiff, *, old_label: str = "old", new_label: str = "new") -> str:
    """Human-readable diff, values replaced by shape descriptors."""
    lines = ["PathScope capture diff", "=" * 84]
    lines.append(f"  before: {sanitize_text(old_label)}")
    lines.append(f"  after : {sanitize_text(new_label)}")
    lines.append("")
    if not diff.has_differences:
        lines.append("No structural differences: both captures expose the same endpoints")
        lines.append("and parameters.")
        return "\n".join(lines)

    def section(title: str, rows: Iterable[str], empty: str = "") -> None:
        rows = list(rows)
        lines.append(f"{title} ({len(rows)})")
        if not rows:
            lines.append(f"  {empty or 'none'}")
        for row in rows[:MAX_ROWS]:
            lines.append(f"  {row}")
        if len(rows) > MAX_ROWS:
            lines.append(f"  ... {len(rows) - MAX_ROWS} more")
        lines.append("")

    section(
        "Endpoints only in the new capture",
        [str(endpoint) for endpoint in diff.new_endpoints],
    )
    section(
        "Endpoints only in the old capture",
        [str(endpoint) for endpoint in diff.removed_endpoints],
    )
    section(
        "Renamed parameters (same endpoint, shared name token)",
        [
            f"{change.endpoint}: {change.describe()}"
            + (f" [{change.shape_before}]" if change.shape_before else "")
            for change in diff.renamed
        ],
    )
    section(
        "New parameters",
        [f"{change.endpoint}: {change.parameter} ({change.location})" for change in diff.added],
    )
    section(
        "Removed parameters",
        [f"{change.endpoint}: {change.parameter} ({change.location})" for change in diff.removed],
    )
    section(
        "Location changes (query/body/form)",
        [f"{change.endpoint}: {change.describe()}" for change in diff.moved],
    )
    section(
        "Value shape changes (values are never printed)",
        [f"{change.endpoint}: {change.describe()}" for change in diff.reshaped],
    )
    lines.append(f"Unchanged endpoints: {diff.unchanged_endpoints}")
    lines.append("")
    lines.append("Candidates for manual review only; no requests were sent.")
    return "\n".join(lines)


def diff_to_findings(diff: CaptureDiff) -> List[Dict[str, object]]:
    """Convert renames and additions into finding-shaped dicts.

    Used by ``--diff-capture`` with ``--format json`` so the diff can feed the
    same pipelines as a normal report. Scores are deliberately constant and low:
    a structural change is a *review prompt*, not evidence of a problem.
    """
    entries: List[Dict[str, object]] = []
    for change in diff.renamed:
        entries.append(
            {
                "kind": "renamed",
                "endpoint": str(change.endpoint),
                "host": change.endpoint.host,
                "parameter": change.parameter,
                "previous": change.previous,
                "location": change.location,
                "shape_before": change.shape_before,
                "shape_after": change.shape_after,
                "fingerprint": fingerprint(
                    change.endpoint.host,
                    change.location,
                    change.parameter,
                    "capture-renamed",
                    change.endpoint.resource,
                ),
            }
        )
    for change in diff.added:
        entries.append(
            {
                "kind": "added",
                "endpoint": str(change.endpoint),
                "host": change.endpoint.host,
                "parameter": change.parameter,
                "location": change.location,
                "shape_after": change.shape_after,
                "fingerprint": fingerprint(
                    change.endpoint.host,
                    change.location,
                    change.parameter,
                    "capture-added",
                    change.endpoint.resource,
                ),
            }
        )
    return entries


__all__ = [
    "CaptureDiff",
    "CaptureDiffError",
    "Endpoint",
    "MAX_ROWS",
    "ParameterChange",
    "compare",
    "diff_to_findings",
    "render_diff",
]
