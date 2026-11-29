"""Offline URL extraction from local HTML and JavaScript (``--extract``).

The usual starting point for a review is "here is the front-end, what does it
call?". Normally that means reading a bundle by hand or watching a proxy. This
module reads **files you already have** and pulls the endpoint strings out:

* ``fetch("…")``, ``axios.get("…")``, ``xhr.open("GET", "…")``, ``$.ajax``,
* ``href`` / ``src`` / ``action`` / ``formaction`` attributes and ``<form>``
  definitions,
* bare absolute URLs and quoted path+query strings,
* ``import("…")`` and dynamic ``importScripts`` targets.

Nothing is fetched, opened or resolved: the input files are read as text and
the extracted strings are treated exactly like a URL list. Only endpoints on
the files' own origin are kept by default (a bundle is full of CDN and analytics
noise); ``--extract-all-hosts`` keeps everything.

Every extracted string goes through the same sanitiser and size limits as a
piped URL list, so a hostile file cannot inject terminal escapes or blow up
memory.
"""

from __future__ import annotations

import os
import re
from dataclasses import dataclass, field
from typing import Dict, List, Optional, Sequence

from .sources import (
    SOURCE_FILE,
    LoadResult,
    URLParseError,
    request_from_url,
)
from .textutil import sanitize_text

#: Files larger than this are skipped with a warning (a minified bundle is big).
MAX_FILE_BYTES = 8 * 1024 * 1024
#: Cap on extracted candidates per file, so one generated bundle stays sane.
MAX_URLS_PER_FILE = 20_000

#: The attribute/receiver patterns that mean "a URL is coming next".
_JS_CALL_PATTERNS = (
    # fetch("…"), fetch(`…`)
    re.compile(r"""\bfetch\s*\(\s*(['"`])([^'"`\s]{1,2048})\1"""),
    # axios.get("…"), axios.post('…')
    re.compile(r"""\baxios\s*\.\s*(?:get|post|put|patch|delete|head|options)\s*\(\s*(['"`])([^'"`\s]{1,2048})\1"""),
    # xhr.open("GET", "…")
    re.compile(r"""\.open\s*\(\s*(['"`])[A-Za-z]{3,7}\1\s*,\s*(['"`])([^'"`\s]{1,2048})\2"""),
    # $.ajax({url: "…"}), jQuery.get("…")
    re.compile(r"""\b(?:url|uri)\s*:\s*(['"`])([^'"`\s]{1,2048})\1"""),
    re.compile(r"""\$\.(?:get|post|ajax|getJSON)\s*\(\s*(['"`])([^'"`\s]{1,2048})\1"""),
    # new URL("…", location), new Request("…")
    re.compile(r"""\bnew\s+(?:URL|Request)\s*\(\s*(['"`])([^'"`\s]{1,2048})\1"""),
    # import("…"), importScripts("…")
    re.compile(r"""\bimport\s*\(\s*(['"`])([^'"`\s]{1,2048})\1"""),
    re.compile(r"""\bimportScripts\s*\(\s*(['"`])([^'"`\s]{1,2048})\1"""),
    # location.href = "…", window.location = "…"
    re.compile(r"""\blocation(?:\.href)?\s*=\s*(['"`])([^'"`\s]{1,2048})\1"""),
)

#: HTML attributes whose value is normally a URL.
_HTML_ATTRIBUTES = (
    "href", "src", "action", "formaction", "data-url", "data-href",
    "data-action", "poster", "cite",
)
_HTML_ATTR_RE = re.compile(
    r"""\b(?:""" + "|".join(_HTML_ATTRIBUTES) + r""")\s*=\s*(["'])([^"']{1,2048})\1""",
    re.IGNORECASE,
)
#: A quoted string that looks like an absolute URL.
_ABS_URL_RE = re.compile(r"""(['"])(https?://[^'"\s]{3,2048})\1""", re.IGNORECASE)
#: A quoted string that looks like "/path?query" or "path?query".
_PATH_QUERY_RE = re.compile(r"""(['"])((?:\.{0,2}/)?[A-Za-z0-9._~%/-]{1,512}\?[^'"\s=]{1,800}=[^'"\s]{0,1024})\1""")
#: Inline single-quoted query fragments inside a template literal.
_TEMPLATE_RE = re.compile(r"""`([^`]{1,2048}\?[^`]{1,2048})`""")


class ExtractError(RuntimeError):
    """Raised when extraction cannot proceed (bad file, nothing readable)."""


@dataclass
class Extracted:
    """One candidate string found in a file, with where it came from."""

    value: str
    file: str
    line: int
    kind: str          # fetch | attribute | absolute | path-query | template


@dataclass
class ExtractResult:
    """Everything one ``--extract`` run produced."""

    requests: List[object] = field(default_factory=list)
    warnings: List[str] = field(default_factory=list)
    found: List[Extracted] = field(default_factory=list)
    files_read: int = 0
    skipped_files: int = 0
    per_file: Dict[str, int] = field(default_factory=dict)

    def as_load_result(self, origin_hosts: Sequence[str]) -> LoadResult:
        """Return a :class:`LoadResult` ready for the normal analysis pipeline."""
        return LoadResult(requests=list(self.requests), warnings=list(self.warnings))


# ---------------------------------------------------------------------------
# extraction
# ---------------------------------------------------------------------------
def _line_of(text: str, index: int) -> int:
    return text.count("\n", 0, index) + 1


def _collect(regex: re.Pattern, text: str, kind: str, path: str) -> List[Extracted]:
    """Run one pattern and take the **last** capture group as the value.

    Every pattern here is written so the value is its final group: quoted
    strings put the quote first, and the attribute pattern is
    ``(quote) (value)``, while ``xhr.open`` is ``(quote) METHOD (quote) (value)``.
    """
    out: List[Extracted] = []
    group = regex.groups
    for match in regex.finditer(text):
        value = match.group(group)
        if not value:
            continue
        out.append(
            Extracted(
                value=sanitize_text(value).strip(),
                file=path,
                line=_line_of(text, match.start()),
                kind=kind,
            )
        )
    return out


def extract_text(text: str, path: str = "<text>") -> List[Extracted]:
    """Extract every URL-looking string from one document, in file order."""
    found: List[Extracted] = []
    for pattern in _JS_CALL_PATTERNS:
        found.extend(_collect(pattern, text, "fetch", path))
    found.extend(_collect(_HTML_ATTR_RE, text, "attribute", path))
    found.extend(_collect(_ABS_URL_RE, text, "absolute", path))
    found.extend(_collect(_PATH_QUERY_RE, text, "path-query", path))
    found.extend(_collect(_TEMPLATE_RE, text, "template", path))
    # Stable, deduplicated order: first occurrence wins.
    seen: set = set()
    unique: List[Extracted] = []
    for entry in found:
        key = entry.value
        if not key or key in seen:
            continue
        seen.add(key)
        unique.append(entry)
    return unique[:MAX_URLS_PER_FILE]


def _origin_of(value: str):
    from .sources import parse_url

    try:
        return parse_url(value).host.lower()
    except URLParseError:
        return ""


def origin_hosts(paths: Sequence[str], texts: Optional[Sequence[str]] = None) -> List[str]:
    """Guess the app's own host(s) from the file names and any absolute URLs.

    A bundle called ``app.js`` says nothing, but a page that references
    ``https://app.test/api`` does: we keep that host so relative paths can be
    resolved against it.
    """
    hosts: List[str] = []
    for text in list(texts or ()) + list(paths):
        for match in _ABS_URL_RE.finditer(text):
            host = _origin_of(match.group(2))
            if host and host not in hosts:
                hosts.append(host)
    return hosts


#: Host fragments that almost always mean "not the application itself".
THIRD_PARTY_HINTS = (
    "cdn.", "static.", "assets.", "fonts.", "analytics.", "googletagmanager",
    "google-analytics", "doubleclick", "facebook", "twitter", "linkedin",
    "cloudflare", "jsdelivr", "unpkg", "bootstrapcdn", "gstatic", "sentry",
    "segment.", "mixpanel", "hotjar", "newrelic", "datadoghq", "bugsnag",
)


def _looks_like_third_party(host: str) -> bool:
    lowered = (host or "").lower()
    return any(hint in lowered for hint in THIRD_PARTY_HINTS)


def _to_url(value: str, host: str) -> str:
    """Turn an extracted string into something the URL parser accepts."""
    text = value.strip()
    if text.startswith("//"):
        return "https:" + text
    if text.startswith("/"):
        return f"https://{host}{text}" if host else ""
    if re.match(r"^https?://", text, re.IGNORECASE):
        return text
    if host and ("?" in text or text.startswith("./") or text.startswith("../")):
        return f"https://{host}/{text.lstrip('./')}"
    return ""


def extract_paths(
    paths: Sequence[str],
    *,
    base_host: str = "",
    keep_all_hosts: bool = False,
    read=None,
) -> ExtractResult:
    """Extract endpoints from local files and build analysable requests."""
    result = ExtractResult()
    if not paths:
        raise ExtractError("--extract needs at least one local file")

    texts: List[str] = []
    for path in paths:
        if not os.path.exists(path):
            raise ExtractError(f"cannot read '{path}': no such file")
        if os.path.isdir(path):
            raise ExtractError(f"'{path}' is a directory; pass files, not folders")
        try:
            size = os.path.getsize(path)
        except OSError as exc:  # pragma: no cover - filesystem edge
            raise ExtractError(f"cannot stat '{path}': {exc.strerror or exc}") from exc
        if size > MAX_FILE_BYTES:
            result.skipped_files += 1
            result.warnings.append(
                f"{path}: skipped ({size} bytes; limit {MAX_FILE_BYTES})"
            )
            continue
        payload = read(path) if read is not None else _read_file(path)
        result.files_read += 1
        texts.append(payload)
        found = extract_text(payload, path)
        result.found.extend(found)
        result.per_file[path] = len(found)

    hosts_all = origin_hosts(paths, texts)
    # The app's own origin is the host with the most absolute references in the
    # files, which in practice is the front-end itself; CDN, analytics and font
    # hosts each appear once or twice. Adopting a lone third-party host as the
    # origin would resolve relative paths onto somebody else's domain, so a
    # clear winner is required.
    counts: Dict[str, int] = {}
    for text in texts:
        for match in _ABS_URL_RE.finditer(text):
            host_name = _origin_of(match.group(2))
            if host_name:
                counts[host_name] = counts.get(host_name, 0) + 1
    primary = ""
    if counts:
        ranked = sorted(counts.items(), key=lambda item: (-item[1], item[0]))
        # A lone host is only trusted when it looks like the app itself rather
        # than a CDN/analytics domain; otherwise a relative path would be
        # silently resolved onto a third party.
        if len(ranked) == 1:
            if not _looks_like_third_party(ranked[0][0]):
                primary = ranked[0][0]
        elif ranked[0][1] > ranked[1][1]:
            primary = ranked[0][0]
    if not primary and not base_host:
        result.warnings.append(
            "no single application origin could be inferred from the files; "
            "pass --extract-host (or --extract-all-hosts) to resolve relative paths"
        )
    host = base_host or primary
    # With no trusted origin there is nothing to resolve against and no basis
    # for deciding which absolute hosts belong to the app, so only an explicit
    # --extract-host (or --extract-all-hosts) produces output. Dropping them is
    # the honest outcome: a guess here would misattribute someone's CDN.
    allowed = {base_host} if base_host else ({primary} if primary else set())
    if not allowed and not keep_all_hosts:
        result.warnings.append(
            "refusing to guess the application origin; pass --extract-host HOST "
            "for relative paths or --extract-all-hosts to keep every absolute URL"
        )

    seen: set = set()
    for entry in result.found:
        url = _to_url(entry.value, host)
        if not url:
            continue
        if not keep_all_hosts:
            host_of_url = _origin_of(url)
            # An empty `allowed` set means "no trusted origin", not "anything
            # goes": keep nothing that we cannot attribute to the app.
            if host_of_url and host_of_url not in allowed:
                continue
        if url in seen:
            continue
        seen.add(url)
        try:
            request = request_from_url(url, SOURCE_FILE, f"{entry.file}:{entry.line}")
        except URLParseError:
            continue
        result.requests.append(request)
    if not result.requests:
        result.warnings.append(
            "no usable endpoints were extracted "
            "(relative paths need an absolute URL in the same file for the origin)"
        )
    return result


def _read_file(path: str) -> str:
    try:
        with open(path, "r", encoding="utf-8-sig", errors="replace") as handle:
            return handle.read()
    except OSError as exc:
        raise ExtractError(f"cannot read '{path}': {exc.strerror or exc}") from exc


# ---------------------------------------------------------------------------
# rendering
# ---------------------------------------------------------------------------
def render_extract(result: ExtractResult, *, limit: int = 40) -> str:
    """Summary of what was found, and where."""
    lines = ["PathScope extraction", "=" * 84]
    lines.append(f"Files read        : {result.files_read}")
    if result.skipped_files:
        lines.append(f"Files skipped     : {result.skipped_files}")
    lines.append(f"Endpoints found   : {len(result.requests)}")
    lines.append("")
    for path, count in sorted(result.per_file.items()):
        lines.append(f"  {sanitize_text(path):<44} {count} string(s)")
    by_kind: Dict[str, int] = {}
    for entry in result.found:
        by_kind[entry.kind] = by_kind.get(entry.kind, 0) + 1
    if by_kind:
        lines.append("")
        lines.append("By source")
        for kind in sorted(by_kind):
            lines.append(f"  {kind:<16} {by_kind[kind]}")
    if result.found:
        lines.append("")
        lines.append("First endpoints (file:line)")
        for entry in result.found[:limit]:
            lines.append(
                f"  {sanitize_text(entry.file)}:{entry.line}  "
                f"{sanitize_text(entry.value)[:90]}"
            )
        if len(result.found) > limit:
            lines.append(f"  ... {len(result.found) - limit} more")
    for warning in result.warnings:
        lines.append(f"warning: {sanitize_text(warning)}")
    lines.append("")
    lines.append("Extraction is passive: the files are read locally and never fetched.")
    return "\n".join(lines)


__all__ = [
    "ExtractError",
    "ExtractResult",
    "Extracted",
    "MAX_FILE_BYTES",
    "MAX_URLS_PER_FILE",
    "extract_paths",
    "extract_text",
    "origin_hosts",
    "render_extract",
]
