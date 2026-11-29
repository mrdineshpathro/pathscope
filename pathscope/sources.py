"""Input parsing for PathScope: URLs, URL lists, stdin and local HAR 1.2 files.

All parsing is local. No URL is fetched, no connection is opened, and HAR
entries are never replayed. Parameter values are carried as plain strings.
"""

from __future__ import annotations

import json
import os
from dataclasses import dataclass, field
from typing import Any, Dict, Iterable, List, Optional, Sequence, Tuple
from urllib.parse import unquote_plus, urlsplit, urlunsplit

from .textutil import sanitize_text

# Source kinds shown in reports.
SOURCE_URL = "url"
SOURCE_FILE = "file"
SOURCE_STDIN = "stdin"
SOURCE_HAR = "har"

# Parameter locations.
LOCATION_QUERY = "query"
LOCATION_FORM = "form"
LOCATION_JSON = "json"

#: Safety limits so a hostile or accidental huge HAR cannot exhaust memory.
MAX_HAR_ENTRIES = 20000
MAX_JSON_DEPTH = 24
MAX_JSON_PARAMETERS = 5000
MAX_VALUE_CHARS = 20000

QUERY_SEPARATORS = "&"


class URLParseError(ValueError):
    """Raised when a line cannot be interpreted as an http(s) URL."""


class InputError(RuntimeError):
    """Raised when an input file cannot be read or is not what it claims."""


@dataclass(frozen=True)
class URLInfo:
    """Locally parsed URL metadata."""

    raw: str
    scheme: str
    host: str
    port: Optional[int]
    path: str
    query: str

    @property
    def display_host(self) -> str:
        host = self.host
        if ":" in host and not host.startswith("["):
            host = f"[{host}]"
        if self.port and self.port not in (80, 443):
            return f"{host}:{self.port}"
        return host

    @property
    def display_resource(self) -> str:
        """Scheme+host+path only: the query string is never shown by default."""
        host = self.host
        if ":" in host and not host.startswith("["):
            host = f"[{host}]"
        netloc = host if not self.port else f"{host}:{self.port}"
        return urlunsplit((self.scheme, netloc, self.path or "/", "", ""))


@dataclass(frozen=True)
class Parameter:
    """One name/value pair exactly as it appears in the input."""

    name: str
    value: str
    location: str = LOCATION_QUERY
    occurrence: int = 1

    def key(self) -> Tuple[str, str]:
        return (self.location, canonical(self.name))


@dataclass
class Request:
    """A single analysed request and the source it came from."""

    url: URLInfo
    source_type: str
    source_label: str
    parameters: List[Parameter] = field(default_factory=list)
    method: str = "GET"
    index: int = 0

    @property
    def dedupe_key(self) -> Tuple[Any, ...]:
        return (
            self.source_type,
            self.source_label,
            self.method,
            self.url.raw,
            tuple((p.location, p.name, p.value) for p in self.parameters),
        )


@dataclass
class LoadResult:
    """Requests plus recoverable diagnostics produced while loading."""

    requests: List[Request] = field(default_factory=list)
    warnings: List[str] = field(default_factory=list)
    skipped: int = 0

    def extend(self, other: "LoadResult") -> None:
        self.requests.extend(other.requests)
        self.warnings.extend(other.warnings)
        self.skipped += other.skipped


def canonical(name: str) -> str:
    """Comparable form of a parameter name, without importing heuristics."""
    text = sanitize_text(name or "").strip().lower()
    return "_".join(part for part in text.replace("-", "_").split("_") if part)


# ---------------------------------------------------------------------------
# URLs
# ---------------------------------------------------------------------------
def parse_url(raw: str) -> URLInfo:
    """Validate and split one URL locally. Never resolves or contacts the host."""
    text = sanitize_text(raw or "").strip()
    if not text:
        raise URLParseError("blank input")
    if any(ch.isspace() for ch in text):
        raise URLParseError("contains whitespace")
    if any(ord(ch) < 32 or ord(ch) == 127 for ch in raw or ""):
        raise URLParseError("contains control characters")
    try:
        parts = urlsplit(text)
        host = parts.hostname
        port = parts.port
    except ValueError as exc:
        raise URLParseError(f"malformed URL ({exc})") from exc
    scheme = (parts.scheme or "").lower()
    if scheme not in ("http", "https"):
        raise URLParseError(f"unsupported scheme (expected http/https, got '{scheme or 'none'}')")
    if not parts.netloc or not host:
        raise URLParseError("missing host")
    return URLInfo(
        raw=text,
        scheme=scheme,
        host=host,
        port=port,
        path=parts.path or "/",
        query=parts.query,
    )


def split_query(query: str) -> List[Tuple[str, str]]:
    """Split a raw query string into ``(name, value)`` pairs.

    Kept literal (split on ``&`` then the first ``=``) so repeated parameters
    and percent-encoded names/values survive intact. ``+`` is decoded as space
    in the name only, matching form conventions.
    """
    pairs: List[Tuple[str, str]] = []
    if not query:
        return pairs
    for chunk in query.split(QUERY_SEPARATORS):
        if not chunk:
            continue
        raw_name, _sep, raw_value = chunk.partition("=")
        try:
            name = unquote_plus(raw_name)
        except (UnicodeError, ValueError):  # pragma: no cover - defensive
            name = raw_name
        pairs.append((sanitize_text(name), raw_value))
    return pairs


def query_parameters(query: str) -> List[Parameter]:
    """Return query parameters with occurrence counters for repeated names."""
    counts: Dict[str, int] = {}
    parameters: List[Parameter] = []
    for name, value in split_query(query):
        if not name:
            continue
        key = canonical(name)
        counts[key] = counts.get(key, 0) + 1
        parameters.append(
            Parameter(
                name=sanitize_text(name),
                value=sanitize_text(value)[:MAX_VALUE_CHARS],
                location=LOCATION_QUERY,
                occurrence=counts[key],
            )
        )
    return parameters


def request_from_url(
    raw: str, source_type: str, source_label: str, index: int = 0
) -> Request:
    """Build a :class:`Request` from a URL string."""
    info = parse_url(raw)
    return Request(
        url=info,
        source_type=source_type,
        source_label=source_label,
        parameters=query_parameters(info.query),
        index=index,
    )


# ---------------------------------------------------------------------------
# URL lists and stdin
# ---------------------------------------------------------------------------
def read_text(path: str) -> str:
    """Read a UTF-8 (BOM-tolerant) text file, raising :class:`InputError`."""
    try:
        with open(path, "r", encoding="utf-8-sig", errors="replace") as handle:
            return handle.read()
    except OSError as exc:
        raise InputError(f"cannot read input file '{path}': {exc.strerror or exc}") from exc


def load_url_lines(
    lines: Iterable[str], source_type: str, label: str
) -> LoadResult:
    """Load one-URL-per-line input, skipping blanks, comments and duplicates."""
    result = LoadResult()
    seen: set = set()
    for line_number, line in enumerate(lines, start=1):
        candidate = sanitize_text(line).strip()
        if not candidate or candidate.startswith("#"):
            continue
        if candidate in seen:
            continue
        try:
            request = request_from_url(candidate, source_type, label, len(result.requests))
        except URLParseError as exc:
            result.warnings.append(
                f"{label} line {line_number}: skipped malformed URL ({exc})"
            )
            result.skipped += 1
            continue
        seen.add(candidate)
        result.requests.append(request)
    return result


def load_url_file(path: str) -> LoadResult:
    return load_url_lines(read_text(path).splitlines(), SOURCE_FILE, path)


def load_stdin_urls(text: str) -> LoadResult:
    return load_url_lines(text.splitlines(), SOURCE_STDIN, "stdin")


# ---------------------------------------------------------------------------
# HAR 1.2
# ---------------------------------------------------------------------------
class HarError(InputError):
    """Raised when a document is not a usable HAR file."""


def looks_like_har(text: str, path_hint: str = "") -> bool:
    """Cheap local heuristic: ``.har`` extension or a top-level ``log`` object."""
    lowered = (path_hint or "").lower()
    if lowered.endswith(".har") or lowered.endswith(".har.json"):
        return True
    stripped = text.lstrip("\ufeff \t\r\n")
    if not stripped.startswith("{"):
        return False
    head = stripped[:4096].lower()
    return '"log"' in head and '"entries"' in head


def _as_text(value: Any) -> str:
    if value is None:
        return ""
    if isinstance(value, str):
        return sanitize_text(value)[:MAX_VALUE_CHARS]
    return sanitize_text(json.dumps(value, ensure_ascii=False, sort_keys=True))[
        :MAX_VALUE_CHARS
    ]


def _json_parameters(
    payload: Any, warnings: List[str], entry_label: str
) -> List[Parameter]:
    """Flatten a JSON body into ``(path, scalar)`` parameters.

    Nested objects use dots (``user.file``) and arrays use brackets
    (``files[0].path``). Only scalar leaves become parameters; numbers and
    booleans are stringified. The payload is never written anywhere.
    """
    parameters: List[Parameter] = []
    stack: List[Tuple[str, Any, int]] = [("", payload, 0)]
    truncated = False

    while stack:
        prefix, node, depth = stack.pop(0)
        if len(parameters) >= MAX_JSON_PARAMETERS:
            truncated = True
            break
        if depth > MAX_JSON_DEPTH:
            truncated = True
            continue
        if isinstance(node, dict):
            for key, value in reversed(list(node.items())):
                name = str(key)
                new_prefix = f"{prefix}.{name}" if prefix else name
                stack.insert(0, (new_prefix, value, depth + 1))
        elif isinstance(node, list):
            for index, value in enumerate(node):
                new_prefix = f"{prefix}[{index}]"
                stack.insert(0, (new_prefix, value, depth + 1))
        else:
            if prefix:
                parameters.append(
                    Parameter(
                        name=prefix,
                        value=_as_text(node),
                        location=LOCATION_JSON,
                    )
                )

    if truncated:
        warnings.append(
            f"{entry_label}: JSON body exceeded limits "
            f"({MAX_JSON_PARAMETERS} parameters / depth {MAX_JSON_DEPTH}); "
            "analysis truncated"
        )
    return parameters


def _form_parameters(
    body: Dict[str, Any], entry_label: str, warnings: List[str]
) -> List[Parameter]:
    """Extract form parameters from a HAR ``postData`` object."""
    parameters: List[Parameter] = []
    mime = str(body.get("mimeType") or "").lower()
    text = body.get("text")
    raw_params = body.get("params")

    if isinstance(raw_params, list):
        for item in raw_params:
            if not isinstance(item, dict):
                continue
            name = _as_text(item.get("name"))
            if not name:
                continue
            if item.get("value") is not None:
                value = _as_text(item.get("value"))
            elif item.get("fileName"):
                # Multipart uploads record the client-side file name here.
                value = _as_text(item.get("fileName"))
            else:
                value = ""
            parameters.append(Parameter(name=name, value=value, location=LOCATION_FORM))
        if parameters:
            return parameters

    if isinstance(text, str) and text:
        if "json" in mime:
            try:
                payload = json.loads(text)
            except ValueError as exc:
                warnings.append(f"{entry_label}: malformed JSON body skipped ({exc})")
                return []
            return _json_parameters(payload, warnings, entry_label)
        if "x-www-form-urlencoded" in mime or mime == "":
            pairs = split_query(text)
            if pairs and "=" in text:
                return [
                    Parameter(
                        name=name,
                        value=sanitize_text(value)[:MAX_VALUE_CHARS],
                        location=LOCATION_FORM,
                    )
                    for name, value in pairs
                    if name
                ]
    return parameters


def _har_entry_parameters(
    request: Dict[str, Any], entry_label: str, warnings: List[str]
) -> Tuple[URLInfo, List[Parameter]]:
    raw_url = request.get("url")
    if not isinstance(raw_url, str) or not raw_url:
        raise URLParseError("missing request.url")
    info = parse_url(raw_url)

    parameters: List[Parameter] = []

    # Query: prefer the recorded queryString, else derive from the URL.
    query_list = request.get("queryString")
    if isinstance(query_list, list) and query_list:
        counts: Dict[str, int] = {}
        for item in query_list:
            if not isinstance(item, dict):
                continue
            name = _as_text(item.get("name"))
            if not name:
                continue
            key = canonical(name)
            counts[key] = counts.get(key, 0) + 1
            parameters.append(
                Parameter(
                    name=name,
                    value=_as_text(item.get("value")),
                    location=LOCATION_QUERY,
                    occurrence=counts[key],
                )
            )
    else:
        parameters.extend(query_parameters(info.query))

    # Bodies: only present when the HAR recorded them.
    post_data = request.get("postData")
    if isinstance(post_data, dict):
        parameters.extend(_form_parameters(post_data, entry_label, warnings))

    return info, parameters


def load_har(text: str, label: str, source_label: Optional[str] = None) -> LoadResult:
    """Parse a HAR 1.2 document. Raises :class:`HarError` if unusable."""
    source_label = source_label or label
    try:
        document = json.loads(text.lstrip("\ufeff"))
    except ValueError as exc:
        raise HarError(f"{label}: not valid JSON ({exc})") from exc

    if not isinstance(document, dict):
        raise HarError(f"{label}: HAR root must be a JSON object")
    log = document.get("log")
    if not isinstance(log, dict):
        raise HarError(f"{label}: missing HAR 'log' object")
    version = log.get("version")
    if not isinstance(version, str) or not version.startswith("1."):
        warnings_version = version if isinstance(version, str) else "missing"
        # Not fatal: many exporters omit or vary the version field.
        version_warning = (
            f"{label}: HAR version '{warnings_version}' is not 1.x; "
            "entries will still be parsed defensively"
        )
    else:
        version_warning = ""

    entries = log.get("entries")
    if not isinstance(entries, list):
        raise HarError(f"{label}: HAR 'log.entries' must be an array")

    result = LoadResult()
    if version_warning:
        result.warnings.append(version_warning)
    if len(entries) > MAX_HAR_ENTRIES:
        result.warnings.append(
            f"{label}: {len(entries)} entries exceed the limit of {MAX_HAR_ENTRIES}; "
            "only the first entries are analyzed"
        )
        entries = entries[:MAX_HAR_ENTRIES]

    seen: set = set()
    for entry_index, entry in enumerate(entries):
        entry_label = f"{label} entry {entry_index}"
        if not isinstance(entry, dict):
            result.warnings.append(f"{entry_label}: skipped non-object entry")
            result.skipped += 1
            continue
        request = entry.get("request")
        if not isinstance(request, dict):
            result.warnings.append(f"{entry_label}: skipped entry without a request")
            result.skipped += 1
            continue
        try:
            info, parameters = _har_entry_parameters(request, entry_label, result.warnings)
        except URLParseError as exc:
            result.warnings.append(f"{entry_label}: skipped malformed request URL ({exc})")
            result.skipped += 1
            continue
        except (TypeError, ValueError) as exc:  # pragma: no cover - defensive
            result.warnings.append(f"{entry_label}: skipped unreadable entry ({exc})")
            result.skipped += 1
            continue

        method = _as_text(request.get("method") or "GET").upper()
        request_key = (method, info.raw, tuple((p.location, p.name, p.value) for p in parameters))
        if request_key in seen:
            continue
        seen.add(request_key)

        result.requests.append(
            Request(
                url=info,
                source_type=SOURCE_HAR,
                source_label=source_label,
                parameters=parameters,
                method=method,
                index=len(result.requests),
            )
        )
    return result


def load_har_file(path: str) -> LoadResult:
    return load_har(read_text(path), os.path.basename(path) or path, source_label=path)


def load_stdin_har(text: str) -> LoadResult:
    return load_har(text, "stdin")


# ---------------------------------------------------------------------------
# Format detection and dispatch
# ---------------------------------------------------------------------------
INPUT_FORMAT_AUTO = "auto"
INPUT_FORMAT_URLS = "urls"
INPUT_FORMAT_HAR = "har"
#: Selectable formats. The extra ones live in :mod:`pathscope.extra_formats`.
INPUT_FORMATS = (
    INPUT_FORMAT_AUTO,
    INPUT_FORMAT_URLS,
    INPUT_FORMAT_HAR,
    "burp",
    "openapi",
    "raw",
    "httpx",
    "ffuf",
    "nuclei",
    "recon",
    "postman",
    "zap",
    "mitmproxy",
    "graphql",
    "cookies",
)


def detect_input_format(text: str, path: str = "") -> str:
    """Return a format id for a text blob and optional filename.

    HAR wins first (an explicit ``log.entries`` shape), then the extra formats
    (Burp XML, OpenAPI, raw HTTP, recon output), then a plain URL list.
    """
    if looks_like_har(text, path):
        return INPUT_FORMAT_HAR

    # A plain URL list stays a URL list even though every line contains a URL.
    meaningful = [
        line.strip()
        for line in text.splitlines()
        if line.strip() and not line.strip().startswith("#")
    ]
    if meaningful:
        clean = sum(
            1
            for line in meaningful
            if line.lower().startswith(("http://", "https://")) and not line.strip()[4:].count(" ")
        )
        looks_like_tool_output = sum(1 for line in meaningful if "[" in line or line.startswith("{"))
        # Predominantly bare URLs with no tool-output decoration: a URL list.
        if clean and looks_like_tool_output == 0 and clean >= len(meaningful) - 1:
            return INPUT_FORMAT_URLS

    from .extra_formats import detect_extra_format  # local import avoids a cycle
    from .tool_formats import detect_tool_format

    # Tool exports (Postman/ZAP/mitmproxy/GraphQL/cookies) are checked before
    # the recon fallback, which would otherwise claim any text with a URL.
    tool = detect_tool_format(text, path)
    if tool:
        return tool

    extra = detect_extra_format(text, path)
    if extra:
        return extra
    return INPUT_FORMAT_URLS


#: Formats handled by :mod:`pathscope.tool_formats`.
TOOL_FORMATS = ("postman", "zap", "mitmproxy", "graphql", "cookies")


def _load_extra(path_or_text: str, fmt: str, *, is_path: bool) -> "LoadResult":
    from .extra_formats import load_extra_file, load_extra_text  # local import

    if fmt in TOOL_FORMATS:
        from .tool_formats import load_tool_file, load_tool_text

        if is_path:
            return load_tool_file(path_or_text, fmt)
        return load_tool_text(path_or_text, fmt, "stdin")

    if is_path:
        return load_extra_file(path_or_text, fmt)
    label = "stdin"
    return load_extra_text(path_or_text, fmt, label)


def load_file(path: str, input_format: str = INPUT_FORMAT_AUTO) -> LoadResult:
    """Load a file in any supported format, honouring an explicit format."""
    if input_format == INPUT_FORMAT_HAR:
        return load_har_file(path)
    if input_format == INPUT_FORMAT_URLS:
        return load_url_file(path)
    if input_format not in (INPUT_FORMAT_AUTO,):
        return _load_extra(path, input_format, is_path=True)

    text = read_text(path)
    detected = detect_input_format(text, path)
    if detected == INPUT_FORMAT_HAR:
        return load_har(text, os.path.basename(path) or path, source_label=path)
    if detected == INPUT_FORMAT_URLS:
        return load_url_lines(text.splitlines(), SOURCE_FILE, path)
    return _load_extra(path, detected, is_path=True)


def load_stdin(text: str, input_format: str = INPUT_FORMAT_AUTO) -> LoadResult:
    if input_format == INPUT_FORMAT_HAR:
        return load_stdin_har(text)
    if input_format == INPUT_FORMAT_URLS:
        return load_stdin_urls(text)
    if input_format not in (INPUT_FORMAT_AUTO,):
        return _load_extra(text, input_format, is_path=False)

    detected = detect_input_format(text)
    if detected == INPUT_FORMAT_HAR:
        return load_stdin_har(text)
    if detected == INPUT_FORMAT_URLS:
        return load_stdin_urls(text)
    return _load_extra(text, detected, is_path=False)


def make_url_requests(urls: Sequence[str]) -> LoadResult:
    """Load ``--url`` values, reporting each malformed one non-fatally."""
    result = LoadResult()
    seen: set = set()
    for index, raw in enumerate(urls, start=1):
        candidate = sanitize_text(raw).strip()
        if not candidate:
            result.warnings.append(f"--url #{index}: skipped blank URL")
            result.skipped += 1
            continue
        if candidate in seen:
            continue
        try:
            request = request_from_url(candidate, SOURCE_URL, "--url")
        except URLParseError as exc:
            result.warnings.append(f"--url #{index}: skipped malformed URL ({exc})")
            result.skipped += 1
            continue
        seen.add(candidate)
        result.requests.append(request)
    return result
