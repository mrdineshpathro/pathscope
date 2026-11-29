"""Additional local input formats for PathScope.

Everything here is pure parsing of files the user already has:

``burp``
    Burp Suite *proxy history* XML export (``<items><item>`` with a raw
    request block). Only the request line, ``Host`` header and form/JSON body
    are read. Responses are ignored.

``openapi``
    Swagger 2.0 / OpenAPI 3.x descriptions, reduced to a parameter inventory:
    every declared query/form/path parameter name becomes an analyzed
    parameter with no value of its own (only names can be judged).

``raw``
    A single raw HTTP request (``GET /path?file=x HTTP/1.1`` + headers).
    Multiple requests in one file may be separated by a ``###`` line.
    ``Host`` is taken from the header, so this works with curl ``--trace``
    style copies, Repeater saves and hand-written snippets.

``httpx`` / ``ffuf`` / ``gobuster`` / ``katana`` / ``nuclei``
    Line-oriented recon output is reduced to the URLs it contains. JSONL export
    modes (httpx ``-json``, nuclei ``-jsonl``, katana ``-jsonl``) are also
    accepted; only URL-like fields are used.
"""

from __future__ import annotations

import json
import re
import xml.etree.ElementTree as ET
from typing import Any, Dict, List, Optional, Tuple
from urllib.parse import unquote_plus, urlsplit

from .sources import (
    LOCATION_FORM,
    LOCATION_JSON,
    LOCATION_QUERY,
    SOURCE_FILE,
    HarError,
    LoadResult,
    Parameter,
    Request,
    URLInfo,
    URLParseError,
    _as_text,
    _form_parameters,
    _json_parameters,
    canonical,
    parse_url,
    query_parameters,
    split_query,
)
from .textutil import sanitize_text

# Input format identifiers.
INPUT_FORMAT_BURP = "burp"
INPUT_FORMAT_OPENAPI = "openapi"
INPUT_FORMAT_RAW = "raw"
INPUT_FORMAT_HTTPX = "httpx"
INPUT_FORMAT_FFUF = "ffuf"
INPUT_FORMAT_NUCLEI = "nuclei"

#: Identifier used in reports for every line-oriented recon export.
SOURCE_RECON = "recon"

#: Hard limits so a hostile or accidental huge file cannot exhaust memory.
MAX_XML_BYTES = 64 * 1024 * 1024
MAX_REQUEST_BYTES = 4 * 1024 * 1024

URL_IN_TEXT_RE = re.compile(r"https?://[^\s\"'<>\\]+", re.IGNORECASE)
STATUS_SUFFIX_RE = re.compile(
    r"\s+\[(?:status[- ]?code:\s*)?\d{1,3}(?:,\s*\d+\s*(?:B|KB|MB))?\]\s*$",
    re.IGNORECASE,
)


# ---------------------------------------------------------------------------
# Burp Suite proxy-history XML
# ---------------------------------------------------------------------------
def looks_like_burp(text: str, path: str = "") -> bool:
    head = text.lstrip("\ufeff \t\r\n")[:8192].lower()
    if "<items" in head and "<item" in head:
        return True
    return (path.lower().endswith(".xml")) and "<burp" in text[:4096].lower()


def _burp_raw_request(item: ET.Element) -> Tuple[str, str, Optional[str]]:
    """Return ``(request_target, host, body)`` from one Burp ``<item>``."""
    request = item.find("request")
    if request is None:
        raise HarError("missing <request> element")
    if (request.get("base64") or "").lower() == "true":
        import base64

        try:
            raw = base64.b64decode(request.text or "", validate=False).decode(
                "latin-1", "replace"
            )
        except (ValueError, TypeError) as exc:  # pragma: no cover - defensive
            raise HarError(f"invalid base64 request ({exc})") from exc
    else:
        raw = request.text or ""
    raw = raw[:MAX_REQUEST_BYTES]
    if not raw.strip():
        raise HarError("empty request block")

    head, _sep, body = raw.replace("\r\n", "\n").partition("\n\n")
    lines = head.split("\n")
    request_line = lines[0].strip()
    parts = request_line.split()
    if len(parts) < 2:
        raise HarError("malformed request line")
    target = parts[1]

    host = ""
    for line in lines[1:]:
        name, _colon, value = line.partition(":")
        if name.strip().lower() == "host":
            host = value.strip()
            break

    # Absolute-form targets (proxy style) already contain the host.
    if target.lower().startswith("http://") or target.lower().startswith("https://"):
        return target, "", body
    if not host:
        raise HarError("request has no Host header")
    scheme = "https" if "https" in request_line.lower() else "http"
    if not target.startswith("/"):
        target = "/" + target
    return f"{scheme}://{host}{target}", host, body


def _burp_request_parameters(
    body: str, content_type: str, label: str, warnings: List[str]
) -> List[Parameter]:
    if not body:
        return []
    lowered = (content_type or "").lower()
    if "application/json" in lowered:
        try:
            payload = json.loads(body)
        except ValueError as exc:
            warnings.append(f"{label}: malformed JSON body skipped ({exc})")
            return []
        return _json_parameters(payload, warnings, label)
    if "x-www-form-urlencoded" in lowered or not lowered:
        pairs = split_query(body.strip())
        if pairs and "=" in body:
            decoded_pairs = []
            for name, raw_value in pairs:
                try:
                    decoded_value = unquote_plus(raw_value)
                except (UnicodeError, ValueError):  # pragma: no cover - defensive
                    decoded_value = raw_value
                decoded_pairs.append((name, sanitize_text(decoded_value)[:20000]))
            return [
                Parameter(name=name, value=value, location=LOCATION_FORM)
                for name, value in decoded_pairs
                if name
            ]
    if "multipart/form-data" in lowered:
        return _multipart_parameters(body, label)
    return []


BOUNDARY_RE = re.compile(r"boundary=\"?([^\";]+)\"?", re.IGNORECASE)
PART_NAME_RE = re.compile(
    r'content-disposition:[^\r\n]*\bname="([^"]+)"([^\r\n]*)', re.IGNORECASE
)
PART_FILENAME_RE = re.compile(r'\bfilename="([^"]*)"', re.IGNORECASE)


def _multipart_parameters(body: str, label: str) -> List[Parameter]:
    """Extract part names (and file names) from a multipart body."""
    parameters: List[Parameter] = []
    for part in re.split(r"\r?\n--[^\r\n]+", body):
        match = PART_NAME_RE.search(part)
        if not match:
            continue
        name = match.group(1)
        filename = PART_FILENAME_RE.search(part)
        if filename:
            value = filename.group(1)
        else:
            _head, _sep, content = part.partition("\r\n\r\n")
            if not _sep:
                _head, _sep, content = part.partition("\n\n")
            value = content.strip()
        parameters.append(
            Parameter(
                name=sanitize_text(name),
                value=sanitize_text(value)[:20000],
                location=LOCATION_FORM,
            )
        )
    return parameters


def load_burp(text: str, label: str, source_label: Optional[str] = None) -> LoadResult:
    """Parse a Burp proxy-history XML export. Raises :class:`HarError`."""
    source_label = source_label or label
    if len(text.encode("utf-8", "ignore")) > MAX_XML_BYTES:
        raise HarError(f"{label}: file exceeds the {MAX_XML_BYTES // (1024 * 1024)} MB limit")
    try:
        root = ET.fromstring(text.lstrip("\ufeff"))
    except ET.ParseError as exc:
        raise HarError(f"{label}: not valid XML ({exc})") from exc

    items = root.findall(".//item")
    if not items:
        raise HarError(f"{label}: no <item> elements found (export Burp proxy history as XML)")

    result = LoadResult()
    seen = set()
    for index, item in enumerate(items):
        item_label = f"{label} item {index}"
        try:
            url, _host, body = _burp_raw_request(item)
            info = parse_url(url)
            content_type = ""
            request_el = item.find("request")
            if request_el is not None:
                raw_text = request_el.text or ""
                for line in raw_text.replace("\r\n", "\n").split("\n")[1:]:
                    name, _colon, value = line.partition(":")
                    if name.strip().lower() == "content-type":
                        content_type = value.strip()
                        break
            parameters = query_parameters(info.query)
            parameters.extend(
                _burp_request_parameters(body, content_type, item_label, result.warnings)
            )
            method = (item.findtext("method") or "GET").strip().upper()
            if not method:
                raw_text = (item.findtext("request") or "").split("\n", 1)[0]
                pieces = raw_text.split()
                method = pieces[0].upper() if pieces else "GET"
        except (HarError, URLParseError) as exc:
            result.warnings.append(f"{item_label}: skipped ({exc})")
            result.skipped += 1
            continue
        except Exception as exc:  # noqa: BLE001 - never abort the run
            result.warnings.append(f"{item_label}: skipped unreadable item ({exc})")
            result.skipped += 1
            continue

        key = (method, info.raw, tuple((p.location, p.name, p.value) for p in parameters))
        if key in seen:
            continue
        seen.add(key)
        result.requests.append(
            Request(
                url=info,
                source_type="burp",
                source_label=source_label,
                parameters=parameters,
                method=method,
                index=len(result.requests),
            )
        )
    return result


def load_burp_file(path: str) -> LoadResult:
    import os

    from .sources import read_text

    return load_burp(read_text(path), os.path.basename(path) or path, source_label=path)


# ---------------------------------------------------------------------------
# OpenAPI / Swagger
# ---------------------------------------------------------------------------
HTTP_METHODS = ("get", "put", "post", "delete", "options", "head", "patch", "trace")


def looks_like_openapi(payload: Any) -> bool:
    return isinstance(payload, dict) and (
        "openapi" in payload or "swagger" in payload
    ) and isinstance(payload.get("paths"), dict)


def _schema_parameter_names(schema: Any, warnings: List[str], label: str) -> List[Parameter]:
    """Flatten an OpenAPI schema's properties into named parameters (no values)."""
    parameters: List[Parameter] = []

    def walk(node: Any, prefix: str, depth: int) -> None:
        if depth > 8 or len(parameters) > 2000:
            return
        if not isinstance(node, dict):
            return
        properties = node.get("properties")
        if isinstance(properties, dict):
            for name, child in properties.items():
                path = f"{prefix}.{name}" if prefix else str(name)
                kind = child.get("type") if isinstance(child, dict) else None
                if kind in (None, "object") and isinstance(child, dict) and "properties" in child:
                    walk(child, path, depth + 1)
                else:
                    parameters.append(
                        Parameter(name=path, value="", location=LOCATION_JSON)
                    )
        items = node.get("items")
        if isinstance(items, dict):
            walk(items, f"{prefix}[]" if prefix else "[]", depth + 1)

    walk(schema, "", 0)
    return parameters


def _openapi_requests(payload: Any, warnings: List[str], label: str) -> List[Request]:
    """Build one synthetic GET request per path+method with declared parameters."""
    base_url = ""
    servers = payload.get("servers")
    if isinstance(servers, list) and servers and isinstance(servers[0], dict):
        base_url = str(servers[0].get("url") or "")
    if not base_url and isinstance(payload.get("host"), str):
        scheme = "https"
        if isinstance(payload.get("schemes"), list) and payload["schemes"]:
            scheme = str(payload["schemes"][0])
        base_url = f"{scheme}://{payload['host']}{payload.get('basePath') or ''}"
    try:
        parsed = urlsplit(base_url) if base_url else None
        host = (parsed.hostname if parsed else "") or "openapi.local"
        scheme = (parsed.scheme if parsed else "") or "https"
    except ValueError:
        host, scheme = "openapi.local", "https"

    requests: List[Request] = []
    paths = payload.get("paths") or {}
    for raw_path, path_item in paths.items():
        if not isinstance(path_item, dict):
            continue
        for method in HTTP_METHODS:
            operation = path_item.get(method)
            if not isinstance(operation, dict):
                continue
            parameters: List[Parameter] = []
            declared = list(path_item.get("parameters") or []) + list(
                operation.get("parameters") or []
            )
            for entry in declared:
                if not isinstance(entry, dict):
                    continue
                if "$ref" in entry and "name" not in entry:
                    # Unresolved $ref: name unknown, note it and move on.
                    warnings.append(
                        f"{label}: unresolved parameter $ref in {method.upper()} {raw_path}"
                    )
                    continue
                name = entry.get("name")
                if not isinstance(name, str) or not name:
                    continue
                location = str(entry.get("in") or "query").lower()
                if location not in ("query", "formData", "path", "header", "cookie"):
                    location = "query"
                if location == "header":
                    # Header names are not path consumers in this model.
                    continue
                parameters.append(
                    Parameter(
                        name=name,
                        value="",
                        location=LOCATION_FORM if location == "formData" else LOCATION_QUERY,
                    )
                )

            request_body = operation.get("requestBody")
            if isinstance(request_body, dict):
                content = request_body.get("content")
                if isinstance(content, dict):
                    for mime, media in content.items():
                        if not isinstance(media, dict):
                            continue
                        if "json" in str(mime):
                            parameters.extend(
                                _schema_parameter_names(
                                    media.get("schema"), warnings, label
                                )
                            )
                        elif "form" in str(mime):
                            schema = media.get("schema")
                            if isinstance(schema, dict):
                                properties = schema.get("properties")
                                if isinstance(properties, dict):
                                    for prop in properties:
                                        parameters.append(
                                            Parameter(
                                                name=str(prop),
                                                value="",
                                                location=LOCATION_FORM,
                                            )
                                        )
            # Swagger 2.0 body parameter
            for entry in declared:
                if isinstance(entry, dict) and entry.get("in") == "body":
                    schema = entry.get("schema")
                    if isinstance(schema, dict):
                        parameters.extend(
                            _schema_parameter_names(schema, warnings, label)
                        )

            path_with_params = raw_path or "/"
            try:
                info = URLInfo(
                    raw=f"{scheme}://{host}{path_with_params}",
                    scheme=scheme,
                    host=host,
                    port=None,
                    path=path_with_params,
                    query="",
                )
            except Exception:  # pragma: no cover - defensive
                continue
            if not parameters:
                continue
            # de-duplicate declared names within the operation
            unique: List[Parameter] = []
            seen_names = set()
            for parameter in parameters:
                key = (parameter.location, canonical(parameter.name))
                if key in seen_names:
                    continue
                seen_names.add(key)
                unique.append(parameter)
            requests.append(
                Request(
                    url=info,
                    source_type="openapi",
                    source_label=label,
                    parameters=unique,
                    method=method.upper(),
                    index=len(requests),
                )
            )
    return requests


def load_openapi(text: str, label: str, source_label: Optional[str] = None) -> LoadResult:
    """Parse an OpenAPI/Swagger document into a parameter inventory."""
    source_label = source_label or label
    try:
        payload = json.loads(text.lstrip("\ufeff"))
    except ValueError as exc:
        raise HarError(f"{label}: not valid JSON ({exc})") from exc
    if not looks_like_openapi(payload):
        raise HarError(
            f"{label}: not an OpenAPI/Swagger document (expected 'openapi'/'swagger' "
            "and a 'paths' object)"
        )
    result = LoadResult()
    result.requests = _openapi_requests(payload, result.warnings, source_label)
    if not result.requests:
        result.warnings.append(f"{label}: document declares no usable parameters")
    return result


def load_openapi_file(path: str) -> LoadResult:
    import os

    from .sources import read_text

    return load_openapi(read_text(path), os.path.basename(path) or path, source_label=path)


# ---------------------------------------------------------------------------
# Raw HTTP requests
# ---------------------------------------------------------------------------
def looks_like_raw_http(text: str, path: str = "") -> bool:
    stripped = text.lstrip("\ufeff \t\r\n")
    first = stripped.split("\n", 1)[0].strip()
    return bool(re.match(r"^(GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS)\s+\S+\s+HTTP/\d\.\d$", first))


def load_raw_http(text: str, label: str, source_label: Optional[str] = None) -> LoadResult:
    """Parse one or more raw HTTP requests separated by ``###`` lines."""
    source_label = source_label or label
    result = LoadResult()
    chunks = re.split(r"(?m)^###+\s*$", text.lstrip("\ufeff"))
    seen = set()
    for index, chunk in enumerate(chunks):
        chunk = chunk.strip("\r\n")
        if not chunk.strip():
            continue
        chunk_label = f"{label} request {index + 1}"
        try:
            info, parameters, method = _parse_raw_http_chunk(chunk, chunk_label, result.warnings)
        except (HarError, URLParseError) as exc:
            result.warnings.append(f"{chunk_label}: skipped ({exc})")
            result.skipped += 1
            continue
        key = (method, info.raw, tuple((p.location, p.name, p.value) for p in parameters))
        if key in seen:
            continue
        seen.add(key)
        result.requests.append(
            Request(
                url=info,
                source_type="raw",
                source_label=source_label,
                parameters=parameters,
                method=method,
                index=len(result.requests),
            )
        )
    if not result.requests:
        raise HarError(f"{label}: no usable HTTP requests found")
    return result


def _parse_raw_http_chunk(
    chunk: str, label: str, warnings: List[str]
) -> Tuple[URLInfo, List[Parameter], str]:
    chunk = chunk[:MAX_REQUEST_BYTES]
    head, _sep, body = chunk.replace("\r\n", "\n").partition("\n\n")
    lines = [line for line in head.split("\n")]
    request_line = lines[0].strip() if lines else ""
    match = re.match(r"^([A-Za-z]+)\s+(\S+)\s+HTTP/\d(?:\.\d)?$", request_line)
    if not match:
        raise HarError("malformed request line")
    method = match.group(1).upper()
    target = match.group(2)

    headers: Dict[str, str] = {}
    for line in lines[1:]:
        if not line.strip():
            continue
        if line[:1] in (" ", "\t"):  # folded header
            continue
        name, _colon, value = line.partition(":")
        if not _colon:
            continue
        headers.setdefault(name.strip().lower(), value.strip())

    host = headers.get("host", "")
    if target.lower().startswith(("http://", "https://")):
        url = target
    else:
        if not host:
            raise HarError("request has no Host header")
        scheme = "https" if "https" in headers.get("x-forwarded-proto", "").lower() else "http"
        if not target.startswith("/"):
            target = "/" + target
        url = f"{scheme}://{host}{target}"

    info = parse_url(url)
    parameters = query_parameters(info.query)
    content_type = headers.get("content-type", "")
    parameters.extend(_burp_request_parameters(body, content_type, label, warnings))
    return info, parameters, method


def load_raw_file(path: str) -> LoadResult:
    import os

    from .sources import read_text

    return load_raw_http(read_text(path), os.path.basename(path) or path, source_label=path)


# ---------------------------------------------------------------------------
# Recon / tool exports (httpx, ffuf, gobuster, katana, nuclei, ...)
# ---------------------------------------------------------------------------
def _urls_from_line(line: str) -> List[str]:
    """Extract URL candidates from a tool-output line, including JSONL."""
    stripped = line.strip()
    if not stripped:
        return []
    if stripped.startswith("{"):
        try:
            payload = json.loads(stripped)
        except ValueError:
            pass
        else:
            found: List[str] = []
            if isinstance(payload, dict):
                for key in ("url", "input", "endpoint", "matched-at", "host"):
                    value = payload.get(key)
                    if isinstance(value, str) and value.lower().startswith(("http://", "https://")):
                        found.append(value)
                        break
            return found
    # Strip ffuf/gobuster status suffix, then find URL-looking tokens.
    cleaned = STATUS_SUFFIX_RE.sub("", stripped)
    urls = URL_IN_TEXT_RE.findall(cleaned)
    if urls:
        return [urls[0]]
    return []


def load_recon_text(
    text: str, label: str, source_type: str = "recon", source_label: Optional[str] = None
) -> LoadResult:
    """Reduce line/JSONL recon output to analysable URLs."""
    source_label = source_label or label
    result = LoadResult()
    urls: List[str] = []
    for line_number, line in enumerate(text.splitlines(), start=1):
        for url in _urls_from_line(line):
            urls.append(url)
    if not urls:
        raise HarError(
            f"{label}: no http(s) URLs found in {source_type} output"
        )
    seen = set()
    for index, raw in enumerate(urls):
        if raw in seen:
            continue
        try:
            info = parse_url(raw)
        except URLParseError as exc:
            result.warnings.append(f"{label} line {index + 1}: skipped malformed URL ({exc})")
            result.skipped += 1
            continue
        seen.add(raw)
        result.requests.append(
            Request(
                url=info,
                source_type=source_type,
                source_label=source_label,
                parameters=query_parameters(info.query),
                method="GET",
                index=len(result.requests),
            )
        )
    return result


def load_recon_file(path: str, source_type: str = "recon") -> LoadResult:
    import os

    from .sources import read_text

    return load_recon_text(
        read_text(path), os.path.basename(path) or path, source_type, source_label=path
    )


# ---------------------------------------------------------------------------
# Detection helpers
# ---------------------------------------------------------------------------
def detect_extra_format(text: str, path: str = "") -> Optional[str]:
    """Return one of the extra format ids, or ``None`` if nothing matches."""
    lowered_path = (path or "").lower()
    stripped = text.lstrip("\ufeff \t\r\n")
    if looks_like_burp(text, path):
        return INPUT_FORMAT_BURP
    if stripped.startswith("{"):
        try:
            payload = json.loads(stripped)
        except ValueError:
            payload = None
        if looks_like_openapi(payload):
            return INPUT_FORMAT_OPENAPI
    if lowered_path.endswith((".yaml", ".yml")):
        # YAML OpenAPI files cannot be parsed with the standard library.
        if "openapi" in text[:2048].lower() or "swagger" in text[:2048].lower():
            return "openapi-yaml"
    if looks_like_raw_http(text, path):
        return INPUT_FORMAT_RAW
    if lowered_path.endswith((".xml",)):
        return INPUT_FORMAT_BURP if "<items" in text[:8192] else None
    if any(_urls_from_line(line) for line in text.splitlines()[:50]):
        return SOURCE_RECON
    return None


def load_extra_file(path: str, fmt: str) -> LoadResult:
    if fmt == INPUT_FORMAT_BURP:
        return load_burp_file(path)
    if fmt == INPUT_FORMAT_OPENAPI:
        return load_openapi_file(path)
    if fmt == INPUT_FORMAT_RAW:
        return load_raw_file(path)
    if fmt == "openapi-yaml":
        raise HarError(
            f"{path}: YAML OpenAPI files are not supported (standard library only); "
            "convert to JSON with `python3 -c \"import sys,json,yaml;"
            "json.dump(yaml.safe_load(sys.stdin), sys.stdout)\" < spec.yaml > spec.json`"
        )
    return load_recon_file(path, fmt)


def load_extra_text(text: str, fmt: str, label: str) -> LoadResult:
    if fmt == INPUT_FORMAT_BURP:
        return load_burp(text, label)
    if fmt == INPUT_FORMAT_OPENAPI:
        return load_openapi(text, label)
    if fmt == INPUT_FORMAT_RAW:
        return load_raw_http(text, label)
    return load_recon_text(text, label, fmt)
