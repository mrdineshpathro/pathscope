"""More local tool exports: Postman, ZAP, mitmproxy and GraphQL.

Every loader follows the same rules as the rest of PathScope:

* only files the user already has are read;
* nothing is fetched, replayed, resolved or opened;
* only parameter *names* (and inert literal values already present in the
  export) are carried forward, bounded in size;
* malformed entries become warnings, never crashes.

Formats
    ``postman``   Postman Collection v2.0 / v2.1 (nested ``item`` folders,
                  ``url.query``, ``urlencoded``/``formdata``/``raw`` bodies)
    ``zap``       OWASP ZAP JSON history export (``site`` -> ``alerts`` or
                  ``messages``)
    ``mitmproxy`` mitmproxy ``flow`` JSON export (``request`` with ``query``
                  and ``content``)
    ``graphql``   GraphQL introspection response, reduced to argument names of
                  queries and mutations
"""

from __future__ import annotations

import json
import re
from typing import Any, Dict, List, Optional, Tuple
from urllib.parse import parse_qsl

from .sources import (
    LOCATION_FORM,
    LOCATION_JSON,
    LOCATION_QUERY,
    HarError,
    LoadResult,
    Parameter,
    Request,
    URLInfo,
    URLParseError,
    _as_text,
    _json_parameters,
    canonical,
    parse_url,
    query_parameters,
)
from .textutil import sanitize_text

INPUT_FORMAT_POSTMAN = "postman"
INPUT_FORMAT_ZAP = "zap"
INPUT_FORMAT_MITM = "mitmproxy"
INPUT_FORMAT_GRAPHQL = "graphql"
INPUT_FORMAT_COOKIES = "cookies"

#: Identifier used in reports for all these formats.
SOURCE_POSTMAN = "postman"
SOURCE_ZAP = "zap"
SOURCE_MITM = "mitmproxy"
SOURCE_GRAPHQL = "graphql"
SOURCE_COOKIES = "cookies"

#: Hard limits (shared with the other readers).
MAX_COLLECTION_ITEMS = 50000
MAX_GRAPHQL_DEPTH = 12
MAX_TEXT_BODY = 4 * 1024 * 1024

#: Netscape cookie-file separator is a TAB; the regex is fixed, not user input.
_COOKIE_SPLIT_RE = re.compile(r"\t+")


# ---------------------------------------------------------------------------
# Postman Collection v2.0 / v2.1
# ---------------------------------------------------------------------------
def looks_like_postman(payload: Any) -> bool:
    return isinstance(payload, dict) and isinstance(payload.get("info"), dict) and (
        "schema" in payload["info"] or "item" in payload
    ) and isinstance(payload.get("item"), list)


def _postman_url(raw_url: Any) -> Optional[str]:
    """Turn a Postman ``url`` (string or object) into a URL string."""
    if isinstance(raw_url, str):
        candidate = raw_url.strip()
        return candidate if candidate.lower().startswith(("http://", "https://")) else None
    if isinstance(raw_url, dict):
        if isinstance(raw_url.get("raw"), str) and raw_url["raw"].strip():
            raw = raw_url["raw"].strip()
            return raw if raw.lower().startswith(("http://", "https://")) else None
        host = raw_url.get("host")
        if isinstance(host, list):
            host = ".".join(str(part) for part in host)
        if not isinstance(host, str) or not host:
            return None
        path = raw_url.get("path")
        if isinstance(path, list):
            path = "/".join(str(part) for part in path)
        if not isinstance(path, str):
            path = ""
        protocol = str(raw_url.get("protocol") or "https").lower()
        if protocol not in ("http", "https"):
            protocol = "https"
        port = raw_url.get("port")
        netloc = host if not port else f"{host}:{port}"
        return f"{protocol}://{netloc}/{path.lstrip('/')}"
    return None


def _postman_query(raw_url: Any) -> List[Parameter]:
    parameters: List[Parameter] = []
    if isinstance(raw_url, dict) and isinstance(raw_url.get("query"), list):
        for entry in raw_url["query"]:
            if not isinstance(entry, dict):
                continue
            name = entry.get("key")
            if not isinstance(name, str) or not name or entry.get("disabled") is True:
                continue
            parameters.append(
                Parameter(name=name, value=_as_text(entry.get("value")), location=LOCATION_QUERY)
            )
    return parameters


def _postman_body(body: Any, label: str) -> List[Parameter]:
    parameters: List[Parameter] = []
    if not isinstance(body, dict):
        return parameters
    mode = str(body.get("mode") or "").lower()
    for key in ("urlencoded", "formdata"):
        entries = body.get(key)
        if not isinstance(entries, list):
            continue
        for entry in entries:
            if not isinstance(entry, dict):
                continue
            name = entry.get("key")
            if not isinstance(name, str) or not name or entry.get("disabled") is True:
                continue
            value = entry.get("value")
            if value is None and isinstance(entry.get("src"), str):
                value = entry["src"]
            parameters.append(
                Parameter(name=name, value=_as_text(value), location=LOCATION_FORM)
            )
    if mode == "raw" and isinstance(body.get("raw"), str) and body["raw"].strip():
        raw = body["raw"][:MAX_TEXT_BODY]
        language = str((body.get("options") or {}).get("raw", {}).get("language") or "").lower()
        stripped = raw.lstrip()
        if language == "json" or stripped.startswith(("{", "[")):
            try:
                payload = json.loads(raw)
            except ValueError:
                return parameters
            parameters.extend(_json_parameters(payload, [], label))
        elif "=" in raw:
            for name, value in parse_qsl(raw, keep_blank_values=True):
                if name:
                    parameters.append(
                        Parameter(name=sanitize_text(name), value=sanitize_text(value), location=LOCATION_FORM)
                    )
    return parameters


def _walk_items(items: Any, label: str, warnings: List[str], requests: List[Request]) -> None:
    if not isinstance(items, list):
        return
    stack = list(reversed(items))
    while stack and len(requests) < MAX_COLLECTION_ITEMS:
        item = stack.pop()
        if not isinstance(item, dict):
            continue
        if isinstance(item.get("item"), list):
            # Folder: descend, preserving order.
            stack.extend(reversed(item["item"]))
            continue
        request = item.get("request")
        name = sanitize_text(str(item.get("name") or ""))
        if isinstance(request, str):
            url = request.strip()
            request = {"url": url}
        if not isinstance(request, dict):
            continue
        url = _postman_url(request.get("url"))
        if not url:
            warnings.append(f"{label}: item '{name or '?'}' has no usable URL")
            continue
        try:
            info = parse_url(url)
        except URLParseError as exc:
            warnings.append(f"{label}: item '{name or '?'}' skipped ({exc})")
            continue
        parameters = list(query_parameters(info.query))
        parameters.extend(_postman_query(request.get("url")))
        parameters = _merge_parameters(parameters)
        parameters.extend(_postman_body(request.get("body"), label))
        method = str(request.get("method") or "GET").upper()[:12]
        requests.append(
            Request(
                url=info,
                source_type=SOURCE_POSTMAN,
                source_label=label,
                parameters=_merge_parameters(parameters),
                method=method,
                index=len(requests),
            )
        )


def load_postman(text: str, label: str, source_label: Optional[str] = None) -> LoadResult:
    """Parse a Postman Collection v2.0/v2.1 export."""
    label = source_label or label
    try:
        payload = json.loads(text.lstrip("\ufeff"))
    except ValueError as exc:
        raise HarError(f"{label}: not valid JSON ({exc})") from exc
    if not looks_like_postman(payload):
        raise HarError(
            f"{label}: not a Postman v2 collection (expected 'info' and 'item')"
        )
    result = LoadResult()
    _walk_items(payload.get("item"), label, result.warnings, result.requests)
    if not result.requests:
        result.warnings.append(f"{label}: collection contains no usable requests")
    return result


def load_postman_file(path: str) -> LoadResult:
    import os

    from .sources import read_text

    return load_postman(read_text(path), os.path.basename(path) or path, source_label=path)


# ---------------------------------------------------------------------------
# OWASP ZAP JSON export
# ---------------------------------------------------------------------------
def looks_like_zap(payload: Any) -> bool:
    if not isinstance(payload, dict):
        return False
    if "site" in payload and isinstance(payload["site"], (list, dict)):
        return True
    if "alerts" in payload and isinstance(payload["alerts"], list):
        return True
    return isinstance(payload.get("@programName"), str) and "ZAP" in str(payload.get("@programName"))


def _zap_sites(payload: Any) -> List[Dict[str, Any]]:
    sites = payload.get("site") if isinstance(payload, dict) else None
    if isinstance(sites, dict):
        return [sites]
    if isinstance(sites, list):
        return [site for site in sites if isinstance(site, dict)]
    return []


def _zap_message_urls(message: Any) -> List[str]:
    urls: List[str] = []
    if not isinstance(message, dict):
        return urls
    for key in ("url", "uri", "endpoint", "matched-at", "requestHeader", "requestUri"):
        value = message.get(key)
        if isinstance(value, str):
            match = re.search(r"https?://[^\s\"'<>]+", value)
            if match:
                urls.append(match.group(0))
                break
            if key == "requestUri" and value.startswith("/"):
                host = message.get("host") or message.get("hostname") or ""
                if isinstance(host, str) and host:
                    urls.append(f"http://{host}{value}")
                    break
    return urls


def _zap_request_text(message: Any) -> List[Parameter]:
    """Parse a recorded request header/body for parameters."""
    parameters: List[Parameter] = []
    if not isinstance(message, dict):
        return parameters
    header = message.get("requestHeader") or ""
    body = message.get("requestBody") or message.get("body") or ""
    if isinstance(header, str):
        head, _sep, inline_body = header.partition("\n\n")
        if not isinstance(body, str) or not body:
            body = inline_body
        headers: Dict[str, str] = {}
        for line in head.splitlines():
            name, _colon, value = line.partition(":")
            if _colon:
                headers.setdefault(name.strip().lower(), value.strip())
        content_type = headers.get("content-type", "").lower()
    else:
        content_type = ""
    if isinstance(body, str) and body:
        body = body[:MAX_TEXT_BODY]
        if "application/json" in content_type or body.lstrip().startswith(("{", "[")):
            try:
                payload = json.loads(body)
            except ValueError:
                payload = None
            if payload is not None:
                parameters.extend(_json_parameters(payload, [], "zap"))
        elif "x-www-form-urlencoded" in content_type or "=" in body:
            for name, value in parse_qsl(body, keep_blank_values=True):
                if name:
                    parameters.append(
                        Parameter(name=sanitize_text(name), value=sanitize_text(value), location=LOCATION_FORM)
                    )
    return parameters


def load_zap(text: str, label: str, source_label: Optional[str] = None) -> LoadResult:
    """Parse a ZAP JSON history/alert export into requests."""
    label = source_label or label
    try:
        payload = json.loads(text.lstrip("\ufeff"))
    except ValueError as exc:
        raise HarError(f"{label}: not valid JSON ({exc})") from exc
    if not looks_like_zap(payload):
        raise HarError(
            f"{label}: not a ZAP JSON export (expected 'site' or 'alerts')"
        )
    result = LoadResult()
    seen: set = set()
    urls: List[Tuple[str, Any]] = []
    for site in _zap_sites(payload):
        for message in site.get("messages") or []:
            for url in _zap_message_urls(message):
                urls.append((url, message))
    if not urls:
        for alert in payload.get("alerts") or []:
            if isinstance(alert, dict):
                for url in _zap_message_urls(alert):
                    urls.append((url, alert))
                if isinstance(alert.get("instances"), list):
                    for instance in alert["instances"]:
                        for url in _zap_message_urls(instance):
                            urls.append((url, instance))
    for url, message in urls:
        if url in seen:
            continue
        seen.add(url)
        try:
            info = parse_url(url)
        except URLParseError:
            result.skipped += 1
            continue
        parameters = list(query_parameters(info.query))
        parameters.extend(_zap_request_text(message))
        result.requests.append(
            Request(
                url=info,
                source_type=SOURCE_ZAP,
                source_label=label,
                parameters=_merge_parameters(parameters),
                method=str(message.get("method") or "GET").upper()[:12]
                if isinstance(message, dict)
                else "GET",
                index=len(result.requests),
            )
        )
    if not result.requests:
        result.warnings.append(f"{label}: no usable requests found in ZAP export")
    return result


def load_zap_file(path: str) -> LoadResult:
    import os

    from .sources import read_text

    return load_zap(read_text(path), os.path.basename(path) or path, source_label=path)


# ---------------------------------------------------------------------------
# mitmproxy flow export (JSON)
# ---------------------------------------------------------------------------
def looks_like_mitm(payload: Any) -> bool:
    entries = payload if isinstance(payload, list) else [payload]
    for entry in entries[:3]:
        if not isinstance(entry, dict):
            continue
        request = entry.get("request")
        if isinstance(request, dict) and (
            "scheme" in request
            or "host" in request
            or ("path" in request and "query" in request)
            or isinstance(request.get("url"), str)
        ):
            return True
    return False


def _mitm_url(request: Any) -> Optional[str]:
    if not isinstance(request, dict):
        return None
    url = request.get("url")
    if isinstance(url, str) and url.lower().startswith(("http://", "https://")):
        return url
    scheme = str(request.get("scheme") or "https").lower()
    if scheme not in ("http", "https"):
        scheme = "https"
    host = request.get("host")
    if not isinstance(host, str) or not host:
        return None
    port = request.get("port")
    netloc = host if not port or str(port) in ("80", "443") else f"{host}:{port}"
    path = request.get("path") or "/"
    if not isinstance(path, str):
        path = "/"
    query = request.get("query")
    if isinstance(query, list):
        pairs = []
        for entry in query:
            if isinstance(entry, dict) and isinstance(entry.get("key"), str):
                pairs.append((entry["key"], _as_text(entry.get("value"))))
        if pairs:
            from urllib.parse import urlencode

            path = f"{path}?{urlencode(pairs, doseq=True)}"
    elif isinstance(query, str) and query:
        path = f"{path}?{query}"
    return f"{scheme}://{netloc}{path if path.startswith('/') else '/' + path}"


def _mitm_body(request: Any) -> List[Parameter]:
    if not isinstance(request, dict):
        return []
    content = request.get("content")
    if isinstance(content, dict):
        text_value = content.get("text")
        mime = str(content.get("mimeType") or content.get("contentType") or "").lower()
    else:
        text_value = content if isinstance(content, str) else None
        mime = ""
    if not isinstance(text_value, str) or not text_value.strip():
        return []
    body = text_value[:MAX_TEXT_BODY]
    if "json" in mime or body.lstrip().startswith(("{", "[")):
        try:
            payload = json.loads(body)
        except ValueError:
            return []
        return _json_parameters(payload, [], "mitmproxy")
    if "x-www-form-urlencoded" in mime or "=" in body:
        parameters = []
        for name, value in parse_qsl(body, keep_blank_values=True):
            if name:
                parameters.append(
                    Parameter(name=sanitize_text(name), value=sanitize_text(value), location=LOCATION_FORM)
                )
        return parameters
    return []


def load_mitm(text: str, label: str, source_label: Optional[str] = None) -> LoadResult:
    """Parse a mitmproxy ``flow`` JSON export (single flow or a list)."""
    label = source_label or label
    try:
        payload = json.loads(text.lstrip("\ufeff"))
    except ValueError as exc:
        raise HarError(f"{label}: not valid JSON ({exc})") from exc
    entries = payload if isinstance(payload, list) else [payload]
    if not looks_like_mitm(payload):
        raise HarError(
            f"{label}: not a mitmproxy flow export (expected 'request' objects)"
        )
    result = LoadResult()
    seen: set = set()
    for entry in entries[:MAX_COLLECTION_ITEMS]:
        if not isinstance(entry, dict):
            continue
        request = entry.get("request")
        url = _mitm_url(request)
        if not url:
            result.skipped += 1
            continue
        if url in seen:
            continue
        seen.add(url)
        try:
            info = parse_url(url)
        except URLParseError:
            result.skipped += 1
            continue
        parameters = list(query_parameters(info.query))
        parameters.extend(_mitm_body(request))
        result.requests.append(
            Request(
                url=info,
                source_type=SOURCE_MITM,
                source_label=label,
                parameters=_merge_parameters(parameters),
                method=str(request.get("method") or "GET").upper()[:12],
                index=len(result.requests),
            )
        )
    if not result.requests:
        result.warnings.append(f"{label}: no usable flows found")
    return result


def load_mitm_file(path: str) -> LoadResult:
    import os

    from .sources import read_text

    return load_mitm(read_text(path), os.path.basename(path) or path, source_label=path)


# ---------------------------------------------------------------------------
# GraphQL introspection
# ---------------------------------------------------------------------------
def _graphql_schema(payload: Any) -> Any:
    if not isinstance(payload, dict):
        return None
    schema = payload.get("__schema")
    if schema is None and isinstance(payload.get("data"), dict):
        schema = payload["data"].get("__schema")
    return schema


def looks_like_graphql(payload: Any) -> bool:
    schema = _graphql_schema(payload)
    if not isinstance(schema, dict):
        return False
    types = schema.get("types")
    return isinstance(schema.get("queryType"), dict) and isinstance(types, (list, dict))


def _graphql_arguments(schema: Any, warnings: List[str], label: str) -> List[Parameter]:
    parameters: List[Parameter] = []
    if not isinstance(schema, dict):
        return parameters
    types = schema.get("types")
    type_list: List[Dict[str, Any]] = []
    if isinstance(types, list):
        type_list = [entry for entry in types if isinstance(entry, dict)]
    elif isinstance(types, dict):
        type_list = [entry for entry in types.values() if isinstance(entry, dict)]

    root_names: set = set()
    for key in ("queryType", "mutationType", "subscriptionType"):
        node = schema.get(key)
        if isinstance(node, dict) and isinstance(node.get("name"), str):
            root_names.add(node["name"])

    def walk_args(args: Any, prefix: str, depth: int) -> None:
        if depth > MAX_GRAPHQL_DEPTH or not isinstance(args, list):
            return
        for arg in args:
            if not isinstance(arg, dict):
                continue
            name = arg.get("name")
            if not isinstance(name, str) or not name:
                continue
            path = f"{prefix}.{name}" if prefix else name
            parameters.append(
                Parameter(name=path, value="", location=LOCATION_FORM)
            )
            walk_args(arg.get("args"), path, depth + 1)

    for type_entry in type_list:
        type_name = type_entry.get("name")
        if not isinstance(type_name, str):
            continue
        if root_names and type_name not in root_names:
            # Only the query/mutation/subscription roots describe entry points.
            continue
        for field in type_entry.get("fields") or []:
            if not isinstance(field, dict) or not isinstance(field.get("name"), str):
                continue
            walk_args(field.get("args"), "", 0)
    return parameters


def load_graphql(text: str, label: str, source_label: Optional[str] = None) -> LoadResult:
    """Reduce a GraphQL introspection result to per-operation argument names."""
    label = source_label or label
    try:
        payload = json.loads(text.lstrip("\ufeff"))
    except ValueError as exc:
        raise HarError(f"{label}: not valid JSON ({exc})") from exc
    if not looks_like_graphql(payload):
        raise HarError(
            f"{label}: not a GraphQL introspection result (expected '__schema')"
        )
    schema = _graphql_schema(payload)
    result = LoadResult()
    parameters = _graphql_arguments(schema, result.warnings, label)
    if not parameters:
        result.warnings.append(f"{label}: introspection result declares no arguments")
        return result
    host = "graphql.local"
    root_names: Dict[str, Any] = {}
    for key in ("queryType", "mutationType"):
        node = (schema or {}).get(key)
        if isinstance(node, dict) and isinstance(node.get("name"), str):
            root_names[node["name"]] = key

    # One synthetic request per operation type so findings stay attributable.
    grouped: Dict[str, List[Parameter]] = {}
    for parameter in parameters:
        grouped.setdefault("query", []).append(parameter)
    for method, entries in grouped.items():
        info = URLInfo(
            raw=f"https://{host}/graphql",
            scheme="https",
            host=host,
            port=None,
            path="/graphql",
            query="",
        )
        result.requests.append(
            Request(
                url=info,
                source_type=SOURCE_GRAPHQL,
                source_label=label,
                parameters=entries,
                method="POST",
                index=len(result.requests),
            )
        )
    return result


def load_graphql_file(path: str) -> LoadResult:
    import os

    from .sources import read_text

    return load_graphql(read_text(path), os.path.basename(path) or path, source_label=path)


# ---------------------------------------------------------------------------
# Netscape cookie jars (curl/Chromium export)
# ---------------------------------------------------------------------------
def looks_like_cookies(text: str) -> bool:
    lines = [line for line in text.splitlines() if line.strip()]
    if not lines:
        return False
    if lines[0].startswith("# Netscape HTTP Cookie File"):
        return True
    tabs = sum(1 for line in lines[:20] if "\t" in line and not line.startswith("#"))
    return tabs >= 2


def load_cookies(text: str, label: str, source_label: Optional[str] = None) -> LoadResult:
    """Treat a Netscape cookie file as a name-only inventory.

    Cookie values are secrets: they are deliberately discarded. Only the
    *names* survive, attached to a synthetic request, so a cookie called
    ``file_path`` can be reviewed without exposing its value.
    """
    label = source_label or label
    result = LoadResult()
    names: List[str] = []
    seen: set = set()
    for line in text.splitlines():
        line = line.rstrip("\r\n")
        if not line or line.startswith("#"):
            continue
        fields = _COOKIE_SPLIT_RE.split(line)
        if len(fields) < 7:
            continue
        name = sanitize_text(fields[5]).strip()
        if not name or len(name) > 120 or name in seen:
            continue
        seen.add(name)
        names.append(name)
    if not names:
        raise HarError(f"{label}: no cookie names found (expected a Netscape cookie file)")
    info = URLInfo(
        raw="https://cookies.local/",
        scheme="https",
        host="cookies.local",
        port=None,
        path="/",
        query="",
    )
    result.requests.append(
        Request(
            url=info,
            source_type=SOURCE_COOKIES,
            source_label=label,
            parameters=[
                Parameter(name=name, value="", location=LOCATION_FORM) for name in names
            ],
            method="GET",
            index=0,
        )
    )
    return result


def load_cookies_file(path: str) -> LoadResult:
    import os

    from .sources import read_text

    return load_cookies(read_text(path), os.path.basename(path) or path, source_label=path)


# ---------------------------------------------------------------------------
# Shared helpers
# ---------------------------------------------------------------------------
def _merge_parameters(parameters: List[Parameter]) -> List[Parameter]:
    """Drop duplicate (location, canonical name) pairs, keeping the first."""
    unique: List[Parameter] = []
    seen = set()
    for parameter in parameters:
        key = (parameter.location, canonical(parameter.name))
        if key in seen:
            continue
        seen.add(key)
        unique.append(parameter)
    return unique


# ---------------------------------------------------------------------------
# Detection and dispatch
# ---------------------------------------------------------------------------
def detect_tool_format(text: str, path: str = "") -> Optional[str]:
    """Return one of this module's format ids, or ``None``."""
    stripped = text.lstrip("\ufeff \t\r\n")
    lowered = (path or "").lower()
    if stripped.startswith("{") or stripped.startswith("["):
        try:
            payload = json.loads(stripped)
        except ValueError:
            payload = None
        if looks_like_postman(payload):
            return INPUT_FORMAT_POSTMAN
        if looks_like_zap(payload):
            return INPUT_FORMAT_ZAP
        if looks_like_graphql(payload):
            return INPUT_FORMAT_GRAPHQL
        if looks_like_mitm(payload):
            return INPUT_FORMAT_MITM
    if looks_like_cookies(text):
        return INPUT_FORMAT_COOKIES
    return None


def load_tool_file(path: str, fmt: str) -> LoadResult:
    if fmt == INPUT_FORMAT_POSTMAN:
        return load_postman_file(path)
    if fmt == INPUT_FORMAT_ZAP:
        return load_zap_file(path)
    if fmt == INPUT_FORMAT_MITM:
        return load_mitm_file(path)
    if fmt == INPUT_FORMAT_GRAPHQL:
        return load_graphql_file(path)
    if fmt == INPUT_FORMAT_COOKIES:
        return load_cookies_file(path)
    raise HarError(f"unsupported input format '{fmt}'")


def load_tool_text(text: str, fmt: str, label: str) -> LoadResult:
    if fmt == INPUT_FORMAT_POSTMAN:
        return load_postman(text, label)
    if fmt == INPUT_FORMAT_ZAP:
        return load_zap(text, label)
    if fmt == INPUT_FORMAT_MITM:
        return load_mitm(text, label)
    if fmt == INPUT_FORMAT_GRAPHQL:
        return load_graphql(text, label)
    if fmt == INPUT_FORMAT_COOKIES:
        return load_cookies(text, label)
    raise HarError(f"unsupported input format '{fmt}'")


__all__ = [
    "INPUT_FORMAT_POSTMAN",
    "INPUT_FORMAT_ZAP",
    "INPUT_FORMAT_MITM",
    "INPUT_FORMAT_GRAPHQL",
    "INPUT_FORMAT_COOKIES",
    "detect_tool_format",
    "load_cookies",
    "load_graphql",
    "load_mitm",
    "load_postman",
    "load_tool_file",
    "load_tool_text",
    "load_zap",
]
