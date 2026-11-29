"""Local API description matching (``--openapi SPEC.json``).

Most teams already have a description of their API: an OpenAPI or Swagger
document, committed next to the code. Comparing a PathScope report against it
answers a question no amount of scoring can:

* which analysed endpoints are **not described** by the spec, and
* which described parameters the spec **does not declare**.

An endpoint nobody documented is where undocumented behaviour lives; a
parameter the spec forgot is what the code actually reads anyway. Both are
review prompts, not findings.

Only **JSON** documents are read, and the file is read from disk and never
fetched. A YAML document is reported as such rather than half-parsed: a
partial parse of an API description would produce confident nonsense, which is
worse than refusing.

Supported: OpenAPI 3.x (``paths`` -> ``parameters`` + ``requestBody``) and
Swagger 2.0 (``paths`` -> ``parameters`` + ``in: body``). Path templating uses
``{name}`` and matches any single segment. Server/base paths are applied before
matching, so ``servers: [{url: "https://api.test/v1"}]`` and a route
``/documents/{id}`` match ``https://api.test/v1/documents/8811``.
"""

from __future__ import annotations

import json
import re
from dataclasses import dataclass, field
from typing import Dict, List, Optional, Sequence, Set, Tuple
from urllib.parse import urlsplit

from .detector import Finding
from .heuristics import canonical_name

#: Cap so a generated spec cannot exhaust memory.
MAX_PATHS = 20000
MAX_SPEC_BYTES = 32 * 1024 * 1024


class SpecError(ValueError):
    """Raised when a specification cannot be read or is not usable."""


@dataclass(frozen=True)
class Operation:
    """One described path+method pair."""

    path: str
    method: str
    parameters: Tuple[str, ...] = ()
    summary: str = ""

    @property
    def signature(self) -> str:
        return f"{self.method.upper()} {self.path}"


@dataclass
class Spec:
    """A parsed API description: base URLs plus operations."""

    title: str = ""
    version: str = ""
    kind: str = "openapi"
    bases: List[str] = field(default_factory=list)
    operations: List[Operation] = field(default_factory=list)
    source: str = ""

    @property
    def described_parameters(self) -> Set[str]:
        names: Set[str] = set()
        for operation in self.operations:
            for parameter in operation.parameters:
                names.add(canonical_name(parameter))
        return names


# ---------------------------------------------------------------------------
# parsing
# ---------------------------------------------------------------------------
def _strip_version(path: str) -> str:
    return (path or "").strip().rstrip("/") or "/"


def _join_base(base: str, path: str) -> str:
    """Combine a server/base URL with a documented path."""
    base_path = urlsplit(base).path if base else ""
    base_path = _strip_version(base_path)
    path = _strip_version(path)
    if base_path in ("", "/"):
        return path
    return _strip_version(base_path.rstrip("/") + "/" + path.lstrip("/"))


def _loads(raw: str, source: str) -> Dict[str, object]:
    stripped = raw.lstrip("\ufeff \t\r\n")
    if not stripped:
        raise SpecError(f"spec file '{source}' is empty")
    if stripped[0] not in "{[":
        if re.search(r"^\s*(openapi|swagger)\s*:", stripped, re.MULTILINE):
            raise SpecError(
                f"spec file '{source}' looks like YAML. PathScope reads JSON "
                "specs only, because a partial YAML parse of an API description "
                "produces confident nonsense. Convert it first, e.g. "
                "`python3 -c \"import json,sys;print(json.dumps(...))\"` or keep a "
                "JSON export in the repository."
            )
        raise SpecError(f"spec file '{source}' is not JSON")
    try:
        payload = json.loads(stripped)
    except json.JSONDecodeError as exc:
        raise SpecError(
            f"spec file '{source}' is not valid JSON: line {exc.lineno}: {exc.msg}"
        ) from exc
    if not isinstance(payload, dict):
        raise SpecError(f"spec file '{source}' must contain a JSON object")
    return payload


def _parameter_names(entries: object) -> Tuple[str, ...]:
    names: List[str] = []
    if not isinstance(entries, list):
        return ()
    for entry in entries:
        if not isinstance(entry, dict):
            continue
        name = entry.get("name")
        if isinstance(name, str) and name and name not in names:
            names.append(name)
    return tuple(names)


def _body_parameters(operation: Dict[str, object]) -> Tuple[str, ...]:
    """Parameter names a request body declares (one level deep)."""
    names: List[str] = []

    def consume(schema: object) -> None:
        if not isinstance(schema, dict):
            return
        properties = schema.get("properties")
        if isinstance(properties, dict):
            for key in properties:
                if isinstance(key, str) and key not in names:
                    names.append(key)

    request_body = operation.get("requestBody")
    if isinstance(request_body, dict):
        content = request_body.get("content")
        if isinstance(content, dict):
            for media in content.values():
                if isinstance(media, dict):
                    consume(media.get("schema"))
    # Swagger 2: in: body with a schema
    for entry in operation.get("parameters") or []:
        if isinstance(entry, dict) and entry.get("in") == "body":
            consume(entry.get("schema"))
    return tuple(names)


def parse_spec(payload: Dict[str, object], source: str = "") -> Spec:
    """Build a :class:`Spec` from a decoded JSON document."""
    if not isinstance(payload, dict):
        raise SpecError("a spec document must be a JSON object")
    if "openapi" in payload:
        kind = "openapi"
        info = payload.get("info") if isinstance(payload.get("info"), dict) else {}
        bases = []
        servers = payload.get("servers")
        if isinstance(servers, list):
            for server in servers:
                if isinstance(server, dict) and isinstance(server.get("url"), str):
                    bases.append(server["url"])
    elif "swagger" in payload:
        kind = "swagger"
        info = payload.get("info") if isinstance(payload.get("info"), dict) else {}
        bases = []
        host = payload.get("host")
        base_path = payload.get("basePath") or "/"
        scheme = "https"
        schemes = payload.get("schemes")
        if isinstance(schemes, list) and schemes and isinstance(schemes[0], str):
            scheme = schemes[0]
        if isinstance(host, str) and host:
            bases.append(f"{scheme}://{host}{base_path}")
        else:
            bases.append(str(base_path))
    else:
        raise SpecError(
            "the document is JSON but declares neither 'openapi' nor 'swagger'; "
            "PathScope needs one to know what it is reading"
        )

    paths = payload.get("paths")
    if not isinstance(paths, dict):
        raise SpecError("the spec has no 'paths' object")
    if len(paths) > MAX_PATHS:
        raise SpecError(f"the spec describes {len(paths)} paths (limit {MAX_PATHS})")

    operations: List[Operation] = []
    for path, item in paths.items():
        if not isinstance(item, dict):
            continue
        # Path-level parameters apply to every operation under that path.
        shared = _parameter_names(item.get("parameters"))
        for method, operation in item.items():
            if method.lower() not in (
                "get", "put", "post", "delete", "options", "head", "patch", "trace"
            ):
                continue
            if not isinstance(operation, dict):
                continue
            names: List[str] = list(shared)
            for name in _parameter_names(operation.get("parameters")):
                if name not in names:
                    names.append(name)
            for name in _body_parameters(operation):
                if name not in names:
                    names.append(name)
            summary = operation.get("summary")
            operations.append(
                Operation(
                    path=_strip_version(str(path)),
                    method=method.lower(),
                    parameters=tuple(names),
                    summary=summary if isinstance(summary, str) else "",
                )
            )
    operations.sort(key=lambda op: (op.path, op.method))

    title = info.get("title") if isinstance(info.get("title"), str) else ""
    version = info.get("version") if isinstance(info.get("version"), str) else ""
    return Spec(
        title=title,
        version=version,
        kind=kind,
        bases=bases or ["/"],
        operations=operations,
        source=source,
    )


def load_spec(path: str) -> Spec:
    """Read a JSON spec from disk. Raises :class:`SpecError`."""
    try:
        size = len(open(path, "rb").read(MAX_SPEC_BYTES + 1))
    except OSError as exc:
        raise SpecError(f"cannot read spec '{path}': {exc.strerror or exc}") from exc
    if size > MAX_SPEC_BYTES:
        raise SpecError(f"spec '{path}' is larger than {MAX_SPEC_BYTES} bytes")
    try:
        with open(path, "r", encoding="utf-8-sig") as handle:
            raw = handle.read()
    except OSError as exc:
        raise SpecError(f"cannot read spec '{path}': {exc.strerror or exc}") from exc
    return parse_spec(_loads(raw, path), source=path)


# ---------------------------------------------------------------------------
# matching
# ---------------------------------------------------------------------------
_TEMPLATE = re.compile(r"\{[^/{}]+\}")


def _template_regex(path: str) -> "re.Pattern":
    """Compile a documented path into a matcher for concrete paths."""
    parts: List[str] = []
    index = 0
    for match in _TEMPLATE.finditer(path):
        parts.append(re.escape(path[index : match.start()]))
        parts.append("[^/]+")
        index = match.end()
    parts.append(re.escape(path[index:]))
    return re.compile("^" + "".join(parts) + "$", re.IGNORECASE)


@dataclass(frozen=True)
class _Compiled:
    base: str
    path: str
    matcher: "re.Pattern"
    operation: Operation


def _compile(spec: Spec) -> List[_Compiled]:
    compiled: List[_Compiled] = []
    seen: Set[Tuple[str, str, str]] = set()
    for base in spec.bases:
        for operation in spec.operations:
            full = _join_base(base, operation.path)
            key = (full, operation.method, base)
            if key in seen:
                continue
            seen.add(key)
            compiled.append(
                _Compiled(
                    base=base,
                    path=full,
                    matcher=_template_regex(full),
                    operation=operation,
                )
            )
    return compiled


def _match_path(compiled: Sequence[_Compiled], method: str, path: str) -> Optional[_Compiled]:
    method = (method or "get").lower()
    fallback: Optional[_Compiled] = None
    for entry in compiled:
        if not entry.matcher.match(path):
            continue
        if entry.operation.method == method:
            return entry
        if fallback is None:
            fallback = entry
    return fallback


@dataclass
class Undocumented:
    """An analysed finding whose endpoint is not described."""

    finding: Finding
    path: str

    def as_dict(self) -> Dict[str, object]:
        return {
            "host": self.finding.host,
            "method": self.finding.method.upper(),
            "path": self.path,
            "parameter": self.finding.parameter,
            "location": self.finding.location,
            "score": self.finding.score,
            "fingerprint": self.finding.fingerprint,
        }


@dataclass
class UndeclaredParameter:
    """A parameter the spec's operation does not declare."""

    finding: Finding
    operation: str

    def as_dict(self) -> Dict[str, object]:
        return {
            "host": self.finding.host,
            "operation": self.operation,
            "parameter": self.finding.parameter,
            "location": self.finding.location,
            "score": self.finding.score,
            "fingerprint": self.finding.fingerprint,
        }


@dataclass
class SpecReport:
    """Result of comparing a report against a specification."""

    spec: Spec
    documented: int = 0
    undocumented: List[Undocumented] = field(default_factory=list)
    undeclared: List[UndeclaredParameter] = field(default_factory=list)
    unmatched_operations: List[str] = field(default_factory=list)

    @property
    def coverage(self) -> float:
        total = self.documented + len(self.undocumented)
        return self.documented / total if total else 0.0

    def as_dict(self) -> Dict[str, object]:
        return {
            "spec": {
                "title": self.spec.title,
                "version": self.spec.version,
                "kind": self.spec.kind,
                "source": self.spec.source,
                "operations": len(self.spec.operations),
            },
            "documented": self.documented,
            "coverage": round(self.coverage, 4),
            "undocumented": [item.as_dict() for item in self.undocumented],
            "undeclared_parameters": [item.as_dict() for item in self.undeclared],
            "unmatched_operations": list(self.unmatched_operations),
        }


def compare(report, spec: Spec) -> SpecReport:
    """Compare findings in ``report`` against ``spec``."""
    compiled = _compile(spec)
    result = SpecReport(spec=spec)
    matched_signatures: Set[str] = set()

    for finding in report.findings:
        resource = finding.resource or "/"
        parts = urlsplit(resource)
        path = parts.path or "/"
        entry = _match_path(compiled, finding.method, path)
        if entry is None:
            result.undocumented.append(Undocumented(finding=finding, path=path))
            continue
        result.documented += 1
        matched_signatures.add(entry.operation.signature)
        declared = {canonical_name(name) for name in entry.operation.parameters}
        if canonical_name(finding.parameter) not in declared:
            result.undeclared.append(
                UndeclaredParameter(finding=finding, operation=entry.operation.signature)
            )

    described = {op.signature for op in spec.operations if op.signature in matched_signatures}
    all_signatures = sorted({op.signature for op in spec.operations})
    result.unmatched_operations = [sig for sig in all_signatures if sig not in described]
    return result


def render_spec_report(result: SpecReport) -> str:
    """``--openapi`` as text."""
    spec = result.spec
    title = spec.title or "(untitled)"
    lines = ["PathScope specification comparison", "=" * 84]
    lines.append(f"spec      : {title} {spec.version} [{spec.kind}] from {spec.source}")
    lines.append(f"operations: {len(spec.operations)} described")
    lines.append(
        f"coverage  : {result.documented} finding(s) on described endpoints, "
        f"{len(result.undocumented)} on undocumented ones "
        f"({result.coverage:.1%} described)"
    )
    lines.append("")

    if result.undocumented:
        lines.append(f"Undocumented endpoints ({len(result.undocumented)})")
        for item in result.undocumented[:40]:
            lines.append(
                f"  {item.finding.method.upper():<6} {item.finding.host}{item.path}"
                f"  [{item.finding.location}] {item.finding.parameter}"
                f"  (score {item.finding.score})"
            )
        if len(result.undocumented) > 40:
            lines.append(f"  ... and {len(result.undocumented) - 40} more")
        lines.append("")
    else:
        lines.append("Undocumented endpoints (0): every finding is on a described route.")
        lines.append("")

    if result.undeclared:
        lines.append(f"Parameters the spec does not declare ({len(result.undeclared)})")
        for item in result.undeclared[:40]:
            lines.append(
                f"  {item.operation:<40} {item.finding.parameter}"
                f"  [{item.finding.location}] (score {item.finding.score})"
            )
        if len(result.undeclared) > 40:
            lines.append(f"  ... and {len(result.undeclared) - 40} more")
        lines.append("")

    if result.unmatched_operations:
        lines.append(
            f"Described but not seen in this capture ({len(result.unmatched_operations)})"
        )
        for signature in result.unmatched_operations[:20]:
            lines.append(f"  {signature}")
        if len(result.unmatched_operations) > 20:
            lines.append(f"  ... and {len(result.unmatched_operations) - 20} more")
        lines.append("")

    lines.append(
        "An undocumented endpoint is not a vulnerability: it is a route whose "
        "intended behaviour nobody wrote down."
    )
    return "\n".join(lines)


__all__ = [
    "MAX_PATHS",
    "MAX_SPEC_BYTES",
    "Operation",
    "Spec",
    "SpecError",
    "SpecReport",
    "UndeclaredParameter",
    "Undocumented",
    "compare",
    "load_spec",
    "parse_spec",
    "render_spec_report",
]
