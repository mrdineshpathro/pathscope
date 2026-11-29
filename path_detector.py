#!/usr/bin/env python3
"""PathScope - passive URL-parameter triage for path-like parameters.

PathScope reads URLs that *you* provide and highlights query parameters whose
names or existing values look as though they might relate to file paths.
Every result is a **candidate for manual review**, never a confirmed
vulnerability.

Safety model (by design, not by configuration):
  * No HTTP requests, no DNS lookups, no crawling, no scanning.
  * No test payloads are generated and nothing is sent anywhere.
  * No file or resource named in a parameter is opened or resolved.
  * No root privileges are used or required.
  * Standard library only, so there is nothing to install with pip.

Exit codes:
  0    analysis completed normally (malformed lines are warned about)
  1    --strict was given and at least one input line was skipped
  2    usage error, unreadable input file, or no usable URLs
  3    no candidates were flagged (only with --fail-on-none)
  130  interrupted with Ctrl-C

Usage:
  python3 path_detector.py --url 'https://example.test/view?file=report.pdf'
  python3 path_detector.py -i urls.txt
  cat urls.txt | python3 path_detector.py
"""

from __future__ import annotations

import argparse
import json
import os
import re
import sys
import unicodedata
from collections import OrderedDict
from dataclasses import dataclass, field
from typing import Callable, Dict, Iterable, List, Optional, Sequence, Tuple
from urllib.parse import unquote, unquote_plus, urlsplit, urlunsplit

__version__ = "1.0.0"
PROGRAM = "PathScope"

# ---------------------------------------------------------------------------
# Banner. These links are printed exactly as given. They are never opened and
# never contacted; PathScope makes no network requests of any kind.
# ---------------------------------------------------------------------------
GITHUB_URL = "https://github.com/mrdineshpathro"
INSTAGRAM_URL = "https://www.instagram.com/mr_dineshpatro"
SUPPORT_URL = "https://buymeacoffee.com/mrdineshpathro"

BANNER_LINKS: Tuple[Tuple[str, str], ...] = (
    ("GitHub", GITHUB_URL),
    ("Instagram", INSTAGRAM_URL),
    ("Support", SUPPORT_URL),
)
BANNER_DISCLAIMER = (
    "Candidates for manual review only: this tool never proves a vulnerability.",
    "No network requests are made. Only analyze URLs you are authorized to review.",
)

EXIT_OK = 0
EXIT_STRICT_SKIPS = 1
EXIT_USAGE = 2
EXIT_NO_CANDIDATES = 3
EXIT_INTERRUPTED = 130

# ---------------------------------------------------------------------------
# Heuristics. Everything below is deliberately plain and easy to edit.
#
# Final score = clamp(name_score + value_score + generic_bonus, 0, 100)
#   * name_score    0-50  from NAME_KEYWORDS / weak name shapes
#   * value_score   0-50  from existing values only (never generated)
#   * generic_bonus 0-10  for generic names (image, target, ...) whose value
#                         is path-like; generic names never score alone.
# A parameter is reported when the final score >= --min-score (default 30).
# ---------------------------------------------------------------------------

NAME_KEYWORDS: Dict[str, int] = {
    # files / downloads
    "file": 35,
    "filename": 35,
    "file_name": 35,
    "filepath": 35,
    "file_path": 35,
    "document": 25,
    "doc": 20,
    "download": 35,
    "dl": 15,
    "attachment": 30,
    "upload": 25,
    "export": 25,
    "import": 15,
    "archive": 20,
    "backup": 20,
    # paths / directories
    "path": 35,
    "dir": 30,
    "directory": 30,
    "folder": 30,
    "root": 15,
    "base": 15,
    "basedir": 30,
    "base_dir": 30,
    "basepath": 30,
    "base_path": 30,
    "uri": 20,
    "url": 20,
    "link": 15,
    "dest": 20,
    "destination": 20,
    "source": 20,
    "src": 20,
    "resource": 20,
    "asset": 20,
    "media": 20,
    "storage": 20,
    "mount": 15,
    # pages / templates / includes / views
    "page": 30,
    "pg": 20,
    "view": 20,
    "display": 15,
    "screen": 10,
    "layout": 20,
    "theme": 20,
    "tpl": 30,
    "template": 30,
    "include": 30,
    "inc": 15,
    "viewfile": 30,
    "view_file": 30,
    "load": 20,
    "action": 15,
    "module": 15,
    # code / config / logs / data files
    "script": 25,
    "lang": 20,
    "language": 15,
    "locale": 15,
    "translation": 15,
    "config": 20,
    "conf": 20,
    "settings": 15,
    "log": 20,
    "logfile": 30,
    "log_file": 30,
    "stylesheet": 30,
    "css": 15,
    "js": 15,
    "style": 15,
    "data": 10,
    "db": 15,
    "database": 15,
    "report": 20,
    "render": 20,
}

PREFIX_DISCOUNT = 7
SUFFIX_DISCOUNT = 12
NAME_CAP = 50
VALUE_CAP = 50
GENERIC_BONUS = 10

# Generic names: by themselves they are not path-related, but a path-like
# existing value makes them worth a look (e.g. image=/static/logo.png).
GENERIC_NAMES = frozenset(
    {
        "image",
        "img",
        "photo",
        "avatar",
        "target",
        "ref",
        "referer",
        "referrer",
        "site",
        "key",
        "callback",
        "filetarget",
    }
)

FILE_EXTENSIONS = frozenset(
    """
    apk avi bak bash bat bin bmp bz2 c cgi conf config crt cs csr csv css db
    dll doc docx dot drawio dtd env eot exe flac gif go gz h htm html ico ini
    iso jar java jpeg jpg js json jsx key kt log md mkv mov mp3 mp4 msi odt
    ogg otf pdf pem php phtml plist png ppt pptx ps1 py pyc rar rb rst sh so
    sql svg swf tar tgz tif tiff toml ts tsx txt vhd wav webp woff woff2 xls
    xlsx xml xsd yaml yml zip
    """.split()
)
MULTI_EXTENSIONS = ("tar.gz", "tar.bz2", "tar.xz")

WINDOWS_PATH_RE = re.compile(r"^[A-Za-z]:[/\\].+")

COLOR_CODES = {
    "bold": "1",
    "dim": "2",
    "red": "31",
    "green": "32",
    "yellow": "33",
    "blue": "34",
    "magenta": "35",
    "cyan": "36",
    "grey": "90",
}


# ---------------------------------------------------------------------------
# Small utilities
# ---------------------------------------------------------------------------
def sanitize_text(value: str) -> str:
    """NFC-normalise text and drop control characters (keeps output terminal-safe)."""
    normalized = unicodedata.normalize("NFC", value)
    return "".join(ch for ch in normalized if unicodedata.category(ch)[0] != "C")


def truncate(text: str, limit: int = 160) -> str:
    if len(text) <= limit:
        return text
    return text[: max(0, limit - 1)] + "\u2026"


def normalize_name(name: str) -> str:
    """Lowercase a parameter name and unify separators: 'userId' stays camel-ish."""
    return name.strip().lower().replace("-", "_").replace(" ", "_")


def tokenize_name(name: str) -> List[str]:
    """Split a parameter name into lowercase tokens.

    'fileName'        -> ['file', 'name']
    'user-file_path'  -> ['user', 'file', 'path']
    'FILES'           -> ['files']
    """
    parts: List[str] = []
    current = ""
    for char in name:
        if char.isupper() and current and not current[-1].isupper():
            parts.append(current)
            current = char
        else:
            current += char
    if current:
        parts.append(current)

    tokens: List[str] = []
    for part in parts:
        for piece in normalize_name(part).split("_"):
            if piece:
                tokens.append(piece)
    return tokens


def extension_of(text: str) -> Optional[str]:
    """Return a known file extension at the end of the value, if any."""
    cleaned = text.strip().rstrip(".,;:!?")
    last = re.split(r"[/\\]", cleaned)[-1]
    lowered = last.lower()
    for multi in MULTI_EXTENSIONS:
        if lowered.endswith("." + multi):
            return multi
    if "." not in lowered:
        return None
    candidate = lowered.rsplit(".", 1)[1]
    if candidate in FILE_EXTENSIONS:
        return candidate
    return None


# ---------------------------------------------------------------------------
# Name heuristic
# ---------------------------------------------------------------------------
@dataclass(frozen=True)
class NameAnalysis:
    """Outcome of analysing a parameter name."""

    score: int = 0
    reason: Optional[str] = None
    keyword: Optional[str] = None
    generic: bool = False
    weak: bool = False


def analyze_name(name: str) -> NameAnalysis:
    """Score a parameter name for path-related meaning (0-50)."""
    tokens = tokenize_name(name)
    joined = "".join(tokens)

    best_weight = 0
    best_keyword: Optional[str] = None

    # Exact token matches: "file", "path", "dir", ...
    for token in tokens:
        weight = NAME_KEYWORDS.get(token, 0)
        if weight > best_weight:
            best_weight, best_keyword = weight, token

    # Compound key matches: "basepath", "viewfile", ...
    if best_weight == 0 and joined:
        weight = NAME_KEYWORDS.get(joined, 0)
        if weight:
            best_weight, best_keyword = weight, joined

    # Prefix / suffix matches get a discount: "filedata" yes, "hotfile" only
    # weakly (and not at all at the default threshold).
    if best_weight == 0 and joined:
        for keyword, weight in NAME_KEYWORDS.items():
            if len(keyword) < 4:
                continue
            if joined.startswith(keyword) and weight > PREFIX_DISCOUNT:
                candidate = weight - PREFIX_DISCOUNT
                if candidate > best_weight:
                    best_weight, best_keyword = candidate, keyword
            elif joined.endswith(keyword) and weight > SUFFIX_DISCOUNT:
                candidate = weight - SUFFIX_DISCOUNT
                if candidate > best_weight:
                    best_weight, best_keyword = candidate, keyword

    if best_keyword is not None:
        bonus = 5 if len(tokens) > 1 else 0
        reason = (
            f"name contains path-related keyword '{best_keyword}' "
            f"(name score +{best_weight}{f', +{bonus} for multi-word name' if bonus else ''})"
        )
        return NameAnalysis(
            score=min(NAME_CAP, best_weight + bonus),
            reason=reason,
            keyword=best_keyword,
        )

    lowered = normalize_name(name)
    if lowered in GENERIC_NAMES:
        return NameAnalysis(generic=True)

    if "_" in lowered or "-" in name:
        return NameAnalysis(
            score=10,
            reason="multi-word name with no obvious path keyword (weak signal, +10)",
            weak=True,
        )
    if len(lowered) > 24:
        return NameAnalysis(
            score=5,
            reason="unusually long parameter name (weak signal, +5)",
            weak=True,
        )
    return NameAnalysis()


# ---------------------------------------------------------------------------
# Value heuristic (existing values only - PathScope never generates input)
# ---------------------------------------------------------------------------
@dataclass(frozen=True)
class ValueAnalysis:
    """Outcome of analysing an existing parameter value."""

    score: int = 0
    reasons: Tuple[str, ...] = ()


ENCODED_PATH_MARKERS = ("%2e%2e", "%2f", "%5c", "%252e", "%252f")


def analyze_value(raw_value: str, decoded: Optional[str] = None) -> ValueAnalysis:
    """Score an existing value for path-like or encoded path-like content (0-50).

    ``raw_value`` is exactly what appeared in the URL; ``decoded`` is the
    single-decoded form (passed in by the caller to avoid decoding twice).
    Each piece of evidence is counted once: when the raw value already shows
    encoded path markers, the structural layer is skipped so the same pattern
    is not credited twice.
    """
    if not raw_value and not decoded:
        return ValueAnalysis()

    if decoded is None:
        decoded = unquote(raw_value)
    raw_value = raw_value or ""
    decoded = decoded or ""
    lowered_raw = raw_value.lower()
    encoded_path = any(marker in lowered_raw for marker in ENCODED_PATH_MARKERS)

    score = 0
    reasons: List[str] = []
    seen = set()

    def add(key: str, weight: int, reason: str) -> None:
        nonlocal score
        if key in seen:
            return
        seen.add(key)
        score += weight
        reasons.append(reason)

    # 1. Encoding and traversal indicators, evaluated on raw and decoded forms.
    if not encoded_path and ("../" in decoded or "..\\" in decoded):
        add(
            "traversal",
            25,
            "value contains a parent-directory sequence ('../' or '..\\') (+25)",
        )
    if "%2e%2e" in lowered_raw:
        add("pct-dotdot", 20, "value contains URL-encoded '..' (%2e%2e) (+20)")
    if "%2f" in lowered_raw:
        add("pct-slash", 15, "value contains URL-encoded slash (%2f) (+15)")
    if "%5c" in lowered_raw:
        add("pct-backslash", 15, "value contains URL-encoded backslash (%5c) (+15)")
    if "%00" in lowered_raw:
        add("nul-byte", 15, "value contains a null-byte encoding (%00) (+15)")
    if "%252e" in lowered_raw or "%252f" in lowered_raw:
        add("double-encoded", 10, "value contains double-encoded path characters (+10)")
    if lowered_raw.startswith("/etc") or "/etc/" in lowered_raw:
        add("system-path", 15, "value references a common system path (/etc) (+15)")
    if "\\windows\\" in lowered_raw:
        add("windows-dir", 10, "value references a Windows system directory (+10)")

    # 2. Structural shape of the decoded value.
    structure = decoded
    is_full_url = "://" in structure
    if is_full_url:
        add("full-url", -10, "value is a full URL rather than a local path (-10)")

    if not encoded_path:
        if WINDOWS_PATH_RE.match(structure):
            add("windows-drive", 10, "value looks like a Windows drive path (+10)")

        normalized = structure.replace("\\", "/")
        if normalized in {"..", "../"} or normalized.startswith("../") or "/../" in normalized:
            add(
                "dotdot",
                10,
                "value is or contains a parent-directory ('..') sequence (+10)",
            )
        elif normalized in {".", "./"} or normalized.startswith("./"):
            add(
                "dot",
                5,
                "value is or starts with a current-directory ('./') sequence (+5)",
            )

        if not is_full_url:
            separators = normalized.count("/")
            if separators == 1:
                add("depth-1", 8, "value contains a relative path segment (+8)")
            elif separators == 2:
                add("depth-2", 12, "value contains two path separators (+12)")
            elif separators >= 3:
                add("depth-3", 15, "value contains three or more path separators (+15)")
            if normalized.startswith("/") and len(normalized) > 1:
                add(
                    "absolute",
                    5,
                    "value starts with a path separator (absolute-looking path) (+5)",
                )

        ext = extension_of(structure)
        if ext:
            add("extension", 20, f"value ends with a file-like extension '.{ext}' (+20)")

    return ValueAnalysis(score=max(0, min(VALUE_CAP, score)), reasons=tuple(reasons))


# ---------------------------------------------------------------------------
# URL parsing and analysis
# ---------------------------------------------------------------------------
@dataclass(frozen=True)
class URLTarget:
    """Locally parsed URL metadata (no network activity involved)."""

    raw: str
    scheme: str
    host: str
    port: Optional[int]
    path: str


class URLParseError(ValueError):
    """Raised when a line is not a usable HTTP(S) URL."""


def parse_target(raw: str) -> URLTarget:
    """Validate a URL string locally. Never resolves or contacts the host."""
    text = sanitize_text(raw).strip()
    if not text:
        raise URLParseError("blank input")
    if any(char.isspace() for char in text):
        raise URLParseError("contains whitespace")
    if any(ord(char) < 32 or ord(char) == 127 for char in raw):
        raise URLParseError("contains control characters")
    try:
        parts = urlsplit(text)
        host = parts.hostname
        port = parts.port
    except ValueError as exc:
        raise URLParseError(f"malformed URL ({exc})") from exc

    scheme = (parts.scheme or "").lower()
    if scheme not in ("http", "https"):
        raise URLParseError(
            f"unsupported scheme (expected http/https, got '{scheme or 'none'}')"
        )
    if not parts.netloc or not host:
        raise URLParseError("missing host")
    return URLTarget(
        raw=text,
        scheme=scheme,
        host=host,
        port=port,
        path=parts.path or "/",
    )


def display_host(target: URLTarget) -> str:
    if target.port and target.port not in (80, 443):
        return f"{target.host}:{target.port}"
    return target.host


def split_query(query: str) -> List[Tuple[str, str, str]]:
    """Split a raw query string into (decoded name, raw value, decoded value).

    Kept deliberately literal (manual split on '&' and '=') so that:
      * repeated parameters are preserved,
      * URL-encoded names/values are visible both raw and decoded,
      * PathScope never guesses at values it was not given.
    """
    pairs: List[Tuple[str, str, str]] = []
    if not query:
        return pairs
    for chunk in query.split("&"):
        if not chunk:
            continue
        raw_name, separator, raw_value = chunk.partition("=")
        try:
            name = unquote_plus(raw_name)
            value = unquote_plus(raw_value)
        except (UnicodeError, ValueError):
            name, value = raw_name, raw_value
        pairs.append((sanitize_text(name), raw_value, sanitize_text(value)))
    return pairs


def mask_credentials(netloc: str) -> str:
    """Replace 'user:pass@' with '<credentials>@' so secrets are not displayed."""
    if "@" not in netloc:
        return netloc
    host = netloc.rsplit("@", 1)[1]
    return f"<credentials>@{host}"


def mask_url(raw: str) -> str:
    """Return the URL with query/fragment values and credentials hidden."""
    parts = urlsplit(raw)
    pairs: List[str] = []
    for chunk in parts.query.split("&"):
        if not chunk:
            continue
        if "=" in chunk:
            name = chunk.split("=", 1)[0]
            pairs.append(f"{name}=<hidden>")
        else:
            pairs.append(chunk)
    fragment = "<hidden>" if parts.fragment else ""
    return urlunsplit(
        (
            parts.scheme,
            mask_credentials(parts.netloc),
            parts.path,
            "&".join(pairs),
            fragment,
        )
    )


@dataclass
class ParameterFinding:
    """One parameter that passed the heuristic threshold."""

    url: str
    host: str
    parameter: str
    value: Optional[str]
    reasons: Tuple[str, ...]
    score: int
    occurrences: int = 1
    index: int = 0

    @property
    def band(self) -> str:
        return score_band(self.score)


@dataclass
class _ParameterGroup:
    parameter: str
    occurrences: int = 0
    values: List[str] = field(default_factory=list)
    raw_values: List[str] = field(default_factory=list)


def analyze_url(raw: str, min_score: int = 30) -> List[ParameterFinding]:
    """Analyse one URL and return its flagged parameters (best first).

    This is purely local string analysis: nothing is requested, resolved,
    opened or injected.
    """
    raw = sanitize_text(raw).strip()
    target = parse_target(raw)
    parts = urlsplit(raw)

    groups: "OrderedDict[str, _ParameterGroup]" = OrderedDict()
    for name, raw_value, value in split_query(parts.query):
        if not name:
            continue
        canonical = "_".join(tokenize_name(name)) or name.lower()
        group = groups.get(canonical)
        if group is None:
            group = groups[canonical] = _ParameterGroup(parameter=name)
        group.occurrences += 1
        group.values.append(value)
        group.raw_values.append(raw_value)

    findings: List[ParameterFinding] = []
    host = display_host(target)
    # Show URL credentials as masked, even when parameter values are shown.
    safe_url = mask_credentials(parts.netloc)
    if safe_url != parts.netloc:
        safe_url = urlunsplit(
            (parts.scheme, safe_url, parts.path, parts.query, parts.fragment)
        )
    else:
        safe_url = raw

    for group in groups.values():
        name_analysis = analyze_name(group.parameter)
        value_analyses = [
            analyze_value(raw_value, decoded=group.values[index])
            for index, raw_value in enumerate(group.raw_values)
        ]

        best_index = 0
        for index, analysis in enumerate(value_analyses):
            if analysis.score > value_analyses[best_index].score:
                best_index = index
        best_value_analysis = value_analyses[best_index]
        best_value = group.values[best_index]

        generic_bonus = 0
        reasons: List[str] = []
        if name_analysis.reason:
            reasons.append(name_analysis.reason)
        if name_analysis.generic:
            if best_value_analysis.score >= 20:
                generic_bonus = GENERIC_BONUS
                reasons.append(
                    f"generic name '{group.parameter}' becomes relevant because its "
                    f"value is path-like (+{GENERIC_BONUS})"
                )
            else:
                continue  # generic names never stand alone
        reasons.extend(best_value_analysis.reasons)

        score = name_analysis.score + best_value_analysis.score + generic_bonus
        score = max(0, min(100, score))
        if score <= 0 or score < min_score:
            continue

        findings.append(
            ParameterFinding(
                url=safe_url,
                host=host,
                parameter=group.parameter,
                value=best_value,
                reasons=tuple(reasons) or (f"combined heuristic score {score}",),
                score=score,
                occurrences=group.occurrences,
            )
        )

    findings.sort(key=lambda finding: (-finding.score, finding.parameter.lower()))
    for index, finding in enumerate(findings, start=1):
        finding.index = index
    return findings


def count_parameters(raw: str) -> int:
    """Count distinct, non-empty parameter names in a URL (locally)."""
    parts = urlsplit(raw)
    return len({name for name, _raw, _decoded in split_query(parts.query) if name})


# ---------------------------------------------------------------------------
# Input handling
# ---------------------------------------------------------------------------
class InputError(RuntimeError):
    """Raised for unreadable input files."""


def read_input_file(path: str) -> List[str]:
    try:
        with open(path, "r", encoding="utf-8-sig", errors="replace") as handle:
            return handle.read().splitlines()
    except OSError as exc:
        raise InputError(
            f"cannot read input file '{path}': {exc.strerror or exc}"
        ) from exc


def clean_input_lines(
    lines: Iterable[str], label: str = "line"
) -> Tuple[List[str], List[str]]:
    """Drop blanks/comments/duplicates, validate URLs. Returns (urls, warnings)."""
    urls: List[str] = []
    warnings: List[str] = []
    seen = set()
    for line_number, line in enumerate(lines, start=1):
        candidate = sanitize_text(line).strip()
        if not candidate or candidate.startswith("#"):
            continue
        if candidate in seen:
            continue
        try:
            parse_target(candidate)
        except URLParseError as exc:
            warnings.append(
                f"{label} {line_number}: skipped malformed URL ({exc}): "
                f"{truncate(candidate, 100)}"
            )
            continue
        seen.add(candidate)
        urls.append(candidate)
    return urls, warnings


def dedupe(items: Iterable[str]) -> List[str]:
    result: List[str] = []
    seen = set()
    for item in items:
        if item not in seen:
            seen.add(item)
            result.append(item)
    return result


def stdin_has_data() -> bool:
    try:
        return sys.stdin is not None and not sys.stdin.isatty()
    except Exception:  # pragma: no cover - defensive only
        return False


def read_stdin_lines() -> List[str]:
    try:
        return sys.stdin.read().splitlines()
    except (OSError, ValueError):
        return []


# ---------------------------------------------------------------------------
# Rendering
# ---------------------------------------------------------------------------
def stream_supports_color(stream, disabled: bool = False) -> bool:
    if disabled or os.environ.get("NO_COLOR"):
        return False
    if os.environ.get("TERM", "") == "dumb":
        return False
    try:
        return bool(stream.isatty())
    except Exception:  # pragma: no cover - defensive only
        return False


class Palette:
    """ANSI colours, used only when the target stream is an interactive terminal."""

    def __init__(self, enabled: bool) -> None:
        self.enabled = enabled

    def paint(self, style: str, text: str) -> str:
        if not self.enabled:
            return text
        code = COLOR_CODES[style]
        return f"\x1b[{code}m{text}\x1b[0m"

    def __getattr__(self, style: str) -> Callable[[str], str]:
        if style not in COLOR_CODES:
            raise AttributeError(style)

        def apply(text: str) -> str:
            return self.paint(style, text)

        return apply


def render_banner(colors: Palette) -> str:
    title = colors.bold(colors.cyan(f"{PROGRAM} {__version__} - passive URL-parameter triage"))
    lines = [title, colors.grey("-" * 64)]
    for label, url in BANNER_LINKS:
        lines.append(f"{colors.bold(label + ':')} {colors.blue(url)}")
    for line in BANNER_DISCLAIMER:
        lines.append(colors.yellow(line))
    return "\n".join(lines)


def score_band(score: int) -> str:
    if score >= 70:
        return "HIGH"
    if score >= 50:
        return "MEDIUM"
    return "LOW"


def render_report(
    findings: Sequence[ParameterFinding],
    *,
    colors: Palette,
    show_values: bool,
    urls_analyzed: int,
    parameters_analyzed: int,
    min_score: int,
    skipped: int,
) -> str:
    lines: List[str] = []
    lines.append(colors.bold("Candidates for manual review"))
    lines.append(colors.grey("=" * 64))
    lines.append(
        f"Analyzed {urls_analyzed} URL(s) and {parameters_analyzed} distinct "
        f"parameter(s); {len(findings)} candidate(s) at score >= {min_score}."
    )
    if skipped:
        lines.append(colors.yellow(f"Skipped {skipped} malformed input line(s)."))
    lines.append("")

    if not findings:
        lines.append(
            colors.green(
                "No path-like parameter candidates were flagged. "
                "This is not proof that the application is safe."
            )
        )
    else:
        band_colors = {"HIGH": colors.red, "MEDIUM": colors.yellow, "LOW": colors.cyan}
        for finding in findings:
            band = finding.band
            heading = (
                f"#{finding.index}  {colors.bold(finding.parameter)}  "
                f"{band_colors[band](f'[{band} score {finding.score}/100]')}"
            )
            lines.append(heading)
            lines.append(f"   {colors.grey('Host')}        {finding.host}")
            shown_url = finding.url if show_values else mask_url(finding.url)
            lines.append(f"   {colors.grey('URL')}         {truncate(shown_url, 160)}")
            if show_values:
                value_text = truncate(finding.value or "", 120) or "<empty>"
            else:
                value_text = colors.grey("<hidden>")
            lines.append(f"   {colors.grey('Parameter')}   {finding.parameter}")
            lines.append(f"   {colors.grey('Value')}       {value_text}")
            if finding.occurrences > 1:
                lines.append(
                    f"   {colors.grey('Repeated')}    x{finding.occurrences} "
                    "(best-scoring existing value shown)"
                )
            lines.append(f"   {colors.grey('Why flagged')}")
            for reason in finding.reasons:
                lines.append(f"     - {reason}")
            lines.append("")

    lines.append(
        colors.grey(
            "Reminder: candidates for manual review, not confirmed vulnerabilities. "
            "No requests were sent and no input was injected."
        )
    )
    if not show_values:
        lines.append(
            colors.grey(
                "Values are hidden by default (use --show-values to display them)."
            )
        )
    return "\n".join(lines)


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------
@dataclass
class RunConfig:
    urls: List[str]
    skipped: List[str]
    json: bool = False
    show_values: bool = False
    no_banner: bool = False
    no_color: bool = False
    min_score: int = 30
    strict: bool = False
    fail_on_none: bool = False
    banner_printed: bool = False


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="path_detector.py",
        description=(
            "PathScope: passive triage of URL query parameters whose names or "
            "existing values look path-like. Results are candidates for manual "
            "review, never confirmed vulnerabilities. PathScope makes no network "
            "requests and injects no test values."
        ),
        epilog=(
            "examples:\n"
            "  python3 path_detector.py --url 'https://example.test/view?file=report.pdf'\n"
            "  python3 path_detector.py -i urls.txt\n"
            "  cat urls.txt | python3 path_detector.py\n"
            "  python3 path_detector.py -i urls.txt --json --show-values\n"
            "\n"
            "exit codes:\n"
            "  0 completed   1 skipped lines with --strict   2 usage/input error\n"
            "  3 no candidates with --fail-on-none          130 interrupted\n"
            "\n"
            "links (displayed only, never opened):\n"
            f"  GitHub:    {GITHUB_URL}\n"
            f"  Instagram: {INSTAGRAM_URL}\n"
            f"  Support:   {SUPPORT_URL}\n"
        ),
        formatter_class=argparse.RawDescriptionHelpFormatter,
        add_help=False,
        allow_abbrev=False,
    )
    parser.add_argument(
        "-h", "--help", action="help", help="show this help message and exit"
    )
    parser.add_argument(
        "--version", action="version", version=f"{PROGRAM} {__version__}"
    )

    source = parser.add_argument_group("input (merged and de-duplicated)")
    source.add_argument(
        "--url",
        action="append",
        default=[],
        metavar="URL",
        help="URL to analyze; may be repeated. Quote URLs containing '&'.",
    )
    source.add_argument(
        "-i",
        "--input",
        action="append",
        default=[],
        metavar="FILE",
        help="read URLs from FILE (one per line); may be repeated. '-' reads "
        "stdin. Blank lines and lines starting with '#' are skipped.",
    )

    output = parser.add_argument_group("output")
    output.add_argument(
        "--json",
        action="store_true",
        help="print machine-readable JSON on stdout (banner stays on stderr)",
    )
    output.add_argument(
        "--show-values",
        action="store_true",
        help="reveal existing parameter values; hidden/masked by default",
    )
    output.add_argument(
        "--no-color",
        action="store_true",
        help="disable ANSI colour even on a terminal",
    )
    output.add_argument(
        "--no-banner",
        action="store_true",
        help="do not print the startup banner and links",
    )

    heuristic = parser.add_argument_group("heuristics")
    heuristic.add_argument(
        "--min-score",
        type=int,
        default=30,
        metavar="N",
        help="report parameters scoring at least N (0-100, default: 30)",
    )

    behaviour = parser.add_argument_group("behaviour")
    behaviour.add_argument(
        "--strict",
        action="store_true",
        help="exit 1 if any input line was malformed or skipped",
    )
    behaviour.add_argument(
        "--fail-on-none",
        action="store_true",
        help="exit 3 when no candidates are flagged",
    )
    return parser


def collect_inputs(parser: argparse.ArgumentParser, args: argparse.Namespace
                   ) -> Tuple[List[str], List[str]]:
    """Merge --url, -i/--input and (when no source is given) piped stdin.

    Stdin is auto-detected only when neither --url nor -i/--input is present,
    so an explicit source never blocks waiting for piped data.
    """
    urls: List[str] = []
    warnings: List[str] = []
    stdin_consumed = False

    for path in args.input:
        if path == "-":
            if not stdin_has_data():
                parser.error("--input '-' was given but stdin is a terminal")
            stdin_urls, stdin_warnings = clean_input_lines(
                read_stdin_lines(), label="stdin"
            )
            stdin_consumed = True
            urls.extend(stdin_urls)
            warnings.extend(stdin_warnings)
            continue
        try:
            file_lines = read_input_file(path)
        except InputError as exc:
            parser.error(str(exc))
        file_urls, file_warnings = clean_input_lines(file_lines, label=path)
        urls.extend(file_urls)
        warnings.extend(file_warnings)

    url_values, url_warnings = clean_input_lines(args.url, label="--url")
    urls.extend(url_values)
    warnings.extend(url_warnings)

    if not stdin_consumed and not args.url and not args.input and stdin_has_data():
        piped_urls, piped_warnings = clean_input_lines(read_stdin_lines(), label="stdin")
        urls.extend(piped_urls)
        warnings.extend(piped_warnings)

    return dedupe(urls), warnings


def make_payload(config: RunConfig, findings: Sequence[ParameterFinding],
                 urls_analyzed: int, parameters_analyzed: int) -> dict:
    return {
        "tool": PROGRAM,
        "version": __version__,
        "disclaimer": (
            "Candidates for manual review only. PathScope is passive: it makes no "
            "network requests, injects no values, and never confirms vulnerabilities."
        ),
        "min_score": config.min_score,
        "show_values": config.show_values,
        "summary": {
            "urls_analyzed": urls_analyzed,
            "parameters_analyzed": parameters_analyzed,
            "candidates": len(findings),
            "skipped_lines": len(config.skipped),
        },
        "findings": [
            {
                "index": finding.index,
                "host": finding.host,
                "parameter": finding.parameter,
                "url": finding.url if config.show_values else mask_url(finding.url),
                "value": finding.value if config.show_values else None,
                "occurrences": finding.occurrences,
                "score": finding.score,
                "band": finding.band,
                "reasons": list(finding.reasons),
            }
            for finding in findings
        ],
        "links": {
            "github": GITHUB_URL,
            "instagram": INSTAGRAM_URL,
            "support": SUPPORT_URL,
        },
    }


def run(config: RunConfig, stdout=None, stderr=None) -> int:
    stdout = stdout if stdout is not None else sys.stdout
    stderr = stderr if stderr is not None else sys.stderr

    if not config.no_banner and not config.banner_printed:
        print(
            render_banner(Palette(stream_supports_color(stderr, disabled=config.no_color))),
            file=stderr,
        )
        print("", file=stderr)
        config.banner_printed = True

    out_colors = Palette(stream_supports_color(stdout, disabled=config.no_color))

    for warning in config.skipped:
        print(f"warning: {warning}", file=stderr)

    if not config.urls:
        print("error: no usable URLs to analyze.", file=stderr)
        print(
            "       Use --url URL, -i/--input FILE, or pipe URLs on stdin.",
            file=stderr,
        )
        print("       Try: python3 path_detector.py --help", file=stderr)
        return EXIT_USAGE

    findings: List[ParameterFinding] = []
    urls_analyzed = 0
    parameters_analyzed = 0
    for url in config.urls:
        try:
            url_findings = analyze_url(url, min_score=config.min_score)
        except URLParseError as exc:  # defensive: validated earlier
            print(f"warning: skipped URL ({exc})", file=stderr)
            continue
        urls_analyzed += 1
        parameters_analyzed += count_parameters(url)
        findings.extend(url_findings)

    findings.sort(key=lambda finding: (-finding.score, finding.host, finding.parameter))
    for index, finding in enumerate(findings, start=1):
        finding.index = index

    if config.json:
        payload = make_payload(config, findings, urls_analyzed, parameters_analyzed)
        json.dump(payload, stdout, indent=2, ensure_ascii=False)
        stdout.write("\n")
    else:
        report = render_report(
            findings,
            colors=out_colors,
            show_values=config.show_values,
            urls_analyzed=urls_analyzed,
            parameters_analyzed=parameters_analyzed,
            min_score=config.min_score,
            skipped=len(config.skipped),
        )
        print(report, file=stdout)
        print(
            out_colors.grey(
                f"\nDone: {urls_analyzed} URL(s), {len(findings)} candidate(s), "
                f"{len(config.skipped)} line(s) skipped."
            ),
            file=stdout,
        )

    if config.strict and config.skipped:
        return EXIT_STRICT_SKIPS
    if config.fail_on_none and not findings:
        return EXIT_NO_CANDIDATES
    return EXIT_OK


def main(argv: Optional[Sequence[str]] = None, stdout=None, stderr=None) -> int:
    parser = build_parser()
    stderr = stderr if stderr is not None else sys.stderr
    argv_list = list(sys.argv[1:] if argv is None else argv)

    # The banner is part of every invocation (including --help/--version).
    if "--no-banner" not in argv_list:
        banner_colors = Palette(
            stream_supports_color(stderr, disabled="--no-color" in argv_list)
        )
        print(render_banner(banner_colors), file=stderr)
        print("", file=stderr)
    banner_printed = "--no-banner" not in argv_list

    args = parser.parse_args(argv_list)

    if not 0 <= args.min_score <= 100:
        parser.error("--min-score must be between 0 and 100")

    config = RunConfig(urls=[], skipped=[])
    config.json = args.json
    config.show_values = args.show_values
    config.no_banner = args.no_banner
    config.no_color = args.no_color
    config.min_score = args.min_score
    config.strict = args.strict
    config.fail_on_none = args.fail_on_none
    config.banner_printed = banner_printed

    try:
        config.urls, config.skipped = collect_inputs(parser, args)
    except KeyboardInterrupt:
        print("\ninterrupted", file=stderr)
        return EXIT_INTERRUPTED

    try:
        return run(config, stdout=stdout, stderr=stderr)
    except KeyboardInterrupt:
        print("\ninterrupted", file=stderr)
        return EXIT_INTERRUPTED


if __name__ == "__main__":
    sys.exit(main())
