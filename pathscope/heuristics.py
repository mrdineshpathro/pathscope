"""Transparent, easy-to-edit heuristics for PathScope.

Two independent signals are combined:

``name``
    What the parameter is called (``file``, ``base_path``, ``template`` ...).

``value``
    What the parameter *already* contains, treated purely as a string:
    traversal segments, encoded slashes, absolute paths, Windows paths,
    file extensions, and so on.

Neither signal is a vulnerability test. They rank reading order. All tables
live at module level so a user can adjust them without touching logic.

Scoring: every :class:`Evidence` carries a weight; the score is their sum,
clamped to ``0..100``. ``docs/README`` documents each rule and its weight.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Dict, FrozenSet, Iterable, List, Tuple

from .textutil import MAX_DECODE_PASSES, decode_forms, sanitize_text

NAME_CAP = 45
VALUE_CAP = 55
MAX_SCORE = 100

#: Weight for an exact, strong name term.
STRONG_NAME_WEIGHT = 35
#: Extra weight when a strong term is part of a multiword name (``download_file``).
MULTIWORD_BONUS = 5
#: Discount for ``name-prefix`` and ``name-suffix`` matches.
PREFIX_DISCOUNT = 7
SUFFIX_DISCOUNT = 12
#: Bonus when a generic name (``image``, ``target`` ...) has a path-like value.
GENERIC_BONUS = 10

# ---------------------------------------------------------------------------
# Parameter-name vocabulary
# ---------------------------------------------------------------------------
#: Exact tokens that strongly suggest a path-like consumer.
PATH_NAME_TERMS: FrozenSet[str] = frozenset(
    """
    file filename filepath files document doc download upload attachment
    archive export path dir directory folder root base basedir basepath uri
    url link dest destination src resource asset media storage page
    view layout theme tpl template include inc load action module plugin
    script config conf settings log logfile
    style css js data db database report render read open pathname fname
    folderpath filepathname
    """.split()
)

#: Names that are only meaningful when the existing value is path-like.
GENERIC_NAME_TERMS: FrozenSet[str] = frozenset(
    """
    image img photo avatar target ref referer referrer site key callback
    filetarget
    """.split()
)

# ---------------------------------------------------------------------------
# Value indicators
# ---------------------------------------------------------------------------
#: Traversal must be a path *segment*: two dots bounded by separators or the
#: ends of the string. ``report..pdf`` or ``v1..2`` never match.
SEGMENT_TRAVERSAL_RE = re.compile(r"(?:^|[/\\])\.\.(?:[/\\]|$)")
#: A Windows drive path, e.g. ``C:\Windows`` or ``D:/data``.
WINDOWS_DRIVE_RE = re.compile(r"^[A-Za-z]:[/\\]")
#: A UNC path, e.g. ``\\server\share``.
UNC_PATH_RE = re.compile(r"^\\\\[A-Za-z0-9._$-]+[\\/]")
#: A POSIX absolute path (but not a protocol-relative URL like ``//cdn``).
ABSOLUTE_PATH_RE = re.compile(r"^/(?!/)[A-Za-z0-9._~%-]")
#: Anything that parses as a full URL, e.g. ``https://`` or ``file://``.
FULL_URL_RE = re.compile(r"^[A-Za-z][A-Za-z0-9+.-]*://")

#: Percent-encoded octet sequences worth naming in a reason.
ENCODED_MARKERS: Tuple[Tuple[str, str], ...] = (
    ("%2e%2e", "encoded-dotdot"),
    ("%2f", "encoded-slash"),
    ("%5c", "encoded-backslash"),
    ("%00", "encoded-nul"),
    ("%252e", "nested-encoded-dotdot"),
)

#: Well-known file extensions. Extension-only evidence is weak (+8).
FILE_EXTENSIONS: FrozenSet[str] = frozenset(
    """
    apk avi bak bash bat bin bmp bz2 c cgi conf config crt cs csr csv css db
    dll doc docx dot drawio dtd env eot exe flac gif go gz h htm html ico ini
    iso jar java jpeg jpg js json jsx key kt log md mkv mov mp3 mp4 msi odt
    ogg otf pdf pem php phtml plist png ppt pptx ps1 py pyc rar rb rst sh so
    sql svg swf tar tgz tif tiff toml ts tsx txt vhd wav webp woff woff2 xls
    xlsx xml xsd yaml yml zip
    """.split()
)
MULTI_EXTENSIONS: Tuple[str, ...] = ("tar.gz", "tar.bz2", "tar.xz", "tar.zst")


@dataclass(frozen=True)
class Evidence:
    """One explainable reason a parameter was considered path-like."""

    rule: str
    reason: str
    weight: int
    layer: str  # "name" or "value"

    def as_dict(self) -> Dict[str, object]:
        return {
            "rule": self.rule,
            "layer": self.layer,
            "weight": self.weight,
            "reason": self.reason,
        }


@dataclass
class Analysis:
    """Aggregated evidence for one parameter identity."""

    name: str
    evidence: List[Evidence] = field(default_factory=list)
    decoded_value: str = ""
    decode_passes: int = 0

    @property
    def score(self) -> int:
        return max(0, min(MAX_SCORE, sum(item.weight for item in self.evidence)))

    @property
    def rules(self) -> List[str]:
        return [item.rule for item in self.evidence]

    @property
    def primary_rule(self) -> str:
        return self.rules[0] if self.rules else "none"

    @property
    def reasons(self) -> List[str]:
        return [item.reason for item in self.evidence]

    @property
    def confidence(self) -> str:
        """Heuristic band. Never an exploitability judgement."""
        if self.score >= 70:
            return "high"
        if self.score >= 40:
            return "medium"
        return "low"


# ---------------------------------------------------------------------------
# Tokenisation
# ---------------------------------------------------------------------------
_CAMEL_SPLIT_RE = re.compile(r"(?<=[a-z0-9])(?=[A-Z])")
_NON_ALNUM_RE = re.compile(r"[^A-Za-z0-9]+")
_DIGIT_SPLIT_RE = re.compile(r"(?<=[a-z])(?=[0-9])|(?<=[0-9])(?=[a-z])")


def tokenize_name(name: str) -> List[str]:
    """Split a parameter name into lowercase tokens.

    ``fileName``    -> ``['file', 'name']``
    ``base_path``   -> ``['base', 'path']``
    ``X-File-Path`` -> ``['x', 'file', 'path']``
    """
    if not name:
        return []
    text = sanitize_text(name).strip()
    tokens: List[str] = []
    for chunk in _NON_ALNUM_RE.split(_CAMEL_SPLIT_RE.sub(" ", text)):
        for piece in _DIGIT_SPLIT_RE.split(chunk):
            if piece:
                tokens.append(piece.lower())
    return tokens


def canonical_name(name: str) -> str:
    """Stable, comparable form of a parameter name."""
    return "_".join(tokenize_name(name)) or sanitize_text(name).lower()


def extension_of(text: str) -> str:
    """Return the file extension at the end of ``text`` (``""`` if none)."""
    cleaned = text.strip().strip("\"'").rstrip(".,;:!?)]}")
    last = re.split(r"[/\\]", cleaned)[-1].lower()
    for multi in MULTI_EXTENSIONS:
        if last.endswith("." + multi):
            return multi
    if "." not in last:
        return ""
    candidate = last.rsplit(".", 1)[1]
    return candidate if candidate in FILE_EXTENSIONS else ""


# ---------------------------------------------------------------------------
# Name analysis
# ---------------------------------------------------------------------------
def analyze_name(
    name: str, extra_terms: Iterable[str] = (), weak_names: bool = True
) -> List[Evidence]:
    """Return name-based evidence.

    Rules:
      ``name-custom``    exact user-configured term, +30
      ``name-exact``     exact built-in path term, +35 (+5 multiword)
      ``name-compound``  the whole name is a known compound, +35
      ``name-prefix``    name starts with a path term, +28
      ``name-suffix``    name ends with a path term, +23
      ``name-generic``   generic name (image/target/...), +0 (context only)
      ``name-weak``      multiword name without a term, +5 (never alone)
    """
    tokens = tokenize_name(name)
    if not tokens:
        return []
    joined = "".join(tokens)
    lowered = sanitize_text(name).lower()

    custom = {term.strip().lower().replace("-", "_") for term in extra_terms if term.strip()}
    path_terms = PATH_NAME_TERMS | (custom - GENERIC_NAME_TERMS)

    # Configured terms may be single tokens ("blob") or compounds ("cdn_blob").
    custom_candidates = [token for token in tokens if token in custom]
    custom_candidates += [name for name in (joined, lowered, canonical_name(name)) if name in custom]
    builtin_hit = any(token in PATH_NAME_TERMS for token in tokens)
    if custom_candidates and not builtin_hit:
        term = custom_candidates[0]
        return [
            Evidence(
                "name-custom",
                f"parameter name contains configured term '{term}' (+30)",
                30,
                "name",
            )
        ]

    hits = [token for token in tokens if token in path_terms]
    if hits:
        best = max(hits, key=len)
        bonus = MULTIWORD_BONUS if len(tokens) > 1 else 0
        suffix = f", +{bonus} multiword" if bonus else ""
        return [
            Evidence(
                "name-exact",
                f"parameter name contains path-related term '{best}' "
                f"(+{STRONG_NAME_WEIGHT}{suffix})",
                STRONG_NAME_WEIGHT + bonus,
                "name",
            )
        ]

    if "_" not in joined and joined in path_terms and len(joined) > 4:
        return [
            Evidence(
                "name-compound",
                f"parameter name '{lowered}' is a known path compound (+{STRONG_NAME_WEIGHT})",
                STRONG_NAME_WEIGHT,
                "name",
            )
        ]

    # Prefix/suffix matching keeps only whole-word boundaries so that
    # "urlencoded" is not read as "url" and "landscape" is not read as "page".
    prefix_match = ""
    suffix_match = ""
    for term in sorted(path_terms, key=len, reverse=True):
        if len(term) < 4:
            continue
        if joined.startswith(term) and len(joined) > len(term):
            prefix_match = term
            break
        if joined.endswith(term) and len(joined) > len(term):
            suffix_match = term
            break
    if prefix_match:
        weight = STRONG_NAME_WEIGHT - PREFIX_DISCOUNT
        return [
            Evidence(
                "name-prefix",
                f"parameter name starts with path-related term '{prefix_match}' (+{weight})",
                weight,
                "name",
            )
        ]
    if suffix_match:
        weight = STRONG_NAME_WEIGHT - SUFFIX_DISCOUNT
        return [
            Evidence(
                "name-suffix",
                f"parameter name ends with path-related term '{suffix_match}' (+{weight})",
                weight,
                "name",
            )
        ]

    if any(token in GENERIC_NAME_TERMS for token in tokens):
        return [
            Evidence(
                "name-generic",
                "parameter name is generic (image/target/ref/...): considered only "
                "when its value is path-like (+0)",
                0,
                "name",
            )
        ]

    if len(tokens) > 1 and weak_names:
        return [
            Evidence(
                "name-weak",
                "multiword parameter name without a path term (weak, +5)",
                5,
                "name",
            )
        ]
    return []


# ---------------------------------------------------------------------------
# Value analysis
# ---------------------------------------------------------------------------
def _is_segment_traversal(text: str) -> bool:
    return bool(SEGMENT_TRAVERSAL_RE.search(text))


def analyze_value(
    value: str, max_decode_passes: int = MAX_DECODE_PASSES
) -> List[Evidence]:
    """Return value-based evidence. The value is treated purely as a string.

    Rules:
      ``value-traversal``          ``..`` used as a path segment, +30
      ``value-encoded-traversal``  ``..`` only visible after decoding, +15
      ``value-encoded-slash``      ``%2f``/``%5c`` present, +12
      ``value-double-encoded``     two or more decoding passes needed, +10
      ``value-windows-drive``      ``C:\\`` or ``D:/`` prefix, +15
      ``value-unc``                ``\\\\server\\share`` prefix, +15
      ``value-absolute``           starts with ``/`` (but not ``//``), +12
      ``value-multi-segment``      2+ path separators, +6
      ``value-extension``          known file extension at the end, +8
      ``value-full-url``           an ``scheme://`` URL, -10
      ``value-encoded``            informational only (0)
    """
    raw = sanitize_text(value or "")
    if not raw:
        return []

    lowered_raw = raw.lower()
    forms = decode_forms(raw, max_decode_passes)
    deepest = forms[-1][1]
    max_pass = forms[-1][0]
    evidence: List[Evidence] = []

    if any(marker in lowered_raw for marker, _name in ENCODED_MARKERS):
        evidence.append(
            Evidence(
                "value-encoded",
                "value contains percent-encoded octets (informational, +0)",
                0,
                "value",
            )
        )
    if "%2f" in lowered_raw or "%5c" in lowered_raw:
        evidence.append(
            Evidence(
                "value-encoded-slash",
                "value contains an encoded slash or backslash (%2f / %5c) (+12)",
                12,
                "value",
            )
        )
    if max_pass >= 2:
        evidence.append(
            Evidence(
                "value-double-encoded",
                f"value required {max_pass} decoding passes (nested encoding) (+10)",
                10,
                "value",
            )
        )

    if _is_segment_traversal(raw):
        evidence.append(
            Evidence(
                "value-traversal",
                "value contains a '..' path segment ('../', '..\\' or bare '..') (+30)",
                30,
                "value",
            )
        )
        shape = raw
    elif _is_segment_traversal(deepest):
        evidence.append(
            Evidence(
                "value-encoded-traversal",
                "value contains a '..' segment only after percent-decoding (+15)",
                15,
                "value",
            )
        )
        shape = deepest
    else:
        shape = deepest

    if WINDOWS_DRIVE_RE.match(shape):
        evidence.append(
            Evidence(
                "value-windows-drive",
                "value looks like a Windows drive path ('C:\\...') (+15)",
                15,
                "value",
            )
        )
    elif UNC_PATH_RE.match(shape):
        evidence.append(
            Evidence(
                "value-unc",
                "value looks like a Windows UNC path ('\\\\server\\share') (+15)",
                15,
                "value",
            )
        )
    elif ABSOLUTE_PATH_RE.match(shape):
        evidence.append(
            Evidence(
                "value-absolute",
                "value starts with a path separator (absolute-looking) (+12)",
                12,
                "value",
            )
        )

    if FULL_URL_RE.match(shape):
        evidence.append(
            Evidence(
                "value-full-url",
                "value is a full URL rather than a local path (-10)",
                -10,
                "value",
            )
        )
    else:
        # A trailing separator right after ".." ("../etc/passwd") is part of the
        # traversal evidence, so it is not counted a second time here.
        separators = shape.count("/") + shape.count("\\")
        if _is_segment_traversal(shape):
            separators = max(0, separators - 1)
        if separators >= 2:
            evidence.append(
                Evidence(
                    "value-multi-segment",
                    f"value contains {separators} path separators (+6)",
                    6,
                    "value",
                )
            )
        extension = extension_of(shape)
        if extension:
            evidence.append(
                Evidence(
                    "value-extension",
                    f"value ends with a file-like extension '.{extension}' (+8)",
                    8,
                    "value",
                )
            )
        if separators and any(sep in shape for sep in (";", ",")):
            evidence.append(
                Evidence(
                    "value-path-list",
                    "value looks like a semicolon/comma separated list of paths (+5)",
                    5,
                    "value",
                )
            )

    # Percent-encoding alone is not a path signal; drop the placeholder so the
    # evidence list only contains scoring rules.
    return [item for item in evidence if item.weight != 0]


# ---------------------------------------------------------------------------
# Combine
# ---------------------------------------------------------------------------
def analyze_parameter(
    name: str,
    value: str,
    *,
    max_decode_passes: int = MAX_DECODE_PASSES,
    extra_terms: Iterable[str] = (),
    ignore: Iterable[str] = (),
    min_score: int = 25,
    weak_names: bool = True,
) -> Analysis:
    """Combine name and value evidence for one parameter.

    Returns an :class:`Analysis` whose ``evidence`` is empty when the
    parameter is not a candidate. Generic names only score through their
    value; strong names can score on their own.
    """
    if canonical_name(name) in {canonical_name(item) for item in ignore}:
        return Analysis(name=name)

    name_evidence = analyze_name(name, extra_terms, weak_names=weak_names)
    value_evidence = analyze_value(value, max_decode_passes)

    generic = any(item.rule == "name-generic" for item in name_evidence)
    has_path_value = any(item.weight > 0 for item in value_evidence)

    if generic:
        name_evidence = []  # generic names never contribute on their own
        if not has_path_value:
            return Analysis(name=name)

    evidence: List[Evidence] = list(name_evidence) + list(value_evidence)
    if generic and has_path_value:
        evidence.append(
            Evidence(
                "value-pairs-with-generic-name",
                f"generic parameter name is paired with a path-like value (+{GENERIC_BONUS})",
                GENERIC_BONUS,
                "value",
            )
        )

    analysis = Analysis(name=name, evidence=evidence)
    if analysis.score < max(1, min_score):
        return Analysis(name=name)

    decoded_value = value or ""
    passes = 0
    if value:
        forms = decode_forms(sanitize_text(value), max_decode_passes)
        decoded_value = forms[-1][1]
        passes = forms[-1][0]
    analysis.decoded_value = decoded_value
    analysis.decode_passes = passes
    return analysis
