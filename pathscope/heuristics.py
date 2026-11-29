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
clamped to ``0..100``. Default weights live in :mod:`pathscope.rules` so they
can be listed (``--list-rules``), overridden (``--rules``) and disabled
(``--disable-rule``). ``--explain`` prints the effective trace for one name.

Names are matched after folding diacritics and compatibility characters, and
optionally against multilingual term packs plus leet spellings (``f1le``).
Values are additionally checked for shapes that *do not* look like paths
(UUIDs, hashes, JWTs, base64, e-mail, IPs, booleans/numbers) and demoted with
an explicit, visible negative rule.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Dict, FrozenSet, Iterable, List, Tuple

from . import naming, valueshape
from .rules import (
    DEFAULT_BOOK,
    GENERIC_BONUS,
    MULTIWORD_BONUS,
    PREFIX_DISCOUNT,
    RULE_INDEX,
    STRONG_NAME_WEIGHT,
    SUFFIX_DISCOUNT,
    RuleBook,
)
from .textutil import MAX_DECODE_PASSES, decode_forms, sanitize_text

NAME_CAP = 45
VALUE_CAP = 55
MAX_SCORE = 100

#: Section headings used by ``--list-rules``/``--explain``.
SECTION_NAME = "name"
SECTION_VALUE = "value"
SECTION_DEMOTION = "demotion"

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


def tokenize_name(name: str, fold: bool = True) -> List[str]:
    """Split a parameter name into lowercase ASCII tokens.

    ``fileName``    -> ``['file', 'name']``
    ``base_path``   -> ``['base', 'path']``
    ``X-File-Path`` -> ``['x', 'file', 'path']``
    ``fıle``        -> ``['file']`` (diacritics are folded first)
    """
    if not name:
        return []
    cleaned = sanitize_text(name).strip()
    text = naming.fold_name(cleaned) if fold else cleaned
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
def _weight(book: RuleBook, rule: str) -> int:
    """Effective weight for ``rule`` in ``book`` (0 when disabled)."""
    return book.weight(rule)


def _books(book: RuleBook, rule: str, reason: str, layer: str) -> List[Evidence]:
    """Build Evidence only when the rule is enabled and has a non-zero weight."""
    weight = _weight(book, rule)
    if book.is_disabled(rule) or weight == 0:
        return []
    if reason.endswith(")"):
        # Replace the default "(+N)" tail with the effective weight so that an
        # overridden rule is described accurately in every report.
        reason = reason[: reason.rfind(" (")] + f" ({weight:+d})"
    return [Evidence(rule, reason, weight, layer)]


def _weak_name_evidence(book: RuleBook) -> List[Evidence]:
    return _books(
        book,
        "name-weak",
        "multiword parameter name without a path term (weak, +5)",
        "name",
    )


def _generic_name_evidence() -> List[Evidence]:
    """Zero-weight context marker; kept even at weight 0 so pairing works."""
    weight = DEFAULT_BOOK.weight("name-generic")
    return [
        Evidence(
            "name-generic",
            "parameter name is generic (image/target/ref/...): considered only "
            "when its value is path-like (+0)",
            weight,
            "name",
        )
    ]


def analyze_name(
    name: str,
    extra_terms: Iterable[str] = (),
    weak_names: bool = True,
    *,
    book: RuleBook = DEFAULT_BOOK,
    languages: Tuple[str, ...] = (),
    fold: bool = True,
) -> List[Evidence]:
    """Return name-based evidence.

    Rules (weights from ``book``):
      ``name-custom``    exact user-configured term
      ``name-exact``     exact built-in path term (+multiword bonus)
      ``name-compound``  the whole name is a known compound
      ``name-prefix``    name starts with a path term
      ``name-suffix``    name ends with a path term
      ``name-folded``    term appears only after diacritic/compatibility folding
      ``name-leet``      term appears only after leet expansion (``f1le``)
      ``name-i18n``      term from a non-English term pack
      ``name-i18n-fold`` as above, only after folding
      ``name-generic``   generic name (image/target/...), 0 (context only)
      ``name-weak``      multiword name without a path term (never alone)
    """
    if not name:
        return []
    tokens = tokenize_name(name, fold=fold)
    if not tokens:
        return []
    joined = "".join(tokens)

    custom = {term.strip().lower().replace("-", "_") for term in extra_terms if term.strip()}
    path_terms = PATH_NAME_TERMS | (custom - GENERIC_NAME_TERMS)

    # Configured terms may be single tokens ("blob") or compounds ("cdn_blob").
    canonical_names = {joined, sanitize_text(name).lower(), canonical_name(name)}
    custom_candidates = [token for token in tokens if token in custom]
    custom_candidates += [candidate for candidate in canonical_names if candidate in custom]
    builtin_hit = any(token in PATH_NAME_TERMS for token in tokens)
    if custom_candidates and not builtin_hit:
        term = custom_candidates[0]
        return _books(
            book,
            "name-custom",
            f"parameter name contains configured term '{term}' (+30)",
            "name",
        )

    hits = [token for token in tokens if token in path_terms]
    if hits:
        best = max(hits, key=len)
        bonus = MULTIWORD_BONUS if len(tokens) > 1 else 0
        suffix = f", +{bonus} multiword" if bonus else ""
        weight = _weight(book, "name-exact") + bonus
        if book.is_disabled("name-exact"):
            return []
        return [
            Evidence(
                "name-exact",
                f"parameter name contains path-related term '{best}' ({weight:+d}{suffix})",
                weight,
                "name",
            )
        ]

    # A term can also hide in a folded or de-leeted spelling.
    if fold:
        folded_joined = "".join(tokenize_name(naming.fold_name(name)))
        if folded_joined != joined:
            folded_hits = [
                term for term in path_terms if len(term) >= 4 and term in folded_joined
            ]
            if folded_hits:
                evidence = _books(
                    book,
                    "name-folded",
                    "parameter name matches a path term only after diacritic/"
                    f"compatibility folding ('{max(folded_hits, key=len)}') (+20)",
                    "name",
                )
                if evidence:
                    return evidence

        leet_hits: List[str] = []
        leet_candidates = _NON_ALNUM_RE.split(
            naming.fold_name(sanitize_text(name)).lower()
        )
        for token in [item for item in leet_candidates if len(item) >= 3]:
            for variant in naming.leet_variants(token):
                found = [term for term in path_terms if len(term) >= 4 and term in variant]
                if found:
                    leet_hits.append(max(found, key=len))
                    break
            if leet_hits:
                break
        if leet_hits:
            evidence = _books(
                book,
                "name-leet",
                f"parameter name matches path term '{leet_hits[0]}' only after leet "
                "expansion (+12)",
                "name",
            )
            if evidence:
                return evidence

    # Non-English term packs (German, Spanish, ...). A token that already
    # exists in an English table (generic words like "image"/"document") is
    # never re-labelled as foreign.
    language_hits: List[Tuple[str, str, bool]] = []
    if languages:
        packs = naming.language_terms(languages)
        english_tokens = PATH_NAME_TERMS | GENERIC_NAME_TERMS
        # ``sanitize_text`` already applies NFKC, which removes the accents
        # that NFKD folding would normally strip. So a folded-only match is one
        # that still needed folding *after* sanitisation (e.g. dotless "ı").
        # Join with the same rule tokenisation uses (ASCII punctuation only),
        # so accented letters survive into ``plain_joined`` and a match there
        # really means "no folding was needed".
        sanitized = sanitize_text(name)
        folded_joined = "".join(tokenize_name(naming.fold_name(sanitized)))
        plain_joined = "".join(tokenize_name(sanitized, fold=False))
        for tag, terms in packs.items():
            for term in terms:
                if len(term) < 4 or term in english_tokens:
                    continue
                # Order matters: a spelling that needed folding is a weaker
                # signal even though the folded tokens would also match.
                if term in folded_joined and term not in plain_joined:
                    language_hits.append((tag, term, True))
                elif term in tokens or term in plain_joined:
                    language_hits.append((tag, term, False))
    if language_hits:
        tag, term, folded = max(language_hits, key=lambda item: (len(item[1]), item[1]))
        label = naming.LANGUAGE_LABELS.get(tag, tag)
        if folded:
            evidence = _books(
                book,
                "name-i18n-fold",
                f"parameter name matches {label} path term '{term}' only after "
                "folding (+21)",
                "name",
            )
        else:
            evidence = _books(
                book,
                "name-i18n",
                f"parameter name contains {label} path-related term '{term}' (+25)",
                "name",
            )
        if evidence:
            return evidence

    if "_" not in joined and joined in path_terms and len(joined) > 4:
        return _books(
            book,
            "name-compound",
            f"parameter name '{joined}' is a known path compound (+35)",
            "name",
        )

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
        weight = _weight(book, "name-prefix")
        if not book.is_disabled("name-prefix") and weight:
            return [
                Evidence(
                    "name-prefix",
                    f"parameter name starts with path-related term '{prefix_match}' "
                    f"({weight:+d})",
                    weight,
                    "name",
                )
            ]
    if suffix_match:
        weight = _weight(book, "name-suffix")
        if not book.is_disabled("name-suffix") and weight:
            return [
                Evidence(
                    "name-suffix",
                    f"parameter name ends with path-related term '{suffix_match}' "
                    f"({weight:+d})",
                    weight,
                    "name",
                )
            ]

    if any(token in GENERIC_NAME_TERMS for token in tokens):
        if book.is_disabled("name-generic"):
            return []
        return _generic_name_evidence()

    if len(tokens) > 1 and weak_names:
        return _weak_name_evidence(book)
    return []


# ---------------------------------------------------------------------------
# Value analysis
# ---------------------------------------------------------------------------
def _is_segment_traversal(text: str) -> bool:
    return bool(SEGMENT_TRAVERSAL_RE.search(text))


def _value_evidence(
    book: RuleBook, rule: str, reason: str, default_weight: int
) -> List[Evidence]:
    """Value-layer evidence with the effective weight (and disabled check)."""
    if book.is_disabled(rule):
        return []
    weight = book.weight(rule)
    if weight == 0:
        return []
    if reason.endswith(")"):
        reason = reason[: reason.rfind(" (")] + f" ({weight:+d})"
    return [Evidence(rule, reason, weight, "value")]


def analyze_value(
    value: str,
    max_decode_passes: int = MAX_DECODE_PASSES,
    *,
    book: RuleBook = DEFAULT_BOOK,
    demote: bool = True,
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
      ``value-path-list``          semicolon/comma separated paths, +5
      ``value-full-url``           an ``scheme://`` URL, -10
      ``value-demote-*``           UUID/hash/JWT/base64/e-mail/IP/scalar, negative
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
        evidence.extend(
            _value_evidence(
                book,
                "value-encoded-slash",
                "value contains an encoded slash or backslash (%2f / %5c) (+12)",
                12,
            )
        )
    if max_pass >= 2:
        evidence.extend(
            _value_evidence(
                book,
                "value-double-encoded",
                f"value required {max_pass} decoding passes (nested encoding) (+10)",
                10,
            )
        )

    if _is_segment_traversal(raw):
        evidence.extend(
            _value_evidence(
                book,
                "value-traversal",
                "value contains a '..' path segment ('../', '..\\' or bare '..') (+30)",
                30,
            )
        )
        shape = raw
    elif _is_segment_traversal(deepest):
        evidence.extend(
            _value_evidence(
                book,
                "value-encoded-traversal",
                "value contains a '..' segment only after percent-decoding (+15)",
                15,
            )
        )
        shape = deepest
    else:
        shape = deepest

    if WINDOWS_DRIVE_RE.match(shape):
        evidence.extend(
            _value_evidence(
                book,
                "value-windows-drive",
                "value looks like a Windows drive path ('C:\\...') (+15)",
                15,
            )
        )
    elif UNC_PATH_RE.match(shape):
        evidence.extend(
            _value_evidence(
                book,
                "value-unc",
                "value looks like a Windows UNC path ('\\\\server\\share') (+15)",
                15,
            )
        )
    elif ABSOLUTE_PATH_RE.match(shape):
        evidence.extend(
            _value_evidence(
                book,
                "value-absolute",
                "value starts with a path separator (absolute-looking) (+12)",
                12,
            )
        )

    if FULL_URL_RE.match(shape):
        evidence.extend(
            _value_evidence(
                book,
                "value-full-url",
                "value is a full URL rather than a local path (-10)",
                -10,
            )
        )
    else:
        # A trailing separator right after ".." ("../etc/passwd") is part of the
        # traversal evidence, so it is not counted a second time here.
        separators = shape.count("/") + shape.count("\\")
        if _is_segment_traversal(shape):
            separators = max(0, separators - 1)
        if separators >= 2:
            evidence.extend(
                _value_evidence(
                    book,
                    "value-multi-segment",
                    f"value contains {separators} path separators (+6)",
                    6,
                )
            )
        extension = extension_of(shape)
        if extension:
            evidence.extend(
                _value_evidence(
                    book,
                    "value-extension",
                    f"value ends with a file-like extension '.{extension}' (+8)",
                    8,
                )
            )
        if separators and any(sep in shape for sep in (";", ",")):
            evidence.extend(
                _value_evidence(
                    book,
                    "value-path-list",
                    "value looks like a semicolon/comma separated list of paths (+5)",
                    5,
                )
            )

    if demote:
        evidence.extend(demotion_evidence(raw, book))

    # Percent-encoding alone is not a path signal; drop the placeholder so the
    # evidence list only contains scoring rules.
    return [item for item in evidence if item.weight != 0]


def demotion_evidence(value: str, book: RuleBook = DEFAULT_BOOK) -> List[Evidence]:
    """Negative evidence for value shapes that do not look like paths."""
    evidence: List[Evidence] = []
    for rule, reason in valueshape.demotions(sanitize_text(value)):
        if book.is_disabled(rule):
            continue
        weight = book.weight(rule)
        if weight == 0:
            continue
        if weight > 0:  # a positive override would invert the rule's meaning
            weight = -weight
        reason = reason[: reason.rfind(" (")] + f" ({weight:+d})" if reason.endswith(")") else reason
        evidence.append(Evidence(rule, reason, weight, "value"))
    return evidence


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
    book: RuleBook = DEFAULT_BOOK,
    languages: Tuple[str, ...] = (),
    fold: bool = True,
    demote: bool = True,
) -> Analysis:
    """Combine name and value evidence for one parameter.

    Returns an :class:`Analysis` whose ``evidence`` is empty when the
    parameter is not a candidate. Generic names only score through their
    value; strong names can score on their own.
    """
    if canonical_name(name) in {canonical_name(item) for item in ignore}:
        return Analysis(name=name)

    name_evidence = analyze_name(
        name,
        extra_terms,
        weak_names=weak_names,
        book=book,
        languages=languages,
        fold=fold,
    )
    value_evidence = analyze_value(value, max_decode_passes, book=book, demote=demote)

    generic = any(item.rule == "name-generic" for item in name_evidence)
    has_path_value = any(item.weight > 0 for item in value_evidence)

    if generic:
        name_evidence = []  # generic names never contribute on their own
        if not has_path_value:
            return Analysis(name=name)

    evidence: List[Evidence] = list(name_evidence) + list(value_evidence)
    if generic and has_path_value and not book.is_disabled("value-pairs-with-generic-name"):
        pairing_weight = book.weight("value-pairs-with-generic-name")
        if pairing_weight:
            evidence.append(
                Evidence(
                    "value-pairs-with-generic-name",
                    "generic parameter name is paired with a path-like value "
                    f"({pairing_weight:+d})",
                    pairing_weight,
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
