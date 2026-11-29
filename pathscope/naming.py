"""Name folding and multilingual path terminology.

Two independent additions to the name layer:

**Folding** (:func:`fold_name`, :func:`leet_variants`)
    ``fıle`` (dotless i), ``ｆｉｌｅ`` (fullwidth), ``f1le`` and ``f_i_l_e`` all
    denote ``file``. Folding is applied *before* tokenisation so the existing
    term tables keep working unchanged. Folded matches are reported with their
    own weaker rules, so a leet spelling never looks as strong as a plain one.

**Term packs** (:data:`LANGUAGE_PACKS`)
    Path-related vocabulary for German, Spanish, French, Portuguese, Italian
    and Dutch. ``--name-lang de,es`` enables a list, ``auto`` uses all packs,
    ``off`` (default) uses English only.

Everything here is a literal lookup table. No regular expressions are built
from user input, and nothing is network-aware.
"""

from __future__ import annotations

import unicodedata
from typing import Dict, FrozenSet, List, Sequence, Tuple

#: Languages with a built-in term pack, in display order.
LANGUAGE_NAMES: Tuple[str, ...] = ("de", "es", "fr", "pt", "it", "nl")

LANGUAGE_LABELS: Dict[str, str] = {
    "de": "German",
    "es": "Spanish",
    "fr": "French",
    "pt": "Portuguese",
    "it": "Italian",
    "nl": "Dutch",
}

#: ``--name-lang`` selectors.
NAME_LANG_OFF = "off"
NAME_LANG_AUTO = "auto"
NAME_LANG_ALL = "all"

#: Path-related terms per language. Deliberately small, high-signal lists:
#: words that commonly name a file/path consumer in that language.
LANGUAGE_PACKS: Dict[str, FrozenSet[str]] = {
    "de": frozenset(
        """
        datei dateipfad pfad ordner verzeichnis herunterladen hochladen
        anhang bild dokument speichern laden oeffnen oeffne quelle ziel
        vorlage seite verwenden
        """.split()
    ),
    "es": frozenset(
        """
        archivo ruta carpeta directorio descargar subir adjunto documento
        imagen guardar cargar abrir origen destino plantilla pagina recurso
        indice
        """.split()
    ),
    "fr": frozenset(
        """
        fichier chemin dossier repertoire telecharger televerser piece jointe
        document image enregistrer charger ouvrir source cible modele page
        ressource
        """.split()
    ),
    "pt": frozenset(
        """
        arquivo caminho pasta diretorio baixar carregar enviar anexo documento
        imagem salvar abrir origem destino modelo pagina recurso
        """.split()
    ),
    "it": frozenset(
        """
        percorso cartella scaricare caricare allegato documento immagine
        salvare aprire origine destinazione modello pagina risorsa
        """.split()
    ),
    "nl": frozenset(
        """
        bestand pad map downloaden uploaden bijlage afbeelding opslaan laden
        openen bron doel sjabloon pagina bronbestand
        """.split()
    ),
}

#: Aliases accepted on the command line for each pack.
LANGUAGE_ALIASES: Dict[str, str] = {
    "german": "de",
    "deutsch": "de",
    "spanish": "es",
    "espanol": "es",
    "español": "es",
    "french": "fr",
    "francais": "fr",
    "français": "fr",
    "portuguese": "pt",
    "portugues": "pt",
    "português": "pt",
    "italian": "it",
    "italiano": "it",
    "dutch": "nl",
    "nederlands": "nl",
    "english": "en",
    "en": "en",
}

#: Leet substitutions used for the *weak* folded rule. Each mapping is applied
#: one at a time to the whole token; only tokens of 3+ characters are folded so
#: that short identifiers (``id1``) are not mangled into false positives.
LEET_MAP: Dict[str, Tuple[str, ...]] = {
    "1": ("l", "i"),
    "0": ("o",),
    "3": ("e",),
    "4": ("a",),
    "5": ("s",),
    "7": ("t",),
    "@": ("a",),
    "$": ("s",),
}

#: Bound so a pathological token cannot explode into thousands of variants.
MAX_LEET_VARIANTS = 48

#: Characters that are folded to an ASCII equivalent before tokenisation.
_DIACRITIC_FOLD = {
    "ı": "i",
    "ß": "ss",
    "ø": "o",
    "đ": "d",
    "ð": "d",
    "ł": "l",
    "æ": "ae",
    "œ": "oe",
    "þ": "th",
    "ħ": "h",
    "ŧ": "t",
    "ĸ": "k",
}

#: Characters that are treated as separators when they appear in a name.
_SEPARATOR_FOLD = {
    "\u2010": "-",  # hyphen
    "\u2011": "-",
    "\u2012": "-",
    "\u2013": "-",
    "\u2014": "-",
    "\u2212": "-",
    "\uff0d": "-",
    "\u2044": "/",
}

#: Zero-width and bidi control characters that are stripped outright.
_INVISIBLE = frozenset(
    "\u200b\u200c\u200d\u2060\ufeff\u00ad"
    "\u202a\u202b\u202c\u202d\u202e\u2066\u2067\u2068\u2069"
)


def fold_name(name: str) -> str:
    """Return an ASCII-folded copy of ``name`` suitable for tokenisation.

    Handles compatibility forms (fullwidth letters), accent stripping,
    Turkish dotless i, common ligatures, exotic separators and invisible
    characters. The result is a plain string; it is never executed or opened.
    """
    if not name:
        return ""
    # NFKC folds fullwidth/halfwidth forms and compatibility characters.
    text = unicodedata.normalize("NFKC", name)
    out: List[str] = []
    for char in text:
        if char in _INVISIBLE:
            continue
        if char in _SEPARATOR_FOLD:
            out.append(_SEPARATOR_FOLD[char])
            continue
        lowered = char.lower()
        if lowered in _DIACRITIC_FOLD:
            out.append(_DIACRITIC_FOLD[lowered])
            continue
        decomposed = unicodedata.normalize("NFKD", char)
        out.append("".join(ch for ch in decomposed if not unicodedata.combining(ch)))
    # Remove stray combining marks left by decomposition of unusual sequences.
    result = unicodedata.normalize("NFKD", "".join(out))
    return "".join(ch for ch in result if not unicodedata.combining(ch))


def leet_variants(token: str) -> List[str]:
    """Return de-leeted spellings of ``token`` (``f1le`` -> ``file``).

    Deterministic and bounded: each digit is expanded once, in order, and the
    result is truncated to :data:`MAX_LEET_VARIANTS`.
    """
    if len(token) < 3:
        return []
    variants: List[str] = []
    frontier = [token]
    for index, char in enumerate(token):
        replacements = LEET_MAP.get(char)
        if not replacements:
            continue
        next_frontier: List[str] = []
        for base in frontier:
            for replacement in replacements:
                candidate = base[:index] + replacement + base[index + 1 :]
                next_frontier.append(candidate)
                if len(next_frontier) >= MAX_LEET_VARIANTS:
                    break
            if len(next_frontier) >= MAX_LEET_VARIANTS:
                break
        frontier = next_frontier
    for candidate in frontier:
        if candidate != token and candidate not in variants:
            variants.append(candidate)
    return variants


def language_terms(languages: Sequence[str]) -> Dict[str, FrozenSet[str]]:
    """Return ``{tag: terms}`` for the requested language tags.

    Unknown tags are ignored; ``auto``/``all`` expand to every pack.
    """
    wanted: List[str] = []
    for entry in languages:
        for piece in str(entry).replace(";", ",").split(","):
            key = piece.strip().lower()
            if not key:
                continue
            key = LANGUAGE_ALIASES.get(key, key)
            if key in (NAME_LANG_AUTO, NAME_LANG_ALL):
                wanted.extend(LANGUAGE_NAMES)
            elif key in LANGUAGE_PACKS:
                wanted.append(key)
    ordered = [tag for tag in LANGUAGE_NAMES if tag in set(wanted)]
    return {tag: LANGUAGE_PACKS[tag] for tag in ordered}


def parse_languages(value: str) -> Tuple[str, ...]:
    """Parse a ``--name-lang`` value into normalized tags.

    ``"off"`` and empty strings return ``()``; ``auto``/``all`` return every
    pack. Unknown tags raise :class:`ValueError` so a typo is visible.
    """
    if not value or not value.strip():
        return ()
    tokens = [
        token.strip().lower()
        for token in str(value).replace(";", ",").split(",")
        if token.strip()
    ]
    result: List[str] = []
    for token in tokens:
        canonical = LANGUAGE_ALIASES.get(token, token)
        if canonical in (NAME_LANG_OFF, "none", "english-only"):
            continue
        if canonical in (NAME_LANG_AUTO, NAME_LANG_ALL):
            for tag in LANGUAGE_NAMES:
                if tag not in result:
                    result.append(tag)
            continue
        if canonical not in LANGUAGE_PACKS:
            raise ValueError(
                f"unknown language '{token}' (choose from "
                f"{', '.join(LANGUAGE_NAMES)} or auto/off)"
            )
        if canonical not in result:
            result.append(canonical)
    return tuple(result)


def describe_languages() -> Tuple[str, ...]:
    """Lines describing the term packs, used in ``--help`` and the README."""
    lines: List[str] = []
    for tag in LANGUAGE_NAMES:
        sample = ", ".join(sorted(LANGUAGE_PACKS[tag])[:6])
        lines.append(f"  {tag:<3} {LANGUAGE_LABELS[tag]:<11} {sample} ...")
    lines.append(f"  {NAME_LANG_AUTO:<11} every pack above")
    return tuple(lines)


__all__ = [
    "LANGUAGE_NAMES",
    "LANGUAGE_LABELS",
    "LANGUAGE_PACKS",
    "LANGUAGE_ALIASES",
    "LEET_MAP",
    "NAME_LANG_AUTO",
    "NAME_LANG_ALL",
    "NAME_LANG_OFF",
    "MAX_LEET_VARIANTS",
    "describe_languages",
    "fold_name",
    "language_terms",
    "leet_variants",
    "parse_languages",
]
