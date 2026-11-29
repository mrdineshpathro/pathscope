"""String helpers shared by PathScope.

Everything in this module is pure string processing. Nothing here touches the
filesystem, the network, or the process environment beyond explicit arguments.
"""

from __future__ import annotations

import unicodedata
from typing import Iterable, List, Tuple
from urllib.parse import unquote, unquote_plus

#: Maximum number of percent-decoding passes applied to one value. Early exit
#: keeps decoding cheap when the value contains nothing encoded.
MAX_DECODE_PASSES = 3

#: A value is decoded only when it contains a percent escape. This keeps large
#: bodies and ordinary words out of the decoder entirely.
_PERCENT = "%"


def sanitize_text(value: str) -> str:
    """Normalise to NFC and remove Unicode control characters.

    This is applied to every string that reaches a renderer, so a crafted
    parameter value cannot inject ANSI escapes or other terminal control codes
    into the output.
    """
    normalized = unicodedata.normalize("NFC", value)
    return "".join(ch for ch in normalized if unicodedata.category(ch)[0] != "C")


def truncate(text: str, limit: int = 160) -> str:
    """Shorten ``text`` to ``limit`` characters with a trailing ellipsis."""
    if len(text) <= limit:
        return text
    if limit <= 1:
        return "\u2026"[:limit]
    return text[: limit - 1] + "\u2026"


def decode_value(value: str, max_passes: int = MAX_DECODE_PASSES, plus: bool = False) -> Tuple[str, int]:
    """Percent-decode ``value`` in memory, at most ``max_passes`` times.

    Returns ``(decoded_text, passes_applied)``. Decoding never raises: malformed
    escapes are left as-is and invalid UTF-8 is replaced, because the goal is to
    *read* a value, never to interpret or use it.
    """
    decoder = unquote_plus if plus else unquote
    current = value
    passes = 0
    while passes < max_passes and _PERCENT in current:
        try:
            decoded = decoder(current, errors="replace")
        except (UnicodeError, ValueError):  # pragma: no cover - defensive only
            break
        if decoded == current:
            break
        current = decoded
        passes += 1
    return current, passes


def decode_forms(value: str, max_passes: int = MAX_DECODE_PASSES) -> List[Tuple[int, str]]:
    """Return every decoding stage of ``value`` as ``(passes, text)``.

    Stage 0 is the untouched value. Later stages are produced by
    repeated percent-decoding, and duplicate stages are collapsed so a value
    is never scored twice for the same evidence.
    """
    forms: List[Tuple[int, str]] = [(0, value)]
    current = value
    for stage in range(1, max_passes + 1):
        if _PERCENT not in current:
            break
        try:
            decoded = unquote(current, errors="replace")
        except (UnicodeError, ValueError):  # pragma: no cover - defensive only
            break
        if decoded == current:
            break
        current = decoded
        forms.append((stage, decoded))
    return forms


def dedupe(items: Iterable[str]) -> List[str]:
    """Order-preserving de-duplication."""
    seen = set()
    result: List[str] = []
    for item in items:
        if item in seen:
            continue
        seen.add(item)
        result.append(item)
    return result


def display_location(host: str, resource: str) -> str:
    """``host`` + ``resource`` without doubling the host.

    A finding's ``resource`` is usually a full URL (``https://a.test/view``) and
    occasionally a bare path. Concatenating ``host`` onto it produces
    ``a.testhttps://a.test/view`` -- a defect that has now been introduced in
    three separate modules, so it lives here instead of being re-typed.
    """
    from urllib.parse import urlsplit

    resource = resource or "/"
    parts = urlsplit(resource)
    if parts.scheme or parts.netloc:
        return f"{host}{parts.path or '/'}" if parts.path else host
    return f"{host}{resource.split('?', 1)[0]}"


def encode_display(text: str) -> str:
    """Flatten ``text`` onto one display line.

    Control characters are replaced with a single space (not deleted) so that
    ``"a\nb"`` does not silently become ``"ab"`` in reports.
    """
    flattened = "".join(
        " " if (ch.isspace() or unicodedata.category(ch)[0] == "C") else ch
        for ch in text
    )
    return " ".join(flattened.split())
