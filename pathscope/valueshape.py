"""Value-shape demotions.

A parameter called ``file`` whose value is a UUID, a hash, a JWT, a base64
blob, an e-mail address, an IP address, or a plain bool/number/short enum is
usually not a filesystem path. These shapes produce *negative* evidence so the
candidate ranks lower without ever being hidden silently: the demotion rule
name and the reason appear in ``--explain``, in every report format, and can be
tuned with ``--rules`` or removed with ``--disable-rule``.

Everything here inspects the value as an inert string. Nothing is decoded into
a file, fetched, or resolved.
"""

from __future__ import annotations

import re
from typing import List, Optional, Tuple

#: Rule ids (kept in sync with :data:`pathscope.rules.DEFAULT_RULES`).
RULE_UUID = "value-demote-uuid"
RULE_HASH = "value-demote-hash"
RULE_JWT = "value-demote-jwt"
RULE_BASE64 = "value-demote-base64"
RULE_EMAIL = "value-demote-email"
RULE_IP = "value-demote-ip"
RULE_SCALAR = "value-demote-scalar"

#: A canonical UUID, either hyphenated or as 32 bare hex characters.
UUID_RE = re.compile(
    r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$",
    re.IGNORECASE,
)
UUID_BARE_RE = re.compile(r"^[0-9a-f]{32}$", re.IGNORECASE)
#: MD5 / SHA-1 / SHA-256 / SHA-512 hex digests, or any 32+ hex run.
HASH_RE = re.compile(r"^[0-9a-f]{32,128}$", re.IGNORECASE)
HASH_PREFIXED_RE = re.compile(r"^(md5|sha1|sha256|sha512)[:=][0-9a-f]{32,128}$", re.IGNORECASE)
#: Three base64url segments separated by dots.
JWT_RE = re.compile(
    r"^eyJ[A-Za-z0-9_-]{4,}\.[A-Za-z0-9_-]{4,}\.[A-Za-z0-9_-]{8,}$"
)
#: Long base64-looking blob (no separators, mixed case, optional padding).
BASE64_RE = re.compile(r"^[A-Za-z0-9+/_-]{40,}={0,2}$")
EMAIL_RE = re.compile(r"^[^@\s/\\]{1,64}@[A-Za-z0-9.-]{3,253}$")
#: IPv4 literal (no validation of octet ranges beyond three digits).
IPV4_RE = re.compile(r"^\d{1,3}(?:\.\d{1,3}){3}$")
#: Bracket-less IPv6 literal, only when it contains at least two colons.
IPV6_RE = re.compile(r"^[0-9a-f:]{4,45}$", re.IGNORECASE)
NUMBER_RE = re.compile(r"^-?\d{1,20}(?:\.\d{1,10})?$")
#: Drive-letter or UNC paths (the letter/path shape only, never the value).
WIN_PATH_RE = re.compile(r"^(?:[A-Za-z]:[\\/]|\\\\[^\\/])")
HEX_RE = re.compile(r"^0x[0-9a-f]{1,16}$", re.IGNORECASE)

#: Short, common enum-like tokens that never name a file on their own.
ENUM_TOKENS = frozenset(
    """
    true false null none nil yes no on off enable enabled disable disabled
    active inactive all any default auto public private inherit readonly
    read write admin user guest ascending descending asc desc ascendent
    """.split()
)
#: Longer enum-like tokens that are still not paths.
ENUM_LONG_TOKENS = frozenset(
    """
    undefined unset unknown pending deleted archived completed failed success
    approved rejected visible hidden internal external ephemeral
    """.split()
)

MAX_REASON_VALUE = 40


def _short(value: str) -> str:
    """Short, sanitized excerpt used inside a reason string."""
    text = value.strip()
    if len(text) <= MAX_REASON_VALUE:
        return text
    return text[: MAX_REASON_VALUE - 1] + "…"


def _looks_like_base64(value: str) -> bool:
    """Heuristic: long, mixed-class, no separators, plausible padding."""
    if not BASE64_RE.match(value):
        return False
    has_upper = any(c.isupper() for c in value)
    has_lower = any(c.islower() for c in value)
    has_digit = any(c.isdigit() for c in value)
    # Require two of the three classes so long lowercase words are not demoted.
    return sum((has_upper, has_lower, has_digit)) >= 2


def _looks_like_ipv6(value: str) -> bool:
    if value.count(":") < 2:
        return False
    if not IPV6_RE.match(value):
        return False
    # ``::`` compresses groups; otherwise require the full eight-group form.
    # This rejects clock times such as ``12:30:45``.
    if "::" in value:
        return True
    return len(value.split(":")) == 8


def classify(value: str) -> Optional[Tuple[str, str]]:
    """Return ``(rule, reason)`` for the strongest matching shape, or ``None``.

    Order matters: JWT before base64, UUID before hash, e-mail before scalar.
    """
    text = (value or "").strip().strip("\"'")
    if not text:
        return None
    if JWT_RE.match(text):
        return RULE_JWT, "value looks like a JWT (three base64url segments) (-20)"
    if UUID_RE.match(text):
        return (
            RULE_UUID,
            f"value looks like a UUID ('{_short(text)}') rather than a path (-20)",
        )
    if HASH_PREFIXED_RE.match(text) or HASH_RE.match(text):
        kind = "SHA-256" if len(text) == 64 else "a hex digest"
        return (
            RULE_HASH,
            f"value looks like {kind} ('{_short(text)}') rather than a path (-18)",
        )
    if UUID_BARE_RE.match(text):
        return (
            RULE_UUID,
            f"value looks like a bare UUID ('{_short(text)}') rather than a path (-20)",
        )
    if EMAIL_RE.match(text):
        return (
            RULE_EMAIL,
            f"value looks like an e-mail address ('{_short(text)}') (-8)",
        )
    if IPV4_RE.match(text) or _looks_like_ipv6(text):
        return RULE_IP, f"value looks like an IP address ('{_short(text)}') (-10)"
    if text.lower() in ENUM_TOKENS:
        return (
            RULE_SCALAR,
            f"value is an enum-like token ('{_short(text)}') rather than a path (-10)",
        )
    if text.lower() in ENUM_LONG_TOKENS or text.lower() in ("true", "false", "null"):
        return (
            RULE_SCALAR,
            f"value is a boolean/state token ('{_short(text)}') (-10)",
        )
    if NUMBER_RE.match(text):
        return (
            RULE_SCALAR,
            f"value is a plain number ('{_short(text)}') rather than a path (-10)",
        )
    if HEX_RE.match(text):
        return (
            RULE_SCALAR,
            f"value is a numeric literal ('{_short(text)}') (-10)",
        )
    if _looks_like_base64(text):
        return (
            RULE_BASE64,
            f"value looks like a base64 blob ({len(text)} chars) rather than a path (-12)",
        )
    return None


def demotions(value: str) -> List[Tuple[str, str]]:
    """All demotions that apply, as ``[(rule, reason)]`` (usually zero or one)."""
    match = classify(value)
    return [match] if match else []


def describe_shapes() -> Tuple[str, ...]:
    """``--help`` summary of the demotion shapes."""
    return tuple(
        f"  {rule:<24} {reason}"
        for rule, reason in (
            (RULE_UUID, "UUID values"),
            (RULE_HASH, "hex digests / prefixed hashes"),
            (RULE_JWT, "JWTs"),
            (RULE_BASE64, "base64 blobs"),
            (RULE_EMAIL, "e-mail addresses"),
            (RULE_IP, "IPv4/IPv6 literals"),
            (RULE_SCALAR, "booleans, numbers, short enums"),
        )
    )


__all__ = [
    "RULE_UUID",
    "RULE_HASH",
    "RULE_JWT",
    "RULE_BASE64",
    "RULE_EMAIL",
    "RULE_IP",
    "RULE_SCALAR",
    "classify",
    "demotions",
    "describe_shapes",
]


#: Path-ish shapes are not demotions, but a capture diff wants to name them.
_PATH_SHAPE_ORDER = (
    ("traversal", lambda text: ".." in text.replace("\\", "/").split("/")),
    ("absolute-path", lambda text: text.startswith("/")),
    ("windows-path", lambda text: bool(WIN_PATH_RE.match(text))),
    ("path-like", lambda text: "\\" in text or ("/" in text and len(text) > 3)),
)


def shape_label(value: str) -> str:
    """A short, **value-free** label describing a value's shape.

    Used where a report must say "the shape changed" without echoing the value:
    capture diffs, value statistics and calibration summaries.

    Returns one of ``empty``, ``jwt``, ``uuid``, ``hash``, ``email``, ``ip``,
    ``enum``, ``number``, ``boolean``, ``base64``, ``traversal``,
    ``absolute-path``, ``windows-path``, ``path-like`` or ``text``.
    """
    text = (value or "").strip()
    if not text:
        return "empty"
    demotion = classify(text)
    if demotion is not None:
        rule = demotion[0]
        return {
            RULE_JWT: "jwt",
            RULE_UUID: "uuid",
            RULE_HASH: "hash",
            RULE_EMAIL: "email",
            RULE_IP: "ip",
            RULE_BASE64: "base64",
            RULE_SCALAR: "scalar",
        }.get(rule, "text")
    lowered = text.lower()
    if lowered in ("true", "false", "null", "none", "0", "1"):
        return "boolean"
    for label, check in _PATH_SHAPE_ORDER:
        try:
            if check(text):
                return label
        except Exception:  # pragma: no cover - defensive
            continue
    return "text"

