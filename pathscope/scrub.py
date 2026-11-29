"""Deterministic, offline redaction of secret-shaped parameter values.

PathScope never shows values unless ``--show-values`` is used, but even then a
value may be a session token, an API key or a signed URL. Two situations need
redaction:

* ``--scrub`` on any report, and
* every bundle written by ``--bundle`` (bundles are meant to be shared).

Redaction is deliberately simple and reproducible:

1. a value is *secret-shaped* when its parameter name looks sensitive
   (``token``, ``secret``, ``password``, ``signature`` ...), or when the value
   itself is long and high-entropy; and
2. the replacement is ``<redacted:NNNNNNNN>`` where ``NNNNNNNN`` is the first
   eight hex characters of the value's SHA-256.

The digest keeps two redacted values comparable (same secret -> same digest)
without revealing anything useful, and it never changes a finding's
fingerprint, score or rule, because those are computed from names only.
"""

from __future__ import annotations

import hashlib
import math
import re
from collections import Counter
from dataclasses import replace
from typing import Iterable, Optional

from .detector import Finding, Report

#: Shorter values are never considered high-entropy secrets.
MIN_SECRET_LEN = 12
#: Bits per character above which a long value is treated as a random secret.
ENTROPY_THRESHOLD = 3.5
#: At or above this length a value is checked even without a name hint.
LONG_VALUE_LEN = 40
#: Marker written in place of a scrubbed value.
MARKER_TEMPLATE = "<redacted:{digest}>"

#: Parameter-name hints (lowercase, matched on canonical names).
SECRET_NAME_TERMS = frozenset(
    """
    token accesstoken refreshtoken idtoken bearer jwt api_key apikey api-key
    secret clientsecret client_secret password passwd pwd passphrase
    signature sig hmac cookie session sessionid auth authorization credential
    credentials privatekey private_key accesskey secretkey csrf xsrf nonce
    ticket sas sastoken presigned
    """.split()
)
#: Substrings that make a name sensitive even when glued to other words.
SECRET_NAME_SUBSTRINGS = (
    "token", "secret", "passw", "apikey", "api_key", "signature", "sessionid",
    "privatekey", "private_key", "accesskey", "credential", "authorization",
)

#: Values that are already known-safe placeholders.
SAFE_PLACEHOLDERS = frozenset({"", "none", "null", "true", "false", "0", "1"})

#: Vendor token prefixes: a value starting with one is a credential whatever
#: its entropy looks like (real tokens are random, but test fixtures are not).
SECRET_PREFIXES = (
    "ghp_", "gho_", "ghu_", "ghs_", "ghr_",           # GitHub
    "github_pat_",                                     # GitHub fine-grained
    "glpat-",                                          # GitLab
    "sk_live_", "sk_test_", "rk_live_", "rk_test_",    # Stripe
    "AKIA", "ASIA",                                    # AWS access key id
    "xoxb-", "xoxp-", "xoxa-", "xoxr-", "xoxs-",       # Slack
    "AIza",                                            # Google API key
    "ya29.",                                           # Google OAuth
    "sk-",                                             # OpenAI-style
    "eyJ",                                             # JWT header
    "SG.",                                             # SendGrid
    "npm_",                                            # npm
    "pypi-AgEIcHlwaS5vcmc",                            # PyPI
    "dop_v1_", "doo_v1_",                              # DigitalOcean
    "shpat_", "shpss_", "shpca_", "shppa_",            # Shopify
    "AccountKey=",                                     # Azure
    "-----BEGIN",                                      # PEM private key
)
#: Prefixes whose remaining payload must also look token-ish.
_SHORT_PREFIXES = frozenset({"AKIA", "ASIA", "AIza", "sk-", "SG."})

_HEXISH = re.compile(r"^[0-9a-f]{16,}$", re.IGNORECASE)
_BASE64ISH = re.compile(r"^[A-Za-z0-9+/_-]{16,}={0,2}$")


def shannon_entropy(text: str) -> float:
    """Bits of entropy per character (0 for empty input)."""
    if not text:
        return 0.0
    counts = Counter(text)
    length = len(text)
    return -sum(
        (count / length) * math.log2(count / length) for count in counts.values()
    )


def is_sensitive_name(name: str) -> bool:
    """True when a parameter *name* suggests a credential."""
    lowered = (name or "").lower()
    tokens = re.split(r"[^a-z0-9]+", lowered)
    for token in tokens:
        compact = token.replace("-", "")
        if compact in SECRET_NAME_TERMS or token in SECRET_NAME_TERMS:
            return True
    return any(marker in lowered for marker in SECRET_NAME_SUBSTRINGS)


def looks_like_secret(value: str) -> bool:
    """True when a value itself looks like a credential (ignoring its name)."""
    text = (value or "").strip()
    if len(text) < MIN_SECRET_LEN or text.lower() in SAFE_PLACEHOLDERS:
        return False
    if _HEXISH.match(text) and len(text) >= 32:
        return True
    if matches_secret_prefix(text):
        return True
    if len(text) >= LONG_VALUE_LEN and _BASE64ISH.match(text):
        return shannon_entropy(text) >= ENTROPY_THRESHOLD
    # Long random-looking values in general.
    if len(text) >= LONG_VALUE_LEN and shannon_entropy(text) >= ENTROPY_THRESHOLD + 0.5:
        return True
    return False


def digest(value: str) -> str:
    """Stable short digest used inside the redaction marker."""
    return hashlib.sha256((value or "").encode("utf-8", "replace")).hexdigest()[:8]


def should_scrub(name: str, value: Optional[str]) -> bool:
    """Decide whether one (name, value) pair must be redacted."""
    if not value:
        return False
    return is_sensitive_name(name) or looks_like_secret(value)


def matches_secret_prefix(value: str) -> bool:
    """True when ``value`` carries a well-known vendor credential prefix."""
    text = (value or "").strip()
    for prefix in SECRET_PREFIXES:
        if not text.startswith(prefix):
            continue
        payload = text[len(prefix):]
        if prefix in _SHORT_PREFIXES:
            # Short prefixes also appear in prose ("sk-123", "AIza...").
            # Require a long, symbol-dense payload before calling it a secret.
            if len(payload) < 16 or not _BASE64ISH.match(payload):
                continue
        elif len(payload) < 8:
            continue
        return True
    return False


def scrub_value(value: Optional[str]) -> Optional[str]:
    """Replace ``value`` with a marker that keeps it comparable."""
    if value is None:
        return None
    return MARKER_TEMPLATE.format(digest=digest(value))


def scrub_finding(finding: Finding, show_values: bool = True) -> Finding:
    """Return ``finding`` with a redacted value when one would be shown."""
    if finding.value is None or not show_values:
        return finding
    if not should_scrub(finding.parameter, finding.value):
        return finding
    return replace(finding, value=scrub_value(finding.value))


def scrub_report(report: Report) -> Report:
    """Return a copy of ``report`` with every sensitive shown value redacted."""
    if not report.show_values:
        return report
    findings = [scrub_finding(finding, True) for finding in report.findings]
    scrubbed = replace(report, findings=findings)
    scrubbed.scrubbed = True
    return scrubbed


def scrub_parameter_map(parameters: Iterable) -> list:
    """Scrub a list of :class:`pathscope.sources.Parameter`-like objects."""
    cleaned = []
    for parameter in parameters:
        name = getattr(parameter, "name", "")
        value = getattr(parameter, "value", "")
        if should_scrub(name, value):
            cleaned.append(replace(parameter, value=scrub_value(value)))
        else:
            cleaned.append(parameter)
    return cleaned


def describe_policy() -> tuple:
    """Lines for ``--help``/README describing what gets redacted."""
    return (
        "  values whose parameter name looks sensitive (token, secret, password,",
        "    signature, session, api_key, csrf, ...) are always redacted;",
        "  long high-entropy values (>= 12 chars, >= 3.5 bits/char) are redacted",
        "    even when the name looks harmless;",
        "  replacements look like <redacted:1a2b3c4d>; the digest is a SHA-256",
        "    prefix so the same secret is recognisable without being revealed.",
    )


__all__ = [
    "ENTROPY_THRESHOLD",
    "LONG_VALUE_LEN",
    "MARKER_TEMPLATE",
    "MIN_SECRET_LEN",
    "SAFE_PLACEHOLDERS",
    "SECRET_NAME_TERMS",
    "describe_policy",
    "digest",
    "is_sensitive_name",
    "looks_like_secret",
    "scrub_finding",
    "scrub_parameter_map",
    "scrub_report",
    "scrub_value",
    "shannon_entropy",
    "should_scrub",
]
