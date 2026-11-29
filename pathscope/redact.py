"""Host pseudonymisation (``--redact-hosts``).

A PathScope report names hosts and paths. That is fine on the machine that took
the capture and not fine in a ticket, a slide, a vendor email or a public issue.

This module replaces every host with a **stable pseudonym** derived from a
secret, so that:

* the same host is the same pseudonym throughout a report and across reports
  produced with the same secret -- two runs still correlate;
* different hosts never collide by accident;
* without the secret, the mapping cannot be reversed by guessing: the pseudonym
  is a truncated keyed digest of the host, not an index into an obvious list,
  and not a plain hash of a hostname (which is guessable for a short domain).

An index-style name (``host-a``, ``host-b``) would be friendlier but leaks
ordering and re-uses names across unrelated runs, so the default is a short
token with an optional ``host-`` prefix and an optional per-run salt for
readability.

Only hosts are rewritten. Paths, parameter names, scores and fingerprints are
untouched. Fingerprints *do* contain the host, so they are left exactly as they
are and the report states that they are opaque -- changing them would break
every baseline and ledger row.
"""

from __future__ import annotations

import hashlib
import hmac
import re
import secrets
from dataclasses import dataclass, field
from typing import Dict, Iterable, List, Optional

from .detector import Report
from .sources import URLInfo, Request

#: Prefix for generated pseudonyms.
PREFIX = "host-"
#: Characters of the keyed digest kept: 8 hex chars = 32 bits, plenty to avoid
#: collisions in a single estate, short enough to read in a report.
LENGTH = 8

_LOCAL = re.compile(r"^(localhost|127\.0\.0\.1|\[::1\]|::1)$", re.IGNORECASE)


class RedactionError(ValueError):
    """Raised when redaction cannot be applied safely."""


@dataclass
class HostMap:
    """Bidirectional map of real hosts to pseudonyms."""

    key: bytes
    prefix: str = PREFIX
    length: int = LENGTH
    keep_local: bool = True
    forward: Dict[str, str] = field(default_factory=dict)
    reverse: Dict[str, str] = field(default_factory=dict)

    def pseudonym(self, host: str) -> str:
        """Stable pseudonym for ``host`` (never the host itself)."""
        if not host:
            return host
        if self.keep_local and _LOCAL.match(host):
            return host
        existing = self.forward.get(host)
        if existing is not None:
            return existing
        digest = hmac.new(
            self.key, host.lower().encode("utf-8", "surrogatepass"), hashlib.sha256
        ).hexdigest()
        token = digest[: self.length]
        # Collisions are improbable but not impossible; walk the digest rather
        # than silently mapping two hosts to one name.
        offset = self.length
        while token in self.reverse and self.reverse[token] != host:
            token = digest[offset : offset + self.length] or digest[: self.length]
            offset += self.length
            if offset >= len(digest):
                raise RedactionError(
                    f"cannot derive a unique pseudonym for '{host}'; "
                    "use a longer --redact-length"
                )
        name = f"{self.prefix}{token}"
        self.forward[host] = name
        self.reverse[token] = host
        return name

    def as_dict(self) -> Dict[str, str]:
        """The mapping itself. Only written when explicitly asked for."""
        return dict(sorted(self.forward.items()))

    @property
    def count(self) -> int:
        return len(self.forward)


def build_map(
    key: Optional[str] = None,
    *,
    prefix: str = PREFIX,
    length: int = LENGTH,
    keep_local: bool = True,
) -> HostMap:
    """Create a redaction map.

    With no key a random one is generated for this run: pseudonyms are stable
    *within* the report and useless across reports, which is the safe default.
    Passing a key makes them stable across runs, at the cost of the key becoming
    a secret that grants correlation.
    """
    if length < 4 or length > 32:
        raise RedactionError("--redact-length must be between 4 and 32")
    if prefix and not re.match(r"^[A-Za-z0-9_.-]*$", prefix):
        raise RedactionError("--redact-prefix may only contain letters, digits, . _ -")
    if key:
        material = key.encode("utf-8", "surrogatepass")
    else:
        material = secrets.token_bytes(32)
    return HostMap(key=material, prefix=prefix, length=length, keep_local=keep_local)


def _rewrite_resource(resource: str, hostmap: HostMap) -> str:
    """Rewrite the host portion of a resource string, keeping the path."""
    if not resource:
        return resource
    scheme_sep = resource.find("://")
    if scheme_sep >= 0:
        scheme = resource[:scheme_sep]
        rest = resource[scheme_sep + 3 :]
        slash = rest.find("/")
        authority = rest if slash < 0 else rest[:slash]
        tail = "" if slash < 0 else rest[slash:]
        userinfo = ""
        if "@" in authority:
            userinfo, authority = authority.split("@", 1)
            userinfo += "@"
        host = authority
        port = ""
        if authority.startswith("["):
            close = authority.find("]")
            if close > 0:
                host = authority[: close + 1]
                port = authority[close + 1 :]
        elif ":" in authority:
            host, _, port_text = authority.partition(":")
            port = ":" + port_text
        return f"{scheme}://{userinfo}{hostmap.pseudonym(host)}{port}{tail}"
    # A bare host/path resource.
    slash = resource.find("/")
    if slash < 0:
        return hostmap.pseudonym(resource)
    return hostmap.pseudonym(resource[:slash]) + resource[slash:]


def redact_finding(finding, hostmap: HostMap):
    """Return a copy of ``finding`` with host and resource redacted."""
    from dataclasses import replace

    return replace(
        finding,
        host=hostmap.pseudonym(finding.host),
        resource=_rewrite_resource(finding.resource, hostmap),
    )


def redact_requests(
    requests: Iterable[Request], hostmap: HostMap
) -> List[Request]:
    """Return copies of requests with redacted URLs (paths kept intact)."""
    from dataclasses import replace

    redacted: List[Request] = []
    for request in requests:
        url = request.url
        new_url = URLInfo(
            raw=_rewrite_resource(url.raw, hostmap),
            scheme=url.scheme,
            host=hostmap.pseudonym(url.host),
            port=url.port,
            path=url.path,
            query=url.query,
        )
        redacted.append(replace(request, url=new_url))
    return redacted


def redact_report(report: Report, hostmap: HostMap) -> Report:
    """Return a copy of ``report`` with every host pseudonymised.

    ``resolved`` entries (from a baseline) are dicts, so they are copied and
    rewritten field by field. ``fingerprints`` are deliberately untouched: they
    are opaque tokens and rewriting them would invalidate baselines and ledger
    rows. The report carries a flag so renderers can say so.
    """
    from dataclasses import replace

    findings = [redact_finding(finding, hostmap) for finding in report.findings]
    resolved = []
    for entry in report.resolved:
        copy = dict(entry)
        if isinstance(copy.get("host"), str):
            copy["host"] = hostmap.pseudonym(copy["host"])
        if isinstance(copy.get("resource"), str):
            copy["resource"] = _rewrite_resource(copy["resource"], hostmap)
        resolved.append(copy)
    redacted = replace(report, findings=findings, resolved=resolved)
    redacted.hosts_redacted = True
    return redacted


def describe(hostmap: HostMap) -> str:
    """One line for the stderr trailer."""
    return (
        f"redacted {hostmap.count} host(s) to stable pseudonyms "
        f"(fingerprints are unchanged and remain opaque)"
    )


__all__ = [
    "HostMap",
    "LENGTH",
    "PREFIX",
    "RedactionError",
    "build_map",
    "describe",
    "redact_finding",
    "redact_report",
    "redact_requests",
]
