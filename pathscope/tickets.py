"""Work-item export (``--export-ticket DIR``).

A finding is only useful once it lands where work happens. This module writes
one Markdown document per unit of work, sized to be pasted into any tracker:
title, the evidence PathScope has, the reasoning behind the score, a remediation
pointer, and the fingerprint so the ticket can be tied back to a ledger row.

Two modes:

* one ticket per **family** (default when clustering makes sense) -- the unit a
  human actually decides, with the individual endpoints listed underneath;
* one ticket per **candidate** when a decision really is per-endpoint.

Values are never written. Even with ``--show-values``, ticket export refuses:
the point of a ticket is that it will be pasted somewhere with different access
controls than the terminal it came from.

Files are named for the host, route and parameter so re-running overwrites the
same ticket instead of producing duplicates.
"""

from __future__ import annotations

import os
import re
from dataclasses import dataclass
from typing import List, Optional, Sequence
from urllib.parse import urlsplit

from .detector import Finding, Report
from .families import Family, cluster
from .playbooks import playbook_for
from .report import DISCLAIMER

#: Guard against a runaway export.
MAX_TICKETS = 5000
MAX_TICKET_BYTES = 64 * 1024

_UNSAFE = re.compile(r"[^A-Za-z0-9._-]+")


class TicketError(RuntimeError):
    """Raised when tickets cannot be written."""


@dataclass
class Ticket:
    """One rendered work item."""

    filename: str
    title: str
    body: str
    fingerprints: List[str]

    @property
    def size(self) -> int:
        return len(self.body.encode("utf-8"))


def _slug(text: str, limit: int = 60) -> str:
    cleaned = _UNSAFE.sub("-", text).strip("-.")
    return (cleaned or "ticket")[:limit]


def _display_path(resource: str) -> str:
    """Path part of a resource, falling back to the whole string."""
    if not resource:
        return "/"
    parts = urlsplit(resource)
    if parts.scheme or parts.netloc:
        return parts.path or "/"
    return resource.split("?", 1)[0] or "/"


def _safe_name(index: int, host: str, route: str, parameter: str) -> str:
    route_part = _slug(route.replace("/", "-"), 40)
    return f"{index:04d}-{_slug(host, 32)}-{route_part}-{_slug(parameter, 32)}.md".strip("-")


def _evidence_table(finding: Finding) -> List[str]:
    lines = [
        "| field | value |",
        "|---|---|",
        f"| host | `{finding.host}` |",
        f"| method | `{finding.method.upper()}` |",
        f"| resource | `{finding.resource}` |",
        f"| location | `{finding.location}` |",
        f"| parameter | `{finding.parameter}` |",
        f"| score | {finding.score}/100 |",
        f"| confidence | {finding.confidence} |",
        f"| occurrences | {finding.occurrences} |",
        f"| fingerprint | `{finding.fingerprint}` |",
    ]
    return lines


def render_ticket(
    finding: Finding,
    *,
    index: int = 1,
    family: Optional[Family] = None,
    ledger_hint: str = "",
) -> Ticket:
    """Render one ticket for a finding (optionally the head of a family)."""
    playbook = playbook_for(finding.rule)
    path = _display_path(finding.resource)
    if family is not None and family.count > 1:
        title = (
            f"[PathScope] {finding.host}{family.route} -- "
            f"{finding.parameter} across {family.count} endpoint(s)"
        )
    else:
        title = (
            f"[PathScope] {finding.host}{path} -- "
            f"{finding.parameter} [{finding.location}]"
        )

    lines: List[str] = [f"# {title}", ""]
    lines.append(f"*{DISCLAIMER}*")
    lines.append("")
    lines.append(f"**Score** {finding.score}/100 · **confidence** {finding.confidence} · "
                 f"**rule** `{finding.rule}`")
    lines.append("")

    lines.append("## Why this is here")
    lines.append("")
    lines.append(playbook.what_it_means)
    lines.append("")
    if finding.reasons:
        for reason in finding.reasons:
            lines.append(f"- {reason}")
        lines.append("")

    lines.append("## Evidence")
    lines.append("")
    lines.extend(_evidence_table(finding))
    lines.append("")
    if finding.rules:
        lines.append(f"Rules involved: {', '.join('`' + r + '`' for r in finding.rules)}")
        lines.append("")

    if family is not None and family.count > 1:
        lines.append(f"## Endpoints in this family ({family.count})")
        lines.append("")
        for member in family.members[:50]:
            lines.append(
                f"- `{member.method.upper()} {member.resource}` · {member.score} · "
                f"`{member.fingerprint}`"
            )
        if family.count > 50:
            lines.append(f"- ... and {family.count - 50} more")
        lines.append("")

    lines.append("## How to confirm by hand")
    lines.append("")
    for step in playbook.how_to_test:
        lines.append(f"1. {step}")
    lines.append("")
    lines.append("## What to change")
    lines.append("")
    for step in playbook.how_to_fix:
        lines.append(f"1. {step}")
    lines.append("")

    if ledger_hint:
        lines.append("## Recording the decision")
        lines.append("")
        lines.append("```sh")
        lines.append(ledger_hint.format(fingerprint=finding.fingerprint))
        lines.append("```")
        lines.append("")

    lines.append("---")
    lines.append("")
    lines.append(
        "Generated by PathScope from a local capture. No request was made and no "
        "value is included in this ticket."
    )
    body = "\n".join(lines) + "\n"
    if len(body.encode("utf-8")) > MAX_TICKET_BYTES:
        body = body[:MAX_TICKET_BYTES] + "\n\n(truncated at the ticket size limit)\n"
    return Ticket(
        filename=_safe_name(index, finding.host, path, finding.parameter),
        title=title,
        body=body,
        fingerprints=[member.fingerprint for member in (family.members if family else [finding])],
    )


def build_tickets(
    report: Report,
    *,
    per_candidate: bool = False,
    limit: int = 0,
) -> List[Ticket]:
    """Render every ticket for a report."""
    tickets: List[Ticket] = []
    if per_candidate:
        for finding in report.findings:
            tickets.append(render_ticket(finding, index=len(tickets) + 1))
    else:
        for family in cluster(report.findings):
            tickets.append(
                render_ticket(family.best, index=len(tickets) + 1, family=family)
            )
    if limit:
        tickets = tickets[:limit]
    if len(tickets) > MAX_TICKETS:
        raise TicketError(
            f"{len(tickets)} tickets would be written (limit {MAX_TICKETS}); "
            "use --ticket-limit or cluster first"
        )
    return tickets


def write_tickets(directory: str, tickets: Sequence[Ticket]) -> List[str]:
    """Write tickets into ``directory``, returning the paths written."""
    if not directory:
        raise TicketError("--export-ticket needs a directory")
    try:
        os.makedirs(directory, exist_ok=True)
    except OSError as exc:
        raise TicketError(f"cannot create '{directory}': {exc.strerror or exc}") from exc
    written: List[str] = []
    for ticket in tickets:
        target = os.path.join(directory, ticket.filename)
        try:
            with open(target, "w", encoding="utf-8", newline="\n") as handle:
                handle.write(ticket.body)
        except OSError as exc:
            raise TicketError(f"cannot write '{target}': {exc.strerror or exc}") from exc
        written.append(target)
    return written


def render_index(tickets: Sequence[Ticket], directory: str = "") -> str:
    """``INDEX.md`` listing every exported ticket."""
    lines = ["# PathScope work items", ""]
    if directory:
        lines.append(f"Written to `{directory}`.")
        lines.append("")
    if not tickets:
        lines.append("No candidates: nothing to open.")
        return "\n".join(lines) + "\n"
    lines.append(f"{len(tickets)} ticket(s).")
    lines.append("")
    lines.append("| ticket | title | fingerprints |")
    lines.append("|---|---|---|")
    for ticket in tickets:
        lines.append(
            f"| [`{ticket.filename}`]({ticket.filename}) | {ticket.title} | "
            f"{', '.join('`' + fp + '`' for fp in ticket.fingerprints[:3])}"
            + (" ..." if len(ticket.fingerprints) > 3 else "")
            + " |"
        )
    lines.append("")
    lines.append(DISCLAIMER)
    return "\n".join(lines) + "\n"


__all__ = [
    "MAX_TICKETS",
    "Ticket",
    "TicketError",
    "build_tickets",
    "render_index",
    "render_ticket",
    "write_tickets",
]
