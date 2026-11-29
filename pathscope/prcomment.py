"""Compact pull-request comment (``--pr-comment FILE``).

A CI run that fails should say why in the place the reviewer is already
looking. This writes a Markdown comment sized for a pull-request thread: a
short verdict, a table of the worst rows, and a marker so the same comment can
be updated in place rather than stacked up on every push.

Three constraints shape the output:

* **It must fit.** Comments are clipped by CI services at unpredictable
  lengths, so the renderer budgets characters and truncates by rows, never
  mid-table, and always states how many rows were left out.
* **It must be stable.** The same run produces the same comment, so a diff of
  the comment shows what actually changed. No timestamps in the body (the
  marker line carries the run id instead).
* **It must not disclose values.** Only hosts, resources, parameter names and
  scores appear. There is no code path that writes a value here.

The file begins with ``<!-- pathscope:comment -->`` so a workflow can find and
replace its previous comment with a single API call.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import List

from .detector import Report

#: Marker a CI workflow greps for to update the existing comment.
MARKER = "<!-- pathscope:comment -->"

#: Default budget, comfortably under GitHub's 65536-character comment limit.
DEFAULT_BUDGET = 5500
#: Rows in the headline table before the budget takes over.
DEFAULT_ROWS = 10


@dataclass
class PrComment:
    """A rendered comment and what it cost."""

    body: str
    rows: int
    omitted: int
    truncated: bool

    @property
    def size(self) -> int:
        return len(self.body)

    def as_dict(self) -> dict:
        return {
            "rows": self.rows,
            "omitted": self.omitted,
            "truncated": self.truncated,
            "characters": self.size,
        }


def _escape(text: str) -> str:
    """Make a cell safe inside a Markdown table."""
    return (
        (text or "")
        .replace("\\", "\\\\")
        .replace("|", "\\|")
        .replace("`", "'")
        .replace("\n", " ")
        .replace("\r", " ")
    )


def _verdict(report: Report, exit_code: int) -> str:
    """The one line a reviewer reads first.

    It follows the *report*, not the caller's guess about the exit code: a
    comment that says "no new candidates" above a table of four candidates is
    worse than no comment at all.
    """
    if exit_code == 2:
        return "**PathScope: input or usage error.**"
    if exit_code not in (0, 1):
        return "**PathScope: run did not complete.**"
    new = [f for f in report.findings if f.status == "new"]
    if not new:
        return "**PathScope: no new candidates.**"
    worst = max(new, key=lambda f: f.score)
    top = report.confidence_counts
    confidence = "high" if top.get("high") else ("medium" if top.get("medium") else "low")
    return (
        f"**PathScope: {len(new)} new candidate(s) need review** "
        f"(best score {worst.score}/100, {confidence} confidence)."
    )


def render_comment(
    report: Report,
    *,
    exit_code: int = 0,
    budget: int = DEFAULT_BUDGET,
    rows: int = DEFAULT_ROWS,
    run_id: str = "",
    details_url: str = "",
) -> PrComment:
    """Render a PR comment for one report."""
    lines: List[str] = [MARKER, ""]
    lines.append(_verdict(report, exit_code))
    lines.append("")

    counts = report.confidence_counts
    lines.append(
        f"`{report.requests_analyzed}` request(s) · "
        f"`{report.parameters_analyzed}` parameter(s) · "
        f"`{report.candidate_count}` candidate(s) at score ≥ {report.min_score} · "
        f"high `{counts.get('high', 0)}` · medium `{counts.get('medium', 0)}` · "
        f"low `{counts.get('low', 0)}`"
    )
    lines.append("")

    findings = [finding for finding in report.findings if finding.status != "known"]
    omitted = 0
    if findings:
        header = [
            "| score | host | resource | parameter | location |",
            "|---:|---|---|---|---|",
        ]
        body_rows: List[str] = []
        for finding in findings[:rows]:
            body_rows.append(
                f"| {finding.score} | {_escape(finding.host)} | "
                f"{_escape(finding.resource)} | `{_escape(finding.parameter)}` | "
                f"{_escape(finding.location)} |"
            )
        omitted = max(0, len(findings) - len(body_rows))
        lines.extend(header)
        lines.extend(body_rows)
        if omitted:
            lines.append("")
            lines.append(f"_{omitted} more candidate(s) not shown._")
    else:
        lines.append("No candidates at the current threshold.")
    lines.append("")

    if report.mode == "diff" and (report.known_count or report.resolved):
        lines.append(
            f"Baseline applied: `{report.known_count}` known, "
            f"`{len(report.resolved)}` resolved."
        )
        lines.append("")

    footer = [
        f"*Generated by {report and 'PathScope'} from a local capture; "
        "no request was made.*",
        "*Candidates are for manual review, not confirmed vulnerabilities.*",
    ]
    if details_url:
        footer.append(f"[Full report]({details_url})")
    if run_id:
        footer.append(f"<!-- run: {_escape(run_id)} -->")
    lines.extend(footer)

    body = "\n".join(lines) + "\n"
    truncated = False
    # Budget guard: drop table rows from the end until it fits. Never cut a
    # table in half, and always say what was dropped.
    while len(body) > budget and findings:
        if rows <= 1:
            break
        rows = max(1, rows - 1)
        rebuilt = render_comment(
            report,
            exit_code=exit_code,
            budget=0,
            rows=rows,
            run_id=run_id,
            details_url=details_url,
        )
        body = rebuilt.body
        omitted = rebuilt.omitted
        truncated = True
        break
    if len(body) > budget:
        # Even one row does not fit: fall back to a summary with a link.
        head = [
            MARKER,
            "",
            _verdict(report, exit_code),
            "",
            f"`{report.candidate_count}` candidate(s) at score ≥ {report.min_score}; "
            "the table does not fit in a comment.",
            "",
        ]
        if details_url:
            head.append(f"[Full report]({details_url})")
        head.append("")
        body = "\n".join(head) + "\n"
        truncated = True
        omitted = len(findings)
    return PrComment(
        body=body,
        rows=0 if truncated and omitted == len(findings) else len(findings) - omitted,
        omitted=omitted,
        truncated=truncated,
    )


def describe() -> tuple:
    """Lines for ``--help``."""
    return (
        "  --pr-comment FILE     write a compact, truncation-aware Markdown summary",
        f"  {'':<21} (starts with {MARKER})",
    )


__all__ = [
    "DEFAULT_BUDGET",
    "DEFAULT_ROWS",
    "MARKER",
    "PrComment",
    "describe",
    "render_comment",
]
