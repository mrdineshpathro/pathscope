"""Standalone report files (Markdown and HTML) plus ``--explain`` output.

These writers are used by ``--save-report FILE``. They are deliberately
self-contained: no templates, no external assets, and every dynamic value is
sanitised and HTML-escaped so a crafted parameter cannot break the document.
"""

from __future__ import annotations

import html
from typing import List

from . import PROGRAM, __version__
from .detector import Finding, Report
from .report import DISCLAIMER
from .textutil import encode_display, truncate

#: Extension -> writer kind.
SUPPORTED_EXTENSIONS = (".md", ".markdown", ".html", ".htm")


def writer_for_path(path: str) -> str:
    lowered = path.lower()
    if lowered.endswith((".html", ".htm")):
        return "html"
    if lowered.endswith((".md", ".markdown")):
        return "markdown"
    raise ValueError(
        f"unsupported report extension for '{path}' (use .md, .markdown, .html or .htm)"
    )


def _status(finding: Finding) -> str:
    if finding.status == "known":
        return "known" + (f" — {finding.note}" if finding.note else "")
    return finding.status


def _finding_rows(findings: List[Finding]) -> List[List[str]]:
    rows: List[List[str]] = []
    for finding in findings:
        rows.append(
            [
                str(finding.index),
                finding.host,
                finding.location,
                finding.parameter,
                finding.rule,
                finding.confidence,
                str(finding.score),
                str(finding.occurrences),
                finding.fingerprint,
                _status(finding),
                finding.method + " " + finding.resource,
            ]
        )
    return rows


HEADERS = (
    "#",
    "Host",
    "Location",
    "Parameter",
    "Rule",
    "Confidence",
    "Score",
    "Repeats",
    "Fingerprint",
    "Status",
    "Request",
)

HTML_HEADERS = HEADERS + ("Value",)


def render_markdown(report: Report) -> str:
    lines: List[str] = []
    lines.append(f"# {PROGRAM} report")
    lines.append("")
    lines.append(f"- Tool: {PROGRAM} {__version__} (passive, offline)")
    lines.append(f"- Threshold: score >= {report.min_score}")
    lines.append(f"- Requests analyzed: {report.requests_analyzed}")
    lines.append(f"- Parameters analyzed: {report.parameters_analyzed}")
    lines.append(f"- Candidates: {report.candidate_count}")
    lines.append(f"- Sources: {', '.join(report.sources) or '—'}")
    lines.append(f"- Mode: {report.mode}")
    if report.mode == "diff":
        lines.append(
            f"- Diff: {report.new_count} new, {report.known_count} known, "
            f"{len(report.resolved)} resolved (baseline {report.baseline_source or 'unspecified'})"
        )
    lines.append(f"- Values included: {'yes' if report.show_values else 'no'}")
    lines.append("")
    lines.append(f"> {DISCLAIMER}")
    lines.append("")

    if not report.findings:
        lines.append("No path-like parameter candidates were flagged.")
        lines.append("")
    else:
        lines.append("## Candidates")
        lines.append("")
        lines.append("| " + " | ".join(HEADERS) + " |")
        lines.append("|" + "|".join(["---"] * len(HEADERS)) + "|")
        for row in _finding_rows(report.findings):
            lines.append(
                "| "
                + " | ".join(encode_display(truncate(cell, 120)) for cell in row)
                + " |"
            )
        lines.append("")
        lines.append("## Why each candidate was flagged")
        lines.append("")
        for finding in report.findings:
            lines.append(
                f"### #{finding.index} `{encode_display(finding.parameter)}` "
                f"({finding.confidence}, {finding.score}/100)"
            )
            lines.append("")
            lines.append(f"- Host: `{encode_display(finding.host)}`")
            lines.append(f"- Rule: `{finding.rule}`")
            lines.append(f"- Fingerprint: `{finding.fingerprint}`")
            for reason in finding.reasons:
                lines.append(f"  - {encode_display(reason)}")
            lines.append("")

    if report.mode == "diff" and report.resolved:
        lines.append("## Resolved since baseline")
        lines.append("")
        for entry in report.resolved:
            lines.append(
                f"- `{encode_display(str(entry.get('parameter', '?')))}` "
                f"@ `{encode_display(str(entry.get('host', '?')))}` "
                f"({entry.get('fingerprint', '')})"
            )
        lines.append("")

    if report.warnings:
        lines.append("## Input warnings")
        lines.append("")
        for warning in report.warnings:
            lines.append(f"- {encode_display(warning)}")
        lines.append("")
    return "\n".join(lines).rstrip() + "\n"


def _esc(value: object) -> str:
    return html.escape(encode_display(str(value)), quote=True)


def render_html(report: Report) -> str:
    counts = report.confidence_counts
    rows: List[str] = []
    for finding in report.findings:
        rows.append(
            "<tr>"
            f"<td>{finding.index}</td>"
            f"<td>{_esc(finding.host)}</td>"
            f"<td>{_esc(finding.location)}</td>"
            f"<td><code>{_esc(finding.parameter)}</code></td>"
            f"<td><code>{_esc(finding.rule)}</code></td>"
            f'<td class="conf-{_esc(finding.confidence)}">{_esc(finding.confidence)}</td>'
            f"<td>{finding.score}</td>"
            f"<td>{finding.occurrences}</td>"
            f"<td><code>{_esc(finding.fingerprint)}</code></td>"
            f"<td>{_esc(_status(finding))}</td>"
            f"<td><code>{_esc(finding.method)} {_esc(finding.resource)}</code></td>"
            f"<td>{_esc(finding.value) if report.show_values else ''}</td>"
            "</tr>"
        )

    reasons: List[str] = []
    for finding in report.findings:
        items = "".join(f"<li>{_esc(reason)}</li>" for reason in finding.reasons)
        reasons.append(
            f"<h3>#{finding.index} <code>{_esc(finding.parameter)}</code> "
            f"({_esc(finding.confidence)}, {finding.score}/100)</h3>"
            f"<p class=\"meta\">Rule <code>{_esc(finding.rule)}</code> · "
            f"fingerprint <code>{_esc(finding.fingerprint)}</code></p><ul>{items}</ul>"
        )

    warning_block = ""
    if report.warnings:
        items = "".join(f"<li>{_esc(w)}</li>" for w in report.warnings)
        warning_block = f"<h2>Input warnings</h2><ul>{items}</ul>"

    resolved_block = ""
    if report.mode == "diff" and report.resolved:
        items = "".join(
            f"<li><code>{_esc(entry.get('parameter', '?'))}</code> @ "
            f"<code>{_esc(entry.get('host', '?'))}</code> "
            f"({_esc(entry.get('fingerprint', ''))})</li>"
            for entry in report.resolved
        )
        resolved_block = f"<h2>Resolved since baseline</h2><ul>{items}</ul>"

    table = (
        "<table><thead><tr>"
        + "".join(f"<th>{_esc(header)}</th>" for header in HTML_HEADERS)
        + "</tr></thead><tbody>"
        + "".join(rows)
        + "</tbody></table>"
        if report.findings
        else "<p>No path-like parameter candidates were flagged.</p>"
    )

    diff_line = ""
    if report.mode == "diff":
        diff_line = (
            f"<li>Diff: {report.new_count} new, {report.known_count} known, "
            f"{len(report.resolved)} resolved (baseline "
            f"{_esc(report.baseline_source or 'unspecified')})</li>"
        )

    return f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>{PROGRAM} report</title>
<style>
:root {{ color-scheme: light dark; }}
body {{ font-family: system-ui, -apple-system, Segoe UI, Roboto, sans-serif;
       margin: 2rem auto; max-width: 1200px; padding: 0 1rem; line-height: 1.5; }}
h1 {{ margin-bottom: 0.25rem; }}
code {{ font-size: 0.9em; }}
table {{ border-collapse: collapse; width: 100%; margin: 1rem 0; }}
th, td {{ border: 1px solid #8884; padding: 0.35rem 0.5rem; text-align: left;
         vertical-align: top; font-size: 0.9rem; }}
th {{ background: #8882; }}
.conf-high {{ color: #c0392b; font-weight: 600; }}
.conf-medium {{ color: #b9770e; font-weight: 600; }}
.conf-low {{ color: #2471a3; }}
.notice {{ padding: 0.75rem 1rem; border-left: 4px solid #b9770e; background: #b9770e18; }}
.meta {{ color: #777; }}
</style>
</head>
<body>
<h1>{PROGRAM} report</h1>
<p class="notice">{_esc(DISCLAIMER)}</p>
<ul>
<li>Version: {_esc(__version__)} (passive, offline)</li>
<li>Threshold: score &gt;= {report.min_score}</li>
<li>Requests analyzed: {report.requests_analyzed}</li>
<li>Parameters analyzed: {report.parameters_analyzed}</li>
<li>Candidates: {report.candidate_count} (high {counts.get('high', 0)},
    medium {counts.get('medium', 0)}, low {counts.get('low', 0)})</li>
<li>Sources: {_esc(', '.join(report.sources) or '—')}</li>
<li>Mode: {_esc(report.mode)}</li>
{diff_line}
<li>Values included: {'yes' if report.show_values else 'no'}</li>
</ul>
<h2>Candidates</h2>
{table}
<h2>Why each candidate was flagged</h2>
{''.join(reasons) if reasons else '<p>Nothing to explain.</p>'}
{resolved_block}
{warning_block}
<hr>
<p class="meta">Generated by {PROGRAM} {_esc(__version__)}. Findings are heuristic
candidates for manual review, not confirmed vulnerabilities.</p>
</body>
</html>
"""


def write_report(path: str, report: Report) -> str:
    """Write ``report`` to ``path`` and return the writer kind used."""
    kind = writer_for_path(path)
    content = render_markdown(report) if kind == "markdown" else render_html(report)
    with open(path, "w", encoding="utf-8", newline="\n") as handle:
        handle.write(content)
    return kind
