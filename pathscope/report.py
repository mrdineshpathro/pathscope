"""Renderers: readable terminal output, JSON, CSV and SARIF 2.1.0.

All renderers are deterministic: no timestamps, no hostnames of the analysing
machine, no random ordering. Every string that originates from input passes
through :func:`pathscope.textutil.sanitize_text`, so control characters cannot
reach a terminal or a report.
"""

from __future__ import annotations

import csv
import io
import json
from typing import Dict, List

from . import PROGRAM, __version__
from .detector import Analysis, Report
from .textutil import encode_display, sanitize_text, truncate

FORMAT_TEXT = "text"
FORMAT_JSON = "json"
FORMAT_CSV = "csv"
FORMAT_SARIF = "sarif"
FORMAT_MARKDOWN = "markdown"
FORMAT_HTML = "html"
FORMAT_JUNIT = "junit"
FORMATS = (
    FORMAT_TEXT,
    FORMAT_JSON,
    FORMAT_CSV,
    FORMAT_SARIF,
    FORMAT_MARKDOWN,
    FORMAT_HTML,
    FORMAT_JUNIT,
)

#: Human label for a confidence band (never an exploitability claim).
CONFIDENCE_LABELS = {
    "high": "high confidence (textual match)",
    "medium": "medium confidence",
    "low": "low confidence",
}


def confidence_label(confidence: str) -> str:
    return CONFIDENCE_LABELS.get(confidence, "low confidence")

CSV_COLUMNS = (
    "index",
    "host",
    "source_type",
    "source",
    "method",
    "location",
    "parameter",
    "rule",
    "rules",
    "confidence",
    "score",
    "reasons",
    "resource",
    "fingerprint",
    "status",
    "note",
    "value",
)

DISCLAIMER = (
    "Candidates for manual review only. PathScope is passive and offline: it "
    "sends no requests, performs no DNS lookups, injects no test values, and "
    "never confirms or proves a vulnerability."
)

TERMINAL_WIDTH = 84


# ---------------------------------------------------------------------------
# Colour helper
# ---------------------------------------------------------------------------
class Palette:
    """ANSI colours that are enabled only for interactive terminals."""

    CODES = {
        "bold": "1",
        "dim": "2",
        "red": "31",
        "green": "32",
        "yellow": "33",
        "blue": "34",
        "magenta": "35",
        "cyan": "36",
        "grey": "90",
    }

    def __init__(self, enabled: bool) -> None:
        self.enabled = enabled

    def paint(self, style: str, text: str) -> str:
        if not self.enabled:
            return text
        return f"\x1b[{self.CODES[style]}m{text}\x1b[0m"


def supports_color(stream) -> bool:
    """True only when ``stream`` is a genuine interactive TTY (and TERM is sane)."""
    try:
        if not stream.isatty():
            return False
    except Exception:  # pragma: no cover - exotic stream objects
        return False
    import os

    if os.environ.get("NO_COLOR"):
        return False
    if os.environ.get("TERM", "") == "dumb":
        return False
    return True


# ---------------------------------------------------------------------------
# Text
# ---------------------------------------------------------------------------
def _group_key(finding, group_by: str) -> str:
    if group_by == "host":
        return finding.host
    if group_by == "rule":
        return finding.rule
    if group_by == "confidence":
        return finding.confidence
    if group_by == "location":
        return finding.location
    return ""


def render_text(report: Report, colors: Palette, group_by: str = "none") -> str:
    lines: List[str] = []
    heading = "PathScope candidates for manual review"
    lines.append(colors.paint("bold", heading))
    lines.append(colors.paint("grey", "=" * TERMINAL_WIDTH))
    lines.append(
        f"Analyzed {report.requests_analyzed} request(s) and "
        f"{report.parameters_analyzed} parameter(s); "
        f"{report.candidate_count} candidate(s) at score >= {report.min_score}."
    )
    if report.skipped:
        lines.append(colors.paint("yellow", f"Skipped {report.skipped} input line(s) / entries."))
    lines.append("")

    if not report.findings:
        lines.append(
            colors.paint(
                "green",
                "No path-like parameter candidates were flagged. "
                "This is not proof that the application is safe.",
            )
        )
    current_group = None
    for finding in report.findings:
        if group_by != "none":
            key = _group_key(finding, group_by)
            if key != current_group:
                current_group = key
                if group_by == "confidence":
                    heading_group = f"{key} confidence"
                else:
                    heading_group = key or "(empty)"
                lines.append("")
                lines.append(colors.paint("bold", f"== {heading_group} =="))
                lines.append("")
        band_color = {"high": colors.paint("red", "HIGH"),
                      "medium": colors.paint("yellow", "MEDIUM"),
                      "low": colors.paint("cyan", "LOW")}[finding.confidence]
        lines.append(
            f"#{finding.index}  {colors.paint('bold', finding.parameter)}  "
            f"[{band_color} score {finding.score}/100]"
        )
        lines.append(f"   {'Host':<12}  {finding.host}")
        lines.append(f"   {'Source':<12}  {finding.source_type}"
                     f" ({truncate(encode_display(finding.source_label), 60)})")
        lines.append(f"   {'Request':<12}  {finding.method} {truncate(encode_display(finding.resource), 110)}")
        lines.append(f"   {'Location':<12}  {finding.location}")
        lines.append(f"   {'Rule':<12}  {finding.rule}")
        if finding.occurrences > 1:
            lines.append(f"   {'Repeats':<12}  {finding.occurrences} occurrence(s)")
        lines.append(f"   {'Fingerprint':<12}  {finding.fingerprint}")
        if finding.status != "new":
            label = finding.status.upper()
            note = f" ({finding.note})" if finding.note else ""
            lines.append(f"   {'Status':<12}  {label}{note}")
        if report.show_values:
            shown = truncate(encode_display(finding.value or ""), 120)
            lines.append(f"   {'Value':<12}  {shown if shown else '<empty>'}")
        else:
            lines.append(
                f"   {'Value':<12}  {colors.paint('grey', '<hidden>')} "
                f"(use --show-values)"
            )
        lines.append(f"   {'Why':<12}  rules and evidence:")
        for reason in finding.reasons:
            lines.append(f"     - {truncate(encode_display(reason), 140)}")
        lines.append("")

    if report.mode == "diff":
        lines.append(
            colors.paint(
                "bold",
                f"Diff mode: {report.new_count} new, {report.known_count} known, "
                f"{len(report.resolved)} resolved (baseline: "
                f"{report.baseline_source or 'unspecified'})",
            )
        )
        if report.resolved:
            lines.append(colors.paint("grey", "Resolved since the baseline:"))
            for entry in report.resolved[:50]:
                fp = str(entry.get("fingerprint", ""))
                parameter = str(entry.get("parameter", "?"))
                host = str(entry.get("host", "?"))
                lines.append(f"   - {encode_display(parameter)} @ {encode_display(host)} ({fp})")
        lines.append("")

    lines.append(colors.paint("grey", "Reminder: these are candidates for manual review, not "
                                       "confirmed vulnerabilities. No requests were sent."))
    return "\n".join(lines)


# ---------------------------------------------------------------------------
# JSON
# ---------------------------------------------------------------------------
def build_json_payload(report: Report) -> Dict[str, object]:
    return {
        "tool": PROGRAM,
        "version": __version__,
        "disclaimer": DISCLAIMER,
        "passive": True,
        "network_requests_made": 0,
        "min_score": report.min_score,
        "show_values": report.show_values,
        "summary": {
            "requests_analyzed": report.requests_analyzed,
            "parameters_analyzed": report.parameters_analyzed,
            "candidates": report.candidate_count,
            "confidence": report.confidence_counts,
            "skipped": report.skipped,
            "sources": list(report.sources),
            "mode": report.mode,
            "new": report.new_count,
            "known": report.known_count,
            "resolved": len(report.resolved),
            "truncated_entries": report.truncated_entries,
        },
        "rules": dict(report.rules),
        "rules_source": report.rules_source,
        "name_lang": list(report.name_lang),
        "stats": dict(report.stats),
        "warnings": list(report.warnings),
        "findings": [finding.as_dict() for finding in report.findings],
        "links": {
            "github": "https://github.com/mrdineshpathro",
            "instagram": "https://www.instagram.com/mr_dineshpatro",
            "support": "https://buymeacoffee.com/mrdineshpathro",
        },
    }


def render_json(report: Report) -> str:
    return json.dumps(build_json_payload(report), indent=2, ensure_ascii=False) + "\n"


# ---------------------------------------------------------------------------
# CSV
# ---------------------------------------------------------------------------
def render_csv(report: Report) -> str:
    buffer = io.StringIO()
    writer = csv.writer(buffer, lineterminator="\n", quoting=csv.QUOTE_MINIMAL)
    writer.writerow(CSV_COLUMNS)
    for finding in report.findings:
        writer.writerow(
            [
                finding.index,
                finding.host,
                finding.source_type,
                finding.source_label,
                finding.method,
                finding.location,
                finding.parameter,
                finding.rule,
                ";".join(finding.rules),
                finding.confidence,
                finding.score,
                "; ".join(finding.reasons),
                finding.resource,
                finding.fingerprint,
                finding.status,
                finding.note,
                finding.value if report.show_values else "",
            ]
        )
    return buffer.getvalue()


# ---------------------------------------------------------------------------
# SARIF 2.1.0
# ---------------------------------------------------------------------------
SARIF_LEVELS = {"high": "warning", "medium": "note", "low": "note"}


def rule_catalogue(report: Report) -> List[str]:
    """All rule ids used by the findings, in deterministic sorted order."""
    return sorted({rule for finding in report.findings for rule in finding.rules})


def sarif_rules(report: Report) -> List[Dict[str, object]]:
    """Deterministic rule catalogue built from the findings only."""
    return [
        {
            "id": rule,
            "name": rule,
            "shortDescription": {
                "text": f"PathScope heuristic: {rule}",
            },
            "help": {
                "text": (
                    "Heuristic indicator of a path-like request parameter. "
                    "This is a candidate for manual review, not a vulnerability."
                )
            },
        }
        for rule in rule_catalogue(report)
    ]


def render_sarif(report: Report) -> str:
    results: List[Dict[str, object]] = []
    catalogue = rule_catalogue(report)
    for finding in report.findings:
        results.append(
            {
                "ruleId": finding.rule,
                "partialFingerprints": {
                    "pathscope/v1": finding.fingerprint,
                },
                "baselineState": (
                    "unchanged" if finding.status == "known" else "new"
                ),
                **(
                    {
                        # A ledger decision is a real suppression: consumers
                        # such as GitHub code scanning will not re-alert on it.
                        "suppressions": [
                            {
                                "kind": "external",
                                "status": "accepted",
                                "justification": (
                                    "Reviewed and accepted in the PathScope ledger "
                                    "(fingerprint " + finding.fingerprint + ")."
                                ),
                            }
                        ]
                    }
                    if finding.status == "reviewed"
                    else {}
                ),
                "ruleIndex": catalogue.index(finding.rule),
                "level": SARIF_LEVELS.get(finding.confidence, "note"),
                "message": {
                    "text": (
                        f"Parameter '{sanitize_text(finding.parameter)}' in the "
                        f"{finding.location} of {finding.method} {finding.resource} "
                        f"looks path-like (heuristic score {finding.score}/100). "
                        "Candidate for manual review only."
                    )
                },
                "locations": [
                    {
                        "physicalLocation": {
                            "artifactLocation": {"uri": sanitize_text(finding.resource)},
                        },
                        "logicalLocations": [
                            {"fullyQualifiedName": sanitize_text(finding.parameter)}
                        ],
                    }
                ],
                "properties": {
                    "host": finding.host,
                    "sourceType": finding.source_type,
                    "location": finding.location,
                    "method": finding.method,
                    "parameter": finding.parameter,
                    "score": finding.score,
                    "confidence": finding.confidence,
                    "occurrences": finding.occurrences,
                    "rules": list(finding.rules),
                    "reasons": list(finding.reasons),
                    "valueIncluded": report.show_values,
                    "fingerprint": finding.fingerprint,
                    "status": finding.status,
                    "reviewed": finding.status == "reviewed",
                },
            }
        )

    payload = {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": PROGRAM,
                        "version": __version__,
                        "informationUri": "https://github.com/mrdineshpathro",
                        "semanticVersion": __version__,
                        "rules": sarif_rules(report),
                        "properties": {
                            "passive": True,
                            "disclaimer": DISCLAIMER,
                        },
                    }
                },
                "properties": {
                    "requestsAnalyzed": report.requests_analyzed,
                    "parametersAnalyzed": report.parameters_analyzed,
                    "candidates": report.candidate_count,
                    "minScore": report.min_score,
                },
                "results": results,
            }
        ],
    }
    return json.dumps(payload, indent=2, ensure_ascii=False) + "\n"


def render(report: Report, output_format: str, colors: Palette) -> str:
    from .writers import render_html, render_markdown  # local import avoids a cycle

    if output_format == FORMAT_JUNIT:
        from .ci import render_junit  # local import avoids a cycle

        return render_junit(report)
    if output_format == FORMAT_JSON:
        return render_json(report)
    if output_format == FORMAT_CSV:
        return render_csv(report)
    if output_format == FORMAT_SARIF:
        return render_sarif(report)
    if output_format == FORMAT_MARKDOWN:
        return render_markdown(report)
    if output_format == FORMAT_HTML:
        return render_html(report)
    return render_text(report, colors)


# ---------------------------------------------------------------------------
# Banner
# ---------------------------------------------------------------------------
def render_explanation(analysis: Analysis, colors: Palette, name: str = "") -> str:
    """Render one parameter's full scoring trace (``--explain``)."""
    lines: List[str] = []
    lines.append(colors.paint("bold", f"Explanation for parameter {name or analysis.name}"))
    lines.append(colors.paint("grey", "-" * 64))
    if not analysis.evidence:
        lines.append("No rule fired: this parameter is not a candidate at the current threshold.")
        return "\n".join(lines)
    lines.append(f"{'Score':<12} {analysis.score}/100 ({analysis.confidence})")
    lines.append("")
    total = 0
    for item in analysis.evidence:
        total += item.weight
        sign = "+" if item.weight >= 0 else ""
        lines.append(
            f"  {item.rule:<28} {sign}{item.weight:>4}   [{item.layer}] {item.reason}"
        )
    lines.append("")
    lines.append(colors.paint("grey", f"Sum of weights: {total} (clamped to 0-100)"))
    if analysis.decode_passes:
        lines.append(colors.paint("grey", f"Decoding passes applied: {analysis.decode_passes}"))
    return "\n".join(lines)


def render_banner(palette: Palette) -> str:
    from . import BANNER_LINKS

    lines = [palette.paint("bold", f"{PROGRAM} {__version__} - passive path-parameter triage")]
    lines.append(palette.paint("grey", "-" * 64))
    for label, url in BANNER_LINKS:
        lines.append(f"{palette.paint('bold', label + ':')} {palette.paint('blue', url)}")
    lines.append(
        palette.paint(
            "yellow",
            "Candidates for manual review only. No network requests are made; "
            "only analyze data you are authorized to review.",
        )
    )
    return "\n".join(lines)
