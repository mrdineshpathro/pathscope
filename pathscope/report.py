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
from .detector import Report
from .textutil import encode_display, sanitize_text, truncate

FORMAT_TEXT = "text"
FORMAT_JSON = "json"
FORMAT_CSV = "csv"
FORMAT_SARIF = "sarif"
FORMATS = (FORMAT_TEXT, FORMAT_JSON, FORMAT_CSV, FORMAT_SARIF)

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
def render_text(report: Report, colors: Palette) -> str:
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
    for finding in report.findings:
        band_color = {"high": colors.paint("red", "HIGH"),
                      "medium": colors.paint("yellow", "MEDIUM"),
                      "low": colors.paint("cyan", "LOW")}[finding.confidence]
        lines.append(
            f"#{finding.index}  {colors.paint('bold', finding.parameter)}  "
            f"[{band_color} score {finding.score}/100]"
        )
        lines.append(f"   {'Host':<10}  {finding.host}")
        lines.append(f"   {'Source':<10}  {finding.source_type}"
                     f" ({truncate(encode_display(finding.source_label), 60)})")
        lines.append(f"   {'Request':<10}  {finding.method} {truncate(encode_display(finding.resource), 110)}")
        lines.append(f"   {'Location':<10}  {finding.location}")
        lines.append(f"   {'Rule':<10}  {finding.rule}")
        if finding.occurrences > 1:
            lines.append(f"   {'Repeats':<10}  {finding.occurrences} occurrence(s)")
        if report.show_values:
            shown = truncate(encode_display(finding.value or ""), 120)
            lines.append(f"   {'Value':<10}  {shown if shown else '<empty>'}")
        else:
            lines.append(
                f"   {'Value':<10}  {colors.paint('grey', '<hidden>')} "
                f"(use --show-values to display)"
            )
        lines.append(f"   {'Why':<10}rule(s) and evidence:")
        for reason in finding.reasons:
            lines.append(f"     - {truncate(encode_display(reason), 140)}")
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
        },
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
    if output_format == FORMAT_JSON:
        return render_json(report)
    if output_format == FORMAT_CSV:
        return render_csv(report)
    if output_format == FORMAT_SARIF:
        return render_sarif(report)
    return render_text(report, colors)


# ---------------------------------------------------------------------------
# Banner
# ---------------------------------------------------------------------------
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
