"""Command-line interface for PathScope.

Exit codes (documented in ``--help`` and the README):

  0    analysis completed, no candidates found
  1    analysis completed, candidates found (only with --fail-on-findings)
  2    usage error, unreadable input, invalid configuration, or no usable input
  3    internal error while producing a report
  130  interrupted with Ctrl-C

The CLI never opens a socket. Input is read from arguments, local files or
stdin only.
"""

from __future__ import annotations

import argparse
import json
import os
import sys
from typing import Optional, Sequence

from . import (
    GITHUB_URL,
    INSTAGRAM_URL,
    PROGRAM,
    SUPPORT_URL,
    __version__,
)
from .presets import (
    PRESET_NAMES,
    STARTER_CONFIGS,
    describe_presets,
    resolve_preset,
)
from . import presets as presets_module
from . import assign as assign_module
from . import attest as attest_module
from . import audit as audit_module
from . import completion as completion_module
from . import impact as impact_module
from . import ledgermerge as ledgermerge_module
from . import precision as precision_module
from . import query as query_module
from . import scorechange as scorechange_module
from . import simulate as simulate_module
from . import waivers as waivers_module
from . import families as families_module
from . import openapi as openapi_module
from . import prcomment as prcomment_module
from . import queue as queue_module
from . import redact as redact_module
from . import sampling as sampling_module
from . import scope as scope_module
from . import shadow as shadow_module
from . import tickets as tickets_module
from dataclasses import replace
from .naming import describe_languages, parse_languages
from . import ci as ci_module
from .config import Config, ConfigError, describe_schema, load_config, merge_ignore
from .policy import PolicyError, Policy, evaluate as evaluate_policy, load_policy, parse_inline_policy, starter_policy
from .detector import (
    DEFAULT_MIN_SCORE,
    AnalysisOptions,
    Baseline,
    analyze_requests,
    apply_baseline,
    summarize,
)
from .heuristics import analyze_parameter
from .report import (
    FORMAT_CSV,
    FORMAT_HTML,
    FORMAT_JSON,
    FORMAT_JUNIT,
    FORMAT_MARKDOWN,
    FORMAT_SARIF,
    FORMAT_TEXT,
    FORMATS,
    Palette,
    render,
    render_banner,
    render_text,
    render_explanation,
    supports_color,
)
from .progress import NullProgress, Progress
from .rules import (
    RuleBook,
    RuleError,
    format_rule_table,
    load_rule_overrides,
    normalize_rule_id,
)
from .valueshape import describe_shapes
from . import analytics as analytics_module
from . import history as history_module
from . import ledger as ledger_module
from . import playbooks as playbooks_module
from . import scrub as scrub_module
from . import bundle as bundle_module
from . import stream as stream_module
from . import tui as tui_module
from . import capturediff as capturediff_module
from . import calibrate as calibrate_module
from . import extractor as extractor_module
from . import project as project_module
from . import termpacks as termpacks_module
from .sources import (
    INPUT_FORMAT_AUTO,
    INPUT_FORMATS,
    InputError,
    LoadResult,
    load_file,
    load_stdin,
    make_url_requests,
)
from .textutil import MAX_DECODE_PASSES
from .writers import (
    SUPPORTED_EXTENSIONS,
    render_html_interactive,
    write_report,
    writer_supports_interactive,
)

EXIT_OK = 0
EXIT_FINDINGS = 1
EXIT_USAGE = 2
EXIT_INTERNAL = 3
EXIT_INTERRUPTED = 130

#: ``--format`` accepts both input selectors and output formats, because the
#: specification uses the same flag for ``--format har`` and ``--format json``.
FORMAT_CHOICES = tuple(dict.fromkeys(INPUT_FORMATS + FORMATS))


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="path_detector.py",
        description=(
            "PathScope: passive, offline triage of URL and request parameters "
            "that may be worth reviewing for path-traversal risk. Findings are "
            "heuristic candidates for manual review, never proof of a "
            "vulnerability. No requests are made and no values are sent."
        ),
        epilog=(
            "examples:\n"
            "  python3 path_detector.py --url 'https://example.test/view?file=report.pdf'\n"
            "  python3 path_detector.py -i urls.txt\n"
            "  python3 path_detector.py -i capture.har --format json\n"
            "  cat urls.txt | python3 path_detector.py --format sarif\n"
            "  python3 path_detector.py -i capture.har --ignore-param image\n"
            "  python3 path_detector.py -i urls.txt --fail-on-findings\n"
            "\n"
            "note: --format selects a HAR/URLs *input* for har/urls/auto and a\n"
            "      report *output* for text/json/csv/sarif. Use --input-format or\n"
            "      --output-format to set both in one run.\n"
            "\n"
            "exit codes:\n"
            "  0 no candidates   1 candidates with --fail-on-findings, or a\n"
            "                    failed --policy   2 usage/input error\n"
            "  3 internal error   130 interrupted   (--self-test: 1 on failure)\n"
            "\n"
            "presets (--preset):\n"
            + "\n".join(describe_presets())
            + "\n\nconfiguration file (--config FILE, JSON, literal terms only):\n"
            + "\n".join(describe_schema())
            + "\n\nlinks (displayed only, never opened):\n"
            f"  GitHub:    {GITHUB_URL}\n"
            f"  Instagram: {INSTAGRAM_URL}\n"
            f"  Support:   {SUPPORT_URL}\n"
        ),
        formatter_class=argparse.RawDescriptionHelpFormatter,
        add_help=False,
        allow_abbrev=False,
    )
    parser.add_argument(
        "-h", "--help", action="help", help="show this help message and exit"
    )
    parser.add_argument(
        "--version", action="version", version=f"{PROGRAM} {__version__}"
    )

    source = parser.add_argument_group("input (sources are merged and de-duplicated)")
    source.add_argument(
        "--url",
        action="append",
        default=[],
        metavar="URL",
        help="URL to analyze; repeat for multiple URLs. Quote URLs containing '&'.",
    )
    source.add_argument(
        "-i",
        "--input",
        action="append",
        default=[],
        metavar="FILE",
        help="read URLs (one per line) or a local HAR 1.2 file; may be repeated; "
        "'-' reads stdin",
    )
    source.add_argument(
        "--format",
        dest="format",
        choices=FORMAT_CHOICES,
        default=None,
        metavar="{auto,urls,har,text,json,csv,sarif,junit}",
        help="input selector (har/urls/auto) or output format (text/json/csv/sarif)",
    )
    source.add_argument(
        "--input-format",
        choices=INPUT_FORMATS,
        default=None,
        metavar="{auto,urls,har,...}",
        help="force the input format for files and stdin (default: auto-detect): "
        + ",".join(INPUT_FORMATS),
    )

    output = parser.add_argument_group("output")
    output.add_argument(
        "--output-format",
        choices=FORMATS,
        default=None,
        metavar="{text,json,csv,sarif,markdown,html,junit}",
        help="report format written to stdout (default: text)",
    )
    output.add_argument(
        "--json",
        action="store_true",
        help="shorthand for --output-format json",
    )
    output.add_argument(
        "--show-values",
        action="store_true",
        help="reveal parameter values; hidden by default because they may hold secrets",
    )
    output.add_argument(
        "--no-color",
        action="store_true",
        help="disable ANSI colour even on a terminal (NO_COLOR is also honoured)",
    )
    output.add_argument(
        "--no-banner",
        action="store_true",
        help="do not print the startup banner and links",
    )
    output.add_argument(
        "-q",
        "--quiet",
        action="store_true",
        help="suppress warnings and the stderr summary (stdout is unaffected)",
    )
    output.add_argument(
        "--save-report",
        metavar="FILE",
        help="also write a standalone Markdown (.md) or HTML (.html) report",
    )
    output.add_argument(
        "--interactive",
        action="store_true",
        help="with an HTML --save-report, add sorting, filtering and review "
        "checkboxes (stored in this browser only)",
    )
    output.add_argument(
        "--progress",
        action="store_true",
        help="show phase progress on stderr (stdout stays machine-readable)",
    )
    output.add_argument(
        "--stats",
        action="store_true",
        help="print parse/analyze timings and counts to stderr (and JSON)",
    )
    output.add_argument(
        "--github-annotations",
        action="store_true",
        help="print GitHub Actions ::warning/::notice annotations on stdout",
    )
    output.add_argument(
        "--top",
        type=int,
        default=0,
        metavar="N",
        help="only show the N highest-scoring candidates in text output (0 = all)",
    )
    output.add_argument(
        "--group-by",
        choices=("none", "host", "rule", "confidence", "location"),
        default="none",
        help="group text output by a field (default: none)",
    )
    output.add_argument(
        "--summary-only",
        action="store_true",
        help="print only the summary line and a per-confidence table",
    )

    tuning = parser.add_argument_group("detection and configuration")
    tuning.add_argument(
        "--preset",
        choices=tuple(PRESET_NAMES) + ("strict", "high", "default", "loud", "broad"),
        default=None,
        help="reporting posture: minimal (>=50, no weak names), balanced (>=25), "
        "noisy (>=10); aliases: strict/high, default, loud/broad",
    )
    tuning.add_argument(
        "--baseline",
        metavar="FILE",
        help="previous PathScope JSON report; mark its findings as known",
    )
    tuning.add_argument(
        "--show-known",
        action="store_true",
        help="with --baseline/--suppress, still list already-known candidates",
    )
    tuning.add_argument(
        "--suppress",
        metavar="FILE",
        help="JSON list of reviewed fingerprints (with optional notes) to hide",
    )
    tuning.add_argument(
        "--mark-reviewed",
        metavar="FILE",
        help="write reviewed fingerprints (with --baseline notes) to FILE",
    )
    tuning.add_argument(
        "--explain",
        metavar="PARAM",
        help="print the scoring trace for one parameter name and exit",
    )
    tuning.add_argument(
        "--explain-value",
        metavar="VALUE",
        default="",
        help="value to score with --explain (treated as an inert string)",
    )
    tuning.add_argument(
        "--init-config",
        metavar="FILE",
        help="write a starter configuration (requires --preset, default balanced) and exit",
    )
    tuning.add_argument(
        "--ignore-param",
        action="append",
        default=[],
        metavar="NAME",
        help="ignore a parameter name entirely; may be repeated",
    )
    tuning.add_argument(
        "--config",
        metavar="FILE",
        help="JSON configuration with extra name terms, ignored names and defaults",
    )
    tuning.add_argument(
        "--min-score",
        type=int,
        default=None,
        metavar="N",
        help=f"report parameters scoring at least N (0-100, default: {DEFAULT_MIN_SCORE})",
    )
    tuning.add_argument(
        "--max-decode-passes",
        type=int,
        default=None,
        metavar="N",
        help=f"maximum percent-decoding passes per value (0-5, default: {MAX_DECODE_PASSES})",
    )

    behaviour = parser.add_argument_group("behaviour")
    behaviour.add_argument(
        "--fail-on-findings",
        action="store_true",
        help="exit 1 when candidates are found (useful in CI); 0 when none are",
    )
    behaviour.add_argument(
        "--watch",
        metavar="FILE",
        help="re-analyze FILE whenever it changes and print only new candidates "
        "(Ctrl-C to stop)",
    )
    behaviour.add_argument(
        "--interval",
        type=float,
        default=2.0,
        metavar="SECONDS",
        help="polling interval for --watch (default: 2)",
    )

    rules_group = parser.add_argument_group("rules and tuning")
    rules_group.add_argument(
        "--list-rules",
        action="store_true",
        help="print every rule with its effective weight and exit",
    )
    rules_group.add_argument(
        "--rules",
        metavar="FILE",
        help="JSON weight overrides, e.g. {\"weights\": {\"name-exact\": 30}, "
        "\"disable\": [\"name-weak\"]}",
    )
    rules_group.add_argument(
        "--disable-rule",
        action="append",
        default=[],
        metavar="RULE",
        help="remove a rule from scoring; may be repeated (see --list-rules)",
    )
    rules_group.add_argument(
        "--name-lang",
        metavar="LIST",
        default=None,
        help="term packs: de,es,fr,pt,it,nl, auto (all) or off (default: off)",
    )
    rules_group.add_argument(
        "--no-fold",
        action="store_true",
        help="disable diacritic/compatibility folding of parameter names",
    )
    rules_group.add_argument(
        "--no-demote",
        action="store_true",
        help="disable value-shape demotion (UUID/hash/JWT/base64/email/IP/scalar)",
    )
    rules_group.add_argument(
        "--dedupe-by",
        choices=("path", "param", "none"),
        default="path",
        help="collapse repeated findings by path (default), by parameter name, or not at all",
    )
    rules_group.add_argument(
        "--max-entries",
        type=int,
        default=0,
        metavar="N",
        help="analyze at most N input entries (0 = unlimited)",
    )

    ci_group = parser.add_argument_group("CI integration")
    ci_group.add_argument(
        "--policy",
        metavar="FILE|JSON",
        help="policy file (max_high/max_medium/max_low/max_total/min_score/...) "
        "or inline JSON; exit 1 when violated",
    )
    ci_group.add_argument(
        "--init-policy",
        metavar="FILE",
        help="write a starter policy file and exit",
    )
    ci_group.add_argument(
        "--self-test",
        action="store_true",
        help="run built-in environment checks and exit (1 if any fail)",
    )

    review = parser.add_argument_group("review workflow")
    review.add_argument(
        "--doctor",
        action="store_true",
        help="check this installation (interpreter, sqlite, zip, TUI) and exit",
    )
    review.add_argument(
        "--tui",
        action="store_true",
        help="open an interactive terminal reviewer (needs a real terminal)",
    )
    review.add_argument(
        "--ledger",
        metavar="FILE",
        help="SQLite review ledger: hides reviewed fingerprints and stores an audit trail",
    )
    review.add_argument(
        "--ledger-mark-all",
        action="store_true",
        help="record every candidate in --ledger with --ledger-status",
    )
    review.add_argument(
        "--ledger-status",
        choices=("reviewed", "accepted", "false-positive", "resolved"),
        default="reviewed",
        # NOTE: default None in ``_USER_SET``; argparse fills "reviewed".
        help="status recorded when marking (default: reviewed)",
    )
    review.add_argument(
        "--reviewer",
        metavar="NAME",
        default="",
        help="name recorded in the ledger audit trail (default: $USER)",
    )
    review.add_argument(
        "--review-note",
        metavar="TEXT",
        default="",
        help="note recorded with --mark-reviewed/--ledger-status",
    )
    review.add_argument(
        "--ledger-query",
        metavar="TEXT",
        help="filter ledger reviews by host, parameter, rule or status and exit",
    )
    review.add_argument(
        "--ledger-export",
        metavar="FILE",
        help="write the ledger as a --baseline compatible JSON file and exit",
    )
    review.add_argument(
        "--import-ledger",
        metavar="FILE",
        help="import a 2.1 flat JSON ledger into --ledger and exit",
    )

    insight = parser.add_argument_group("analysis and reporting extras")
    insight.add_argument(
        "--dashboard",
        action="store_true",
        help="print score distribution, percentiles, coverage gaps and frequency",
    )
    insight.add_argument(
        "--inventory",
        action="store_true",
        help="list endpoints by number of distinct parameters",
    )
    insight.add_argument(
        "--correlate",
        action="store_true",
        help="show the parameter x host matrix, shared parameters and chains",
    )
    insight.add_argument(
        "--playbook",
        metavar="FILE",
        help="write a Markdown remediation guide for this run",
    )
    insight.add_argument(
        "--list-playbooks",
        action="store_true",
        help="list the remediation playbooks and exit",
    )
    insight.add_argument(
        "--history",
        metavar="FILE",
        help="append this run to a JSON history file (values are never stored)",
    )
    insight.add_argument(
        "--trend",
        metavar="FILE",
        help="analyse a JSON history file and print the trend, then exit",
    )
    scrub_group = insight.add_mutually_exclusive_group()
    scrub_group.add_argument(
        "--scrub",
        action="store_true",
        help="redact credential-shaped values when --show-values is used",
    )
    scrub_group.add_argument(
        "--no-scrub",
        action="store_true",
        help="never redact values (bundle exports still scrub)",
    )
    insight.add_argument(
        "--bundle",
        metavar="FILE",
        help="write a reproducible, scrubbed support bundle (.zip)",
    )
    insight.add_argument(
        "--inspect-bundle",
        metavar="FILE",
        help="print the manifest of a bundle written by --bundle and exit",
    )
    insight.add_argument(
        "--stream",
        action="store_true",
        help="read stdin line by line with bounded memory (URL lists and recon)",
    )
    insight.add_argument(
        "--stream-batch",
        type=int,
        default=200,
        metavar="N",
        help="report every N streamed requests (default: 200)",
    )
    insight.add_argument(
        "--stream-json",
        action="store_true",
        help="with --stream, emit one JSON object per batch instead of text",
    )

    project_group = parser.add_argument_group("project and workflow")
    project_group.add_argument(
        "--diff-capture",
        metavar="FILE",
        help="compare -i/--input against an earlier capture and show what changed",
    )
    project_group.add_argument(
        "--diff-json",
        action="store_true",
        help="with --diff-capture, emit the diff as JSON instead of text",
    )
    project_group.add_argument(
        "--extract",
        metavar="FILE",
        action="append",
        default=[],
        help="extract endpoint strings from a local HTML/JS file and analyse them "
             "(repeatable; nothing is fetched)",
    )
    project_group.add_argument(
        "--extract-host",
        metavar="HOST",
        help="resolve relative URLs in --extract files against this host",
    )
    project_group.add_argument(
        "--extract-all-hosts",
        action="store_true",
        help="keep endpoints on every host found in --extract files (default: own origin)",
    )
    project_group.add_argument(
        "--value-stats",
        action="store_true",
        help="profile value lengths/encoding/entropy without printing any value",
    )
    project_group.add_argument(
        "--rule-coverage",
        action="store_true",
        help="show which rules fired and which stayed silent on this input",
    )
    project_group.add_argument(
        "--terms",
        metavar="FILE",
        action="append",
        default=[],
        help="load extra literal terms from a term pack (repeatable)",
    )
    project_group.add_argument(
        "--init-terms",
        metavar="FILE",
        help="write a starter term pack and exit",
    )
    project_group.add_argument(
        "--list-terms",
        metavar="FILE",
        action="append",
        default=[],
        help="validate term pack(s) and print a summary, then exit",
    )
    project_group.add_argument(
        "--compare-presets",
        action="store_true",
        help="show how minimal/balanced/noisy classify the same candidates",
    )
    project_group.add_argument(
        "--calibrate",
        action="store_true",
        help="recommend a --min-score from accepted vs false-positive ledger reviews",
    )
    project_group.add_argument(
        "--ledger-scores",
        action="store_true",
        help="print the score distribution of the ledger reviews and exit",
    )
    project_group.add_argument(
        "--ledger-expire",
        metavar="DURATION",
        help="expiry for reviews written this run (30d/12h/2w, or 'none')",
    )
    project_group.add_argument(
        "--ledger-stale",
        action="store_true",
        help="list expired reviews and exit (nothing is changed)",
    )
    project_group.add_argument(
        "--ledger-refresh",
        action="store_true",
        help="clear the expiry on every stale review (audited) and exit",
    )
    project_group.add_argument(
        "--policy-include-reviewed",
        action="store_true",
        help="let --policy fail on findings already reviewed in the ledger",
    )
    project_group.add_argument(
        "--show-project",
        action="store_true",
        help="show the discovered .pathscope/project.json and what it supplies, then exit",
    )
    project_group.add_argument(
        "--init-project",
        metavar="DIR",
        help="write DIR/.pathscope/project.json and exit",
    )
    project_group.add_argument(
        "--no-project",
        action="store_true",
        help="ignore any .pathscope/project.json above the working directory",
    )

    v26 = parser.add_argument_group("governance and rule tuning")
    v26.add_argument(
        "--waivers",
        metavar="FILE",
        action="append",
        default=[],
        help="load committable JSON waivers (repeatable)",
    )
    v26.add_argument(
        "--init-waivers",
        metavar="FILE",
        help="write a starter waiver file and exit",
    )
    v26.add_argument(
        "--list-waivers",
        action="store_true",
        help="show the loaded waivers, what each matched, and then continue",
    )
    v26.add_argument(
        "--suppression-audit",
        action="store_true",
        help="report dead, overbroad and expired suppressions",
    )
    v26.add_argument(
        "--audit-json",
        action="store_true",
        help="with --suppression-audit, emit JSON",
    )
    v26.add_argument(
        "--rule-precision",
        action="store_true",
        help="precision per rule from labelled ledger reviews, then exit",
    )
    v26.add_argument(
        "--rule-impact",
        action="store_true",
        help="how much each rule contributes to what is reported",
    )
    v26.add_argument(
        "--simulate",
        metavar="CHANGES",
        help="re-analyse under hypothetical weights, e.g. 'name-weak=-10,x=off'",
    )
    v26.add_argument(
        "--simulate-json",
        action="store_true",
        help="with --simulate, emit JSON instead of text",
    )
    v26.add_argument(
        "--explain-diff",
        metavar="OLD.json",
        action="append",
        default=[],
        help="with a second report, explain which scores moved and why; then exit",
    )
    v26.add_argument(
        "--where",
        metavar="EXPR",
        help="filter findings, e.g. 'score > 60 and confidence = high'",
    )
    v26.add_argument(
        "--where-json",
        action="store_true",
        help="with --where, emit the filtered findings as JSON and exit",
    )
    v26.add_argument(
        "--attest",
        metavar="FILE",
        help="write a JSON digest of inputs, settings and output",
    )
    v26.add_argument(
        "--verify-attest",
        metavar="FILE",
        help="check a report against an attestation",
    )
    v26.add_argument(
        "--assign-owners",
        metavar="LIST",
        help="split open work across owners, e.g. alice,bob,carol",
    )
    v26.add_argument(
        "--assign-by",
        choices=("host", "path", "parameter", "rule", "foundry"),
        default="host",
        help="stratum for --assign-owners (default: host)",
    )
    v26.add_argument(
        "--assign-dir",
        metavar="DIR",
        help="write one Markdown worklist per owner into DIR",
    )
    v26.add_argument(
        "--ledger-merge",
        metavar="OTHER",
        help="plan a merge of OTHER into --ledger (dry run unless --merge-apply)",
    )
    v26.add_argument(
        "--merge-apply",
        action="store_true",
        help="with --ledger-merge, actually write the merge",
    )
    v26.add_argument(
        "--merge-prefer",
        choices=("newer", "left", "right"),
        default="newer",
        help="which side wins a status conflict (default: newer)",
    )
    v26.add_argument(
        "--merge-json",
        action="store_true",
        help="with --ledger-merge, emit the plan as JSON",
    )

    v25 = parser.add_argument_group("review workflow and safe sharing")
    v25.add_argument(
        "--cluster",
        action="store_true",
        help="collapse candidates into path families and review once per shape",
    )
    v25.add_argument(
        "--queue",
        action="store_true",
        help="print unreviewed work ordered by score, novelty and leverage",
    )
    v25.add_argument(
        "--queue-limit",
        type=int,
        default=20,
        metavar="N",
        help="items to show with --queue (default 20; 0 for all)",
    )
    v25.add_argument(
        "--queue-all",
        action="store_true",
        help="with --queue, include known and reviewed candidates",
    )
    v25.add_argument(
        "--policy-shadow",
        metavar="FILE",
        action="append",
        default=[],
        help="evaluate a proposed policy without failing the build (repeatable)",
    )
    v25.add_argument(
        "--sample",
        type=int,
        default=0,
        metavar="N",
        help="analyse a deterministic subset of N requests (0 = everything)",
    )
    v25.add_argument(
        "--sample-seed",
        type=int,
        default=sampling_module.DEFAULT_SEED,
        metavar="K",
        help="seed for --sample; the same seed always selects the same subset",
    )
    v25.add_argument(
        "--sample-by",
        choices=("host", "source", "none"),
        default="host",
        help="stratum for --sample (default: host)",
    )
    v25.add_argument(
        "--scope-file",
        metavar="FILE",
        help="JSON file declaring in-scope and out-of-scope hosts",
    )
    v25.add_argument(
        "--init-scope",
        metavar="FILE",
        help="write a starter scope file and exit",
    )
    v25.add_argument(
        "--openapi",
        metavar="FILE",
        help="compare findings against a local OpenAPI/Swagger JSON file",
    )
    v25.add_argument(
        "--openapi-json",
        action="store_true",
        help="with --openapi, emit the comparison as JSON",
    )
    v25.add_argument(
        "--export-ticket",
        metavar="DIR",
        help="write one Markdown work item per family (or candidate) into DIR",
    )
    v25.add_argument(
        "--ticket-per-candidate",
        action="store_true",
        help="with --export-ticket, one ticket per candidate instead of per family",
    )
    v25.add_argument(
        "--ticket-limit",
        type=int,
        default=0,
        metavar="N",
        help="with --export-ticket, write at most N tickets (0 = all)",
    )
    v25.add_argument(
        "--pr-comment",
        metavar="FILE",
        help="write a compact Markdown summary suitable for a pull-request comment",
    )
    v25.add_argument(
        "--run-id",
        metavar="TEXT",
        help="identifier written into --pr-comment so a CI job can update in place",
    )
    v25.add_argument(
        "--pr-rows",
        type=int,
        default=prcomment_module.DEFAULT_ROWS,
        metavar="N",
        help="table rows in --pr-comment (default 10)",
    )
    v25.add_argument(
        "--redact-hosts",
        action="store_true",
        help="replace every host with a stable pseudonym in all outputs",
    )
    v25.add_argument(
        "--redact-key",
        metavar="SECRET",
        help="key for --redact-hosts so pseudonyms are stable across runs",
    )
    v25.add_argument(
        "--redact-prefix",
        default=redact_module.PREFIX,
        metavar="TEXT",
        help="prefix for --redact-hosts pseudonyms (default: host-)",
    )
    v25.add_argument(
        "--redact-length",
        type=int,
        default=redact_module.LENGTH,
        metavar="N",
        help="hex characters in --redact-hosts pseudonyms (default 8)",
    )
    v25.add_argument(
        "--completion",
        metavar="SHELL",
        help="print a shell completion script generated from this parser and exit",
    )
    return parser


def resolve_formats(args: argparse.Namespace) -> None:
    """Map ``--format``/``--json`` onto the explicit input and output formats."""
    args.input_format = args.input_format or INPUT_FORMAT_AUTO
    args.output_format = args.output_format or FORMAT_TEXT

    if args.format in INPUT_FORMATS:
        args.input_format = args.format
    elif args.format in FORMATS:
        args.output_format = args.format

    if args.json:
        args.output_format = FORMAT_JSON


def _handle_init_config(args: argparse.Namespace, stderr) -> int:
    """--init-config: write a starter configuration and exit."""
    preset = resolve_preset(args.preset) if args.preset else resolve_preset("balanced")
    if preset is None:  # pragma: no cover - argparse restricts choices
        print("error: unknown preset", file=stderr)
        return EXIT_USAGE
    path = args.init_config
    if os.path.exists(path):
        print(f"error: refusing to overwrite existing file '{path}'", file=stderr)
        return EXIT_USAGE
    try:
        with open(path, "w", encoding="utf-8", newline="\n") as handle:
            handle.write(STARTER_CONFIGS[preset.name])
    except OSError as exc:
        print(f"error: cannot write '{path}': {exc.strerror or exc}", file=stderr)
        return EXIT_USAGE
    print(f"wrote starter configuration for preset '{preset.name}' to {path}", file=stderr)
    return EXIT_OK


def _load_baseline(path: str, stderr):
    """Load a baseline or suppression file. Returns (Baseline|None, code)."""
    try:
        with open(path, "r", encoding="utf-8-sig") as handle:
            payload = json.load(handle)
    except OSError as exc:
        print(f"error: cannot read '{path}': {exc.strerror or exc}", file=stderr)
        return None, EXIT_USAGE
    except json.JSONDecodeError as exc:
        print(f"error: '{path}' is not valid JSON: {exc.msg}", file=stderr)
        return None, EXIT_USAGE
    try:
        return Baseline.from_payload(payload, source=path), EXIT_OK
    except ValueError as exc:
        print(f"error: '{path}' is not a usable baseline/suppression file: {exc}", file=stderr)
        return None, EXIT_USAGE


def _read_mark_reviewed(path: str) -> dict:
    """Existing reviewed ledger (fingerprint -> note). Empty when absent."""
    try:
        with open(path, "r", encoding="utf-8-sig") as handle:
            payload = json.load(handle)
    except (OSError, ValueError):
        return {}
    entries = payload.get("suppressions") if isinstance(payload, dict) else None
    if not isinstance(entries, list):
        return {}
    ledger = {}
    for entry in entries:
        if isinstance(entry, dict) and isinstance(entry.get("fingerprint"), str):
            note = entry.get("note")
            ledger[entry["fingerprint"]] = note if isinstance(note, str) else ""
    return ledger


def _write_reviewed(path: str, ledger: dict, stderr) -> int:
    payload = {
        "tool": PROGRAM,
        "version": __version__,
        "note": (
            "Reviewed PathScope fingerprints. Use with --suppress FILE to hide "
            "them from future runs."
        ),
        "suppressions": [
            {"fingerprint": fp, "note": note}
            for fp, note in sorted(ledger.items())
        ],
    }
    try:
        with open(path, "w", encoding="utf-8", newline="\n") as handle:
            json.dump(payload, handle, indent=2)
            handle.write("\n")
    except OSError as exc:
        print(f"error: cannot write '{path}': {exc.strerror or exc}", file=stderr)
        return EXIT_USAGE
    print(f"reviewed {len(ledger)} fingerprint(s) written to {path}", file=stderr)
    return EXIT_OK


def _apply_preset_and_config(args: argparse.Namespace):
    """Resolve preset -> config file -> CLI overrides. Returns (Config, error)."""
    config = Config()
    preset = resolve_preset(args.preset)
    if preset is not None:
        config = preset.apply(config)

    file_config = Config()
    if args.config:
        try:
            file_config = load_config(args.config)
        except ConfigError as exc:
            return None, str(exc)
        # A preset chosen on the command line is a base; file values win,
        # except for CLI flags which are applied further down.
        if preset is not None:
            config = preset.apply(config)
        config = _merge_config(config, file_config)

    # CLI flags always win.
    if args.min_score is not None:
        config.min_score = args.min_score
        config.explicit = frozenset(set(config.explicit) | {"min_score"})
    if args.max_decode_passes is not None:
        config.max_decode_passes = args.max_decode_passes
        config.explicit = frozenset(set(config.explicit) | {"max_decode_passes"})
    return config, None


def _merge_config(base: Config, overlay: Config) -> Config:
    """Overlay a file config on a preset base (file values win)."""
    terms = list(dict.fromkeys(list(base.name_terms) + list(overlay.name_terms)))
    ignored = list(dict.fromkeys(list(base.ignore_params) + list(overlay.ignore_params)))
    languages = (
        list(dict.fromkeys(list(base.name_lang) + list(overlay.name_lang)))
        if overlay.is_explicit("name_lang")
        else list(base.name_lang)
    )
    return Config(
        name_terms=terms,
        ignore_params=ignored,
        name_lang=languages,
        fold_names=(
            overlay.fold_names if overlay.is_explicit("fold_names") else base.fold_names
        ),
        demote_shapes=(
            overlay.demote_shapes
            if overlay.is_explicit("demote_shapes")
            else base.demote_shapes
        ),
        min_score=overlay.min_score if overlay.is_explicit("min_score") else base.min_score,
        max_decode_passes=(
            overlay.max_decode_passes
            if overlay.is_explicit("max_decode_passes")
            else base.max_decode_passes
        ),
        weak_names=(
            overlay.weak_names if overlay.is_explicit("weak_names") else base.weak_names
        ),
        show_values=(
            overlay.show_values if overlay.is_explicit("show_values") else base.show_values
        ),
        source=overlay.source or base.source,
        extends=overlay.extends or base.extends,
        explicit=frozenset(set(base.explicit) | set(overlay.explicit)),
    )


def _explain(
    argv: argparse.Namespace,
    config: Config,
    stdout,
    stderr,
    book: Optional[RuleBook] = None,
) -> int:
    """--explain: show the scoring trace for one parameter name."""
    name = argv.explain
    min_score = config.min_score
    book = book or RuleBook.default()
    analysis = analyze_parameter(
        name,
        getattr(argv, "explain_value", "") or "",
        max_decode_passes=config.max_decode_passes,
        extra_terms=tuple(config.merged_terms()),
        ignore=tuple(config.merged_ignore()),
        min_score=0,
        weak_names=config.weak_names,
        book=book,
        languages=tuple(config.name_lang),
        fold=config.fold_names,
        demote=config.demote_shapes,
    )
    colors = Palette(supports_color(stdout) and not argv.no_color)
    print(
        f"Preset/config: threshold {min_score}, max decode passes "
        f"{config.max_decode_passes}, weak names {'on' if config.weak_names else 'off'}",
        file=stdout,
    )
    print(
        f"Rules: {book.source or 'defaults'}"
        + (f"; {len(book.disabled)} disabled" if book.disabled else "")
        + (f"; {', '.join(book.overridden())} overridden" if book.overridden() else ""),
        file=stdout,
    )
    print(
        "Name layer: fold="
        + ("on" if config.fold_names else "off")
        + ", langs="
        + (",".join(config.name_lang) if config.name_lang else "en")
        + "; value demotion="
        + ("on" if config.demote_shapes else "off"),
        file=stdout,
    )
    print(render_explanation(analysis, colors, name=name), file=stdout)
    if analysis.score >= min_score:
        print(f"\nAt the current threshold ({min_score}) this parameter WOULD be reported.",
              file=stdout)
    else:
        print(
            f"\nAt the current threshold ({min_score}) this parameter would NOT be reported "
            f"(score {analysis.score}).",
            file=stdout,
        )
    if not getattr(argv, "explain_value", ""):
        print("Tip: add --explain-value VALUE to see value rules score too.", file=stdout)
    return EXIT_OK


def _print_banner(stream, no_banner: bool, no_color: bool) -> None:
    if no_banner:
        return
    palette = Palette(supports_color(stream) and not no_color)
    print(render_banner(palette), file=stream)
    print("", file=stream)


def _read_stdin() -> str:
    try:
        return sys.stdin.read()
    except (OSError, ValueError):  # pragma: no cover - exotic stdin
        return ""


def stdin_is_pipe() -> bool:
    try:
        return sys.stdin is not None and not sys.stdin.isatty()
    except Exception:  # pragma: no cover - defensive
        return False


def collect_inputs(
    args: argparse.Namespace,
    stdin_text: Optional[str],
) -> LoadResult:
    """Merge ``--url``, ``-i/--input`` and piped stdin into one :class:`LoadResult`.

    Raises :class:`InputError` for unreadable or malformed files; recoverable
    per-line problems become warnings instead of exceptions.
    """
    result = LoadResult()
    result.extend(make_url_requests(args.url))

    for path in args.input:
        if path == "-":
            if stdin_text is None:
                raise InputError("--input '-' was requested but stdin is empty or a terminal")
            result.extend(load_stdin(stdin_text, args.input_format))
            stdin_text = None
            continue
        result.extend(load_file(path, args.input_format))

    # Auto-piped stdin is used only when no other source was given.
    if stdin_text is not None and not args.url and not args.input:
        result.extend(load_stdin(stdin_text, args.input_format))

    unique = LoadResult(warnings=list(result.warnings), skipped=result.skipped)
    seen = set()
    for request in result.requests:
        key = request.dedupe_key
        if key in seen:
            continue
        seen.add(key)
        unique.requests.append(request)
    return unique


def _build_options(args, config: Config, book: RuleBook) -> "object":
    """Translate parsed arguments + config into AnalysisOptions."""
    return AnalysisOptions(
        min_score=config.min_score,
        max_decode_passes=config.max_decode_passes,
        extra_terms=tuple(config.merged_terms()),
        ignore_params=tuple(merge_ignore(args.ignore_param, config)),
        show_values=bool(args.show_values or config.show_values),
        weak_names=config.weak_names,
        book=book,
        name_lang=tuple(config.name_lang),
        fold_names=config.fold_names,
        demote_shapes=config.demote_shapes,
        dedupe_by=args.dedupe_by,
        max_entries=args.max_entries,
        measure=args.stats,
    )


def _resolve_rule_book(args, stderr):
    """Build the effective RuleBook. Returns (book, code)."""
    overrides = {}
    disabled = list(args.disable_rule or [])
    source = "defaults"
    if args.rules:
        try:
            weights, extra_disabled = load_rule_overrides(args.rules)
        except RuleError as exc:
            print(f"error: {exc}", file=stderr)
            return None, EXIT_USAGE
        overrides = weights
        disabled.extend(extra_disabled)
        source = args.rules
    try:
        book = RuleBook.with_overrides(
            overrides, [normalize_rule_id(name) for name in disabled], source=source
        )
    except RuleError as exc:
        print(f"error: {exc}", file=stderr)
        return None, EXIT_USAGE
    return book, EXIT_OK


def _resolve_policy(args, stderr):
    """Build the CI policy from --policy (file or inline JSON)."""
    if not args.policy:
        return None, EXIT_OK
    try:
        if os.path.exists(args.policy):
            return load_policy(args.policy), EXIT_OK
        if args.policy.lstrip().startswith("{"):
            return parse_inline_policy(args.policy), EXIT_OK
        raise PolicyError(f"policy file not found: {args.policy}")
    except PolicyError as exc:
        print(f"error: {exc}", file=stderr)
        return None, EXIT_USAGE


def _handle_init_policy(args, stderr) -> int:
    path = args.init_policy
    if os.path.exists(path):
        print(f"error: refusing to overwrite existing file '{path}'", file=stderr)
        return EXIT_USAGE
    try:
        with open(path, "w", encoding="utf-8", newline="\n") as handle:
            handle.write(starter_policy())
    except OSError as exc:
        print(f"error: cannot write '{path}': {exc.strerror or exc}", file=stderr)
        return EXIT_USAGE
    print(f"wrote starter CI policy to {path}", file=stderr)
    return EXIT_OK


def _handle_ledger_admin(args, stdout, stderr) -> int:
    """--ledger-query / --ledger-export / --import-ledger (no analysis)."""
    if not args.ledger:
        print("error: --ledger-query, --ledger-export and --import-ledger "
              "need --ledger FILE", file=stderr)
        return EXIT_USAGE
    try:
        ledger = ledger_module.open_ledger(args.ledger)
    except ledger_module.LedgerError as exc:
        print(f"error: {exc}", file=stderr)
        return EXIT_USAGE
    try:
        if args.import_ledger:
            try:
                with open(args.import_ledger, "r", encoding="utf-8-sig") as handle:
                    payload = json.load(handle)
            except OSError as exc:
                print(f"error: cannot read '{args.import_ledger}': "
                      f"{exc.strerror or exc}", file=stderr)
                return EXIT_USAGE
            except json.JSONDecodeError as exc:
                print(f"error: '{args.import_ledger}' is not valid JSON: {exc.msg}",
                      file=stderr)
                return EXIT_USAGE
            try:
                count = ledger.import_json_ledger(payload, reviewer=args.reviewer)
            except ledger_module.LedgerError as exc:
                print(f"error: {exc}", file=stderr)
                return EXIT_USAGE
            print(f"imported {count} review(s) into {args.ledger}", file=stderr)
            return EXIT_OK
        if args.ledger_export:
            payload = ledger.to_baseline_payload()
            try:
                with open(args.ledger_export, "w", encoding="utf-8", newline="\n") as handle:
                    json.dump(payload, handle, indent=2)
                    handle.write("\n")
            except OSError as exc:
                print(f"error: cannot write '{args.ledger_export}': "
                      f"{exc.strerror or exc}", file=stderr)
                return EXIT_USAGE
            print(
                f"exported {len(payload['suppressions'])} review(s) to "
                f"{args.ledger_export}",
                file=stderr,
            )
            return EXIT_OK
        # --ledger-query TEXT: substring match across the useful columns.
        needle = (args.ledger_query or "").strip().lower()
        reviews = [
            review
            for review in ledger.all_reviews()
            if not needle
            or needle in review.host.lower()
            or needle in review.parameter.lower()
            or needle in review.rule.lower()
            or needle in review.status.lower()
            or needle in review.reviewer.lower()
            or needle in review.note.lower()
            or needle in review.fingerprint.lower()
        ]
        print(render_ledger_query(reviews), file=stdout)
        return EXIT_OK
    finally:
        ledger.close()


def _reviewer_name(args) -> str:
    """Resolve --reviewer, falling back to the OS user without leaking it."""
    if args.reviewer:
        return args.reviewer
    return os.environ.get("USER") or os.environ.get("USERNAME") or ""


def _validate_float_interval(parser, args) -> None:
    if args.interval <= 0:
        parser.error("--interval must be a positive number of seconds")


def run(
    argv: Optional[Sequence[str]] = None,
    *,
    stdout=None,
    stderr=None,
    stdin_text: Optional[str] = None,
) -> int:
    """Programmatic entry point. Returns the process exit code."""
    stdout = stdout if stdout is not None else sys.stdout
    stderr = stderr if stderr is not None else sys.stderr
    argv_list = list(sys.argv[1:] if argv is None else argv)
    parser = build_parser()

    _print_banner(stderr, "--no-banner" in argv_list, "--no-color" in argv_list)

    args = parser.parse_args(argv_list)
    resolve_formats(args)
    quiet = args.quiet

    if args.completion:
        try:
            script = completion_module.render(args.completion, parser)
        except completion_module.CompletionError as exc:
            print(f"error: {exc}", file=stderr)
            return EXIT_USAGE
        stdout.write(script)
        return EXIT_OK
    progress = Progress(args.progress, stderr) if args.progress else NullProgress()

    # -- early exits -----------------------------------------------------
    if args.init_config:
        return _handle_init_config(args, stderr)
    if args.init_policy:
        return _handle_init_policy(args, stderr)
    if args.self_test:
        results = ci_module.run_selftest()
        print(ci_module.render_selftest(results), file=stdout)
        return EXIT_OK if all(entry["passed"] for entry in results) else EXIT_FINDINGS
    if args.doctor:
        results = ci_module.run_doctor()
        print(ci_module.render_doctor(results), file=stdout)
        return EXIT_OK if all(entry["passed"] for entry in results) else EXIT_FINDINGS
    if args.list_playbooks:
        print(f"{PROGRAM} remediation playbooks", file=stdout)
        for line in playbooks_module.describe_all():
            print(line, file=stdout)
        return EXIT_OK
    if args.trend:
        try:
            history_doc = history_module.load_history(args.trend)
        except history_module.HistoryError as exc:
            print(f"error: {exc}", file=stderr)
            return EXIT_USAGE
        print(render_trend(history_module.analyze_history(history_doc)), file=stdout)
        return EXIT_OK
    if args.inspect_bundle:
        try:
            manifest = bundle_module.read_manifest(args.inspect_bundle)
            members = bundle_module.list_bundle(args.inspect_bundle)
        except bundle_module.BundleError as exc:
            print(f"error: {exc}", file=stderr)
            return EXIT_USAGE
        print(f"{PROGRAM} bundle: {args.inspect_bundle}", file=stdout)
        for key in sorted(manifest):
            print(f"  {key:<22} {manifest[key]}", file=stdout)
        print(f"  {'members':<22} {', '.join(sorted(members))}", file=stdout)
        return EXIT_OK
    if (
        args.ledger_query is not None
        or args.ledger_export
        or args.import_ledger
    ):
        return _handle_ledger_admin(args, stdout, stderr)
    if args.init_terms:
        return _handle_init_terms(args, stderr)
    if args.list_terms:
        return _handle_list_terms(args, stdout, stderr)
    if args.init_project:
        return _handle_init_project(args, stderr)
    if args.init_scope:
        return _handle_init_scope(args, stderr)
    if args.init_waivers:
        return _handle_init_waivers(args, stderr)
    if args.rule_precision:
        return _handle_rule_precision(args, stdout, stderr)
    if args.explain_diff:
        return _handle_explain_diff(args, stdout, stderr)
    if args.ledger_merge:
        return _handle_ledger_merge(args, stdout, stderr)
    if args.show_project:
        return _handle_show_project(args, stdout, stderr)
    if args.ledger_stale or args.ledger_refresh:
        return _handle_ledger_expiry(args, stdout, stderr)
    if args.ledger_scores:
        return _handle_ledger_scores(args, stdout, stderr)
    if args.calibrate:
        return _handle_calibrate(args, stdout, stderr)

    # -- 2.4 project discovery (command-line values always win) ------------
    try:
        project = project_module.discover(enabled=not args.no_project)
    except project_module.ProjectError as exc:
        print(f"error: {exc}", file=stderr)
        return EXIT_USAGE
    if project is not None:
        supplied = _apply_project(args, project)
        if not quiet and supplied:
            print(
                f"pathscope: using {project.path} ({', '.join(supplied)})",
                file=stderr,
            )
        for missing in project.missing_files():
            print(
                f"warning: project references a missing file: {missing}",
                file=stderr,
            )

    config, error = _apply_preset_and_config(args)
    if error:
        print(f"error: {error}", file=stderr)
        return EXIT_USAGE

    # -- 2.4 term packs merge into the effective term list -----------------
    if args.terms:
        try:
            packs = termpacks_module.load_packs(args.terms)
            merged_terms, merged_ignore = termpacks_module.merge_terms(
                config.merged_terms(), packs
            )
        except termpacks_module.TermPackError as exc:
            print(f"error: {exc}", file=stderr)
            return EXIT_USAGE
        config.name_terms = merged_terms
        config.ignore_params = list(
            dict.fromkeys(list(config.ignore_params) + merged_ignore)
        )

    if not 0 <= config.min_score <= 100:
        parser.error("--min-score must be between 0 and 100")
    if not 0 <= config.max_decode_passes <= 5:
        parser.error("--max-decode-passes must be between 0 and 5")
    if args.max_entries < 0:
        parser.error("--max-entries must be 0 (unlimited) or a positive number")

    # CLI name/fold/demote switches override the configuration file.
    if args.name_lang is not None:
        try:
            config.name_lang = list(parse_languages(args.name_lang))
        except ValueError as exc:
            parser.error(f"--name-lang: {exc}")
    if args.no_fold:
        config.fold_names = False
    if args.no_demote:
        config.demote_shapes = False

    where_filter = None
    if args.where:
        try:
            where_filter = query_module.parse(args.where)
        except query_module.QueryError as exc:
            print(f"error: --where: {exc}", file=stderr)
            return EXIT_USAGE

    book, code = _resolve_rule_book(args, stderr)
    if book is None:
        return code

    if args.list_rules:
        for line in format_rule_table(book):
            print(line, file=stdout)
        reordered = book.overridden()
        if reordered:
            print(f"\nOverridden in this run ({book.source}): {', '.join(reordered)}")
        return EXIT_OK

    if args.explain:
        return _explain(args, config, stdout, stderr, book=book)

    if args.top is not None and args.top < 0:
        parser.error("--top must be 0 (all) or a positive number")
    if args.interactive and not (
        args.save_report and writer_supports_interactive(args.save_report)
    ):
        parser.error("--interactive requires an HTML --save-report FILE")

    policy, code = _resolve_policy(args, stderr)
    if policy is None and args.policy:
        return code

    baseline = None
    if args.baseline:
        baseline, code = _load_baseline(args.baseline, stderr)
        if baseline is None:
            return code
    if args.suppress:
        suppression, code = _load_baseline(args.suppress, stderr)
        if suppression is None:
            return code
        if baseline is None:
            baseline = suppression
        else:
            merged = Baseline(source=f"{args.baseline} + {args.suppress}")
            merged.fingerprints = dict(baseline.fingerprints)
            merged.fingerprints.update(suppression.fingerprints)
            merged.entries = list(baseline.entries) + list(suppression.entries)
            baseline = merged

    options = _build_options(args, config, book)

    # -- 2.3 flag validation ---------------------------------------------
    if args.stream_batch < 1:
        parser.error("--stream-batch must be at least 1")
    if args.tui:
        if not tui_module.available():
            print(
                "error: --tui needs an interactive terminal "
                "(stdin and stdout must be TTYs)",
                file=stderr,
            )
            return EXIT_USAGE
        if not args.ledger:
            print("error: --tui needs --ledger FILE to save reviews", file=stderr)
            return EXIT_USAGE
    if "--ledger-status" in argv_list and not args.ledger:
        print("error: --ledger-status needs --ledger FILE", file=stderr)
        return EXIT_USAGE
    if "--review-note" in argv_list and not args.ledger:
        print("error: --review-note needs --ledger FILE", file=stderr)
        return EXIT_USAGE
    if args.ledger_mark_all and not args.ledger:
        print("error: --ledger-mark-all needs --ledger FILE", file=stderr)
        return EXIT_USAGE

    # -- watch mode ------------------------------------------------------
    if args.watch:
        _validate_float_interval(parser, args)
        from .watch import WatchError, watch_forever  # local import keeps startup light

        if not os.path.exists(args.watch):
            print(f"error: --watch file not found: {args.watch}", file=stderr)
            return EXIT_USAGE
        try:
            watch_forever(
                args.watch,
                options,
                interval=args.interval,
                input_format=args.input_format,
                stdout=stdout,
                stderr=stderr,
            )
        except WatchError as exc:
            print(f"error: {exc}", file=stderr)
            return EXIT_USAGE
        return EXIT_OK

    if args.diff_capture:
        return _run_capture_diff(args, stdout, stderr)

    if args.stream:
        return _run_stream(args, options, stdout, stderr, stdin_text)

    if args.extract:
        return _run_extract(args, options, stdout, stderr)

    needs_stdin = "-" in args.input
    if stdin_text is None and needs_stdin:
        stdin_text = _read_stdin()
    elif stdin_text is None and not args.url and not args.input and stdin_is_pipe():
        stdin_text = _read_stdin()

    progress.start("reading input")
    try:
        loaded = collect_inputs(args, stdin_text)
    except InputError as exc:
        print(f"error: {exc}", file=stderr)
        return EXIT_USAGE
    except KeyboardInterrupt:
        print("\ninterrupted", file=stderr)
        return EXIT_INTERRUPTED
    progress.finish(f"{len(loaded.requests)} request(s)")

    if not quiet:
        for warning in loaded.warnings:
            print(f"warning: {warning}", file=stderr)

    if args.scope_file:
        try:
            scope = scope_module.load_scope(args.scope_file)
        except scope_module.ScopeError as exc:
            print(f"error: {exc}", file=stderr)
            return EXIT_USAGE
        kept, scope_summary = scope_module.apply_scope(loaded.requests, scope)
        message = scope_module.describe_drop(scope_summary, scope)
        if scope_summary.get("dropped"):
            # Never silent: a scope file that drops everything and a capture
            # that was empty must not look the same in a pipeline log.
            print(f"warning: {message}", file=stderr)
        elif not quiet:
            print(f"pathscope: {message}", file=stderr)
        loaded.requests = kept
        analysis_scope = scope
    else:
        analysis_scope = None

    if args.sample:
        try:
            sampled = sampling_module.sample(
                loaded.requests,
                args.sample,
                seed=args.sample_seed,
                by=args.sample_by,
            )
        except sampling_module.SamplingError as exc:
            print(f"error: {exc}", file=stderr)
            return EXIT_USAGE
        loaded.requests = sampled.requests
        sample_result = sampled
        if not quiet:
            print(f"pathscope: {sampled.describe()}", file=stderr)
    else:
        sample_result = None

    if not loaded.requests:
        print("error: no usable input found.", file=stderr)
        print(
            "       Use --url URL, -i/--input FILE (or - for stdin), "
            "or pipe URLs/HAR on stdin.",
            file=stderr,
        )
        if analysis_scope is not None:
            print(
                "       Every request was out of scope for "
                f"{args.scope_file}; check the in_scope patterns.",
                file=stderr,
            )
        elif sample_result is not None and sample_result.population:
            print(
                "       --sample selected 0 of "
                f"{sample_result.population} request(s).",
                file=stderr,
            )
        print("       Try: python3 path_detector.py --help", file=stderr)
        return EXIT_USAGE

    try:
        progress.start("analyzing", len(loaded.requests))
        report_data = analyze_requests(loaded.requests, options)
        progress.finish(f"{report_data.candidate_count} candidate(s)")
        analysis_warnings = list(report_data.warnings)
        report_data.warnings = list(loaded.warnings) + analysis_warnings
        report_data.skipped = loaded.skipped
        if not quiet:
            for warning in analysis_warnings:
                print(f"warning: {warning}", file=stderr)
        report_data.stats.setdefault("parse_seconds", 0.0)
        report_data.rules = book.as_dict()
        report_data.rules_source = book.source
        report_data.name_lang = tuple(config.name_lang)
        if baseline is not None:
            apply_baseline(report_data, baseline, show_known=args.show_known)
        if args.top:
            report_data.findings = report_data.findings[: args.top]
            for index, finding in enumerate(report_data.findings, start=1):
                finding.index = index
        colors = Palette(supports_color(stdout) and not args.no_color)
        ledger_store = None
        if args.ledger:
            try:
                ledger_store = ledger_module.open_ledger(args.ledger)
            except ledger_module.LedgerError as exc:
                print(f"error: {exc}", file=stderr)
                return EXIT_USAGE
        hidden = 0
        # Mark ledger decisions on the findings first: SARIF suppressions, JUnit
        # <skipped> and the policy gate all key off finding.status, so every
        # output stays consistent with what the ledger says.
        if ledger_store is not None:
            reviewed_now = _mark_reviewed_status(report_data, ledger_store)
            if reviewed_now and not quiet:
                print(
                    f"pathscope: {reviewed_now} finding(s) already reviewed in "
                    f"{args.ledger}",
                    file=stderr,
                )
        # The TUI shows reviewed rows *marked* rather than hiding them, so the
        # reviewer can see and undo a previous decision. The same applies when
        # the policy is explicitly asked to fail on reviewed findings: hiding
        # them first would make --policy-include-reviewed a no-op.
        keep_reviewed_visible = (
            args.tui
            or args.policy_include_reviewed
            or args.show_known
            or bool(policy is not None and policy.fail_on_reviewed)
        )
        if ledger_store is not None and not keep_reviewed_visible:
            hidden = _hide_reviewed(report_data, ledger_store)
            if hidden:
                # Never silent: the user must know results were filtered even
                # with --quiet (a script reading stdout would otherwise see
                # "0 candidates" and draw the wrong conclusion).
                print(
                    f"pathscope: {hidden} candidate(s) already reviewed "
                    f"in {args.ledger} (use --show-known to include)",
                    file=stderr,
                )
        # -- waivers: applied after the ledger, before every renderer and the
        # policy, so all outputs agree on what has been accepted. --------------
        waiver_set = None
        if args.waivers:
            try:
                waiver_set = waivers_module.merge(
                    [waivers_module.load_waivers(path) for path in args.waivers]
                )
            except waivers_module.WaiverError as exc:
                print(f"error: {exc}", file=stderr)
                return EXIT_USAGE
            waived_count, expired_skipped = waivers_module.apply_waivers(
                report_data.findings, waiver_set
            )
            if waived_count:
                # Same contract as the ledger: filtered results are never
                # silent, because a pipeline reading "0 candidates" from a
                # fully-waived scan would draw exactly the wrong conclusion.
                if args.show_known or args.list_waivers:
                    print(
                        f"pathscope: {waived_count} finding(s) waived by "
                        f"{len(args.waivers)} waiver file(s) (shown)",
                        file=stderr,
                    )
                else:
                    print(
                        f"pathscope: {waived_count} finding(s) waived by "
                        f"{len(args.waivers)} waiver file(s) (hidden; "
                        "--show-known to include)",
                        file=stderr,
                    )
                    waived = [f for f in report_data.findings if f.status == "waived"]
                    report_data.findings = [
                        f for f in report_data.findings if f.status != "waived"
                    ]
                    for index, finding in enumerate(report_data.findings, start=1):
                        finding.index = index
                    del waived
            if expired_skipped:
                print(
                    f"warning: {expired_skipped} waiver(s) have expired and hide "
                    "nothing; run --suppression-audit",
                    file=stderr,
                )
            if args.list_waivers:
                print("", file=stdout)
                print(
                    waivers_module.render_waivers(waiver_set),
                    file=stdout,
                )

        should_scrub = not args.no_scrub and (
            args.scrub or args.bundle or args.playbook or args.dashboard
        )
        if should_scrub:
            report_data = scrub_module.scrub_report(report_data)
        # Redaction is the last transformation before rendering: every format
        # and every post-run artefact then sees pseudonyms only. It runs after
        # status marking because fingerprints (which embed the host) must stay
        # untouched for baselines and ledger rows to keep working.
        host_map = None
        if args.redact_hosts:
            try:
                host_map = redact_module.build_map(
                    args.redact_key,
                    prefix=args.redact_prefix,
                    length=args.redact_length,
                )
            except redact_module.RedactionError as exc:
                print(f"error: {exc}", file=stderr)
                return EXIT_USAGE
            report_data = redact_module.redact_report(report_data, host_map)
            loaded.requests = redact_module.redact_requests(loaded.requests, host_map)
            # Redaction changes what every output means, so it is announced even
            # with --quiet: a reader must know hosts are pseudonyms.
            print(f"pathscope: {redact_module.describe(host_map)}", file=stderr)
        # The gate must judge the whole picture, not the slice the user asked
        # to look at: a --where that excludes everything would otherwise turn
        # --fail-on-findings into a silent pass. Snapshot the count first.
        gate_candidate_count = len(report_data.findings)
        if where_filter is not None:
            # Filtering is a view: the policy still sees everything it was
            # asked to judge, and the exit code is unchanged by --where.
            matched = query_module.filter_findings(report_data.findings, where_filter)
            if not quiet:
                print(
                    f"pathscope: --where matched {len(matched)} of "
                    f"{len(report_data.findings)} finding(s)",
                    file=stderr,
                )
            if args.where_json:
                payload = {
                    "where": query_module.describe(where_filter),
                    "matched": len(matched),
                    "total": len(report_data.findings),
                    "findings": [finding.as_dict() for finding in matched],
                }
                rendered = json.dumps(payload, indent=2, ensure_ascii=False) + "\n"
                report_data = replace(
                    report_data, findings=list(matched)
                )
                matched_only = True
            else:
                report_data = replace(report_data, findings=list(matched))
                matched_only = False
        else:
            matched_only = False

        if args.github_annotations:
            rendered = ci_module.render_github_annotations(report_data)
        elif matched_only:
            pass  # --where --where-json already produced the body
        elif args.summary_only:
            rendered = render_summary_only(report_data, colors)
        elif args.output_format == FORMAT_TEXT:
            rendered = render_text(report_data, colors, group_by=args.group_by)
        else:
            rendered = render(report_data, args.output_format, colors)
    except Exception as exc:  # noqa: BLE001 - last-resort guard, never crash
        print(f"error: could not produce the report ({exc})", file=stderr)
        return EXIT_INTERNAL

    stdout.write(rendered)
    if not rendered.endswith("\n"):
        stdout.write("\n")
    stdout.flush()

    # -- 2.3 insight views (printed after the main report) ----------------
    if args.dashboard and not args.summary_only:
        print("", file=stdout)
        print(render_dashboard(report_data, loaded.requests, colors), file=stdout)
    if args.inventory:
        print("", file=stdout)
        print(render_inventory(loaded.requests), file=stdout)
    if args.correlate:
        print("", file=stdout)
        print(render_correlation(report_data, loaded.requests), file=stdout)
    if args.value_stats:
        print("", file=stdout)
        print(
            analytics_module.render_value_stats(
                analytics_module.value_stats(loaded.requests)
            ),
            file=stdout,
        )
    if args.rule_coverage:
        print("", file=stdout)
        print(
            analytics_module.render_rule_coverage(
                analytics_module.rule_coverage(report_data, book)
            ),
            file=stdout,
        )
    if args.compare_presets:
        print("", file=stdout)
        print(
            presets_module.render_preset_comparison(
                presets_module.compare_presets(report_data)
            ),
            file=stdout,
        )
    families = None
    if args.cluster:
        families = families_module.cluster(report_data.findings)
        print("", file=stdout)
        print(
            families_module.render_clusters(families, len(report_data.findings)),
            file=stdout,
        )
    if args.queue:
        try:
            if families is None:
                families = families_module.cluster(report_data.findings)
            items = queue_module.build_queue(
                report_data.findings,
                limit=args.queue_limit,
                include_known=args.queue_all,
                families=families,
            )
        except queue_module.QueueError as exc:
            print(f"error: {exc}", file=stderr)
            return EXIT_USAGE
        settled = sum(
            1 for f in report_data.findings if f.status in queue_module.SETTLED
        )
        print("", file=stdout)
        print(
            queue_module.render_queue(
                items, settled=settled, total=len(report_data.findings)
            ),
            file=stdout,
        )
    if args.openapi:
        try:
            spec = openapi_module.load_spec(args.openapi)
        except openapi_module.SpecError as exc:
            print(f"error: {exc}", file=stderr)
            return EXIT_USAGE
        spec_report = openapi_module.compare(report_data, spec)
        print("", file=stdout)
        if args.openapi_json:
            print(
                json.dumps(spec_report.as_dict(), indent=2, ensure_ascii=False),
                file=stdout,
            )
        else:
            print(openapi_module.render_spec_report(spec_report), file=stdout)
    if args.simulate:
        try:
            changes = simulate_module.parse_changes(args.simulate)
            simulation = simulate_module.simulate(loaded.requests, options, changes)
        except simulate_module.SimulationError as exc:
            print(f"error: --simulate: {exc}", file=stderr)
            return EXIT_USAGE
        print("", file=stdout)
        if args.simulate_json:
            print(
                json.dumps(simulation.as_dict(), indent=2, ensure_ascii=False),
                file=stdout,
            )
        else:
            print(simulate_module.render_simulation(simulation), file=stdout)
    if args.rule_impact:
        print("", file=stdout)
        print(
            impact_module.render_impact(
                impact_module.rule_impact(report_data, book),
                threshold=config.min_score,
            ),
            file=stdout,
        )
    if args.suppression_audit:
        ledger_reviews = None
        if ledger_store is not None:
            ledger_reviews = ledger_store.all_reviews()
        audit_report = audit_module.audit(
            report_data,
            baseline=baseline,
            waivers=waiver_set,
            ledger_reviews=ledger_reviews,
        )
        print("", file=stdout)
        if args.audit_json:
            print(
                json.dumps(audit_report.as_dict(), indent=2, ensure_ascii=False),
                file=stdout,
            )
        else:
            print(audit_module.render_audit(audit_report), file=stdout)
    if args.assign_owners:
        try:
            owners = assign_module.parse_owners(args.assign_owners)
            distribution = assign_module.assign(
                [f for f in report_data.findings if f.status not in ("known", "waived")],
                owners,
                strategy=args.assign_by,
            )
            if args.assign_dir:
                written = assign_module.write_slices(args.assign_dir, distribution)
        except assign_module.AssignError as exc:
            print(f"error: {exc}", file=stderr)
            return EXIT_USAGE
        except OSError as exc:
            print(f"error: cannot write worklists: {exc.strerror or exc}", file=stderr)
            return EXIT_USAGE
        print("", file=stdout)
        print(assign_module.render_distribution(distribution), file=stdout)
        if args.assign_dir:
            print(
                f"pathscope: wrote {len(written)} worklist file(s) to {args.assign_dir}",
                file=stderr,
            )

    if args.save_report:
        try:
            kind = write_report(
                args.save_report, report_data, interactive=args.interactive
            )
        except (OSError, ValueError) as exc:
            print(f"error: cannot write report: {exc}", file=stderr)
            return EXIT_USAGE
        if not quiet:
            extra = " (interactive)" if args.interactive and kind == "html" else ""
            print(
                f"pathscope: wrote {kind} report{extra} to {args.save_report}",
                file=stderr,
            )

    if args.playbook:
        try:
            markdown = playbooks_module.render_playbook_markdown(report_data)
            with open(args.playbook, "w", encoding="utf-8", newline="\n") as handle:
                handle.write(markdown)
            if not markdown.endswith("\n"):
                handle.write("\n")
        except OSError as exc:
            print(f"error: cannot write playbook: {exc.strerror or exc}", file=stderr)
            return EXIT_USAGE
        if not quiet:
            print(f"pathscope: wrote remediation playbook to {args.playbook}", file=stderr)

    if args.export_ticket:
        try:
            tickets = tickets_module.build_tickets(
                report_data,
                per_candidate=args.ticket_per_candidate,
                limit=args.ticket_limit,
            )
            written = tickets_module.write_tickets(args.export_ticket, tickets)
            index_path = os.path.join(args.export_ticket, "INDEX.md")
            with open(index_path, "w", encoding="utf-8", newline="\n") as handle:
                handle.write(
                    tickets_module.render_index(tickets, args.export_ticket)
                )
        except tickets_module.TicketError as exc:
            print(f"error: cannot export tickets: {exc}", file=stderr)
            return EXIT_USAGE
        except OSError as exc:
            print(f"error: cannot export tickets: {exc.strerror or exc}", file=stderr)
            return EXIT_USAGE
        if not quiet:
            print(
                f"pathscope: wrote {len(written)} work item(s) to "
                f"{args.export_ticket} (values never included)",
                file=stderr,
            )

    if args.pr_comment:
        if args.pr_rows < 0:
            print("error: --pr-rows must be 0 or a positive number", file=stderr)
            return EXIT_USAGE
        comment = prcomment_module.render_comment(
            report_data,
            exit_code=EXIT_OK,
            rows=args.pr_rows,
            run_id=args.run_id or "",
        )
        try:
            with open(args.pr_comment, "w", encoding="utf-8", newline="\n") as handle:
                handle.write(comment.body)
        except OSError as exc:
            print(f"error: cannot write PR comment: {exc.strerror or exc}", file=stderr)
            return EXIT_USAGE
        if not quiet:
            note = f", {comment.omitted} row(s) left out" if comment.omitted else ""
            print(
                f"pathscope: wrote {comment.size} char(s) to {args.pr_comment}"
                f"{note}",
                file=stderr,
            )

    if args.bundle:
        try:
            manifest = bundle_module.build_bundle(
                args.bundle,
                report_data,
                exit_code=EXIT_OK,
                settings={
                    "min_score": config.min_score,
                    "name_lang": ",".join(config.name_lang),
                    "format": args.output_format,
                },
            )
        except bundle_module.BundleError as exc:
            print(f"error: cannot write bundle: {exc}", file=stderr)
            return EXIT_USAGE
        except OSError as exc:
            print(f"error: cannot write bundle: {exc.strerror or exc}", file=stderr)
            return EXIT_USAGE
        if not quiet:
            print(
                f"pathscope: wrote bundle {args.bundle} "
                f"({len(manifest.get('files', []))} files, values scrubbed)",
                file=stderr,
            )

    if args.history:
        try:
            record = history_module.run_record(
                report_data,
                label=" ".join(argv_list) if argv_list else "",
                settings={
                    "min_score": config.min_score,
                    "format": args.output_format,
                    "preset": args.preset or "",
                },
            )
            document = history_module.append_run(args.history, record)
        except history_module.HistoryError as exc:
            print(f"error: cannot update history: {exc}", file=stderr)
            return EXIT_USAGE
        except OSError as exc:
            print(f"error: cannot update history: {exc.strerror or exc}", file=stderr)
            return EXIT_USAGE
        if not quiet:
            print(
                f"pathscope: appended run to {args.history} "
                f"({len(document.get('runs', []))} run(s) kept)",
                file=stderr,
            )

    if args.attest:
        try:
            attestation = attest_module.build(
                inputs=list(args.input),
                rendered=rendered,
                settings={
                    "min_score": config.min_score,
                    "preset": args.preset or "",
                    "format": args.output_format,
                    "dedupe_by": args.dedupe_by,
                    "name_lang": list(config.name_lang),
                    "rules": dict(report_data.rules),
                    "rules_source": report_data.rules_source,
                    "sample_seed": args.sample_seed if args.sample else 0,
                    "sample_size": args.sample,
                    "waivers": list(args.waivers),
                    "where": args.where or "",
                },
                counts={
                    "requests": report_data.requests_analyzed,
                    "parameters": report_data.parameters_analyzed,
                    "candidates": report_data.candidate_count,
                },
            )
            with open(args.attest, "w", encoding="utf-8", newline="\n") as handle:
                handle.write(attestation.render())
        except (attest_module.AttestationError, OSError) as exc:
            print(f"error: cannot write attestation: {exc}", file=stderr)
            return EXIT_USAGE
        if not quiet:
            print(
                f"pathscope: wrote attestation to {args.attest} "
                f"(digests only; values are never included)",
                file=stderr,
            )

    if args.verify_attest:
        try:
            problems = attest_module.verify(
                args.verify_attest, rendered=rendered, inputs=list(args.input)
            )
        except attest_module.AttestationError as exc:
            print(f"error: {exc}", file=stderr)
            return EXIT_USAGE
        print(
            attest_module.render_verification(problems, args.verify_attest),
            file=stderr,
        )
        if problems:
            return EXIT_FINDINGS

    if args.mark_reviewed:
        ledger = _read_mark_reviewed(args.mark_reviewed)
        for finding in report_data.findings:
            note = ""
            if baseline is not None:
                note = baseline.fingerprints.get(finding.fingerprint, "")
            ledger[finding.fingerprint] = note
        code = _write_reviewed(args.mark_reviewed, ledger, stderr)
        if code != EXIT_OK:
            return code

    if args.ledger_mark_all and ledger_store is not None:
        try:
            written = ledger_store.record_findings(
                report_data.findings,
                status=args.ledger_status,
                reviewer=_reviewer_name(args),
                note=args.review_note,
                expire=args.ledger_expire or "",
                owner=args.reviewer or "",
            )
        except ledger_module.LedgerError as exc:
            print(f"error: ledger write failed: {exc}", file=stderr)
            return EXIT_USAGE
        if not quiet:
            print(
                f"pathscope: recorded {written} review(s) in {args.ledger}",
                file=stderr,
            )

    # -- 2.3 terminal reviewer --------------------------------------------
    if args.tui and ledger_store is not None:
        reviewed_at_start = ledger_store.fingerprints()
        # Rows already in the ledger start *marked*, so `s` is a no-op until
        # the reviewer changes something; the audit trail records only diffs.
        state = tui_module.build_state(report_data)
        state.marked = {f.fingerprint for f in report_data.findings
                        if f.fingerprint in reviewed_at_start}
        screen = tui_module.ReviewScreen(state)
        try:
            screen.open()
        except tui_module.TuiUnavailable as exc:
            print(f"error: {exc}", file=stderr)
            return EXIT_USAGE
        try:
            def _save(fingerprints):
                wanted = set(fingerprints)
                changed = 0
                for fingerprint in sorted(wanted - reviewed_at_start):
                    ledger_store.record(
                        fingerprint,
                        status=args.ledger_status,
                        reviewer=_reviewer_name(args),
                        note=args.review_note,
                    )
                    changed += 1
                # Unmarked rows are removed from the ledger, but the audit
                # trail keeps the "forgotten" event.
                for fingerprint in sorted(reviewed_at_start - wanted):
                    if ledger_store.forget(
                        fingerprint,
                        reviewer=_reviewer_name(args),
                        note=args.review_note or "unmarked in --tui",
                    ):
                        changed += 1
                return changed

            screen.run(save=_save)
            changed = len(state.marked - reviewed_at_start) + len(
                reviewed_at_start - state.marked
            )
        except ledger_module.LedgerError as exc:
            print(f"error: ledger write failed: {exc}", file=stderr)
            return EXIT_USAGE
        finally:
            screen.close()
            ledger_store.close()
            ledger_store = None
        print(
            f"pathscope: {len(state.marked)} fingerprint(s) marked, "
            f"{changed} ledger change(s) in {args.ledger}",
            file=stderr,
        )

    if args.stats:
        stats = report_data.stats
        print(
            "pathscope: stats "
            f"analyze={stats.get('analyze_seconds', 0):.3f}s "
            f"total={stats.get('total_seconds', 0):.3f}s "
            f"entries={stats.get('input_entries', report_data.requests_analyzed)} "
            f"findings={stats.get('findings', report_data.candidate_count)}",
            file=stderr,
        )
    if not quiet:
        print(f"pathscope: {summarize(report_data)}", file=stderr)
        if args.interactive and args.save_report:
            print(
                "pathscope: review marks in the interactive report stay in your browser",
                file=stderr,
            )
        if report_data.findings and args.output_format == FORMAT_TEXT and not args.summary_only:
            print(
                "pathscope: candidates are for manual review, not confirmed vulnerabilities",
                file=stderr,
            )

    if ledger_store is not None:
        ledger_store.close()

    # -- shadow policies: reported, never enforced ------------------------
    if args.policy_shadow:
        shadows = []
        for path in args.policy_shadow:
            try:
                candidate = load_policy(path)
            except PolicyError as exc:
                print(f"error: {exc}", file=stderr)
                return EXIT_USAGE
            # A shadow policy is reported only: it cannot change the exit code.
            shadows.append(shadow_module.evaluate_shadow(report_data, candidate, label=path))
        actual = (
            shadow_module.evaluate_shadow(report_data, policy, label="active")
            if policy is not None
            else None
        )
        print("", file=stdout)
        print(shadow_module.render_shadow(report_data, shadows, actual=actual), file=stdout)

    # -- gates: --policy first (more specific), then --fail-on-findings --
    if policy is not None:
        if args.policy_include_reviewed:
            policy = replace(policy, fail_on_reviewed=True)
        result = evaluate_policy(report_data, policy)
        if not quiet or not result.passed:
            print(f"pathscope: {result.describe()}", file=stderr)
        if not result.passed:
            return EXIT_FINDINGS
        return EXIT_OK

    if args.fail_on_findings and gate_candidate_count:
        return EXIT_FINDINGS
    return EXIT_OK


def render_summary_only(report_data, colors: Palette) -> str:
    """Compact ``--summary-only`` view: counts per confidence and per host."""
    lines = [colors.paint("bold", "PathScope summary")]
    lines.append(f"Requests analysed : {report_data.requests_analyzed}")
    lines.append(f"Parameters      : {report_data.parameters_analyzed}")
    lines.append(f"Candidates      : {report_data.candidate_count}")
    for band in ("high", "medium", "low"):
        lines.append(f"  {band:<6}        : {report_data.confidence_counts.get(band, 0)}")
    if report_data.findings:
        lines.append("")
        by_host = {}
        for finding in report_data.findings:
            by_host[finding.host] = by_host.get(finding.host, 0) + 1
        lines.append(colors.paint("bold", "Candidates per host"))
        for host in sorted(by_host):
            lines.append(f"  {host:<32} {by_host[host]}")
        by_rule = {}
        for finding in report_data.findings:
            by_rule[finding.rule] = by_rule.get(finding.rule, 0) + 1
        lines.append("")
        lines.append(colors.paint("bold", "Candidates per rule"))
        for rule in sorted(by_rule):
            lines.append(f"  {rule:<32} {by_rule[rule]}")
    lines.append("")
    lines.append(colors.paint("grey", "Candidates for manual review only."))
    return "\n".join(lines)


def main(argv: Optional[Sequence[str]] = None) -> int:
    """Console entry point used by ``path_detector.py``."""
    try:
        return run(argv)
    except KeyboardInterrupt:
        print("\ninterrupted", file=sys.stderr)
        return EXIT_INTERRUPTED
    except BrokenPipeError:  # e.g. `pathscope ... | head`
        try:
            sys.stdout.close()
        except Exception:  # pragma: no cover - defensive
            pass
        return EXIT_OK


__all__ = [
    "build_parser",
    "collect_inputs",
    "resolve_formats",
    "main",
    "run",
    "EXIT_OK",
    "EXIT_FINDINGS",
    "EXIT_USAGE",
    "EXIT_INTERNAL",
    "EXIT_INTERRUPTED",
]


# ---------------------------------------------------------------------------
# Renderers for the 2.3 insight views
# ---------------------------------------------------------------------------
def render_dashboard(report_data, requests=(), colors: Optional[Palette] = None) -> str:
    """``--dashboard``: distribution, percentiles, gaps and frequency."""
    colors = colors or Palette(False)
    view = analytics_module.dashboard(report_data, requests)
    lines = [colors.paint("bold", "PathScope dashboard")]
    lines.append(f"Requests analysed  : {view.requests}")
    lines.append(f"Parameters analysed: {view.parameters}")
    lines.append(f"Candidates         : {view.findings}")
    for band in analytics_module.BANDS:
        lines.append(f"  {band:<7}          : {view.bands.get(band, 0)}")
    if view.scores:
        lines.append(f"Mean score         : {view.mean_score:.1f}/100")
        percentiles = " ".join(
            f"p{rank}={value:.0f}" if value is not None else f"p{rank}=n/a"
            for rank, value in view.percentiles.items()
        )
        lines.append(f"Percentiles        : {percentiles}")
    if view.locations:
        lines.append(
            "Locations          : "
            + ", ".join(f"{name}={count}" for name, count in sorted(view.locations.items()))
        )
    if view.frequent:
        lines.append("")
        lines.append(colors.paint("bold", "Most frequent candidates"))
        for name, count in view.frequent:
            lines.append(f"  {name:<32} {count}")
    if view.rules:
        lines.append("")
        lines.append(colors.paint("bold", "Rules that fired"))
        for rule, count in sorted(view.rules.items(), key=lambda item: (-item[1], item[0])):
            lines.append(f"  {rule:<32} {count}")
    if view.coverage_gaps:
        lines.append("")
        lines.append(colors.paint("bold", "Coverage gaps (hosts with no candidate)"))
        for host in view.coverage_gaps[:analytics_module.MAX_TABLE_ROWS]:
            lines.append(f"  {host}")
    lines.append("")
    lines.append(colors.paint("grey", "Candidates for manual review only; counts are not risk ratings."))
    return "\n".join(lines)


def render_inventory(requests) -> str:
    """``--inventory``: endpoints ordered by distinct parameters."""
    entries = analytics_module.inventory(requests)
    lines = ["PathScope endpoint inventory", "=" * 84]
    lines.append(f"{len(entries)} endpoint(s), busiest first (distinct parameters):")
    lines.append("")
    for entry in entries[: analytics_module.MAX_TABLE_ROWS]:
        names = ", ".join(entry.parameters) if entry.parameters else "-"
        lines.append(f"  {entry.weight:>2}  {entry.method:<6} {entry.host:<24} {entry.resource}")
        lines.append(f"      parameters: {names[:150]}")
    if len(entries) > analytics_module.MAX_TABLE_ROWS:
        lines.append(f"  ... {len(entries) - analytics_module.MAX_TABLE_ROWS} more endpoint(s)")
    return "\n".join(lines)


def render_correlation(report_data, requests=()) -> str:
    """``--correlate``: matrix, shared parameters and chains."""
    view = analytics_module.correlate(report_data, requests)
    lines = ["PathScope cross-source correlation", "=" * 84]
    if not view.matrix:
        lines.append("No candidates to correlate.")
        return "\n".join(lines)
    lines.append("")
    lines.append("Parameter x host matrix:")
    for name, row in sorted(view.matrix.items()):
        counts = ", ".join(f"{host} x{count}" for host, count in sorted(row.items()))
        lines.append(f"  {name:<28} {counts}")
    if view.shared:
        lines.append("")
        lines.append("Shared across hosts (same component, different deployments?):")
        for name, hosts in view.shared[: analytics_module.MAX_TABLE_ROWS]:
            lines.append(f"  {name:<28} {', '.join(hosts)}")
    if view.clusters:
        lines.append("")
        lines.append("Clusters (parameters sharing the same host set):")
        for signature, members in sorted(view.clusters.items()):
            lines.append(f"  [{signature}] {', '.join(members)}")
    if view.chained:
        lines.append("")
        lines.append("Chained candidates (a value embeds another candidate):")
        for outer, inner, host in view.chained[: analytics_module.MAX_TABLE_ROWS]:
            lines.append(f"  {host}: {outer} -> {inner}")
    return "\n".join(lines)


def render_trend(trend) -> str:
    """``--trend``: counts, new/resolved and per-parameter history."""
    lines = ["PathScope run trend", "=" * 84]
    if not trend.runs:
        lines.append("The history file contains no runs yet.")
        return "\n".join(lines)
    spark = history_module.sparkline(trend.counts)
    lines.append(f"Runs               : {trend.runs}")
    lines.append(f"Candidates per run : {', '.join(str(c) for c in trend.counts)}")
    if spark:
        lines.append(f"Sparkline          : {spark}")
    lines.append(f"New per run        : {', '.join(str(c) for c in trend.new_per_run)}")
    lines.append(f"Resolved per run   : {', '.join(str(c) for c in trend.resolved_per_run)}")
    if trend.latest_new:
        lines.append("New in last run    : " + ", ".join(trend.latest_new[:20]))
    if trend.latest_resolved:
        lines.append("Resolved in last   : " + ", ".join(trend.latest_resolved[:20]))
    lines.append("")
    lines.append("Per parameter (first -> last run, drift):")
    for entry in sorted(
        trend.parameters.values(), key=lambda item: (-item.runs_seen, item.parameter)
    )[: analytics_module.MAX_TABLE_ROWS]:
        drift = f"{entry.drift:+d}" if entry.drift else "0"
        lines.append(
            f"  {entry.parameter:<24} {entry.host:<24} "
            f"runs {entry.first_run}-{entry.last_run} ({entry.runs_seen}x) drift {drift}"
        )
    if trend.busiest_hosts:
        lines.append("")
        lines.append("Busiest hosts (total appearances):")
        for host, count in trend.busiest_hosts:
            lines.append(f"  {host:<32} {count}")
    return "\n".join(lines)


def render_ledger_query(reviews) -> str:
    """``--ledger-query``: a table of matching reviews."""
    lines = ["PathScope ledger", "=" * 84]
    if not reviews:
        lines.append("No reviews matched.")
        return "\n".join(lines)
    lines.append(
        f"{'status':<16} {'host':<22} {'parameter':<20} {'rule':<18} "
        f"{'reviewer':<12} {'updated':<20} fingerprint"
    )
    for review in reviews[: analytics_module.MAX_TABLE_ROWS]:
        lines.append(
            f"{review.status:<16} {review.host[:22]:<22} {review.parameter[:20]:<20} "
            f"{review.rule[:18]:<18} {review.reviewer[:12]:<12} "
            f"{review.updated_at:<20} {review.fingerprint}"
        )
    if len(reviews) > analytics_module.MAX_TABLE_ROWS:
        lines.append(f"... {len(reviews) - analytics_module.MAX_TABLE_ROWS} more")
    return "\n".join(lines)


def _hide_reviewed(report_data, ledger) -> int:
    """Drop findings whose fingerprint is already in the ledger.

    Returns the number hidden. The audit trail in the ledger is untouched;
    this only affects what this run prints.
    """
    reviewed = ledger.fingerprints()
    if not reviewed:
        return 0
    kept = [f for f in report_data.findings if f.fingerprint not in reviewed]
    hidden = len(report_data.findings) - len(kept)
    if hidden:
        report_data.findings = kept
        for index, finding in enumerate(report_data.findings, start=1):
            finding.index = index
        report_data.known_count = int(getattr(report_data, "known_count", 0)) + hidden
    return hidden


def _run_stream(args, options, stdout, stderr, stdin_text) -> int:
    """``--stream``: bounded-memory analysis of a piped line list."""
    if args.url:
        print(
            "error: --stream reads from stdin; drop --url or pass the URL on stdin",
            file=stderr,
        )
        return EXIT_USAGE
    if stdin_text is None:
        try:
            stream_module.check_streamable(args.input_format)
        except stream_module.StreamError as exc:
            print(f"error: {exc}", file=stderr)
            return EXIT_USAGE
        if not stream_module.stdin_is_a_pipe():
            print(
                "error: --stream reads URLs/recon lines from stdin; pipe into it "
                "or pass --input -",
                file=stderr,
            )
            return EXIT_USAGE

    def emit(batch_number, cumulative):
        if not args.stream_json:
            print(
                f"pathscope: batch {batch_number}: "
                f"{cumulative.requests_analyzed} request(s), "
                f"{cumulative.candidate_count} candidate(s)",
                file=stderr,
            )
            return
        payload = {
            "batch": batch_number,
            "requests": cumulative.requests_analyzed,
            "candidates": cumulative.candidate_count,
            "findings": [finding.as_dict() for finding in cumulative.findings],
        }
        stdout.write(json.dumps(payload, ensure_ascii=False) + "\n")
        stdout.flush()

    try:
        if stdin_text is not None:
            result = stream_module.stream_text(
                stdin_text, options, batch_size=args.stream_batch, on_batch=emit
            )
        else:
            result = stream_module.stream_stdin(
                options, batch_size=args.stream_batch, on_batch=emit
            )
    except stream_module.StreamError as exc:
        print(f"error: {exc}", file=stderr)
        return EXIT_USAGE
    except KeyboardInterrupt:
        print("\ninterrupted", file=stderr)
        return EXIT_INTERRUPTED

    if args.stream_json:
        stdout.write(
            json.dumps(
                {
                    "complete": True,
                    "requests": result.report.requests_analyzed,
                    "candidates": result.report.candidate_count,
                },
                ensure_ascii=False,
            )
            + "\n"
        )
        # Machine-readable output never implies a gate; only --fail-on-findings does.
        return EXIT_FINDINGS if (args.fail_on_findings and result.report.new_count) else EXIT_OK

    if not args.quiet:
        for warning in result.warnings:
            print(f"warning: {warning}", file=stderr)
    colors = Palette(supports_color(stdout) and not args.no_color)
    rendered = stream_module.render_stream_summary(result, colors)
    print(rendered, file=stdout)

    if args.save_report:
        try:
            write_report(args.save_report, result.report, interactive=args.interactive)
        except (OSError, ValueError) as exc:
            print(f"error: cannot write report: {exc}", file=stderr)
            return EXIT_USAGE
    if args.ledger:
        try:
            ledger = ledger_module.open_ledger(args.ledger)
        except ledger_module.LedgerError as exc:
            print(f"error: {exc}", file=stderr)
            return EXIT_USAGE
        try:
            if args.ledger_mark_all:
                ledger.record_findings(
                    result.report.findings,
                    status=args.ledger_status,
                    reviewer=_reviewer_name(args),
                    note=args.review_note,
                )
        except ledger_module.LedgerError as exc:
            print(f"error: ledger write failed: {exc}", file=stderr)
            return EXIT_USAGE
        finally:
            ledger.close()
    if not args.quiet:
        print(
            "pathscope: candidates are for manual review, not confirmed vulnerabilities",
            file=stderr,
        )
    if args.fail_on_findings and result.report.new_count:
        return EXIT_FINDINGS
    return EXIT_OK



# ---------------------------------------------------------------------------
# 2.4 handlers: term packs, projects, ledger expiry, calibration
# ---------------------------------------------------------------------------
def _handle_init_terms(args, stderr) -> int:
    """``--init-terms FILE``: write a valid starter term pack."""
    target = args.init_terms
    directory = os.path.dirname(os.path.abspath(target))
    if directory and not os.path.isdir(directory):
        print(f"error: no such directory: {directory}", file=stderr)
        return EXIT_USAGE
    if os.path.exists(target):
        print(f"error: '{target}' already exists; refusing to overwrite", file=stderr)
        return EXIT_USAGE
    name = os.path.splitext(os.path.basename(target))[0] or "my-project"
    try:
        with open(target, "w", encoding="utf-8", newline="\n") as handle:
            handle.write(termpacks_module.starter_pack(name).to_json())
    except OSError as exc:
        print(f"error: cannot write '{target}': {exc.strerror or exc}", file=stderr)
        return EXIT_USAGE
    print(f"pathscope: wrote a starter term pack to {target}", file=stderr)
    print(
        "pathscope: edit 'terms', then pass it with --terms FILE",
        file=stderr,
    )
    return EXIT_OK


def _handle_list_terms(args, stdout, stderr) -> int:
    """``--list-terms FILE``: validate and summarise packs."""
    print(f"{PROGRAM} term packs", file=stdout)
    print(f"  {'pack':<24} {'terms':>9} {'ignore':>10}  description", file=stdout)
    failed = False
    for path in args.list_terms:
        try:
            pack = termpacks_module.load_pack(path)
        except termpacks_module.TermPackError as exc:
            print(f"  error: {exc}", file=stderr)
            failed = True
            continue
        print(f"  {termpacks_module.describe(pack)}", file=stdout)
        if pack.terms:
            print(f"    terms: {', '.join(pack.terms[:12])}", file=stdout)
            if len(pack.terms) > 12:
                print(f"    ... {len(pack.terms) - 12} more", file=stdout)
    return EXIT_USAGE if failed else EXIT_OK


def _handle_init_scope(args, stderr) -> int:
    """``--init-scope FILE``: write a starter scope file."""
    path = args.init_scope
    if os.path.exists(path):
        print(f"error: refusing to overwrite existing file '{path}'", file=stderr)
        return EXIT_USAGE
    try:
        with open(path, "w", encoding="utf-8", newline="\n") as handle:
            handle.write(scope_module.starter_scope())
    except OSError as exc:
        print(f"error: cannot write '{path}': {exc.strerror or exc}", file=stderr)
        return EXIT_USAGE
    print(f"wrote starter scope file to {path}", file=stderr)
    print(
        "note: a scope file records intent, it does not grant authorisation.",
        file=stderr,
    )
    return EXIT_OK


def _handle_init_waivers(args, stderr) -> int:
    """``--init-waivers FILE``: write a starter waiver file."""
    path = args.init_waivers
    if os.path.exists(path):
        print(f"error: refusing to overwrite existing file '{path}'", file=stderr)
        return EXIT_USAGE
    try:
        with open(path, "w", encoding="utf-8", newline="\n") as handle:
            handle.write(waivers_module.starter_waivers())
    except OSError as exc:
        print(f"error: cannot write '{path}': {exc.strerror or exc}", file=stderr)
        return EXIT_USAGE
    print(f"wrote starter waivers to {path}", file=stderr)
    print(
        "note: every waiver needs a reason, an owner and (ideally) an expiry.",
        file=stderr,
    )
    return EXIT_OK


def _handle_rule_precision(args, stdout, stderr) -> int:
    """``--rule-precision``: precision per rule from the ledger, then exit."""
    if not args.ledger:
        print("error: --rule-precision needs --ledger FILE", file=stderr)
        return EXIT_USAGE
    try:
        store = ledger_module.open_ledger(args.ledger)
    except ledger_module.LedgerError as exc:
        print(f"error: {exc}", file=stderr)
        return EXIT_USAGE
    try:
        reviews = store.all_reviews()
    finally:
        store.close()
    report = precision_module.rule_precision(reviews)
    print(precision_module.render_precision(report), file=stdout)
    return EXIT_OK


def _handle_explain_diff(args, stdout, stderr) -> int:
    """``--explain-diff OLD.json NEW.json``: why scores moved, then exit."""
    if len(args.explain_diff) != 2:
        print(
            "error: --explain-diff needs exactly two report files: "
            "--explain-diff OLD.json --explain-diff NEW.json",
            file=stderr,
        )
        return EXIT_USAGE
    old_path, new_path = args.explain_diff
    try:
        diff = scorechange_module.compare(old_path, new_path)
    except scorechange_module.ScoreDiffError as exc:
        print(f"error: {exc}", file=stderr)
        return EXIT_USAGE
    print(scorechange_module.render_score_diff(diff), file=stdout)
    return EXIT_OK


def _handle_ledger_merge(args, stdout, stderr) -> int:
    """``--ledger-merge OTHER --ledger INTO``: dry run unless --merge-apply."""
    if not args.ledger:
        print("error: --ledger-merge needs --ledger FILE (the destination)", file=stderr)
        return EXIT_USAGE
    if os.path.abspath(args.ledger) == os.path.abspath(args.ledger_merge):
        print("error: cannot merge a ledger into itself", file=stderr)
        return EXIT_USAGE
    if not os.path.exists(args.ledger_merge):
        print(
            f"error: ledger to merge not found: {args.ledger_merge}", file=stderr
        )
        return EXIT_USAGE
    try:
        left = ledger_module.open_ledger(args.ledger)
    except ledger_module.LedgerError as exc:
        print(f"error: {exc}", file=stderr)
        return EXIT_USAGE
    try:
        try:
            right = ledger_module.open_ledger(args.ledger_merge)
        except ledger_module.LedgerError as exc:
            print(f"error: {exc}", file=stderr)
            return EXIT_USAGE
        try:
            result = ledgermerge_module.plan(left, right, prefer=args.merge_prefer)
            if args.merge_apply:
                ledgermerge_module.apply_merge(left, right, result)
        except ledgermerge_module.MergeError as exc:
            print(f"error: {exc}", file=stderr)
            return EXIT_USAGE
        finally:
            right.close()
    finally:
        left.close()
    if args.merge_json:
        print(
            json.dumps(result.as_dict(), indent=2, ensure_ascii=False), file=stdout
        )
    else:
        print(ledgermerge_module.render_merge(result), file=stdout)
    return EXIT_OK


def _handle_init_project(args, stderr) -> int:
    """``--init-project DIR``: write DIR/.pathscope/project.json."""
    base = os.path.abspath(args.init_project)
    target_dir = os.path.join(base, project_module.PROJECT_DIR)
    target = os.path.join(target_dir, project_module.PROJECT_FILE)
    if os.path.exists(target):
        print(f"error: '{target}' already exists; refusing to overwrite", file=stderr)
        return EXIT_USAGE
    try:
        os.makedirs(target_dir, exist_ok=True)
        payload = project_module.starter_project(os.path.basename(base) or "my-project")
        with open(target, "w", encoding="utf-8", newline="\n") as handle:
            json.dump(payload, handle, indent=2)
            handle.write("\n")
    except OSError as exc:
        print(f"error: cannot write '{target}': {exc.strerror or exc}", file=stderr)
        return EXIT_USAGE
    print(f"pathscope: wrote {target}", file=stderr)
    print(
        "pathscope: paths in it are relative to the project root and must stay inside it",
        file=stderr,
    )
    return EXIT_OK


def _handle_show_project(args, stdout, stderr) -> int:
    """``--show-project``: what discovery found and what it would apply."""
    try:
        discovered = project_module.discover(enabled=not args.no_project)
    except project_module.ProjectError as exc:
        print(f"error: {exc}", file=stderr)
        return EXIT_USAGE
    print(
        project_module.render_project(
            discovered,
            searched_from=os.getcwd(),
        ),
        file=stdout,
    )
    return EXIT_OK


def _handle_ledger_expiry(args, stdout, stderr) -> int:
    """``--ledger-stale`` / ``--ledger-refresh``."""
    if not args.ledger:
        print("error: --ledger-stale and --ledger-refresh need --ledger FILE",
              file=stderr)
        return EXIT_USAGE
    try:
        store = ledger_module.open_ledger(args.ledger)
    except ledger_module.LedgerError as exc:
        print(f"error: {exc}", file=stderr)
        return EXIT_USAGE
    try:
        stale = store.stale()
        if args.ledger_refresh:
            changed = 0
            for review in stale:
                if store.clear_expiry(review.fingerprint,
                                      reviewer=_reviewer_name(args)):
                    changed += 1
            print(
                f"pathscope: cleared the expiry on {changed} review(s)",
                file=stderr,
            )
            stale = store.stale()
        print(render_stale_reviews(stale), file=stdout)
        return EXIT_OK
    finally:
        store.close()


def _handle_ledger_scores(args, stdout, stderr) -> int:
    """``--ledger-scores``: score distribution of ledger reviews."""
    if not args.ledger:
        print("error: --ledger-scores needs --ledger FILE", file=stderr)
        return EXIT_USAGE
    try:
        store = ledger_module.open_ledger(args.ledger)
    except ledger_module.LedgerError as exc:
        print(f"error: {exc}", file=stderr)
        return EXIT_USAGE
    try:
        print(
            calibrate_module.render_ledger_scores(store.all_reviews()),
            file=stdout,
        )
        return EXIT_OK
    finally:
        store.close()


def _handle_calibrate(args, stdout, stderr) -> int:
    """``--calibrate``: recommend a threshold from the ledger."""
    if not args.ledger:
        print("error: --calibrate needs --ledger FILE", file=stderr)
        return EXIT_USAGE
    try:
        store = ledger_module.open_ledger(args.ledger)
    except ledger_module.LedgerError as exc:
        print(f"error: {exc}", file=stderr)
        return EXIT_USAGE
    try:
        try:
            result = calibrate_module.calibrate(store)
        except calibrate_module.CalibrationError as exc:
            print(f"error: {exc}", file=stderr)
            return EXIT_USAGE
        print(calibrate_module.render_calibration(result), file=stdout)
        return EXIT_OK
    finally:
        store.close()


def render_stale_reviews(reviews) -> str:
    """Text table for ``--ledger-stale``."""
    lines = ["PathScope stale reviews", "=" * 84]
    if not reviews:
        lines.append("No expired reviews: every acceptance is still current.")
        return "\n".join(lines)
    lines.append(
        f"{len(reviews)} review(s) passed their expiry and need another look:"
    )
    lines.append("")
    lines.append(
        f"{'status':<16} {'host':<22} {'parameter':<20} {'expired':<12} "
        f"{'reviewer':<12} fingerprint"
    )
    for review in reviews[: analytics_module.MAX_TABLE_ROWS]:
        lines.append(
            f"{review.status:<16} {review.host[:22]:<22} {review.parameter[:20]:<20} "
            f"{review.expires_at[:10]:<12} {review.reviewer[:12]:<12} "
            f"{review.fingerprint}"
        )
    if len(reviews) > analytics_module.MAX_TABLE_ROWS:
        lines.append(f"... {len(reviews) - analytics_module.MAX_TABLE_ROWS} more")
    lines.append("")
    lines.append(
        "These still hide their candidates. Re-review them, then either set a new "
    )
    lines.append("expiry or clear it with --ledger-refresh.")
    return "\n".join(lines)


def _apply_project(args, project) -> list:
    """Fill unset command-line options from a discovered project.

    Returns the list of option names the project supplied, for the stderr note.
    A flag already on the command line is never touched.
    """
    supplied: list = []
    pairs = (
        ("config", "config"),
        ("policy", "policy"),
        ("rules", "rules"),
        ("baseline", "baseline"),
        ("ledger", "ledger"),
        ("history", "history"),
    )
    for attribute, label in pairs:
        if getattr(args, attribute, None):
            continue
        value = getattr(project, attribute, "")
        if value:
            setattr(args, attribute, value)
            supplied.append(label)
    if not args.terms and project.terms:
        args.terms = list(project.terms)
        supplied.append("terms")
    return supplied


# ---------------------------------------------------------------------------
# 2.4: capture diff and HTML/JS extraction runners
# ---------------------------------------------------------------------------
def _load_capture(path: str, input_format: str):
    """Load one capture file through the normal input pipeline."""
    if not os.path.exists(path):
        raise InputError(f"capture not found: {path}")
    return load_file(path, input_format)


def _run_capture_diff(args, stdout, stderr) -> int:
    """``--diff-capture OLD``: compare an earlier capture with ``-i`` files."""
    if not args.input:
        print(
            "error: --diff-capture needs the new capture via -i/--input "
            f"(got {PROGRAM} --diff-capture old.har -i new.har)",
            file=stderr,
        )
        return EXIT_USAGE
    try:
        old = _load_capture(args.diff_capture, args.input_format)
    except (InputError, OSError) as exc:
        print(f"error: cannot read '{args.diff_capture}': {exc}", file=stderr)
        return EXIT_USAGE
    new = LoadResult()
    for path in args.input:
        try:
            new.extend(_load_capture(path, args.input_format))
        except (InputError, OSError) as exc:
            print(f"error: cannot read '{path}': {exc}", file=stderr)
            return EXIT_USAGE
    try:
        diff = capturediff_module.compare(old.requests, new.requests)
    except capturediff_module.CaptureDiffError as exc:
        print(f"error: {exc}", file=stderr)
        return EXIT_USAGE

    if args.diff_json:
        payload = diff.as_dict()
        payload["tool"] = PROGRAM
        payload["version"] = __version__
        payload["before"] = args.diff_capture
        payload["after"] = list(args.input)
        payload["network_requests_made"] = 0
        print(json.dumps(payload, indent=2, ensure_ascii=False), file=stdout)
    else:
        print(
            capturediff_module.render_diff(
                diff, old_label=args.diff_capture, new_label=", ".join(args.input)
            ),
            file=stdout,
        )
    if not args.quiet:
        print(
            f"pathscope: {len(diff.changes)} parameter change(s), "
            f"{len(diff.new_endpoints)} new endpoint(s)",
            file=stderr,
        )
    return EXIT_FINDINGS if diff.has_differences else EXIT_OK


def _run_extract(args, options, stdout, stderr) -> int:
    """``--extract FILE``: analyse endpoint strings found in local HTML/JS."""
    if args.url or args.input:
        print(
            "error: --extract reads local files; drop --url/-i or run them separately",
            file=stderr,
        )
        return EXIT_USAGE
    try:
        found = extractor_module.extract_paths(
            args.extract,
            base_host=args.extract_host or "",
            keep_all_hosts=args.extract_all_hosts,
        )
    except extractor_module.ExtractError as exc:
        print(f"error: {exc}", file=stderr)
        return EXIT_USAGE
    if not found.requests:
        print(extractor_module.render_extract(found), file=stdout)
        for warning in found.warnings:
            print(f"warning: {warning}", file=stderr)
        return EXIT_USAGE

    report_data = analyze_requests(found.requests, options)
    report_data.warnings = list(found.warnings) + list(report_data.warnings)
    report_data.rules = options.book.as_dict()
    report_data.rules_source = options.book.source
    colors = Palette(supports_color(stdout) and not args.no_color)
    print(extractor_module.render_extract(found), file=stdout)
    print("", file=stdout)
    if args.output_format == FORMAT_TEXT:
        print(render_text(report_data, colors, group_by=args.group_by), file=stdout)
    else:
        print(render(report_data, args.output_format, colors), file=stdout)
    if args.save_report:
        try:
            write_report(args.save_report, report_data, interactive=args.interactive)
        except (OSError, ValueError) as exc:
            print(f"error: cannot write report: {exc}", file=stderr)
            return EXIT_USAGE
    if not args.quiet:
        print(f"pathscope: {summarize(report_data)}", file=stderr)
        print(
            "pathscope: candidates are for manual review, not confirmed vulnerabilities",
            file=stderr,
        )
    if args.fail_on_findings and report_data.new_count:
        return EXIT_FINDINGS
    return EXIT_OK


def _mark_reviewed_status(report_data, ledger_store) -> int:
    """Set ``finding.status = "reviewed"`` for fingerprints in the ledger.

    This is what makes ``--ledger`` consistent across *every* output: SARIF
    suppressions, JUnit ``<skipped>``, the policy gate and the text report all
    already understand the ``reviewed`` status, so marking happens once here
    rather than in each renderer.
    """
    reviewed = ledger_store.fingerprints()
    if not reviewed:
        return 0
    marked = 0
    for finding in report_data.findings:
        if finding.fingerprint in reviewed and finding.status != "reviewed":
            finding.status = "reviewed"
            marked += 1
    return marked
