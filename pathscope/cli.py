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

    config, error = _apply_preset_and_config(args)
    if error:
        print(f"error: {error}", file=stderr)
        return EXIT_USAGE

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

    if not loaded.requests:
        print("error: no usable input found.", file=stderr)
        print(
            "       Use --url URL, -i/--input FILE (or - for stdin), "
            "or pipe URLs/HAR on stdin.",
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
        if args.github_annotations:
            rendered = ci_module.render_github_annotations(report_data)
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

    # -- gates: --policy first (more specific), then --fail-on-findings --
    if policy is not None:
        result = evaluate_policy(report_data, policy)
        if not quiet or not result.passed:
            print(f"pathscope: {result.describe()}", file=stderr)
        if not result.passed:
            return EXIT_FINDINGS
        return EXIT_OK

    if args.fail_on_findings and report_data.new_count:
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
