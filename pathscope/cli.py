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
import sys
from typing import Optional, Sequence

from . import (
    GITHUB_URL,
    INSTAGRAM_URL,
    PROGRAM,
    SUPPORT_URL,
    __version__,
)
from .config import Config, ConfigError, describe_schema, load_config, merge_ignore
from .detector import DEFAULT_MIN_SCORE, AnalysisOptions, analyze_requests, summarize
from .report import (
    FORMAT_JSON,
    FORMAT_TEXT,
    FORMATS,
    Palette,
    render,
    render_banner,
    supports_color,
)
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
            "  0 no candidates   1 candidates with --fail-on-findings\n"
            "  2 usage/input error   3 internal error   130 interrupted\n"
            "\n"
            "configuration file (--config FILE, JSON, literal terms only):\n"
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
        metavar="{auto,urls,har,text,json,csv,sarif}",
        help="input selector (har/urls/auto) or output format (text/json/csv/sarif)",
    )
    source.add_argument(
        "--input-format",
        choices=INPUT_FORMATS,
        default=None,
        metavar="{auto,urls,har}",
        help="force the input format for files and stdin (default: auto-detect)",
    )

    output = parser.add_argument_group("output")
    output.add_argument(
        "--output-format",
        choices=FORMATS,
        default=None,
        metavar="{text,json,csv,sarif}",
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

    tuning = parser.add_argument_group("detection and configuration")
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
    config = Config()
    if args.config:
        try:
            config = load_config(args.config)
        except ConfigError as exc:
            print(f"error: {exc}", file=stderr)
            return EXIT_USAGE

    min_score = args.min_score if args.min_score is not None else config.min_score
    if not 0 <= min_score <= 100:
        parser.error("--min-score must be between 0 and 100")

    max_passes = (
        args.max_decode_passes
        if args.max_decode_passes is not None
        else config.max_decode_passes
    )
    if not 0 <= max_passes <= 5:
        parser.error("--max-decode-passes must be between 0 and 5")

    show_values = bool(args.show_values or config.show_values)

    needs_stdin = "-" in args.input
    if stdin_text is None and needs_stdin:
        stdin_text = _read_stdin()
    elif stdin_text is None and not args.url and not args.input and stdin_is_pipe():
        stdin_text = _read_stdin()

    try:
        loaded = collect_inputs(args, stdin_text)
    except InputError as exc:
        print(f"error: {exc}", file=stderr)
        return EXIT_USAGE
    except KeyboardInterrupt:
        print("\ninterrupted", file=stderr)
        return EXIT_INTERRUPTED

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

    options = AnalysisOptions(
        min_score=min_score,
        max_decode_passes=max_passes,
        extra_terms=tuple(config.merged_terms()),
        ignore_params=tuple(merge_ignore(args.ignore_param, config)),
        show_values=show_values,
    )

    try:
        report = analyze_requests(loaded.requests, options)
        report.warnings = list(loaded.warnings)
        report.skipped = loaded.skipped
        colors = Palette(supports_color(stdout) and not args.no_color)
        rendered = render(report, args.output_format, colors)
    except Exception as exc:  # noqa: BLE001 - last-resort guard, never crash
        print(f"error: could not produce the report ({exc})", file=stderr)
        return EXIT_INTERNAL

    stdout.write(rendered)
    if not rendered.endswith("\n"):
        stdout.write("\n")
    stdout.flush()

    if not quiet:
        print(f"pathscope: {summarize(report)}", file=stderr)
        if report.candidate_count and args.output_format == FORMAT_TEXT:
            print(
                "pathscope: candidates are for manual review, not confirmed vulnerabilities",
                file=stderr,
            )

    if args.fail_on_findings and report.candidate_count:
        return EXIT_FINDINGS
    return EXIT_OK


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
