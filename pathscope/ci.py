"""CI helpers: JUnit XML, GitHub annotations and a ``--self-test`` runner.

All three are pure functions over a :class:`pathscope.detector.Report`, so they
are testable without touching the network, the filesystem or a CI provider.

JUnit XML
    One ``<testcase>`` per confidence band plus one per finding, so a CI UI
    lists every candidate. Failures carry the fingerprint, which keeps a
    baseline stable across runs.

GitHub annotations
    ``::warning`` / ``::notice`` workflow commands on stdout, which the
    Actions runner turns into inline PR annotations. Every dynamic field is
    escaped per GitHub's documented rules, and values are never included.

Self-test
    A built-in suite of assertions about this installation: banner strings,
    parsing, scoring and privacy defaults. It never reads user files.
"""

from __future__ import annotations

from typing import Dict, List, Sequence
from xml.sax.saxutils import escape as xml_escape, quoteattr

from . import PROGRAM, __version__, banner_lines
from .detector import Report
from .report import DISCLAIMER

# ---------------------------------------------------------------------------
# JUnit XML
# ---------------------------------------------------------------------------
JUNIT_BANDS = ("high", "medium", "low")


def _attr(value: object) -> str:
    return quoteattr(str(value))


def render_junit(report: Report, suite_name: str = "PathScope") -> str:
    """Return a JUnit XML document describing this run."""
    counts = report.confidence_counts
    failures = 0
    cases: List[str] = []

    for band in JUNIT_BANDS:
        band_count = counts.get(band, 0)
        if band_count:
            failures += 1
            inner = (
                f"<failure message={_attr(f'{band_count} {band} candidate(s)')} "
                f"type={_attr('PathScopeCandidates')}>"
                + xml_escape(
                    f"{band_count} {band}-confidence candidate(s) for manual review.\n"
                    + DISCLAIMER
                )
                + "</failure>"
            )
            cases.append(
                f'    <testcase classname={_attr(suite_name + ".confidence")} '
                f'name={_attr(band)}>{inner}</testcase>'
            )
        else:
            cases.append(
                f'    <testcase classname={_attr(suite_name + ".confidence")} '
                f'name={_attr(band)}/>'
            )

    for finding in report.findings:
        name = f"{finding.host} {finding.location}:{finding.parameter}"
        message = (
            f"score {finding.score}/100, rule {finding.rule}, "
            f"fingerprint {finding.fingerprint}"
        )
        inner = (
            f"<failure message={_attr(message)} type={_attr('PathScopeCandidate')}>"
            + xml_escape("\n".join(finding.reasons) or DISCLAIMER)
            + "</failure>"
        )
        cases.append(
            f'    <testcase classname={_attr(suite_name + ".candidates")} '
            f"name={_attr(name)}>{inner}</testcase>"
        )

    metadata = (
        f"requests={report.requests_analyzed} parameters={report.parameters_analyzed} "
        f"candidates={report.candidate_count} mode={report.mode} "
        f"new={report.new_count} known={report.known_count} "
        f"resolved={len(report.resolved)}"
    )
    lines = [
        '<?xml version="1.0" encoding="UTF-8"?>',
        f'<testsuites name={_attr(PROGRAM)}>',
        f'  <testsuite name={_attr(suite_name)} tests="{len(cases)}" '
        f'failures="{failures}" errors="0" skipped="0" '
        f'time="{report.stats.get("total_seconds", 0.0):.3f}">',
        f"    <properties>"
        f'<property name="version" value={_attr(__version__)}/>'
        f'<property name="min_score" value={_attr(report.min_score)}/>'
        f"</properties>",
        f"    <!-- {xml_escape(metadata)} -->",
    ]
    lines.extend(cases)
    lines.append("  </testsuite>")
    lines.append("</testsuites>")
    return "\n".join(lines) + "\n"


# ---------------------------------------------------------------------------
# GitHub Actions annotations
# ---------------------------------------------------------------------------
#: GitHub workflow-command escaping (documented in the Actions toolkit).
_GH_ESCAPE = {"%": "%25", "\r": "%0D", "\n": "%0A"}
_GH_PROPERTY_ESCAPE = {":": "%3A", ",": "%2C"}


def _gh_escape(value: str) -> str:
    for char, replacement in _GH_ESCAPE.items():
        value = value.replace(char, replacement)
    return value


def _gh_property(value: str) -> str:
    value = _gh_escape(value)
    for char, replacement in _GH_PROPERTY_ESCAPE.items():
        value = value.replace(char, replacement)
    return value


def render_github_annotations(report: Report) -> str:
    """Return workflow commands (one per finding) for GitHub Actions.

    High-confidence candidates become warnings, medium/low become notices.
    Known findings are annotated as notices only when they are visible in the
    report (``--show-known``); resolved entries produce nothing.
    """
    lines: List[str] = [
        f"::notice title=PathScope::Analyzed {report.requests_analyzed} request(s); "
        f"{report.candidate_count} candidate(s) for manual review."
    ]
    for finding in report.findings:
        level = "warning" if finding.confidence == "high" else "notice"
        reason = finding.reasons[0] if finding.reasons else "heuristic match"
        title = f"PathScope {finding.confidence}: {finding.parameter}"
        message = (
            f"{finding.host} {finding.location} parameter '{finding.parameter}' "
            f"scored {finding.score}/100 ({finding.rule}); {reason}. "
            f"fingerprint {finding.fingerprint}. Candidate for manual review only."
        )
        lines.append(
            f"::{level} file={_gh_property(finding.resource)},"
            f"title={_gh_property(title)}::{_gh_escape(message)}"
        )
    if report.mode == "diff":
        lines.append(
            f"::notice title=PathScope diff::{report.new_count} new, "
            f"{report.known_count} known, {len(report.resolved)} resolved "
            f"(baseline {_gh_escape(report.baseline_source or 'unspecified')})."
        )
    return "\n".join(lines) + "\n"


# ---------------------------------------------------------------------------
# Self-test
# ---------------------------------------------------------------------------
def _selftest_checks() -> List[tuple]:
    """Assertions about this installation. Returns ``[(name, callable)]``."""
    from . import config, heuristics, sources, textutil, writers

    def banner_exact() -> None:
        lines = banner_lines()
        assert len(lines) == 3, "expected three banner lines"
        assert any(line.startswith("GitHub: https://") for line in lines), "GitHub link"
        assert all(": " in line for line in lines), "label: url format"

    def url_parse() -> None:
        info = sources.parse_url("https://Example.TEST:8443/a/b?x=1")
        assert info.host == "example.test", info.host
        assert info.port == 8443, info.port
        assert info.path == "/a/b", info.path

    def query_split() -> None:
        pairs = sources.split_query("a=1&a=2&b=%2e%2e")
        assert [name for name, _value in pairs] == ["a", "a", "b"], pairs

    def traversal_scores() -> None:
        analysis = heuristics.analyze_parameter("file", "../../etc/passwd")
        assert "value-traversal" in analysis.rules, analysis.rules
        assert analysis.score >= 60, analysis.score

    def ordinary_ignored() -> None:
        assert not heuristics.analyze_parameter("lang", "en").evidence, "lang/en"
        assert not heuristics.analyze_parameter("q", "hello").evidence, "q/hello"

    def values_hidden() -> None:
        request = sources.request_from_url(
            "https://a.test/?file=secret.txt", sources.SOURCE_URL, "--self-test"
        )
        from . import detector

        report = detector.analyze_requests([request], detector.AnalysisOptions())
        finding = report.findings[0]
        assert finding.value is None, "values must be hidden by default"

    def config_roundtrip() -> None:
        payload = config.dump_example()
        parsed = config.validate_payload(payload)
        assert parsed.min_score == payload["min_score"], "min_score roundtrip"

    def report_renderers() -> None:
        from . import detector, report as report_module

        request = sources.request_from_url(
            "https://a.test/?file=../../etc/passwd", sources.SOURCE_URL, "--self-test"
        )
        report = detector.analyze_requests([request], detector.AnalysisOptions())
        from .writers import render_html, render_markdown

        palette = report_module.Palette(False)
        renderers = {
            "markdown": lambda: render_markdown(report),
            "html": lambda: render_html(report),
            "json": lambda: report_module.render_json(report),
            "csv": lambda: report_module.render_csv(report),
            "sarif": lambda: report_module.render_sarif(report),
            "junit": lambda: render_junit(report),
            "text": lambda: report_module.render_text(report, palette),
        }
        for name, render in renderers.items():
            text = render()
            assert text and "a.test" in text, name

    def html_escapes() -> None:
        from . import detector

        request = sources.request_from_url(
            "https://a.test/?file=<script>x</script>", sources.SOURCE_URL, "--self-test"
        )
        report = detector.analyze_requests([request], detector.AnalysisOptions())
        markup = writers.render_html(report)
        assert "<script>x</script>" not in markup, "unescaped markup in HTML"

    def decode_bounded() -> None:
        forms = textutil.decode_forms("%25252e%25252e", 1)
        passes, text = forms[-1]
        assert passes <= 1, passes
        assert "%25" in text, text

    return [
        ("banner strings are exact", banner_exact),
        ("URLs are parsed locally", url_parse),
        ("query strings split literally", query_split),
        ("traversal values score", traversal_scores),
        ("ordinary parameters stay quiet", ordinary_ignored),
        ("values are hidden by default", values_hidden),
        ("configuration validates", config_roundtrip),
        ("every renderer produces a report", report_renderers),
        ("HTML output escapes input", html_escapes),
        ("decoding is bounded", decode_bounded),
    ]


def run_selftest() -> List[Dict[str, object]]:
    """Run every built-in check. Returns ``[{name, passed, error}]``."""
    results: List[Dict[str, object]] = []
    for name, check in _selftest_checks():
        try:
            check()
        except Exception as exc:  # noqa: BLE001 - a failed check is data, not a crash
            results.append({"name": name, "passed": False, "error": str(exc) or type(exc).__name__})
        else:
            results.append({"name": name, "passed": True, "error": ""})
    return results


def render_selftest(results: Sequence[Dict[str, object]]) -> str:
    """Human-readable ``--self-test`` output."""
    lines = [f"{PROGRAM} self-test ({__version__})"]
    failures = 0
    for entry in results:
        status = "ok  " if entry["passed"] else "FAIL"
        suffix = "" if entry["passed"] else f" - {entry['error']}"
        lines.append(f"  [{status}] {entry['name']}{suffix}")
        if not entry["passed"]:
            failures += 1
    lines.append("")
    if failures:
        lines.append(f"{failures} of {len(results)} checks failed.")
    else:
        lines.append(f"All {len(results)} checks passed. No network access was used.")
    return "\n".join(lines)


__all__ = [
    "JUNIT_BANDS",
    "render_github_annotations",
    "render_junit",
    "render_selftest",
    "run_selftest",
]
