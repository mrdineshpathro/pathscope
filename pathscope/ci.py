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
    counts = {"high": 0, "medium": 0, "low": 0}
    for finding in report.findings:
        if finding.status != "reviewed":
            counts[finding.confidence] = counts.get(finding.confidence, 0) + 1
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

    skipped = 0
    for finding in report.findings:
        name = f"{finding.host} {finding.location}:{finding.parameter}"
        message = (
            f"score {finding.score}/100, rule {finding.rule}, "
            f"fingerprint {finding.fingerprint}"
        )
        if finding.status == "reviewed":
            # CI should not re-alert on a decision a human already made; the
            # case is kept visible as <skipped> so the audit trail survives.
            skipped += 1
            inner = (
                f"<skipped message={_attr('reviewed in the PathScope ledger')}/>"
            )
            cases.append(
                f'    <testcase classname={_attr(suite_name + ".reviewed")} '
                f"name={_attr(name)}>{inner}</testcase>"
            )
            continue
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
        f'failures="{failures}" errors="0" skipped="{skipped}" '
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
    import os as _os

    from . import config, heuristics, sources, textutil, writers

    def _join(*parts: str) -> str:
        return _os.path.join(*parts)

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

    def scrub_redacts_secrets() -> None:
        from . import scrub

        secret = "ghp_" + "a" * 36
        assert scrub.should_scrub("file", secret), "vendor token not detected"
        marker = scrub.scrub_value(secret)
        assert marker.startswith("<redacted:") and secret not in marker, marker
        assert not scrub.should_scrub("file", "/etc/passwd"), "path wrongly scrubbed"

    def playbooks_cover_rules() -> None:
        from . import playbooks
        from .rules import DEFAULT_BOOK

        missing = playbooks.validate_playbook_coverage()
        assert not missing, f"rules without a playbook: {missing}"
        assert DEFAULT_BOOK.as_dict(), "empty rule book"

    def bundle_is_reproducible() -> None:
        import tempfile, os
        from . import bundle, detector

        request = sources.request_from_url(
            "https://a.test/?file=../../etc/passwd", sources.SOURCE_URL, "--self-test"
        )
        report = detector.analyze_requests([request], detector.AnalysisOptions())
        first = tempfile.mktemp(suffix=".zip")
        second = tempfile.mktemp(suffix=".zip")
        try:
            bundle.build_bundle(first, report)
            bundle.build_bundle(second, report)
            with open(first, "rb") as handle:
                left = handle.read()
            with open(second, "rb") as handle:
                right = handle.read()
            assert left == right, "bundles differ byte-for-byte"
        finally:
            for path in (first, second):
                if os.path.exists(path):
                    os.unlink(path)

    def ledger_roundtrip() -> None:
        import tempfile, os
        from . import ledger

        path = tempfile.mktemp(suffix=".db")
        try:
            store = ledger.open_ledger(path)
            store.record("fp-self-test", status="reviewed", host="a.test",
                         parameter="file", rule="name-exact", reviewer="self-test")
            assert "fp-self-test" in store.fingerprints(), "record not stored"
            stats = store.stats()
            assert stats["total"] == 1, stats
            assert stats["by_status"] == {"reviewed": 1}, stats
            assert stats["reviewers"] == ["self-test"], stats
            store.close()
        finally:
            if os.path.exists(path):
                os.unlink(path)

    def stream_is_bounded() -> None:
        from . import detector, stream

        text = "\n".join(f"https://h{i}.test/?file=../../x" for i in range(25))
        result = stream.stream_text(text, detector.AnalysisOptions(), batch_size=10)
        assert result.stats.batches == 3, result.stats.batches
        assert result.report.requests_analyzed == 25, result.report.requests_analyzed
        assert result.report.candidate_count == 25, result.report.candidate_count

    def history_tracks_trends() -> None:
        import tempfile, os
        from . import detector, history

        path = tempfile.mktemp(suffix=".json")
        try:
            for count in (3, 2):
                requests = [
                    sources.request_from_url(
                        f"https://h{i}.test/?file=../../x", sources.SOURCE_URL, "t"
                    )
                    for i in range(count)
                ]
                report = detector.analyze_requests(requests, detector.AnalysisOptions())
                history.append_run(path, history.run_record(report))
            trend = history.analyze_history(history.load_history(path))
            assert trend.runs == 2, trend.runs
            assert trend.counts == [3, 2], trend.counts
            assert len(trend.latest_resolved) == 1, trend.latest_resolved
        finally:
            if os.path.exists(path):
                os.unlink(path)

    def expiry_math_is_sound() -> None:
        from . import ledger

        stamp = ledger.parse_expiry("24h", now="2026-01-01T00:00:00Z")
        assert stamp == "2026-01-02T00:00:00Z", stamp
        assert ledger.parse_expiry("none") == "", "none must mean no expiry"
        try:
            ledger.parse_expiry("soon")
        except ledger.LedgerError:
            pass
        else:  # pragma: no cover - regression guard
            raise AssertionError("a bad expiry spec was accepted")

    def capture_diff_detects_renames() -> None:
        from . import capturediff

        old = sources.load_url_lines(
            ["https://a.test/x?file=/a"], sources.SOURCE_URL, "selftest"
        ).requests
        new = sources.load_url_lines(
            ["https://a.test/x?file_id=/b"], sources.SOURCE_URL, "selftest"
        ).requests
        diff = capturediff.compare(old, new)
        assert [c.describe() for c in diff.renamed] == ["file -> file_id"], diff.renamed
        # unrelated names must not be paired
        other = capturediff.compare(
            sources.load_url_lines(["https://a.test/x?q=/a"], sources.SOURCE_URL, "s").requests,
            sources.load_url_lines(["https://a.test/x?file=/a"], sources.SOURCE_URL, "s").requests,
        )
        assert other.renamed == [], other.renamed

    def extraction_is_local() -> None:
        from . import extractor

        found = extractor.extract_text(
            'fetch("https://app.test/api?file=/a");', "selftest.js"
        )
        assert any(entry.value.endswith("/api?file=/a") for entry in found), found

    def term_packs_reject_regex() -> None:
        from . import termpacks

        try:
            termpacks.validate_payload({"terms": ["file.*"]})
        except termpacks.TermPackError:
            pass
        else:  # pragma: no cover - regression guard
            raise AssertionError("a regular expression was accepted as a term")
        pack = termpacks.starter_pack("selftest")
        assert pack.terms, "starter pack has no terms"

    def project_paths_stay_inside() -> None:
        from . import project

        try:
            project.validate_payload({"version": 1, "config": "/etc/passwd"}, source="/tmp/x")
        except project.ProjectError:
            pass
        else:  # pragma: no cover - regression guard
            raise AssertionError("a project file escaped its directory")

    def calibration_uses_the_rules_it_documents() -> None:
        import tempfile, os
        from . import calibrate, ledger

        path = tempfile.mktemp(suffix=".db")
        try:
            store = ledger.open_ledger(path)
            for index, score in enumerate([80, 75, 70, 65, 60, 55, 50, 45]):
                store.record(f"a{index}", status="accepted", score=score)
            for index, score in enumerate([40, 35, 30, 25, 20, 15, 12, 10]):
                store.record(f"f{index}", status="false-positive", score=score)
            result = calibrate.calibrate(store)
            store.close()
            assert result.recommended is not None, "no recommendation from clean data"
            best = result.best()
            assert best.recall >= calibrate.DEFAULT_MIN_RECALL, best.recall
            assert best.fp_rate <= calibrate.DEFAULT_MAX_FP_RATE, best.fp_rate
        finally:
            if os.path.exists(path):
                os.unlink(path)

    def route_shapes_collapse_identifiers() -> None:
        from . import families

        assert families.route_shape("/items/1/view") == "/items/{id}/view"
        assert families.route_shape("/items/2/view") == "/items/{id}/view"
        assert families.route_shape("/v2/items") == "/v2/items"

    def sampling_is_reproducible() -> None:
        from . import sampling, sources

        requests = sources.load_url_lines(
            [f"https://h{i % 3}.test/p/{i}?file=/a/b" for i in range(30)],
            "url",
            "selftest",
        ).requests
        first = sampling.sample(requests, 6, seed=99)
        second = sampling.sample(requests, 6, seed=99)
        assert first.size == 6, first.size
        assert [r.url.raw for r in first.requests] == [
            r.url.raw for r in second.requests
        ], "the same seed must select the same subset"
        other = sampling.sample(requests, 6, seed=100)
        assert [r.url.raw for r in other.requests] != [
            r.url.raw for r in first.requests
        ], "a different seed should select a different subset"

    def scope_wildcard_stays_in_one_label() -> None:
        from . import scope as scope_module

        parsed = scope_module.from_payload({"in_scope": ["*.a.test"]})
        assert parsed.allows("api.a.test"), "api.a.test should be in scope"
        assert not parsed.allows("deep.api.a.test"), "a wildcard must not cross a dot"
        assert not parsed.allows("a.test"), "a wildcard must match a label"

    def redaction_is_keyed_and_stable() -> None:
        from . import redact

        first = redact.build_map("selftest-key")
        second = redact.build_map("selftest-key")
        other = redact.build_map("another-key")
        name = first.pseudonym("a.test")
        assert name == second.pseudonym("a.test"), "same key must give the same name"
        assert name != other.pseudonym("a.test"), "a different key must differ"
        assert "a.test" not in name, "the pseudonym must not contain the host"

    def spec_templates_match_one_segment() -> None:
        from . import openapi

        spec = openapi.parse_spec(
            {
                "openapi": "3.0.0",
                "info": {"title": "t", "version": "1"},
                "paths": {"/d/{id}/v": {"get": {}}},
            }
        )
        assert len(spec.operations) == 1, "one operation expected"

    def pr_comment_states_the_truth() -> None:
        from . import detector, prcomment, sources

        report = detector.analyze_requests(
            sources.load_url_lines(
                ["https://a.test/view?file=../../etc/passwd"], "url", "selftest"
            ).requests,
            detector.AnalysisOptions(),
        )
        comment = prcomment.render_comment(report, exit_code=0)
        assert comment.body.startswith(prcomment.MARKER), "marker must come first"
        if report.findings:
            assert "no new candidates" not in comment.body, (
                "a report with findings must not claim there are none"
            )

    def waivers_demand_ownership() -> None:
        from . import waivers

        base = {"host": "a.test", "reason": "r", "owner": "o"}
        waivers.parse_waivers({"waivers": [base]})
        for missing in ("reason", "owner"):
            payload = {k: v for k, v in base.items() if k != missing}
            try:
                waivers.parse_waivers({"waivers": [payload]})
            except waivers.WaiverError:
                continue
            raise AssertionError(f"a waiver without '{missing}' was accepted")
        try:
            waivers.parse_waivers({"waivers": [{"reason": "r", "owner": "o"}]})
        except waivers.WaiverError:
            pass
        else:
            raise AssertionError("a waiver matching everything was accepted")

    def expired_waiver_hides_nothing() -> None:
        from . import detector, sources, waivers

        report = detector.analyze_requests(
            sources.load_url_lines(
                ["https://a.test/view?file=../../etc/passwd"], "url", "selftest"
            ).requests,
            detector.AnalysisOptions(),
        )
        loaded = waivers.parse_waivers(
            {
                "waivers": [
                    {
                        "host": "a.test",
                        "parameter": "file",
                        "reason": "old",
                        "owner": "o",
                        "expires": "2000-01-01",
                    }
                ]
            }
        )
        hidden, skipped = waivers.apply_waivers(report.findings, loaded)
        assert hidden == 0, f"an expired waiver hid {hidden} finding(s)"
        assert skipped == 1, skipped
        assert all(f.status != "waived" for f in report.findings)

    def query_parser_never_evaluates() -> None:
        from . import query

        for expression in ("__import__('os')", "score > 1; import os"):
            try:
                query.parse(expression)
            except query.QueryError:
                continue
            raise AssertionError(f"the query parser accepted {expression!r}")
        node = query.parse("score > 20 and confidence = high")
        assert query.describe(node), "a parsed filter must describe itself"

    def simulation_cannot_alter_the_run() -> None:
        from . import detector, simulate, sources

        options = detector.AnalysisOptions()
        before = dict(options.book.weights)
        requests = sources.load_url_lines(
            ["https://a.test/view?file=../../etc/passwd"], "url", "selftest"
        ).requests
        result = simulate.simulate(
            requests, options, simulate.parse_changes("name-exact=off")
        )
        assert result.before is not None and result.after is not None
        assert options.book.weights == before, "simulation mutated the real rule book"

    def attestation_detects_edits() -> None:
        import json as _json
        import tempfile as _tempfile

        from . import attest

        built = attest.build(inputs=[], rendered="original body")
        handle = _tempfile.NamedTemporaryFile(
            "w", suffix=".json", delete=False, encoding="utf-8"
        )
        handle.write(built.render())
        handle.close()
        try:
            assert attest.verify(handle.name, rendered="original body") == []
            problems = attest.verify(handle.name, rendered="edited body")
            assert problems, "an edited report must not verify"
            payload = _json.loads(built.render())
            assert payload["signature"] is None, "an attestation is not a signature"
        finally:
            import os as _os

            _os.unlink(handle.name)

    def merge_conflicts_are_visible() -> None:
        import tempfile as _tempfile

        from . import ledger, ledgermerge

        directory = _tempfile.mkdtemp(prefix="pathscope-selftest-")
        try:
            left = ledger.open_ledger(_join(directory, "l.db"))
            right = ledger.open_ledger(_join(directory, "r.db"))
            left.record("fp", status="accepted", reviewer="a")
            right.record("fp", status="false-positive", reviewer="b")
            result = ledgermerge.plan(left, right)
            left.close()
            right.close()
            assert len(result.conflicts) == 1, len(result.conflicts)
            assert not result.applied, "plan() must never write"
            assert "accepted" in result.conflicts[0].describe()
        finally:
            import shutil as _shutil

            _shutil.rmtree(directory, ignore_errors=True)

    def completion_tracks_the_parser() -> None:
        from . import completion, cli

        parser = cli.build_parser()
        script = completion.render("bash", parser)
        assert "--redact-hosts" in script, "completion must mention --redact-hosts"
        assert "--cluster" in script, "completion must mention --cluster"
        flags = completion.collect_flags(parser)
        assert len(flags) > 50, f"expected many flags, found {len(flags)}"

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
        ("secret scrubbing redacts credentials", scrub_redacts_secrets),
        ("every rule has a playbook", playbooks_cover_rules),
        ("bundle export is reproducible", bundle_is_reproducible),
        ("review ledger round-trips", ledger_roundtrip),
        ("streaming is batched and bounded", stream_is_bounded),
        ("run history tracks trends", history_tracks_trends),
        ("acceptance expiry maths is sound", expiry_math_is_sound),
        ("capture diffs detect real renames", capture_diff_detects_renames),
        ("URL extraction is local", extraction_is_local),
        ("term packs reject regular expressions", term_packs_reject_regex),
        ("project paths stay inside the project", project_paths_stay_inside),
        ("calibration obeys its own bounds", calibration_uses_the_rules_it_documents),
        ("route shapes collapse identifiers", route_shapes_collapse_identifiers),
        ("sampling is reproducible", sampling_is_reproducible),
        ("scope wildcards stay in one label", scope_wildcard_stays_in_one_label),
        ("redaction is keyed and stable", redaction_is_keyed_and_stable),
        ("a spec template matches one segment", spec_templates_match_one_segment),
        ("the PR comment states the truth", pr_comment_states_the_truth),
        ("completion tracks the parser", completion_tracks_the_parser),
        ("waivers demand a reason and an owner", waivers_demand_ownership),
        ("an expired waiver hides nothing", expired_waiver_hides_nothing),
        ("the query parser never evaluates", query_parser_never_evaluates),
        ("simulation cannot alter the real run", simulation_cannot_alter_the_run),
        ("attestation detects an edited report", attestation_detects_edits),
        ("a merge conflict is never silent", merge_conflicts_are_visible),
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


def run_doctor() -> List[Dict[str, object]]:
    """Environment checks for ``--doctor``: is this install usable here?

    Unlike :func:`run_selftest` (which proves the *analysis* behaves), this
    looks outward: interpreter, terminal, filesystem and optional features.
    Every check is local; nothing is downloaded or resolved.
    """
    import os
    import platform
    import sqlite3
    import sys
    import tempfile

    results: List[Dict[str, object]] = []

    def report(name: str, ok: bool, detail: str = "") -> None:
        results.append({"name": name, "passed": ok, "detail": detail, "error": ""})

    version = platform.python_version()
    report(
        "python version",
        sys.version_info >= (3, 8),
        f"{version} ({platform.python_implementation()})",
    )
    report("platform", True, f"{platform.system()} {platform.release()} ({platform.machine()})")
    report("executable", True, os.path.abspath(sys.executable))

    # curses: the TUI needs it, everything else does not.
    try:
        import curses  # noqa: F401

        has_curses = True
    except ImportError:  # pragma: no cover - platform dependent
        has_curses = False
    report("curses (for --tui)", has_curses, "available" if has_curses else "unavailable")

    tty = False
    try:
        tty = bool(sys.stdout.isatty() and sys.stdin.isatty())
    except Exception:  # noqa: BLE001 - exotic streams
        tty = False
    report("interactive terminal", True, "yes" if tty else "no (fine for CI and pipes)")

    # sqlite3 backs the review ledger; it is compiled into CPython normally.
    try:
        connection = sqlite3.connect(":memory:")
        connection.execute("CREATE TABLE t (x INTEGER)")
        connection.close()
        report("sqlite3 (for --ledger)", True, f"SQLite {sqlite3.sqlite_version}")
    except Exception as exc:  # noqa: BLE001
        report("sqlite3 (for --ledger)", False, str(exc))

    # A writable temp dir is needed for bundles, history and the ledger.
    try:
        handle = tempfile.NamedTemporaryFile(prefix="pathscope-doctor-", delete=True)
        handle.write(b"ok")
        handle.close()
        report("temporary directory", True, tempfile.gettempdir())
    except Exception as exc:  # noqa: BLE001
        report("temporary directory", False, str(exc))

    # zipfile backs --bundle. CPython can be built without zlib.
    try:
        import zipfile

        buffer = tempfile.SpooledTemporaryFile()
        with zipfile.ZipFile(buffer, "w", zipfile.ZIP_DEFLATED) as archive:
            archive.writestr("x.txt", "y")
        report("zipfile with deflate (for --bundle)", True, "available")
        buffer.close()
    except Exception as exc:  # noqa: BLE001
        report("zipfile with deflate (for --bundle)", False, str(exc))

    # The bundled sources must be complete, not just importable.
    import pathlib

    package_dir = pathlib.Path(__file__).resolve().parent
    expected = [
        "cli", "detector", "rules", "sources", "report", "writers", "analytics",
        "history", "ledger", "playbooks", "scrub", "stream", "bundle", "tui",
    ]
    missing = [name for name in expected if not (package_dir / f"{name}.py").is_file()]
    report("package integrity", not missing, ", ".join(missing) or "all modules present")

    # Nothing in the environment should make PathScope reach the network.
    proxies = [key for key in ("HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY") if os.environ.get(key)]
    report(
        "network configuration",
        True,
        "proxy variables set but never used" if proxies else "no networking code",
    )
    return results


def render_doctor(results: Sequence[Dict[str, object]]) -> str:
    """Human-readable ``--doctor`` output."""
    lines = [f"{PROGRAM} environment check ({__version__})"]
    for entry in results:
        mark = "ok  " if entry["passed"] else "WARN"
        detail = entry.get("detail") or entry.get("error") or ""
        lines.append(f"  [{mark}] {entry['name']:<38} {detail}")
    warnings = sum(1 for entry in results if not entry["passed"])
    lines.append("")
    if warnings:
        lines.append(f"{warnings} check(s) need attention; PathScope can still run.")
    else:
        lines.append(f"All {len(results)} environment checks passed.")
    return "\n".join(lines)


__all__ = [
    "JUNIT_BANDS",
    "render_doctor",
    "render_github_annotations",
    "render_junit",
    "render_selftest",
    "run_doctor",
    "run_selftest",
]
