#!/usr/bin/env python3
"""Tests for the PathScope 2.2 feature batch.

Covers, feature by feature:

1. live watch mode (``--watch``): stable polls, new-only output, rotation
2. interactive HTML report: sorting hooks, escaping, no external assets
3. rule introspection: ``--list-rules``, ``--rules``, ``--disable-rule``
4. CI toolkit: ``--policy``, JUnit, GitHub annotations, ``--self-test``
5. scale helpers: ``--dedupe-by``, ``--max-entries``, ``--stats``
6. extra tool exports: Postman, ZAP, mitmproxy, GraphQL, cookie jars
7. name folding and multilingual term packs
8. value-shape demotion

Run with::

    python3 -m unittest discover -s tests -v
"""

from __future__ import annotations

import io
import json
import os
import sys
import tempfile
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO_ROOT))

from pathscope import (  # noqa: E402
    ci,
    config,
    detector,
    heuristics,
    naming,
    policy,
    progress,
    report,
    rules,
    sources,
    tool_formats,
    valueshape,
    watch,
    writers,
)


# ---------------------------------------------------------------------------
# helpers
# ---------------------------------------------------------------------------
def temp_file(content: str, suffix: str = ".txt") -> str:
    handle = tempfile.NamedTemporaryFile(
        "w", suffix=suffix, delete=False, encoding="utf-8"
    )
    with handle as stream:
        stream.write(content)
    return handle.name


def cleanup(*paths: str) -> None:
    for path in paths:
        try:
            os.unlink(path)
        except OSError:
            pass


def run_inprocess(*args: str, stdin: str = ""):
    out, err = io.StringIO(), io.StringIO()
    code = __import__("pathscope.cli", fromlist=["run"]).run(
        list(args), stdout=out, stderr=err, stdin_text=stdin
    )
    return code, out.getvalue(), err.getvalue()


def analyze(url: str, **options) -> detector.Report:
    request = sources.request_from_url(url, sources.SOURCE_URL, "--url")
    return detector.analyze_requests([request], detector.AnalysisOptions(**options))


def scores(report_data: detector.Report):
    return [(finding.parameter, finding.score, finding.rule) for finding in report_data.findings]


# ---------------------------------------------------------------------------
# Feature 1: live watch mode
# ---------------------------------------------------------------------------
class TestWatchMode(unittest.TestCase):
    def setUp(self):
        self.path = temp_file("https://a.test/?file=/x/one.pdf\n")
        self.options = detector.AnalysisOptions()

    def tearDown(self):
        cleanup(self.path)

    def test_first_poll_reports_candidates(self):
        state = watch.WatchState()
        fresh, warnings, loaded, changed = watch.watch_once(
            self.path, self.options, state
        )
        self.assertTrue(changed)
        self.assertEqual(loaded, 1)
        self.assertEqual(warnings, [])
        self.assertEqual([finding.parameter for finding in fresh], ["file"])

    def test_unchanged_file_is_not_reparsed(self):
        state = watch.WatchState()
        watch.watch_once(self.path, self.options, state)
        fresh, _warnings, _loaded, changed = watch.watch_once(
            self.path, self.options, state
        )
        self.assertFalse(changed)
        self.assertEqual(fresh, [])
        self.assertEqual(state.polls, 1)

    def test_only_new_candidates_are_returned(self):
        state = watch.WatchState()
        watch.watch_once(self.path, self.options, state)
        with open(self.path, "a", encoding="utf-8") as handle:
            handle.write("https://b.test/?path=../../etc/passwd\n")
        fresh, _warnings, loaded, changed = watch.watch_once(
            self.path, self.options, state
        )
        self.assertTrue(changed)
        self.assertEqual(loaded, 2)
        self.assertEqual([finding.host for finding in fresh], ["b.test"])

    def test_replaced_file_starts_a_new_baseline(self):
        state = watch.WatchState()
        watch.watch_once(self.path, self.options, state)
        with open(self.path, "w", encoding="utf-8") as handle:
            handle.write("https://c.test/?file=/a/b\n")
        fresh, *_rest = watch.watch_once(self.path, self.options, state)
        self.assertEqual([finding.host for finding in fresh], ["c.test"])

    def test_missing_file_raises_watch_error(self):
        with self.assertRaises(watch.WatchError):
            watch.file_signature("/nonexistent/pathscope-test-file")

    def test_watch_forever_stops_after_max_polls(self):
        out, err = io.StringIO(), io.StringIO()
        batches = watch.watch_forever(
            self.path,
            self.options,
            interval=0.01,
            stdout=out,
            stderr=err,
            sleep=lambda _seconds: None,
            max_polls=2,
        )
        self.assertEqual(batches, 1)
        self.assertIn("Watching", out.getvalue())
        self.assertIn("[new] a.test", out.getvalue())
        self.assertIn("Stopped after 2 poll(s)", out.getvalue())

    def test_watch_forever_handles_keyboard_interrupt(self):
        out = io.StringIO()

        def boom(_seconds):
            raise KeyboardInterrupt

        watch.watch_forever(
            self.path,
            self.options,
            interval=0.01,
            stdout=out,
            stderr=io.StringIO(),
            sleep=boom,
        )
        self.assertIn("Stopped after 1 poll(s)", out.getvalue())

    def test_interval_is_clamped(self):
        out = io.StringIO()
        watch.watch_forever(
            self.path,
            self.options,
            interval=0.0001,
            stdout=out,
            stderr=io.StringIO(),
            sleep=lambda _seconds: None,
            max_polls=1,
        )
        self.assertIn(f"every {watch.MIN_INTERVAL:g}s", out.getvalue())

    def test_cli_watch_missing_file_is_a_usage_error(self):
        code, _out, err = run_inprocess(
            "--no-banner", "-q", "--watch", "/nonexistent/x.har"
        )
        self.assertEqual(code, 2)
        self.assertIn("--watch file not found", err)

    def test_cli_watch_interval_must_be_positive(self):
        with self.assertRaises(SystemExit):
            run_inprocess(
                "--no-banner", "-q", "--watch", self.path, "--interval", "0"
            )


# ---------------------------------------------------------------------------
# Feature 2: interactive HTML report
# ---------------------------------------------------------------------------
class TestInteractiveReport(unittest.TestCase):
    def build(self, url="https://a.test/?file=../../etc/passwd"):
        return analyze(url)

    def test_interactive_html_has_controls_and_script(self):
        markup = writers.render_html_interactive(self.build())
        self.assertIn('<!DOCTYPE html>', markup)
        self.assertIn('id="filter"', markup)
        self.assertIn('id="confidence"', markup)
        self.assertIn('id="reviewed-only"', markup)
        self.assertIn("localStorage", markup)
        self.assertIn("data-sort=", markup)
        self.assertIn("data-fingerprint=", markup)

    def test_interactive_html_is_self_contained(self):
        markup = writers.render_html_interactive(self.build())
        for banned in ("http://", "https://", "<link ", "src=\"http"):
            # The only URLs allowed are documentation links in comments/text;
            # there must be no external asset reference at all.
            self.assertNotIn('src="http', markup)
        self.assertNotIn("<link ", markup)
        self.assertNotIn("<script src=", markup)

    def test_interactive_html_escapes_values(self):
        markup = writers.render_html_interactive(
            analyze(
                "https://a.test/?file=a%22onmouseover%3D%22alert(1)",
                show_values=True,
            )
        )
        # The value is rendered as text; the browser decodes %22 to a quote,
        # so the raw string must not create an attribute or a tag.
        self.assertNotIn('onmouseover="alert(1)', markup)
        self.assertNotIn("<img", markup)
        self.assertIn("alert(1)", markup)
        # A literal "<script>" in the input is stripped by sanitize_text, so
        # the document can never contain raw script markup from a parameter.
        hostile = writers.render_html_interactive(
            analyze("https://a.test/?file=<script>alert(1)</script>")
        )
        self.assertNotIn("<script>alert(1)</script>", hostile)

    def test_values_only_when_requested(self):
        without = writers.render_html_interactive(self.build())
        with_values = writers.render_html_interactive(
            analyze("https://a.test/?file=/etc/passwd", show_values=True)
        )
        self.assertNotIn("/etc/passwd", without)
        self.assertIn("/etc/passwd", with_values)

    def test_save_report_interactive_writes_html(self):
        path = temp_file("", ".html")
        cleanup(path)
        try:
            code, _out, err = run_inprocess(
                "--no-banner",
                "-q",
                "--interactive",
                "--save-report",
                path,
                "--url",
                "https://a.test/?file=/a/b",
            )
            self.assertEqual(code, 0, err)
            content = Path(path).read_text(encoding="utf-8")
            self.assertIn("localStorage", content)
        finally:
            cleanup(path)

    def test_interactive_requires_html_report(self):
        with self.assertRaises(SystemExit):
            run_inprocess(
                "--no-banner", "-q", "--interactive", "--url", "https://a.test/?file=x"
            )

    def test_interactive_script_implements_review_and_filters(self):
        """The inline script must wire review state, filters and sorting."""
        script = writers.INTERACTIVE_SCRIPT
        for marker in (
            "localStorage",
            "pathscope-reviewed",
            "data-fingerprint",
            "data-search",
            "data-confidence",
            "reviewed-only",
            "data-sort",
            "navigator.clipboard",
        ):
            self.assertIn(marker, script, marker)
        # Review state must never leave the browser: no network primitives.
        for banned in ("fetch(", "XMLHttpRequest", "WebSocket", "sendBeacon"):
            self.assertNotIn(banned, script, banned)

    def test_interactive_css_hides_controls_when_printing(self):
        self.assertIn("@media print", writers.INTERACTIVE_CSS)
        self.assertIn(".controls, .copy { display: none; }", writers.INTERACTIVE_CSS)

    def test_static_html_has_no_script(self):
        markup = writers.render_html(analyze("https://a.test/?file=/a"))
        self.assertNotIn("<script", markup)
        self.assertNotIn("localStorage", markup)

    def test_interactive_markdown_is_rejected(self):
        path = temp_file("", ".md")
        cleanup(path)
        try:
            with self.assertRaises(SystemExit):
                run_inprocess(
                    "--no-banner", "-q", "--interactive",
                    "--save-report", path, "--url", "https://a.test/?file=x",
                )
        finally:
            cleanup(path)


# ---------------------------------------------------------------------------
# Feature 3: rule introspection and tuning
# ---------------------------------------------------------------------------
class TestRuleBook(unittest.TestCase):
    def test_default_book_matches_registry(self):
        book = rules.RuleBook.default()
        self.assertEqual(book.weight("name-exact"), rules.STRONG_NAME_WEIGHT)
        self.assertEqual(book.weight("value-demote-uuid"), -20)
        self.assertEqual(len(book.as_dict()), len(rules.RULE_NAMES))

    def test_unknown_rule_is_rejected(self):
        with self.assertRaises(rules.RuleError):
            rules.RuleBook.with_overrides({"nope": 5})

    def test_weights_are_bounded(self):
        with self.assertRaises(rules.RuleError):
            rules.RuleBook.with_overrides({"name-exact": 500})
        with self.assertRaises(rules.RuleError):
            rules.RuleBook.with_overrides({"name-exact": True})

    def test_demotion_rules_cannot_be_positive(self):
        with self.assertRaises(rules.RuleError):
            rules.RuleBook.with_overrides({"value-demote-uuid": 5})

    def test_disable_removes_rule(self):
        book = rules.RuleBook.with_overrides({}, ["name-exact"])
        self.assertTrue(book.is_disabled("name-exact"))
        self.assertEqual(book.weight("name-exact"), 0)
        analysis = heuristics.analyze_parameter("file", "", book=book)
        self.assertEqual(analysis.evidence, [])

    def test_alias_normalization(self):
        self.assertEqual(rules.normalize_rule_id("traversal"), "value-traversal")
        self.assertEqual(rules.normalize_rule_id("name-exact"), "name-exact")
        self.assertEqual(rules.normalize_rule_id("uuid"), "value-demote-uuid")

    def test_override_changes_score_and_reason(self):
        book = rules.RuleBook.with_overrides({"name-exact": 60})
        analysis = heuristics.analyze_parameter("file", "x", book=book)
        self.assertEqual(analysis.score, 60)
        self.assertIn("+60", analysis.reasons[0])

    def test_load_overrides_file(self):
        path = temp_file(
            json.dumps({"weights": {"name-exact": 30}, "disable": ["name-weak"]}),
            ".json",
        )
        try:
            weights, disabled = rules.load_rule_overrides(path)
            self.assertEqual(weights, {"name-exact": 30})
            self.assertEqual(disabled, ["name-weak"])
        finally:
            cleanup(path)

    def test_bare_weight_map_is_accepted(self):
        weights = rules.parse_rule_payload({"name-exact": 12})
        self.assertEqual(weights, {"name-exact": 12})

    def test_invalid_override_file(self):
        path = temp_file("{not json", ".json")
        try:
            with self.assertRaises(rules.RuleError):
                rules.load_rule_overrides(path)
        finally:
            cleanup(path)

    def test_list_rules_cli(self):
        code, out, _err = run_inprocess("--no-banner", "-q", "--list-rules")
        self.assertEqual(code, 0)
        for expected in (
            "name-exact",
            "value-traversal",
            "value-demote-uuid",
            "name-i18n",
            "value-demote-scalar",
        ):
            self.assertIn(expected, out)
        self.assertIn("name rules:", out)
        self.assertIn("value rules:", out)

    def test_list_rules_shows_override(self):
        path = temp_file(json.dumps({"weights": {"name-exact": 44}}), ".json")
        try:
            _code, out, _err = run_inprocess(
                "--no-banner", "-q", "--list-rules", "--rules", path
            )
            self.assertIn("44 (default +35)", out)
        finally:
            cleanup(path)

    def test_cli_disable_rule(self):
        code, out, _err = run_inprocess(
            "--no-banner", "-q", "--disable-rule", "name-exact", "--url",
            "https://a.test/?file=x",
        )
        self.assertEqual(code, 0)
        self.assertIn("No path-like parameter candidates", out)

    def test_cli_rules_file_changes_report(self):
        path = temp_file(json.dumps({"weights": {"name-exact": 70}}), ".json")
        try:
            code, out, _err = run_inprocess(
                "--no-banner", "-q", "--json", "--rules", path,
                "--url", "https://a.test/?file=x",
            )
            payload = json.loads(out)
            self.assertEqual(code, 0)
            self.assertEqual(payload["findings"][0]["score"], 70)
            self.assertEqual(payload["rules"]["name-exact"], 70)
            self.assertTrue(payload["rules_source"].endswith(".json"))
        finally:
            cleanup(path)

    def test_cli_rules_error_exits_2(self):
        path = temp_file(json.dumps({"weights": {"bogus": 1}}), ".json")
        try:
            code, _out, err = run_inprocess(
                "--no-banner", "-q", "--rules", path, "--url", "https://a.test/?file=x"
            )
            self.assertEqual(code, 2)
            self.assertIn("unknown rule", err)
        finally:
            cleanup(path)


# ---------------------------------------------------------------------------
# Feature 4: CI toolkit
# ---------------------------------------------------------------------------
class TestPolicy(unittest.TestCase):
    def failing_report(self):
        return analyze("https://a.test/?file=../../etc/passwd")

    def clean_report(self):
        return analyze("https://a.test/?q=hello")

    def test_empty_policy_passes(self):
        result = policy.evaluate(self.failing_report(), policy.Policy())
        self.assertTrue(result.passed)
        self.assertEqual(result.exit_code, 0)

    def test_max_high_fails(self):
        gate = policy.Policy.from_payload({"max_high": 0})
        result = policy.evaluate(self.failing_report(), gate)
        self.assertFalse(result.passed)
        self.assertEqual(result.exit_code, 1)
        self.assertIn("max_high=0 exceeded", result.violations[0])

    def test_max_total_and_ignore_rules(self):
        gate = policy.Policy.from_payload({"max_total": 0, "ignore_rules": ["name-exact"]})
        self.assertTrue(policy.evaluate(self.failing_report(), gate).passed)
        strict = policy.Policy.from_payload({"max_total": 0})
        self.assertFalse(policy.evaluate(self.failing_report(), strict).passed)

    def test_ignore_hosts_and_min_score(self):
        gate = policy.Policy.from_payload({"max_total": 0, "ignore_hosts": ["a.test"]})
        self.assertTrue(policy.evaluate(self.failing_report(), gate).passed)
        high_bar = policy.Policy.from_payload({"max_total": 0, "min_score": 90})
        self.assertTrue(policy.evaluate(self.failing_report(), high_bar).passed)

    def test_clean_report_passes(self):
        gate = policy.Policy.from_payload({"max_high": 0})
        self.assertTrue(policy.evaluate(self.clean_report(), gate).passed)

    def test_unknown_keys_rejected(self):
        with self.assertRaises(policy.PolicyError):
            policy.Policy.from_payload({"bogus": 1})

    def test_type_validation(self):
        for payload in (
            {"max_high": -1},
            {"max_high": "0"},
            {"min_score": 200},
            {"fail_on_known": "yes"},
            {"ignore_rules": "name-exact"},
        ):
            with self.assertRaises(policy.PolicyError, msg=payload):
                policy.Policy.from_payload(payload)

    def test_fail_on_known(self):
        report_data = self.failing_report()
        baseline = detector.Baseline(source="b")
        for finding in report_data.findings:
            baseline.fingerprints[finding.fingerprint] = ""
        detector.apply_baseline(report_data, baseline, show_known=True)
        quiet = policy.Policy.from_payload({"max_high": 0})
        self.assertTrue(policy.evaluate(report_data, quiet).passed)
        loud = policy.Policy.from_payload({"max_high": 0, "fail_on_known": True})
        self.assertFalse(policy.evaluate(report_data, loud).passed)

    def test_cli_policy_file_and_inline(self):
        path = temp_file(json.dumps({"max_high": 0}), ".json")
        try:
            code, _out, err = run_inprocess(
                "--no-banner", "-q", "--policy", path, "--url",
                "https://a.test/?file=../../etc/passwd",
            )
            self.assertEqual(code, 1)
            self.assertIn("policy failed", err)
            code, _out, _err = run_inprocess(
                "--no-banner", "-q", "--policy", '{"max_total": 5}',
                "--url", "https://a.test/?file=x",
            )
            self.assertEqual(code, 0)
        finally:
            cleanup(path)

    def test_cli_policy_missing_file(self):
        code, _out, err = run_inprocess(
            "--no-banner", "-q", "--policy", "/nope/x.json", "--url", "https://a.test/?file=x"
        )
        self.assertEqual(code, 2)
        self.assertIn("not found", err)

    def test_init_policy(self):
        path = temp_file("", ".json")
        cleanup(path)
        try:
            code, _out, _err = run_inprocess("--no-banner", "-q", "--init-policy", path)
            self.assertEqual(code, 0)
            loaded = policy.load_policy(path)
            self.assertEqual(loaded.max_high, 0)
            # A written policy must be loadable and usable.
            code, _out, _err = run_inprocess(
                "--no-banner", "-q", "--init-policy", path,
            )
            self.assertEqual(code, 2)  # refuses to overwrite
        finally:
            cleanup(path)


class TestJUnitAndAnnotations(unittest.TestCase):
    def test_junit_is_well_formed(self):
        import xml.etree.ElementTree as ET

        document = ci.render_junit(analyze("https://a.test/?file=../../etc/passwd"))
        root = ET.fromstring(document)
        self.assertEqual(root.tag, "testsuites")
        suite = root.find("testsuite")
        self.assertIsNotNone(suite)
        cases = suite.findall("testcase")
        self.assertGreaterEqual(len(cases), 4)
        self.assertEqual(suite.get("errors"), "0")

    def test_junit_escapes_hostile_values(self):
        import xml.etree.ElementTree as ET

        document = ci.render_junit(analyze("https://a.test/?file=<x>&y=1"))
        ET.fromstring(document)  # must not raise

    def test_junit_format_on_cli(self):
        code, out, _err = run_inprocess(
            "--no-banner", "-q", "--output-format", "junit", "--url",
            "https://a.test/?file=/a",
        )
        self.assertEqual(code, 0)
        self.assertTrue(out.startswith("<?xml"))
        self.assertIn("<testsuites", out)

    def test_clean_junit_has_no_failures(self):
        document = ci.render_junit(analyze("https://a.test/?q=1"))
        self.assertIn('failures="0"', document)

    def test_github_annotations(self):
        code, out, _err = run_inprocess(
            "--no-banner", "-q", "--github-annotations", "--url",
            "https://a.test/?file=../../etc/passwd",
        )
        self.assertEqual(code, 0)
        self.assertIn("::notice title=PathScope::", out)
        self.assertIn("::warning file=", out)
        self.assertIn("fingerprint", out)
        # Values stay hidden in annotations too.
        self.assertNotIn("/etc/passwd'", out)

    def test_github_annotations_escape_colons_commas_newlines(self):
        text = ci.render_github_annotations(analyze("https://a.test/?file=x,y:z"))
        for line in text.splitlines():
            if line.startswith("::warning"):
                props = line.split("::")[1]
                self.assertNotIn(",", props.replace("%2C", ""))
        payload = ci._gh_escape("a%b\nc")
        self.assertEqual(payload, "a%25b%0Ac")

    def test_self_test_passes(self):
        code, out, _err = run_inprocess("--no-banner", "-q", "--self-test")
        self.assertEqual(code, 0)
        # the menu grew in 2.3; assert the shape, not a hard-coded count
        self.assertRegex(out, r"All \d+ checks passed")
        self.assertIn("[ok  ]", out)

    def test_self_test_result_list(self):
        results = ci.run_selftest()
        self.assertTrue(results)
        for entry in results:
            self.assertEqual(set(entry), {"name", "passed", "error"})
            self.assertTrue(entry["passed"], entry)

    def test_self_test_render_failure_line(self):
        text = ci.render_selftest([{"name": "x", "passed": False, "error": "boom"}])
        self.assertIn("[FAIL] x - boom", text)
        self.assertIn("1 of 1 checks failed", text)


# ---------------------------------------------------------------------------
# Feature 5: scale helpers
# ---------------------------------------------------------------------------
class TestScaleHelpers(unittest.TestCase):
    def build_requests(self, urls):
        loaded = sources.load_url_lines(urls, sources.SOURCE_URL, "test")
        return loaded.requests

    def test_dedupe_by_path_merges_same_parameter(self):
        requests = self.build_requests(
            [
                "https://a.test/x?file=/a/b",
                "https://a.test/y?file=/c/d",
                "https://b.test/x?file=/a/b",
            ]
        )
        report_data = detector.analyze_requests(
            requests, detector.AnalysisOptions(dedupe_by="path")
        )
        self.assertEqual(len(report_data.findings), 2)
        self.assertEqual(sorted(f.occurrences for f in report_data.findings), [1, 2])

    def test_dedupe_by_param(self):
        requests = self.build_requests(
            ["https://a.test/x?file=/a/b", "https://b.test/x?file=/a/b"]
        )
        report_data = detector.analyze_requests(
            requests, detector.AnalysisOptions(dedupe_by="param")
        )
        self.assertEqual(len(report_data.findings), 1)

    def test_dedupe_none_keeps_every_pair(self):
        requests = self.build_requests(
            ["https://a.test/x?file=/a/b", "https://a.test/y?file=/a/b"]
        )
        report_data = detector.analyze_requests(
            requests, detector.AnalysisOptions(dedupe_by="none")
        )
        self.assertEqual(len(report_data.findings), 2)

    def test_cli_dedupe_modes(self):
        path = temp_file(
            "https://a.test/x?file=/a/b\nhttps://a.test/y?file=/c/d\n"
        )
        try:
            for mode, expected in (("path", 1), ("param", 1), ("none", 2)):
                code, out, _err = run_inprocess(
                    "--no-banner", "-q", "--json", "--dedupe-by", mode, "-i", path
                )
                self.assertEqual(code, 0)
                self.assertEqual(len(json.loads(out)["findings"]), expected, mode)
        finally:
            cleanup(path)

    def test_max_entries_truncates_and_warns(self):
        path = temp_file("\n".join(f"https://a.test/x{i}?file=/a/b{i}" for i in range(5)))
        try:
            code, out, err = run_inprocess(
                "--no-banner", "--json", "--max-entries", "2", "-i", path
            )
            payload = json.loads(out)
            self.assertEqual(code, 0)
            self.assertEqual(payload["summary"]["requests_analyzed"], 2)
            self.assertGreaterEqual(payload["summary"]["truncated_entries"], 1)
            self.assertIn("truncated", " ".join(payload["warnings"]))
            self.assertIn("--max-entries", err)
        finally:
            cleanup(path)

    def test_max_entries_zero_is_unlimited(self):
        path = temp_file("\n".join(f"https://a.test/x{i}?file=/a/b{i}" for i in range(3)))
        try:
            _code, out, _err = run_inprocess(
                "--no-banner", "-q", "--json", "--max-entries", "0", "-i", path
            )
            self.assertEqual(json.loads(out)["summary"]["requests_analyzed"], 3)
        finally:
            cleanup(path)

    def test_stats_are_recorded(self):
        report_data = analyze("https://a.test/?file=/a", measure=True)
        self.assertIn("analyze_seconds", report_data.stats)
        self.assertIn("total_seconds", report_data.stats)
        self.assertEqual(report_data.stats["input_entries"], 1)

    def test_stats_flag_prints_and_serialises(self):
        code, out, err = run_inprocess(
            "--no-banner", "--stats", "--json", "--url", "https://a.test/?file=/a"
        )
        payload = json.loads(out)
        self.assertEqual(code, 0)
        self.assertIn("pathscope: stats analyze=", err)
        self.assertIn("analyze_seconds", payload["stats"])

    def test_progress_writes_only_to_stderr(self):
        out, err = io.StringIO(), io.StringIO()
        code = __import__("pathscope.cli", fromlist=["run"]).run(
            ["--no-banner", "--progress", "--json", "--url", "https://a.test/?file=/a"],
            stdout=out,
            stderr=err,
        )
        self.assertEqual(code, 0)
        self.assertIn("reading input", err.getvalue())
        self.assertIn("analyzing", err.getvalue())
        self.assertNotIn("reading input", out.getvalue())
        json.loads(out.getvalue())  # stdout must stay parseable

    def test_progress_reporter_is_rate_limited(self):
        class Clock:
            def __init__(self):
                self.value = 0.0

            def __call__(self):
                return self.value

        clock = Clock()
        stream = io.StringIO()
        bar = progress.Progress(True, stream, interval=0.5, now=clock)
        bar.start("analyzing", 10)
        bar.update(1)
        bar.update(2)  # inside the interval: suppressed
        clock.value = 1.0
        bar.update(3)  # printed
        text = stream.getvalue()
        self.assertIn("analyzing: 0/10", text)
        self.assertIn("analyzing: 1/10", text)
        self.assertIn("analyzing: 3/10", text)
        self.assertNotIn("analyzing: 2/10", text)

    def test_null_progress_is_silent(self):
        stream = io.StringIO()
        bar = progress.NullProgress()
        bar.start("x", 1)
        bar.update(1)
        bar.finish()
        self.assertEqual(stream.getvalue(), "")
        self.assertFalse(bar.enabled)


# ---------------------------------------------------------------------------
# Feature 6: Postman, ZAP, mitmproxy, GraphQL, cookies
# ---------------------------------------------------------------------------
class TestToolFormats(unittest.TestCase):
    def test_postman_nested_folders_and_bodies(self):
        collection = {
            "info": {"schema": "https://schema.getpostman.com/json/collection/v2.1.0/"},
            "item": [
                {
                    "name": "folder",
                    "item": [
                        {
                            "name": "download",
                            "request": {
                                "method": "GET",
                                "url": {
                                    "raw": "https://a.test/dl?file=report.pdf",
                                    "query": [{"key": "file", "value": "report.pdf"}],
                                },
                            },
                        },
                        {
                            "name": "upload",
                            "request": {
                                "method": "POST",
                                "url": "https://a.test/up",
                                "body": {
                                    "mode": "formdata",
                                    "formdata": [
                                        {"key": "attachment", "value": "x"},
                                        {"key": "path", "value": "/srv/a"},
                                    ],
                                },
                            },
                        },
                    ],
                },
                {
                    "name": "json",
                    "request": {
                        "method": "POST",
                        "url": "https://b.test/api",
                        "body": {
                            "mode": "raw",
                            "raw": '{"template": "/a/b", "count": 1}',
                            "options": {"raw": {"language": "json"}},
                        },
                    },
                },
            ],
        }
        result = tool_formats.load_postman(json.dumps(collection), "c.json")
        self.assertEqual(len(result.requests), 3)
        hosts = [request.url.host for request in result.requests]
        self.assertEqual(hosts, ["a.test", "a.test", "b.test"])
        names = [parameter.name for parameter in result.requests[2].parameters]
        self.assertIn("template", names)

    def test_postman_string_request_is_supported(self):
        collection = {
            "info": {"schema": "v2.0"},
            "item": [{"name": "x", "request": "https://a.test/dl?file=/x"}],
        }
        result = tool_formats.load_postman(json.dumps(collection), "c.json")
        self.assertEqual(len(result.requests), 1)
        self.assertEqual(result.requests[0].parameters[0].name, "file")

    def test_postman_invalid_document(self):
        with self.assertRaises(Exception):
            tool_formats.load_postman('{"hello": 1}', "x.json")

    def test_postman_end_to_end(self):
        collection = {
            "info": {"schema": "v2.1"},
            "item": [
                {"name": "dl", "request": {"method": "GET", "url": "https://p.test/dl?file=/etc/passwd"}}
            ],
        }
        path = temp_file(json.dumps(collection), ".json")
        try:
            code, out, _err = run_inprocess("--no-banner", "-q", "--json", "-i", path)
            payload = json.loads(out)
            self.assertEqual(code, 0)
            self.assertEqual(payload["findings"][0]["source_type"], "postman")
            self.assertEqual(payload["findings"][0]["parameter"], "file")
        finally:
            cleanup(path)

    def test_zap_messages_and_bodies(self):
        export = {
            "site": [
                {
                    "@name": "https://a.test",
                    "messages": [
                        {
                            "url": "https://a.test/v?file=/etc/passwd",
                            "method": "POST",
                            "requestHeader": (
                                "POST /v?file=/etc/passwd HTTP/1.1\n"
                                "Host: a.test\n"
                                "Content-Type: application/x-www-form-urlencoded\n\n"
                                "src=../../x"
                            ),
                        }
                    ],
                }
            ]
        }
        result = tool_formats.load_zap(json.dumps(export), "z.json")
        self.assertEqual(len(result.requests), 1)
        names = [parameter.name for parameter in result.requests[0].parameters]
        self.assertEqual(sorted(names), ["file", "src"])

    def test_zap_alerts_export(self):
        export = {
            "alerts": [
                {
                    "alert": "Path Traversal",
                    "instances": [{"uri": "https://a.test/x?path=/a/b"}],
                }
            ]
        }
        result = tool_formats.load_zap(json.dumps(export), "z.json")
        self.assertEqual(len(result.requests), 1)
        self.assertEqual(result.requests[0].parameters[0].name, "path")

    def test_mitmproxy_flow_list(self):
        flows = [
            {
                "request": {
                    "method": "POST",
                    "scheme": "https",
                    "host": "m.test",
                    "port": 443,
                    "path": "/api",
                    "query": [{"key": "target", "value": "/a/b"}],
                    "content": {"mimeType": "application/json", "text": '{"file": "/x/y"}'},
                }
            }
        ]
        result = tool_formats.load_mitm(json.dumps(flows), "m.json")
        self.assertEqual(len(result.requests), 1)
        names = sorted(parameter.name for parameter in result.requests[0].parameters)
        self.assertEqual(names, ["file", "target"])

    def test_mitmproxy_single_flow(self):
        flow = {"request": {"method": "GET", "url": "https://m.test/x?path=/a"}}
        result = tool_formats.load_mitm(json.dumps(flow), "m.json")
        self.assertEqual(len(result.requests), 1)

    def test_graphql_introspection(self):
        payload = {
            "data": {
                "__schema": {
                    "queryType": {"name": "Query"},
                    "types": [
                        {
                            "name": "Query",
                            "fields": [
                                {
                                    "name": "download",
                                    "args": [
                                        {"name": "path", "args": None},
                                        {
                                            "name": "options",
                                            "args": [{"name": "filePath", "args": None}],
                                        },
                                    ],
                                }
                            ],
                        },
                        {
                            "name": "Unrelated",
                            "fields": [{"name": "x", "args": [{"name": "ignored"}]}],
                        },
                    ],
                }
            }
        }
        result = tool_formats.load_graphql(json.dumps(payload), "g.json")
        self.assertEqual(len(result.requests), 1)
        names = sorted(parameter.name for parameter in result.requests[0].parameters)
        self.assertEqual(names, ["options", "options.filePath", "path"])

    def test_graphql_root_arguments_only(self):
        payload = {
            "__schema": {
                "queryType": {"name": "Query"},
                "types": [
                    {"name": "Query", "fields": [{"name": "q", "args": [{"name": "file"}]}]},
                    {"name": "Other", "fields": [{"name": "o", "args": [{"name": "nope"}]}]},
                ],
            }
        }
        result = tool_formats.load_graphql(json.dumps(payload), "g.json")
        names = [parameter.name for parameter in result.requests[0].parameters]
        self.assertEqual(names, ["file"])

    def test_cookie_names_only_never_values(self):
        text = (
            "# Netscape HTTP Cookie File\n"
            ".a.test\tTRUE\t/\tFALSE\t0\tsession\tSUPERSECRET\n"
            ".a.test\tTRUE\t/\tFALSE\t0\tfile_path\tALSOSECRET\n"
        )
        result = tool_formats.load_cookies(text, "cookies.txt")
        names = [parameter.name for parameter in result.requests[0].parameters]
        self.assertEqual(names, ["session", "file_path"])
        for parameter in result.requests[0].parameters:
            self.assertEqual(parameter.value, "")

    def test_cookie_detection_and_empty_file(self):
        self.assertTrue(
            tool_formats.looks_like_cookies("# Netscape HTTP Cookie File\n.a\tTRUE\t/\tF\t0\tx\ty\n")
        )
        with self.assertRaises(Exception):
            tool_formats.load_cookies("nothing here", "x.txt")

    def test_detection_dispatch(self):
        payloads = {
            "postman": {"info": {"schema": "v2.1"}, "item": []},
            "zap": {"site": []},
            "graphql": {
                "data": {
                    "__schema": {"queryType": {"name": "Q"}, "types": []}
                }
            },
            "mitmproxy": [{"request": {"scheme": "https", "host": "a.test", "path": "/"}}],
        }
        for expected, payload in payloads.items():
            detected = tool_formats.detect_tool_format(json.dumps(payload))
            self.assertEqual(detected, expected, payload)

    def test_stdin_dispatch(self):
        collection = {
            "info": {"schema": "v2.1"},
            "item": [{"name": "a", "request": "https://a.test/dl?file=/x"}],
        }
        text = json.dumps(collection)
        self.assertEqual(sources.detect_input_format(text), "postman")
        loaded = sources.load_stdin(text)
        self.assertEqual(loaded.requests[0].source_type, "postman")

    def test_forced_input_format(self):
        collection = {
            "info": {"schema": "v2.1"},
            "item": [{"name": "a", "request": "https://a.test/dl?file=/x"}],
        }
        path = temp_file(json.dumps(collection), ".json")
        try:
            code, out, _err = run_inprocess(
                "--no-banner", "-q", "--json", "--input-format", "postman", "-i", path
            )
            self.assertEqual(code, 0)
            self.assertEqual(json.loads(out)["findings"][0]["source_type"], "postman")
        finally:
            cleanup(path)


# ---------------------------------------------------------------------------
# Feature 7: name folding and multilingual term packs
# ---------------------------------------------------------------------------
class TestNaming(unittest.TestCase):
    def test_fold_diacritics_and_compat_forms(self):
        self.assertEqual(naming.fold_name("fıle"), "file")
        self.assertEqual(naming.fold_name("ｆｉｌｅ"), "file")
        self.assertEqual(naming.fold_name("café_path"), "cafe_path")
        self.assertEqual(naming.fold_name("stra\u00dfe"), "strasse")
        self.assertEqual(naming.fold_name("a\u200bb"), "ab")

    def test_tokenize_uses_folding(self):
        self.assertEqual(heuristics.tokenize_name("fıle"), ["file"])
        self.assertEqual(heuristics.tokenize_name("DATEI_Datei"), ["datei", "datei"])

    def test_dotless_i_name_scores_as_exact(self):
        rules_hit = [item.rule for item in heuristics.analyze_name("fıle")]
        self.assertEqual(rules_hit, ["name-exact"])

    def test_fullwidth_name_scores(self):
        self.assertEqual(
            [item.rule for item in heuristics.analyze_name("ｆｉｌｅ")], ["name-exact"]
        )

    def test_leet_spellings(self):
        self.assertEqual(
            [item.rule for item in heuristics.analyze_name("f1le")], ["name-leet"]
        )
        self.assertEqual(
            [item.rule for item in heuristics.analyze_name("p4th")], ["name-leet"]
        )
        # Short tokens are never leet-expanded.
        self.assertNotIn(
            "name-leet", [item.rule for item in heuristics.analyze_name("id1")]
        )

    def test_leet_variants_bounded(self):
        variants = naming.leet_variants("f1l3r0")
        self.assertLessEqual(len(variants), naming.MAX_LEET_VARIANTS)
        self.assertIn("filero", variants)  # 1 -> i
        self.assertIn("fllero", variants)  # 1 -> l
        self.assertEqual(naming.leet_variants("ab"), [])  # too short
        self.assertNotIn("f1le", naming.leet_variants("f1le"))  # no self-copy

    def test_language_packs(self):
        for tag in naming.LANGUAGE_NAMES:
            self.assertTrue(naming.LANGUAGE_PACKS[tag], tag)
            self.assertIn("de", naming.language_terms(["de"]))
        self.assertEqual(len(naming.language_terms(["auto"])), 6)

    def test_i18n_names_score_only_when_enabled(self):
        # Without the German pack this is only a weak multiword name (+5),
        # which is below the default threshold on its own.
        self.assertEqual(
            [item.rule for item in heuristics.analyze_name("bild_datei")], ["name-weak"]
        )
        evidence = heuristics.analyze_name("bild_datei", languages=("de",))
        self.assertEqual([item.rule for item in evidence], ["name-i18n"])

    def test_i18n_does_not_duplicate_english(self):
        # ``image`` is English/generic; adding French must not inflate it.
        evidence = heuristics.analyze_name("image", languages=("fr",))
        self.assertEqual([item.rule for item in evidence], ["name-generic"])

    def test_i18n_fold_rule(self):
        # Accented spellings only match after folding and use the weaker rule.
        for spelling in ("página", "ındice"):
            evidence = heuristics.analyze_name(spelling, languages=("es",))
            self.assertEqual([item.rule for item in evidence], ["name-i18n-fold"], spelling)
        self.assertEqual(
            [item.rule for item in heuristics.analyze_name("archivo", languages=("es",))],
            ["name-i18n"],
        )

    def test_parse_languages(self):
        self.assertEqual(naming.parse_languages(""), ())
        self.assertEqual(naming.parse_languages("off"), ())
        self.assertEqual(naming.parse_languages("de, Español"), ("de", "es"))
        self.assertEqual(naming.parse_languages("auto"), naming.LANGUAGE_NAMES)
        with self.assertRaises(ValueError):
            naming.parse_languages("xx")

    def test_cli_name_lang(self):
        code, out, _err = run_inprocess(
            "--no-banner", "-q", "--json", "--name-lang", "de",
            "--url", "https://a.test/?bild_datei=/x",
        )
        payload = json.loads(out)
        self.assertEqual(code, 0)
        self.assertEqual(payload["findings"][0]["rule"], "name-i18n")
        self.assertEqual(payload["name_lang"], ["de"])

    def test_cli_name_lang_auto_and_config(self):
        path = temp_file(json.dumps({"name_lang": ["es"]}), ".json")
        try:
            _code, out, _err = run_inprocess(
                "--no-banner", "-q", "--json", "--config", path,
                "--url", "https://a.test/?archivo=/x",
            )
            self.assertEqual(json.loads(out)["findings"][0]["rule"], "name-i18n")
            _code, out, _err = run_inprocess(
                "--no-banner", "-q", "--json", "--name-lang", "auto",
                "--url", "https://a.test/?archivo=/x",
            )
            self.assertEqual(json.loads(out)["name_lang"], list(naming.LANGUAGE_NAMES))
        finally:
            cleanup(path)

    def test_cli_bad_language_is_usage_error(self):
        with self.assertRaises(SystemExit):
            run_inprocess("--no-banner", "-q", "--name-lang", "xx", "--url", "https://a.test/?file=x")

    def test_no_fold_disables_folding(self):
        # Fullwidth letters are folded by NFKC; --no-fold must stop that.
        url = "https://a.test/?%EF%BD%86%EF%BD%89%EF%BD%8C%EF%BD%85=/x"
        _code, folded, _err = run_inprocess(
            "--no-banner", "-q", "--json", "--url", url
        )
        self.assertEqual(len(json.loads(folded)["findings"]), 1)
        code, plain, _err = run_inprocess(
            "--no-banner", "-q", "--json", "--no-fold", "--url", url
        )
        self.assertEqual(code, 0)
        self.assertEqual(json.loads(plain)["findings"], [])

    def test_config_rejects_unknown_language(self):
        with self.assertRaises(config.ConfigError):
            config.validate_payload({"name_lang": ["xx"]})


# ---------------------------------------------------------------------------
# Feature 8: value-shape demotion
# ---------------------------------------------------------------------------
class TestValueShape(unittest.TestCase):
    UUID = "550e8400-e29b-41d4-a716-446655440000"
    HASH = "d41d8cd98f00b204e9800998ecf8427e"
    JWT = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.abcdefghijklmnop"

    def test_shapes_classify(self):
        cases = {
            self.UUID: valueshape.RULE_UUID,
            self.HASH: valueshape.RULE_HASH,
            self.JWT: valueshape.RULE_JWT,
            "user@example.test": valueshape.RULE_EMAIL,
            "192.168.1.1": valueshape.RULE_IP,
            "2001:db8::1": valueshape.RULE_IP,
            "true": valueshape.RULE_SCALAR,
            "42": valueshape.RULE_SCALAR,
            "3.14": valueshape.RULE_SCALAR,
        }
        for value, expected in cases.items():
            match = valueshape.classify(value)
            self.assertIsNotNone(match, value)
            self.assertEqual(match[0], expected, value)

    def test_paths_are_not_demoted(self):
        for value in (
            "/var/www/html",
            "../../etc/passwd",
            "report.pdf",
            "C:\\Windows",
            "images/photo.png",
            "v1..2",
        ):
            self.assertIsNone(valueshape.classify(value), value)

    def test_times_are_not_ip_addresses(self):
        self.assertIsNone(valueshape.classify("12:30:45"))

    def test_demotion_lowers_score_and_is_explained(self):
        analysis = heuristics.analyze_parameter("file", self.UUID, min_score=0)
        rules_hit = [item.rule for item in analysis.evidence]
        self.assertIn("value-demote-uuid", rules_hit)
        self.assertLess(analysis.score, 35 + 1)
        reason = next(
            item.reason for item in analysis.evidence
            if item.rule == "value-demote-uuid"
        )
        self.assertIn("UUID", reason)

    def test_uuid_value_is_below_default_threshold(self):
        report_data = analyze(f"https://a.test/?file={self.UUID}")
        self.assertEqual(report_data.findings, [])

    def test_demotions_can_be_disabled(self):
        report_data = analyze(
            f"https://a.test/?file={self.UUID}", demote_shapes=False
        )
        self.assertEqual(scores(report_data), [("file", 35, "name-exact")])

    def test_disable_rule_removes_a_demotion(self):
        book = rules.RuleBook.with_overrides({}, ["value-demote-uuid"])
        analysis = heuristics.analyze_parameter(
            "file", self.UUID, book=book, min_score=0
        )
        self.assertEqual(analysis.score, 35)

    def test_traversal_is_not_demoted(self):
        analysis = heuristics.analyze_parameter("file", "../../etc/passwd")
        self.assertFalse(
            [rule for rule in analysis.rules if rule.startswith("value-demote-")]
        )
        self.assertEqual(analysis.score, 71)

    def test_cli_no_demote(self):
        code, out, _err = run_inprocess(
            "--no-banner", "-q", "--json", "--no-demote", "--url",
            f"https://a.test/?file={self.UUID}",
        )
        self.assertEqual(code, 0)
        self.assertEqual(len(json.loads(out)["findings"]), 1)

    def test_config_demote_shapes_false(self):
        path = temp_file(json.dumps({"demote_shapes": False}), ".json")
        try:
            _code, out, _err = run_inprocess(
                "--no-banner", "-q", "--json", "--config", path,
                "--url", f"https://a.test/?file={self.UUID}",
            )
            self.assertEqual(len(json.loads(out)["findings"]), 1)
        finally:
            cleanup(path)

    def test_scalar_demotion_lowers_but_does_not_hide_a_strong_name(self):
        # A strong name (35) minus the scalar demotion (10) is exactly at the
        # default threshold (25): nothing is silently hidden, the candidate
        # simply ranks at the bottom of the list with the demotion explained.
        analysis = heuristics.analyze_parameter("file", "true", min_score=0)
        self.assertEqual(analysis.score, 25)
        self.assertIn("value-demote-scalar", analysis.rules)
        weak = heuristics.analyze_parameter("target", "true", min_score=0)
        self.assertEqual(weak.evidence, [])  # generic name + scalar: nothing


# ---------------------------------------------------------------------------
# Cross-cutting: config plumbing and determinism
# ---------------------------------------------------------------------------
class TestConfigPlumbing(unittest.TestCase):
    def test_new_keys_validate(self):
        cfg = config.validate_payload(
            {
                "name_lang": ["de", "auto"],
                "fold_names": False,
                "demote_shapes": False,
            }
        )
        self.assertEqual(cfg.name_lang, list(naming.LANGUAGE_NAMES))
        self.assertFalse(cfg.fold_names)
        self.assertFalse(cfg.demote_shapes)

    def test_merged_through_extends(self):
        base = temp_file(json.dumps({"name_lang": ["de"]}), ".json")
        child = temp_file(json.dumps({"extends": base, "fold_names": False}), ".json")
        try:
            cfg = config.load_config(child)
            self.assertEqual(cfg.name_lang, ["de"])
            self.assertFalse(cfg.fold_names)
        finally:
            cleanup(base, child)

    def test_starter_configs_are_valid(self):
        from pathscope import presets

        for start in presets.STARTER_CONFIGS.values():
            parsed = config.validate_payload(json.loads(start))
            self.assertTrue(parsed.demote_shapes)

    def test_json_payload_documents_rules_and_languages(self):
        report_data = analyze("https://a.test/?file=/a")
        payload = json.loads(report.render_json(report_data))
        self.assertIn("name-exact", payload["rules"])
        self.assertEqual(payload["rules_source"], "defaults")
        self.assertIn("name_lang", payload)

    def test_deterministic_with_new_features(self):
        urls = [
            "https://a.test/?bild_datei=/a",
            "https://b.test/?f1le=/x/y",
            "https://c.test/?file=550e8400-e29b-41d4-a716-446655440000",
        ]
        first = run_inprocess(
            "--no-banner", "-q", "--json", "--name-lang", "auto", "--url", urls[0],
            "--url", urls[1], "--url", urls[2],
        )[1]
        second = run_inprocess(
            "--no-banner", "-q", "--json", "--name-lang", "auto", "--url", urls[2],
            "--url", urls[0], "--url", urls[1],
        )[1]
        self.assertEqual(first, second)

    def test_self_test_covers_new_features(self):
        results = {entry["name"]: entry["passed"] for entry in ci.run_selftest()}
        self.assertTrue(results["values are hidden by default"])
        self.assertTrue(results["HTML output escapes input"])

    def test_safety_imports(self):
        """The new modules must import only the standard library."""
        import ast

        allowed = {
            "argparse", "json", "os", "sys", "typing", "dataclasses", "re",
            "hashlib", "time", "unicodedata", "urllib", "io", "csv", "html",
            "xml", "xml.sax", "xml.sax.saxutils", "base64", "collections",
            "pathlib", "textwrap", "copy", "datetime", "__future__",
            # 2.3 additions
            "math", "sqlite3", "zipfile", "curses", "platform", "shutil",
            "tempfile", "calendar", "shlex", "hmac", "secrets",
        }
        for name in (
            "rules", "naming", "valueshape", "policy", "ci", "watch",
            "progress", "tool_formats", "heuristics", "detector",
        ):
            path = REPO_ROOT / "pathscope" / f"{name}.py"
            tree = ast.parse(path.read_text(encoding="utf-8"))
            for node in ast.walk(tree):
                if isinstance(node, ast.Import):
                    for alias in node.names:
                        root = alias.name.split(".")[0]
                        self.assertIn(root, {item.split(".")[0] for item in allowed}, alias.name)
                elif isinstance(node, ast.ImportFrom) and node.module and node.level == 0:
                    root = node.module.split(".")[0]
                    self.assertIn(root, {item.split(".")[0] for item in allowed}, node.module)


if __name__ == "__main__":
    unittest.main(verbosity=2)


# ---------------------------------------------------------------------------
# Deliverables in the repository: CI files, policy, README
# ---------------------------------------------------------------------------
class TestRepositoryDeliverables(unittest.TestCase):
    def test_workflow_file_exists_and_is_plain_yaml(self):
        path = REPO_ROOT / ".github" / "workflows" / "pathscope.yml"
        text = path.read_text(encoding="utf-8")
        self.assertIn("python3 -m unittest discover", text)
        self.assertIn("--self-test", text)
        self.assertIn("--policy", text)
        # Only first-party or official actions: no arbitrary third-party code.
        for line in text.splitlines():
            if "uses:" in line:
                action = line.split("uses:", 1)[1].strip()
                self.assertTrue(
                    action.startswith(
                        ("actions/checkout@", "actions/setup-python@",
                         "actions/download-artifact@", "actions/upload-artifact@")
                    ),
                    action,
                )

    def test_precommit_hooks_are_declared(self):
        path = REPO_ROOT / ".pre-commit-hooks.yaml"
        text = path.read_text(encoding="utf-8")
        self.assertIn("id: pathscope-selftest", text)
        self.assertIn("id: pathscope-no-new-high", text)
        self.assertIn("pass_filenames: false", text)

    def test_example_policy_is_valid(self):
        path = REPO_ROOT / ".pathscope" / "policy.json"
        loaded = policy.load_policy(str(path))
        self.assertEqual(loaded.max_high, 0)
        self.assertEqual(loaded.max_medium, 10)

    def test_ci_policy_file_matches_starter_schema(self):
        starter = json.loads(policy.starter_policy())
        on_disk = json.loads((REPO_ROOT / ".pathscope" / "policy.json").read_text())
        self.assertEqual(set(starter) ^ set(on_disk), set())
        for key in ("max_high", "max_medium", "max_total"):
            self.assertIn(key, on_disk)

    def test_banner_links_are_still_verbatim(self):
        from pathscope import BANNER_LINKS, GITHUB_URL, INSTAGRAM_URL, SUPPORT_URL, banner_lines

        self.assertEqual(
            BANNER_LINKS,
            (
                ("GitHub", GITHUB_URL),
                ("Instagram", INSTAGRAM_URL),
                ("Support", SUPPORT_URL),
            ),
        )
        self.assertFalse(
            (REPO_ROOT / ".github" / "workflows" / "pathscope.yml")
            .read_text(encoding="utf-8")
            .count("curl")
        )

    def test_readme_documents_every_new_flag(self):
        readme = (REPO_ROOT / "README.md").read_text(encoding="utf-8")
        for flag in (
            "--watch", "--interval", "--interactive", "--list-rules", "--rules",
            "--disable-rule", "--policy", "--init-policy", "--self-test",
            "--github-annotations", "--name-lang", "--no-fold", "--no-demote",
            "--dedupe-by", "--max-entries", "--stats", "--progress", "junit",
            "postman", "mitmproxy", "graphql",
        ):
            self.assertIn(flag, readme, flag)

    def test_readme_table_of_contents_anchors_resolve(self):
        import re

        readme = (REPO_ROOT / "README.md").read_text(encoding="utf-8")
        titles = re.findall(r"^#+ (.+)$", readme, re.M)

        def slug(title: str) -> str:
            cleaned = re.sub(r"[^a-z0-9 -]", "", title.lower())
            return cleaned.replace(" ", "-")

        anchors = {slug(title) for title in titles}
        for match in re.finditer(r"\]\(#([a-z0-9-]+)\)", readme):
            self.assertIn(match.group(1), anchors, match.group(1))

    def test_every_rule_is_documented(self):
        readme = (REPO_ROOT / "README.md").read_text(encoding="utf-8")
        for rule in rules.RULE_NAMES:
            if rule == "value-demote-hash":
                continue  # grouped under value-demote-* in the table
            if rule.startswith("value-demote-"):
                self.assertIn("value-demote-*", readme)
                continue
            self.assertIn(f"`{rule}`", readme, rule)


# ---------------------------------------------------------------------------
# Prompt-derived guarantees
# ---------------------------------------------------------------------------
class TestPromptGuarantees(unittest.TestCase):
    def test_watch_and_policy_never_touch_the_network(self):
        from unittest import mock

        path = temp_file("https://a.test/?file=../../etc/passwd\n")

        def boom(*_args, **_kwargs):
            raise AssertionError("network operation attempted")

        try:
            with mock.patch("socket.socket", side_effect=boom), \
                 mock.patch("socket.create_connection", side_effect=boom), \
                 mock.patch("socket.getaddrinfo", side_effect=boom):
                code, _out, _err = run_inprocess(
                    "--no-banner", "-q", "--policy", '{"max_high": 0}', "-i", path
                )
            self.assertEqual(code, 1)  # policy failed, but no socket was used
        finally:
            cleanup(path)

    def test_cookie_values_are_never_rendered(self):
        text = "# Netscape HTTP Cookie File\n.a\tTRUE\t/\tFALSE\t0\tfile_path\tTOPSECRET\n"
        loaded = tool_formats.load_cookies(text, "c.txt")
        report_data = detector.analyze_requests(
            loaded.requests, detector.AnalysisOptions(show_values=True)
        )
        rendered = report.render_json(report_data) + report.render_csv(report_data)
        self.assertNotIn("TOPSECRET", rendered)

    def test_demotion_reasons_use_neutral_language(self):
        analysis = heuristics.analyze_parameter(
            "file", "550e8400-e29b-41d4-a716-446655440000", min_score=0
        )
        blob = " ".join(analysis.reasons).lower()
        for banned in ("vulnerable", "exploitable", "attack", "confirmed"):
            self.assertNotIn(banned, blob)

    def test_all_new_flags_appear_in_help(self):
        import contextlib

        buffer = io.StringIO()
        with contextlib.redirect_stdout(buffer):
            with self.assertRaises(SystemExit):
                __import__("pathscope.cli", fromlist=["build_parser"]).build_parser().parse_args(
                    ["--help"]
                )
        help_text = buffer.getvalue()
        for flag in (
            "--watch", "--list-rules", "--rules", "--disable-rule", "--policy",
            "--self-test", "--name-lang", "--dedupe-by", "--max-entries",
            "--stats", "--progress", "--interactive", "--github-annotations",
        ):
            self.assertIn(flag, help_text, flag)


if __name__ == "__main__":
    unittest.main(verbosity=2)
