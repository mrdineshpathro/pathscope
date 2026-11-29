"""Tests for the PathScope 2.4 feature set.

One class per feature from the 2.4 menu:

1.  acceptance expiry            -> :class:`TestLedgerExpiry`
2.  capture-to-capture diff      -> :class:`TestCaptureDiff`
3.  offline URL extraction       -> :class:`TestExtraction`
4.  value statistics             -> :class:`TestValueStats`
5.  rule coverage                -> :class:`TestRuleCoverage`
6.  shareable term packs         -> :class:`TestTermPacks`
7.  preset comparison            -> :class:`TestPresetComparison`
8.  ledger-driven calibration    -> :class:`TestCalibration`
9.  project auto-discovery       -> :class:`TestProjectDiscovery`
10. reviewed-aware CI outputs    -> :class:`TestReviewedCi`

plus :class:`TestIntegrationV24` for the flags working together.
"""

from __future__ import annotations

import io
import json
import os
import re
import shutil
import sqlite3
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO_ROOT))

from pathscope import (  # noqa: E402
    __version__,
    analytics,
    calibrate,
    capturediff,
    ci,
    cli,
    detector,
    extractor,
    ledger,
    policy,
    presets,
    project,
    report as report_module,
    sources,
    termpacks,
    valueshape,
)

URLS = [
    "https://a.test/view?file=../../etc/passwd&download=/x/y",
    "https://b.test/list?template=/a/b&q=1",
]


def make_requests(urls=URLS):
    return sources.load_url_lines(list(urls), "url", "test").requests


def make_report(urls=URLS, **options):
    return detector.analyze_requests(make_requests(urls), detector.AnalysisOptions(**options))


def run_cli(args, stdin=None):
    out, err = io.StringIO(), io.StringIO()
    code = cli.run(list(args), stdout=out, stderr=err, stdin_text=stdin)
    return code, out.getvalue(), err.getvalue()


class TempDirMixin(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="pathscope-v24-")
        self.addCleanup(shutil.rmtree, self.tmp, ignore_errors=True)

    def path(self, name):
        return os.path.join(self.tmp, name)

    def write(self, name, text):
        target = self.path(name)
        os.makedirs(os.path.dirname(target), exist_ok=True) if os.path.dirname(target) else None
        Path(target).write_text(text, encoding="utf-8")
        return target


# ---------------------------------------------------------------------------
# 1. acceptance expiry
# ---------------------------------------------------------------------------
class TestLedgerExpiry(TempDirMixin):
    def test_parse_expiry_units(self):
        self.assertTrue(ledger.parse_expiry("30d"))
        self.assertTrue(ledger.parse_expiry("12h"))
        self.assertTrue(ledger.parse_expiry("2w"))
        self.assertEqual(ledger.parse_expiry("none"), "")
        self.assertEqual(ledger.parse_expiry(""), "")

    def test_parse_expiry_rejects_nonsense(self):
        for spec in ("soon", "-5d", "5", "5y", "1.5d"):
            with self.assertRaises(ledger.LedgerError, msg=spec):
                ledger.parse_expiry(spec)

    def test_expiry_is_absolute_and_stable(self):
        stamp = ledger.parse_expiry("24h", now="2026-01-01T00:00:00Z")
        self.assertEqual(stamp, "2026-01-02T00:00:00Z")

    def test_record_stores_owner_and_expiry(self):
        store = ledger.open_ledger(self.path("l.db"))
        review = store.record(
            "fp1", host="a.test", parameter="file", reviewer="d", owner="team-a",
            expire="30d",
        )
        self.assertEqual(review.owner, "team-a")
        self.assertTrue(review.expires_at)
        self.assertFalse(review.is_expired())
        store.close()

    def test_stale_and_upcoming(self):
        store = ledger.open_ledger(self.path("l.db"))
        store.record("old", host="a.test", expire="1d")
        store.record("new", host="b.test", expire="30d")
        store.record("forever", host="c.test")
        later = "2030-01-01T00:00:00Z"
        self.assertEqual([r.fingerprint for r in store.stale(now=later)], ["old", "new"])
        self.assertEqual([r.fingerprint for r in store.stale()], [])
        self.assertEqual(
            [r.fingerprint for r in store.expiring_soon(40)], ["old", "new"]
        )
        store.close()

    def test_clear_expiry_is_audited(self):
        store = ledger.open_ledger(self.path("l.db"))
        store.record("fp1", host="a.test", expire="1d")
        before = store.stats()["events"]
        self.assertTrue(store.clear_expiry("fp1", reviewer="d"))
        self.assertFalse(store.get("fp1").expires_at)
        self.assertGreater(store.stats()["events"], before)
        store.close()

    def test_stats_report_expiry(self):
        store = ledger.open_ledger(self.path("l.db"))
        store.record("a", host="a.test", expire="1d")
        store.record("b", host="b.test")
        stats = store.stats(now="2030-01-01T00:00:00Z")
        self.assertEqual(stats["with_expiry"], 1)
        self.assertEqual(stats["stale"], 1)
        store.close()

    def test_v1_ledger_is_migrated_in_place(self):
        path = self.path("old.db")
        connection = sqlite3.connect(path)
        connection.executescript(
            """
            CREATE TABLE meta (key TEXT PRIMARY KEY, value TEXT NOT NULL);
            CREATE TABLE reviews (
                fingerprint TEXT PRIMARY KEY, status TEXT NOT NULL,
                host TEXT NOT NULL DEFAULT '', parameter TEXT NOT NULL DEFAULT '',
                leaf TEXT NOT NULL DEFAULT '', location TEXT NOT NULL DEFAULT '',
                rule TEXT NOT NULL DEFAULT '', score INTEGER NOT NULL DEFAULT 0,
                reviewer TEXT NOT NULL DEFAULT '', note TEXT NOT NULL DEFAULT '',
                created_at TEXT NOT NULL, updated_at TEXT NOT NULL);
            INSERT INTO meta VALUES('schema_version','1');
            INSERT INTO reviews VALUES('old1','reviewed','x.test','file','file',
                'query','name-exact',50,'dinesh','note','2026-01-01T00:00:00Z',
                '2026-01-01T00:00:00Z');
            """
        )
        connection.commit()
        connection.close()

        store = ledger.open_ledger(path)
        review = store.get("old1")
        self.assertEqual(review.host, "x.test")
        self.assertEqual(review.owner, "")
        self.assertEqual(review.expires_at, "")
        columns = {row[1] for row in store.connect().execute("PRAGMA table_info(reviews)")}
        self.assertIn("expires_at", columns)
        self.assertIn("owner", columns)
        version = store.connect().execute(
            "SELECT value FROM meta WHERE key='schema_version'"
        ).fetchone()[0]
        self.assertEqual(version, "2")
        # and the migrated row can now take an expiry
        store.record("old1", expire="7d")
        self.assertTrue(store.get("old1").expires_at)
        store.close()

    def test_cli_writes_expiry_and_lists_stale(self):
        path = self.path("l.db")
        code, _out, err = run_cli([
            "--no-banner", "-q", "--url", "https://a.test/?file=../../etc/passwd",
            "--ledger", path, "--ledger-mark-all", "--ledger-expire", "1s",
            "--reviewer", "alice",
        ])
        self.assertEqual(code, cli.EXIT_OK, err)
        code, out, _err = run_cli(["--no-banner", "--ledger", path, "--ledger-stale"])
        self.assertEqual(code, cli.EXIT_OK)
        # 1s may or may not have elapsed; check the reporting path works
        self.assertIn("stale reviews", out.lower())

    def test_cli_rejects_bad_expiry(self):
        code, _out, err = run_cli([
            "--no-banner", "--url", "https://a.test/?file=/a", "--ledger",
            self.path("l.db"), "--ledger-mark-all", "--ledger-expire", "soon",
        ])
        self.assertEqual(code, cli.EXIT_USAGE)
        self.assertIn("invalid expiry", err)

    def test_cli_refresh_clears_expiries(self):
        path = self.path("l.db")
        store = ledger.open_ledger(path)
        store.record("fp1", host="a.test", parameter="file", expire="1d")
        store.close()
        # force it stale by rewriting the column directly (time is not mocked)
        connection = sqlite3.connect(path)
        connection.execute(
            "UPDATE reviews SET expires_at = '2000-01-01T00:00:00Z'"
        )
        connection.commit()
        connection.close()
        code, out, _err = run_cli(
            ["--no-banner", "--ledger", path, "--ledger-refresh", "--reviewer", "d"]
        )
        self.assertEqual(code, cli.EXIT_OK)
        self.assertIn("No expired reviews", out)
        store = ledger.open_ledger(path)
        self.assertFalse(store.get("fp1").expires_at)
        store.close()


# ---------------------------------------------------------------------------
# 2. capture-to-capture diff
# ---------------------------------------------------------------------------
class TestCaptureDiff(TempDirMixin):
    def test_added_and_removed_parameters(self):
        old = make_requests(["https://a.test/x?file=/a"])
        new = make_requests(["https://a.test/x?download=/a"])
        diff = capturediff.compare(old, new)
        self.assertEqual([c.parameter for c in diff.added], ["download"])
        self.assertEqual([c.parameter for c in diff.removed], ["file"])
        self.assertTrue(diff.has_differences)

    def test_shared_token_rename_is_detected(self):
        old = make_requests(["https://a.test/x?file=/a"])
        new = make_requests(["https://a.test/x?file_id=/b"])
        diff = capturediff.compare(old, new)
        self.assertEqual(len(diff.renamed), 1)
        self.assertEqual(diff.renamed[0].previous, "file")
        self.assertEqual(diff.renamed[0].parameter, "file_id")

    def test_unrelated_names_are_not_called_renames(self):
        """Shape similarity alone must not imply a rename."""
        for old_url, new_url in (
            ("https://a.test/x?q=/a/b", "https://a.test/x?file=/a/b"),
            ("https://a.test/x?page=2", "https://a.test/x?offset=20"),
            ("https://a.test/x?user=d", "https://a.test/x?account=d"),
        ):
            diff = capturediff.compare(make_requests([old_url]), make_requests([new_url]))
            self.assertEqual(diff.renamed, [], f"{old_url} -> {new_url}")

    def test_endpoints_added_and_removed(self):
        old = make_requests(["https://a.test/x?k=1", "https://old.test/y?k=1"])
        new = make_requests(["https://a.test/x?k=1", "https://new.test/y?k=1"])
        diff = capturediff.compare(old, new)
        self.assertEqual([str(e) for e in diff.new_endpoints], ["GET https://new.test/y"])
        self.assertEqual([str(e) for e in diff.removed_endpoints], ["GET https://old.test/y"])
        self.assertEqual(diff.unchanged_endpoints, 1)

    def test_shape_change_is_reported_without_values(self):
        old = make_requests(["https://a.test/x?f=/a/b"])
        new = make_requests(["https://a.test/x?f=550e8400-e29b-41d4-a716-446655440000"])
        diff = capturediff.compare(old, new)
        self.assertEqual(len(diff.reshaped), 1)
        change = diff.reshaped[0]
        self.assertEqual(change.shape_before, "absolute-path")
        self.assertEqual(change.shape_after, "uuid")
        # and neither rendered form contains the value itself
        self.assertNotIn("550e8400", capturediff.render_diff(diff))

    def test_location_change_is_detected(self):
        old = make_requests(["https://a.test/x?token=abc"])
        new = make_requests(["https://a.test/x?token=abc"])
        new[0].parameters[0] = sources.Parameter(name="token", value="abc", location="body")
        diff = capturediff.compare(old, new)
        self.assertEqual(len(diff.moved), 1)
        self.assertEqual(diff.moved[0].location, "body")

    def test_empty_captures_are_an_error(self):
        with self.assertRaises(capturediff.CaptureDiffError):
            capturediff.compare([], [])

    def test_render_is_stable_and_escaped(self):
        diff = capturediff.compare(
            make_requests(["https://a.test/x?file=/a"]),
            make_requests(["https://a.test/x?file_id=/b"]),
        )
        text = capturediff.render_diff(diff, old_label="a\x1b[31m", new_label="b")
        self.assertNotIn("\x1b", text)

    def test_cli_diff_capture(self):
        old = self.write("old.txt", "https://a.test/x?file=/a\n")
        new = self.write("new.txt", "https://a.test/x?file_id=/b\n")
        code, out, _err = run_cli(
            ["--no-banner", "--diff-capture", old, "-i", new]
        )
        self.assertEqual(code, cli.EXIT_FINDINGS)
        self.assertIn("file -> file_id", out)

    def test_cli_diff_json(self):
        old = self.write("old.txt", "https://a.test/x?file=/a\n")
        new = self.write("new.txt", "https://a.test/x?file=/a&extra=1\n")
        code, out, _err = run_cli(
            ["--no-banner", "-q", "--diff-capture", old, "-i", new, "--diff-json"]
        )
        self.assertEqual(code, cli.EXIT_FINDINGS)
        payload = json.loads(out)
        # Shape, not a pin: the payload must carry *a* version, and it must be
        # the one this build reports. Pinning literals here broke on 2.5.
        self.assertEqual(payload["version"], __version__)
        self.assertEqual(payload["network_requests_made"], 0)
        self.assertEqual([entry["parameter"] for entry in payload["added"]], ["extra"])

    def test_cli_requires_a_new_capture(self):
        old = self.write("old.txt", "https://a.test/x?file=/a\n")
        code, _out, err = run_cli(["--no-banner", "--diff-capture", old])
        self.assertEqual(code, cli.EXIT_USAGE)
        self.assertIn("-i", err)

    def test_identical_captures_report_no_differences(self):
        same = self.write("same.txt", "https://a.test/x?file=/a\n")
        code, out, _err = run_cli(["--no-banner", "--diff-capture", same, "-i", same])
        self.assertEqual(code, cli.EXIT_OK)
        self.assertIn("No structural differences", out)


# ---------------------------------------------------------------------------
# 3. offline URL extraction
# ---------------------------------------------------------------------------
class TestExtraction(TempDirMixin):
    def test_extracts_fetch_axios_and_attributes(self):
        text = (
            'fetch("/api/view?file=../../etc/passwd");\n'
            'axios.get(`/api/list?sort=name&path=/x`);\n'
            '<a href="/download?file=/y">x</a>\n'
            '<form action="https://app.test/search"><input name="q"></form>'
        )
        found = extractor.extract_text(text, "page.html")
        values = [entry.value for entry in found]
        self.assertIn("/api/view?file=../../etc/passwd", values)
        self.assertIn("/api/list?sort=name&path=/x", values)
        self.assertIn("/download?file=/y", values)
        self.assertIn("https://app.test/search", values)
        self.assertTrue(all(entry.line >= 1 for entry in found))

    def test_xhr_and_jquery(self):
        text = (
            'xhr.open("GET", "/api/raw?template=/a");\n'
            '$.ajax({url: "/api/legacy?poster=1"});\n'
            'new URL("/api/deep?q=1", location.origin);'
        )
        values = [entry.value for entry in extractor.extract_text(text)]
        self.assertIn("/api/raw?template=/a", values)
        self.assertIn("/api/legacy?poster=1", values)
        self.assertIn("/api/deep?q=1", values)

    def test_origin_inference_keeps_only_the_app_host(self):
        text = (
            'fetch("https://app.test/x?file=/a");\n'
            'fetch("https://app.test/z?file=/b");\n'
            'fetch("/api/y?path=/b");\n'
            'const cdn = "https://cdn.other.test/lib?x=1";'
        )
        path = self.write("app.js", text)
        result = extractor.extract_paths([path])
        hosts = {request.url.host for request in result.requests}
        self.assertEqual(hosts, {"app.test"})
        urls = [request.url.raw for request in result.requests]
        self.assertIn("https://app.test/api/y?path=/b", urls)

    def test_tied_hosts_refuse_to_guess(self):
        """With no clear winner, PathScope refuses rather than misattributing."""
        path = self.write(
            "app.js",
            'fetch("/api/y?path=/b");'
            ' fetch("https://app.test/a?x=1");'
            ' fetch("https://kiosk.test/b?y=2");',
        )
        result = extractor.extract_paths([path])
        self.assertEqual(result.requests, [])
        self.assertTrue(any("refusing to guess" in warning for warning in result.warnings))
        # ... unless the operator says which host is the app
        explicit = extractor.extract_paths([path], base_host="app.test")
        self.assertEqual(
            {request.url.host for request in explicit.requests}, {"app.test"}
        )
        # ... or explicitly asks for every host
        everything = extractor.extract_paths([path], keep_all_hosts=True)
        self.assertEqual(
            {request.url.host for request in everything.requests},
            {"app.test", "kiosk.test"},
        )

    def test_a_lone_cdn_host_is_not_adopted_as_the_origin(self):
        """A third-party host must never silently become the app's origin."""
        path = self.write(
            "bundle.js",
            'fetch("/api/y?path=/b"); fetch("https://cdn.test/lib?z=1");',
        )
        result = extractor.extract_paths([path])
        self.assertNotIn(
            "cdn.test", {request.url.host for request in result.requests}
        )
        self.assertTrue(any("origin" in warning for warning in result.warnings))

    def test_a_lone_application_host_is_trusted(self):
        path = self.write(
            "app.js",
            'fetch("/api/y?path=/b"); fetch("https://app.test/a?x=1");',
        )
        result = extractor.extract_paths([path])
        self.assertEqual(
            {request.url.host for request in result.requests}, {"app.test"}
        )

    def test_the_majority_host_wins(self):
        path = self.write(
            "app.js",
            'fetch("/api/y?path=/b");'
            ' fetch("https://app.test/a?x=1");'
            ' fetch("https://app.test/b?y=2");'
            ' fetch("https://cdn.test/lib?z=1");',
        )
        result = extractor.extract_paths([path])
        self.assertEqual(
            {request.url.host for request in result.requests}, {"app.test"}
        )

    def test_all_hosts_flag_keeps_third_parties(self):
        text = 'fetch("/a?x=1"); fetch("https://cdn.test/lib?y=2");'
        path = self.write("app.js", text)
        result = extractor.extract_paths([path], keep_all_hosts=True)
        self.assertIn("cdn.test", {request.url.host for request in result.requests})

    def test_explicit_host_resolves_relative_paths(self):
        path = self.write("app.js", 'fetch("/api/y?path=/b");')
        result = extractor.extract_paths([path], base_host="custom.test")
        self.assertEqual([request.url.host for request in result.requests], ["custom.test"])

    def test_missing_file_is_an_error(self):
        with self.assertRaises(extractor.ExtractError):
            extractor.extract_paths([self.path("nope.js")])

    def test_directory_is_rejected(self):
        with self.assertRaises(extractor.ExtractError):
            extractor.extract_paths([self.tmp])

    def test_duplicates_are_collapsed(self):
        path = self.write(
            "dup.js",
            'fetch("https://app.test/a?x=1"); fetch("https://app.test/a?x=1");',
        )
        result = extractor.extract_paths([path])
        self.assertEqual(len(result.requests), 1)

    def test_relative_urls_without_an_origin_are_skipped_with_a_warning(self):
        path = self.write("rel.js", 'fetch("/a?x=1");')
        result = extractor.extract_paths([path])
        self.assertEqual(result.requests, [])
        self.assertTrue(any("origin" in warning for warning in result.warnings))

    def test_control_characters_are_stripped(self):
        path = self.write("bad.js", 'fetch("/a?x=\x1b[31mred");')
        result = extractor.extract_paths([path])
        for request in result.requests:
            self.assertNotIn("\x1b", request.url.raw)

    def test_cli_extract_analyses_the_files(self):
        path = self.write(
            "site.html",
            '<a href="https://app.test/download?file=../../etc/passwd">x</a>',
        )
        code, out, _err = run_cli(["--no-banner", "-q", "--extract", path])
        self.assertEqual(code, cli.EXIT_OK)
        self.assertIn("Extraction", out)
        self.assertIn("download", out)

    def test_cli_extract_rejects_mixing_with_url(self):
        path = self.write("a.js", 'fetch("/a?x=1");')
        code, _out, err = run_cli(
            ["--no-banner", "--extract", path, "--url", "https://a.test/?file=/x"]
        )
        self.assertEqual(code, cli.EXIT_USAGE)
        self.assertIn("--extract", err)

    def test_ctrl_never_fetches(self):
        """Extraction must not import anything that could make a request."""
        before = set(sys.modules)
        path = self.write("a.js", 'fetch("https://app.test/x?file=/a");')
        extractor.extract_paths([path])
        forbidden = {"socket", "ssl", "http.client", "urllib.request", "requests"}
        self.assertFalse((set(sys.modules) - before) & forbidden)


# ---------------------------------------------------------------------------
# 4. value statistics
# ---------------------------------------------------------------------------
class TestValueStats(unittest.TestCase):
    def test_counts_without_disclosing(self):
        requests = make_requests([
            "https://a.test/?file=../../etc/passwd&id=550e8400-e29b-41d4-a716-446655440000",
            "https://a.test/?empty=&q=hello",
        ])
        stats = analytics.value_stats(requests)
        self.assertEqual(stats.parameters, 4)
        self.assertEqual(stats.empty, 1)
        self.assertEqual(stats.disclosed_values, 0)
        self.assertIn("traversal", stats.shapes)
        self.assertIn("uuid", stats.shapes)

    def test_no_value_appears_in_the_output(self):
        secret = "ak_live_9f8e7d6c5b4a39281706f5e4d3c2b1a0"
        requests = make_requests([f"https://a.test/?file={secret}"])
        stats = analytics.value_stats(requests)
        rendered = analytics.render_value_stats(stats)
        self.assertNotIn(secret, rendered)
        self.assertNotIn(secret, json.dumps(stats.as_dict()))

    def test_encoding_depth(self):
        self.assertEqual(analytics._encode_depth("/a/b"), 0)
        self.assertEqual(analytics._encode_depth("%2Fa"), 1)
        self.assertEqual(analytics._encode_depth("%252Fa"), 2)

    def test_length_buckets(self):
        self.assertEqual(analytics._length_bucket(0), "0")
        self.assertEqual(analytics._length_bucket(5), "1-8")
        self.assertEqual(analytics._length_bucket(20), "9-24")
        self.assertEqual(analytics._length_bucket(100), "65-256")
        self.assertEqual(analytics._length_bucket(1000), "257+")

    def test_cli_value_stats(self):
        code, out, _err = run_cli([
            "--no-banner", "-q", "--url",
            "https://a.test/?file=../../etc/passwd&q=hello", "--value-stats",
        ])
        self.assertEqual(code, cli.EXIT_OK)
        self.assertIn("value statistics", out.lower())
        self.assertIn("0 values are disclosed", out)


# ---------------------------------------------------------------------------
# 5. rule coverage
# ---------------------------------------------------------------------------
class TestRuleCoverage(unittest.TestCase):
    def test_fired_and_silent_partition_the_book(self):
        coverage = analytics.rule_coverage(make_report(), __import__(
            "pathscope.rules", fromlist=["DEFAULT_BOOK"]
        ).DEFAULT_BOOK)
        self.assertTrue(coverage.fired)
        fired = set(coverage.contributed)
        silent = set(coverage.silent)
        self.assertFalse(fired & silent)
        self.assertEqual(fired | silent, set(coverage.weights))

    def test_disabled_rules_are_listed(self):
        from pathscope.rules import DEFAULT_BOOK

        book = DEFAULT_BOOK.with_overrides({"name-suffix": 25}, ["name-leet"])
        coverage = analytics.rule_coverage(make_report(), book)
        self.assertIn("name-leet", coverage.disabled)

    def test_zero_weight_is_separate_from_negative_weight(self):
        from pathscope.rules import DEFAULT_BOOK

        coverage = analytics.rule_coverage(make_report(), DEFAULT_BOOK)
        self.assertIn("name-generic", coverage.zero_weight)
        self.assertFalse(
            [rule for rule in coverage.zero_weight if "demote" in rule],
            "demotions have negative weights and are not inert",
        )

    def test_unknown_rules_are_reported(self):
        from pathscope.rules import DEFAULT_BOOK

        report = make_report()
        report.findings[0].rules = list(report.findings[0].rules) + ["rule-from-the-future"]
        coverage = analytics.rule_coverage(report, DEFAULT_BOOK)
        self.assertIn("rule-from-the-future", coverage.unknown)

    def test_render_warns_against_pruning(self):
        from pathscope.rules import DEFAULT_BOOK

        text = analytics.render_rule_coverage(
            analytics.rule_coverage(make_report(), DEFAULT_BOOK)
        )
        self.assertIn("silent rule is not a dead rule", text)

    def test_cli_rule_coverage(self):
        code, out, _err = run_cli([
            "--no-banner", "-q", "--url", "https://a.test/?file=../../etc/passwd",
            "--rule-coverage",
        ])
        self.assertEqual(code, cli.EXIT_OK)
        self.assertIn("Rules in the book", out)


# ---------------------------------------------------------------------------
# 6. shareable term packs
# ---------------------------------------------------------------------------
class TestTermPacks(TempDirMixin):
    def test_starter_pack_roundtrips(self):
        target = self.path("pack.json")
        Path(target).write_text(termpacks.starter_pack("acme").to_json(), encoding="utf-8")
        loaded = termpacks.load_pack(target)
        self.assertEqual(loaded.name, "acme")
        self.assertTrue(loaded.terms)
        self.assertEqual(loaded.version, 1)

    def test_regex_is_rejected(self):
        with self.assertRaises(termpacks.TermPackError):
            termpacks.validate_payload({"terms": ["file.*"]})
        with self.assertRaises(termpacks.TermPackError):
            termpacks.validate_payload({"terms": ["/etc/passwd"]})

    def test_duplicates_rejected(self):
        with self.assertRaises(termpacks.TermPackError):
            termpacks.validate_payload({"terms": ["file", "file"]})

    def test_unknown_key_rejected(self):
        with self.assertRaises(termpacks.TermPackError):
            termpacks.validate_payload({"terms": ["file"], "include": "other.json"})

    def test_wrong_version_rejected(self):
        with self.assertRaises(termpacks.TermPackError):
            termpacks.validate_payload({"version": 99, "terms": ["file"]})

    def test_merge_order_is_stable(self):
        pack = termpacks.validate_payload({"terms": ["receipt", "file"]})
        terms, _ignore = termpacks.merge_terms(["file", "custom"], [pack])
        self.assertEqual(terms, ["file", "custom", "receipt"])

    def test_cli_init_and_list(self):
        target = self.path("new.json")
        code, _out, err = run_cli(["--no-banner", "--init-terms", target])
        self.assertEqual(code, cli.EXIT_OK, err)
        self.assertTrue(os.path.exists(target))
        code, out, _err = run_cli(["--no-banner", "--list-terms", target])
        self.assertEqual(code, cli.EXIT_OK)
        self.assertIn("term(s)", out)

    def test_cli_init_refuses_to_overwrite(self):
        target = self.write("exists.json", "{}")
        code, _out, err = run_cli(["--no-banner", "--init-terms", target])
        self.assertEqual(code, cli.EXIT_USAGE)
        self.assertIn("already exists", err)

    def test_terms_change_scoring(self):
        """A pack term must actually reach the detector."""
        target = self.write(
            "pack.json",
            json.dumps({"pack": "t", "version": 1, "terms": ["receipt"]}),
        )
        code, out, err = run_cli([
            "--no-banner", "-q", "--url", "https://a.test/?receipt=/a",
            "--terms", target, "--format", "json",
        ])
        self.assertEqual(code, cli.EXIT_OK, err)
        payload = json.loads(out)
        self.assertEqual(payload["summary"]["candidates"], 1)

    def test_invalid_pack_is_a_usage_error(self):
        target = self.write("bad.json", '{"terms": ["file.*"]}')
        code, _out, err = run_cli([
            "--no-banner", "--url", "https://a.test/?file=/a", "--terms", target,
        ])
        self.assertEqual(code, cli.EXIT_USAGE)
        self.assertIn("regular expressions", err)


# ---------------------------------------------------------------------------
# 7. preset comparison
# ---------------------------------------------------------------------------
class TestPresetComparison(unittest.TestCase):
    def test_thresholds_match_the_presets(self):
        comparison = presets.compare_presets(make_report(min_score=0))
        for name in presets.PRESET_NAMES:
            self.assertEqual(
                comparison.thresholds[name], presets.PRESETS[name].min_score
            )

    def test_counts_are_monotonic(self):
        comparison = presets.compare_presets(make_report(min_score=0))
        self.assertLessEqual(
            comparison.counts["minimal"], comparison.counts["balanced"]
        )
        self.assertLessEqual(
            comparison.counts["balanced"], comparison.counts["noisy"]
        )

    def test_classification_is_per_score(self):
        comparison = presets.compare_presets(make_report(min_score=0))
        for row in comparison.rows:
            self.assertEqual(row.reported["minimal"], row.score >= 50)
            self.assertEqual(row.reported["noisy"], row.score >= 10)

    def test_weak_names_disables_minimal(self):
        """minimal has weak_names off, so weak-name-only evidence is excluded."""
        report = make_report(["https://a.test/?image=./p"], min_score=0)
        comparison = presets.compare_presets(report)
        for row in comparison.rows:
            if "name-weak" in (row.as_dict().get("rules") or []):
                self.assertFalse(row.reported["minimal"])

    def test_noisy_only_and_balanced_but_not_minimal_are_distinct(self):
        comparison = presets.compare_presets(make_report(min_score=0))
        self.assertFalse(set(
            (row.parameter for row in comparison.noisy_only)
        ) & set(row.parameter for row in comparison.balanced_but_not_minimal))

    def test_cli_compare_presets(self):
        code, out, _err = run_cli([
            "--no-banner", "-q", "--url", "https://a.test/?file=../../etc/passwd",
            "--compare-presets", "--min-score", "0",
        ])
        self.assertEqual(code, cli.EXIT_OK)
        self.assertIn("preset comparison", out.lower())
        for name in presets.PRESET_NAMES:
            self.assertIn(name, out)


# ---------------------------------------------------------------------------
# 8. ledger-driven calibration
# ---------------------------------------------------------------------------
class TestCalibration(TempDirMixin):
    def _seed(self, path, accepted, false_positives, threshold=0):
        store = ledger.open_ledger(path)
        for index, score in enumerate(accepted):
            store.record(
                f"acc{index}", status="accepted", score=score,
                host="a.test", parameter=f"p{index}", reviewer="d",
            )
        for index, score in enumerate(false_positives):
            store.record(
                f"fp{index}", status="false-positive", score=score,
                host="a.test", parameter=f"q{index}", reviewer="d",
            )
        return store

    def test_recommendation_respects_recall_and_fp_bounds(self):
        store = self._seed(
            self.path("l.db"),
            accepted=[78, 74, 71, 68, 66, 63, 61, 58, 56, 54],
            false_positives=[48, 45, 42, 40, 38, 35, 32, 30, 28, 26],
        )
        result = calibrate.calibrate(store)
        store.close()
        self.assertIsNotNone(result.recommended)
        best = result.best()
        self.assertGreaterEqual(best.recall, calibrate.DEFAULT_MIN_RECALL)
        self.assertLessEqual(best.fp_rate, calibrate.DEFAULT_MAX_FP_RATE)

    def test_thin_evidence_gives_no_recommendation(self):
        store = ledger.open_ledger(self.path("l.db"))
        store.record("a1", status="accepted", score=60)
        store.record("f1", status="false-positive", score=30)
        result = calibrate.calibrate(store)
        store.close()
        self.assertIsNone(result.recommended)
        self.assertIn("labelled review", result.reason)

    def test_no_labelled_rows_is_an_error(self):
        store = ledger.open_ledger(self.path("l.db"))
        store.record("r1", status="reviewed", score=60)
        with self.assertRaises(calibrate.CalibrationError):
            calibrate.calibrate(store)
        store.close()

    def test_scoreless_imported_rows_are_excluded(self):
        store = ledger.open_ledger(self.path("l.db"))
        store.import_json_ledger(
            {"suppressions": [{"fingerprint": f"z{i}"} for i in range(10)]}
        )
        with self.assertRaises(calibrate.CalibrationError):
            calibrate.calibrate(store)
        store.close()

    def test_render_states_the_rule(self):
        store = self._seed(
            self.path("l.db"),
            accepted=[80, 75, 70, 65, 60, 55, 50, 45],
            false_positives=[40, 35, 30, 25, 20, 15, 12, 10],
        )
        result = calibrate.calibrate(store)
        store.close()
        text = calibrate.render_calibration(result)
        self.assertIn("Recommended --min-score", text)
        self.assertIn("recall", text)
        self.assertIn("not ground truth", text)

    def test_cli_calibrate_and_scores(self):
        path = self.path("l.db")
        self._seed(path, accepted=[80, 70, 60, 55, 50], false_positives=[40, 30, 20, 10])
        code, out, _err = run_cli(["--no-banner", "--ledger", path, "--calibrate"])
        self.assertEqual(code, cli.EXIT_OK)
        self.assertIn("calibration", out.lower())
        code, out, _err = run_cli(["--no-banner", "--ledger", path, "--ledger-scores"])
        self.assertEqual(code, cli.EXIT_OK)
        self.assertIn("accepted", out)

    def test_cli_calibrate_requires_ledger(self):
        code, _out, err = run_cli(["--no-banner", "--calibrate"])
        self.assertEqual(code, cli.EXIT_USAGE)
        self.assertIn("--ledger", err)


# ---------------------------------------------------------------------------
# 9. project auto-discovery
# ---------------------------------------------------------------------------
class TestProjectDiscovery(TempDirMixin):
    def _project(self, payload):
        root = self.path("proj")
        os.makedirs(os.path.join(root, ".pathscope"), exist_ok=True)
        target = os.path.join(root, ".pathscope", "project.json")
        Path(target).write_text(json.dumps(payload), encoding="utf-8")
        return root, target

    def test_find_walks_up(self):
        root, target = self._project({"project": "acme", "version": 1})
        nested = os.path.join(root, "a", "b", "c")
        os.makedirs(nested)
        self.assertEqual(project.find_project(nested), target)
        found = project.discover(nested)
        self.assertEqual(found.name, "acme")

    def test_paths_resolve_relative_to_the_project(self):
        root, target = self._project({
            "project": "acme", "version": 1, "config": "pathscope.json",
        })
        Path(os.path.join(root, "pathscope.json")).write_text("{}", encoding="utf-8")
        found = project.load_project(target)
        self.assertEqual(found.config, os.path.realpath(os.path.join(root, "pathscope.json")))

    def test_absolute_paths_are_rejected(self):
        _root, target = self._project({"version": 1, "config": "/etc/passwd"})
        with self.assertRaises(project.ProjectError):
            project.load_project(target)

    def test_escaping_paths_are_rejected(self):
        _root, target = self._project({"version": 1, "config": "../../outside.json"})
        with self.assertRaises(project.ProjectError):
            project.load_project(target)

    def test_unknown_keys_rejected(self):
        _root, target = self._project({"version": 1, "wat": 1})
        with self.assertRaises(project.ProjectError):
            project.load_project(target)

    def test_disabled_discovery(self):
        root, _target = self._project({"version": 1})
        self.assertIsNone(project.discover(root, enabled=False))

    def test_missing_files_are_reported_not_fatal(self):
        _root, target = self._project({"version": 1, "config": "nope.json"})
        found = project.load_project(target)
        self.assertEqual(len(found.missing_files()), 1)

    def test_cli_init_and_show(self):
        root = self.path("newproj")
        os.makedirs(root)
        code, _out, err = run_cli(["--no-banner", "--init-project", root])
        self.assertEqual(code, cli.EXIT_OK, err)
        self.assertTrue(os.path.exists(os.path.join(root, project.PROJECT_DIR, project.PROJECT_FILE)))
        code, out, _err = run_cli(["--no-banner", "--show-project"])
        self.assertEqual(code, cli.EXIT_OK)
        self.assertIn("PathScope project", out)

    def test_cli_uses_project_settings(self):
        root, _target = self._project({
            "project": "acme", "version": 1, "config": "pathscope.json",
        })
        Path(os.path.join(root, "pathscope.json")).write_text(
            json.dumps({"min_score": 10, "name_terms": ["receipt"]}), encoding="utf-8"
        )
        capture = os.path.join(root, "cap.txt")
        Path(capture).write_text("https://a.test/?receipt=/a\n", encoding="utf-8")
        cwd = os.getcwd()
        os.chdir(root)
        try:
            code, out, err = run_cli(["--no-banner", "-q", "-i", capture])
        finally:
            os.chdir(cwd)
        self.assertEqual(code, cli.EXIT_OK, err)
        self.assertIn("receipt", out)

    def test_cli_no_project_ignores_it(self):
        root, _target = self._project({
            "version": 1, "config": "pathscope.json",
        })
        Path(os.path.join(root, "pathscope.json")).write_text(
            json.dumps({"min_score": 10, "name_terms": ["receipt"]}), encoding="utf-8"
        )
        capture = os.path.join(root, "cap.txt")
        Path(capture).write_text("https://a.test/?receipt=/a\n", encoding="utf-8")
        cwd = os.getcwd()
        os.chdir(root)
        try:
            code, out, _err = run_cli(["--no-banner", "-q", "-i", capture, "--no-project"])
        finally:
            os.chdir(cwd)
        self.assertEqual(code, cli.EXIT_OK)
        self.assertNotIn("receipt", out)


# ---------------------------------------------------------------------------
# 10. reviewed-aware CI outputs
# ---------------------------------------------------------------------------
class TestReviewedCi(TempDirMixin):
    def _reviewed_report(self):
        report = make_report(min_score=0)
        for finding in report.findings:
            finding.status = "reviewed"
        return report

    def test_sarif_emits_suppressions(self):
        payload = json.loads(report_module.render_sarif(self._reviewed_report()))
        results = payload["runs"][0]["results"]
        self.assertTrue(results)
        for result in results:
            self.assertIn("suppressions", result)
            self.assertEqual(result["suppressions"][0]["status"], "accepted")
            self.assertTrue(result["properties"]["reviewed"])

    def test_unreviewed_sarif_has_no_suppressions(self):
        payload = json.loads(report_module.render_sarif(make_report(min_score=0)))
        for result in payload["runs"][0]["results"]:
            self.assertNotIn("suppressions", result)

    def test_junit_skips_reviewed(self):
        report = self._reviewed_report()
        xml = ci.render_junit(report)
        self.assertEqual(re.search(r'failures="(\d+)"', xml).group(1), "0")
        self.assertEqual(
            re.search(r'skipped="(\d+)"', xml).group(1), str(len(report.findings))
        )
        self.assertIn("<skipped", xml)
        self.assertIn("reviewed in the PathScope ledger", xml)

    def test_junit_counts_mixed_statuses(self):
        report = make_report(min_score=0)
        report.findings[0].status = "reviewed"
        xml = ci.render_junit(report)
        self.assertEqual(int(re.search(r'skipped="(\d+)"', xml).group(1)), 1)
        self.assertGreater(int(re.search(r'failures="(\d+)"', xml).group(1)), 0)

    def test_policy_ignores_reviewed_by_default(self):
        report = self._reviewed_report()
        gate = policy.Policy(max_total=0)
        self.assertTrue(policy.evaluate(report, gate).passed)

    def test_policy_can_include_reviewed(self):
        report = self._reviewed_report()
        gate = policy.Policy(max_total=0, fail_on_reviewed=True)
        self.assertFalse(policy.evaluate(report, gate).passed)

    def test_policy_payload_accepts_fail_on_reviewed(self):
        gate = policy.Policy.from_payload({"fail_on_reviewed": True})
        self.assertTrue(gate.fail_on_reviewed)
        with self.assertRaises(policy.PolicyError):
            policy.Policy.from_payload({"fail_on_reviewed": "yes"})

    def test_cli_marks_findings_reviewed_from_the_ledger(self):
        path = self.path("l.db")
        url = "https://a.test/?file=../../etc/passwd"
        run_cli(["--no-banner", "-q", "--url", url, "--ledger", path, "--ledger-mark-all"])
        code, out, _err = run_cli([
            "--no-banner", "-q", "--url", url, "--ledger", path,
            "--show-known", "--format", "sarif",
        ])
        self.assertEqual(code, cli.EXIT_OK)
        payload = json.loads(out)
        self.assertTrue(payload["runs"][0]["results"][0].get("suppressions"))

    def test_cli_policy_include_reviewed_flag(self):
        path = self.path("l.db")
        url = "https://a.test/?file=../../etc/passwd"
        run_cli(["--no-banner", "-q", "--url", url, "--ledger", path, "--ledger-mark-all"])
        base = ["--no-banner", "-q", "--url", url, "--ledger", path,
                "--policy", '{"max_total": 0}']
        code, _out, _err = run_cli(base)
        self.assertEqual(code, cli.EXIT_OK)
        code, _out, _err = run_cli(base + ["--policy-include-reviewed"])
        self.assertEqual(code, cli.EXIT_FINDINGS)


# ---------------------------------------------------------------------------
# integration
# ---------------------------------------------------------------------------
class TestIntegrationV24(TempDirMixin):
    def test_all_new_flags_are_documented(self):
        help_text = cli.build_parser().format_help()
        for flag in (
            "--diff-capture", "--diff-json", "--extract", "--extract-host",
            "--extract-all-hosts", "--value-stats", "--rule-coverage", "--terms",
            "--init-terms", "--list-terms", "--compare-presets", "--calibrate",
            "--ledger-scores", "--ledger-expire", "--ledger-stale",
            "--ledger-refresh", "--policy-include-reviewed", "--show-project",
            "--init-project", "--no-project",
        ):
            self.assertIn(flag, help_text, f"{flag} missing from --help")

    def test_version_is_at_least_2_4(self):
        major, minor = __version__.split(".")[:2]
        self.assertGreaterEqual((int(major), int(minor)), (2, 4))

    def test_self_describing_flags_exit_cleanly(self):
        for args in (
            ["--no-banner", "--show-project"],
            ["--no-banner", "--list-terms", self.write("t.json", termpacks.starter_pack("x").to_json())],
        ):
            code, _out, _err = run_cli(args)
            self.assertIn(code, (cli.EXIT_OK, cli.EXIT_USAGE), args)

    def test_shape_label_never_leaks_a_value(self):
        for value in ("/etc/passwd", "../../x", "user@example.com", "a" * 64):
            label = valueshape.shape_label(value)
            self.assertNotIn(value, label)
            self.assertNotIn("/", label)
            self.assertTrue(label)

    def test_no_network_modules_after_a_full_v24_run(self):
        before = set(sys.modules)
        capture = self.write("cap.txt", "https://a.test/?file=../../etc/passwd\n")
        js = self.write("app.js", 'fetch("https://app.test/x?file=/a");')
        run_cli([
            "--no-banner", "-q", "-i", capture,
            "--value-stats", "--rule-coverage", "--compare-presets",
            "--diff-capture", capture, "--diff-json",
        ])
        run_cli(["--no-banner", "-q", "--extract", js])
        forbidden = {
            "socket", "ssl", "http.client", "urllib.request", "requests",
            "ftplib", "smtplib", "subprocess", "dns",
        }
        self.assertFalse((set(sys.modules) - before) & forbidden)

    def test_every_new_module_imports_cleanly(self):
        for name in ("capturediff", "calibrate", "extractor", "project", "termpacks"):
            __import__(f"pathscope.{name}", fromlist=[name])

    def test_banner_links_still_verbatim(self):
        from pathscope import GITHUB_URL, INSTAGRAM_URL, SUPPORT_URL

        _code, _out, err = run_cli(["--url", "https://a.test/?file=/a"])
        for link in (GITHUB_URL, INSTAGRAM_URL, SUPPORT_URL):
            self.assertIn(link, err)


if __name__ == "__main__":
    unittest.main()
