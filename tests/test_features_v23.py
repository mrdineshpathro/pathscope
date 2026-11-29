"""Tests for the PathScope 2.3 feature set.

Every feature from the 2.3 menu has a class here:

1.  terminal reviewer          -> :class:`TestTerminalUi`
2.  run history and trends     -> :class:`TestRunHistory`
3.  installer and packaging    -> :class:`TestPackaging`
4.  analysis dashboard         -> :class:`TestDashboard`
5.  review ledger              -> :class:`TestReviewLedger`
6.  remediation playbooks      -> :class:`TestPlaybooks`
7.  streaming stdin            -> :class:`TestStreaming`
8.  reproducible bundles       -> :class:`TestBundle`
9.  cross-source correlation   -> :class:`TestCorrelation`
10. secret scrubbing           -> :class:`TestScrubbing`

plus :class:`TestIntegration` which drives the public CLI end to end.
"""

from __future__ import annotations

import io
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import types
import unittest
import zipfile
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO_ROOT))

from pathscope import (  # noqa: E402
    __version__,
    analytics,
    bundle,
    cli,
    detector,
    history,
    ledger,
    playbooks,
    scrub,
    sources,
    stream,
    tui,
)

URLS = [
    "https://a.test/?file=../../etc/passwd&download=/x/y",
    "https://b.test/?template=/a/b&download=/z",
    "https://clean.test/?q=hello",
]


def make_requests(urls=URLS):
    return sources.load_url_lines(list(urls), "url", "test").requests


def make_report(urls=URLS, **options):
    report = detector.analyze_requests(
        make_requests(urls), detector.AnalysisOptions(**options)
    )
    report.rules = {"name-exact": 35}
    return report


def run_cli(args, stdin=None):
    """Run cli.run in-process and return ``(code, stdout, stderr)``."""
    out, err = io.StringIO(), io.StringIO()
    code = cli.run(list(args), stdout=out, stderr=err, stdin_text=stdin)
    return code, out.getvalue(), err.getvalue()


def tempdir():
    return tempfile.mkdtemp(prefix="pathscope-v23-")


class TempDirMixin(unittest.TestCase):
    def setUp(self):
        self.tmp = tempdir()
        self.addCleanup(shutil.rmtree, self.tmp, ignore_errors=True)

    def path(self, name):
        return os.path.join(self.tmp, name)


# ---------------------------------------------------------------------------
# 1. terminal reviewer
# ---------------------------------------------------------------------------
class TestTerminalUi(TempDirMixin):
    def test_state_filters_by_text_and_band(self):
        report = make_report()
        state = tui.build_state(report)
        self.assertEqual(len(state.visible()), report.candidate_count)
        state.set_filter("template")
        self.assertEqual([f.parameter for f in state.visible()], ["template"])
        state.set_filter("")
        label = state.cycle_band()
        self.assertIn(label, tui.BANDS)
        for _ in range(len(tui.BANDS)):
            state.cycle_band()
        self.assertEqual(state.band_label(), "all")

    def test_navigation_clamps_at_the_edges(self):
        state = tui.build_state(make_report())
        state.move(-99)
        self.assertEqual(state.cursor, 0)
        state.last()
        self.assertEqual(state.cursor, len(state.visible()) - 1)
        state.move(999)
        self.assertEqual(state.cursor, len(state.visible()) - 1)
        state.first()
        self.assertEqual(state.cursor, 0)

    def test_marking_tracks_dirty_state(self):
        state = tui.build_state(make_report())
        fingerprint = state.current().fingerprint
        self.assertTrue(state.toggle_mark())
        self.assertIn(fingerprint, state.marked)
        self.assertTrue(state.dirty)
        state.toggle_mark()
        self.assertNotIn(fingerprint, state.marked)

    def test_status_line_reports_counts(self):
        state = tui.build_state(make_report())
        line = state.status_line()
        self.assertIn("candidate(s)", line)
        self.assertIn("conf=all", line)

    def test_screen_renders_without_a_real_terminal(self):
        """Drive the curses screen through a fake stdscr."""
        fake_curses = types.SimpleNamespace(
            A_REVERSE=1, A_BOLD=2, KEY_DOWN=258, KEY_UP=259, KEY_NPAGE=338,
            KEY_PPAGE=339, KEY_ENTER=343, KEY_BACKSPACE=263, error=Exception,
            initscr=lambda: None, noecho=lambda: None, cbreak=lambda: None,
            nocbreak=lambda: None, echo=lambda: None, endwin=lambda: None,
            curs_set=lambda _n: None,
        )
        saved_modules = sys.modules.get("curses")
        sys.modules["curses"] = fake_curses
        self.addCleanup(
            lambda: sys.modules.__setitem__("curses", saved_modules)
            if saved_modules is not None
            else sys.modules.pop("curses", None)
        )

        class Screen:
            def __init__(self, keys):
                self.keys = list(keys)
                self.written = []

            def getmaxyx(self):
                return (24, 100)

            def erase(self):
                self.written.clear()

            def addstr(self, y, x, text, _attr=0):
                if y >= 23 and x + len(text) >= 99:
                    raise Exception("bottom right corner")
                self.written.append(text)

            def refresh(self):
                pass

            def getch(self):
                return self.keys.pop(0) if self.keys else ord("q")

            def keypad(self, _flag):
                pass

        report = make_report()
        state = tui.build_state(report)
        screen = tui.ReviewScreen(state)
        screen.stdscr = Screen([ord("j"), ord("m"), ord("c"), ord("?"), ord("?"), ord("s"), ord("q")])
        recorded = {}

        def save(fingerprints):
            recorded["fingerprints"] = fingerprints
            return len(fingerprints)

        marked = screen.run(save=save)
        self.assertEqual(marked, 1)
        self.assertEqual(len(recorded["fingerprints"]), 1)
        screen.show_help = False
        screen.draw()
        self.assertTrue(any("candidate(s)" in line for line in screen.stdscr.written))

    def test_tui_refuses_without_a_terminal(self):
        code, _out, err = run_cli(
            ["--no-banner", "--url", URLS[0], "--tui", "--ledger", self.path("l.db")]
        )
        self.assertEqual(code, cli.EXIT_USAGE)
        self.assertIn("interactive terminal", err)

    def test_tui_requires_a_ledger(self):
        # Without a TTY the terminal check fires first; with a faked TTY the
        # missing --ledger must be reported. Both are usage errors.
        code, _out, err = run_cli(["--no-banner", "--url", URLS[0], "--tui"])
        self.assertEqual(code, cli.EXIT_USAGE)
        original = tui.available
        tui.available = lambda: True
        try:
            code, _out, err = run_cli(["--no-banner", "--url", URLS[0], "--tui"])
        finally:
            tui.available = original
        self.assertEqual(code, cli.EXIT_USAGE)
        self.assertIn("--ledger", err)

    def test_unmarking_in_the_tui_forgets_the_review_but_keeps_the_audit(self):
        from pathscope import ledger as ledger_module

        path = self.path("l.db")
        run_cli(["--no-banner", "-q", "--url", URLS[0], "--ledger", path,
                 "--ledger-mark-all", "--reviewer", "seed"])
        store = ledger_module.open_ledger(path)
        seeded = set(store.fingerprints())
        store.close()
        self.assertTrue(seeded)

        real_open, real_run = tui.ReviewScreen.open, tui.ReviewScreen.run
        original_available = tui.available
        tui.available = lambda: True

        def fake_open(screen_self):
            screen_self.stdscr = object()

        def fake_run(screen_self, save=None):
            screen_self.state.marked.clear()      # every row unmarked
            if save is not None:
                save(sorted(screen_self.state.marked))
            return 0

        tui.ReviewScreen.open, tui.ReviewScreen.run = fake_open, fake_run
        try:
            code, _out, _err = run_cli(
                ["--no-banner", "--url", URLS[0], "--ledger", path, "--tui"]
            )
        finally:
            tui.ReviewScreen.open, tui.ReviewScreen.run = real_open, real_run
            tui.available = original_available
        self.assertEqual(code, cli.EXIT_OK)

        store = ledger_module.open_ledger(path)
        self.assertEqual(store.fingerprints(), set())
        self.assertGreaterEqual(store.stats()["events"], len(seeded) * 2)
        store.close()

    def test_reviewed_rows_are_visible_when_the_tui_opens(self):
        """--tui must not pre-hide reviews: they are shown marked instead."""
        path = self.path("l.db")
        run_cli(["--no-banner", "-q", "--url", URLS[0], "--ledger", path,
                 "--ledger-mark-all"])
        seen = {}
        real_open, real_run = tui.ReviewScreen.open, tui.ReviewScreen.run
        original_available = tui.available
        tui.available = lambda: True

        def fake_open(screen_self):
            screen_self.stdscr = object()

        def fake_run(screen_self, save=None):
            seen["visible"] = len(screen_self.state.visible())
            seen["marked"] = len(screen_self.state.marked)
            return 0

        tui.ReviewScreen.open, tui.ReviewScreen.run = fake_open, fake_run
        try:
            run_cli(["--no-banner", "-q", "--url", URLS[0], "--ledger", path, "--tui"])
        finally:
            tui.ReviewScreen.open, tui.ReviewScreen.run = real_open, real_run
            tui.available = original_available
        self.assertGreater(seen["visible"], 0)
        self.assertEqual(seen["marked"], seen["visible"])

    def test_help_text_mentions_no_requests(self):
        joined = " ".join(tui.HELP_LINES)
        self.assertIn("no request is ever sent", joined)


# ---------------------------------------------------------------------------
# 2. run history and trends
# ---------------------------------------------------------------------------
class TestRunHistory(TempDirMixin):
    def test_history_is_empty_when_missing(self):
        document = history.load_history(self.path("none.json"))
        self.assertEqual(document["runs"], [])

    def test_appended_runs_never_store_values(self):
        path = self.path("h.json")
        report = make_report(["https://a.test/?file=/secret/path"])
        record = history.run_record(report)
        history.append_run(path, record)
        raw = Path(path).read_text(encoding="utf-8")
        self.assertNotIn("/secret/path", raw)
        self.assertIn("file", raw)

    def test_trend_reports_new_and_resolved(self):
        path = self.path("h.json")
        history.append_run(path, history.run_record(make_report(URLS)))
        history.append_run(path, history.run_record(make_report(URLS[:1])))
        trend = history.analyze_history(history.load_history(path))
        self.assertEqual(trend.runs, 2)
        # URLS -> 4 candidates; the first URL alone -> 2 (file, download)
        self.assertEqual(trend.counts, [4, 2])
        self.assertEqual(sorted(trend.latest_resolved), ["download", "template"])

    def test_sparkline_is_readable(self):
        line = history.sparkline([1, 2, 1])
        self.assertEqual(len(line), 3)
        self.assertGreater(line[1], line[0])

    def test_corrupt_history_is_an_error(self):
        path = self.path("bad.json")
        Path(path).write_text("{not json", encoding="utf-8")
        with self.assertRaises(history.HistoryError):
            history.load_history(path)

    def test_trend_flag_prints_a_table(self):
        path = self.path("h.json")
        history.append_run(path, history.run_record(make_report(URLS)))
        code, out, _err = run_cli(["--no-banner", "--trend", path])
        self.assertEqual(code, cli.EXIT_OK)
        self.assertIn("Candidates per run", out)

    def test_history_flag_writes_a_run(self):
        path = self.path("h.json")
        code, _out, err = run_cli(
            ["--no-banner", "-q", "--url", URLS[0], "--history", path]
        )
        self.assertEqual(code, cli.EXIT_OK, err)
        self.assertTrue(os.path.exists(path))


# ---------------------------------------------------------------------------
# 3. installer and packaging
# ---------------------------------------------------------------------------
class TestPackaging(TempDirMixin):
    def test_installer_scripts_exist_and_are_executable(self):
        installer = REPO_ROOT / "install.sh"
        self.assertTrue(installer.is_file())
        self.assertTrue(os.access(installer, os.X_OK))
        self.assertTrue((REPO_ROOT / "install.cmd").is_file())

    def test_installer_is_posix_sh(self):
        text = (REPO_ROOT / "install.sh").read_text(encoding="utf-8")
        self.assertTrue(text.startswith("#!/bin/sh"))
        for bashism in ("[[", "function ", "local "):
            self.assertNotIn(bashism, text, f"bashism {bashism!r} in install.sh")

    def test_installer_help_and_dry_run(self):
        result = subprocess.run(
            [str(REPO_ROOT / "install.sh"), "--help"],
            capture_output=True, text=True, timeout=30,
        )
        self.assertEqual(result.returncode, 0)
        self.assertIn("--prefix", result.stdout)
        target = self.path("prefix")
        result = subprocess.run(
            [str(REPO_ROOT / "install.sh"), "--dry-run", "--no-path"],
            capture_output=True, text=True, timeout=30,
            env={**os.environ, "PREFIX": target},
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("dry-run", result.stdout)
        self.assertFalse(os.path.exists(os.path.join(target, "bin", "pathscope")))

    def test_installer_rejects_unknown_options(self):
        result = subprocess.run(
            [str(REPO_ROOT / "install.sh"), "--definitely-not-real"],
            capture_output=True, text=True, timeout=30,
        )
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("unknown option", result.stderr)

    def test_dockerfile_is_sane(self):
        text = (REPO_ROOT / "Dockerfile").read_text(encoding="utf-8")
        self.assertIn("FROM python:", text)
        self.assertIn("USER pathscope", text)      # never root
        self.assertIn("ENTRYPOINT", text)
        self.assertIn('VOLUME ["/data"]', text)
        for banned in ("apt-get install", "pip install", "curl", "wget"):
            self.assertNotIn(banned, text)
        # every COPY source must exist in the repository
        for source in re.findall(r"^COPY\s+(\S+)", text, re.MULTILINE):
            self.assertTrue((REPO_ROOT / source).exists(), f"missing COPY source {source}")

    def test_dockerignore_excludes_heavy_paths(self):
        text = (REPO_ROOT / ".dockerignore").read_text(encoding="utf-8")
        for entry in (".git", "tests", "__pycache__"):
            self.assertIn(entry, text)

    def test_doctor_reports_the_environment(self):
        results = cli.ci_module.run_doctor()
        names = {entry["name"] for entry in results}
        self.assertIn("python version", names)
        self.assertIn("sqlite3 (for --ledger)", names)
        self.assertTrue(all("passed" in entry for entry in results))
        code, out, _err = run_cli(["--no-banner", "--doctor"])
        self.assertEqual(code, cli.EXIT_OK)
        self.assertIn("environment check", out)

    def test_self_test_covers_the_new_features(self):
        results = cli.ci_module.run_selftest()
        names = {entry["name"] for entry in results}
        self.assertIn("secret scrubbing redacts credentials", names)
        self.assertIn("bundle export is reproducible", names)
        self.assertIn("review ledger round-trips", names)
        self.assertIn("streaming is batched and bounded", names)
        self.assertTrue(all(entry["passed"] for entry in results))

    def test_version_is_at_least_2_3(self):
        major, minor, *_ = __version__.split(".")
        self.assertEqual(major, "2")
        self.assertGreaterEqual(int(minor), 3)


# ---------------------------------------------------------------------------
# 4. analysis dashboard
# ---------------------------------------------------------------------------
class TestDashboard(unittest.TestCase):
    def test_percentiles(self):
        self.assertEqual(analytics.percentile([10, 20, 30, 40], 0), 10.0)
        self.assertEqual(analytics.percentile([10, 20, 30, 40], 50), 25.0)
        self.assertEqual(analytics.percentile([10, 20, 30, 40], 100), 40.0)
        self.assertIsNone(analytics.percentile([], 50))

    def test_dashboard_counts_and_gaps(self):
        report = make_report()
        view = analytics.dashboard(report, make_requests())
        self.assertEqual(view.findings, report.candidate_count)
        self.assertGreater(view.mean_score, 0)
        self.assertEqual(view.coverage_gaps, ["clean.test"])

    def test_inventory_ranks_by_parameter_count(self):
        entries = analytics.inventory(make_requests())
        self.assertEqual(entries[0].weight, 2)
        self.assertIn("download", entries[0].parameters)

    def test_dashboard_flag_renders(self):
        code, out, _err = run_cli(["--no-banner", "-q", "--url", URLS[0], "--dashboard"])
        self.assertEqual(code, cli.EXIT_OK)
        self.assertIn("dashboard", out.lower())
        self.assertIn("Percentiles", out)

    def test_inventory_flag_renders(self):
        code, out, _err = run_cli(["--no-banner", "-q", "--url", URLS[0], "--inventory"])
        self.assertEqual(code, cli.EXIT_OK)
        self.assertIn("endpoint inventory", out)


# ---------------------------------------------------------------------------
# 5. review ledger
# ---------------------------------------------------------------------------
class TestReviewLedger(TempDirMixin):
    def test_record_and_query(self):
        store = ledger.open_ledger(self.path("l.db"))
        store.record("fp1", host="a.test", parameter="file", rule="name-exact",
                     reviewer="dinesh", note="checked")
        review = store.get("fp1")
        self.assertIsNotNone(review)
        self.assertEqual(review.status, "reviewed")
        self.assertEqual(review.reviewer, "dinesh")
        store.close()

    def test_audit_trail_survives_forget(self):
        store = ledger.open_ledger(self.path("l.db"))
        store.record("fp1", host="a.test", parameter="file", reviewer="dinesh")
        before = store.stats()["events"]
        store.forget("fp1", reviewer="dinesh", note="wrong")
        self.assertIsNone(store.get("fp1"))
        self.assertGreaterEqual(store.stats()["events"], before + 1)
        store.close()

    def test_invalid_status_rejected(self):
        store = ledger.open_ledger(self.path("l.db"))
        with self.assertRaises(ledger.LedgerError):
            store.record("fp1", status="ignored")
        store.close()

    def test_reviewed_candidates_are_hidden_on_the_next_run(self):
        path = self.path("l.db")
        code, _out, err = run_cli(
            ["--no-banner", "-q", "--url", URLS[0],
             "--ledger", path, "--ledger-mark-all", "--reviewer", "dinesh"]
        )
        self.assertEqual(code, cli.EXIT_OK, err)
        code, out, err = run_cli(["--no-banner", "-q", "--url", URLS[0], "--ledger", path])
        self.assertEqual(code, cli.EXIT_OK, err)
        self.assertIn("already reviewed", err)
        # the reviewed candidate is gone from the report itself
        self.assertIn("0 candidate(s)", out)
        self.assertNotIn("file", out.split("candidate(s)")[0])

    def test_show_known_reveals_reviewed_candidates(self):
        path = self.path("l.db")
        run_cli(["--no-banner", "-q", "--url", URLS[0], "--ledger", path,
                 "--ledger-mark-all"])
        code, out, _err = run_cli(
            ["--no-banner", "-q", "--url", URLS[0], "--ledger", path, "--show-known"]
        )
        self.assertEqual(code, cli.EXIT_OK)
        self.assertIn("file", out)

    def test_ledger_query_and_export(self):
        path = self.path("l.db")
        run_cli(["--no-banner", "-q", "--url", URLS[0], "--ledger", path,
                 "--ledger-mark-all", "--reviewer", "dinesh"])
        code, out, _err = run_cli(["--no-banner", "--ledger", path, "--ledger-query", "dinesh"])
        self.assertEqual(code, cli.EXIT_OK)
        self.assertIn("dinesh", out)
        export = self.path("export.json")
        code, _out, err = run_cli(["--no-banner", "--ledger", path, "--ledger-export", export])
        self.assertEqual(code, cli.EXIT_OK, err)
        payload = json.loads(Path(export).read_text(encoding="utf-8"))
        self.assertIn("suppressions", payload)
        self.assertTrue(payload["suppressions"])

    def test_empty_ledger_query_lists_everything(self):
        """An empty query is still a query; it must not fall through to input."""
        path = self.path("l.db")
        run_cli(["--no-banner", "-q", "--url", URLS[0], "--ledger", path,
                 "--ledger-mark-all"])
        code, out, err = run_cli(["--no-banner", "--ledger", path, "--ledger-query", ""])
        self.assertEqual(code, cli.EXIT_OK, err)
        self.assertNotIn("no usable input", err)
        self.assertIn("reviewed", out)

    def test_import_flat_json_ledger(self):
        flat = self.path("flat.json")
        Path(flat).write_text(
            json.dumps({"suppressions": [{"fingerprint": "abc123", "note": "old review"}]}),
            encoding="utf-8",
        )
        path = self.path("l.db")
        code, _out, err = run_cli(["--no-banner", "--ledger", path, "--import-ledger", flat])
        self.assertEqual(code, cli.EXIT_OK, err)
        store = ledger.open_ledger(path)
        self.assertIn("abc123", store.fingerprints())
        store.close()

    def test_export_compatible_with_baseline(self):
        path = self.path("l.db")
        store = ledger.open_ledger(path)
        store.record("fp1", host="a.test", parameter="file", reviewer="dinesh")
        payload = store.to_baseline_payload()
        store.close()
        self.assertIn("fp1", [entry["fingerprint"] for entry in payload["suppressions"]])


# ---------------------------------------------------------------------------
# 6. remediation playbooks
# ---------------------------------------------------------------------------
class TestPlaybooks(TempDirMixin):
    def test_every_rule_has_a_playbook(self):
        self.assertEqual(playbooks.validate_playbook_coverage(), [])

    def test_playbook_lookup(self):
        entry = playbooks.playbook_for("name-exact")
        self.assertIsNotNone(entry)
        self.assertTrue(entry.how_to_test and entry.how_to_fix)
        self.assertIn("not a vulnerability", entry.severity_note)

    def test_markdown_export_mentions_findings(self):
        report = make_report()
        markdown = playbooks.render_playbook_markdown(report)
        self.assertIn("#", markdown)
        self.assertIn("file", markdown)
        self.assertIn("manual review", markdown.lower())

    def test_playbook_flag_writes_a_file(self):
        target = self.path("pb.md")
        code, _out, err = run_cli(
            ["--no-banner", "-q", "--url", URLS[0], "--playbook", target]
        )
        self.assertEqual(code, cli.EXIT_OK, err)
        self.assertTrue(os.path.exists(target))
        self.assertGreater(os.path.getsize(target), 200)

    def test_list_playbooks(self):
        code, out, _err = run_cli(["--no-banner", "--list-playbooks"])
        self.assertEqual(code, cli.EXIT_OK)
        self.assertIn("name-exact", out)


# ---------------------------------------------------------------------------
# 7. streaming stdin
# ---------------------------------------------------------------------------
class TestStreaming(unittest.TestCase):
    def test_stream_merges_batches(self):
        text = "\n".join(f"https://h{i}.test/?file=../../x" for i in range(25))
        result = stream.stream_text(text, detector.AnalysisOptions(), batch_size=10)
        self.assertEqual(result.stats.batches, 3)
        self.assertEqual(result.report.requests_analyzed, 25)
        self.assertEqual(result.report.candidate_count, 25)

    def test_stream_skips_blank_comments_and_duplicates(self):
        text = "\n".join([
            "# comment",
            "",
            "https://a.test/?file=/x",
            "https://a.test/?file=/x",
            "not a url",
        ])
        result = stream.stream_text(text, detector.AnalysisOptions())
        self.assertEqual(result.stats.comments, 1)
        self.assertEqual(result.stats.blank, 1)
        self.assertEqual(result.report.requests_analyzed, 1)
        self.assertGreaterEqual(result.stats.skipped, 2)

    def test_stream_rejects_document_formats(self):
        with self.assertRaises(stream.StreamError):
            stream.check_streamable("har")
        stream.check_streamable("urls")

    def test_stream_line_cap(self):
        with self.assertRaises(stream.StreamError):
            list(stream.iter_url_requests(
                ["https://a.test/?x=1"] * 5, stream.StreamStats(), max_lines=2
            ))

    def test_stream_flag_end_to_end(self):
        stdin = "https://a.test/?file=../../etc/passwd\nhttps://b.test/?download=/x\n"
        code, out, _err = run_cli(
            ["--no-banner", "-q", "--stream", "--stream-batch", "1"], stdin=stdin
        )
        self.assertEqual(code, cli.EXIT_OK)
        self.assertIn("streaming summary", out.lower())
        self.assertIn("Candidates", out)

    def test_stream_json_emits_one_object_per_batch(self):
        stdin = "https://a.test/?file=../../etc/passwd\nhttps://b.test/?download=/x\n"
        code, out, _err = run_cli(
            ["--no-banner", "-q", "--stream", "--stream-json", "--stream-batch", "1"],
            stdin=stdin,
        )
        self.assertEqual(code, cli.EXIT_OK)
        payloads = [json.loads(line) for line in out.strip().splitlines()]
        self.assertEqual(len(payloads), 3)  # two batches + final tally
        self.assertTrue(payloads[-1]["complete"])

    def test_stream_fail_on_findings(self):
        code, _out, _err = run_cli(
            ["--no-banner", "-q", "--stream", "--fail-on-findings"],
            stdin="https://a.test/?file=../../etc/passwd\n",
        )
        self.assertEqual(code, cli.EXIT_FINDINGS)


# ---------------------------------------------------------------------------
# 8. reproducible bundles
# ---------------------------------------------------------------------------
class TestBundle(TempDirMixin):
    def test_bundle_layout(self):
        path = self.path("b.zip")
        manifest = bundle.build_bundle(path, make_report()).as_dict()
        names = set(bundle.list_bundle(path))
        for expected in ("manifest.json", "report.json", "report.md", "playbook.md",
                         "environment.json", "rules.json", "README.txt"):
            self.assertIn(expected, names)
        self.assertEqual(manifest["network_requests_made"], 0)
        self.assertTrue(manifest["passive"])

    def test_bundle_bytes_are_reproducible(self):
        first, second = self.path("a.zip"), self.path("b.zip")
        report = make_report()
        bundle.build_bundle(first, report)
        bundle.build_bundle(second, report)
        self.assertEqual(Path(first).read_bytes(), Path(second).read_bytes())

    def test_bundle_scrubs_values_even_when_shown(self):
        path = self.path("b.zip")
        secret = "ghp_" + "a" * 36
        report = make_report([f"https://a.test/?file={secret}"], show_values=True)
        bundle.build_bundle(path, report)
        with zipfile.ZipFile(path) as archive:
            body = archive.read("report.json").decode("utf-8")
        self.assertNotIn(secret, body)
        self.assertIn("<redacted:", body)

    def test_manifest_roundtrip(self):
        path = self.path("b.zip")
        written = bundle.build_bundle(path, make_report(), exit_code=1).as_dict()
        read = bundle.read_manifest(path)
        self.assertEqual(read["counts"], written["counts"])
        self.assertEqual(read["tool"], "PathScope")
        self.assertEqual(read["exit_code"], 1)

    def test_bad_bundle_is_an_error(self):
        path = self.path("empty.zip")
        Path(path).write_bytes(b"")
        with self.assertRaises(bundle.BundleError):
            bundle.read_manifest(path)

    def test_bundle_flag_and_inspect(self):
        path = self.path("b.zip")
        code, _out, err = run_cli(["--no-banner", "-q", "--url", URLS[0], "--bundle", path])
        self.assertEqual(code, cli.EXIT_OK, err)
        code, out, _err = run_cli(["--no-banner", "--inspect-bundle", path])
        self.assertEqual(code, cli.EXIT_OK)
        self.assertIn("manifest", out)


# ---------------------------------------------------------------------------
# 9. cross-source correlation
# ---------------------------------------------------------------------------
class TestCorrelation(unittest.TestCase):
    def test_matrix_and_shared_parameters(self):
        report = make_report(["https://a.test/?file=/x", "https://b.test/?file=/y"])
        view = analytics.correlate(report, make_requests([
            "https://a.test/?file=/x", "https://b.test/?file=/y",
        ]))
        self.assertIn("file", view.matrix)
        self.assertEqual(set(view.matrix["file"]), {"a.test", "b.test"})
        self.assertIn(("file", ["a.test", "b.test"]), view.shared)

    def test_chained_candidates_are_detected(self):
        # Both keys must themselves be candidates on the same host: here
        # ``path`` carries a percent-encoded query that names ``file``.
        url = "https://a.test/?path=/view%3Ffile%3D%2Fa&file=/y"
        report = make_report([url])
        view = analytics.correlate(report, make_requests([url]))
        self.assertTrue(view.chained, "encoded chain not detected")
        outer, inner, host = view.chained[0]
        self.assertEqual((outer, inner, host), ("path", "file", "a.test"))

    def test_a_lone_nested_value_is_not_a_chain(self):
        # ``file`` is not a candidate name inside that value, so no chain.
        url = "https://a.test/?path=/view%3Ffile%3D%2Fa"
        report = make_report([url])
        self.assertEqual(analytics.correlate(report, make_requests([url])).chained, [])

    def test_correlate_flag_renders(self):
        code, out, _err = run_cli(
            ["--no-banner", "-q", "--url", "https://a.test/?file=/x"]
        )
        self.assertEqual(code, cli.EXIT_OK)
        code, out, _err = run_cli(
            ["--no-banner", "-q", "--url", "https://a.test/?file=/x", "--correlate"]
        )
        self.assertEqual(code, cli.EXIT_OK)
        self.assertIn("correlation", out.lower())


# ---------------------------------------------------------------------------
# 10. secret scrubbing
# ---------------------------------------------------------------------------
class TestScrubbing(unittest.TestCase):
    def test_vendor_tokens_are_scrubbed(self):
        for value in (
            "ghp_" + "a" * 36,
            "sk_live_" + "b" * 24,
            "AKIAIOSFODNN7EXAMPLE",
            "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.sig",
        ):
            self.assertTrue(scrub.should_scrub("file", value), value)

    def test_ordinary_values_are_not_scrubbed(self):
        for value in ("/etc/passwd", "report.pdf", "hello", "2024-01-01", "sk-123"):
            self.assertFalse(scrub.should_scrub("file", value), value)

    def test_sensitive_names_are_scrubbed(self):
        self.assertTrue(scrub.should_scrub("access_token", "abc"))
        self.assertTrue(scrub.should_scrub("client_secret", "xyz"))

    def test_marker_is_stable_and_hides_the_value(self):
        marker = scrub.scrub_value("ghp_" + "c" * 36)
        self.assertRegex(marker, r"^<redacted:[0-9a-f]{8}>$")
        self.assertEqual(marker, scrub.scrub_value("ghp_" + "c" * 36))

    def test_scrub_report_hides_values(self):
        report = make_report(["https://a.test/?file=ghp_" + "d" * 36], show_values=True)
        cleaned = scrub.scrub_report(report)
        self.assertTrue(cleaned.scrubbed)
        self.assertTrue(cleaned.findings[0].value.startswith("<redacted:"))
        # the original report is never mutated
        self.assertNotIn("<redacted:", report.findings[0].value)

    def test_scrub_report_is_a_noop_without_show_values(self):
        report = make_report()
        cleaned = scrub.scrub_report(report)
        self.assertFalse(getattr(cleaned, "scrubbed", False))

    def test_cli_scrub_flag(self):
        secret = "ghp_" + "e" * 36
        url = f"https://a.test/?file={secret}"
        _code, out, _err = run_cli(["--no-banner", "-q", "--url", url, "--show-values"])
        self.assertIn(secret, out)
        _code, out, _err = run_cli(
            ["--no-banner", "-q", "--url", url, "--show-values", "--scrub"]
        )
        self.assertNotIn(secret, out)
        self.assertIn("<redacted:", out)

    def test_scrub_applies_to_text_output(self):
        secret = "ghp_" + "f" * 36
        code, out, _err = run_cli(
            ["--no-banner", "-q", "--url", f"https://a.test/?file={secret}",
             "--show-values", "--scrub"]
        )
        self.assertEqual(code, cli.EXIT_OK)
        self.assertIn("Value         <redacted:", out)
        self.assertNotIn(secret, out)

    def test_scrub_and_no_scrub_conflict(self):
        with self.assertRaises(SystemExit) as caught:
            cli.build_parser().parse_args(["--url", URLS[0], "--scrub", "--no-scrub"])
        self.assertEqual(caught.exception.code, 2)
        # and the flag pair is documented as exclusive
        self.assertIn("--no-scrub", self.help_text())

    def help_text(self):
        return cli.build_parser().format_help()


# ---------------------------------------------------------------------------
# integration: the flags work together
# ---------------------------------------------------------------------------
class TestIntegration(TempDirMixin):
    def test_full_workflow(self):
        """Ledger -> history -> playbook -> bundle in one run, then query."""
        ledger_path = self.path("l.db")
        history_path = self.path("h.json")
        playbook_path = self.path("pb.md")
        bundle_path = self.path("b.zip")
        code, out, err = run_cli([
            "--no-banner", "-q", "--url", URLS[0],
            "--ledger", ledger_path, "--ledger-mark-all",
            "--history", history_path,
            "--playbook", playbook_path,
            "--bundle", bundle_path,
            "--dashboard",
        ])
        self.assertEqual(code, cli.EXIT_OK, err)
        for path in (ledger_path, history_path, playbook_path, bundle_path):
            self.assertTrue(os.path.exists(path), path)
        self.assertIn("Percentiles", out)
        code, out, _err = run_cli(["--no-banner", "--trend", history_path])
        self.assertEqual(code, cli.EXIT_OK)
        self.assertIn("Candidates per run", out)

    def help_text(self):
        parser = cli.build_parser()
        return parser.format_help()

    def test_every_new_flag_is_in_help(self):
        help_text = self.help_text()
        for flag in ("--tui", "--ledger", "--ledger-mark-all", "--dashboard",
                     "--inventory", "--correlate", "--playbook", "--list-playbooks",
                     "--history", "--trend", "--scrub", "--bundle", "--stream",
                     "--inspect-bundle", "--doctor"):
            self.assertIn(flag, help_text, f"{flag} missing from --help")

    def test_new_flags_appear_in_group_order(self):
        parser = cli.build_parser()
        help_text = self.help_text()
        for heading in ("review workflow", "analysis and reporting extras"):
            self.assertIn(heading, help_text)
        actions = {action.dest for action in parser._actions}
        self.assertIn("tui", actions)
        self.assertIn("stream", actions)

    def test_json_output_is_unchanged_by_scrub(self):
        code, out, _err = run_cli(
            ["--no-banner", "-q", "--url", URLS[0], "--format", "json", "--scrub"]
        )
        self.assertEqual(code, cli.EXIT_OK)
        payload = json.loads(out)
        self.assertEqual(payload["tool"], "PathScope")
        self.assertTrue(payload["version"].startswith("2."))

    def test_banner_links_still_verbatim(self):
        _code, _out, err = run_cli(["--url", URLS[0]])
        from pathscope import GITHUB_URL, INSTAGRAM_URL, SUPPORT_URL
        for link in (GITHUB_URL, INSTAGRAM_URL, SUPPORT_URL):
            self.assertIn(link, err)

    def test_no_network_modules_after_a_full_run(self):
        before = set(sys.modules)
        run_cli([
            "--no-banner", "-q", "--url", URLS[0],
            "--dashboard", "--correlate", "--inventory",
            "--playbook", self.path("p.md"), "--bundle", self.path("b.zip"),
        ])
        forbidden = {"socket", "http.client", "requests", "urllib.request",
                     "ftplib", "smtplib", "ssl", "dns", "subprocess"}
        loaded = {name for name in sys.modules if name not in before}
        self.assertFalse(loaded & forbidden, loaded & forbidden)


if __name__ == "__main__":
    unittest.main()
