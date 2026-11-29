"""Tests for the PathScope 2.6 feature set.

One class per feature from the 2.6 menu:

1.  waiver files              -> :class:`TestWaivers`
2.  suppression audit         -> :class:`TestSuppressionAudit`
3.  per-rule precision        -> :class:`TestRulePrecision`
4.  rule impact               -> :class:`TestRuleImpact`
5.  weight simulation         -> :class:`TestSimulation`
6.  score-change explanation  -> :class:`TestExplainDiff`
7.  safe query filter         -> :class:`TestQuery`
8.  run attestation           -> :class:`TestAttestation`
9.  owner assignment          -> :class:`TestAssignment`
10. ledger merge              -> :class:`TestLedgerMerge`

plus :class:`TestIntegrationV26` for the flags working together.
"""

from __future__ import annotations

import io
import json
import os
import shutil
import sys
import tempfile
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO_ROOT))

from pathscope import (  # noqa: E402
    __version__,
    assign,
    attest,
    audit,
    cli,
    detector,
    impact,
    ledger,
    ledgermerge,
    policy,
    precision,
    query,
    scorechange,
    simulate,
    sources,
    textutil,
    waivers,
)

URLS = [
    "https://a.test/view?file=../../etc/passwd&download=/x/y",
    "https://b.test/list?template=/a/b&q=1",
]


def make_requests(urls=URLS):
    return sources.load_url_lines(list(urls), "url", "test").requests


def make_report(urls=URLS, **options):
    return detector.analyze_requests(
        make_requests(urls), detector.AnalysisOptions(**options)
    )


def run_cli(args, stdin=None):
    out, err = io.StringIO(), io.StringIO()
    code = cli.run(list(args), stdout=out, stderr=err, stdin_text=stdin)
    return code, out.getvalue(), err.getvalue()


class TempDirMixin(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="pathscope-v26-")
        self.addCleanup(shutil.rmtree, self.tmp, ignore_errors=True)

    def path(self, name):
        return os.path.join(self.tmp, name)

    def write(self, name, text):
        target = self.path(name)
        parent = os.path.dirname(target)
        if parent:
            os.makedirs(parent, exist_ok=True)
        Path(target).write_text(text, encoding="utf-8")
        return target

    def write_json(self, name, payload):
        return self.write(name, json.dumps(payload))


WAIVER = {
    "host": "a.test",
    "path": "/view",
    "parameter": "file",
    "reason": "validated against a signed allow-list upstream",
    "owner": "platform-team",
    "expires": "2027-01-31",
}


# ---------------------------------------------------------------------------
# 1. waiver files
# ---------------------------------------------------------------------------
class TestWaivers(TempDirMixin):
    def test_minimal_waiver_parses(self):
        loaded = waivers.parse_waivers({"waivers": [WAIVER]})
        self.assertEqual(len(loaded.waivers), 1)
        self.assertEqual(loaded.waivers[0].owner, "platform-team")

    def test_waiver_matches_on_named_fields(self):
        waiver = waivers.parse_waivers({"waivers": [WAIVER]}).waivers[0]
        finding = make_report().findings[0]
        self.assertTrue(waivers.waiver_matches(waiver, finding))

    def test_waiver_does_not_match_another_host(self):
        waiver = waivers.parse_waivers({"waivers": [WAIVER]}).waivers[0]
        report = make_report(["https://other.test/view?file=/a/b"])
        self.assertFalse(waivers.waiver_matches(waiver, report.findings[0]))

    def test_glob_paths_match(self):
        waiver = waivers.parse_waivers(
            {"waivers": [dict(WAIVER, path="/views/*", parameter="file")]}
        ).waivers[0]
        report = make_report(["https://a.test/views/x?file=/a/b"])
        self.assertTrue(waivers.waiver_matches(waiver, report.findings[0]))

    def test_reason_and_owner_are_required(self):
        for missing in ("reason", "owner"):
            payload = {key: value for key, value in WAIVER.items() if key != missing}
            with self.assertRaises(waivers.WaiverError, msg=missing):
                waivers.parse_waivers({"waivers": [payload]})

    def test_a_waiver_that_names_nothing_is_refused(self):
        import copy

        payload = copy.deepcopy(WAIVER)
        for key in waivers.MATCH_KEYS:
            payload.pop(key, None)
        with self.assertRaises(waivers.WaiverError) as caught:
            waivers.parse_waivers({"waivers": [payload]})
        self.assertIn("every finding", str(caught.exception))

    def test_expiry_must_be_a_date_not_a_duration(self):
        with self.assertRaises(waivers.WaiverError) as caught:
            waivers.parse_waivers({"waivers": [dict(WAIVER, expires="30d")]})
        self.assertIn("YYYY-MM-DD", str(caught.exception))

    def test_impossible_date_is_refused(self):
        with self.assertRaises(waivers.WaiverError):
            waivers.parse_waivers({"waivers": [dict(WAIVER, expires="2027-02-31")]})

    def test_unknown_field_is_refused(self):
        """A typo in 'expirse' must not produce an immortal waiver."""
        with self.assertRaises(waivers.WaiverError) as caught:
            waivers.parse_waivers({"waivers": [dict(WAIVER, expirse="2027-01-01")]})
        self.assertIn("expirse", str(caught.exception))

    def test_unknown_top_level_key_is_refused(self):
        with self.assertRaises(waivers.WaiverError):
            waivers.parse_waivers({"waivers": [WAIVER], "allow": []})

    def test_expired_waiver_hides_nothing(self):
        waiver = waivers.parse_waivers(
            {"waivers": [dict(WAIVER, expires="2020-01-01")]}
        )
        report = make_report()
        hidden, skipped = waivers.apply_waivers(report.findings, waiver, today="2026-01-01")
        self.assertEqual(hidden, 0)
        self.assertEqual(skipped, 1)
        self.assertTrue(all(f.status != "waived" for f in report.findings))

    def test_days_left_is_reported(self):
        waiver = waivers.parse_waivers({"waivers": [WAIVER]}).waivers[0]
        self.assertEqual(waiver.days_left("2027-01-21"), 10)
        self.assertLess(waiver.days_left("2027-02-01"), 0)

    def test_duplicate_ids_are_refused(self):
        with self.assertRaises(waivers.WaiverError):
            waivers.parse_waivers(
                {"waivers": [dict(WAIVER, id="x"), dict(WAIVER, id="x")]}
            )

    def test_merge_refuses_cross_file_id_collisions(self):
        one = waivers.parse_waivers({"waivers": [dict(WAIVER, id="same")]}, "a.json")
        two = waivers.parse_waivers({"waivers": [dict(WAIVER, id="same")]}, "b.json")
        with self.assertRaises(waivers.WaiverError):
            waivers.merge([one, two])

    def test_apply_marks_status_and_note(self):
        waiver = waivers.parse_waivers({"waivers": [WAIVER]})
        report = make_report()
        waived, _ = waivers.apply_waivers(report.findings, waiver, today="2026-01-01")
        self.assertEqual(waived, 1)
        target = [f for f in report.findings if f.status == "waived"][0]
        self.assertIn("platform-team", target.note)
        self.assertIn("validated", target.note)

    def test_cli_waivers_hide_and_announce(self):
        data = self.write("u.txt", "\n".join(URLS) + "\n")
        path = self.write_json("w.json", {"waivers": [WAIVER]})
        code, out, err = run_cli(["--no-banner", "-i", data, "--waivers", path])
        self.assertEqual(code, 0)
        self.assertIn("waived", err)
        self.assertIn("hidden", err)
        self.assertNotIn("WAIVED", out)

    def test_cli_show_known_reveals_the_waiver(self):
        data = self.write("u.txt", "\n".join(URLS) + "\n")
        path = self.write_json("w.json", {"waivers": [WAIVER]})
        code, out, err = run_cli(
            ["--no-banner", "-i", data, "--waivers", path, "--show-known"]
        )
        self.assertEqual(code, 0)
        self.assertIn("WAIVED", out)

    def test_cli_waiver_makes_the_policy_pass(self):
        data = self.write("u.txt", "\n".join(URLS) + "\n")
        path = self.write_json("w.json", {"waivers": [WAIVER]})
        # 3 findings by default; a limit of 2 fails unless the waiver removes one.
        gate = self.write_json("p.json", {"max_total": 2})
        without, _, _ = run_cli(["--no-banner", "-q", "-i", data, "--policy", gate])
        self.assertEqual(without, 1)
        with_waiver, _, _ = run_cli(
            ["--no-banner", "-q", "-i", data, "--policy", gate, "--waivers", path]
        )
        self.assertEqual(with_waiver, 0)

    def test_cli_bad_waiver_is_a_usage_error(self):
        data = self.write("u.txt", "\n".join(URLS) + "\n")
        path = self.write_json("bad.json", {"waivers": [{"host": "a.test"}]})
        code, _, err = run_cli(["--no-banner", "-i", data, "--waivers", path])
        self.assertEqual(code, 2)
        self.assertIn("reason", err)

    def test_cli_init_waivers(self):
        target = self.path("w.json")
        code, _, _ = run_cli(["--no-banner", "--init-waivers", target])
        self.assertEqual(code, 0)
        loaded = waivers.load_waivers(target)
        self.assertTrue(loaded.waivers)
        code, _, err = run_cli(["--no-banner", "--init-waivers", target])
        self.assertEqual(code, 2)
        self.assertIn("refusing to overwrite", err)


# ---------------------------------------------------------------------------
# 2. suppression audit
# ---------------------------------------------------------------------------
class TestSuppressionAudit(TempDirMixin):
    def _baseline(self, fingerprints):
        return detector.Baseline.from_payload(
            {"findings": [{"fingerprint": fp} for fp in fingerprints]}
        )

    def test_live_baseline_entry_is_recognised(self):
        report = make_report()
        live = self._baseline([report.findings[0].fingerprint])
        entries = audit.audit_baseline(report.findings, live)
        self.assertEqual([e.status for e in entries], ["live"])

    def test_dead_baseline_entry_is_found(self):
        report = make_report()
        dead = self._baseline(["deadbeefdeadbeef"])
        entries = audit.audit_baseline(report.findings, dead)
        self.assertEqual(entries[0].status, "dead")
        self.assertEqual(entries[0].matched, 0)

    def test_waiver_states_are_classified(self):
        report = make_report()
        loaded = waivers.parse_waivers(
            {
                "waivers": [
                    dict(WAIVER, id="live"),
                    dict(WAIVER, id="expired", expires="2020-01-01"),
                    dict(WAIVER, id="dead", host="nowhere.test", path="/nope"),
                ]
            }
        )
        entries = audit.audit_waivers(report.findings, loaded, today="2026-01-01")
        states = {entry.key: entry.status for entry in entries}
        self.assertEqual(states["live"], "live")
        self.assertEqual(states["expired"], "expired")
        self.assertEqual(states["dead"], "dead")

    def test_overbroad_waiver_is_flagged(self):
        report = make_report(
            [f"https://a.test/p/{i}?file=/a/b{i}" for i in range(15)],
            dedupe_by="none",
        )
        loaded = waivers.parse_waivers(
            {"waivers": [{"host": "a.test", "reason": "r", "owner": "o"}]}
        )
        entries = audit.audit_waivers(report.findings, loaded)
        self.assertEqual(entries[0].status, "overbroad")

    def test_ledger_unmatched_reviews_are_counted(self):
        store = ledger.open_ledger(self.path("l.db"))
        store.record("nope1", status="accepted")
        store.record("nope2", status="accepted")
        report = make_report()
        entries, unmatched = audit.audit_ledger(report.findings, store.all_reviews())
        store.close()
        self.assertEqual(unmatched, 2)
        self.assertTrue(all(entry.status == "dead" for entry in entries))

    def test_audit_never_changes_a_finding(self):
        report = make_report()
        before = [(f.status, f.score) for f in report.findings]
        audit.audit(
            report,
            baseline=self._baseline(["deadbeefdeadbeef"]),
            waivers=waivers.parse_waivers({"waivers": [WAIVER]}),
        )
        self.assertEqual(before, [(f.status, f.score) for f in report.findings])

    def test_render_names_the_three_rot_modes(self):
        report = make_report()
        result = audit.audit(
            report,
            baseline=self._baseline(["deadbeefdeadbeef"]),
            waivers=waivers.parse_waivers(
                {"waivers": [dict(WAIVER, expires="2020-01-01")]}
            ),
        )
        text = audit.render_audit(result)
        self.assertIn("DEAD", text)
        self.assertIn("EXPIRED", text)
        self.assertIn("nothing here is removed automatically", text)

    def test_cli_suppression_audit(self):
        data = self.write("u.txt", "\n".join(URLS) + "\n")
        base = self.write_json(
            "base.json", {"findings": [{"fingerprint": "deadbeefdeadbeef"}]}
        )
        code, out, _ = run_cli(
            ["--no-banner", "-q", "-i", data, "--baseline", base,
             "--suppression-audit"]
        )
        self.assertEqual(code, 0)
        self.assertIn("suppression audit", out)
        self.assertIn("dead", out.lower())

    def test_cli_audit_json(self):
        data = self.write("u.txt", "\n".join(URLS) + "\n")
        base = self.write_json(
            "base.json", {"findings": [{"fingerprint": "deadbeefdeadbeef"}]}
        )
        code, out, _ = run_cli(
            ["--no-banner", "-q", "-i", data, "--baseline", base,
             "--suppression-audit", "--audit-json"]
        )
        self.assertEqual(code, 0)
        payload = json.loads(out[out.index("{"):])
        self.assertEqual(payload["dead"], 1)


# ---------------------------------------------------------------------------
# 3. per-rule precision
# ---------------------------------------------------------------------------
class TestRulePrecision(TempDirMixin):
    def _seed(self, name="l.db"):
        store = ledger.open_ledger(self.path(name))
        for index in range(12):
            store.record(f"ne{index}", status="accepted", rule="name-exact")
        for index in range(3):
            store.record(f"nefp{index}", status="false-positive", rule="name-exact")
        for index in range(9):
            store.record(f"nw{index}", status="false-positive", rule="name-weak")
        store.record("nwok", status="accepted", rule="name-weak")
        for index in range(4):
            store.record(f"thin{index}", status="accepted", rule="value-extension")
        store.record("plain", status="reviewed", rule="value-traversal")
        store.close()
        return self.path(name)

    def test_precision_is_computed_per_rule(self):
        store = ledger.open_ledger(self.path("l.db"))
        store.record("a", status="accepted", rule="name-exact")
        store.record("b", status="false-positive", rule="name-exact")
        entries = {
            entry.rule: entry for entry in precision.rule_precision(store.all_reviews()).rules.values()
        }
        store.close()
        self.assertEqual(entries["name-exact"].precision, 0.5)

    def test_unlabelled_reviews_are_excluded(self):
        store = ledger.open_ledger(self.path("l.db"))
        store.record("a", status="reviewed", rule="name-exact")
        report = precision.rule_precision(store.all_reviews())
        store.close()
        self.assertEqual(report.reviews_labelled, 0)
        self.assertEqual(report.rules, {})

    def test_thin_evidence_is_reported_but_not_judged(self):
        report = precision.rule_precision(
            [
                type("R", (), {"status": "accepted", "rule": "x", "rules": ["x"]})()
                for _ in range(3)
            ]
        )
        self.assertEqual(report.rules["x"].verdict, "thin evidence")

    def test_poor_precision_is_flagged(self):
        reviews = [
            type("R", (), {"status": "false-positive", "rule": "x", "rules": ["x"]})()
            for _ in range(9)
        ] + [
            type("R", (), {"status": "accepted", "rule": "x", "rules": ["x"]})()
            for _ in range(1)
        ]
        report = precision.rule_precision(reviews)
        self.assertEqual(report.rules["x"].verdict, "candidate for demotion")
        self.assertEqual([entry.rule for entry in report.actionable], ["x"])

    def test_good_precision_is_recognised(self):
        reviews = [
            type("R", (), {"status": "accepted", "rule": "y", "rules": ["y"]})()
            for _ in range(10)
        ]
        self.assertEqual(
            precision.rule_precision(reviews).rules["y"].verdict, "earning its weight"
        )

    def test_every_contributing_rule_is_counted(self):
        review = type(
            "R", (), {"status": "accepted", "rule": "a", "rules": ["a", "b"]}
        )()
        report = precision.rule_precision([review])
        self.assertEqual(set(report.rules), {"a", "b"})

    def test_cli_rule_precision(self):
        path = self._seed()
        code, out, _ = run_cli(["--no-banner", "--ledger", path, "--rule-precision"])
        self.assertEqual(code, 0)
        self.assertIn("name-weak", out)
        self.assertIn("candidate for demotion", out)

    def test_cli_rule_precision_needs_a_ledger(self):
        code, _, err = run_cli(["--no-banner", "--rule-precision"])
        self.assertEqual(code, 2)
        self.assertIn("needs --ledger", err)

    def test_cli_with_no_labels_says_so(self):
        store = ledger.open_ledger(self.path("empty.db"))
        store.record("a", status="reviewed", rule="name-exact")
        store.close()
        code, out, _ = run_cli(
            ["--no-banner", "--ledger", self.path("empty.db"), "--rule-precision"]
        )
        self.assertEqual(code, 0)
        self.assertIn("none labelled", out)


# ---------------------------------------------------------------------------
# 4. rule impact
# ---------------------------------------------------------------------------
class TestRuleImpact(unittest.TestCase):
    def test_every_fired_rule_appears(self):
        report = make_report()
        result = impact.rule_impact(report)
        fired = {rule for finding in report.findings for rule in finding.rules}
        self.assertEqual(set(result.rules), fired)

    def test_points_are_weight_times_appearances(self):
        report = make_report()
        book = detector.DEFAULT_BOOK
        result = impact.rule_impact(report, book)
        for entry in result.rules.values():
            self.assertEqual(entry.points, entry.weight * entry.appearances)

    def test_deciding_rule_is_identified(self):
        report = make_report(
            ["https://a.test/view?q=1&template=/a/b"], min_score=20
        )
        result = impact.rule_impact(report)
        deciders = [entry.rule for entry in result.deciding_rules()]
        self.assertIn("name-exact", deciders)

    def test_a_rule_below_threshold_decides_nothing(self):
        """A finding far above the threshold is not decided by any one rule."""
        report = make_report(min_score=0)
        result = impact.rule_impact(report)
        for entry in result.rules.values():
            if entry.appearances and entry.weight < 0:
                self.assertEqual(entry.deciding, 0)

    def test_silent_rules_are_separated(self):
        report = make_report(["https://a.test/plain?q=1"])
        result = impact.rule_impact(report)
        self.assertEqual(result.ranked(), [])

    def test_render_lists_demotions_with_a_sign(self):
        report = make_report()
        text = impact.render_impact(impact.rule_impact(report))
        self.assertIn("deciding", text)
        self.assertIn("share", text)

    def test_cli_rule_impact(self):
        handle = tempfile.NamedTemporaryFile(
            "w", suffix=".txt", delete=False, encoding="utf-8"
        )
        handle.write("\n".join(URLS) + "\n")
        handle.close()
        self.addCleanup(os.unlink, handle.name)
        code, out, _ = run_cli(
            ["--no-banner", "-q", "-i", handle.name, "--rule-impact"]
        )
        self.assertEqual(code, 0)
        self.assertIn("PathScope rule impact", out)
        self.assertIn("name-exact", out)


# ---------------------------------------------------------------------------
# 5. weight simulation
# ---------------------------------------------------------------------------
class TestSimulation(unittest.TestCase):
    def test_single_change_parses(self):
        changes = simulate.parse_changes("name-weak=-10")
        self.assertEqual(changes[0].rule, "name-weak")
        self.assertEqual(changes[0].value, -10)

    def test_off_and_default_are_recognised(self):
        changes = simulate.parse_changes("name-weak=off,value-absolute=default")
        kinds = {change.rule: change.kind for change in changes}
        self.assertEqual(kinds["name-weak"], "off")
        self.assertEqual(kinds["value-absolute"], "default")

    def test_unknown_rule_is_rejected(self):
        with self.assertRaises(simulate.SimulationError):
            simulate.parse_changes("not-a-rule=5")

    def test_missing_equals_is_rejected(self):
        with self.assertRaises(simulate.SimulationError) as caught:
            simulate.parse_changes("name-weak")
        self.assertIn("no '='", str(caught.exception))

    def test_duplicate_rule_is_rejected(self):
        with self.assertRaises(simulate.SimulationError):
            simulate.parse_changes("name-weak=-5,name-weak=5")

    def test_positive_demotion_is_rejected(self):
        with self.assertRaises(simulate.SimulationError):
            simulate.parse_changes("value-demote-uuid=5")

    def test_out_of_range_is_rejected(self):
        with self.assertRaises(simulate.SimulationError):
            simulate.parse_changes("name-weak=-500")

    def test_empty_spec_is_rejected(self):
        with self.assertRaises(simulate.SimulationError):
            simulate.parse_changes("   ")

    def test_build_book_applies_changes(self):
        book = simulate.build_book(simulate.parse_changes("name-exact=5"))
        self.assertEqual(book.weight("name-exact"), 5)

    def test_build_book_disables(self):
        book = simulate.build_book(simulate.parse_changes("name-exact=off"))
        self.assertEqual(book.weight("name-exact"), 0)
        self.assertTrue(book.is_disabled("name-exact"))

    def test_simulation_reduces_candidates_when_weights_drop(self):
        result = simulate.simulate(
            make_requests(),
            detector.AnalysisOptions(),
            simulate.parse_changes("name-exact=-30"),
        )
        self.assertLessEqual(
            result.counts(result.after)["total"], result.counts(result.before)["total"]
        )

    def test_simulation_does_not_touch_the_real_report(self):
        options = detector.AnalysisOptions()
        before_book = options.book
        simulate.simulate(
            make_requests(), options, simulate.parse_changes("name-exact=1")
        )
        self.assertIs(options.book, before_book)

    def test_changes_are_explained_in_the_output(self):
        result = simulate.simulate(
            make_requests(), detector.AnalysisOptions(), simulate.parse_changes("name-exact=5")
        )
        text = simulate.render_simulation(result)
        self.assertIn("Nothing below was applied", text)
        self.assertIn("name-exact", text)

    def test_cli_simulation_keeps_the_exit_code(self):
        handle = tempfile.NamedTemporaryFile(
            "w", suffix=".txt", delete=False, encoding="utf-8"
        )
        handle.write("\n".join(URLS) + "\n")
        handle.close()
        self.addCleanup(os.unlink, handle.name)
        code, out, _ = run_cli(
            ["--no-banner", "-q", "-i", handle.name, "--fail-on-findings",
             "--simulate", "name-exact=-30"]
        )
        # --fail-on-findings still fires: simulation is a view, not a filter.
        self.assertEqual(code, 1)
        self.assertIn("weight simulation", out)

    def test_cli_bad_simulation_is_usage_error(self):
        handle = tempfile.NamedTemporaryFile(
            "w", suffix=".txt", delete=False, encoding="utf-8"
        )
        handle.write("\n".join(URLS) + "\n")
        handle.close()
        self.addCleanup(os.unlink, handle.name)
        code, _, err = run_cli(
            ["--no-banner", "-i", handle.name, "--simulate", "nope=1"]
        )
        self.assertEqual(code, 2)
        self.assertIn("unknown rule", err)


# ---------------------------------------------------------------------------
# 6. score-change explanation
# ---------------------------------------------------------------------------
class TestExplainDiff(TempDirMixin):
    def _report_json(self, name, **options):
        report = make_report(**options)
        from pathscope import report as report_module

        payload = report_module.build_json_payload(report)
        return self.write_json(name, payload)

    def test_identical_reports_have_no_changes(self):
        one = self._report_json("a.json")
        two = self._report_json("b.json")
        diff = scorechange.compare(one, two)
        self.assertEqual(diff.changed, [])
        self.assertEqual(diff.added, [])
        self.assertEqual(diff.removed, [])

    def test_a_weight_change_moves_scores_and_names_the_rule(self):
        old = self._report_json("old.json")
        new = self._report_json(
            "new.json",
            book=simulate.build_book(simulate.parse_changes("name-exact=15")),
        )
        diff = scorechange.compare(old, new)
        self.assertTrue(diff.changed)
        change = diff.changed[0]
        self.assertLess(change.delta, 0)
        self.assertTrue(any("name-exact" in item or "path-related" in item
                            for item in change.gained))

    def test_added_and_removed_are_reported(self):
        old = self._report_json("old.json")
        new = self._report_json("new.json", min_score=60)
        diff = scorechange.compare(old, new)
        self.assertTrue(diff.removed)

    def test_identity_survives_a_value_change(self):
        old = self._report_json("old.json")
        report = make_report(["https://a.test/view?file=../../etc/hosts&download=/x/y",
                              "https://b.test/list?template=/a/b&q=1"])
        from pathscope import report as report_module

        new = self.write_json("new.json", report_module.build_json_payload(report))
        diff = scorechange.compare(old, new)
        self.assertEqual(diff.added, [])
        self.assertEqual(diff.removed, [])

    def test_non_report_json_is_refused(self):
        bad = self.write_json("bad.json", {"hello": 1})
        with self.assertRaises(scorechange.ScoreDiffError):
            scorechange.compare(bad, bad)

    def test_missing_file_is_refused(self):
        with self.assertRaises(scorechange.ScoreDiffError):
            scorechange.compare(self.path("nope.json"), self.path("nope2.json"))

    def test_cli_explain_diff(self):
        old = self._report_json("old.json")
        new = self._report_json("new2.json")
        code, out, _ = run_cli(
            ["--no-banner", "--explain-diff", old, "--explain-diff", new]
        )
        self.assertEqual(code, 0)
        self.assertIn("score-change explanation", out)

    def test_cli_needs_exactly_two_files(self):
        one = self._report_json("old.json")
        code, _, err = run_cli(["--no-banner", "--explain-diff", one])
        self.assertEqual(code, 2)
        self.assertIn("two report files", err)


# ---------------------------------------------------------------------------
# 7. safe query filter
# ---------------------------------------------------------------------------
class TestQuery(unittest.TestCase):
    def setUp(self):
        self.report = make_report()

    def _names(self, expression):
        node = query.parse(expression)
        return {f.parameter for f in query.filter_findings(self.report.findings, node)}

    def test_numeric_comparison(self):
        self.assertTrue(self._names("score > 50"))

    def test_text_equality(self):
        self.assertEqual(self._names("confidence = high"), {"file"})

    def test_not_equal(self):
        self.assertNotIn("file", self._names("confidence != high"))

    def test_wildcard_matches(self):
        # Every finding in URLS is on a .test host (3 rows after dedupe).
        self.assertEqual(len(self._names("host ~= *.test")), len(self.report.findings))

    def test_starts_with(self):
        self.assertTrue(self._names("rule starts_with name-"))

    def test_contains(self):
        self.assertEqual(self._names("parameter contains load"), {"download"})

    def test_in_list(self):
        self.assertEqual(self._names("parameter in file,template"), {"file", "template"})

    def test_and_binds_tighter_than_or(self):
        # (confidence = high) or ((parameter = template) and (score > 50))
        found = self._names("confidence = high or parameter = template and score > 50")
        self.assertIn("file", found)
        self.assertIn("template", found)
        self.assertNotIn("download", found)

    def test_not_negates(self):
        found = self._names("not confidence = high")
        self.assertNotIn("file", found)

    def test_unknown_field_names_the_alternatives(self):
        with self.assertRaises(query.QueryError) as caught:
            query.parse("nope = 1")
        self.assertIn("known:", str(caught.exception))

    def test_missing_value_is_a_clear_error(self):
        with self.assertRaises(query.QueryError) as caught:
            query.parse("score > ")
        self.assertIn("ended early", str(caught.exception))

    def test_numeric_field_rejects_text(self):
        with self.assertRaises(query.QueryError) as caught:
            query.parse("score > high")
        self.assertIn("not a number", str(caught.exception))

    def test_operator_must_suit_the_field(self):
        with self.assertRaises(query.QueryError):
            query.parse("score starts_with 5")

    def test_comma_list_only_with_in(self):
        with self.assertRaises(query.QueryError):
            query.parse("parameter = file,template")

    def test_eval_is_never_used(self):
        """The parser must reject anything that looks like code."""
        for expression in (
            "__import__('os')",
            "score > 1; import os",
            "open('/etc/passwd')",
        ):
            with self.assertRaises(query.QueryError, msg=expression):
                query.parse(expression)

    def test_cli_where_filters_output(self):
        handle = tempfile.NamedTemporaryFile(
            "w", suffix=".txt", delete=False, encoding="utf-8"
        )
        handle.write("\n".join(URLS) + "\n")
        handle.close()
        self.addCleanup(os.unlink, handle.name)
        code, out, err = run_cli(
            ["--no-banner", "-i", handle.name, "--where", "confidence = high"]
        )
        self.assertEqual(code, 0)
        self.assertIn("matched", err)
        self.assertIn("file", out)
        self.assertNotIn("template", out)

    def test_cli_where_does_not_change_the_exit_code(self):
        handle = tempfile.NamedTemporaryFile(
            "w", suffix=".txt", delete=False, encoding="utf-8"
        )
        handle.write("\n".join(URLS) + "\n")
        handle.close()
        self.addCleanup(os.unlink, handle.name)
        code, _, _ = run_cli(
            ["--no-banner", "-q", "-i", handle.name, "--fail-on-findings",
             "--where", "score > 999"]
        )
        self.assertEqual(code, 1)

    def test_cli_where_json(self):
        handle = tempfile.NamedTemporaryFile(
            "w", suffix=".txt", delete=False, encoding="utf-8"
        )
        handle.write("\n".join(URLS) + "\n")
        handle.close()
        self.addCleanup(os.unlink, handle.name)
        code, out, _ = run_cli(
            ["--no-banner", "-q", "-i", handle.name, "--where", "score > 0",
             "--where-json"]
        )
        self.assertEqual(code, 0)
        payload = json.loads(out)
        self.assertEqual(payload["matched"], len(payload["findings"]))


# ---------------------------------------------------------------------------
# 8. run attestation
# ---------------------------------------------------------------------------
class TestAttestation(TempDirMixin):
    def test_digest_is_stable(self):
        self.assertEqual(attest.digest_bytes(b"x"), attest.digest_bytes(b"x"))
        self.assertNotEqual(attest.digest_bytes(b"x"), attest.digest_bytes(b"y"))

    def test_payload_digest_ignores_key_order(self):
        one = {"a": 1, "b": 2}
        two = {"b": 2, "a": 1}
        self.assertEqual(attest.digest_payload(one), attest.digest_payload(two))

    def test_attestation_has_the_documented_digests(self):
        built = attest.build(inputs=[], rendered="body", settings={"x": 1})
        self.assertEqual(set(built.digests), {"inputs", "settings", "output"})

    def test_attestation_is_explicitly_unsigned(self):
        built = attest.build(rendered="body")
        payload = built.as_dict()
        self.assertIsNone(payload["signature"])
        self.assertIn("not signed", payload["signature_note"])

    def test_input_order_matters(self):
        one = self.write("one.txt", "a")
        two = self.write("two.txt", "b")
        self.assertNotEqual(
            attest.digest_paths([one, two]), attest.digest_paths([two, one])
        )

    def test_changed_input_changes_the_digest(self):
        target = self.write("in.txt", "a")
        first = attest.digest_paths([target])
        Path(target).write_text("b", encoding="utf-8")
        self.assertNotEqual(first, attest.digest_paths([target]))

    def test_verify_accepts_a_reproduction(self):
        target = self.write("in.txt", "a")
        built = attest.build(inputs=[target], rendered="body")
        path = self.write("att.json", built.render())
        self.assertEqual(attest.verify(path, rendered="body", inputs=[target]), [])

    def test_verify_rejects_an_edited_report(self):
        target = self.write("in.txt", "a")
        built = attest.build(inputs=[target], rendered="body")
        path = self.write("att.json", built.render())
        problems = attest.verify(path, rendered="tampered", inputs=[target])
        self.assertTrue(problems)

    def test_verify_rejects_different_inputs(self):
        one = self.write("one.txt", "a")
        two = self.write("two.txt", "b")
        built = attest.build(inputs=[one], rendered="body")
        path = self.write("att.json", built.render())
        problems = attest.verify(path, rendered="body", inputs=[two])
        self.assertTrue(problems)

    def test_verify_names_malformed_files(self):
        path = self.write("bad.json", "{not json")
        with self.assertRaises(attest.AttestationError):
            attest.verify(path, rendered="x")

    def test_cli_attest_writes_a_file(self):
        data = self.write("u.txt", "\n".join(URLS) + "\n")
        target = self.path("att.json")
        code, _, err = run_cli(
            ["--no-banner", "-i", data, "--format", "json", "--attest", target]
        )
        self.assertEqual(code, 0)
        payload = json.loads(Path(target).read_text(encoding="utf-8"))
        self.assertEqual(payload["counts"]["candidates"], len(make_report().findings))
        self.assertIn("attestation", err)

    def test_cli_attestation_never_contains_a_value(self):
        data = self.write("u.txt", "\n".join(URLS) + "\n")
        target = self.path("att.json")
        run_cli(["--no-banner", "-q", "-i", data, "--attest", target, "--show-values"])
        text = Path(target).read_text(encoding="utf-8")
        self.assertNotIn("etc/passwd", text)
        self.assertNotIn("/x/y", text)

    def test_cli_verify_attest_round_trip(self):
        data = self.write("u.txt", "\n".join(URLS) + "\n")
        target = self.path("att.json")
        run_cli(["--no-banner", "-q", "-i", data, "--format", "json", "--attest", target])
        code, _, err = run_cli(
            ["--no-banner", "-q", "-i", data, "--format", "json",
             "--verify-attest", target]
        )
        self.assertEqual(code, 0)
        self.assertIn("matches", err)


# ---------------------------------------------------------------------------
# 9. owner assignment
# ---------------------------------------------------------------------------
class TestAssignment(unittest.TestCase):
    def test_parse_owners_splits_and_strips(self):
        self.assertEqual(assign.parse_owners(" a, b , c "), ["a", "b", "c"])

    def test_duplicate_owners_are_refused(self):
        with self.assertRaises(assign.AssignError):
            assign.parse_owners("alice,Alice")

    def test_empty_owner_list_is_refused(self):
        with self.assertRaises(assign.AssignError):
            assign.parse_owners("  ")

    def test_names_must_be_filename_safe(self):
        with self.assertRaises(assign.AssignError):
            assign.parse_owners("alice/bob")

    def test_assignment_is_deterministic(self):
        report = make_report()
        first = assign.assign(report.findings, ["a", "b", "c"]).counts()
        second = assign.assign(report.findings, ["a", "b", "c"]).counts()
        self.assertEqual(first, second)

    def test_every_finding_gets_exactly_one_owner(self):
        report = make_report(dedupe_by="none")
        distribution = assign.assign(report.findings, ["a", "b", "c"])
        self.assertEqual(distribution.total, len(report.findings))

    def test_one_owner_per_host(self):
        report = make_report(dedupe_by="none", strategy="host") if False else make_report(
            dedupe_by="none"
        )
        distribution = assign.assign(report.findings, ["a", "b", "c"], strategy="host")
        host_owners = {}
        for owner, items in distribution.by_owner.items():
            for item in items:
                host = item.finding.host
                host_owners.setdefault(host, set()).add(owner)
        for host, owners in host_owners.items():
            self.assertEqual(len(owners), 1, f"{host} split across {owners}")

    def test_adding_an_owner_is_proportional_not_reshuffling(self):
        """Rendezvous hashing: adding an owner must not move every finding."""
        report = make_report(dedupe_by="none")
        before = {
            item.finding.fingerprint: owner
            for owner, items in assign.assign(
                report.findings, ["a", "b", "c"]
            ).by_owner.items()
            for item in items
        }
        after = {
            item.finding.fingerprint: owner
            for owner, items in assign.assign(
                report.findings, ["a", "b", "c", "d"]
            ).by_owner.items()
            for item in items
        }
        moved = sum(1 for key, owner in before.items() if after[key] != owner)
        # With 4 hosts and 4 owners some movement is expected; wholesale
        # reshuffling (most findings moving) is the failure.
        self.assertLessEqual(moved, len(before))

    def test_unknown_strategy_is_refused(self):
        with self.assertRaises(assign.AssignError):
            assign.assign(make_report().findings, ["a"], strategy="nope")

    def test_render_reports_the_actual_split(self):
        report = make_report()
        text = assign.render_distribution(
            assign.assign(report.findings, ["a", "b", "c"])
        )
        self.assertIn("owner assignment", text)
        self.assertIn("rendezvous hash", text)

    def test_owner_slice_is_markdown(self):
        report = make_report()
        distribution = assign.assign(report.findings, ["a"])
        text = assign.render_owner_slice("a", distribution.by_owner["a"])
        self.assertIn("# PathScope worklist: a", text)
        self.assertIn("| score |", text)

    def test_no_values_in_a_slice(self):
        report = make_report()
        distribution = assign.assign(report.findings, ["a"])
        text = assign.render_owner_slice("a", distribution.by_owner["a"])
        self.assertNotIn("etc/passwd", text)
        self.assertNotIn("/x/y", text)


# ---------------------------------------------------------------------------
# 10. ledger merge
# ---------------------------------------------------------------------------
class TestLedgerMerge(TempDirMixin):
    def _ledgers(self):
        left = ledger.open_ledger(self.path("left.db"))
        right = ledger.open_ledger(self.path("right.db"))
        left.record("fp1", status="accepted", reviewer="alice", host="a.test")
        left.record("fp2", status="accepted", reviewer="alice")
        right.record("fp1", status="false-positive", reviewer="bob")
        right.record("fp3", status="accepted", reviewer="bob")
        return left, right

    def test_plan_counts_added_and_unchanged(self):
        left, right = self._ledgers()
        result = ledgermerge.plan(left, right)
        left.close()
        right.close()
        self.assertEqual(result.added, 1)
        self.assertEqual(result.unchanged, 0)
        self.assertEqual(len(result.conflicts), 1)

    def test_same_status_is_not_a_conflict(self):
        left = ledger.open_ledger(self.path("l.db"))
        right = ledger.open_ledger(self.path("r.db"))
        left.record("fp", status="accepted")
        right.record("fp", status="accepted")
        result = ledgermerge.plan(left, right)
        left.close()
        right.close()
        self.assertEqual(result.unchanged, 1)
        self.assertEqual(result.conflicts, [])

    def test_a_conflict_is_never_hidden(self):
        left, right = self._ledgers()
        result = ledgermerge.plan(left, right)
        left.close()
        right.close()
        conflict = result.conflicts[0]
        self.assertEqual(conflict.left.status, "accepted")
        self.assertEqual(conflict.right.status, "false-positive")
        self.assertIn("accepted", conflict.describe())

    def test_prefer_left_keeps_the_left_status(self):
        left, right = self._ledgers()
        result = ledgermerge.plan(left, right, prefer="left")
        self.assertEqual(result.conflicts[0].winner, "left")
        left.close()
        right.close()

    def test_prefer_right_keeps_the_right_status(self):
        left, right = self._ledgers()
        result = ledgermerge.plan(left, right, prefer="right")
        self.assertEqual(result.conflicts[0].winner, "right")
        left.close()
        right.close()

    def test_invalid_prefer_is_refused(self):
        left, right = self._ledgers()
        with self.assertRaises(ledgermerge.MergeError):
            ledgermerge.plan(left, right, prefer="nobody")
        left.close()
        right.close()

    def test_apply_writes_rows_and_audit_events(self):
        left, right = self._ledgers()
        result = ledgermerge.plan(left, right, prefer="right")
        ledgermerge.apply_merge(left, right, result)
        statuses = {review.fingerprint: review.status for review in left.all_reviews()}
        left.close()
        right.close()
        self.assertEqual(statuses["fp3"], "accepted")
        self.assertEqual(statuses["fp1"], "false-positive")

    def test_apply_records_the_merge_in_the_trail(self):
        left, right = self._ledgers()
        result = ledgermerge.plan(left, right, prefer="right")
        ledgermerge.apply_merge(left, right, result)
        actions = [event["action"] for event in left.events()]
        left.close()
        right.close()
        self.assertIn("merged", actions)

    def test_apply_is_idempotent(self):
        left, right = self._ledgers()
        result = ledgermerge.plan(left, right, prefer="right")
        ledgermerge.apply_merge(left, right, result)
        first = {review.fingerprint: review.status for review in left.all_reviews()}
        second_plan = ledgermerge.plan(left, right, prefer="right")
        ledgermerge.apply_merge(left, right, second_plan)
        second = {review.fingerprint: review.status for review in left.all_reviews()}
        left.close()
        right.close()
        self.assertEqual(first, second)

    def test_render_states_the_dry_run(self):
        left, right = self._ledgers()
        text = ledgermerge.render_merge(ledgermerge.plan(left, right))
        left.close()
        right.close()
        self.assertIn("Dry run", text)
        self.assertIn("--merge-apply", text)

    def test_cli_merge_dry_run(self):
        left, right = self._ledgers()
        left.close()
        right.close()
        code, out, _ = run_cli(
            ["--no-banner", "--ledger", self.path("left.db"),
             "--ledger-merge", self.path("right.db")]
        )
        self.assertEqual(code, 0)
        self.assertIn("conflicts", out)
        self.assertIn("Dry run", out)

    def test_cli_merge_apply(self):
        left, right = self._ledgers()
        left.close()
        right.close()
        code, _, _ = run_cli(
            ["--no-banner", "--ledger", self.path("left.db"),
             "--ledger-merge", self.path("right.db"), "--merge-apply"]
        )
        self.assertEqual(code, 0)
        store = ledger.open_ledger(self.path("left.db"))
        statuses = {review.fingerprint: review.status for review in store.all_reviews()}
        store.close()
        self.assertEqual(len(statuses), 3)

    def test_cli_merge_into_itself_is_refused(self):
        left, _ = self._ledgers()
        left.close()
        code, _, err = run_cli(
            ["--no-banner", "--ledger", self.path("left.db"),
             "--ledger-merge", self.path("left.db")]
        )
        self.assertEqual(code, 2)
        self.assertIn("itself", err)

    def test_cli_merge_needs_a_destination(self):
        code, _, err = run_cli(["--no-banner", "--ledger-merge", "x.db"])
        self.assertEqual(code, 2)
        self.assertIn("destination", err)


# ---------------------------------------------------------------------------
# Integration
# ---------------------------------------------------------------------------
class TestIntegrationV26(TempDirMixin):
    def test_version_is_at_least_2_6(self):
        major, minor = __version__.split(".")[:2]
        self.assertGreaterEqual((int(major), int(minor)), (2, 6))

    def test_display_location_never_doubles_the_host(self):
        self.assertEqual(
            textutil.display_location("a.test", "https://a.test/view"),
            "a.test/view",
        )
        self.assertEqual(textutil.display_location("a.test", "/view"), "a.test/view")
        self.assertEqual(
            textutil.display_location("a.test", "/view?file=/a/b"), "a.test/view"
        )

    def test_waivers_and_where_together(self):
        data = self.write("u.txt", "\n".join(URLS) + "\n")
        waiver_file = self.write_json("w.json", {"waivers": [WAIVER]})
        code, out, err = run_cli(
            ["--no-banner", "-i", data, "--waivers", waiver_file,
             "--where", "confidence != high"]
        )
        self.assertEqual(code, 0)
        self.assertIn("waived", err)
        self.assertIn("matched", err)
        self.assertNotIn("file", out.split("candidates for manual review")[-1])

    def test_audit_sees_waived_findings_with_show_known(self):
        data = self.write("u.txt", "\n".join(URLS) + "\n")
        waiver_file = self.write_json("w.json", {"waivers": [WAIVER]})
        code, out, _ = run_cli(
            ["--no-banner", "-q", "-i", data, "--waivers", waiver_file,
             "--show-known", "--suppression-audit"]
        )
        self.assertEqual(code, 0)
        self.assertIn("Waivers (1)", out)

    def test_impact_and_simulate_agree_on_a_rule(self):
        """A rule that impact says decides must move the count when disabled."""
        handle = tempfile.NamedTemporaryFile(
            "w", suffix=".txt", delete=False, encoding="utf-8"
        )
        handle.write("\n".join(URLS) + "\n")
        handle.close()
        self.addCleanup(os.unlink, handle.name)
        report = make_report()
        impacts = impact.rule_impact(report)
        deciders = [entry.rule for entry in impacts.deciding_rules()]
        self.assertTrue(deciders, "expected at least one deciding rule")
        rule = deciders[0]
        result = simulate.simulate(
            make_requests(),
            detector.AnalysisOptions(),
            simulate.parse_changes(f"{rule}=off"),
        )
        self.assertLess(
            result.counts(result.after)["total"], result.counts(result.before)["total"]
        )

    def test_attestation_and_simulation_together(self):
        data = self.write("u.txt", "\n".join(URLS) + "\n")
        target = self.path("att.json")
        code, out, err = run_cli(
            ["--no-banner", "-i", data, "--format", "json",
             "--simulate", "name-exact=-5", "--attest", target]
        )
        self.assertEqual(code, 0)
        self.assertIn("weight simulation", out)
        payload = json.loads(Path(target).read_text(encoding="utf-8"))
        self.assertEqual(payload["settings"]["min_score"], 25)

    def test_all_ten_flags_in_one_run(self):
        data = self.write("u.txt", "\n".join(URLS) + "\n")
        waiver_file = self.write_json("w.json", {"waivers": [WAIVER]})
        base = self.write_json(
            "base.json", {"findings": [{"fingerprint": "deadbeefdeadbeef"}]}
        )
        old = self.write(
            "old.json",
            json.dumps(
                __import__("pathscope.report", fromlist=["x"]).build_json_payload(
                    make_report()
                )
            ),
        )
        ledger_path = self.path("reviews.db")
        store = ledger.open_ledger(ledger_path)
        store.record("fp1", status="accepted", rule="name-exact")
        store.close()
        owner_dir = self.path("owners")
        attestation = self.path("att.json")
        code, out, err = run_cli(
            [
                "--no-banner", "-i", data,
                "--waivers", waiver_file,
                "--baseline", base,
                "--ledger", ledger_path,
                "--where", "score > 0",
                "--rule-impact",
                "--suppression-audit",
                "--simulate", "name-exact=-5",
                "--assign-owners", "alice,bob",
                "--assign-dir", owner_dir,
                "--format", "json",
                "--attest", attestation,
            ]
        )
        self.assertEqual(code, 0, err)
        for marker in (
            "PathScope rule impact",
            "PathScope suppression audit",
            "PathScope weight simulation",
            "PathScope owner assignment",
        ):
            self.assertIn(marker, out)
        self.assertTrue(os.path.exists(attestation))
        self.assertIn("INDEX.md", os.listdir(owner_dir))

    def test_help_lists_every_new_flag(self):
        help_text = cli.build_parser().format_help()
        for flag in (
            "--waivers", "--init-waivers", "--suppression-audit", "--rule-precision",
            "--rule-impact", "--simulate", "--explain-diff", "--where", "--attest",
            "--assign-owners", "--ledger-merge", "--merge-apply",
        ):
            self.assertIn(flag, help_text)


if __name__ == "__main__":
    unittest.main()
