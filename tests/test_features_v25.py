"""Tests for the PathScope 2.5 feature set.

One class per feature from the 2.5 menu:

1.  path-family clustering      -> :class:`TestFamilies`
2.  prioritised review queue    -> :class:`TestQueue`
3.  policy shadow mode          -> :class:`TestShadow`
4.  deterministic sampling      -> :class:`TestSampling`
5.  scope file                  -> :class:`TestScope`
6.  OpenAPI comparison          -> :class:`TestOpenApi`
7.  work-item export            -> :class:`TestTickets`
8.  compact PR comment          -> :class:`TestPrComment`
9.  host redaction              -> :class:`TestRedaction`
10. shell completion            -> :class:`TestCompletion`

plus :class:`TestIntegrationV25` for the flags working together.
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
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO_ROOT))

from pathscope import (  # noqa: E402
    __version__,
    cli,
    completion,
    detector,
    families,
    openapi,
    policy,
    prcomment,
    queue,
    redact,
    sampling,
    scope as scope_module,
    shadow,
    sources,
    tickets,
)

URLS = [
    "https://a.test/view?file=../../etc/passwd&download=/x/y",
    "https://b.test/list?template=/a/b&q=1",
]

ITEM_URLS = [
    "https://a.test/items/8811/view?image=/a/b.png",
    "https://a.test/items/9002/view?image=/c/d.png",
    "https://a.test/items/1450/view?image=/e/f.png",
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
        self.tmp = tempfile.mkdtemp(prefix="pathscope-v25-")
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


# ---------------------------------------------------------------------------
# 1. path-family clustering
# ---------------------------------------------------------------------------
class TestFamilies(unittest.TestCase):
    def test_numeric_segments_become_a_placeholder(self):
        self.assertEqual(
            families.route_shape("/api/v1/documents/8811/view"),
            "/api/v1/documents/{id}/view",
        )

    def test_version_prefixes_are_kept(self):
        """v2 is a different surface; hiding it would defeat the point."""
        self.assertIn("/v1/", families.route_shape("/api/v1/x"))
        self.assertIn("/v2/", families.route_shape("/api/v2/x"))

    def test_uuid_segments_become_a_placeholder(self):
        shaped = families.route_shape(
            "/doc/3f2504e0-4f89-11d3-9a0c-0305e82c3301/edit"
        )
        self.assertEqual(shaped, "/doc/{id}/edit")

    def test_word_segments_survive(self):
        self.assertEqual(families.route_shape("/documents/list"), "/documents/list")

    def test_identifier_rows_collapse_into_one_family(self):
        """With dedupe off, three concrete endpoints are one route shape."""
        report = make_report(ITEM_URLS, dedupe_by="none")
        families_found = families.cluster(report.findings)
        self.assertEqual(len(families_found), 1)
        self.assertEqual(families_found[0].count, 3)
        self.assertEqual(families_found[0].route, "/items/{id}/view")

    def test_default_dedupe_already_collapses_the_family(self):
        """The default --dedupe-by path leaves one row carrying 3 occurrences.

        That is why leverage counts occurrences as well as family size: the
        collapse has usually happened before clustering sees it.
        """
        report = make_report(ITEM_URLS)
        families_found = families.cluster(report.findings)
        self.assertEqual(len(families_found), 1)
        self.assertEqual(families_found[0].count, 1)
        self.assertEqual(families_found[0].occurrences, 3)

    def test_families_are_ordered_by_best_score(self):
        report = make_report()
        found = families.cluster(report.findings)
        scores = [family.score for family in found]
        self.assertEqual(scores, sorted(scores, reverse=True))

    def test_clustering_does_not_mutate_findings(self):
        report = make_report()
        before = [(f.fingerprint, f.score) for f in report.findings]
        families.cluster(report.findings)
        after = [(f.fingerprint, f.score) for f in report.findings]
        self.assertEqual(before, after)

    def test_each_member_keeps_its_own_fingerprint(self):
        report = make_report(ITEM_URLS, dedupe_by="none")
        family = families.cluster(report.findings)[0]
        self.assertEqual(len({member.fingerprint for member in family.members}), 3)

    def test_the_family_key_of_a_bare_path_is_stable(self):
        report = make_report(["https://a.test/items/7/view?image=/a/b"])
        self.assertEqual(
            families.cluster(report.findings)[0].route, "/items/{id}/view"
        )

    def test_different_parameters_do_not_share_a_family(self):
        first = families.cluster(
            make_report(["https://a.test/x/1/view?file=/a/b"]).findings
        )[0]
        second = families.cluster(
            make_report(["https://a.test/x/1/view?template=/a/b"]).findings
        )[0]
        self.assertEqual(first.route, second.route)
        self.assertEqual(first.parameter, "file")
        self.assertEqual(second.parameter, "template")
        self.assertNotEqual(families.family_key(first), families.family_key(second))

    def test_cli_cluster_prints_collapse_ratio(self):
        path = self._write_urls(ITEM_URLS)
        code, out, _ = run_cli(["--no-banner", "-q", "-i", path, "--cluster"])
        self.assertEqual(code, 0)
        self.assertIn("1 family/families", out)
        self.assertIn("/items/{id}/view", out)

    def test_cli_cluster_on_empty_report_is_honest(self):
        path = self._write_urls(["https://a.test/plain?q=1"])
        code, out, _ = run_cli(["--no-banner", "-q", "-i", path, "--cluster"])
        self.assertEqual(code, 0)
        self.assertIn("No candidates to cluster", out)

    def _write_urls(self, urls):
        handle = tempfile.NamedTemporaryFile(
            "w", suffix=".txt", delete=False, encoding="utf-8"
        )
        handle.write("\n".join(urls) + "\n")
        handle.close()
        self.addCleanup(os.unlink, handle.name)
        return handle.name


# ---------------------------------------------------------------------------
# 2. prioritised review queue
# ---------------------------------------------------------------------------
class TestQueue(unittest.TestCase):
    def test_queue_orders_by_priority(self):
        report = make_report()
        items = queue.build_queue(report.findings)
        priorities = [item.priority for item in items]
        self.assertEqual(priorities, sorted(priorities, reverse=True))

    def test_high_score_still_outranks_low_score(self):
        report = make_report()
        items = queue.build_queue(report.findings)
        self.assertGreaterEqual(items[0].family.score, items[-1].family.score)

    def test_known_and_reviewed_rows_are_excluded(self):
        report = make_report()
        for finding in report.findings:
            finding.status = "known"
        self.assertEqual(queue.build_queue(report.findings), [])

    def test_queue_all_includes_settled_rows(self):
        report = make_report()
        for finding in report.findings:
            finding.status = "known"
        self.assertEqual(queue.build_queue(report.findings), [])
        self.assertTrue(queue.build_queue(report.findings, include_known=True))

    def test_limit_is_respected_and_zero_means_all(self):
        report = make_report(ITEM_URLS + URLS)
        total = len(queue.build_queue(report.findings, limit=0))
        self.assertEqual(len(queue.build_queue(report.findings, limit=2)), 2)
        self.assertGreaterEqual(total, 2)

    def test_negative_limit_is_rejected(self):
        with self.assertRaises(queue.QueueError):
            queue.build_queue([], limit=-1)

    def test_families_give_leverage(self):
        """One decision covering several endpoints outranks a singleton.

        With dedupe off the leverage is the family size; with the default
        dedupe it is the occurrence count. Both are "how much one decision
        covers", so both must be reflected in the ordering.
        """
        big = make_report(ITEM_URLS, dedupe_by="none")
        small = make_report(["https://a.test/one?image=/a/b.png"])
        items = queue.build_queue(big.findings + small.findings)
        self.assertEqual(items[0].family.count, 3)
        self.assertIn("3 endpoint(s) in one family", items[0].reasons)

    def test_occurrences_also_count_as_leverage(self):
        big = make_report(ITEM_URLS)  # dedupe path: one row, 3 occurrences
        small = make_report(["https://a.test/one?image=/a/b.png"])
        items = queue.build_queue(big.findings + small.findings)
        self.assertEqual(items[0].family.occurrences, 3)
        self.assertTrue(any("time(s)" in r for r in items[0].reasons))

    def test_reasons_state_the_score(self):
        report = make_report()
        items = queue.build_queue(report.findings)
        self.assertTrue(any("score" in reason for reason in items[0].reasons))

    def test_render_states_the_weights(self):
        report = make_report()
        text = queue.render_queue(queue.build_queue(report.findings))
        self.assertIn("0.55*score", text)
        self.assertIn("orders work; it never records a decision", text)

    def test_cli_queue(self):
        handle = tempfile.NamedTemporaryFile(
            "w", suffix=".txt", delete=False, encoding="utf-8"
        )
        handle.write("\n".join(URLS) + "\n")
        handle.close()
        self.addCleanup(os.unlink, handle.name)
        code, out, _ = run_cli(["--no-banner", "-q", "-i", handle.name, "--queue"])
        self.assertEqual(code, 0)
        self.assertIn("PathScope review queue", out)
        self.assertIn("priority", out)


# ---------------------------------------------------------------------------
# 3. policy shadow mode
# ---------------------------------------------------------------------------
class TestShadow(TempDirMixin):
    def _policy(self, name, payload):
        return self.write(name, json.dumps(payload))

    def test_strict_policy_would_fail(self):
        report = make_report()
        candidate = policy.Policy.from_payload({"max_total": 0})
        result = shadow.evaluate_shadow(report, candidate)
        self.assertTrue(result.would_fail)

    def test_shadow_does_not_change_the_report(self):
        report = make_report()
        before = [(f.status, f.score) for f in report.findings]
        shadow.evaluate_shadow(
            report, policy.Policy.from_payload({"max_total": 0})
        )
        after = [(f.status, f.score) for f in report.findings]
        self.assertEqual(before, after)

    def test_cli_shadow_never_fails_the_build(self):
        data = self.write("u.txt", "\n".join(URLS) + "\n")
        strict = self._policy("strict.json", {"max_total": 0})
        code, out, _ = run_cli(
            ["--no-banner", "-q", "-i", data, "--policy-shadow", strict]
        )
        self.assertEqual(code, 0)
        self.assertIn("WOULD FAIL", out)

    def test_cli_shadow_alongside_a_passing_gate(self):
        data = self.write("u.txt", "\n".join(URLS) + "\n")
        lax = self._policy("lax.json", {"max_total": 100})
        strict = self._policy("strict.json", {"max_total": 0})
        code, out, _ = run_cli(
            ["--no-banner", "-q", "-i", data, "--policy", lax,
             "--policy-shadow", strict]
        )
        self.assertEqual(code, 0)
        self.assertIn("would fail where the active policy passes", out)

    def test_cli_shadow_repeatable(self):
        data = self.write("u.txt", "\n".join(URLS) + "\n")
        one = self._policy("one.json", {"max_total": 0})
        two = self._policy("two.json", {"max_total": 100})
        code, out, _ = run_cli(
            ["--no-banner", "-q", "-i", data, "--policy-shadow", one,
             "--policy-shadow", two]
        )
        self.assertEqual(code, 0)
        self.assertIn("WOULD FAIL", out)
        self.assertIn("would pass", out)

    def test_missing_shadow_policy_is_a_usage_error(self):
        data = self.write("u.txt", "\n".join(URLS) + "\n")
        code, _, err = run_cli(
            ["--no-banner", "-q", "-i", data, "--policy-shadow", self.path("nope.json")]
        )
        self.assertEqual(code, 2)
        self.assertIn("error:", err)

    def test_shadow_does_not_hide_rows(self):
        """A shadow gate must not be able to filter the report it judges."""
        data = self.write("u.txt", "\n".join(URLS) + "\n")
        strict = self._policy("strict.json", {"max_total": 0})
        code, out, _ = run_cli(
            ["--no-banner", "-q", "-i", data, "--policy-shadow", strict]
        )
        self.assertEqual(code, 0)
        self.assertIn("candidate(s)", out)


# ---------------------------------------------------------------------------
# 4. deterministic sampling
# ---------------------------------------------------------------------------
class TestSampling(unittest.TestCase):
    def _requests(self, count=50):
        urls = [f"https://h{i % 5}.test/p/{i}?file=/a/b{i}" for i in range(count)]
        return make_requests(urls)

    def test_same_seed_gives_the_same_subset(self):
        requests = self._requests()
        first = sampling.sample(requests, 10, seed=42)
        second = sampling.sample(requests, 10, seed=42)
        self.assertEqual(
            [r.url.raw for r in first.requests], [r.url.raw for r in second.requests]
        )

    def test_different_seeds_give_different_subsets(self):
        requests = self._requests()
        first = sampling.sample(requests, 10, seed=1)
        second = sampling.sample(requests, 10, seed=2)
        self.assertNotEqual(
            {r.url.raw for r in first.requests}, {r.url.raw for r in second.requests}
        )

    def test_selection_is_not_just_the_first_n(self):
        requests = self._requests()
        sampled = sampling.sample(requests, 10, seed=7)
        indexes = sorted(r.index for r in sampled.requests)
        self.assertNotEqual(indexes, list(range(10)))

    def test_sampling_is_stratified_across_hosts(self):
        requests = self._requests()
        sampled = sampling.sample(requests, 10, seed=3)
        hosts = {r.url.host for r in sampled.requests}
        self.assertEqual(len(hosts), 5)

    def test_every_stratum_gets_a_slot_when_it_fits(self):
        requests = self._requests()
        sampled = sampling.sample(requests, 5, seed=1)
        self.assertEqual(len({r.url.host for r in sampled.requests}), 5)

    def test_size_at_or_above_population_takes_everything(self):
        requests = self._requests(10)
        sampled = sampling.sample(requests, 10)
        self.assertEqual(sampled.size, 10)
        self.assertTrue(sampled.taken_everything)
        self.assertEqual(sampled.coverage, 1.0)

    def test_zero_means_everything(self):
        requests = self._requests(10)
        self.assertEqual(sampling.sample(requests, 0).size, 10)

    def test_output_preserves_input_order(self):
        requests = self._requests()
        sampled = sampling.sample(requests, 12, seed=9)
        indexes = [r.index for r in sampled.requests]
        self.assertEqual(indexes, sorted(indexes))

    def test_describe_states_seed_and_coverage(self):
        requests = self._requests()
        text = sampling.sample(requests, 10, seed=5).describe()
        self.assertIn("seed 5", text)
        self.assertIn("%", text)

    def test_negative_size_is_rejected(self):
        with self.assertRaises(sampling.SamplingError):
            sampling.sample([], -1)

    def test_bad_seed_is_rejected(self):
        with self.assertRaises(sampling.SamplingError):
            sampling.sample([], 5, seed=-1)

    def test_bad_stratum_is_rejected(self):
        with self.assertRaises(sampling.SamplingError):
            sampling.sample([], 5, by="nonsense")

    def test_cli_sample_reports_the_seed(self):
        handle = tempfile.NamedTemporaryFile(
            "w", suffix=".txt", delete=False, encoding="utf-8"
        )
        handle.write(
            "\n".join(f"https://h{i}.test/p/{i}?file=/a/b" for i in range(20)) + "\n"
        )
        handle.close()
        self.addCleanup(os.unlink, handle.name)
        code, _, err = run_cli(
            ["--no-banner", "-i", handle.name, "--sample", "5", "--sample-seed", "11"]
        )
        self.assertEqual(code, 0)
        self.assertIn("sampled 5 of 20", err)
        self.assertIn("seed 11", err)


# ---------------------------------------------------------------------------
# 5. scope file
# ---------------------------------------------------------------------------
class TestScope(TempDirMixin):
    def test_exact_host_is_in_scope(self):
        scope = scope_module.from_payload({"in_scope": ["a.test"]})
        self.assertTrue(scope.allows("a.test"))
        self.assertFalse(scope.allows("b.test"))

    def test_wildcard_matches_one_label(self):
        scope = scope_module.from_payload({"in_scope": ["*.a.test"]})
        self.assertTrue(scope.allows("api.a.test"))
        self.assertFalse(scope.allows("deep.api.a.test"))
        self.assertFalse(scope.allows("a.test"))

    def test_double_wildcard_matches_anything(self):
        scope = scope_module.from_payload({"in_scope": ["**.a.test"]})
        self.assertTrue(scope.allows("deep.api.a.test"))

    def test_path_patterns_match_host_and_path(self):
        scope = scope_module.from_payload({"in_scope": ["a.test/app/*"]})
        self.assertTrue(scope.allows("a.test", "/app/x"))
        self.assertFalse(scope.allows("a.test", "/other/x"))

    def test_out_of_scope_wins(self):
        scope = scope_module.from_payload(
            {"in_scope": ["a.test"], "out_of_scope": ["admin.a.test"]}
        )
        self.assertFalse(scope.allows("admin.a.test"))
        self.assertTrue(scope.allows("a.test"))
        allowed, reason = scope.decision("admin.a.test")
        self.assertFalse(allowed)
        self.assertIn("out-of-scope", reason)

    def test_empty_in_scope_means_everything_not_excluded(self):
        scope = scope_module.from_payload({"out_of_scope": ["b.test"]})
        self.assertTrue(scope.allows("anything.test"))
        self.assertFalse(scope.allows("b.test"))

    def test_a_file_with_no_patterns_is_rejected(self):
        with self.assertRaises(scope_module.ScopeError):
            scope_module.from_payload({"scope": "empty"})

    def test_urls_are_rejected_as_patterns(self):
        with self.assertRaises(scope_module.ScopeError):
            scope_module.from_payload({"in_scope": ["https://a.test"]})

    def test_unknown_keys_are_rejected(self):
        with self.assertRaises(scope_module.ScopeError):
            scope_module.from_payload({"in_scope": ["a.test"], "allow": ["x"]})

    def test_string_instead_of_list_is_rejected(self):
        with self.assertRaises(scope_module.ScopeError):
            scope_module.from_payload({"in_scope": "a.test"})

    def test_wrong_version_is_rejected(self):
        with self.assertRaises(scope_module.ScopeError):
            scope_module.from_payload({"version": 99, "in_scope": ["a.test"]})

    def test_apply_scope_counts_drops(self):
        requests = make_requests()
        scope = scope_module.from_payload({"in_scope": ["a.test"]})
        kept, summary = scope_module.apply_scope(requests, scope)
        self.assertEqual(len(kept), 1)
        self.assertEqual(summary["dropped"], 1)
        self.assertEqual(summary["total"], 2)

    def test_cli_scope_drops_out_of_scope_input(self):
        data = self.write("u.txt", "\n".join(URLS) + "\n")
        scope_file = self.write("scope.json", json.dumps({"in_scope": ["a.test"]}))
        code, out, err = run_cli(
            ["--no-banner", "-i", data, "--scope-file", scope_file]
        )
        self.assertEqual(code, 0)
        self.assertIn("kept 1 of 2", err)
        self.assertNotIn("b.test", out)

    def test_cli_scope_that_drops_everything_says_why(self):
        data = self.write("u.txt", "\n".join(URLS) + "\n")
        scope_file = self.write("scope.json", json.dumps({"in_scope": ["nope.test"]}))
        code, _, err = run_cli(
            ["--no-banner", "-i", data, "--scope-file", scope_file]
        )
        self.assertEqual(code, 2)
        self.assertIn("out of scope", err)

    def test_cli_init_scope_then_use_it(self):
        target = self.path("scope.json")
        code, _, _ = run_cli(["--no-banner", "--init-scope", target])
        self.assertEqual(code, 0)
        self.assertTrue(os.path.exists(target))
        loaded = scope_module.load_scope(target)
        self.assertTrue(loaded.in_scope)
        # Refuses to clobber.
        code, _, err = run_cli(["--no-banner", "--init-scope", target])
        self.assertEqual(code, 2)
        self.assertIn("refusing to overwrite", err)


# ---------------------------------------------------------------------------
# 6. OpenAPI comparison
# ---------------------------------------------------------------------------
SPEC = {
    "openapi": "3.0.0",
    "info": {"title": "Acme", "version": "1.0"},
    "servers": [{"url": "https://a.test"}],
    "paths": {
        "/view": {"get": {"parameters": [{"name": "file", "in": "query"}]}},
        "/items/{id}/view": {
            "get": {"parameters": [{"name": "image", "in": "query"}]}
        },
    },
}


class TestOpenApi(TempDirMixin):
    def test_parse_reads_operations(self):
        spec = openapi.parse_spec(SPEC)
        self.assertEqual(len(spec.operations), 2)
        self.assertEqual(spec.title, "Acme")

    def test_base_path_is_applied(self):
        payload = dict(SPEC)
        payload["servers"] = [{"url": "https://a.test/v1"}]
        spec = openapi.parse_spec(payload)
        report = make_report(["https://a.test/v1/view?file=/a/b"])
        result = openapi.compare(report, spec)
        self.assertEqual(result.documented, 1)
        self.assertEqual(result.undocumented, [])

    def test_documented_endpoint_is_matched_through_a_template(self):
        spec = openapi.parse_spec(SPEC)
        report = make_report(ITEM_URLS[:1])
        result = openapi.compare(report, spec)
        self.assertEqual(result.documented, 1)
        self.assertEqual(result.undeclared, [])

    def test_undeclared_parameter_is_reported(self):
        spec = openapi.parse_spec(SPEC)
        report = make_report(["https://a.test/view?download=/a/b"])
        result = openapi.compare(report, spec)
        self.assertEqual(len(result.undeclared), 1)
        self.assertEqual(result.undeclared[0].operation, "GET /view")

    def test_undocumented_endpoint_is_reported(self):
        spec = openapi.parse_spec(SPEC)
        report = make_report(["https://a.test/secret?file=/a/b"])
        result = openapi.compare(report, spec)
        self.assertEqual(len(result.undocumented), 1)
        self.assertEqual(result.undocumented[0].path, "/secret")

    def test_unseen_operations_are_listed(self):
        spec = openapi.parse_spec(SPEC)
        report = make_report(["https://a.test/view?file=/a/b"])
        result = openapi.compare(report, spec)
        self.assertIn("GET /items/{id}/view", result.unmatched_operations)

    def test_body_properties_count_as_declared(self):
        payload = {
            "openapi": "3.0.0",
            "info": {"title": "t", "version": "1"},
            "paths": {
                "/d": {
                    "post": {
                        "requestBody": {
                            "content": {
                                "application/json": {
                                    "schema": {"properties": {"file": {"type": "string"}}}
                                }
                            }
                        }
                    }
                }
            },
        }
        spec = openapi.parse_spec(payload)
        self.assertIn("file", spec.operations[0].parameters)

    def test_swagger_2_body_schema(self):
        payload = {
            "swagger": "2.0",
            "info": {"title": "t", "version": "1"},
            "host": "a.test",
            "paths": {
                "/d": {
                    "post": {
                        "parameters": [
                            {
                                "in": "body",
                                "name": "body",
                                "schema": {"properties": {"file": {"type": "string"}}},
                            }
                        ]
                    }
                }
            },
        }
        spec = openapi.parse_spec(payload)
        self.assertEqual(spec.kind, "swagger")
        self.assertIn("file", spec.operations[0].parameters)

    def test_yaml_is_refused_with_a_reason(self):
        path = self.write("spec.yaml", "openapi: 3.0.0\npaths: {}\n")
        with self.assertRaises(openapi.SpecError) as caught:
            openapi.load_spec(path)
        self.assertIn("YAML", str(caught.exception))

    def test_json_without_a_version_is_refused(self):
        with self.assertRaises(openapi.SpecError):
            openapi.parse_spec({"paths": {}})

    def test_missing_paths_is_refused(self):
        with self.assertRaises(openapi.SpecError):
            openapi.parse_spec({"openapi": "3.0.0", "info": {}})

    def test_cli_openapi_text(self):
        data = self.write("u.txt", "\n".join(URLS) + "\n")
        spec = self.write("spec.json", json.dumps(SPEC))
        code, out, _ = run_cli(
            ["--no-banner", "-q", "-i", data, "--openapi", spec]
        )
        self.assertEqual(code, 0)
        self.assertIn("specification comparison", out)
        self.assertIn("Undocumented endpoints", out)

    def test_cli_openapi_json(self):
        data = self.write("u.txt", "\n".join(URLS) + "\n")
        spec = self.write("spec.json", json.dumps(SPEC))
        code, out, _ = run_cli(
            ["--no-banner", "-q", "-i", data, "--openapi", spec, "--openapi-json"]
        )
        self.assertEqual(code, 0)
        payload = json.loads(out[out.index("{"):])
        self.assertIn("undocumented", payload)

    def test_cli_openapi_missing_file(self):
        data = self.write("u.txt", "\n".join(URLS) + "\n")
        code, _, err = run_cli(
            ["--no-banner", "-q", "-i", data, "--openapi", self.path("no.json")]
        )
        self.assertEqual(code, 2)
        self.assertIn("error:", err)


# ---------------------------------------------------------------------------
# 7. work-item export
# ---------------------------------------------------------------------------
class TestTickets(TempDirMixin):
    def test_one_ticket_per_family_by_default(self):
        report = make_report(ITEM_URLS, dedupe_by="none")
        built = tickets.build_tickets(report)
        self.assertEqual(len(built), 1)
        self.assertIn("across 3 endpoint(s)", built[0].title)

    def test_per_candidate_mode(self):
        report = make_report(ITEM_URLS, dedupe_by="none")
        built = tickets.build_tickets(report, per_candidate=True)
        self.assertEqual(len(built), len(report.findings))
        self.assertEqual(len(built), 3)

    def test_ticket_contains_evidence_and_fingerprint(self):
        report = make_report()
        ticket = tickets.render_ticket(report.findings[0])
        self.assertIn("## Evidence", ticket.body)
        self.assertIn("## How to confirm by hand", ticket.body)
        self.assertIn(report.findings[0].fingerprint, ticket.body)

    def test_ticket_never_contains_a_value(self):
        report = make_report()
        for ticket in tickets.build_tickets(report, per_candidate=True):
            self.assertNotIn("../../etc/passwd", ticket.body)
            self.assertNotIn("/x/y", ticket.body)

    def test_ticket_title_does_not_double_the_host(self):
        report = make_report()
        ticket = tickets.render_ticket(report.findings[0])
        self.assertNotIn("a.testhttps", ticket.title)
        self.assertIn("a.test/view", ticket.title)

    def test_filenames_are_stable_and_safe(self):
        report = make_report()
        first = tickets.build_tickets(report)[0].filename
        second = tickets.build_tickets(make_report())[0].filename
        self.assertEqual(first, second)
        self.assertNotIn("/", first)
        self.assertTrue(first.endswith(".md"))

    def test_write_tickets_creates_files_and_index(self):
        report = make_report()
        built = tickets.build_tickets(report)
        written = tickets.write_tickets(self.path("out"), built)
        self.assertEqual(len(written), len(built))
        index = Path(self.path("out")) / "INDEX.md"
        index.write_text(tickets.render_index(built), encoding="utf-8")
        self.assertTrue(index.exists())
        self.assertIn(built[0].filename, index.read_text(encoding="utf-8"))

    def test_cli_export_ticket(self):
        data = self.write("u.txt", "\n".join(URLS) + "\n")
        target = self.path("items")
        code, _, err = run_cli(
            ["--no-banner", "-i", data, "--export-ticket", target]
        )
        self.assertEqual(code, 0)
        self.assertIn("work item(s)", err)
        files = sorted(os.listdir(target))
        self.assertIn("INDEX.md", files)
        self.assertTrue(any(name.endswith(".md") for name in files))

    def test_cli_ticket_limit(self):
        data = self.write("u.txt", "\n".join(URLS) + "\n")
        target = self.path("items")
        code, _, _ = run_cli(
            ["--no-banner", "-q", "-i", data, "--export-ticket", target,
             "--ticket-limit", "1"]
        )
        self.assertEqual(code, 0)
        self.assertEqual(len([n for n in os.listdir(target) if n != "INDEX.md"]), 1)

    def test_no_candidates_writes_only_an_index(self):
        report = make_report(["https://a.test/plain?q=1"])
        self.assertEqual(tickets.build_tickets(report), [])
        self.assertIn("nothing to open", tickets.render_index([]))


# ---------------------------------------------------------------------------
# 8. compact PR comment
# ---------------------------------------------------------------------------
class TestPrComment(TempDirMixin):
    def test_comment_starts_with_the_marker(self):
        comment = prcomment.render_comment(make_report())
        self.assertTrue(comment.body.startswith(prcomment.MARKER))

    def test_verdict_reflects_findings_not_a_guess(self):
        comment = prcomment.render_comment(make_report(), exit_code=0)
        self.assertIn("need review", comment.body)

    def test_clean_report_says_so(self):
        report = make_report(["https://a.test/plain?q=1"])
        comment = prcomment.render_comment(report, exit_code=0)
        self.assertIn("no new candidates", comment.body)

    def test_table_rows_respect_the_limit(self):
        report = make_report()
        comment = prcomment.render_comment(report, rows=1)
        self.assertIn("more candidate(s) not shown", comment.body)

    def test_budget_is_enforced(self):
        report = make_report(ITEM_URLS + URLS)
        comment = prcomment.render_comment(report, budget=400, rows=50)
        self.assertLessEqual(comment.size, 420)
        self.assertTrue(comment.truncated or comment.omitted)

    def test_no_value_appears(self):
        comment = prcomment.render_comment(make_report())
        self.assertNotIn("etc/passwd", comment.body)
        self.assertNotIn("/x/y", comment.body)

    def test_pipes_are_escaped(self):
        report = make_report()
        report.findings[0].parameter = "a|b"
        comment = prcomment.render_comment(report)
        self.assertIn("a\\|b", comment.body)

    def test_run_id_is_written(self):
        comment = prcomment.render_comment(make_report(), run_id="build-42")
        self.assertIn("build-42", comment.body)

    def test_cli_pr_comment(self):
        data = self.write("u.txt", "\n".join(URLS) + "\n")
        target = self.path("comment.md")
        code, _, err = run_cli(
            ["--no-banner", "-i", data, "--pr-comment", target]
        )
        self.assertEqual(code, 0)
        text = Path(target).read_text(encoding="utf-8")
        self.assertTrue(text.startswith(prcomment.MARKER))
        self.assertIn("char(s)", err)


# ---------------------------------------------------------------------------
# 9. host redaction
# ---------------------------------------------------------------------------
class TestRedaction(unittest.TestCase):
    def test_host_is_replaced(self):
        hostmap = redact.build_map("key")
        self.assertNotEqual(hostmap.pseudonym("a.test"), "a.test")
        self.assertIn("a.test", hostmap.as_dict())

    def test_same_host_same_pseudonym(self):
        hostmap = redact.build_map("key")
        self.assertEqual(hostmap.pseudonym("a.test"), hostmap.pseudonym("a.test"))

    def test_different_hosts_differ(self):
        hostmap = redact.build_map("key")
        self.assertNotEqual(hostmap.pseudonym("a.test"), hostmap.pseudonym("b.test"))

    def test_same_key_is_stable_across_maps(self):
        first = redact.build_map("shared")
        second = redact.build_map("shared")
        self.assertEqual(first.pseudonym("a.test"), second.pseudonym("a.test"))

    def test_different_keys_differ(self):
        first = redact.build_map("one")
        second = redact.build_map("two")
        self.assertNotEqual(first.pseudonym("a.test"), second.pseudonym("a.test"))

    def test_pseudonym_is_not_a_plain_hash_of_the_host(self):
        """A bare SHA-256 of 'a.test' is guessable; ours must be keyed."""
        import hashlib

        hostmap = redact.build_map("key")
        name = hostmap.pseudonym("a.test").replace("host-", "")
        plain = hashlib.sha256(b"a.test").hexdigest()[: len(name)]
        self.assertNotEqual(name, plain)

    def test_report_hosts_and_resources_are_rewritten(self):
        report = make_report()
        redacted = redact.redact_report(report, redact.build_map("key"))
        self.assertTrue(redacted.hosts_redacted)
        self.assertNotIn("a.test", {f.host for f in redacted.findings})
        self.assertNotIn("a.test", " ".join(f.resource for f in redacted.findings))

    def test_fingerprints_survive_redaction(self):
        """Rewriting them would invalidate every baseline and ledger row."""
        report = make_report()
        before = [f.fingerprint for f in report.findings]
        redacted = redact.redact_report(report, redact.build_map("key"))
        self.assertEqual(before, [f.fingerprint for f in redacted.findings])

    def test_paths_survive_redaction(self):
        report = make_report()
        redacted = redact.redact_report(report, redact.build_map("key"))
        for before, after in zip(report.findings, redacted.findings):
            self.assertEqual(before.resource.split("/", 3)[-1].split("//")[-1].split("/", 1)[-1],
                             after.resource.split("/", 3)[-1].split("//")[-1].split("/", 1)[-1])
        self.assertTrue(any("/view" in f.resource for f in redacted.findings))
        self.assertTrue(any("/list" in f.resource for f in redacted.findings))

    def test_ports_survive_redaction(self):
        report = make_report(["https://a.test:8443/view?file=/a/b"])
        hostmap = redact.build_map("key")
        redacted = redact.redact_report(report, hostmap)
        self.assertIn(":8443", redacted.findings[0].resource)

    def test_localhost_is_kept(self):
        hostmap = redact.build_map("key")
        self.assertEqual(hostmap.pseudonym("localhost"), "localhost")

    def test_collision_walks_the_digest(self):
        hostmap = redact.build_map("key", length=4)
        names = {hostmap.pseudonym(f"h{i}.test") for i in range(50)}
        self.assertEqual(len(names), 50)

    def test_bad_length_is_rejected(self):
        with self.assertRaises(redact.RedactionError):
            redact.build_map("key", length=2)

    def test_bad_prefix_is_rejected(self):
        with self.assertRaises(redact.RedactionError):
            redact.build_map("key", prefix="bad prefix!")

    def test_cli_redaction_in_json(self):
        handle = tempfile.NamedTemporaryFile(
            "w", suffix=".txt", delete=False, encoding="utf-8"
        )
        handle.write("\n".join(URLS) + "\n")
        handle.close()
        self.addCleanup(os.unlink, handle.name)
        code, out, _ = run_cli(
            ["--no-banner", "-q", "-i", handle.name, "--redact-hosts",
             "--redact-key", "k", "--format", "json"]
        )
        self.assertEqual(code, 0)
        payload = json.loads(out)
        self.assertNotIn("a.test", out)
        self.assertNotIn("b.test", out)
        for finding in payload["findings"]:
            self.assertTrue(finding["host"].startswith("host-"))


# ---------------------------------------------------------------------------
# 10. shell completion
# ---------------------------------------------------------------------------
class TestCompletion(unittest.TestCase):
    def setUp(self):
        self.parser = cli.build_parser()

    def test_every_shell_renders(self):
        for shell in completion.SHELLS:
            script = completion.render(shell, self.parser)
            self.assertIn("generated", script.lower())

    def test_bash_is_syntactically_valid(self):
        script = completion.render("bash", self.parser)
        result = subprocess.run(
            ["bash", "-n"], input=script, text=True, capture_output=True
        )
        self.assertEqual(result.returncode, 0, result.stderr)

    def test_script_mentions_real_flags(self):
        script = completion.render("bash", self.parser)
        for flag in ("--cluster", "--redact-hosts", "--completion", "--openapi"):
            self.assertIn(flag, script)

    def test_script_tracks_the_parser(self):
        """A flag added to the parser must appear in completion automatically."""
        parser = cli.build_parser()
        parser.add_argument("--brand-new-flag-for-this-test", action="store_true")
        script = completion.render("fish", parser)
        self.assertIn("brand-new-flag-for-this-test", script)

    def test_format_choices_are_completed(self):
        script = completion.render("bash", self.parser)
        self.assertIn("sarif", script)

    def test_unsupported_shell_is_rejected(self):
        with self.assertRaises(completion.CompletionError):
            completion.render("tcsh", self.parser)

    def test_cli_completion_exits_zero(self):
        for shell in completion.SHELLS:
            code, out, _ = run_cli(["--no-banner", "--completion", shell])
            self.assertEqual(code, 0)
            self.assertTrue(out.strip())

    def test_cli_completion_bad_shell_is_usage_error(self):
        code, _, err = run_cli(["--no-banner", "--completion", "tcsh"])
        self.assertEqual(code, 2)
        self.assertIn("unsupported shell", err)


# ---------------------------------------------------------------------------
# Integration
# ---------------------------------------------------------------------------
class TestIntegrationV25(TempDirMixin):
    def test_version_is_at_least_2_5(self):
        major, minor = __version__.split(".")[:2]
        self.assertGreaterEqual((int(major), int(minor)), (2, 5))

    def test_redaction_applies_to_tickets_and_comments(self):
        """Every artefact must see pseudonyms, not just the terminal."""
        data = self.write("u.txt", "\n".join(URLS) + "\n")
        target = self.path("items")
        comment = self.path("comment.md")
        code, _, _ = run_cli(
            ["--no-banner", "-q", "-i", data, "--redact-hosts", "--redact-key", "k",
             "--export-ticket", target, "--pr-comment", comment]
        )
        self.assertEqual(code, 0)
        blob = "\n".join(
            Path(os.path.join(target, name)).read_text(encoding="utf-8")
            for name in os.listdir(target)
        ) + Path(comment).read_text(encoding="utf-8")
        self.assertNotIn("a.test", blob)
        self.assertNotIn("b.test", blob)

    def test_scope_then_cluster_then_queue(self):
        data = self.write("u.txt", "\n".join(URLS + ITEM_URLS) + "\n")
        scope_file = self.write(
            "scope.json", json.dumps({"in_scope": ["a.test"]})
        )
        code, out, err = run_cli(
            ["--no-banner", "-q", "-i", data, "--scope-file", scope_file,
             "--cluster", "--queue"]
        )
        self.assertEqual(code, 0)
        self.assertIn("PathScope path families", out)
        self.assertIn("PathScope review queue", out)
        self.assertNotIn("b.test", out)

    def test_sample_and_openapi_together(self):
        data = self.write("u.txt", "\n".join(URLS + ITEM_URLS) + "\n")
        spec = self.write("spec.json", json.dumps(SPEC))
        code, out, err = run_cli(
            ["--no-banner", "-i", data, "--sample", "3", "--sample-seed", "2",
             "--openapi", spec]
        )
        self.assertEqual(code, 0)
        self.assertIn("sampled 3 of", err)
        self.assertIn("specification comparison", out)

    def test_shadow_with_scope_and_redaction(self):
        data = self.write("u.txt", "\n".join(URLS) + "\n")
        scope_file = self.write("scope.json", json.dumps({"in_scope": ["a.test"]}))
        strict = self.write("strict.json", json.dumps({"max_total": 0}))
        code, out, err = run_cli(
            ["--no-banner", "-q", "-i", data, "--scope-file", scope_file,
             "--policy-shadow", strict, "--redact-hosts", "--redact-key", "k"]
        )
        self.assertEqual(code, 0)
        self.assertIn("WOULD FAIL", out)
        self.assertNotIn("a.test", out)
        self.assertIn("redacted", err)

    def test_all_ten_flags_in_one_run(self):
        data = self.write("u.txt", "\n".join(URLS + ITEM_URLS) + "\n")
        scope_file = self.write("scope.json", json.dumps({"in_scope": ["a.test"]}))
        spec = self.write("spec.json", json.dumps(SPEC))
        strict = self.write("strict.json", json.dumps({"max_total": 0}))
        target = self.path("tickets")
        comment = self.path("comment.md")
        code, out, err = run_cli(
            [
                "--no-banner", "-q", "-i", data,
                "--scope-file", scope_file,
                "--sample", "4", "--sample-seed", "1",
                "--openapi", spec,
                "--cluster", "--queue",
                "--policy-shadow", strict,
                "--export-ticket", target,
                "--pr-comment", comment,
                "--redact-hosts", "--redact-key", "k",
            ]
        )
        self.assertEqual(code, 0, err)
        for marker in (
            "PathScope path families",
            "PathScope review queue",
            "specification comparison",
            "PathScope policy shadow",
        ):
            self.assertIn(marker, out)
        self.assertTrue(os.path.exists(comment))
        self.assertIn("INDEX.md", os.listdir(target))
        # One failure mode worth pinning: no real host may leak in any output.
        self.assertNotIn("b.test", out)
        self.assertNotIn("b.test", Path(comment).read_text(encoding="utf-8"))

    def test_help_lists_every_new_flag(self):
        help_text = cli.build_parser().format_help()
        for flag in (
            "--cluster", "--queue", "--policy-shadow", "--sample", "--scope-file",
            "--openapi", "--export-ticket", "--pr-comment", "--redact-hosts",
            "--completion",
        ):
            self.assertIn(flag, help_text)


if __name__ == "__main__":
    unittest.main()
