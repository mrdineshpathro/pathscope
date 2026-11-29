#!/usr/bin/env python3
"""Tests for PathScope (stdlib ``unittest`` only, fully offline).

Run from the project root:

    python3 -m unittest discover -s tests -v
    python3 tests/test_path_detector.py

Coverage maps to the project requirements:

* repeated query parameters and URL decoding          -> TestQueryParsing
* literal / encoded / multi-encoded traversal         -> TestValueHeuristics
* parameter-name heuristics and non-findings          -> TestNameHeuristics
* HAR query, form and JSON parameters                 -> TestHarInput
* malformed input and graceful errors                 -> TestMalformedInput, TestCli
* value redaction and --show-values                   -> TestRedaction, TestCli
* stable JSON, CSV and SARIF output                   -> TestReportFormats
* no network access in the implementation             -> TestSafety
"""

from __future__ import annotations

import ast
import builtins
import csv
import io
import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

REPO_ROOT = Path(__file__).resolve().parents[1]
SCRIPT = REPO_ROOT / "path_detector.py"
sys.path.insert(0, str(REPO_ROOT))

from pathscope import BANNER_LINKS, __version__  # noqa: E402
from pathscope import cli, config, detector, heuristics, report, sources, textutil  # noqa: E402

HAR_SAMPLE = {
    "log": {
        "version": "1.2",
        "creator": {"name": "unit-test", "version": "1"},
        "entries": [
            {
                "request": {
                    "method": "GET",
                    "url": "https://app.test/files?path=../../etc/passwd&lang=en",
                    "queryString": [
                        {"name": "path", "value": "../../etc/passwd"},
                        {"name": "lang", "value": "en"},
                    ],
                },
                "response": {"status": 200},
            },
            {
                "request": {
                    "method": "POST",
                    "url": "https://app.test/upload",
                    "postData": {
                        "mimeType": "application/x-www-form-urlencoded",
                        "text": "attachment=%2Ftmp%2Freport.pdf&note=hello",
                    },
                }
            },
            {
                "request": {
                    "method": "POST",
                    "url": "https://app.test/api",
                    "postData": {
                        "mimeType": "application/json",
                        "text": json.dumps(
                            {
                                "file": {"path": "C:\\Windows\\win.ini"},
                                "ids": [1, 2],
                                "name": "x",
                            }
                        ),
                    },
                }
            },
        ],
    }
}


def banner_line(label: str) -> str:
    """The exact branded line for a label, e.g. ``GitHub: https://...``."""
    for known, url in BANNER_LINKS:
        if known == label:
            return f"{label}: {url}"
    raise KeyError(label)


def run_cli(*args: str, stdin: str = "", timeout: int = 45) -> subprocess.CompletedProcess:
    """Run the real CLI in a subprocess (stdout/stderr are pipes, so no colour)."""
    env = dict(os.environ)
    env.pop("NO_COLOR", None)
    env["TERM"] = "xterm-256color"
    return subprocess.run(
        [sys.executable, str(SCRIPT), *args],
        input=stdin,
        capture_output=True,
        text=True,
        env=env,
        timeout=timeout,
        cwd=str(REPO_ROOT),
    )


def run_inprocess(*args: str, stdin: str = ""):
    """Run the CLI in-process with captured streams."""
    out, err = io.StringIO(), io.StringIO()
    code = cli.run(list(args), stdout=out, stderr=err, stdin_text=stdin)
    return code, out.getvalue(), err.getvalue()


def write_temp(name: str, content: str, binary: bool = False) -> str:
    handle = tempfile.NamedTemporaryFile(
        "wb" if binary else "w",
        suffix=name,
        delete=False,
        encoding=None if binary else "utf-8",
    )
    with handle as stream:
        stream.write(content)
    return handle.name


# ---------------------------------------------------------------------------
# textutil
# ---------------------------------------------------------------------------
class TestTextUtil(unittest.TestCase):
    def test_sanitize_removes_control_characters(self):
        dirty = "file\x1b[31m.pdf\x00\x07"
        clean = textutil.sanitize_text(dirty)
        self.assertNotIn("\x1b", clean)
        self.assertNotIn("\x00", clean)
        self.assertNotIn("\x07", clean)
        self.assertEqual(clean, "file[31m.pdf")

    def test_truncate(self):
        self.assertEqual(textutil.truncate("abcdef", 4), "abc\u2026")
        self.assertEqual(textutil.truncate("abc", 10), "abc")

    def test_decode_single(self):
        decoded, passes = textutil.decode_value("%2e%2e%2fetc")
        self.assertEqual(decoded, "../etc")
        self.assertEqual(passes, 1)

    def test_decode_multi(self):
        decoded, passes = textutil.decode_value("%252e%252e%252fetc")
        self.assertEqual(decoded, "../etc")
        self.assertEqual(passes, 2)

    def test_decode_is_bounded(self):
        decoded, passes = textutil.decode_value("%25252e%25252e", max_passes=1)
        self.assertEqual(passes, 1)
        self.assertEqual(decoded, "%252e%252e")

    def test_decode_malformed_does_not_raise(self):
        for value in ("%zz", "%", "%E0%A4%A", "%FF%FE"):
            decoded, _passes = textutil.decode_value(value)
            self.assertIsInstance(decoded, str)

    def test_decode_noop_without_percent(self):
        self.assertEqual(textutil.decode_value("../../etc"), ("../../etc", 0))

    def test_decode_forms_dedupes(self):
        forms = textutil.decode_forms("plain")
        self.assertEqual(forms, [(0, "plain")])

    def test_dedupe_preserves_order(self):
        self.assertEqual(textutil.dedupe(["b", "a", "b", "c", "a"]), ["b", "a", "c"])

    def test_encode_display_flattens_whitespace(self):
        self.assertEqual(textutil.encode_display("a\nb\tc"), "a b c")


# ---------------------------------------------------------------------------
# Heuristics: parameter names
# ---------------------------------------------------------------------------
class TestNameHeuristics(unittest.TestCase):
    def test_tokenize_variants(self):
        self.assertEqual(heuristics.tokenize_name("fileName"), ["file", "name"])
        self.assertEqual(heuristics.tokenize_name("base_path"), ["base", "path"])
        self.assertEqual(heuristics.tokenize_name("X-File-Path"), ["x", "file", "path"])
        self.assertEqual(heuristics.tokenize_name("FILES"), ["files"])
        self.assertEqual(heuristics.tokenize_name("file_path2"), ["file", "path", "2"])
        self.assertEqual(heuristics.tokenize_name(""), [])

    def test_exact_name_terms(self):
        for name in ("file", "path", "dir", "folder", "template", "include",
                     "download", "page", "resource", "attachment", "filepath"):
            rules = [e.rule for e in heuristics.analyze_name(name)]
            self.assertIn("name-exact", rules, name)

    def test_multiword_name_bonus(self):
        single = sum(e.weight for e in heuristics.analyze_name("file"))
        multi = sum(e.weight for e in heuristics.analyze_name("download_file"))
        self.assertGreater(multi, single)

    def test_camel_case_and_kebab_case(self):
        for name in ("fileName", "file-name", "file_name"):
            self.assertGreater(sum(e.weight for e in heuristics.analyze_name(name)), 0)

    def test_prefix_match_is_discounted(self):
        exact = sum(e.weight for e in heuristics.analyze_name("file"))
        prefix = sum(e.weight for e in heuristics.analyze_name("filedata"))
        self.assertGreater(prefix, 0)
        self.assertLess(prefix, exact)

    def test_ordinary_names_are_not_flagged(self):
        for name in ("q", "search", "utm_source", "utm_campaign", "gclid",
                     "fbclid", "urlencoded", "landscape", "session", "sort",
                     "orderby", "callback", "x" * 40):
            evidence = heuristics.analyze_name(name)
            total = sum(item.weight for item in evidence)
            self.assertLess(total, 25, name)

    def test_generic_names_score_zero_alone(self):
        for name in ("image", "img", "target", "ref", "avatar"):
            evidence = heuristics.analyze_name(name)
            self.assertEqual(sum(item.weight for item in evidence), 0, name)
            self.assertIn("name-generic", [item.rule for item in evidence], name)

    def test_custom_terms(self):
        evidence = heuristics.analyze_name("cdn_blob", extra_terms=["cdn_blob"])
        self.assertEqual([e.rule for e in evidence], ["name-custom"])
        # A built-in term always wins over a configured duplicate.
        evidence = heuristics.analyze_name("media_file", extra_terms=["media_file", "download"])
        self.assertEqual([e.rule for e in evidence], ["name-exact"])

    def test_custom_term_does_not_override_builtin(self):
        rules = [e.rule for e in heuristics.analyze_name("file", extra_terms=["file"])]
        self.assertEqual(rules, ["name-exact"])

    def test_canonical_name(self):
        self.assertEqual(heuristics.canonical_name("File_Name"), "file_name")
        self.assertEqual(heuristics.canonical_name("file-name"), "file_name")


# ---------------------------------------------------------------------------
# Heuristics: values
# ---------------------------------------------------------------------------
class TestValueHeuristics(unittest.TestCase):
    def score(self, value: str, **kwargs) -> int:
        return sum(item.weight for item in heuristics.analyze_value(value, **kwargs))

    def rules(self, value: str, **kwargs):
        return [item.rule for item in heuristics.analyze_value(value, **kwargs)]

    def test_literal_traversal(self):
        self.assertIn("value-traversal", self.rules("../../etc/passwd"))
        self.assertIn("value-traversal", self.rules(r"..\..\windows\win.ini"))
        self.assertIn("value-traversal", self.rules(".."))
        self.assertIn("value-traversal", self.rules("foo/../bar"))

    def test_traversal_must_be_a_segment(self):
        for value in ("report..pdf", "v1..2", "version 1..2", "a..b", "..hidden"):
            self.assertNotIn("value-traversal", self.rules(value), value)

    def test_encoded_traversal(self):
        rules = self.rules("%2e%2e%2f%2e%2e%2fetc%2fpasswd")
        self.assertIn("value-encoded-traversal", rules)
        self.assertIn("value-encoded-slash", rules)
        self.assertNotIn("value-traversal", rules)

    def test_partially_encoded_traversal(self):
        rules = self.rules("..%2f..%2fetc%2fpasswd")
        self.assertIn("value-encoded-traversal", rules)

    def test_double_encoded_traversal(self):
        rules = self.rules("%252e%252e%252f%252e%252e%252fetc%252fpasswd")
        self.assertIn("value-encoded-traversal", rules)
        self.assertIn("value-double-encoded", rules)

    def test_decoding_is_bounded(self):
        # Four nested encodings must not be decoded with the default 3 passes.
        rules = self.rules("%25252e%25252e%25252f", max_decode_passes=2)
        self.assertNotIn("value-encoded-traversal", rules)

    def test_traversal_not_counted_twice(self):
        plain = self.score("../../etc/passwd")
        encoded = self.score("%2e%2e%2f%2e%2e%2fetc%2fpasswd")
        self.assertGreater(plain, 0)
        self.assertGreaterEqual(plain, encoded)

    def test_absolute_paths(self):
        self.assertIn("value-absolute", self.rules("/var/www/html"))
        self.assertIn("value-windows-drive", self.rules("C:\\Windows\\win.ini"))
        self.assertIn("value-windows-drive", self.rules("D:/data/x"))
        self.assertIn("value-unc", self.rules(r"\\server\share\x"))

    def test_protocol_relative_is_not_absolute(self):
        self.assertNotIn("value-absolute", self.rules("//cdn.test/x.js"))

    def test_full_url_is_penalised(self):
        self.assertIn("value-full-url", self.rules("https://other.test/a/b"))
        self.assertLess(self.score("https://other.test/a/b"), 0)

    def test_extension_on_path_like_value(self):
        self.assertIn("value-extension", self.rules("/static/app.js"))
        self.assertIn("value-extension", self.rules("report.tar.gz"))

    def test_plain_values_score_zero(self):
        for value in ("", "hello", "en", "50%", "%zz", "name"):
            self.assertEqual(self.score(value), 0, value)

    def test_scalar_values_are_demoted(self):
        # Numbers and booleans carry no path evidence; the demotion rule is
        # explicit (and visible in --explain) rather than a silent filter.
        for value in ("12345", "true", "false", "3.14"):
            rules = self.rules(value)
            self.assertEqual(len(rules), 1, value)
            self.assertTrue(rules[0].startswith("value-demote-"), rules)
        self.assertEqual(
            self.rules("12345", demote=False),
            [],
        )

    def test_malformed_encoding_is_safe(self):
        for value in ("%", "%E0%A4%A", "%zz%2e", "%FF/%FE"):
            self.assertIsInstance(self.rules(value), list)

    def test_analyze_parameter_combines_layers(self):
        analysis = heuristics.analyze_parameter("file", "../../etc/passwd")
        self.assertIn("name-exact", analysis.rules)
        self.assertIn("value-traversal", analysis.rules)
        self.assertGreaterEqual(analysis.score, 60)
        self.assertIn(analysis.confidence, {"medium", "high"})

    def test_generic_name_needs_path_value(self):
        self.assertFalse(heuristics.analyze_parameter("image", "logo").evidence)
        analysis = heuristics.analyze_parameter("image", "/static/logo.png")
        self.assertTrue(analysis.evidence)
        self.assertIn("value-pairs-with-generic-name", analysis.rules)

    def test_ordinary_parameter_is_not_a_finding(self):
        for name, value in (("lang", "en"), ("test", "2"), ("q", "hello"),
                            ("utm_source", "newsletter"), ("id", "42")):
            analysis = heuristics.analyze_parameter(name, value)
            self.assertEqual(analysis.evidence, [], (name, value))

    def test_ignore_list(self):
        analysis = heuristics.analyze_parameter("file", "../../etc/passwd", ignore=["file"])
        self.assertEqual(analysis.evidence, [])

    def test_min_score_filter(self):
        self.assertFalse(heuristics.analyze_parameter("page", "2", min_score=60).evidence)
        self.assertTrue(heuristics.analyze_parameter("page", "2", min_score=25).evidence)

    def test_reasons_are_explainable_and_neutral(self):
        analysis = heuristics.analyze_parameter("file", "%2e%2e%2fetc%2fpasswd")
        blob = " ".join(analysis.reasons).lower()
        for banned in ("exploitable", "vulnerable", "confirmed", "attack"):
            self.assertNotIn(banned, blob)
        self.assertTrue(analysis.reasons)


# ---------------------------------------------------------------------------
# Sources: URLs and query parsing
# ---------------------------------------------------------------------------
class TestQueryParsing(unittest.TestCase):
    def test_parse_url(self):
        info = sources.parse_url("https://Example.Test:8443/a/b?x=1")
        self.assertEqual(info.scheme, "https")
        self.assertEqual(info.host, "example.test")
        self.assertEqual(info.port, 8443)
        self.assertEqual(info.path, "/a/b")
        self.assertEqual(info.query, "x=1")
        self.assertEqual(info.display_host, "example.test:8443")

    def test_display_resource_excludes_query(self):
        info = sources.parse_url("https://example.test/a?secret=abc#frag")
        self.assertNotIn("secret", info.display_resource)
        self.assertNotIn("abc", info.display_resource)

    def test_repeated_parameters(self):
        params = sources.query_parameters("file=a.txt&file=b.txt&file=c.txt")
        self.assertEqual([p.value for p in params], ["a.txt", "b.txt", "c.txt"])
        self.assertEqual([p.occurrence for p in params], [1, 2, 3])

    def test_encoded_names_and_values(self):
        params = sources.query_parameters("%66%69%6c%65=..%2Freports%2Fq1.pdf")
        self.assertEqual(params[0].name, "file")
        self.assertEqual(params[0].value, "..%2Freports%2Fq1.pdf")

    def test_plus_is_space_in_names(self):
        params = sources.query_parameters("file+name=x")
        self.assertEqual(params[0].name, "file name")

    def test_blank_values_and_bare_keys(self):
        params = sources.query_parameters("file=&path")
        self.assertEqual([(p.name, p.value) for p in params], [("file", ""), ("path", "")])

    def test_semicolon_is_not_a_separator(self):
        params = sources.query_parameters("a=1;b=2&c=3")
        self.assertEqual([p.name for p in params], ["a", "c"])

    def test_ampersand_inside_encoded_value(self):
        params = sources.query_parameters("next=%2Fhome%3Ftab%3Dfiles&file=a.txt")
        self.assertEqual([p.name for p in params], ["next", "file"])

    def test_empty_query(self):
        self.assertEqual(sources.query_parameters(""), [])

    def test_blank_query_chunks_are_skipped(self):
        self.assertEqual([p.name for p in sources.query_parameters("&&a=1&&")], ["a"])

    def test_invalid_scheme(self):
        for url in ("ftp://a.test/x", "javascript:alert(1)", "file:///etc/passwd",
                    "example.test/a?x=1", "https:///a"):
            with self.assertRaises(sources.URLParseError, msg=url):
                sources.parse_url(url)

    def test_whitespace_url_is_rejected(self):
        with self.assertRaises(sources.URLParseError):
            sources.parse_url("https://a.test/a b?file=x")

    def test_bad_port(self):
        with self.assertRaises(sources.URLParseError):
            sources.parse_url("https://a.test:99999/")

    def test_ipv6_display(self):
        info = sources.parse_url("http://[::1]:8080/?file=x")
        self.assertEqual(info.display_host, "[::1]:8080")


class TestUrlListInput(unittest.TestCase):
    def test_blank_lines_comments_and_duplicates(self):
        result = sources.load_url_lines(
            ["", "   ", "# note", "https://a.test/?file=x", "https://a.test/?file=x",
             "https://b.test/?page=2"],
            sources.SOURCE_FILE, "urls.txt",
        )
        self.assertEqual(len(result.requests), 2)
        self.assertEqual(result.warnings, [])
        self.assertEqual(result.skipped, 0)

    def test_malformed_lines_are_warnings(self):
        result = sources.load_url_lines(
            ["not-a-url", "https://ok.test/?file=x", "ftp://bad.test/"],
            sources.SOURCE_FILE, "urls.txt",
        )
        self.assertEqual(len(result.requests), 1)
        self.assertEqual(result.skipped, 2)
        self.assertEqual(len(result.warnings), 2)
        self.assertIn("urls.txt line 1", result.warnings[0])

    def test_source_metadata(self):
        result = sources.load_url_lines(["https://a.test/?file=x"], sources.SOURCE_STDIN, "stdin")
        request = result.requests[0]
        self.assertEqual(request.source_type, "stdin")
        self.assertEqual(request.source_label, "stdin")

    def test_url_flags(self):
        result = sources.make_url_requests(
            ["https://a.test/?file=x", "https://a.test/?file=x", "bad", ""]
        )
        self.assertEqual(len(result.requests), 1)
        self.assertEqual(result.skipped, 2)


# ---------------------------------------------------------------------------
# HAR input
# ---------------------------------------------------------------------------
class TestHarInput(unittest.TestCase):
    def load(self, payload) -> sources.LoadResult:
        text = payload if isinstance(payload, str) else json.dumps(payload)
        return sources.load_har(text, "sample.har")

    def test_query_parameters(self):
        result = self.load(HAR_SAMPLE)
        query = [p for r in result.requests for p in r.parameters if p.location == "query"]
        self.assertEqual({p.name for p in query}, {"path", "lang"})
        self.assertEqual(result.requests[0].source_type, "har")
        self.assertEqual(result.requests[0].method, "GET")

    def test_form_parameters(self):
        result = self.load(HAR_SAMPLE)
        form = [p for r in result.requests for p in r.parameters if p.location == "form"]
        self.assertEqual({p.name for p in form}, {"attachment", "note"})

    def test_form_params_array(self):
        payload = {
            "log": {
                "version": "1.2",
                "entries": [
                    {
                        "request": {
                            "url": "https://a.test/u",
                            "method": "POST",
                            "postData": {
                                "mimeType": "multipart/form-data",
                                "params": [
                                    {"name": "file", "fileName": "/tmp/x.txt", "contentType": "text/plain"},
                                    {"name": "note", "value": "hi"},
                                ],
                            },
                        }
                    }
                ],
            }
        }
        result = self.load(payload)
        form = {p.name: p.value for p in result.requests[0].parameters}
        self.assertEqual(form["file"], "/tmp/x.txt")
        self.assertEqual(form["note"], "hi")

    def test_json_parameters_flattened(self):
        result = self.load(HAR_SAMPLE)
        json_params = {p.name: p.value for p in result.requests[2].parameters
                       if p.location == "json"}
        self.assertIn("file.path", json_params)
        self.assertEqual(json_params["file.path"], "C:\\Windows\\win.ini")
        self.assertIn("ids[0]", json_params)
        self.assertEqual(json_params["ids[0]"], "1")
        self.assertIn("name", json_params)

    def test_malformed_entries_are_skipped_with_warnings(self):
        payload = {
            "log": {
                "version": "1.2",
                "entries": [
                    "not-an-object",
                    {"no_request": True},
                    {"request": {"url": "ftp://bad.test/x"}},
                    {"request": {"url": "not-a-url"}},
                    {"request": {"url": "https://ok.test/?file=x"}},
                ],
            }
        }
        result = self.load(payload)
        self.assertEqual(len(result.requests), 1)
        self.assertEqual(result.skipped, 4)
        self.assertGreaterEqual(len(result.warnings), 4)

    def test_missing_log_is_an_error(self):
        with self.assertRaises(sources.HarError):
            self.load({"foo": []})

    def test_entries_must_be_a_list(self):
        with self.assertRaises(sources.HarError):
            self.load({"log": {"version": "1.2", "entries": {}}})

    def test_invalid_json_is_an_error(self):
        with self.assertRaises(sources.HarError):
            sources.load_har("{not json", "bad.har")

    def test_duplicate_har_requests_are_collapsed(self):
        entry = {
            "request": {
                "method": "GET",
                "url": "https://a.test/?file=x",
                "queryString": [{"name": "file", "value": "x"}],
            }
        }
        result = self.load({"log": {"version": "1.2", "entries": [entry, dict(entry)]}})
        self.assertEqual(len(result.requests), 1)

    def test_query_falls_back_to_url_when_query_string_missing(self):
        payload = {"log": {"version": "1.2", "entries": [
            {"request": {"url": "https://a.test/?file=abc&x=1"}}
        ]}}
        result = self.load(payload)
        self.assertEqual([p.name for p in result.requests[0].parameters], ["file", "x"])

    def test_har_version_variation_only_warns(self):
        payload = {"log": {"version": "9.9", "entries": [
            {"request": {"url": "https://a.test/?file=x"}}
        ]}}
        result = self.load(payload)
        self.assertEqual(len(result.requests), 1)
        self.assertTrue(any("version" in w for w in result.warnings))

    def test_format_detection(self):
        self.assertEqual(
            sources.detect_input_format(json.dumps(HAR_SAMPLE), ""), sources.INPUT_FORMAT_HAR
        )
        self.assertEqual(sources.detect_input_format("https://a.test/?x=1", "urls.txt"),
                         sources.INPUT_FORMAT_URLS)
        self.assertEqual(sources.detect_input_format("not json", "capture.har"),
                         sources.INPUT_FORMAT_HAR)

    def test_bom_prefixed_har_is_accepted(self):
        result = sources.load_har("\ufeff" + json.dumps(HAR_SAMPLE), "bom.har")
        self.assertEqual(len(result.requests), 3)

    def test_json_depth_limit_does_not_crash(self):
        deep = {"a": {"b": {"c": {"d": {"e": "x"}}}}}
        payload = {"log": {"version": "1.2", "entries": [
            {"request": {"url": "https://a.test/x", "postData": {
                "mimeType": "application/json",
                "text": json.dumps(deep),
            }}}
        ]}}
        result = self.load(payload)
        self.assertEqual(len(result.requests), 1)
        self.assertTrue(any("json" in p.name or "a.b" in p.name
                            for p in result.requests[0].parameters))


# ---------------------------------------------------------------------------
# Detector
# ---------------------------------------------------------------------------
class TestDetector(unittest.TestCase):
    def analyze(self, urls, **options):
        requests = []
        for index, url in enumerate(urls):
            requests.append(sources.request_from_url(url, sources.SOURCE_URL, "--url", index))
        opts = detector.AnalysisOptions(**options)
        return detector.analyze_requests(requests, opts)

    def test_finding_fields(self):
        result = self.analyze(["https://example.test/view?file=report.pdf"])
        self.assertEqual(len(result.findings), 1)
        finding = result.findings[0]
        self.assertEqual(finding.host, "example.test")
        self.assertEqual(finding.parameter, "file")
        self.assertEqual(finding.rule, "name-exact")
        self.assertEqual(finding.location, "query")
        self.assertEqual(finding.confidence, "medium")
        self.assertEqual(finding.resource, "https://example.test/view")
        self.assertEqual(finding.source_type, "url")

    def test_repeated_parameters_are_grouped(self):
        result = self.analyze([
            "https://a.test/x?file=one.txt&file=../../etc/passwd&file=three.txt"
        ])
        self.assertEqual(len(result.findings), 1)
        finding = result.findings[0]
        self.assertEqual(finding.occurrences, 3)
        self.assertIn("value-traversal", finding.rules)

    def test_show_values_only_when_requested(self):
        hidden = self.analyze(["https://a.test/?file=secret.pdf"]).findings[0]
        self.assertIsNone(hidden.value)
        shown = self.analyze(["https://a.test/?file=secret.pdf"], show_values=True).findings[0]
        self.assertEqual(shown.value, "secret.pdf")

    def test_ignore_params(self):
        result = self.analyze(
            ["https://a.test/?file=/x&path=/y"], ignore_params=("file",)
        )
        self.assertEqual([f.parameter for f in result.findings], ["path"])

    def test_min_score(self):
        low = self.analyze(["https://a.test/?file=report.pdf"], min_score=90)
        self.assertEqual(low.findings, [])

    def test_ordering_is_deterministic(self):
        urls = [
            "https://b.test/?page=2&file=/a/b.txt&dir=../x",
            "https://a.test/?template=home&file=/z",
        ]
        first = self.analyze(urls)
        second = self.analyze(list(reversed(urls)))
        self.assertEqual(
            [(f.parameter, f.score, f.host) for f in first.findings],
            [(f.parameter, f.score, f.host) for f in second.findings],
        )
        self.assertEqual([f.index for f in first.findings], list(range(1, len(first.findings) + 1)))

    def test_no_duplicate_requests(self):
        url = "https://a.test/?file=x.pdf"
        result = self.analyze([url, url])
        self.assertEqual(result.requests_analyzed, 1)

    def test_counts(self):
        result = self.analyze(["https://a.test/?file=x.pdf&q=hi&lang=en"])
        self.assertEqual(result.requests_analyzed, 1)
        self.assertEqual(result.parameters_analyzed, 3)
        self.assertEqual(result.candidate_count, 1)

    def test_sources_are_listed(self):
        result = self.analyze(["https://a.test/?file=x.pdf"])
        self.assertEqual(result.sources, ["--url"])

    def test_no_query_string_leaks_into_resource(self):
        result = self.analyze(["https://a.test/a?file=/x?secret=1"])
        for finding in result.findings:
            self.assertNotIn("secret", finding.resource)

    def test_empty_input(self):
        result = detector.analyze_requests([], detector.AnalysisOptions())
        self.assertEqual(result.candidate_count, 0)
        self.assertEqual(result.requests_analyzed, 0)


# ---------------------------------------------------------------------------
# Report formats
# ---------------------------------------------------------------------------
class TestReportFormats(unittest.TestCase):
    def build_report(self, show_values: bool = False):
        requests = [
            sources.request_from_url(
                "https://example.test/view?file=report.pdf&lang=en", sources.SOURCE_URL, "--url"
            ),
            sources.request_from_url(
                "https://other.test/dl?path=../../etc/passwd", sources.SOURCE_FILE, "urls.txt"
            ),
        ]
        return detector.analyze_requests(
            requests, detector.AnalysisOptions(show_values=show_values)
        )

    def test_json_is_stable_and_complete(self):
        first = report.render_json(self.build_report())
        second = report.render_json(self.build_report())
        self.assertEqual(first, second)
        payload = json.loads(first)
        self.assertEqual(payload["tool"], "PathScope")
        self.assertEqual(payload["version"], __version__)
        self.assertTrue(payload["passive"])
        self.assertEqual(payload["network_requests_made"], 0)
        self.assertIn("manual review", payload["disclaimer"])
        self.assertEqual(payload["summary"]["candidates"], len(payload["findings"]))
        for finding in payload["findings"]:
            for key in ("host", "source_type", "parameter", "rule", "confidence",
                        "score", "reasons", "location"):
                self.assertIn(key, finding)
        self.assertNotIn("report.pdf", first)

    def test_json_show_values(self):
        payload = json.loads(report.render_json(self.build_report(show_values=True)))
        values = {f["parameter"]: f["value"] for f in payload["findings"]}
        self.assertEqual(values["file"], "report.pdf")

    def test_csv_columns_and_escaping(self):
        text = report.render_csv(self.build_report())
        rows = list(csv.DictReader(io.StringIO(text)))
        self.assertEqual(list(rows[0].keys()), list(report.CSV_COLUMNS))
        self.assertEqual(len(rows), 2)
        self.assertEqual(rows[0]["value"], "")
        for row in rows:
            self.assertIn(row["rule"], row["rules"].split(";"))

    def test_csv_show_values(self):
        text = report.render_csv(self.build_report(show_values=True))
        rows = list(csv.DictReader(io.StringIO(text)))
        self.assertIn("report.pdf", [row["value"] for row in rows])

    def test_sarif_minimum_requirements(self):
        payload = json.loads(report.render_sarif(self.build_report()))
        self.assertEqual(payload["version"], "2.1.0")  # SARIF spec version
        self.assertIn("$schema", payload)
        run = payload["runs"][0]
        driver = run["tool"]["driver"]
        self.assertEqual(driver["name"], "PathScope")
        rule_ids = [rule["id"] for rule in driver["rules"]]
        self.assertTrue(rule_ids)
        for result in run["results"]:
            self.assertIn(result["ruleId"], rule_ids)
            self.assertEqual(rule_ids[result["ruleIndex"]], result["ruleId"])
            self.assertIn(result["level"], ("warning", "note"))
            self.assertIn("manual review", result["message"]["text"].lower())

    def test_sarif_is_deterministic(self):
        self.assertEqual(
            report.render_sarif(self.build_report()),
            report.render_sarif(self.build_report()),
        )

    def test_text_output_hides_and_shows_values(self):
        hidden = report.render_text(self.build_report(), report.Palette(False))
        self.assertIn("<hidden>", hidden)
        self.assertNotIn("report.pdf", hidden)
        shown = report.render_text(self.build_report(show_values=True), report.Palette(False))
        self.assertIn("report.pdf", shown)

    def test_text_has_no_ansi_when_palette_disabled(self):
        text = report.render_text(self.build_report(), report.Palette(False))
        self.assertNotIn("\x1b[", text)

    def test_palette_enabled_adds_ansi(self):
        text = report.render_text(self.build_report(), report.Palette(True))
        self.assertIn("\x1b[", text)

    def test_control_characters_are_escaped(self):
        requests = [
            sources.request_from_url(
                "https://a.test/?file=../../etc/passwd%1b[31mred%0aInjected",
                sources.SOURCE_URL,
                "--url",
            )
        ]
        result = detector.analyze_requests(
            requests, detector.AnalysisOptions(show_values=True)
        )
        plain = report.render_text(result, report.Palette(False))
        for rendered in (
            plain,
            report.render_json(result),
            report.render_csv(result),
            report.render_sarif(result),
        ):
            # No escape sequence from the *input* may survive into any format.
            self.assertNotIn("\x1b[31mred", rendered)
        # With colour disabled there must be no ANSI at all.
        self.assertNotIn("\x1b", plain)
        self.assertFalse(
            any(line.strip() == "Injected" for line in
                report.render_text(result, report.Palette(False)).splitlines())
        )

    def test_banner_contains_exact_links(self):
        banner = report.render_banner(report.Palette(False))
        for label, url in BANNER_LINKS:
            self.assertIn(banner_line(label), banner)


# ---------------------------------------------------------------------------
# Configuration
# ---------------------------------------------------------------------------
class TestConfig(unittest.TestCase):
    def test_valid_config(self):
        cfg = config.validate_payload(
            {"name_terms": ["download"], "ignore_params": ["image"], "min_score": 10}
        )
        self.assertEqual(cfg.name_terms, ["download"])
        self.assertEqual(cfg.ignore_params, ["image"])
        self.assertEqual(cfg.min_score, 10)

    def test_unknown_keys_rejected(self):
        with self.assertRaises(config.ConfigError):
            config.validate_payload({"regexes": [".*"]})

    def test_regex_like_terms_rejected(self):
        for term in ("(a+)+$", ".*", "a|b", "[a-z]"):
            with self.assertRaises(config.ConfigError, msg=term):
                config.validate_payload({"name_terms": [term]})

    def test_wrong_types_rejected(self):
        cases = (
            {"name_terms": "download"},
            {"name_terms": [1]},
            {"ignore_params": ["a", 2]},
            {"min_score": "high"},
            {"min_score": True},
            {"min_score": 101},
            {"max_decode_passes": 9},
            {"show_values": "yes"},
            [],
        )
        for payload in cases:
            with self.assertRaises(config.ConfigError, msg=str(payload)):
                config.validate_payload(payload)

    def test_term_length_limits(self):
        with self.assertRaises(config.ConfigError):
            config.validate_payload({"name_terms": ["x"]})
        with self.assertRaises(config.ConfigError):
            config.validate_payload({"name_terms": ["x" * 200]})

    def test_missing_file_and_invalid_json(self):
        with self.assertRaises(config.ConfigError):
            config.load_config("/definitely/not/here.json")
        path = write_temp(".json", "{not json")
        try:
            with self.assertRaises(config.ConfigError):
                config.load_config(path)
        finally:
            os.unlink(path)

    def test_load_valid_file(self):
        path = write_temp(".json", json.dumps(config.dump_example()))
        try:
            cfg = config.load_config(path)
        finally:
            os.unlink(path)
        self.assertIn("download", cfg.name_terms)
        self.assertEqual(cfg.source, path)

    def test_merge_ignore_deduplicates(self):
        cfg = config.Config(ignore_params=["image"])
        self.assertEqual(config.merge_ignore(["image", "config"], cfg), ["image", "config"])


# ---------------------------------------------------------------------------
# Malformed input
# ---------------------------------------------------------------------------
class TestMalformedInput(unittest.TestCase):
    def test_unreadable_file_raises(self):
        with self.assertRaises(sources.InputError):
            sources.load_file("/no/such/file.txt")

    def test_directory_raises(self):
        with tempfile.TemporaryDirectory() as tmp:
            with self.assertRaises(sources.InputError):
                sources.load_file(tmp, sources.INPUT_FORMAT_URLS)

    def test_binary_garbage_does_not_crash(self):
        path = write_temp(".har", b"\x00\x01\x02\xff", binary=True)
        try:
            with self.assertRaises(sources.HarError):
                sources.load_har(sources.read_text(path), "binary.har")
        finally:
            os.unlink(path)

    def test_huge_value_is_truncated(self):
        value = "a" * (sources.MAX_VALUE_CHARS + 5000)
        params = sources.query_parameters(f"file={value}")
        self.assertEqual(len(params[0].value), sources.MAX_VALUE_CHARS)

    def test_control_characters_are_stripped_from_input(self):
        result = sources.load_url_lines(
            ["https://a.test/?file=x\x1b[31m"], sources.SOURCE_FILE, "u.txt"
        )
        self.assertEqual(len(result.requests), 1)
        self.assertNotIn("\x1b", result.requests[0].url.raw)


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------
class TestCli(unittest.TestCase):
    def test_banner_on_every_start(self):
        code, out, err = run_inprocess("--url", "https://a.test/?file=x.pdf")
        self.assertEqual(code, cli.EXIT_OK)
        for label, url in BANNER_LINKS:
            self.assertIn(f"{label}: {url}", err)
        self.assertEqual(err.count("PathScope " + __version__), 1)

    def test_banner_suppressed(self):
        code, out, err = run_inprocess("--no-banner", "--url", "https://a.test/?q=1")
        self.assertNotIn("instagram.com", err)

    def test_help(self):
        result = run_cli("--help")
        self.assertEqual(result.returncode, 0)
        self.assertIn("usage:", result.stdout)
        self.assertIn("exit codes:", result.stdout)
        self.assertIn("https://buymeacoffee.com/mrdineshpathro", result.stdout)
        for label, url in BANNER_LINKS:
            self.assertIn(banner_line(label), result.stderr)

    def test_version(self):
        result = run_cli("--version")
        self.assertEqual(result.returncode, 0)
        self.assertIn(__version__, result.stdout)

    def test_single_url(self):
        result = run_cli("--no-banner", "--url", "https://example.test/view?file=report.pdf")
        self.assertEqual(result.returncode, 0)
        self.assertIn("file", result.stdout)
        self.assertIn("name-exact", result.stdout)
        self.assertIn("candidates for manual review", result.stdout.lower())
        self.assertNotIn("report.pdf", result.stdout)

    def test_show_values(self):
        result = run_cli(
            "--no-banner", "--show-values", "--url", "https://a.test/?file=report.pdf"
        )
        self.assertIn("report.pdf", result.stdout)

    def test_no_ansi_when_piped(self):
        result = run_cli("--no-banner", "--url", "https://a.test/?file=report.pdf")
        self.assertNotIn("\x1b[", result.stdout)
        self.assertNotIn("\x1b[", result.stderr)

    def test_json_shorthand(self):
        result = run_cli("--no-banner", "-q", "--json", "--url", "https://a.test/?file=a.pdf")
        payload = json.loads(result.stdout)
        self.assertEqual(payload["tool"], "PathScope")
        self.assertIsNone(payload["findings"][0]["value"])

    def test_format_flag_selects_output(self):
        for fmt in ("json", "csv", "sarif"):
            result = run_cli("--no-banner", "-q", "--format", fmt,
                             "--url", "https://a.test/?file=a.pdf")
            self.assertEqual(result.returncode, 0, fmt)
            if fmt != "csv":
                json.loads(result.stdout)

    def test_input_file(self):
        path = write_temp(
            ".txt",
            "\n".join(["", "# comment", "https://a.test/?file=one.pdf", "bad-url",
                       "https://b.test/?path=../../etc"]),
        )
        try:
            result = run_cli("--no-banner", "-i", path)
        finally:
            os.unlink(path)
        self.assertEqual(result.returncode, 0)
        self.assertIn("Analyzed 2 request(s)", result.stdout)
        self.assertIn("skipped malformed URL", result.stderr)

    def test_har_file_auto_detected(self):
        path = write_temp(".har", json.dumps(HAR_SAMPLE))
        try:
            result = run_cli("--no-banner", "-q", "--json", "-i", path)
        finally:
            os.unlink(path)
        payload = json.loads(result.stdout)
        # lang=en is now intentionally out of the vocabulary (ordinary i18n value).
        self.assertEqual(len(payload["findings"]), 3)
        locations = {f["location"] for f in payload["findings"]}
        self.assertIn("form", locations)
        self.assertIn("json", locations)
        self.assertIn("query", locations)

    def test_har_forced_format(self):
        path = write_temp(".json", json.dumps(HAR_SAMPLE))
        try:
            result = run_cli("--no-banner", "-q", "--format", "har", "-i", path)
        finally:
            os.unlink(path)
        self.assertEqual(result.returncode, 0)
        self.assertIn("Source", result.stdout)

    def test_stdin_urls(self):
        result = run_cli("--no-banner", "--json", stdin="https://a.test/?file=a.pdf\n")
        payload = json.loads(result.stdout)
        self.assertEqual(payload["findings"][0]["source_type"], "stdin")

    def test_stdin_har(self):
        result = run_cli("--no-banner", "-q", "--json", stdin=json.dumps(HAR_SAMPLE))
        payload = json.loads(result.stdout)
        self.assertEqual(payload["findings"][0]["source_type"], "har")

    def test_dash_input_reads_stdin(self):
        result = run_cli("--no-banner", "-q", "-i", "-", stdin="https://a.test/?file=x.pdf\n")
        self.assertEqual(result.returncode, 0)
        self.assertIn("file", result.stdout)

    def test_duplicate_requests_are_analyzed_once(self):
        stdin = "https://a.test/?file=x.pdf\nhttps://a.test/?file=x.pdf\n"
        result = run_cli("--no-banner", "-q", "--json", stdin=stdin)
        self.assertEqual(json.loads(result.stdout)["summary"]["requests_analyzed"], 1)

    def test_no_input_is_a_usage_error(self):
        result = run_cli("--no-banner", stdin="")
        self.assertEqual(result.returncode, cli.EXIT_USAGE)
        self.assertIn("no usable input", result.stderr)

    def test_missing_file_is_a_usage_error(self):
        result = run_cli("--no-banner", "-i", "/no/such/file.txt")
        self.assertEqual(result.returncode, cli.EXIT_USAGE)
        self.assertIn("cannot read input file", result.stderr)

    def test_invalid_har_is_a_usage_error(self):
        path = write_temp(".har", "not json")
        try:
            result = run_cli("--no-banner", "-i", path, "--format", "har")
        finally:
            os.unlink(path)
        self.assertEqual(result.returncode, cli.EXIT_USAGE)
        self.assertIn("not valid JSON", result.stderr)

    def test_invalid_config_is_a_usage_error(self):
        path = write_temp(".json", '{"name_terms": ["(a+)+$"]}')
        try:
            result = run_cli("--no-banner", "--config", path, "--url", "https://a.test/?file=x")
        finally:
            os.unlink(path)
        self.assertEqual(result.returncode, cli.EXIT_USAGE)
        self.assertIn("regular expressions", result.stderr)

    def test_config_terms_are_used(self):
        path = write_temp(".json", json.dumps({"name_terms": ["cdn_blob"]}))
        try:
            result = run_cli("--no-banner", "-q", "--json", "--config", path,
                             "--url", "https://a.test/?cdn_blob=/x")
        finally:
            os.unlink(path)
        payload = json.loads(result.stdout)
        self.assertEqual(payload["findings"][0]["rule"], "name-custom")

    def test_ignore_param_flag(self):
        result = run_cli(
            "--no-banner", "-q", "--json",
            "--ignore-param", "file", "--ignore-param", "down",
            "--url", "https://a.test/?file=/x&down=1&path=/y",
        )
        payload = json.loads(result.stdout)
        self.assertEqual([f["parameter"] for f in payload["findings"]], ["path"])

    def test_fail_on_findings(self):
        result = run_cli("--no-banner", "-q", "--fail-on-findings",
                         "--url", "https://a.test/?file=x.pdf")
        self.assertEqual(result.returncode, cli.EXIT_FINDINGS)
        result = run_cli("--no-banner", "-q", "--fail-on-findings",
                         "--url", "https://a.test/?q=hello")
        self.assertEqual(result.returncode, cli.EXIT_OK)

    def test_min_score_bounds(self):
        result = run_cli("--no-banner", "--min-score", "200", "--url", "https://a.test/?file=x")
        self.assertEqual(result.returncode, cli.EXIT_USAGE)
        result = run_cli("--no-banner", "-q", "--min-score", "0",
                         "--url", "https://a.test/?q=hello")
        self.assertEqual(result.returncode, 0)

    def test_quiet_suppresses_stderr_summary(self):
        result = run_cli("--no-banner", "-q", "--url", "https://a.test/?file=x.pdf")
        self.assertEqual(result.stderr.strip(), "")

    def test_url_with_encoded_ampersand(self):
        result = run_cli(
            "--no-banner", "-q", "--json",
            "--url", "https://a.test/?next=%2Fhome%3Ftab%3Dfiles&file=a.pdf",
        )
        payload = json.loads(result.stdout)
        self.assertEqual(payload["summary"]["parameters_analyzed"], 2)


# ---------------------------------------------------------------------------
# Safety
# ---------------------------------------------------------------------------
FORBIDDEN_MODULES = {
    "socket",
    "ssl",
    "http",
    "https",
    "urllib.request",
    "urllib3",
    "requests",
    "httpx",
    "aiohttp",
    "ftplib",
    "smtplib",
    "telnetlib",
    "subprocess",
    "multiprocessing",
    "paramiko",
    "dns",
    "scapy",
    "selenium",
}

ALLOWED_THIRD_PARTY = set()


def project_modules():
    for path in sorted((REPO_ROOT / "pathscope").glob("*.py")):
        yield path


class TestSafety(unittest.TestCase):
    def test_imports_are_standard_library_only(self):
        allowed_stdlib = {
            "__future__", "argparse", "csv", "dataclasses", "io", "json", "os",
            "re", "sys", "typing", "unicodedata", "urllib.parse", "collections",
            "pathlib", "textwrap", "xml", "xml.etree", "xml.etree.ElementTree",
            "base64", "copy", "hashlib", "html", "time", "math", "sqlite3",
            "zipfile", "curses", "platform", "shutil", "tempfile", "textwrap",
            "calendar", "shlex", "hmac", "secrets", "datetime", "fnmatch", "hashlib",
        }
        for path in project_modules():
            tree = ast.parse(path.read_text(encoding="utf-8"))
            for node in ast.walk(tree):
                if isinstance(node, ast.Import):
                    for alias in node.names:
                        root = alias.name.split(".")[0]
                        self.assertIn(root, {m.split(".")[0] for m in allowed_stdlib},
                                      f"{path.name}: {alias.name}")
                        self.assertNotIn(alias.name, FORBIDDEN_MODULES)
                elif isinstance(node, ast.ImportFrom) and node.module and node.level == 0:
                    root = node.module.split(".")[0]
                    self.assertIn(root, {m.split(".")[0] for m in allowed_stdlib},
                                  f"{path.name}: {node.module}")
                    self.assertNotIn(node.module, FORBIDDEN_MODULES)

    def test_no_network_modules_in_sys_modules_during_analysis(self):
        before = set(sys.modules)
        requests = [
            sources.request_from_url(
                "https://a.test/?file=../../etc/passwd&next=https://evil.test/x",
                sources.SOURCE_URL,
                "--url",
            )
        ]
        detector.analyze_requests(requests, detector.AnalysisOptions(show_values=True))
        report.render_json(detector.analyze_requests(requests, detector.AnalysisOptions()))
        new = set(sys.modules) - before
        self.assertFalse({m for m in new if m.split(".")[0] in {"socket", "http", "ssl"}})

    def test_sockets_are_never_used(self):
        def boom(*_args, **_kwargs):
            raise AssertionError("PathScope attempted a network operation")

        with mock.patch("socket.socket", side_effect=boom), \
             mock.patch("socket.create_connection", side_effect=boom), \
             mock.patch("socket.getaddrinfo", side_effect=boom):
            code, out, err = run_inprocess(
                "--no-banner", "-q", "--show-values",
                "--url", "https://a.test/?file=../../etc/passwd&url=https://evil.test/",
            )
        self.assertEqual(code, 0)
        self.assertIn("'..' path segment", out)

    def test_parameter_values_are_never_opened_as_files(self):
        """A value like /etc/passwd must not reach ``open``/``os.open``."""
        sentinel = "/etc/passwd"

        def guarded_open(file, *args, **kwargs):  # noqa: A002
            if isinstance(file, (str, bytes)) and sentinel in str(file):
                raise AssertionError(f"PathScope tried to open {file!r}")
            return real_open(file, *args, **kwargs)

        real_open = builtins.open
        real_os_open = os.open
        with mock.patch("builtins.open", side_effect=guarded_open), \
             mock.patch("os.open", side_effect=guarded_open):
            analysis = heuristics.analyze_parameter("file", sentinel)
        self.assertTrue(analysis.evidence)
        self.assertIs(os.open, real_os_open)

    def test_source_has_no_root_or_shell_calls(self):
        for path in project_modules():
            text = path.read_text(encoding="utf-8")
            for marker in ("os.geteuid", "os.seteuid", "setuid", "os.system(",
                           "shell=True", "sudo "):
                self.assertNotIn(marker, text, f"{path.name}: {marker}")

    def test_no_urllib_request_usage(self):
        for path in project_modules():
            text = path.read_text(encoding="utf-8")
            self.assertNotIn("urllib.request", text, path.name)
            self.assertNotIn("urlopen", text, path.name)


if __name__ == "__main__":
    unittest.main(verbosity=2)
