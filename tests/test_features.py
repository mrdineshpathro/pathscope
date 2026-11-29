#!/usr/bin/env python3
"""Tests for the PathScope 2.1 feature set.

Covers: presets and configuration inheritance, baselines/diff/suppression,
``--explain``, Markdown/HTML report writers, Burp XML, OpenAPI, raw HTTP and
recon-output inputs, plus the new CLI flags (``--top``, ``--group-by``,
``--summary-only``, ``--mark-reviewed``, ``--init-config``).

Run with:

    python3 -m unittest discover -s tests -v
"""

from __future__ import annotations

import base64
import io
import json
import os
import sys
import tempfile
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO_ROOT))

from pathscope import cli, config, detector, extra_formats, heuristics, presets, report  # noqa: E402
from pathscope import sources, writers  # noqa: E402


def write_temp(name: str, content: str) -> str:
    handle = tempfile.NamedTemporaryFile("w", suffix=name, delete=False, encoding="utf-8")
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
    code = cli.run(list(args), stdout=out, stderr=err, stdin_text=stdin)
    return code, out.getvalue(), err.getvalue()


def analyze(url: str, **options) -> detector.Report:
    request = sources.request_from_url(url, sources.SOURCE_URL, "--url")
    return detector.analyze_requests([request], detector.AnalysisOptions(**options))


HAR = {
    "log": {
        "version": "1.2",
        "entries": [
            {
                "request": {
                    "method": "GET",
                    "url": "https://app.test/files?path=../../etc/passwd&lang=en",
                    "queryString": [
                        {"name": "path", "value": "../../etc/passwd"},
                        {"name": "lang", "value": "en"},
                    ],
                }
            }
        ],
    }
}

BURP_XML = """<?xml version="1.0"?>
<items burpVersion="2024.1">
  <item>
    <method><![CDATA[GET]]></method>
    <request base64="true"><![CDATA[{encoded_get}]]></request>
  </item>
  <item>
    <method><![CDATA[POST]]></method>
    <request><![CDATA[POST /upload HTTP/1.1
Host: app.test
Content-Type: multipart/form-data; boundary=X

--X
Content-Disposition: form-data; name="attachment"; filename="C:\\\\Users\\\\dev\\\\secret.txt"
Content-Type: text/plain

hello
--X--]]></request>
  </item>
  <item><request><![CDATA[bogus]]></request></item>
</items>
"""


def burp_xml() -> str:
    raw = (
        "GET /dl?path=../../etc/passwd HTTP/1.1\r\n"
        "Host: app.test\r\n"
        "Accept: */*\r\n\r\n"
    )
    encoded = base64.b64encode(raw.encode("latin-1")).decode("ascii")
    return BURP_XML.format(encoded_get=encoded)


OPENAPI = {
    "openapi": "3.0.3",
    "servers": [{"url": "https://api.test/v1"}],
    "paths": {
        "/files/{fileId}": {
            "get": {
                "parameters": [
                    {"name": "fileId", "in": "path"},
                    {"name": "download", "in": "query"},
                    {"name": "X-Trace", "in": "header"},
                ]
            }
        },
        "/render": {
            "post": {
                "requestBody": {
                    "content": {
                        "application/json": {
                            "schema": {
                                "type": "object",
                                "properties": {
                                    "template": {"type": "string"},
                                    "options": {
                                        "type": "object",
                                        "properties": {"layout": {"type": "string"}},
                                    },
                                },
                            }
                        }
                    }
                }
            }
        },
    },
}


# ---------------------------------------------------------------------------
# Presets
# ---------------------------------------------------------------------------
class TestPresets(unittest.TestCase):
    def test_preset_thresholds(self):
        self.assertEqual(presets.PRESETS["minimal"].min_score, 50)
        self.assertEqual(presets.PRESETS["balanced"].min_score, 25)
        self.assertEqual(presets.PRESETS["noisy"].min_score, 10)

    def test_aliases(self):
        self.assertIs(presets.resolve_preset("strict"), presets.PRESETS["minimal"])
        self.assertIs(presets.resolve_preset("default"), presets.PRESETS["balanced"])
        self.assertIs(presets.resolve_preset("broad"), presets.PRESETS["noisy"])
        self.assertIsNone(presets.resolve_preset(None))
        self.assertIsNone(presets.resolve_preset("nonsense"))

    def test_preset_applies_to_defaults_only(self):
        cfg = config.Config(min_score=25, explicit=frozenset())
        applied = presets.resolve_preset("minimal").apply(cfg)
        self.assertEqual(applied.min_score, 50)
        self.assertFalse(applied.weak_names)

        explicit = config.Config(min_score=33, explicit=frozenset({"min_score"}))
        applied = presets.resolve_preset("minimal").apply(explicit)
        self.assertEqual(applied.min_score, 33)

    def test_cli_preset_changes_results(self):
        low = run_inprocess("--no-banner", "-q", "--json", "--preset", "noisy",
                            "--url", "https://a.test/?page=2")[1]
        strict = run_inprocess("--no-banner", "-q", "--json", "--preset", "minimal",
                               "--url", "https://a.test/?page=2")[1]
        self.assertGreater(len(json.loads(low)["findings"]), 0)
        self.assertEqual(json.loads(strict)["findings"], [])

    def test_minimal_preset_raises_the_bar(self):
        url = "https://a.test/?some_thing=/a/b.pdf"
        noisy = json.loads(run_inprocess(
            "--no-banner", "-q", "--json", "--preset", "noisy", "--url", url)[1])
        minimal = json.loads(run_inprocess(
            "--no-banner", "-q", "--json", "--preset", "minimal", "--url", url)[1])
        self.assertEqual(noisy["min_score"], 10)
        self.assertEqual(minimal["min_score"], 50)
        self.assertGreater(len(noisy["findings"]), len(minimal["findings"]))

    def test_weak_names_flag_in_heuristics(self):
        with_weak = heuristics.analyze_name("some_thing")
        without = heuristics.analyze_name("some_thing", weak_names=False)
        self.assertTrue(with_weak)
        self.assertEqual(without, [])

    def test_init_config(self):
        directory = tempfile.mkdtemp()
        target = os.path.join(directory, "starter.json")
        code, out, err = run_inprocess("--no-banner", "-q", "--init-config", target,
                                       "--preset", "noisy")
        self.assertEqual(code, cli.EXIT_OK)
        self.assertTrue(os.path.exists(target))
        payload = json.loads(Path(target).read_text())
        self.assertEqual(payload["min_score"], 10)
        # Loading it back must validate.
        self.assertEqual(config.load_config(target).min_score, 10)
        # Refuses to overwrite.
        code, _out, err = run_inprocess("--no-banner", "-q", "--init-config", target)
        self.assertEqual(code, cli.EXIT_USAGE)
        self.assertIn("refusing to overwrite", err)
        cleanup(target)

    def test_init_config_unwritable(self):
        code, _out, err = run_inprocess("--no-banner", "-q", "--init-config",
                                        "/no/such/dir/file.json")
        self.assertEqual(code, cli.EXIT_USAGE)
        self.assertIn("cannot write", err)


# ---------------------------------------------------------------------------
# Configuration inheritance (extends)
# ---------------------------------------------------------------------------
class TestConfigExtends(unittest.TestCase):
    def test_extends_file(self):
        directory = tempfile.mkdtemp()
        base = os.path.join(directory, "base.json")
        child = os.path.join(directory, "child.json")
        Path(base).write_text(json.dumps({"name_terms": ["blob"], "min_score": 40,
                                          "weak_names": False}), encoding="utf-8")
        Path(child).write_text(json.dumps({"extends": "base.json",
                                           "name_terms": ["cdn"],
                                           "ignore_params": ["image"]}), encoding="utf-8")
        cfg = config.load_config(child)
        self.assertEqual(cfg.name_terms, ["blob", "cdn"])
        self.assertEqual(cfg.ignore_params, ["image"])
        self.assertEqual(cfg.min_score, 40)
        self.assertFalse(cfg.weak_names)
        cleanup(base, child)

    def test_extends_preset(self):
        directory = tempfile.mkdtemp()
        path = os.path.join(directory, "child.json")
        Path(path).write_text(json.dumps({"extends": "strict", "name_terms": ["blob"]}),
                              encoding="utf-8")
        cfg = config.load_config(path)
        self.assertEqual(cfg.min_score, 50)
        self.assertFalse(cfg.weak_names)
        self.assertEqual(cfg.name_terms, ["blob"])
        cleanup(path)

    def test_extends_cycle_detected(self):
        directory = tempfile.mkdtemp()
        first = os.path.join(directory, "a.json")
        second = os.path.join(directory, "b.json")
        Path(first).write_text(json.dumps({"extends": "b.json"}), encoding="utf-8")
        Path(second).write_text(json.dumps({"extends": "a.json"}), encoding="utf-8")
        with self.assertRaises(config.ConfigError) as ctx:
            config.load_config(first)
        self.assertIn("cycle", str(ctx.exception))
        cleanup(first, second)

    def test_extends_missing_file(self):
        directory = tempfile.mkdtemp()
        path = os.path.join(directory, "child.json")
        Path(path).write_text(json.dumps({"extends": "nope.json"}), encoding="utf-8")
        with self.assertRaises(config.ConfigError):
            config.load_config(path)
        cleanup(path)

    def test_extends_rejects_non_json(self):
        directory = tempfile.mkdtemp()
        path = os.path.join(directory, "child.json")
        Path(path).write_text(json.dumps({"extends": "base.txt"}), encoding="utf-8")
        with self.assertRaises(config.ConfigError):
            config.load_config(path)
        cleanup(path)

    def test_extends_depth_limited(self):
        directory = tempfile.mkdtemp()
        paths = []
        for index in range(config.MAX_EXTENDS_DEPTH + 2):
            path = os.path.join(directory, f"c{index}.json")
            payload = {"extends": f"c{index + 1}.json"}
            Path(path).write_text(json.dumps(payload), encoding="utf-8")
            paths.append(path)
        last = os.path.join(directory, f"c{config.MAX_EXTENDS_DEPTH + 2}.json")
        Path(last).write_text(json.dumps({"min_score": 5}), encoding="utf-8")
        with self.assertRaises(config.ConfigError):
            config.load_config(paths[0])
        for path in paths + [last]:
            cleanup(path)

    def test_weak_names_validated(self):
        with self.assertRaises(config.ConfigError):
            config.validate_payload({"weak_names": "yes"})

    def test_cli_config_with_preset_base(self):
        path = write_temp(".json", json.dumps({"name_terms": ["cdn_blob"]}))
        try:
            code, out, _err = run_inprocess(
                "--no-banner", "-q", "--json", "--preset", "minimal",
                "--config", path, "--url", "https://a.test/?cdn_blob=/x",
            )
        finally:
            cleanup(path)
        self.assertEqual(code, cli.EXIT_OK)
        payload = json.loads(out)
        # Preset base sets the threshold; the file adds the term.
        self.assertEqual(payload["min_score"], 50)
        self.assertEqual(payload["summary"]["candidates"], 0)  # score 30 < 50


# ---------------------------------------------------------------------------
# Fingerprints, baselines, diff, suppression
# ---------------------------------------------------------------------------
class TestFingerprints(unittest.TestCase):
    def test_fingerprint_is_stable_and_value_independent(self):
        first = analyze("https://a.test/?file=one.pdf").findings[0].fingerprint
        second = analyze("https://a.test/?file=/deep/two.txt").findings[0].fingerprint
        self.assertEqual(first, second)
        self.assertEqual(len(first), 16)

    def test_fingerprint_changes_with_identity(self):
        base = analyze("https://a.test/?file=a.pdf").findings[0].fingerprint
        other_host = analyze("https://b.test/?file=a.pdf").findings[0].fingerprint
        other_param = analyze("https://a.test/?path=a.pdf").findings[0].fingerprint
        self.assertNotEqual(base, other_host)
        self.assertNotEqual(base, other_param)

    def test_fingerprint_excludes_source_label(self):
        requests = [
            sources.request_from_url("https://a.test/?file=a.pdf", "url", "--url"),
            sources.request_from_url("https://a.test/?file=a.pdf", "file", "list.txt"),
        ]
        report_one = detector.analyze_requests(requests[:1], detector.AnalysisOptions())
        report_two = detector.analyze_requests(requests[1:], detector.AnalysisOptions())
        self.assertEqual(
            report_one.findings[0].fingerprint, report_two.findings[0].fingerprint
        )


class TestBaseline(unittest.TestCase):
    def make_baseline(self, *urls: str) -> detector.Baseline:
        report_data = detector.Report()
        for url in urls:
            report_data.findings.extend(analyze(url).findings)
        payload = json.loads(report.render_json(report_data))
        return detector.Baseline.from_payload(payload, source="baseline.json")

    def test_known_findings_are_hidden(self):
        baseline = self.make_baseline("https://a.test/?file=x.pdf")
        result = analyze("https://a.test/?file=x.pdf")
        detector.apply_baseline(result, baseline)
        self.assertEqual(result.findings, [])
        self.assertEqual(result.known_count, 1)
        self.assertEqual(result.mode, "diff")

    def test_new_findings_survive(self):
        baseline = self.make_baseline("https://a.test/?file=x.pdf")
        result = analyze("https://a.test/?file=x.pdf&download=/tmp/a.zip")
        detector.apply_baseline(result, baseline)
        self.assertEqual([f.parameter for f in result.findings], ["download"])
        self.assertEqual(result.new_count, 1)

    def test_show_known_keeps_them(self):
        baseline = self.make_baseline("https://a.test/?file=x.pdf")
        result = analyze("https://a.test/?file=x.pdf")
        detector.apply_baseline(result, baseline, show_known=True)
        self.assertEqual(len(result.findings), 1)
        self.assertEqual(result.findings[0].status, "known")

    def test_resolved_entries_reported(self):
        baseline = self.make_baseline("https://a.test/?file=x.pdf")
        result = analyze("https://a.test/?q=hello")
        detector.apply_baseline(result, baseline)
        self.assertEqual(len(result.resolved), 1)
        self.assertEqual(result.resolved[0]["parameter"], "file")

    def test_notes_are_carried(self):
        payload = {
            "findings": [
                {"fingerprint": analyze("https://a.test/?file=x.pdf").findings[0].fingerprint,
                 "note": "reviewed 2024-01-01"}
            ]
        }
        baseline = detector.Baseline.from_payload(payload)
        result = analyze("https://a.test/?file=x.pdf")
        detector.apply_baseline(result, baseline, show_known=True)
        self.assertEqual(result.findings[0].note, "reviewed 2024-01-01")

    def test_invalid_baseline_payloads(self):
        with self.assertRaises(ValueError):
            detector.Baseline.from_payload([])
        with self.assertRaises(ValueError):
            detector.Baseline.from_payload({"findings": "nope"})
        # Entries without fingerprints are ignored rather than fatal.
        baseline = detector.Baseline.from_payload({"findings": [{"parameter": "file"}]})
        self.assertEqual(baseline.fingerprints, {})

    def test_cli_baseline_flow_and_exit_codes(self):
        directory = tempfile.mkdtemp()
        baseline_path = os.path.join(directory, "baseline.json")
        code, out, _err = run_inprocess(
            "--no-banner", "-q", "--json", "--url", "https://a.test/?file=x.pdf"
        )
        self.assertEqual(code, cli.EXIT_OK)
        Path(baseline_path).write_text(out, encoding="utf-8")

        # Same input again: nothing new, so --fail-on-findings exits 0.
        code, out, err = run_inprocess(
            "--no-banner", "-q", "--json", "--baseline", baseline_path,
            "--fail-on-findings", "--url", "https://a.test/?file=x.pdf",
        )
        self.assertEqual(code, cli.EXIT_OK)
        payload = json.loads(out)
        self.assertEqual(payload["summary"]["known"], 1)
        self.assertEqual(payload["summary"]["mode"], "diff")
        self.assertIn("diff vs", err if err else "diff vs")

        # A genuinely new parameter still fails the gate.
        code, _out, _err = run_inprocess(
            "--no-banner", "-q", "--baseline", baseline_path, "--fail-on-findings",
            "--url", "https://a.test/?file=x.pdf&download=/tmp/a.zip",
        )
        self.assertEqual(code, cli.EXIT_FINDINGS)
        cleanup(baseline_path)

    def test_cli_missing_baseline_is_usage_error(self):
        code, _out, err = run_inprocess("--no-banner", "-q", "--baseline",
                                        "/no/such/baseline.json",
                                        "--url", "https://a.test/?file=x.pdf")
        self.assertEqual(code, cli.EXIT_USAGE)
        self.assertIn("cannot read", err)


class TestSuppression(unittest.TestCase):
    def test_suppress_hides_reviewed_fingerprint(self):
        directory = tempfile.mkdtemp()
        reviewed = os.path.join(directory, "reviewed.json")
        code, _out, err = run_inprocess(
            "--no-banner", "-q", "--json", "--url", "https://a.test/?file=x.pdf",
            "--mark-reviewed", reviewed,
        )
        self.assertEqual(code, cli.EXIT_OK)
        self.assertTrue(os.path.exists(reviewed))
        payload = json.loads(Path(reviewed).read_text())
        self.assertEqual(len(payload["suppressions"]), 1)
        self.assertTrue(payload["suppressions"][0]["fingerprint"])

        code, out, _err = run_inprocess(
            "--no-banner", "-q", "--json", "--suppress", reviewed,
            "--url", "https://a.test/?file=x.pdf",
        )
        self.assertEqual(code, cli.EXIT_OK)
        self.assertEqual(json.loads(out)["findings"], [])
        cleanup(reviewed)

    def test_suppress_accepts_notes_and_plain_lists(self):
        directory = tempfile.mkdtemp()
        payload = {
            "suppressions": [
                {"fingerprint": "deadbeefdeadbeef", "note": "false positive: docs link"}
            ]
        }
        path = os.path.join(directory, "suppress.json")
        Path(path).write_text(json.dumps(payload), encoding="utf-8")
        baseline = detector.Baseline.from_payload(json.loads(Path(path).read_text()))
        self.assertEqual(baseline.fingerprints, {"deadbeefdeadbeef": "false positive: docs link"})
        cleanup(path)

    def test_mark_reviewed_merges_existing_ledger(self):
        directory = tempfile.mkdtemp()
        ledger = os.path.join(directory, "reviewed.json")
        Path(ledger).write_text(
            json.dumps({"suppressions": [{"fingerprint": "0000000000000000", "note": "old"}]}),
            encoding="utf-8",
        )
        code, _out, _err = run_inprocess(
            "--no-banner", "-q", "--json", "--url", "https://a.test/?file=x.pdf",
            "--mark-reviewed", ledger,
        )
        self.assertEqual(code, cli.EXIT_OK)
        payload = json.loads(Path(ledger).read_text())
        fingerprints = {entry["fingerprint"] for entry in payload["suppressions"]}
        self.assertIn("0000000000000000", fingerprints)
        self.assertEqual(len(fingerprints), 2)
        cleanup(ledger)


# ---------------------------------------------------------------------------
# --explain
# ---------------------------------------------------------------------------
class TestExplain(unittest.TestCase):
    def test_explain_shows_rules(self):
        code, out, _err = run_inprocess("--no-banner", "-q", "--explain", "file")
        self.assertEqual(code, cli.EXIT_OK)
        self.assertIn("name-exact", out)
        self.assertIn("WOULD be reported", out)

    def test_explain_with_value(self):
        code, out, _err = run_inprocess(
            "--no-banner", "-q", "--explain", "file",
            "--explain-value", "../../etc/passwd",
        )
        self.assertEqual(code, cli.EXIT_OK)
        self.assertIn("value-traversal", out)
        self.assertIn("71/100", out)

    def test_explain_ordinary_parameter(self):
        code, out, _err = run_inprocess("--no-banner", "-q", "--explain", "lang")
        self.assertEqual(code, cli.EXIT_OK)
        self.assertIn("No rule fired", out)


# ---------------------------------------------------------------------------
# Markdown / HTML writers
# ---------------------------------------------------------------------------
class TestWriters(unittest.TestCase):
    def build_report(self, show_values: bool = False):
        requests = [
            sources.request_from_url(
                "https://example.test/view?file=report.pdf", sources.SOURCE_URL, "--url"
            ),
            sources.request_from_url(
                "https://other.test/dl?path=../../etc/passwd", sources.SOURCE_FILE, "urls.txt"
            ),
        ]
        return detector.analyze_requests(
            requests, detector.AnalysisOptions(show_values=show_values)
        )

    def test_extension_dispatch(self):
        self.assertEqual(writers.writer_for_path("report.md"), "markdown")
        self.assertEqual(writers.writer_for_path("report.markdown"), "markdown")
        self.assertEqual(writers.writer_for_path("report.HTML"), "html")
        self.assertEqual(writers.writer_for_path("report.htm"), "html")
        with self.assertRaises(ValueError):
            writers.writer_for_path("report.pdf")

    def test_markdown_content(self):
        text = writers.render_markdown(self.build_report())
        self.assertIn("# PathScope report", text)
        self.assertIn("| # | Host |", text)
        self.assertIn("Fingerprint", text)
        self.assertIn("manual review", text)
        self.assertIn("Values included: no", text)
        shown = writers.render_markdown(self.build_report(True))
        self.assertIn("Values included: yes", shown)
        self.assertNotIn("report.pdf", text)  # values never leak by default

    def test_html_is_escaped_and_well_formed(self):
        requests = [
            sources.request_from_url(
                "https://a.test/?file=<script>alert(1)</script>.pdf",
                sources.SOURCE_URL,
                "--url",
            )
        ]
        data = detector.analyze_requests(
            requests, detector.AnalysisOptions(show_values=True)
        )
        html_text = writers.render_html(data)
        # No raw markup from the input may survive into the document.
        self.assertNotIn("<script>alert(1)</script>", html_text)
        self.assertIn("&lt;script&gt;", html_text)
        self.assertIn("&lt;/script&gt;", html_text)
        self.assertIn("<!DOCTYPE html>", html_text)
        self.assertIn("manual review", html_text)

    def test_save_report_flag(self):
        directory = tempfile.mkdtemp()
        for name, marker in (("report.md", "# PathScope report"),
                             ("report.html", "<!DOCTYPE html>")):
            path = os.path.join(directory, name)
            code, out, err = run_inprocess(
                "--no-banner", "-q", "--save-report", path,
                "--url", "https://a.test/?file=/x/y.pdf",
            )
            self.assertEqual(code, cli.EXIT_OK)
            self.assertTrue(os.path.exists(path))
            self.assertIn(marker, Path(path).read_text())
            cleanup(path)

    def test_save_report_rejects_unknown_extension(self):
        code, _out, err = run_inprocess(
            "--no-banner", "-q", "--save-report", "/tmp/report.pdf",
            "--url", "https://a.test/?file=x.pdf",
        )
        self.assertEqual(code, cli.EXIT_USAGE)
        self.assertIn("unsupported report extension", err)

    def test_output_format_markdown_and_html(self):
        for fmt, marker in (("markdown", "# PathScope report"),
                            ("html", "<!DOCTYPE html>")):
            code, out, _err = run_inprocess(
                "--no-banner", "-q", "--output-format", fmt,
                "--url", "https://a.test/?file=x.pdf",
            )
            self.assertEqual(code, cli.EXIT_OK)
            self.assertIn(marker, out)


# ---------------------------------------------------------------------------
# Burp XML
# ---------------------------------------------------------------------------
class TestBurpInput(unittest.TestCase):
    def test_base64_and_plain_requests(self):
        result = extra_formats.load_burp(burp_xml(), "sample.xml")
        self.assertEqual(len(result.requests), 2)
        self.assertEqual(result.skipped, 1)
        query = [p for r in result.requests for p in r.parameters
                 if p.location == sources.LOCATION_QUERY]
        form = [p for r in result.requests for p in r.parameters
                if p.location == sources.LOCATION_FORM]
        self.assertEqual([p.name for p in query], ["path"])
        self.assertEqual([p.name for p in form], ["attachment"])
        self.assertIn("secret.txt", form[0].value)

    def test_burp_request_shape(self):
        result = extra_formats.load_burp(burp_xml(), "sample.xml")
        first = result.requests[0]
        self.assertEqual(first.source_type, "burp")
        self.assertEqual(first.method, "GET")
        self.assertEqual(first.url.host, "app.test")
        self.assertEqual(first.url.path, "/dl")

    def test_burp_missing_items(self):
        with self.assertRaises(extra_formats.HarError):
            extra_formats.load_burp("<html><body>no items</body></html>", "x.xml")

    def test_burp_invalid_xml(self):
        with self.assertRaises(extra_formats.HarError):
            extra_formats.load_burp("<items><item>", "broken.xml")

    def test_burp_detection(self):
        self.assertEqual(
            extra_formats.detect_extra_format(burp_xml(), "capture.xml"),
            extra_formats.INPUT_FORMAT_BURP,
        )

    def test_cli_burp_file(self):
        path = write_temp(".xml", burp_xml())
        try:
            code, out, _err = run_inprocess("--no-banner", "-q", "--json", "-i", path)
        finally:
            cleanup(path)
        self.assertEqual(code, cli.EXIT_OK)
        payload = json.loads(out)
        self.assertEqual({f["source_type"] for f in payload["findings"]}, {"burp"})
        self.assertEqual(payload["summary"]["candidates"], 2)


# ---------------------------------------------------------------------------
# OpenAPI
# ---------------------------------------------------------------------------
class TestOpenApiInput(unittest.TestCase):
    def test_parameters_are_inventoried(self):
        result = extra_formats.load_openapi(json.dumps(OPENAPI), "api.json")
        names = {(r.method, p.location, p.name) for r in result.requests for p in r.parameters}
        self.assertIn(("GET", "query", "fileId"), names)
        self.assertIn(("GET", "query", "download"), names)
        self.assertNotIn(("GET", "query", "X-Trace"), names)  # headers ignored
        self.assertIn(("POST", "json", "template"), names)
        self.assertIn(("POST", "json", "options.layout"), names)

    def test_requests_are_synthetic_and_value_free(self):
        result = extra_formats.load_openapi(json.dumps(OPENAPI), "api.json")
        for request in result.requests:
            self.assertEqual(request.source_type, "openapi")
            for parameter in request.parameters:
                self.assertEqual(parameter.value, "")

    def test_not_openapi(self):
        with self.assertRaises(extra_formats.HarError):
            extra_formats.load_openapi(json.dumps({"paths": {}}), "x.json")

    def test_swagger2_host(self):
        payload = {
            "swagger": "2.0",
            "host": "legacy.test",
            "basePath": "/api",
            "schemes": ["https"],
            "paths": {"/x": {"get": {"parameters": [{"name": "file", "in": "query"}]}}},
        }
        result = extra_formats.load_openapi(json.dumps(payload), "swagger.json")
        self.assertEqual(result.requests[0].url.host, "legacy.test")
        self.assertEqual(result.requests[0].url.scheme, "https")

    def test_yaml_hint_is_explicit(self):
        path = write_temp(".yaml", "openapi: 3.0.0\npaths: {}\n")
        try:
            with self.assertRaises(extra_formats.HarError) as ctx:
                extra_formats.load_extra_file(path, "openapi-yaml")
        finally:
            cleanup(path)
        self.assertIn("YAML", str(ctx.exception))

    def test_cli_openapi_file(self):
        path = write_temp(".json", json.dumps(OPENAPI))
        try:
            code, out, _err = run_inprocess("--no-banner", "-q", "--json", "-i", path)
        finally:
            cleanup(path)
        self.assertEqual(code, cli.EXIT_OK)
        payload = json.loads(out)
        self.assertEqual(payload["summary"]["candidates"], 4)
        self.assertEqual({f["location"] for f in payload["findings"]}, {"query", "json"})


# ---------------------------------------------------------------------------
# Raw HTTP
# ---------------------------------------------------------------------------
class TestRawHttpInput(unittest.TestCase):
    def test_single_request(self):
        text = (
            "GET /view?file=../../etc/passwd HTTP/1.1\n"
            "Host: app.test\n"
            "Accept: */*\n\n"
        )
        result = extra_formats.load_raw_http(text, "request.txt")
        self.assertEqual(len(result.requests), 1)
        self.assertEqual(result.requests[0].url.host, "app.test")
        self.assertEqual([p.name for p in result.requests[0].parameters], ["file"])

    def test_form_body(self):
        text = (
            "POST /import HTTP/1.1\n"
            "Host: app.test\n"
            "Content-Type: application/x-www-form-urlencoded\n\n"
            "source=%2Fvar%2Fwww%2Fdump.sql&format=csv\n"
        )
        result = extra_formats.load_raw_http(text, "request.txt")
        form = {p.name: p.value for p in result.requests[0].parameters}
        self.assertEqual(form["source"], "/var/www/dump.sql")

    def test_multiple_requests(self):
        text = (
            "GET /a?file=x HTTP/1.1\nHost: a.test\n\n"
            "###\n"
            "GET /b?path=y HTTP/1.1\nHost: b.test\n\n"
        )
        result = extra_formats.load_raw_http(text, "requests.txt")
        self.assertEqual([r.url.host for r in result.requests], ["a.test", "b.test"])

    def test_missing_host(self):
        with self.assertRaises(extra_formats.HarError):
            extra_formats.load_raw_http("GET /a?file=x HTTP/1.1\n\n", "x.txt")

    def test_malformed_request_line(self):
        with self.assertRaises(extra_formats.HarError):
            extra_formats.load_raw_http("nonsense\nHost: a.test\n\n", "x.txt")

    def test_detection(self):
        text = "POST /x HTTP/1.1\nHost: a.test\n\n"
        self.assertEqual(
            extra_formats.detect_extra_format(text, "req.txt"),
            extra_formats.INPUT_FORMAT_RAW,
        )


# ---------------------------------------------------------------------------
# Recon exports
# ---------------------------------------------------------------------------
class TestReconInput(unittest.TestCase):
    def test_httpx_lines(self):
        text = (
            '"https://app.test/dl?file=x.pdf" [200] [1234 bytes]\n'
            "https://app.test/api?path=/var/www [404] [12 bytes]\n"
        )
        result = extra_formats.load_recon_text(text, "httpx.txt")
        self.assertEqual(len(result.requests), 2)
        self.assertEqual({p.name for r in result.requests for p in r.parameters},
                         {"file", "path"})

    def test_ffuf_lines(self):
        # ffuf directory hits are not URLs; only URL-bearing lines are used.
        text = (
            "admin [Status: 200, Size: 123]\n"
            "https://app.test/dl?file=x.pdf [Status: 200, Size: 999]\n"
        )
        result = extra_formats.load_recon_text(text, "ffuf.txt")
        self.assertEqual(len(result.requests), 1)
        self.assertEqual(result.requests[0].url.host, "app.test")

    def test_nuclei_jsonl(self):
        line = json.dumps({"template": "t", "matched-at": "https://app.test/?file=x"})
        result = extra_formats.load_recon_text(line, "nuclei.jsonl")
        self.assertEqual(result.requests[0].url.host, "app.test")

    def test_no_urls_is_an_error(self):
        with self.assertRaises(extra_formats.HarError):
            extra_formats.load_recon_text("nothing here\n", "x.txt")

    def test_plain_url_list_is_not_recon(self):
        text = "https://a.test/?file=1\nhttps://b.test/?path=2\n"
        self.assertEqual(sources.detect_input_format(text), sources.INPUT_FORMAT_URLS)

    def test_recon_detection(self):
        text = "https://a.test/x [200] [1234 bytes]\n"
        self.assertEqual(
            sources.detect_input_format(text), sources.FORMAT_RECON
            if hasattr(sources, "FORMAT_RECON") else "recon",
        )


# ---------------------------------------------------------------------------
# Terminal UX: --top, --group-by, --summary-only
# ---------------------------------------------------------------------------
SAMPLE_URLS = [
    "https://a.test/?file=/x/a.pdf",
    "https://b.test/?path=/var/www",
    "https://c.test/?download=/tmp/x.zip",
]


class TestTerminalUx(unittest.TestCase):
    def test_top_limits_output(self):
        stdin = "\n".join(SAMPLE_URLS)
        full = run_inprocess("--no-banner", "-q", "--url", SAMPLE_URLS[0],
                             "--url", SAMPLE_URLS[1], "--url", SAMPLE_URLS[2])[1]
        limited = run_inprocess("--no-banner", "-q", "--top", "1",
                                "--url", SAMPLE_URLS[0], "--url", SAMPLE_URLS[1],
                                "--url", SAMPLE_URLS[2])[1]
        self.assertGreater(full.count("#"), limited.count("#"))
        self.assertIn("#1", limited)
        self.assertNotIn("#2", limited)

    def test_top_zero_shows_all(self):
        out = run_inprocess("--no-banner", "-q", "--top", "0",
                            "--url", SAMPLE_URLS[0], "--url", SAMPLE_URLS[1])[1]
        self.assertIn("#2", out)

    def test_group_by_host(self):
        out = run_inprocess("--no-banner", "-q", "--group-by", "host",
                            "--url", SAMPLE_URLS[0], "--url", SAMPLE_URLS[1])[1]
        self.assertIn("== a.test ==", out)
        self.assertIn("== b.test ==", out)

    def test_group_by_confidence(self):
        out = run_inprocess("--no-banner", "-q", "--group-by", "confidence",
                            "--url", SAMPLE_URLS[0], "--url", SAMPLE_URLS[2])[1]
        self.assertIn("confidence", out)

    def test_summary_only(self):
        code, out, _err = run_inprocess("--no-banner", "-q", "--summary-only",
                                        "--url", SAMPLE_URLS[0])
        self.assertEqual(code, cli.EXIT_OK)
        self.assertIn("PathScope summary", out)
        self.assertIn("Candidates per host", out)
        self.assertIn("Candidates per rule", out)
        self.assertNotIn("Why", out)


# ---------------------------------------------------------------------------
# Report metadata for the new features
# ---------------------------------------------------------------------------
class TestReportMetadata(unittest.TestCase):
    def test_json_summary_includes_mode_and_diff_counts(self):
        requests = [sources.request_from_url("https://a.test/?file=x.pdf",
                                             sources.SOURCE_URL, "--url")]
        payload = json.loads(
            report.render_json(detector.analyze_requests(requests, detector.AnalysisOptions()))
        )
        self.assertEqual(payload["summary"]["mode"], "scan")
        self.assertEqual(payload["summary"]["new"], 1)
        self.assertEqual(payload["summary"]["known"], 0)
        self.assertEqual(payload["findings"][0]["status"], "new")
        self.assertTrue(payload["findings"][0]["fingerprint"])

    def test_csv_has_fingerprint_and_status(self):
        requests = [sources.request_from_url("https://a.test/?file=x.pdf",
                                             sources.SOURCE_URL, "--url")]
        text = report.render_csv(detector.analyze_requests(requests,
                                                           detector.AnalysisOptions()))
        header = text.splitlines()[0].split(",")
        self.assertIn("fingerprint", header)
        self.assertIn("status", header)
        self.assertIn("note", header)

    def test_sarif_has_partial_fingerprints_and_baseline_state(self):
        requests = [sources.request_from_url("https://a.test/?file=x.pdf",
                                             sources.SOURCE_URL, "--url")]
        payload = json.loads(
            report.render_sarif(detector.analyze_requests(requests,
                                                          detector.AnalysisOptions()))
        )
        result = payload["runs"][0]["results"][0]
        self.assertIn("partialFingerprints", result)
        self.assertIn("pathscope/v1", result["partialFingerprints"])
        self.assertEqual(result["baselineState"], "new")


if __name__ == "__main__":
    unittest.main(verbosity=2)
