#!/usr/bin/env python3
"""Unit tests for PathScope.

Run with:
    python3 -m unittest discover -s tests -v
or:
    python3 tests/test_path_detector.py

The tests are split into four groups:
  1. heuristic unit tests (names, values, extensions),
  2. URL parsing / analysis tests (repeats, encoding, masking),
  3. input handling tests (files, blank lines, duplicates),
  4. end-to-end CLI tests, including safety guarantees.

Everything runs offline: PathScope never opens a socket, and one test proves it.
"""

from __future__ import annotations

import ast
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

import path_detector as pd  # noqa: E402  (path setup must happen first)

BANNER_LINKS = (
    ("GitHub", "https://github.com/mrdineshpathro"),
    ("Instagram", "https://www.instagram.com/mr_dineshpatro"),
    ("Support", "https://buymeacoffee.com/mrdineshpathro"),
)


def run_cli(*args: str, stdin: str = "", timeout: int = 30) -> subprocess.CompletedProcess:
    """Run the real CLI as a subprocess (no TTY, so no colour)."""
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


# ---------------------------------------------------------------------------
# 1. Heuristic unit tests
# ---------------------------------------------------------------------------
class TestTokenizeName(unittest.TestCase):
    def test_snake_case(self):
        self.assertEqual(pd.tokenize_name("file_path"), ["file", "path"])

    def test_kebab_case(self):
        self.assertEqual(pd.tokenize_name("user-file-name"), ["user", "file", "name"])

    def test_camel_case(self):
        self.assertEqual(pd.tokenize_name("fileName"), ["file", "name"])

    def test_pascal_case(self):
        self.assertEqual(pd.tokenize_name("DownloadFile"), ["download", "file"])

    def test_mixed_noise(self):
        self.assertEqual(pd.tokenize_name("  TEMPLATE__id "), ["template", "id"])

    def test_empty(self):
        self.assertEqual(pd.tokenize_name(""), [])


class TestAnalyzeName(unittest.TestCase):
    def test_strong_keyword(self):
        analysis = pd.analyze_name("file")
        self.assertGreaterEqual(analysis.score, 30)
        self.assertEqual(analysis.keyword, "file")

    def test_compound_keyword(self):
        analysis = pd.analyze_name("basepath")
        self.assertGreaterEqual(analysis.score, 25)

    def test_camel_compound(self):
        analysis = pd.analyze_name("downloadFile")
        self.assertGreaterEqual(analysis.score, 35)

    def test_prefix_match(self):
        analysis = pd.analyze_name("filedata")
        self.assertIsNotNone(analysis.reason)
        self.assertGreater(analysis.score, 0)

    def test_generic_name_is_not_a_keyword(self):
        analysis = pd.analyze_name("image")
        self.assertTrue(analysis.generic)
        self.assertEqual(analysis.score, 0)
        self.assertIsNone(analysis.reason)

    def test_unrelated_simple_name(self):
        analysis = pd.analyze_name("q")
        self.assertEqual(analysis.score, 0)

    def test_weak_multipart_name(self):
        analysis = pd.analyze_name("some_thing")
        self.assertTrue(analysis.weak)
        self.assertLess(analysis.score, 15)

    def test_unrelated_name_does_not_mention_exploit(self):
        analysis = pd.analyze_name("path")
        self.assertNotIn("exploit", (analysis.reason or "").lower())


class TestExtensionOf(unittest.TestCase):
    def test_common_extension(self):
        self.assertEqual(pd.extension_of("report.pdf"), "pdf")

    def test_path_extension(self):
        self.assertEqual(pd.extension_of("../../etc/shadow.txt"), "txt")

    def test_multi_extension(self):
        self.assertEqual(pd.extension_of("backup.tar.gz"), "tar.gz")

    def test_no_extension(self):
        self.assertIsNone(pd.extension_of("justwords"))

    def test_unknown_extension(self):
        self.assertIsNone(pd.extension_of("malware.xyzzy"))


class TestAnalyzeValue(unittest.TestCase):
    def test_file_name(self):
        analysis = pd.analyze_value("report.pdf")
        self.assertGreaterEqual(analysis.score, 20)
        self.assertTrue(any("pdf" in reason for reason in analysis.reasons))

    def test_plain_word(self):
        self.assertEqual(pd.analyze_value("hello").score, 0)

    def test_empty_value(self):
        self.assertEqual(pd.analyze_value("").score, 0)

    def test_traversal(self):
        analysis = pd.analyze_value("../../etc/passwd")
        self.assertGreaterEqual(analysis.score, 40)
        self.assertTrue(any("parent-directory" in reason for reason in analysis.reasons))

    def test_encoded_traversal_counts_once(self):
        encoded = pd.analyze_value("%2e%2e%2f%2e%2e%2fetc%2fpasswd")
        decoded = pd.analyze_value("../../etc/passwd")
        self.assertGreaterEqual(encoded.score, 30)
        self.assertLessEqual(encoded.score, decoded.score)

    def test_encoded_slash(self):
        analysis = pd.analyze_value("%2fadmin%2fpanel")
        self.assertGreater(analysis.score, 0)
        self.assertTrue(any("%2f" in reason for reason in analysis.reasons))

    def test_double_encoded(self):
        analysis = pd.analyze_value("%252e%252e%252f")
        self.assertTrue(any("double-encoded" in reason for reason in analysis.reasons))

    def test_absolute_path(self):
        analysis = pd.analyze_value("/var/log/app.log")
        self.assertGreaterEqual(analysis.score, 30)

    def test_windows_path(self):
        analysis = pd.analyze_value(r"C:\Windows\win.ini")
        self.assertGreaterEqual(analysis.score, 30)

    def test_current_directory(self):
        analysis = pd.analyze_value("./")
        self.assertGreaterEqual(analysis.score, 5)

    def test_full_url_is_penalised(self):
        url = pd.analyze_value("https://example.test/a/b/c.txt")
        path = pd.analyze_value("/a/b/c.txt")
        self.assertLess(url.score, path.score)

    def test_reasons_are_strings(self):
        analysis = pd.analyze_value("../../etc/passwd")
        self.assertTrue(all(isinstance(reason, str) for reason in analysis.reasons))


# ---------------------------------------------------------------------------
# 2. URL parsing and analysis
# ---------------------------------------------------------------------------
class TestParseTarget(unittest.TestCase):
    def test_valid_https(self):
        target = pd.parse_target("https://example.test/path?file=a.txt")
        self.assertEqual(target.scheme, "https")
        self.assertEqual(target.host, "example.test")
        self.assertEqual(target.path, "/path")

    def test_uppercase_scheme_and_host(self):
        target = pd.parse_target("HTTPS://Example.Test/x")
        self.assertEqual(target.scheme, "https")
        self.assertEqual(target.host, "example.test")

    def test_custom_port_display(self):
        target = pd.parse_target("http://example.test:8080/")
        self.assertEqual(pd.display_host(target), "example.test:8080")

    def test_ipv6_is_accepted(self):
        target = pd.parse_target("http://[::1]:8080/?path=/tmp")
        self.assertIn("::1", target.host)

    def test_missing_scheme(self):
        with self.assertRaises(pd.URLParseError):
            pd.parse_target("example.test/view?file=a.txt")

    def test_unsupported_scheme(self):
        with self.assertRaises(pd.URLParseError):
            pd.parse_target("ftp://example.test/file.txt")

    def test_javascript_scheme_rejected(self):
        with self.assertRaises(pd.URLParseError):
            pd.parse_target("javascript:alert(1)")

    def test_missing_host(self):
        with self.assertRaises(pd.URLParseError):
            pd.parse_target("https:///path")

    def test_whitespace_rejected(self):
        with self.assertRaises(pd.URLParseError):
            pd.parse_target("https://example.test/a b?file=x")

    def test_bad_port_rejected(self):
        with self.assertRaises(pd.URLParseError):
            pd.parse_target("https://example.test:99999/")


class TestSplitQuery(unittest.TestCase):
    def test_pairs(self):
        pairs = pd.split_query("a=1&b=2")
        self.assertEqual([(name, raw, value) for name, raw, value in pairs],
                         [("a", "1", "1"), ("b", "2", "2")])

    def test_blank_value_is_kept(self):
        pairs = pd.split_query("file=")
        self.assertEqual(len(pairs), 1)
        self.assertEqual(pairs[0][2], "")

    def test_repeated_names_are_kept(self):
        pairs = pd.split_query("file=a&file=b")
        self.assertEqual([pair[2] for pair in pairs], ["a", "b"])

    def test_encoded_name_and_value_are_decoded_once(self):
        pairs = pd.split_query("%66%69%6c%65=..%2Freport.pdf")
        self.assertEqual(pairs[0][0], "file")
        self.assertEqual(pairs[0][1], "..%2Freport.pdf")
        self.assertEqual(pairs[0][2], "../report.pdf")

    def test_empty_query(self):
        self.assertEqual(pd.split_query(""), [])


class TestAnalyzeURL(unittest.TestCase):
    def test_flags_file_parameter(self):
        findings = pd.analyze_url("https://example.test/view?file=report.pdf")
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0].parameter, "file")
        self.assertEqual(findings[0].host, "example.test")
        self.assertGreaterEqual(findings[0].score, 30)

    def test_never_uses_vulnerability_language(self):
        findings = pd.analyze_url("https://example.test/get?doc=../../etc/passwd")
        text = " ".join(reason for finding in findings for reason in finding.reasons)
        for word in ("vulnerable", "exploitable", "confirmed", "LFI found"):
            self.assertNotIn(word.lower(), text.lower())

    def test_unrelated_parameter_is_not_flagged(self):
        self.assertEqual(pd.analyze_url("https://example.test/?q=hello&utm_source=news"), [])

    def test_page_is_a_keyword_but_requires_the_default_threshold(self):
        findings = pd.analyze_url("https://example.test/?page=2")
        self.assertEqual([finding.parameter for finding in findings], ["page"])
        self.assertLess(pd.analyze_url("https://example.test/?page=2")[0].score, 50)

    def test_encoded_parameter_name_is_decoded(self):
        findings = pd.analyze_url("https://example.test/?%66%69%6c%65=report.pdf")
        self.assertEqual([finding.parameter for finding in findings], ["file"])

    def test_repeated_parameters_are_merged(self):
        findings = pd.analyze_url(
            "https://example.test/?file=one.txt&file=two.txt&file=three.pdf"
        )
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0].occurrences, 3)
        # All occurrences score equally, so the first existing value is kept.
        self.assertEqual(findings[0].value, "one.txt")

    def test_repeated_parameters_keep_best_scoring_value(self):
        findings = pd.analyze_url(
            "https://example.test/?file=one.txt&file=../../etc/passwd"
        )
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0].occurrences, 2)
        self.assertEqual(findings[0].value, "../../etc/passwd")

    def test_generic_name_requires_path_like_value(self):
        self.assertEqual(pd.analyze_url("https://example.test/?image=logo"), [])
        flagged = pd.analyze_url("https://example.test/?image=/static/logo.png")
        self.assertEqual([finding.parameter for finding in flagged], ["image"])

    def test_generic_name_never_stands_alone(self):
        findings = pd.analyze_url("https://example.test/?target=homepage")
        self.assertEqual(findings, [])

    def test_results_are_sorted_by_score(self):
        findings = pd.analyze_url(
            "https://example.test/?page=2&file=report.pdf&dir=../../etc"
        )
        scores = [finding.score for finding in findings]
        self.assertEqual(scores, sorted(scores, reverse=True))
        self.assertEqual([finding.index for finding in findings],
                         list(range(1, len(findings) + 1)))

    def test_min_score_threshold(self):
        url = "https://example.test/?file=report.pdf"
        self.assertTrue(pd.analyze_url(url, min_score=30))
        self.assertEqual(pd.analyze_url(url, min_score=90), [])

    def test_no_query_returns_empty(self):
        self.assertEqual(pd.analyze_url("https://example.test/path"), [])

    def test_bare_key_without_value_is_tolerated(self):
        findings = pd.analyze_url("https://example.test/?file")
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0].occurrences, 1)

    def test_host_without_port_in_finding(self):
        findings = pd.analyze_url("https://example.test:443/?file=a.txt")
        self.assertEqual(findings[0].host, "example.test")

    def test_malformed_url_raises(self):
        with self.assertRaises(pd.URLParseError):
            pd.analyze_url("not a url")

    def test_mask_url(self):
        masked = pd.mask_url("https://example.test/a?file=secret.pdf&x=1#frag")
        self.assertNotIn("secret.pdf", masked)
        self.assertIn("file=<hidden>", masked)
        self.assertIn("x=<hidden>", masked)

    def test_findings_never_contain_credentials(self):
        findings = pd.analyze_url("https://alice:hunter2@example.test/?file=a.txt")
        self.assertEqual(len(findings), 1)
        self.assertNotIn("hunter2", findings[0].url)
        self.assertIn("<credentials>@example.test", findings[0].url)

    def test_mask_url_hides_credentials(self):
        masked = pd.mask_url("https://alice:hunter2@example.test/?file=a.txt")
        self.assertNotIn("hunter2", masked)
        self.assertIn("<credentials>@example.test", masked)

    def test_count_parameters(self):
        self.assertEqual(
            pd.count_parameters("https://example.test/?a=1&b=2&a=3"), 2
        )


# ---------------------------------------------------------------------------
# 3. Input handling
# ---------------------------------------------------------------------------
class TestCleanInputLines(unittest.TestCase):
    def test_blank_lines_comments_and_duplicates(self):
        urls, warnings = pd.clean_input_lines(
            [
                "",
                "   ",
                "# a comment",
                "https://a.test/?file=x",
                "https://a.test/?file=x",
                "https://b.test/?page=2",
            ]
        )
        self.assertEqual(urls, ["https://a.test/?file=x", "https://b.test/?page=2"])
        self.assertEqual(warnings, [])

    def test_malformed_lines_are_reported_with_line_numbers(self):
        urls, warnings = pd.clean_input_lines(["", "not-a-url", "https://ok.test/?a=1"])
        self.assertEqual(urls, ["https://ok.test/?a=1"])
        self.assertEqual(len(warnings), 1)
        self.assertIn("line 2", warnings[0])

    def test_custom_label_for_warnings(self):
        _urls, warnings = pd.clean_input_lines(["bogus"], label="--url")
        self.assertIn("--url 1", warnings[0])


class TestReadInputFile(unittest.TestCase):
    def test_reads_utf8_with_bom(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "urls.txt"
            path.write_bytes(b"\xef\xbb\xbfhttps://a.test/?file=x\n\n")
            lines = pd.read_input_file(str(path))
        self.assertIn("https://a.test/?file=x", [line.strip() for line in lines])

    def test_missing_file_raises_input_error(self):
        with self.assertRaises(pd.InputError):
            pd.read_input_file("/definitely/not/here/urls.txt")

    def test_directory_raises_input_error(self):
        with tempfile.TemporaryDirectory() as tmp:
            with self.assertRaises(pd.InputError):
                pd.read_input_file(tmp)


# ---------------------------------------------------------------------------
# 4. CLI behaviour (subprocess)
# ---------------------------------------------------------------------------
class TestCLI(unittest.TestCase):
    def assert_links_present(self, text: str) -> None:
        for label, url in BANNER_LINKS:
            self.assertIn(f"{label}: {url}", text)

    def test_banner_links_are_exact(self):
        result = run_cli("--no-banner", "--url", "https://a.test/?file=x")
        self.assertNotIn("GitHub:", result.stderr)
        self.assertNotIn("instagram.com", result.stderr)

        result = run_cli("--url", "https://a.test/?file=x")
        self.assert_links_present(result.stderr)

    def test_banner_without_arguments(self):
        result = run_cli()
        self.assert_links_present(result.stderr)
        self.assertEqual(result.returncode, pd.EXIT_USAGE)

    def test_banner_printed_once(self):
        result = run_cli("--url", "https://a.test/?file=x")
        self.assertEqual(result.stderr.count("PathScope " + pd.__version__), 1)

    def test_help_shows_banner_and_usage(self):
        result = run_cli("--help")
        self.assertEqual(result.returncode, 0)
        self.assertIn("usage:", result.stdout)
        self.assert_links_present(result.stderr)
        self.assertIn("examples:", result.stdout)
        self.assertIn("https://github.com/mrdineshpathro", result.stdout)

    def test_version(self):
        result = run_cli("--version")
        self.assertEqual(result.returncode, 0)
        self.assertIn(pd.__version__, result.stdout)

    def test_single_url_hides_value_by_default(self):
        result = run_cli("--url", "https://example.test/view?file=report.pdf")
        self.assertEqual(result.returncode, 0)
        self.assertIn("file", result.stdout)
        self.assertIn("example.test", result.stdout)
        self.assertNotIn("report.pdf", result.stdout)
        self.assertIn("<hidden>", result.stdout)

    def test_show_values_reveals_value(self):
        result = run_cli(
            "--url", "https://example.test/view?file=report.pdf", "--show-values"
        )
        self.assertEqual(result.returncode, 0)
        self.assertIn("report.pdf", result.stdout)

    def test_no_ansi_colour_when_piped(self):
        result = run_cli("--url", "https://example.test/?file=report.pdf")
        self.assertNotIn("\x1b[", result.stdout)
        self.assertNotIn("\x1b[", result.stderr)

    def test_json_output_is_valid_and_hides_values(self):
        result = run_cli(
            "--json", "--url", "https://example.test/?file=report.pdf&q=hello"
        )
        self.assertEqual(result.returncode, 0)
        payload = json.loads(result.stdout)
        self.assertEqual(payload["tool"], "PathScope")
        self.assertEqual(payload["summary"]["urls_analyzed"], 1)
        self.assertEqual(payload["summary"]["candidates"], 1)
        finding = payload["findings"][0]
        self.assertEqual(finding["parameter"], "file")
        self.assertIsNone(finding["value"])
        self.assertNotIn("report.pdf", result.stdout)
        self.assertIn("<hidden>", finding["url"])

    def test_json_show_values(self):
        result = run_cli(
            "--json", "--show-values",
            "--url", "https://example.test/?file=report.pdf",
        )
        payload = json.loads(result.stdout)
        self.assertEqual(payload["findings"][0]["value"], "report.pdf")

    def test_json_has_disclaimer_and_links(self):
        payload = json.loads(
            run_cli("--json", "--url", "https://a.test/?file=x").stdout
        )
        self.assertIn("manual review", payload["disclaimer"].lower())
        self.assertEqual(payload["links"]["github"], pd.GITHUB_URL)
        self.assertEqual(payload["links"]["instagram"], pd.INSTAGRAM_URL)
        self.assertEqual(payload["links"]["support"], pd.SUPPORT_URL)

    def test_input_file(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "urls.txt"
            path.write_text(
                "\n".join(
                    [
                        "",
                        "# comment",
                        "https://a.test/?file=one.txt",
                        "",
                        "not a url",
                        "https://b.test/?page=2",
                    ]
                ),
                encoding="utf-8",
            )
            result = run_cli("-i", str(path))
        self.assertEqual(result.returncode, 0)
        self.assertIn("skipped malformed URL", result.stderr)
        self.assertIn("Analyzed 2 URL(s)", result.stdout)

    def test_multiple_input_files(self):
        with tempfile.TemporaryDirectory() as tmp:
            first = Path(tmp) / "one.txt"
            second = Path(tmp) / "two.txt"
            first.write_text("https://a.test/?file=one.txt\n", encoding="utf-8")
            second.write_text("https://b.test/?path=/var/log\n", encoding="utf-8")
            result = run_cli(
                "--no-banner", "--json", "-i", str(first), "-i", str(second)
            )
        self.assertEqual(result.returncode, 0)
        self.assertEqual(json.loads(result.stdout)["summary"]["urls_analyzed"], 2)

    def test_stdin_pipe(self):
        result = run_cli(stdin="https://a.test/?file=one.txt\nhttps://b.test/?path=x\n")
        self.assertEqual(result.returncode, 0)
        self.assertIn("Analyzed 2 URL(s)", result.stdout)

    def test_dash_input_reads_stdin(self):
        result = run_cli("-i", "-", stdin="https://a.test/?file=one.txt\n")
        self.assertEqual(result.returncode, 0)
        self.assertIn("1 candidate", result.stdout)

    def test_duplicate_urls_counted_once(self):
        result = run_cli(
            "--json",
            stdin="https://a.test/?file=one.txt\nhttps://a.test/?file=one.txt\n",
        )
        payload = json.loads(result.stdout)
        self.assertEqual(payload["summary"]["urls_analyzed"], 1)

    def test_missing_input_file_exits_2(self):
        result = run_cli("--no-banner", "-i", "/no/such/file.txt")
        self.assertEqual(result.returncode, pd.EXIT_USAGE)
        self.assertIn("cannot read input file", result.stderr)

    def test_invalid_min_score_exits_2(self):
        result = run_cli("--no-banner", "--min-score", "101", "--url", "https://a.test/")
        self.assertEqual(result.returncode, pd.EXIT_USAGE)

    def test_strict_mode_exits_1_on_bad_lines(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "urls.txt"
            path.write_text("bogus\nhttps://a.test/?file=x\n", encoding="utf-8")
            result = run_cli("--no-banner", "--strict", "-i", str(path))
        self.assertEqual(result.returncode, pd.EXIT_STRICT_SKIPS)

    def test_fail_on_none_exits_3(self):
        result = run_cli("--no-banner", "--fail-on-none", "--url", "https://a.test/?q=hi")
        self.assertEqual(result.returncode, pd.EXIT_NO_CANDIDATES)

    def test_fail_on_none_is_zero_when_candidates_exist(self):
        result = run_cli(
            "--no-banner", "--fail-on-none", "--url", "https://a.test/?file=a.txt"
        )
        self.assertEqual(result.returncode, 0)

    def test_url_with_encoded_ampersand_and_equals(self):
        result = run_cli(
            "--no-banner",
            "--json",
            "--url",
            "https://a.test/?next=%2Fhome%3Ftab%3Dfiles&file=a.txt",
        )
        self.assertEqual(result.returncode, 0)
        payload = json.loads(result.stdout)
        self.assertEqual(payload["summary"]["parameters_analyzed"], 2)

    def test_no_usable_urls_exits_2(self):
        result = run_cli("--no-banner", stdin="# only a comment\n\n")
        self.assertEqual(result.returncode, pd.EXIT_USAGE)
        self.assertIn("no usable URLs", result.stderr)


# ---------------------------------------------------------------------------
# 5. Safety guarantees
# ---------------------------------------------------------------------------
ALLOWED_IMPORTS = {
    "__future__",
    "argparse",
    "collections",
    "dataclasses",
    "json",
    "os",
    "re",
    "sys",
    "typing",
    "unicodedata",
    "urllib",
}
FORBIDDEN_MODULES = {
    "socket",
    "ssl",
    "http",
    "urllib3",
    "requests",
    "httpx",
    "aiohttp",
    "ftplib",
    "smtplib",
    "telnetlib",
    "subprocess",
    "scapy",
    "paramiko",
    "dns",
}


class TestSafety(unittest.TestCase):
    def test_only_standard_library_imports(self):
        tree = ast.parse(SCRIPT.read_text(encoding="utf-8"))
        imported: set[str] = set()
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                imported.update(alias.name.split(".")[0] for alias in node.names)
            elif isinstance(node, ast.ImportFrom) and node.module:
                imported.add(node.module.split(".")[0])
        self.assertLessEqual(imported, ALLOWED_IMPORTS)
        self.assertFalse(imported & FORBIDDEN_MODULES)

    def test_no_network_calls_during_analysis(self):
        def boom(*_args, **_kwargs):
            raise AssertionError("PathScope attempted a network operation")

        with mock.patch("socket.socket", side_effect=boom), mock.patch(
            "socket.create_connection", side_effect=boom
        ), mock.patch("socket.getaddrinfo", side_effect=boom):
            findings = pd.analyze_url(
                "https://example.test/?file=../../etc/passwd&next=https://evil.test/"
            )
        self.assertTrue(findings)

    def test_module_has_no_root_requirement(self):
        source = SCRIPT.read_text(encoding="utf-8")
        for marker in ("os.geteuid", "os.seteuid", "sudo", "setuid"):
            self.assertNotIn(marker, source)


if __name__ == "__main__":
    unittest.main(verbosity=2)
