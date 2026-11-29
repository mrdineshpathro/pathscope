<div align="center">

<img src="assets/logo.svg" alt="PathScope logo" width="150" height="150">

# PathScope

**Passive, offline triage of URL and request parameters that may be worth
reviewing for path-traversal risk.**

[![Python](https://img.shields.io/badge/python-3.7%2B-blue)](https://www.python.org/)
[![Standard library](https://img.shields.io/badge/dependencies-none-brightgreen)](#requirements)
[![Platform](https://img.shields.io/badge/platform-Kali%20Linux%20%7C%20Linux%20%7C%20macOS%20%7C%20Windows-lightgrey)](#requirements)
[![License](https://img.shields.io/badge/license-MIT-blue)](LICENSE)

[GitHub](https://github.com/mrdineshpathro) ·
[Instagram](https://www.instagram.com/mr_dineshpatro) ·
[Support](https://buymeacoffee.com/mrdineshpathro)

</div>

---

> **PathScope reports candidates for manual review. It does not find, prove, or
> confirm vulnerabilities.** A finding means “this parameter’s name or existing
> value looks path-like”. Whether it is used, validated, or remotely interesting
> is a question for a human, in scope, with authorization.

---

## Table of contents

1. [What it does](#what-it-does)
2. [Safety model](#safety-model)
3. [Requirements](#requirements)
4. [Installation on Kali Linux](#installation-on-kali-linux)
5. [Inputs](#inputs)
6. [Quick start](#quick-start)
7. [Presets](#presets)
8. [Baselines, diff and suppression](#baselines-diff-and-suppression)
9. [Reports: text, JSON, CSV, SARIF, Markdown, HTML](#reports)
10. [Exit codes](#exit-codes)
11. [Detection rules](#detection-rules)
12. [Configuration file](#configuration-file)
13. [Tests](#tests)
14. [Project layout](#project-layout)
15. [Limitations](#limitations)
16. [FAQ](#faq)
17. [Authorization and legal](#authorization-and-legal)

---

## What it does

Given URLs or a HAR capture **you already have**, PathScope:

* parses query strings, form bodies and JSON bodies **locally**;
* scores every parameter against a small, documented rule set
  (name vocabulary + value shape);
* prints a ranked list of *candidates* with the rule that fired, a plain-language
  reason, and a heuristic score.

It does **not** send a request, resolve a host, crawl, fuzz, inject, replay a HAR,
or read any file named in a parameter. Parameter values are strings and nothing
else.

Typical use: you have a proxy history or a list of URLs from an authorized
review, and you want the five parameters worth reading first instead of two
hundred.

---

## Safety model

| Guarantee | How it is enforced |
|---|---|
| No network I/O | No `socket`, `ssl`, `http`, `urllib.request`, `requests` imports anywhere in `pathscope/`; a test asserts this with an allow-list. |
| No DNS | Same as above: nothing in the package can resolve a name. |
| No crawling or scanning | Inputs are read exactly once from args, files or stdin. |
| No test payloads | Values are only read, never generated or modified. |
| No filesystem access via values | Values never reach `open`, `os.open`, `pathlib`; a test patches `open` to fail if a value is ever used as a path. |
| No root | Nothing calls `setuid`, `sudo`, or privileged APIs. |
| No third-party packages | Standard library only. |

Additional hardening:

* **Values hidden by default.** Reports show `<hidden>` unless you pass
  `--show-values`.
* **No query strings or bodies in output.** The reported `resource` is
  `scheme://host[:port]/path` only; `user:pass@` in URLs is masked.
* **Terminal-safe output.** Every string from input is NFC-normalised and control
  characters are removed before rendering, so a crafted value cannot inject ANSI
  escapes or fake report lines.
* **Deterministic output.** No timestamps, no machine names, stable sort order —
  reports diff cleanly between runs.
* **Bounded work.** Decoding is capped (default 3 passes, max 5), HAR entries and
  JSON parameters are capped, and long values are truncated.

---

## Requirements

| | |
|---|---|
| Python | 3.7 or newer (developed and tested on Python 3.11, which Kali ships) |
| Packages | **none** — standard library only |
| Privileges | ordinary user; **root is not required** |
| Network | **never used** |

---

## Installation on Kali Linux

Kali ships Python 3.11; there is nothing to install.

```bash
git clone https://github.com/mrdineshpathro/pathscope.git
cd pathscope

python3 --version                 # expect 3.11.x
chmod +x path_detector.py
./path_detector.py --help

# equivalent module form (no chmod needed)
python3 -m pathscope --help
```

Optional: put it on your `PATH` without root.

```bash
mkdir -p ~/.local/bin
ln -sf "$PWD/path_detector.py" ~/.local/bin/pathscope
pathscope --version
```

If `~/.local/bin` is not on `PATH`, add it to your shell config
(`~/.zshrc` on Kali by default):

```bash
echo 'export PATH="$HOME/.local/bin:$PATH"' >> ~/.zshrc && exec zsh
```

> Nothing in this project needs `sudo`. If a command fails, fix permissions in
> your home directory rather than escalating.

---

## Inputs

PathScope accepts three sources, which are merged and de-duplicated:

| Source | Flag | Notes |
|---|---|---|
| One or more URLs | `--url URL` (repeatable) | Quote URLs containing `&`. |
| URL list | `-i urls.txt` / `-i urls2.txt` | One URL per line; blank lines and `#` comments ignored; malformed lines warn and are skipped. |
| HAR 1.2 capture | `-i capture.har` or `--format har` | Parsed locally; requests are **never replayed**. |
| Burp proxy XML | `-i burp-history.xml` or `--format burp` | Base64 and plain request blocks; form/JSON/multipart bodies parsed. |
| OpenAPI / Swagger | `-i openapi.json` or `--format openapi` | Declared parameters become a name-only inventory (no values). |
| Raw HTTP request | `-i request.txt` or `--format raw` | `GET /path?x=1 HTTP/1.1` + `Host`; several requests via `###` lines. |
| Recon output | `-i httpx.txt`, `-i nuclei.jsonl`, `--format recon` | httpx/ffuf/katana/nuclei lines or JSONL, reduced to their URLs. |
| stdin | `cat urls.txt \| pathscope`, `pathscope -i -` | Auto-detected when no other source is given. |

### Input format

* `--format auto` (default) — detects, in order: HAR (`.har`/`.har.json` or a
  `log.entries` object), Burp XML, OpenAPI JSON, raw HTTP request, recon
  output, then a plain URL list.
* `--format har|burp|openapi|raw|recon|urls` — force an input format.
* `--input-format {auto,urls,har,burp,openapi,raw,httpx,ffuf,nuclei,recon}` —
  the same selectors under an unambiguous name. Use `--input-format` together
  with `--format json` when you want to force the input **and** choose output.

`--format json|csv|sarif|text` selects the **output** format instead (see below).

### What is read from a HAR

| HAR location | Parameters analysed |
|---|---|
| `request.url` query string and `request.queryString` | query parameters (repeated names kept) |
| `request.postData.params` | multipart/form fields, using `value` or `fileName` |
| `request.postData.text` + `mimeType` | `application/x-www-form-urlencoded` fields, or flattened JSON body (dotted paths, `[n]` for arrays) |

Only the request side is read. Responses, cookies, headers and timings are
ignored on purpose: they are noise for this question and may contain secrets.

---

## Quick start

All examples work on Kali with the repository checked out.

```bash
# 1. A single URL
python3 path_detector.py --url 'https://example.test/view?file=report.pdf'

# 2. A URL list (one per line)
python3 path_detector.py -i urls.txt

# 3. Piped stdin
cat urls.txt | python3 path_detector.py

# 4. A local HAR capture (auto-detected)
python3 path_detector.py -i capture.har

# 5. HAR with JSON output for a report pipeline
python3 path_detector.py -i capture.har --format json > candidates.json

# 6. Show existing values (they may contain secrets — be careful)
python3 path_detector.py --url 'https://example.test/view?file=report.pdf' --show-values

# 7. Ignore noisy parameters, in CI
python3 path_detector.py -i urls.txt --ignore-param image --ignore-param avatar \
        --fail-on-findings
```

Example terminal output (values hidden):

```console
$ python3 path_detector.py --url 'https://example.test/view?file=report.pdf'
PathScope 2.1.0 - passive path-parameter triage
----------------------------------------------------------------
GitHub: https://github.com/mrdineshpathro
Instagram: https://www.instagram.com/mr_dineshpatro
Support: https://buymeacoffee.com/mrdineshpathro
Candidates for manual review only. No network requests are made; only analyze data you are authorized to review.

PathScope candidates for manual review
====================================================================================
Analyzed 1 request(s) and 1 parameter(s); 1 candidate(s) at score >= 25.

#1  file  [MEDIUM score 43/100]
   Host        example.test
   Source      url (--url)
   Request     GET https://example.test/view
   Location    query
   Rule        name-exact
   Value       <hidden> (use --show-values)
   Why           rules and evidence:
     - parameter name contains path-related term 'file' (+35)
     - value ends with a file-like extension '.pdf' (+8)

Reminder: these are candidates for manual review, not confirmed vulnerabilities. No requests were sent.
```

---

## Presets

Three reporting postures, chosen with `--preset`. They change thresholds only —
never what counts as a finding.

| Preset | Score threshold | Weak-name evidence | Use it when |
|---|---|---|---|
| `minimal` (aliases `strict`, `high`) | 50 | off | you want a very short list |
| `balanced` (alias `default`) | 25 | on | normal triage (default) |
| `noisy` (aliases `loud`, `broad`) | 10 | on | first pass over a large capture |

Precedence: **CLI flags > configuration file > preset**.

```bash
python3 path_detector.py -i capture.har --preset minimal

# Write a validated starter config for the preset you use most
python3 path_detector.py --init-config pathscope.json --preset minimal
python3 path_detector.py -i capture.har --config pathscope.json
```

`--init-config` refuses to overwrite an existing file, so it is safe to re-run.

## Baselines, diff and suppression

Every finding carries a stable 16-hex **fingerprint** derived from
`host + location + parameter name + primary rule + path`. Values, scores and the
source file name are excluded, so a baseline survives new captures and new data.

```bash
# 1. Save a JSON baseline (any run can produce one)
python3 path_detector.py -i capture.har --json > baseline.json

# 2. Later: report only new candidates, and fail CI only on those
python3 path_detector.py -i capture-new.har --baseline baseline.json \
        --save-report triage.md --fail-on-findings
```

* `--baseline FILE` — known findings are marked `known` and hidden; `resolved`
  entries (in the baseline but no longer present) are listed in text/Markdown/HTML.
* `--show-known` — keep known findings in the output, labelled `KNOWN`.
* `--suppress FILE` — hide reviewed fingerprints; accepts a PathScope JSON
  report or a `{"suppressions": [{"fingerprint": "...", "note": "..."}]}` file.
* `--mark-reviewed FILE` — append the current run's fingerprints (with any
  baseline note) to a reviewed ledger that `--suppress` can read later.
* `--fail-on-findings` in diff mode counts **new** candidates only, so a stable
  baseline gives a quiet CI gate.

Fingerprints appear in text, JSON (`"fingerprint"`, `"status"`), CSV and SARIF
(`partialFingerprints`), so any of them can be used as a baseline.

## Reports

Every format contains the same fields: `host`, `source_type`, `source`,
`method`, `location` (`query`/`form`/`json`), `parameter`, `occurrences`,
`rule`, `rules`, `confidence`, `score`, `reasons`, `resource`, and — only with
`--show-values` — `value`.

### JSON (`--format json`, `--json`)

```json
{
  "tool": "PathScope",
  "version": "2.1.0",
  "disclaimer": "Candidates for manual review only. ...",
  "passive": true,
  "network_requests_made": 0,
  "min_score": 25,
  "show_values": false,
  "summary": {
    "requests_analyzed": 1,
    "parameters_analyzed": 3,
    "candidates": 1,
    "confidence": {"high": 0, "medium": 1, "low": 0},
    "skipped": 0,
    "sources": ["urls.txt"],
    "mode": "scan",
    "new": 1,
    "known": 0,
    "resolved": 0
  },
  "warnings": [],
  "findings": [
    {
      "index": 1,
      "host": "example.test",
      "source_type": "file",
      "source": "urls.txt",
      "method": "GET",
      "location": "query",
      "parameter": "file",
      "occurrences": 1,
      "rule": "name-exact",
      "rules": ["name-exact", "value-extension"],
      "confidence": "medium",
      "score": 43,
      "reasons": [
        "parameter name contains path-related term 'file' (+35)",
        "value ends with a file-like extension '.pdf' (+8)"
      ],
      "resource": "https://example.test/view",
      "value": null,
      "fingerprint": "ec274fecea647284",
      "status": "new",
      "note": ""
    }
  ],
  "links": {
    "github": "https://github.com/mrdineshpathro",
    "instagram": "https://www.instagram.com/mr_dineshpatro",
    "support": "https://buymeacoffee.com/mrdineshpathro"
  }
}
```

### CSV (`--format csv`)

Fixed column order, one finding per row, `values` empty unless `--show-values`:

```
index,host,source_type,source,method,location,parameter,rule,rules,confidence,score,reasons,resource,value
1,example.test,file,urls.txt,GET,query,file,name-exact,name-exact;value-extension,medium,43,"parameter name contains path-related term 'file' (+35); value ends with a file-like extension '.pdf' (+8)",https://example.test/view,
```

### Markdown and HTML (`--format markdown|html`, `--save-report FILE`)

Standalone reports for tickets and reviews: summary metadata, a candidate table
with fingerprints and statuses, a "why each candidate was flagged" section, the
resolved list in diff mode, and input warnings. HTML is fully escaped (a
parameter named `<script>` cannot inject markup) and has no external assets.

```bash
python3 path_detector.py -i capture.har --save-report triage.md
python3 path_detector.py -i capture.har --output-format html > triage.html
```

### SARIF 2.1.0 (`--format sarif`)

Produces a valid SARIF log for GitHub code scanning or any SARIF viewer:
one `run`, a deterministic rule catalogue, `ruleIndex` values that match the
catalogue, `level` mapped from confidence (`warning`/`note`), and a `properties`
bag with the score, reasons and location. Values are omitted unless
`--show-values`.

### Text (`--format text`, default)

Human-readable blocks with the rule, evidence lines and a reminder that these
are candidates. Colour (ANSI) is used **only** when stdout is an interactive
terminal; pipes, files and CI logs get plain text. `--no-color` and the
`NO_COLOR` environment variable both disable colour explicitly.

### Warnings

Recoverable input problems (malformed URL on line 7, unreadable HAR entry,
truncated JSON body) are printed to **stderr** as `warning:` lines, counted in
the summary, and never abort the run. `-q/--quiet` silences them and the
stderr summary; JSON/CSV/SARIF on stdout stay valid.

---

## Exit codes

| Code | Meaning |
|---|---|
| `0` | Analysis completed. No candidates (or candidates found without `--fail-on-findings`). |
| `1` | `--fail-on-findings` and at least one candidate was reported (in diff mode: at least one **new** candidate). |
| `2` | Usage error, unreadable/malformed input file, invalid configuration, or no usable input. |
| `3` | Internal error while producing a report (never a crash trace). |
| `130` | Interrupted with `Ctrl-C`. |

`--fail-on-findings` is designed for CI: `0` means “nothing to look at”, `1` means
“somebody should read this report”. It never redefines `2`.

---

## Detection rules

A parameter’s score is the sum of the weights of the rules that fired, clamped
to `0–100`. Names and values are evaluated independently and then combined.
All rules live in `pathscope/heuristics.py` and are safe to edit.

### Name rules (`pathscope.heuristics.analyze_name`)

| Rule | Weight | Fires when |
|---|---|---|
| `name-exact` | +35 (+5 multiword) | a token is a path term: `file`, `filepath`, `document`, `download`, `attachment`, `path`, `dir`, `folder`, `base_path`, `template`, `include`, `page`, `view`, `layout`, `config`, `log`, `script`, `resource`, `asset`, `storage`, `locale`, … |
| `name-custom` | +30 | a token matches a term from `--config` `name_terms` |
| `name-compound` | +35 | the whole name is a known compound without separators (`filepath`) |
| `name-prefix` | +28 | the name starts with a path term (`filedata`) |
| `name-suffix` | +23 | the name ends with a path term (`resolvepath`) |
| `name-weak` | +5 | multiword name without a path term — never enough on its own |
| `name-generic` | 0 | generic names (`image`, `img`, `target`, `ref`, `avatar`, …) only count *with* a path-like value |

`utm_source`, `gclid`, `page_size`, `urlencoded`, `landscape`, `sort` and similar
ordinary names do not produce findings.

### Value rules (`pathscope.heuristics.analyze_value`)

Values are decoded up to `--max-decode-passes` times (default **3**, hard max **5**)
with malformed escapes left intact. Traversal is matched as a **path segment**,
so `report..pdf` or `v1..2` never match.

| Rule | Weight | Example value |
|---|---|---|
| `value-traversal` | +30 | `../../etc/passwd`, `..\..\win.ini`, bare `..` |
| `value-encoded-traversal` | +15 | `%2e%2e%2f`, `..%2f`, `%252e%252e%252f` |
| `value-encoded-slash` | +12 | `%2f`, `%5c` |
| `value-double-encoded` | +10 | value needed ≥2 decoding passes |
| `value-absolute` | +12 | `/var/www/html` (not `//cdn`) |
| `value-windows-drive` | +15 | `C:\Windows\win.ini`, `D:/data` |
| `value-unc` | +15 | `\\server\share\x` |
| `value-multi-segment` | +6 | three or more separators |
| `value-extension` | +8 | `.pdf`, `.php`, `.tar.gz` on a path-like value |
| `value-path-list` | +5 | `a.css;b.css` |
| `value-full-url` | −10 | `https://other.test/x` (usually a redirect target) |
| `value-pairs-with-generic-name` | +10 | `image=/static/logo.png` |

### Confidence bands (heuristic, not exploitability)

| Score | Label |
|---|---|
| 70–100 | `high` |
| 40–69 | `medium` |
| 0–39 | `low` |

The default threshold is **25** (`--min-score`). Recommended interpretation:
read `high` and `medium` first, `low` only when you have time. A score is a
reading priority, never a risk rating.

### Tuning

* Add project-specific vocabulary: `--config` `name_terms` (literal strings only).
* Silence known-noisy names: `--ignore-param NAME` (repeatable) or `--config`
  `ignore_params`.
* Change the vocabulary permanently by editing `PATH_NAME_TERMS`,
  `GENERIC_NAME_TERMS`, `FILE_EXTENSIONS` or the weights in `heuristics.py`;
  the tests exercise these tables.

---

## Command-line reference

```
python3 path_detector.py [-h] [--version] [--url URL] [-i FILE]
                         [--format {auto,urls,har,text,json,csv,sarif}]
                         [--input-format {auto,urls,har}]
                         [--output-format {text,json,csv,sarif}] [--json]
                         [--show-values] [--no-color] [--no-banner] [-q]
                         [--ignore-param NAME] [--config FILE]
                         [--min-score N] [--max-decode-passes N]
                         [--fail-on-findings]
```

| Option | Description |
|---|---|
| `--url URL` | URL to analyze; repeatable. |
| `-i, --input FILE` | URL list or HAR file; repeatable; `-` reads stdin. |
| `--format FMT` | Input selector (`har`, `urls`, `auto`) **or** output format (`text`, `json`, `csv`, `sarif`). |
| `--input-format FMT` | Explicit input selector when `--format` is used for output. |
| `--output-format FMT` | Report format (same as `--format json` etc.). |
| `--json` | Shorthand for `--output-format json`. |
| `--show-values` | Reveal parameter values (hidden by default). |
| `--ignore-param NAME` | Ignore a parameter name; repeatable. |
| `--config FILE` | JSON configuration (see below). |
| `--min-score N` | Reporting threshold, 0–100 (default 25). |
| `--max-decode-passes N` | Percent-decoding passes per value, 0–5 (default 3). |
| `--fail-on-findings` | Exit `1` when candidates exist (new ones only in diff mode). |
| `--preset NAME` | Reporting posture: `minimal`, `balanced`, `noisy`. |
| `--baseline FILE` | Diff against a previous JSON report. |
| `--suppress FILE` | Hide reviewed fingerprints. |
| `--mark-reviewed FILE` | Write reviewed fingerprints to a ledger. |
| `--show-known` | Keep baseline/suppressed findings visible. |
| `--explain PARAM` | Print the scoring trace for one parameter and exit. |
| `--explain-value VALUE` | Value to score with `--explain` (inert string). |
| `--init-config FILE` | Write a starter configuration and exit. |
| `--save-report FILE` | Also write a `.md`/`.html` report. |
| `--top N` | Show only the N best text candidates. |
| `--group-by FIELD` | Group text output by `host`, `rule`, `confidence`, `location`. |
| `--summary-only` | Compact counts-per-host/rule view. |
| `-q, --quiet` | Suppress warnings and the stderr summary. |
| `--no-color` | Disable colour on terminals. |
| `--no-banner` | Suppress the startup banner. |
| `-h, --help` / `--version` | Help / version and exit. |

---

## Configuration file

A small JSON file, validated strictly. Unknown keys, wrong types, values out of
range, and anything that looks like a regular expression are rejected with a
clear error and exit code `2`.

```json
{
  "extends": "balanced",
  "name_terms": ["download", "media_file", "cdn_blob"],
  "ignore_params": ["image", "avatar"],
  "min_score": 25,
  "max_decode_passes": 3,
  "weak_names": true,
  "show_values": false
}
```

| Key | Type | Rules |
|---|---|---|
| `name_terms` | array of strings | 2–48 chars, letters/digits/`_`/`-` only, max 200 entries |
| `ignore_params` | array of strings | same rules |
| `min_score` | integer | 0–100 |
| `max_decode_passes` | integer | 0–5 |
| `weak_names` | boolean | enables the weak `name-weak` rule (default `true`) |
| `show_values` | boolean | defaults values to visible; `--show-values` also works |
| `extends` | string | base preset (`minimal`/`balanced`/`noisy`) or another `.json` file, relative to this file |

```bash
python3 path_detector.py --config pathscope.json -i urls.txt
```

Regular expressions are deliberately unsupported: they add a
catastrophic-backtracking risk to a passive tool and make results harder to
explain. Literal terms keep every finding traceable to a readable rule.
`extends` may chain up to 4 files; cycles and missing bases are rejected with a
clear error and exit code `2`. Lists merge (base first), scalars override.

---

## Tests

The suite uses only `unittest` and runs fully offline.

```bash
python3 -m unittest discover -s tests -v
# or directly
python3 tests/test_path_detector.py
```

209 tests cover exactly the behaviours this tool promises:

| Area | What is asserted |
|---|---|
| Query parsing | repeated parameters, occurrence counters, encoded names/values, `+` in names, blank values, encoded `&`/`=`, IPv6 hosts |
| Value heuristics | literal/encoded/partially-encoded/double-encoded traversal, bounded decoding, segment-only matching (`report..pdf` does not match), Windows/UNC/absolute paths, full-URL penalty, malformed `%` sequences |
| Name heuristics | snake_case/kebab-case/camelCase, exact/compound/prefix/suffix/custom terms, generic names, ordinary names produce nothing |
| HAR | query, form (`postData.params` and urlencoded `text`), JSON bodies with arrays, duplicate entries, malformed entries, missing `log`, invalid JSON, BOM, version warnings |
| Malformed input | unreadable files, directories, binary data, oversized values, control characters |
| Redaction | values hidden by default in every format, `--show-values` reveals them, credentials masked |
| Formats | stable JSON/CSV/SARIF, SARIF `ruleIndex` consistency, CSV columns, deterministic ordering |
| Safety | import allow-list, no socket use (patched to raise), values never passed to `open`, no root/shell calls |
| Presets & config | thresholds, aliases, `extends` chains, cycles, depth limit, `--init-config` |
| Baselines | fingerprint stability, known/new/resolved counts, notes, suppression ledgers, CI exit codes |
| Extra inputs | Burp XML (base64 + plain + multipart), OpenAPI query/body inventory, raw HTTP with `###`, recon lines and JSONL |
| Reports | Markdown/HTML content and escaping, `--save-report`, SARIF fingerprints |
| UX | `--top`, `--group-by`, `--summary-only`, `--explain` |

---

## Project layout

```
pathscope/
├── path_detector.py            # executable entry point (thin wrapper)
├── pathscope/
│   ├── __init__.py             # name, version, branding constants
│   ├── textutil.py             # decoding (bounded), sanitising, truncation
│   ├── heuristics.py           # name/value rules and scoring
│   ├── sources.py              # URL, list, stdin and HAR 1.2 parsing
│   ├── detector.py             # request → findings (no I/O)
│   ├── report.py               # text, JSON, CSV, SARIF renderers, banner
│   ├── config.py               # strict JSON configuration + extends
│   ├── presets.py              # minimal / balanced / noisy postures
│   ├── extra_formats.py        # Burp XML, OpenAPI, raw HTTP, recon exports
│   ├── writers.py              # Markdown / HTML report files
│   ├── cli.py                  # argument parsing, input merging, exit codes
│   └── __main__.py             # enables `python3 -m pathscope`
├── tests/test_path_detector.py # unittest suite (offline)
├── assets/logo.svg             # original PathScope mark (route + magnifier)
├── README.md
└── LICENSE
```

Data flow: `sources` (parse, warn) → `detector` (score, rank) → `report`
(render). The detector has no I/O and is trivially testable.

---

## Limitations

* **Heuristic only.** Names and values can be misleading; a parameter called
  `file` may be an enum, and the real handler may be called `x`.
* **Query, form and JSON bodies only.** Path segments, headers, cookies and
  multipart file *content* are out of scope.
* **No verification.** PathScope never checks whether the server uses, validates
  or blocks the parameter. That requires an authorized, separate test.
* **Encoding depth is bounded.** Three passes by default; deeper nesting is
  reported only as `value-double-encoded`.
* **No persistence.** Nothing is written to disk; redirect stdout if you need a
  report file.
* **Not a risk rating.** Scores order reading, not severity. Do not publish them
  as vulnerability ratings.

---

## FAQ

**Does it send anything?**
No. The package contains no networking imports; a test asserts the import
allow-list and another runs analysis with socket functions patched to raise.

**Why are values hidden by default?**
URLs and HAR captures routinely contain session tokens and personal data.
Masking by default makes accidental disclosure in tickets or CI logs much harder.
`--show-values` is a deliberate choice, and even then query strings of the URL
itself are never printed — only the specific parameter you asked to see.

**How do I use it in CI?**
`python3 path_detector.py -i capture.har --format sarif --fail-on-findings > pathscope.sarif`
then upload the SARIF file. Exit `0` = nothing flagged, `1` = candidates found.

**Can HAR replay send requests?**
No. PathScope only reads `log.entries[].request.url`, `queryString` and
`postData`. No `curl`, no `requests`, no sockets.

**Which Python versions work?**
3.7+. The code avoids 3.8+ syntax; CI was run on 3.11 (Kali default).

**Why not regex configuration?**
ReDoS risk and explainability. Literal terms are validated and predictable.

---

## Authorization and legal

PathScope is a **defensive triage aid** for authorized security review,
education and engineering. Only analyze URLs, files and HAR captures you are
authorized to review. If a system is not yours, confirm scope in writing before
you analyze data from it — and remember that a finding here is a reason to look,
not a license to test.

Provided under the MIT License (see [LICENSE](LICENSE)), without warranty of any
kind.

---

<div align="center">

**GitHub:** https://github.com/mrdineshpathro ·
**Instagram:** https://www.instagram.com/mr_dineshpatro ·
**Support:** https://buymeacoffee.com/mrdineshpathro

Built for Kali Linux · Python 3 · standard library only

</div>
