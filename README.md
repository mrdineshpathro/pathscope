<div align="center">

<img src="assets/logo.svg" alt="PathScope logo" width="160" height="160">

# PathScope

**Passive URL-parameter triage for path-like parameters.**
Point it at URLs you are allowed to review, and it tells you which query parameters *look* like they might be about files or paths — so you can decide what deserves a manual look.

[![Python](https://img.shields.io/badge/python-3.7%2B-blue)](https://www.python.org/)
[![Standard library](https://img.shields.io/badge/dependencies-none-brightgreen)](#requirements)
[![Platform](https://img.shields.io/badge/platform-Kali%20Linux%20%7C%20Linux%20%7C%20macOS%20%7C%20Windows-lightgrey)](#requirements)
[![License](https://img.shields.io/badge/license-MIT-blue)](LICENSE)

[GitHub](https://github.com/mrdineshpathro) ·
[Instagram](https://www.instagram.com/mr_dineshpatro) ·
[Support](https://buymeacoffee.com/mrdineshpathro)

</div>

---

> **PathScope results are candidates for manual review — never confirmed vulnerabilities.**
> A flag means "the wording or existing value of this parameter looks path-related".
> It does **not** mean a parameter is exploitable, reachable, or even used by the application.

---

## Why this exists

URL parameters such as `?file=`, `?page=`, `?template=` or `?download=` are the usual starting
points when reviewing an application for path-handling issues. Most of the noise in that review
comes from deciding *which* parameters are worth looking at first.

PathScope does that first pass for you — **statically, offline, and without touching the target.**
It reads URLs you already have, parses them locally, and produces a short, ranked list of
parameters that mention paths/files in their names, or whose *existing* values already contain
path-like patterns.

It is deliberately boring: no payloads, no requests, no clever stuff.

---

## Safety statement

PathScope is **passive by design**. It:

- ✅ only analyzes URLs **you explicitly provide** (`--url`, `-i/--input`, or stdin);
- ✅ parses everything **locally** with `urllib.parse` and regular expressions;
- ❌ makes **no HTTP/HTTPS requests**, and **no DNS lookups**;
- ❌ does **not crawl**, scan, fingerprint, or enumerate anything;
- ❌ does **not generate, inject, or send test values**;
- ❌ does **not open, read, or resolve any file or resource named in a URL parameter**;
- ❌ does **not require root** (or `sudo`, or any elevated capability);
- ❌ has **no third-party dependencies**, so nothing is installed from PyPI.

> **Authorization:** Only analyze URLs you are authorized to review (your own applications, an
> engagement with signed scope, a lab, a CTF you are permitted to work on, or a bug-bounty
> program that allows it). If you are not sure, ask the asset owner first. Analyzing a URL is
> harmless, but acting on what you find may not be — check your scope before testing anything.

---

## Features

- **Three input modes** — a single URL, a file of URLs, or piped stdin. Sources can be combined.
- **Robust local parsing** — repeated parameters (`?file=a&file=b`), URL-encoded names
  (`?%66%69%6c%65=`) and values, blank values, keys without `=`, IPv6 hosts and custom ports.
- **Transparent heuristics** — readable keyword tables and weighted rules in a single file, easy
  to tune for your application or threat model.
- **Values hidden by default** — output shows `file=<hidden>`, and any `user:pass@` in a URL is
  masked as `<credentials>@`; use `--show-values` only when you want values on screen (or in logs).
- **Plain-text output that works when piped** — ANSI colour is used only when stdout is a real
  terminal. `NO_COLOR` and `--no-color` are honoured.
- **JSON output** (`--json`) for pipelines, reports and dashboards.
- **Graceful failure** — unreadable files, malformed URLs and malformed lines are reported, not
  fatal; duplicates are de-duplicated; blank lines and `#` comments are skipped.
- **Useful exit codes** and a complete `--help`.
- **Tests included** — 97 unit and end-to-end tests, including checks that prove no network
  modules are imported and no sockets are used.

---

## Requirements

| Requirement | Detail |
|---|---|
| Python | 3.7 or newer (tested on 3.11; Kali ships 3.11+) |
| Packages | **none** — standard library only |
| Privileges | ordinary user; **root is not required** |
| Network | not used |

PathScope is developed and tested on Kali Linux and runs on any Linux, macOS or Windows system
with Python 3.7+ (the test suite is executed on Python 3.11).

---

## Installation (Kali Linux)

Kali already ships Python 3.11, so there is nothing to install. Clone or copy the files and go:

```bash
# 1. Get the files (git clone, or copy the folder over)
git clone https://github.com/mrdineshpathro/pathscope.git
cd pathscope

# 2. Confirm Python
python3 --version

# 3. Make it executable (optional) and run it
chmod +x path_detector.py
./path_detector.py --help
```

Prefer a command on your `PATH`?

```bash
# Option A: a symlink (no sudo needed if ~/.local/bin is on your PATH)
mkdir -p ~/.local/bin
ln -sf "$PWD/path_detector.py" ~/.local/bin/pathscope
pathscope --url 'https://example.test/view?file=report.pdf'

# Option B: an alias for the current shell
echo "alias pathscope='python3 $PWD/path_detector.py'" >> ~/.zshrc
source ~/.zshrc      # Kali's default shell is zsh; use ~/.bashrc for bash
```

> Kali's default user is `kali`. Nothing here needs `sudo`; if a command fails, fix permissions
> in your home directory rather than escalating.

---

## Quick start

```bash
# Analyse one URL
python3 path_detector.py --url 'https://example.test/view?file=report.pdf'

# Analyse a file of URLs (one per line)
python3 path_detector.py -i urls.txt

# Analyse URLs piped on stdin
cat urls.txt | python3 path_detector.py

# See the existing values too (hidden by default)
python3 path_detector.py --url 'https://example.test/view?file=report.pdf' --show-values

# Machine-readable output for a report pipeline
python3 path_detector.py -i urls.txt --json > findings.json

# Combine several URL files
python3 path_detector.py -i day1.txt -i day2.txt

# Lower the threshold to surface weaker signals
python3 path_detector.py -i urls.txt --min-score 20
```

> **Quote your URLs** when they contain `&`, otherwise your shell will split them into background
> jobs. Single quotes are safest: `--url 'https://host/p?a=1&b=2'`.

### Example session

```console
$ python3 path_detector.py --url 'https://example.test/view?file=report.pdf&lang=en&page=2'
PathScope 1.0.0 - passive URL-parameter triage
----------------------------------------------------------------
GitHub: https://github.com/mrdineshpathro
Instagram: https://www.instagram.com/mr_dineshpatro
Support: https://buymeacoffee.com/mrdineshpathro
Candidates for manual review only: this tool never proves a vulnerability.
No network requests are made. Only analyze URLs you are authorized to review.

Candidates for manual review
================================================================
Analyzed 1 URL(s) and 3 distinct parameter(s); 2 candidate(s) at score >= 30.

#1  file  [MEDIUM score 55/100]
   Host        example.test
   URL         https://example.test/view?file=<hidden>&lang=<hidden>&page=<hidden>
   Parameter   file
   Value       <hidden>
   Why flagged
     - name contains path-related keyword 'file' (name score +35)
     - value ends with a file-like extension '.pdf' (+20)

#2  page  [LOW score 30/100]
   Host        example.test
   URL         https://example.test/view?file=<hidden>&lang=<hidden>&page=<hidden>
   Parameter   page
   Value       <hidden>
   Why flagged
     - name contains path-related keyword 'page' (name score +30)

Reminder: candidates for manual review, not confirmed vulnerabilities. No requests were sent and no input was injected.
Values are hidden by default (use --show-values to display them).

Done: 1 URL(s), 2 candidate(s), 0 line(s) skipped.
```

*(At the default `--min-score 30` both entries are reported; raise it, e.g. `--min-score 50`,
if you only want stronger signals such as `file` here.)*

---

## Command-line reference

```
python3 path_detector.py [-h] [--version] [--url URL] [-i FILE] [--json]
                         [--show-values] [--no-color] [--no-banner]
                         [--min-score N] [--strict] [--fail-on-none]
```

### Input (sources are merged and de-duplicated)

| Option | Description |
|---|---|
| `--url URL` | Analyze one URL. Repeat the flag to add more. Values starting with `-` are safe. |
| `-i, --input FILE` | Read one URL per line from `FILE`; repeat the flag to read several files. Blank lines and lines starting with `#` are skipped. Use `-` to read stdin explicitly. |
| *(stdin)* | Used automatically when neither `--url` nor `--input` is given, e.g. `cat urls.txt \| python3 path_detector.py`. |

### Output

| Option | Description |
|---|---|
| `--json` | Print a single JSON document on stdout. The banner and warnings go to stderr, so `> out.json` stays clean. |
| `--show-values` | Reveal the existing parameter values. Off by default; URLs are shown with `=<hidden>` masking. |
| `--no-color` | Disable ANSI colour even on a terminal. Colour is automatically off when piped, and `NO_COLOR` is respected. |
| `--no-banner` | Suppress the startup banner (the banner is printed to **stderr**, not stdout). |

### Heuristics and behaviour

| Option | Description |
|---|---|
| `--min-score N` | Report parameters with a combined score of at least `N` (0–100, default **30**). |
| `--strict` | Exit `1` if any input line was skipped (malformed URL etc.). |
| `--fail-on-none` | Exit `3` when no candidates were flagged — handy in CI. |
| `-h, --help` | Full help, including examples, exit codes and the project links. |
| `--version` | Print `PathScope <version>` and exit. |

### Exit codes

| Code | Meaning |
|---|---|
| `0` | Analysis completed. Malformed input lines are reported as warnings but are not fatal. |
| `1` | `--strict` was given and at least one input line was malformed/skipped. |
| `2` | Usage error (bad flags), no usable URLs, or an unreadable input file. |
| `3` | No candidates were flagged (only with `--fail-on-none`). |
| `130` | Interrupted with `Ctrl-C`. |

---

## How scoring works

PathScope combines two independent signals, then clamps the result to **0–100**:

```
score = clamp(name_score + value_score + generic_bonus, 0, 100)
```

### 1. Name score — 0–50

The parameter name is split into lowercase tokens (`fileName` → `file`,`name`;
`user-file_path` → `user`,`file`,`path`), and each token is looked up in `NAME_KEYWORDS`
in [`path_detector.py`](path_detector.py):

| Weight | Example keywords |
|---|---|
| 30–35 | `file`, `filename`, `filepath`, `path`, `download`, `dir`, `folder`, `template`, `include`, `page`, `basedir` |
| 20–29 | `view`, `layout`, `theme`, `src`, `url`, `uri`, `document`, `config`, `log`, `render`, `doc`, `pg` |
| 10–19 | `dl`, `link`, `inc`, `data`, `mount`, `root`, `action` |

- **Exact token** → full weight, plus `+5` when the name has multiple tokens
  (e.g. `download_file`).
- **Prefix/suffix of the joined name** → discounted weight, so `filedata` still scores but
  `profile` (ends in `file`) does not.
- **Weak shapes only** → `+10` for a multi-word name with no keyword, `+5` for a very long name.
- **Generic names** (`image`, `target`, `ref`, `site`, `avatar`, …) score **0 alone** and can only
  contribute through the rule below.

### 2. Value score — 0–50

Only values that are **already present** in the URL are inspected — PathScope never generates
one. Each piece of evidence is counted once, even if the value is encoded and decoded forms
overlap.

| Weight | Evidence in the existing value |
|---|---|
| +25 | Parent-directory sequence `../` or `..\` |
| +20 | URL-encoded `..` (`%2e%2e`), or a known file extension (`.pdf`, `.log`, `.tar.gz`, …) |
| +15 | Encoded slash/backslash (`%2f`, `%5c`), null byte (`%00`), or `/etc` reference |
| +12–15 | Two or more path separators |
| +8–10 | One separator, Windows drive path (`C:\…`), `..` / `./` segment, double encoding |
| +5 | Value starts with `/` (absolute-looking) |
| −10 | Value is a full URL (`https://…`), which is usually a redirect target, not a path |

### 3. Generic bonus — 0–10

Names like `image`, `avatar` or `target` are only interesting when the existing value is
path-like (e.g. `?image=/static/logo.png`). In that case `+10` is added; otherwise the
parameter is ignored entirely. This keeps ordinary tracking parameters out of the report.

### Interpretation bands

| Score | Band | Suggested reading |
|---|---|---|
| 70–100 | `HIGH` | Strong textual match — review this parameter first. |
| 50–69 | `MEDIUM` | Likely relevant; confirm it is actually used by the app. |
| 30–49 | `LOW` | Weak signal; review only if time allows or scope demands it. |

**None of these bands imply exploitability.** They rank reading order, nothing more.

### Tuning

All tables and weights live at the top of `path_detector.py` (`NAME_KEYWORDS`,
`GENERIC_NAMES`, `FILE_EXTENSIONS`, and the weights inside `analyze_name` / `analyze_value`).
Add your application's own vocabulary (`?shop=`, `?cms_module=`, `?f=`) or drop keywords
that are noisy for you — it is a single editable file, and the tests still apply.

---

## JSON output

```json
{
  "tool": "PathScope",
  "version": "1.0.0",
  "disclaimer": "Candidates for manual review only. PathScope is passive: it makes no network requests, injects no values, and never confirms vulnerabilities.",
  "min_score": 30,
  "show_values": false,
  "summary": {
    "urls_analyzed": 1,
    "parameters_analyzed": 3,
    "candidates": 1,
    "skipped_lines": 0
  },
  "findings": [
    {
      "index": 1,
      "host": "example.test",
      "parameter": "file",
      "url": "https://example.test/view?file=<hidden>&lang=<hidden>",
      "value": null,
      "occurrences": 1,
      "score": 55,
      "band": "MEDIUM",
      "reasons": [
        "name contains path-related keyword 'file' (name score +35)",
        "value ends with a file-like extension '.pdf' (+20)"
      ]
    }
  ],
  "links": {
    "github": "https://github.com/mrdineshpathro",
    "instagram": "https://www.instagram.com/mr_dineshpatro",
    "support": "https://buymeacoffee.com/mrdineshpathro"
  }
}
```

With `--show-values`, `value` contains the existing value and `url` is left unmasked.

---

## Tests

The suite uses only `unittest` (standard library) and runs fully offline:

```bash
# From the repository root
python3 -m unittest discover -s tests -v

# Or run the file directly
python3 tests/test_path_detector.py
```

What is covered:

- tokenising names (`snake_case`, `kebab-case`, `camelCase`, `PascalCase`);
- keyword, prefix/suffix and weak-name scoring; generic-name rules;
- value scoring: extensions, traversal, encoded and double-encoded forms, Windows paths,
  absolute paths, full-URL penalty, and the "count each evidence once" rule;
- URL validation (schemes, ports, IPv6, whitespace, malformed input);
- repeated and encoded parameters, merging, sorting, masking;
- input handling: blank lines, comments, duplicates, BOM, unreadable files;
- CLI end-to-end: banner links, `--help`, `--version`, `--json`, `--show-values`,
  `--strict`, `--fail-on-none`, exit codes, no ANSI codes when piped;
- **safety:** the module imports only an allow-list of standard-library modules, defines no
  root-related calls, and performs no socket operations while analysing URLs.

---

## Limitations (read these)

- **It is a triage aid, not a scanner.** PathScope reads strings. It cannot tell whether a
  parameter is used by the server, validated, ignored, or routed through a WAF.
- **Names and values can lie.** A parameter called `file` may be a harmless enum; a parameter
  called `x` may be the actual file handler. Treat the output as a reading order, not an answer.
- **Only query parameters are analysed.** Path segments, JSON bodies, headers and cookies are
  out of scope by design.
- **Encodings beyond normal URL encoding** (e.g. UTF-16 percent-encoding, overlong UTF-8) are
  not decoded, because decoding them would mean guessing at values.
- **No persistence.** PathScope writes nothing to disk; redirect stdout if you need a report.
- **Not a vulnerability verdict.** A human must verify anything before it is called a finding.

---

## Project layout

```
pathscope/
├── path_detector.py            # the tool (standard library only)
├── tests/
│   └── test_path_detector.py   # unittest suite (offline)
├── assets/
│   └── logo.svg                # original repository icon (route + magnifier)
├── README.md
└── LICENSE
```

---

## FAQ

**Does PathScope send anything to the URLs?**
No. There is no socket code in the tool. A test asserts that no network modules are imported and
that analysis works with socket functions patched to raise.

**Why are values hidden by default?**
URLs in bug-bounty reports, tickets and shell history routinely contain tokens, session IDs and
personal data. Masking by default makes it hard to leak them by accident; `--show-values`
is an explicit decision.

**Can I use it in CI?**
Yes: `python3 path_detector.py -i urls.txt --json --fail-on-none` exits `3` when nothing
path-like is found, which you can map to a warning, and `--strict` exits `1` on malformed input.

**Does it need root on Kali?**
No. Every code path runs as your normal user; nothing binds a port, changes interface state, or
reads privileged files.

**Will it find all path-like parameters?**
No. It finds parameters whose names or existing values match the heuristics. Parameters that
never carry a path-like value and have neutral names will not be flagged — that is by design,
to keep the report readable.

---

## Legal

PathScope is provided for **authorized security review, education and defensive engineering**.
Only analyze URLs you have permission to review, and always confirm scope in writing for
third-party systems. The results are heuristic candidates for manual review, not a statement
about the security of any system. See [LICENSE](LICENSE) (MIT) — the software is provided
"as is", without warranty of any kind.

---

<div align="center">

**GitHub:** https://github.com/mrdineshpathro ·
**Instagram:** https://www.instagram.com/mr_dineshpatro ·
**Support:** https://buymeacoffee.com/mrdineshpathro

Built for Kali Linux · Python 3 · standard library only

</div>
