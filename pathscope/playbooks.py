"""Remediation playbooks (``--playbook``).

A playbook turns a heuristic rule into an actionable note for two audiences:

**the reviewer** — what to test by hand, in what order, and what a safe answer
looks like; and

**the developer** — what to change in code so the finding goes away for good.

These are generic, conservative checklists. They never instruct PathScope to do
anything itself, and they never claim a finding is a vulnerability: each entry
is framed as "if you confirm X, do Y".
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Dict, List, Sequence

from .detector import Finding, Report
from .rules import RULE_INDEX

#: Shared developer guidance that applies to almost every path-like input.
COMMON_FIXES = (
    "Resolve the requested path against a fixed allow-listed base directory.",
    "Canonicalise the path (real path on the resolved inode) *before* any check.",
    "Reject the request if the canonical path leaves the base directory.",
    "Prefer opaque identifiers (database IDs) over client-supplied paths.",
    "Log the rejection with the request ID; never log the raw value.",
)

#: Shared reviewer guidance.
COMMON_CHECKS = (
    "Confirm the parameter really reaches a filesystem/storage call.",
    "Note the encoding the client uses (plain, percent, double percent).",
    "Check whether the value is validated by a schema or allow-list upstream.",
)


@dataclass(frozen=True)
class Playbook:
    """Guidance for one rule (or one umbrella section)."""

    key: str
    title: str
    what_it_means: str
    how_to_test: Sequence[str]
    how_to_fix: Sequence[str]
    severity_note: str = "heuristic only, not a vulnerability"

    def as_dict(self) -> Dict[str, object]:
        return {
            "key": self.key,
            "title": self.title,
            "what_it_means": self.what_it_means,
            "how_to_test": list(self.how_to_test),
            "how_to_fix": list(self.how_to_fix),
            "severity_note": self.severity_note,
        }


_NAME_TEST = (
    "Send a benign relative path (e.g. `public/logo.png`) and confirm it renders.",
    "Send `../` segments one at a time and confirm the response changes shape.",
    "Try an absolute path only against a system you are authorised to test.",
)
_NAME_FIX = (
    "Treat the parameter as untrusted input even if a UI restricts it.",
    "Validate with a strict schema (length, character class, no separators).",
) + COMMON_FIXES[:2]

_VALUE_TEST = (
    "Re-send the recorded value unchanged and compare responses.",
    "Re-encode the traversal (single, double, mixed slashes) and compare.",
    "Check server-side normalisation: `/a/../b` must not escape `/a`.",
)
_VALUE_FIX = (
    "Normalise before validating, then validate the normalised form.",
    "Do not rely on client-side filtering or URL rewriting alone.",
) + COMMON_FIXES[:3]

GENERIC_PLAYBOOK = Playbook(
    key="generic",
    title="Path-like parameter",
    what_it_means=(
        "A parameter name and/or value looks like it addresses a file or path. "
        "That is a reading-order hint only."
    ),
    how_to_test=COMMON_CHECKS + _NAME_TEST[:2],
    how_to_fix=COMMON_FIXES,
)

DEMOTION_PLAYBOOK = Playbook(
    key="demotion",
    title="Value shape demoted",
    what_it_means=(
        "The value is a UUID/hash/JWT/base64/e-mail/IP/scalar, so the parameter "
        "was ranked lower. It is not necessarily harmless."
    ),
    how_to_test=(
        "Confirm the parameter consumes an identifier rather than a path.",
        "If it stores user-chosen file names, the demotion does not apply.",
    ),
    how_to_fix=(
        "If it is an identifier, keep it opaque and validate its format.",
        "If it becomes a path later, resolve that path against a base directory.",
    ),
)

PLAYBOOKS: Dict[str, Playbook] = {
    "name-exact": Playbook(
        "name-exact",
        "Path-like parameter name",
        "The parameter name contains a term the codebase commonly uses for files.",
        _NAME_TEST,
        _NAME_FIX,
    ),
    "name-custom": Playbook(
        "name-custom",
        "Project-specific path term",
        "The name matches a term your configuration added to the vocabulary.",
        _NAME_TEST,
        _NAME_FIX,
    ),
    "name-prefix": Playbook(
        "name-prefix",
        "Name starts with a path term",
        "A file-like word is a prefix of a longer parameter name.",
        _NAME_TEST,
        _NAME_FIX,
    ),
    "name-suffix": Playbook(
        "name-suffix",
        "Name ends with a path term",
        "A file-like word is a suffix of a longer parameter name.",
        _NAME_TEST,
        _NAME_FIX,
    ),
    "name-folded": Playbook(
        "name-folded",
        "Folded name looks path-like",
        "Only after folding diacritics/compatibility characters does the name look path-like.",
        _NAME_TEST + ("Check how the application normalises Unicode in names.",),
        _NAME_FIX,
    ),
    "name-leet": Playbook(
        "name-leet",
        "Obfuscated (leet) name",
        "The name only matches a path term after de-obfuscation (f1le -> file).",
        _NAME_TEST,
        _NAME_FIX,
    ),
    "name-i18n": Playbook(
        "name-i18n",
        "Non-English path term",
        "The name contains a path-related word from another language.",
        _NAME_TEST,
        _NAME_FIX,
    ),
    "name-i18n-fold": Playbook(
        "name-i18n-fold",
        "Folded non-English path term",
        "A non-English path word appears only after folding.",
        _NAME_TEST,
        _NAME_FIX,
    ),
    "name-weak": Playbook(
        "name-weak",
        "Weak multiword name",
        "A multiword name with no path term; weak evidence on its own.",
        ("Treat as noise unless the value is path-like.",) + COMMON_CHECKS[:1],
        COMMON_FIXES[:2],
    ),
    "name-generic": Playbook(
        "name-generic",
        "Generic name with a path-like value",
        "A generic name (image/target/ref) whose value looks like a path.",
        _VALUE_TEST,
        _VALUE_FIX,
    ),
    "name-compound": Playbook(
        "name-compound",
        "Compound path name",
        "The whole parameter name is a known compound such as `filepath`.",
        _NAME_TEST,
        _NAME_FIX,
    ),
    "value-traversal": Playbook(
        "value-traversal",
        "Traversal segment in the value",
        "The recorded value contains a `..` path segment.",
        _VALUE_TEST,
        _VALUE_FIX,
    ),
    "value-encoded-traversal": Playbook(
        "value-encoded-traversal",
        "Encoded traversal",
        "`..` appears only after percent-decoding, so a naive filter would miss it.",
        _VALUE_TEST,
        _VALUE_FIX + ("Decode once, fully, and normalise before validating.",),
    ),
    "value-double-encoded": Playbook(
        "value-double-encoded",
        "Nested encoding",
        "The value needed two or more decoding passes.",
        _VALUE_TEST + ("Confirm how many times the server decodes.",),
        _VALUE_FIX + ("Decode exactly once, then validate; never decode in a loop.",),
    ),
    "value-encoded-slash": Playbook(
        "value-encoded-slash",
        "Encoded separators",
        "The value contains `%2f`/`%5c`.",
        _VALUE_TEST,
        _VALUE_FIX,
    ),
    "value-absolute": Playbook(
        "value-absolute",
        "Absolute-looking path",
        "The value starts with a path separator.",
        _VALUE_TEST,
        _VALUE_FIX,
    ),
    "value-windows-drive": Playbook(
        "value-windows-drive",
        "Windows drive path",
        "The value looks like `C:\\...`.",
        _VALUE_TEST,
        _VALUE_FIX + ("On Windows, also block device names (CON, NUL, COM1).",),
    ),
    "value-unc": Playbook(
        "value-unc",
        "UNC path",
        "The value looks like `\\\\server\\share`.",
        _VALUE_TEST,
        _VALUE_FIX + ("Reject UNC prefixes unless explicitly allowed.",),
    ),
    "value-multi-segment": Playbook(
        "value-multi-segment",
        "Multiple path segments",
        "The value contains at least two separators.",
        _VALUE_TEST,
        _VALUE_FIX,
    ),
    "value-extension": Playbook(
        "value-extension",
        "File extension",
        "The value ends with a known file extension.",
        _VALUE_TEST,
        _VALUE_FIX,
    ),
    "value-path-list": Playbook(
        "value-path-list",
        "Path list",
        "The value looks like a list of paths.",
        _VALUE_TEST + ("Check whether every element is validated, or only the first.",),
        _VALUE_FIX,
    ),
    "value-full-url": Playbook(
        "value-full-url",
        "Full URL value",
        "The value is a URL, not a local path; usually a redirect target.",
        (
            "Check for open-redirect behaviour rather than file access.",
            "Confirm whether the server follows the URL itself.",
        ),
        (
            "Allow-list redirect hosts and schemes explicitly.",
            "Never fetch a user-supplied URL from the server.",
        ),
    ),
    "value-pairs-with-generic-name": Playbook(
        "value-pairs-with-generic-name",
        "Generic name with path value",
        "A generic parameter name paired with a path-like value.",
        _VALUE_TEST,
        _VALUE_FIX,
    ),
    "demotion": DEMOTION_PLAYBOOK,
}


def playbook_for(rule: str) -> Playbook:
    """Return the playbook for a rule id (falls back to the generic entry)."""
    if rule.startswith("value-demote-"):
        return DEMOTION_PLAYBOOK
    return PLAYBOOKS.get(rule, GENERIC_PLAYBOOK)


def sections_for(report: Report) -> List[tuple]:
    """Group a report's findings by their playbook section, in rule order."""
    order: List[str] = []
    grouped: Dict[str, List[Finding]] = {}
    for finding in report.findings:
        key = "demotion" if finding.rule.startswith("value-demote-") else finding.rule
        if key not in grouped:
            grouped[key] = []
            order.append(key)
        grouped[key].append(finding)
    return [(playbook_for(key), grouped[key]) for key in order]


def describe_all() -> tuple:
    """Summary lines for ``--list-playbooks``."""
    lines = []
    for key in sorted(PLAYBOOKS):
        entry = PLAYBOOKS[key]
        lines.append(f"  {key:<26} {entry.title}")
    lines.append(f"  {'demotion':<26} {DEMOTION_PLAYBOOK.title}")
    return tuple(lines)


def render_playbook_markdown(report: Report) -> str:
    """Markdown fix guide: one section per rule that produced candidates."""
    from . import PROGRAM, __version__
    from .report import DISCLAIMER

    lines: List[str] = [
        f"# {PROGRAM} remediation playbook",
        "",
        f"{PROGRAM} {__version__}. {DISCLAIMER}",
        "",
        "Each section below lists what the rule means, how to confirm it by hand,",
        "and what to change so it stops firing. Sections are ordered by the best",
        "score in the report.",
        "",
    ]
    sections = sections_for(report)
    if not sections:
        lines.append("No candidates were reported: there is nothing to work through.")
        return "\n".join(lines) + "\n"

    sections.sort(key=lambda pair: -max(f.score for f in pair[1]))
    for playbook, findings in sections:
        best = max(findings, key=lambda f: f.score)
        lines.append(f"## {playbook.title} (`{playbook.key}`)")
        lines.append("")
        lines.append(f"*{playbook.what_it_means}*")
        lines.append("")
        lines.append(
            f"{len(findings)} candidate(s); best score {best.score}/100 "
            f"({best.confidence}). {playbook.severity_note}."
        )
        lines.append("")
        lines.append("### Confirm by hand")
        lines.append("")
        for item in playbook.how_to_test:
            lines.append(f"- {item}")
        lines.append("")
        lines.append("### Fix in code")
        lines.append("")
        for item in playbook.how_to_fix:
            lines.append(f"- {item}")
        lines.append("")
        lines.append("### Candidates")
        lines.append("")
        lines.append("| Host | Location | Parameter | Score | Fingerprint |")
        lines.append("|---|---|---|---|---|")
        for finding in sorted(findings, key=lambda f: (-f.score, f.host, f.parameter))[:40]:
            lines.append(
                f"| {finding.host} | {finding.location} | `{finding.parameter}` | "
                f"{finding.score} | `{finding.fingerprint}` |"
            )
        if len(findings) > 40:
            lines.append(f"| … | | {len(findings) - 40} more | | |")
        lines.append("")
    return "\n".join(lines)


def validate_playbook_coverage() -> List[str]:
    """Return rule ids that have no dedicated playbook (tests use this)."""
    missing = []
    for rule in RULE_INDEX:
        if rule in ("name-weak", "name-generic"):
            continue  # intentionally covered by generic/weak entries
        if rule.startswith("value-demote-"):
            continue  # all demotions share one section
        if rule not in PLAYBOOKS:
            missing.append(rule)
    return missing


__all__ = [
    "COMMON_CHECKS",
    "COMMON_FIXES",
    "DEMOTION_PLAYBOOK",
    "GENERIC_PLAYBOOK",
    "PLAYBOOKS",
    "Playbook",
    "describe_all",
    "playbook_for",
    "render_playbook_markdown",
    "sections_for",
    "validate_playbook_coverage",
]
