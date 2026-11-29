"""Reproducible support bundles (``--bundle FILE.zip``).

A bundle is a single shareable archive that lets someone else reproduce a run:

    manifest.json      tool/version, settings, rule weights, exit code
    report.json        the full JSON report (values scrubbed)
    report.md          a human-readable report
    playbook.md        the remediation guide for this run
    config.json        the effective configuration (if one was supplied)
    rules.json         effective rule weights (including overrides)
    environment.json   interpreter/OS details, no hostnames or usernames
    README.txt         what the bundle contains and what was redacted

Two guarantees:

* **No network is used and no input is re-read.** The bundle is built from the
  report already in memory plus files the user named.
* **Secrets are scrubbed.** Values are only included when the run used
  ``--show-values``, and even then :mod:`pathscope.scrub` redacts
  credential-shaped ones. ``--bundle`` forces scrubbing on.

The archive uses :mod:`zipfile` with fixed timestamps so the same run produces
the same bytes (useful for diffing bundles in a ticket).
"""

from __future__ import annotations

import json
import os
import platform
import sys
import zipfile
from dataclasses import dataclass, field
from typing import Dict, List, Optional, Sequence

from . import PROGRAM, __version__
from .detector import Report
from .scrub import scrub_report

#: Fixed archive timestamp (ZIP minimum) so bundles are reproducible.
ZIP_TIMESTAMP = (1980, 1, 1, 0, 0, 0)
#: Files larger than this are refused rather than embedded.
MAX_EMBED_BYTES = 2 * 1024 * 1024

BUNDLE_README = """PathScope support bundle
========================

This archive was produced by PathScope {version} to make one analysis run
reproducible without sharing raw captures.

Contents
--------
  manifest.json     tool version, settings, rule weights, exit code
  report.json       full JSON report (parameter values scrubbed)
  report.md         human-readable report
  playbook.md       remediation guidance for this run's rules
  config.json       the effective configuration file, if one was used
  rules.json        effective rule weights (including overrides)
  environment.json  interpreter and OS details
  README.txt        this file

Privacy
-------
* Findings are derived from parameter names and inert value strings only.
* Values are included only when the run used --show-values, and even then
  credential-shaped values are replaced with <redacted:xxxxxxxx>.
* No hostnames, usernames, paths or timestamps of the analysing machine are
  recorded beyond the interpreter version and platform string.
* The bundle contains no captures and cannot be replayed.

What it does NOT contain
------------------------
The original input (HAR/URL list/proxy export). To reproduce, re-run PathScope
on the same capture with the settings in manifest.json.
"""


class BundleError(RuntimeError):
    """Raised when the bundle cannot be written."""


@dataclass
class BundleManifest:
    """Metadata stored as ``manifest.json`` inside the archive."""

    created_with: str = f"{PROGRAM} {__version__}"
    exit_code: int = 0
    mode: str = "scan"
    min_score: int = 0
    show_values: bool = False
    scrubbed: bool = True
    rules_source: str = "defaults"
    name_lang: Sequence[str] = ()
    settings: Dict[str, object] = field(default_factory=dict)
    counts: Dict[str, int] = field(default_factory=dict)
    files: List[str] = field(default_factory=list)

    def as_dict(self) -> Dict[str, object]:
        return {
            "tool": PROGRAM,
            "version": __version__,
            "created_with": self.created_with,
            "passive": True,
            "network_requests_made": 0,
            "exit_code": self.exit_code,
            "mode": self.mode,
            "min_score": self.min_score,
            "show_values": self.show_values,
            "values_scrubbed": self.scrubbed,
            "rules_source": self.rules_source,
            "name_lang": list(self.name_lang),
            "settings": dict(self.settings),
            "counts": dict(self.counts),
            "files": list(self.files),
        }


def environment_info() -> Dict[str, object]:
    """Non-identifying environment details.

    Deliberately excludes hostname, username, cwd and absolute paths.
    """
    return {
        "python": platform.python_version(),
        "implementation": platform.python_implementation(),
        "platform": platform.system(),
        "release": platform.release(),
        "machine": platform.machine(),
        "stdlib_only": True,
        "argv0": os.path.basename(sys.argv[0] or "pathscope"),
    }


def _render_markdown(report: Report) -> str:
    from .writers import render_markdown

    return render_markdown(report)


def _render_playbook(report: Report) -> str:
    from .playbooks import render_playbook_markdown

    return render_playbook_markdown(report)


def _render_json(report: Report) -> str:
    from .report import render_json

    return render_json(report)


def _read_text(path: str) -> Optional[str]:
    """Read a small text file for embedding, or ``None`` when not usable."""
    try:
        if os.path.getsize(path) > MAX_EMBED_BYTES:
            return None
        with open(path, "r", encoding="utf-8-sig", errors="replace") as handle:
            return handle.read()
    except OSError:
        return None


def build_bundle(
    path: str,
    report: Report,
    *,
    exit_code: int = 0,
    settings: Optional[Dict[str, object]] = None,
    config_path: str = "",
    rules: Optional[Dict[str, int]] = None,
) -> BundleManifest:
    """Write the bundle to ``path`` and return its manifest."""
    from .report import render_json

    # Bundles are shared: always scrub, even without --show-values.
    safe_report = scrub_report(report)

    manifest = BundleManifest(
        exit_code=exit_code,
        mode=safe_report.mode,
        min_score=safe_report.min_score,
        show_values=safe_report.show_values,
        scrubbed=True,
        rules_source=safe_report.rules_source,
        name_lang=tuple(safe_report.name_lang),
        settings=dict(settings or {}),
        counts={
            "requests": safe_report.requests_analyzed,
            "parameters": safe_report.parameters_analyzed,
            "candidates": safe_report.candidate_count,
            "new": safe_report.new_count,
            "known": safe_report.known_count,
            "resolved": len(safe_report.resolved),
        },
    )

    payloads: Dict[str, bytes] = {}
    payloads["report.json"] = render_json(safe_report).encode("utf-8")
    payloads["report.md"] = _render_markdown(safe_report).encode("utf-8")
    payloads["playbook.md"] = _render_playbook(safe_report).encode("utf-8")
    payloads["environment.json"] = (
        json.dumps(environment_info(), indent=2, sort_keys=True) + "\n"
    ).encode("utf-8")
    payloads["rules.json"] = (
        json.dumps(rules or safe_report.rules or {}, indent=2, sort_keys=True) + "\n"
    ).encode("utf-8")
    if config_path:
        text = _read_text(config_path)
        if text is not None:
            payloads["config.json"] = text.encode("utf-8")
    payloads["README.txt"] = BUNDLE_README.format(version=__version__).encode("utf-8")

    manifest.files = sorted(payloads) + ["manifest.json"]
    payloads["manifest.json"] = (
        json.dumps(manifest.as_dict(), indent=2, sort_keys=True) + "\n"
    ).encode("utf-8")

    directory = os.path.dirname(os.path.abspath(path))
    if directory and not os.path.isdir(directory):
        raise BundleError(f"cannot write bundle '{path}': no such directory")
    try:
        with zipfile.ZipFile(path, "w", compression=zipfile.ZIP_DEFLATED) as archive:
            for name in sorted(payloads):
                info = zipfile.ZipInfo(name, date_time=ZIP_TIMESTAMP)
                info.compress_type = zipfile.ZIP_DEFLATED
                info.external_attr = 0o644 << 16
                archive.writestr(info, payloads[name])
    except (OSError, zipfile.BadZipFile) as exc:
        raise BundleError(f"cannot write bundle '{path}': {exc}") from exc
    return manifest


def read_manifest(path: str) -> Dict[str, object]:
    """Read just the manifest from an existing bundle (``--inspect-bundle``)."""
    try:
        with zipfile.ZipFile(path, "r") as archive:
            with archive.open("manifest.json") as handle:
                return json.loads(handle.read().decode("utf-8"))
    except (OSError, KeyError, zipfile.BadZipFile, ValueError) as exc:
        raise BundleError(f"'{path}' is not a PathScope bundle: {exc}") from exc


def list_bundle(path: str) -> List[str]:
    """Return the member names of an existing bundle."""
    try:
        with zipfile.ZipFile(path, "r") as archive:
            return archive.namelist()
    except (OSError, zipfile.BadZipFile) as exc:
        raise BundleError(f"cannot read bundle '{path}': {exc}") from exc


__all__ = [
    "BUNDLE_README",
    "MAX_EMBED_BYTES",
    "ZIP_TIMESTAMP",
    "BundleError",
    "BundleManifest",
    "build_bundle",
    "environment_info",
    "list_bundle",
    "read_manifest",
]
