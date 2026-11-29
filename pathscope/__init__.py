"""PathScope - passive, offline triage of path-like request parameters.

Findings produced by this package are **heuristic candidates for manual
review**, not proof of any vulnerability.

The package is deliberately conservative:

* it only reads input the user supplies (URLs, stdin, local HAR files);
* it never imports networking or process modules (see ``tests/test_path_detector.py``);
* parameter values are treated as inert strings and are never resolved,
  opened, or used as filesystem paths.
"""

from __future__ import annotations

PROGRAM = "PathScope"
__version__ = "2.0.0"

# Displayed on every start. These are never opened and never requested.
GITHUB_URL = "https://github.com/mrdineshpathro"
INSTAGRAM_URL = "https://www.instagram.com/mr_dineshpatro"
SUPPORT_URL = "https://buymeacoffee.com/mrdineshpathro"

BANNER_LINKS = (
    ("GitHub", GITHUB_URL),
    ("Instagram", INSTAGRAM_URL),
    ("Support", SUPPORT_URL),
)



def banner_lines() -> tuple:
    """The exact branding lines printed at startup (no colour applied)."""
    return tuple(f"{label}: {url}" for label, url in BANNER_LINKS)

__all__ = [
    "PROGRAM",
    "__version__",
    "GITHUB_URL",
    "INSTAGRAM_URL",
    "SUPPORT_URL",
    "BANNER_LINKS",
]
