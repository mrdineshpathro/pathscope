"""Project auto-discovery (``.pathscope/project.json``).

Running PathScope from inside a repository should not need six flags. A project
file records the choices that belong to the project rather than to one run:

.. code-block:: json

    {
      "project": "acme-api",
      "version": 1,
      "config": "pathscope.json",
      "policy": "policy.json",
      "rules": "rules.json",
      "terms": ["terms/acme.json", "terms/vendor.json"],
      "ledger": "reviews.db",
      "history": "runs.json"
    }

Discovery walks **up** from the working directory and stops at the first
``.pathscope/project.json`` it finds (or at the filesystem root). Paths inside
the file are resolved relative to the project file, so a project works from any
subdirectory.

Rules that keep this predictable and safe:

* every referenced path must resolve **inside** the project directory — a
  project file cannot point at ``/etc/passwd`` or ``../../secrets``,
* nothing is downloaded and nothing is executed: the file names inputs only,
* command-line flags always beat project values, and
* ``--no-project`` disables discovery entirely.

The whole feature can be inspected without running a scan: ``--show-project``
prints what was found, what it would apply, and what the command line overrode.
"""

from __future__ import annotations

import json
import os
from dataclasses import dataclass, field
from typing import Dict, List, Optional, Sequence

#: Directory that holds the project file.
PROJECT_DIR = ".pathscope"
#: The file name inside :data:`PROJECT_DIR`.
PROJECT_FILE = "project.json"
#: Schema version accepted by this build.
PROJECT_VERSION = 1
#: Keys allowed at the top level.
ALLOWED_KEYS = {
    "project", "version", "description",
    "config", "policy", "rules", "terms", "ledger", "history", "baseline",
}
#: Keys whose value is a single relative path.
PATH_KEYS = ("config", "policy", "rules", "ledger", "history", "baseline")
#: Keys whose value is a list of relative paths.
LIST_KEYS = ("terms",)
MAX_PROJECT_BYTES = 64 * 1024


class ProjectError(ValueError):
    """Raised when a project file is malformed or points outside the project."""


@dataclass
class Project:
    """A validated project file with absolute, containment-checked paths."""

    root: str
    path: str
    name: str = ""
    description: str = ""
    config: str = ""
    policy: str = ""
    rules: str = ""
    baseline: str = ""
    ledger: str = ""
    history: str = ""
    terms: List[str] = field(default_factory=list)

    def as_dict(self) -> Dict[str, object]:
        return {
            "project": self.name,
            "root": self.root,
            "file": self.path,
            "config": self.config,
            "policy": self.policy,
            "rules": self.rules,
            "baseline": self.baseline,
            "ledger": self.ledger,
            "history": self.history,
            "terms": list(self.terms),
        }

    def missing_files(self) -> List[str]:
        """Referenced paths that do not exist (a warning, not an error)."""
        missing: List[str] = []
        for path in (
            self.config, self.policy, self.rules, self.baseline, self.ledger
        ):
            if path and not os.path.exists(path):
                missing.append(path)
        for path in self.terms:
            if path and not os.path.exists(path):
                missing.append(path)
        return missing


def find_project(start: Optional[str] = None) -> Optional[str]:
    """Walk up from ``start`` and return the first project file, or ``None``."""
    current = os.path.abspath(start or os.getcwd())
    while True:
        candidate = os.path.join(current, PROJECT_DIR, PROJECT_FILE)
        if os.path.isfile(candidate):
            return candidate
        parent = os.path.dirname(current)
        if parent == current:
            return None
        current = parent


def _resolve(root: str, value: str, key: str) -> str:
    """Resolve a project-relative path, refusing anything outside ``root``."""
    if not isinstance(value, str) or not value.strip():
        raise ProjectError(f"'{key}' must be a non-empty relative path")
    text = value.strip()
    if os.path.isabs(text):
        raise ProjectError(
            f"'{key}' must be relative to the project directory, not absolute: {text}"
        )
    resolved = os.path.realpath(os.path.join(root, text))
    real_root = os.path.realpath(root)
    if resolved != real_root and not resolved.startswith(real_root + os.sep):
        raise ProjectError(
            f"'{key}' resolves outside the project directory: {text}"
        )
    return resolved


def load_project(path: str) -> Project:
    """Read and validate one project file."""
    if not os.path.isfile(path):
        raise ProjectError(f"no project file at '{path}'")
    try:
        size = os.path.getsize(path)
    except OSError as exc:  # pragma: no cover - filesystem edge
        raise ProjectError(f"cannot stat '{path}': {exc.strerror or exc}") from exc
    if size > MAX_PROJECT_BYTES:
        raise ProjectError(
            f"project file '{path}' is {size} bytes; the limit is {MAX_PROJECT_BYTES}"
        )
    try:
        with open(path, "r", encoding="utf-8-sig") as handle:
            payload = json.load(handle)
    except OSError as exc:
        raise ProjectError(f"cannot read '{path}': {exc.strerror or exc}") from exc
    except json.JSONDecodeError as exc:
        raise ProjectError(
            f"'{path}' is not valid JSON: line {exc.lineno}: {exc.msg}"
        ) from exc
    return validate_payload(payload, source=path)


def validate_payload(payload: object, source: str = "") -> Project:
    """Validate a parsed project document."""
    if not isinstance(payload, dict):
        raise ProjectError(f"{source or 'project file'} must be a JSON object")
    unknown = set(payload) - ALLOWED_KEYS
    if unknown:
        raise ProjectError(
            f"unknown key(s): {', '.join(sorted(unknown))}; "
            f"allowed: {', '.join(sorted(ALLOWED_KEYS))}"
        )
    version = payload.get("version", PROJECT_VERSION)
    if not isinstance(version, int) or isinstance(version, bool):
        raise ProjectError("'version' must be an integer")
    if version != PROJECT_VERSION:
        raise ProjectError(
            f"unsupported project version {version} (this build reads {PROJECT_VERSION})"
        )
    root = os.path.dirname(os.path.dirname(os.path.abspath(source))) if source else os.getcwd()

    project = Project(root=root, path=source)
    project.name = str(payload.get("project", "") or "")[:64]
    project.description = str(payload.get("description", "") or "")[:500]
    for key in PATH_KEYS:
        raw = payload.get(key)
        if raw in (None, ""):
            continue
        setattr(project, key, _resolve(root, raw, key))
    raw_terms = payload.get("terms", [])
    if raw_terms in (None, ""):
        raw_terms = []
    if not isinstance(raw_terms, list):
        raise ProjectError("'terms' must be an array of relative paths")
    if len(raw_terms) > 32:
        raise ProjectError("'terms' may list at most 32 packs")
    project.terms = [_resolve(root, entry, "terms") for entry in raw_terms]
    return project


def discover(start: Optional[str] = None, *, enabled: bool = True) -> Optional[Project]:
    """Find and load a project, or return ``None`` when there is none."""
    if not enabled:
        return None
    found = find_project(start)
    if found is None:
        return None
    return load_project(found)


# ---------------------------------------------------------------------------
# rendering
# ---------------------------------------------------------------------------
def render_project(
    project: Optional[Project],
    *,
    overridden: Sequence[str] = (),
    searched_from: str = "",
) -> str:
    """Explain what was found, what it supplies, and what the CLI replaced."""
    lines = ["PathScope project", "=" * 84]
    if project is None:
        lines.append(
            f"No {PROJECT_DIR}/{PROJECT_FILE} found above "
            f"{searched_from or os.getcwd()}."
        )
        lines.append("")
        lines.append(
            "Create one to stop repeating flags in a repository (--init-project)."
        )
        return "\n".join(lines)

    lines.append(f"Found             : {project.path}")
    if project.name:
        lines.append(f"Project           : {project.name}")
    if project.description:
        lines.append(f"Description       : {project.description}")
    lines.append("")
    supplied = 0
    for label, value in (
        ("config", project.config),
        ("policy", project.policy),
        ("rules", project.rules),
        ("baseline", project.baseline),
        ("ledger", project.ledger),
        ("history", project.history),
    ):
        if value:
            supplied += 1
            mark = " (overridden by the command line)" if label in overridden else ""
            lines.append(f"  {label:<10} {value}{mark}")
    for path in project.terms:
        supplied += 1
        mark = " (overridden by the command line)" if "terms" in overridden else ""
        lines.append(f"  {'terms':<10} {path}{mark}")
    if not supplied:
        lines.append("  (the file sets no paths)")

    missing = project.missing_files()
    if missing:
        lines.append("")
        lines.append("Referenced but missing (will be ignored)")
        for path in missing:
            lines.append(f"  {path}")
    lines.append("")
    lines.append("Command-line values always win; --no-project ignores this file.")
    return "\n".join(lines)


def starter_project(name: str = "my-project") -> Dict[str, object]:
    """The document ``--init-project`` writes."""
    return {
        "project": name,
        "version": PROJECT_VERSION,
        "description": "Shared PathScope settings for this repository.",
        "config": "pathscope.json",
        "policy": "policy.json",
        "terms": ["terms/paths.json"],
    }


__all__ = [
    "ALLOWED_KEYS",
    "LIST_KEYS",
    "MAX_PROJECT_BYTES",
    "PATH_KEYS",
    "PROJECT_DIR",
    "PROJECT_FILE",
    "PROJECT_VERSION",
    "Project",
    "ProjectError",
    "discover",
    "find_project",
    "load_project",
    "render_project",
    "starter_project",
    "validate_payload",
]
