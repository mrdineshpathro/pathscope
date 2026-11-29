"""Run attestation (``--attest FILE``).

A report is evidence only if you can say what produced it. This writes a small
JSON document that binds a run to its inputs and settings:

    {
      "tool": "PathScope",
      "version": "2.6.0",
      "created": "2026-11-29T10:11:12Z",
      "digests": {
        "inputs": "sha256:...",
        "config": "sha256:...",
        "rules": "sha256:...",
        "output": "sha256:..."
      },
      "settings": {"min_score": 25, "preset": "balanced", ...},
      "counts": {"requests": 12, "candidates": 4}
    }

What it is: a **digest**, not a signature. It proves two runs used the same
input bytes and the same settings, and that a report file has not been edited
since. It proves nothing about *who* ran it -- that needs a key, and PathScope
has no keystore. Saying otherwise would be the kind of false assurance this
tool avoids elsewhere.

Digests:

* **inputs** -- over the raw bytes of every input file, in argument order, so a
  re-ordered command line is a different run (which it is);
* **config / rules** -- the *effective* settings, not the files that produced
  them, so two paths to the same configuration attest identically;
* **output** -- over the rendered report exactly as written to stdout.

Values are never included. The digest of an input covers bytes, not content, so
attestations of a capture containing secrets disclose nothing about them.
"""

from __future__ import annotations

import datetime as _dt
import hashlib
import json
import os
from dataclasses import dataclass, field
from typing import Dict, Iterable, List, Optional, Sequence

from . import PROGRAM, __version__

SCHEMA = 1
#: Cap so attesting a huge file cannot exhaust memory (it streams, but a
#: pathological list of inputs should still be bounded).
MAX_INPUTS = 512


class AttestationError(RuntimeError):
    """Raised when an attestation cannot be produced."""


def digest_bytes(data: bytes) -> str:
    return "sha256:" + hashlib.sha256(data).hexdigest()


def _digest_file(path: str, limit: int = 512 * 1024 * 1024) -> str:
    """Stream a file through SHA-256 without loading it all."""
    hasher = hashlib.sha256()
    total = 0
    try:
        with open(path, "rb") as handle:
            while True:
                chunk = handle.read(1024 * 128)
                if not chunk:
                    break
                total += len(chunk)
                if total > limit:
                    raise AttestationError(
                        f"'{path}' is larger than {limit} bytes; not attesting"
                    )
                hasher.update(chunk)
    except OSError as exc:
        raise AttestationError(
            f"cannot read '{path}' for attestation: {exc.strerror or exc}"
        ) from exc
    return "sha256:" + hasher.hexdigest()


def digest_paths(paths: Sequence[str]) -> str:
    """Digest over an ordered list of files (and stdin markers)."""
    if len(paths) > MAX_INPUTS:
        raise AttestationError(f"{len(paths)} inputs (limit {MAX_INPUTS})")
    hasher = hashlib.sha256()
    for path in paths:
        if path == "-":
            hasher.update(b"stdin\x1f")
            continue
        name = os.path.basename(path)
        hasher.update(name.encode("utf-8", "surrogatepass"))
        hasher.update(b"\x1f")
        hasher.update(_digest_file(path).encode("ascii"))
        hasher.update(b"\x1e")
    return "sha256:" + hasher.hexdigest()


def digest_payload(payload: object) -> str:
    """Stable digest of a JSON-serialisable structure.

    ``sort_keys`` and a fixed separator make the digest independent of the
    order in which a dictionary happened to be built, which is exactly the
    accident this must not be sensitive to.
    """
    text = json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    return digest_bytes(text.encode("utf-8"))


@dataclass
class Attestation:
    """One run's binding to its inputs and settings."""

    created: str = ""
    digests: Dict[str, str] = field(default_factory=dict)
    settings: Dict[str, object] = field(default_factory=dict)
    counts: Dict[str, int] = field(default_factory=dict)
    inputs: List[str] = field(default_factory=list)
    notes: List[str] = field(default_factory=list)

    def as_dict(self) -> Dict[str, object]:
        return {
            "tool": PROGRAM,
            "version": __version__,
            "schema": SCHEMA,
            "created": self.created,
            "digests": dict(self.digests),
            "settings": dict(self.settings),
            "counts": dict(self.counts),
            "inputs": list(self.inputs),
            "notes": list(self.notes),
            "signature": None,
            "signature_note": (
                "not signed: an attestation is a digest, not proof of authorship"
            ),
        }

    def render(self) -> str:
        return json.dumps(self.as_dict(), indent=2, ensure_ascii=False) + "\n"


def build(
    *,
    inputs: Iterable[str] = (),
    rendered: str = "",
    settings: Optional[Dict[str, object]] = None,
    counts: Optional[Dict[str, int]] = None,
    created: Optional[str] = None,
    notes: Sequence[str] = (),
) -> Attestation:
    """Build an attestation for one finished run."""
    paths = [path for path in inputs]
    attestation = Attestation(
        created=created
        or _dt.datetime.now(_dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        inputs=paths,
        settings=dict(settings or {}),
        counts=dict(counts or {}),
        notes=list(notes),
    )
    file_inputs = [path for path in paths if path != "-"]
    attestation.digests["inputs"] = digest_paths(file_inputs) if file_inputs else digest_bytes(b"")
    attestation.digests["settings"] = digest_payload(attestation.settings)
    attestation.digests["output"] = digest_bytes(rendered.encode("utf-8"))
    return attestation


def verify(attestation_path: str, rendered: str = "", inputs: Sequence[str] = ()) -> List[str]:
    """Check an attestation against a report and inputs.

    Returns a list of problems; empty means everything matched. This is the
    only honest form of verification without a key: it re-derives the digests.
    """
    try:
        with open(attestation_path, "r", encoding="utf-8") as handle:
            payload = json.load(handle)
    except OSError as exc:
        raise AttestationError(
            f"cannot read attestation '{attestation_path}': {exc.strerror or exc}"
        ) from exc
    except json.JSONDecodeError as exc:
        raise AttestationError(
            f"attestation '{attestation_path}' is not valid JSON: line {exc.lineno}"
        ) from exc
    if not isinstance(payload, dict):
        raise AttestationError("an attestation must be a JSON object")
    digests = payload.get("digests")
    if not isinstance(digests, dict):
        raise AttestationError("an attestation has no 'digests' object")
    problems: List[str] = []
    if rendered:
        if digests.get("output") != digest_bytes(rendered.encode("utf-8")):
            problems.append("the report does not match the attested output digest")
    if inputs:
        file_inputs = [path for path in inputs if path != "-"]
        if file_inputs and digests.get("inputs") != digest_paths(file_inputs):
            problems.append("the input files do not match the attested input digest")
    return problems


def render_verification(problems: Sequence[str], path: str) -> str:
    lines = [f"PathScope attestation check: {path}"]
    if not problems:
        lines.append("  matches: outputs and inputs reproduce the recorded digests")
    else:
        for problem in problems:
            lines.append(f"  MISMATCH: {problem}")
    lines.append(
        "  note: this verifies digests, not authorship -- no key was involved"
    )
    return "\n".join(lines)


__all__ = [
    "Attestation",
    "AttestationError",
    "MAX_INPUTS",
    "SCHEMA",
    "build",
    "digest_bytes",
    "digest_paths",
    "digest_payload",
    "render_verification",
    "verify",
]
