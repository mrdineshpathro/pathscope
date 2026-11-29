"""Deterministic sampling (``--sample N --sample-seed K``).

A capture with 40,000 entries takes a while and produces a report nobody reads.
Analysing a subset is reasonable; analysing a *different* subset every run is
not, because then two people comparing notes are describing different data and
a trend line measures the sampler rather than the application.

This module samples **deterministically**: each request is hashed together with
a seed, and the lowest hashes are kept. That gives

* the same subset for the same seed on every machine and every Python version
  (it uses SHA-256, not ``hash()``, whose value is randomised per process),
* an even spread across hosts and sources rather than "the first 200 lines",
* stability under growth: adding entries to a capture adds candidates, it does
  not reshuffle the ones already chosen.

The selection is stratified by *stratum key* (host by default) so a busy host
cannot crowd out a quiet one. Each stratum gets a share of the budget that is
proportional to its size, with at least one slot where possible -- a host with
two entries in a 10,000-entry capture is still the host nobody has looked at.

Selection is by hash, never by value: no parameter value influences sampling.
"""

from __future__ import annotations

import hashlib
import math
from dataclasses import dataclass, field
from typing import Dict, List, Sequence, Tuple

from .sources import Request

#: Accepts ``--sample-seed``; any integer keeps runs reproducible.
DEFAULT_SEED = 1
MAX_SEED = 2**32 - 1


class SamplingError(ValueError):
    """Raised when a sample cannot be drawn."""


@dataclass
class SampleResult:
    """The chosen requests plus the bookkeeping a report needs."""

    requests: List[Request] = field(default_factory=list)
    population: int = 0
    requested: int = 0
    seed: int = DEFAULT_SEED
    strata: Dict[str, int] = field(default_factory=dict)

    @property
    def size(self) -> int:
        return len(self.requests)

    @property
    def coverage(self) -> float:
        """Share of the population actually analysed (0..1)."""
        return self.size / self.population if self.population else 0.0

    @property
    def taken_everything(self) -> bool:
        return self.size >= self.population

    def describe(self) -> str:
        return (
            f"sampled {self.size} of {self.population} request(s) "
            f"({self.coverage:.1%}) with seed {self.seed} across "
            f"{len(self.strata)} stratum/strata"
        )

    def as_dict(self) -> Dict[str, object]:
        return {
            "seed": self.seed,
            "requested": self.requested,
            "population": self.population,
            "selected": self.size,
            "coverage": round(self.coverage, 4),
            "strata": dict(sorted(self.strata.items())),
        }


def _rank(request: Request, seed: int) -> int:
    """Stable per-request rank: SHA-256 of seed + identity.

    Identity deliberately excludes values and scores, so sampling cannot be
    steered by the data being sampled.
    """
    material = "\x1f".join(
        (
            str(seed),
            request.source_type,
            request.source_label,
            request.method,
            request.url.host.lower(),
            request.url.path or "/",
            request.url.query,
            str(request.index),
        )
    )
    return int.from_bytes(
        hashlib.sha256(material.encode("utf-8", "surrogatepass")).digest()[:8], "big"
    )


def _stratum(request: Request, by: str) -> str:
    if by == "source":
        return request.source_label or "(none)"
    if by == "none":
        return ""
    return request.url.host.lower() or "(no host)"


def _allocate(sizes: Dict[str, int], budget: int) -> Dict[str, int]:
    """Largest-remainder apportionment of ``budget`` across strata.

    Proportional, but every non-empty stratum gets one slot when the budget
    allows it -- a rare host is exactly the one worth looking at.
    """
    total = sum(sizes.values())
    if total == 0 or budget <= 0:
        return {key: 0 for key in sizes}
    keys = sorted(sizes)
    if budget >= len(keys):
        # Guarantee one each, then share the rest proportionally.
        allocation = {key: 1 for key in keys}
        remaining = budget - len(keys)
        sizes_after = {key: max(0, sizes[key] - 1) for key in keys}
        total_after = sum(sizes_after.values())
    else:
        allocation = {key: 0 for key in keys}
        remaining = budget
        sizes_after = dict(sizes)
        total_after = total

    if remaining > 0 and total_after > 0:
        quotas = {key: remaining * sizes_after[key] / total_after for key in keys}
        floors = {key: int(math.floor(quotas[key])) for key in keys}
        for key in keys:
            allocation[key] += floors[key]
        used = sum(floors.values())
        leftover = remaining - used
        # Largest remainder gets the crumbs, ties broken by key for stability.
        order = sorted(keys, key=lambda key: (-(quotas[key] - floors[key]), key))
        for key in order[: max(0, leftover)]:
            allocation[key] += 1

    # Never allocate more than a stratum holds.
    for key in keys:
        allocation[key] = min(allocation[key], sizes[key])
    return allocation


def sample(
    requests: Sequence[Request],
    size: int,
    *,
    seed: int = DEFAULT_SEED,
    by: str = "host",
) -> SampleResult:
    """Draw a deterministic stratified sample of ``size`` requests."""
    if size < 0:
        raise SamplingError("--sample must be 0 (all) or a positive number")
    if not 0 <= int(seed) <= MAX_SEED:
        raise SamplingError(f"--sample-seed must be between 0 and {MAX_SEED}")
    if by not in ("host", "source", "none"):
        raise SamplingError(f"unknown sampling stratum '{by}'")

    population = len(requests)
    result = SampleResult(population=population, requested=size, seed=int(seed))
    if size == 0 or size >= population:
        result.requests = list(requests)
        for request in result.requests:
            key = _stratum(request, by)
            result.strata[key] = result.strata.get(key, 0) + 1
        return result

    buckets: Dict[str, List[Request]] = {}
    for request in requests:
        buckets.setdefault(_stratum(request, by), []).append(request)
    sizes = {key: len(bucket) for key, bucket in buckets.items()}
    allocation = _allocate(sizes, size)

    chosen: List[Request] = []
    for key in sorted(buckets):
        take = allocation.get(key, 0)
        if take <= 0:
            continue
        ranked = sorted(buckets[key], key=lambda item: _rank(item, int(seed)))
        chosen.extend(ranked[:take])
        result.strata[key] = take
    # Restore input order so the report reads like the capture, not like a hash.
    chosen.sort(key=lambda item: item.index)
    result.requests = chosen
    return result


def describe_sampling() -> Tuple[str, ...]:
    """Lines for ``--help``/README."""
    return (
        "  --sample N         analyse a deterministic subset of N requests",
        "  --sample-seed K    the subset is identical for the same seed",
        "  --sample-by KEY    stratify by host (default), source, or none",
    )


__all__ = [
    "DEFAULT_SEED",
    "MAX_SEED",
    "SampleResult",
    "SamplingError",
    "describe_sampling",
    "sample",
]
