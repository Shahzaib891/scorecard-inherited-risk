"""Reproducible sample selection.

Rule (also documented in DESIGN.md):

1. Start from the top-N PyPI projects by 30-day downloads
   (hugovk/top-pypi-packages snapshot).
2. Pin each project to its deps.dev default version and assign it the first
   domain whose classifier prefix matches one of that release's PyPI Trove
   classifiers.
3. Exclude typing stub packages and projects whose deps.dev resolved graph is
   missing or empty (a package without dependencies cannot inherit risk).
4. Walk the list in download order and keep the first K eligible projects per
   domain, pinned to the deps.dev default version.
"""

from __future__ import annotations

import json
import logging
from collections.abc import Sequence
from typing import Any

from . import config
from .collect import default_version, fetch_graph
from .http_client import CachedClient, parallel_map
from .models import SampledPackage

log = logging.getLogger(__name__)

_TOP_LIST_KEEP = 1000
_PREFETCH_CHUNK = 40


def classify_domain(
    classifiers: Sequence[str], domains: Sequence[tuple[str, Sequence[str]]]
) -> str | None:
    """Return the first domain with a prefix matching any classifier, else None."""
    for domain, prefixes in domains:
        if any(c.startswith(p) for c in classifiers for p in prefixes):
            return domain
    return None


def _trim_top_list(data: dict[str, Any]) -> dict[str, Any]:
    return {"last_update": data.get("last_update"), "rows": data["rows"][:_TOP_LIST_KEEP]}


def _trim_pypi(data: dict[str, Any]) -> dict[str, Any]:
    info = data.get("info") or {}
    return {"info": {"name": info.get("name"), "version": info.get("version"),
                     "classifiers": info.get("classifiers") or []}}


def fetch_classifiers(client: CachedClient, name: str, version: str) -> list[str] | None:
    """Classifiers of one release. The per-version endpoint is used because the
    project-level one embeds every historical release and can be tens of MB."""
    response = client.get(f"{config.PYPI_API}/{name}/{version}/json", trim=_trim_pypi)
    return response.data["info"]["classifiers"] if response.found else None


def _candidate(client: CachedClient, name: str) -> tuple[str | None, list[str]]:
    """Default deps.dev version and that release's PyPI classifiers."""
    version = default_version(client, name)
    if version is None:
        return None, []
    return version, fetch_classifiers(client, name, version) or []


def select_sample(
    client: CachedClient, rule: config.SamplingRule = config.SamplingRule()
) -> dict[str, Any]:
    """Apply the sampling rule and return the sample plus an audit trail."""
    top = client.get(config.TOP_PYPI_URL, trim=_trim_top_list)
    if not top.found:
        raise RuntimeError("Could not download the top PyPI packages list")
    names = [row["project"] for row in top.data["rows"][: rule.candidate_pool]]

    picked: dict[str, list[SampledPackage]] = {d: [] for d, _ in rule.domains}
    excluded: list[dict[str, Any]] = []
    ranked = [(rank, n) for rank, n in enumerate(names, start=1)
              if not n.startswith(rule.excluded_prefixes)]

    # Metadata is prefetched in parallel chunks, but candidates are still
    # evaluated strictly in download order so the result does not depend on timing.
    for start in range(0, len(ranked), _PREFETCH_CHUNK):
        if all(len(v) >= rule.per_domain for v in picked.values()):
            break
        chunk = ranked[start : start + _PREFETCH_CHUNK]
        metadata = parallel_map(lambda item: _candidate(client, item[1]), chunk)
        for (rank, name), (version, classifiers) in zip(chunk, metadata):
            domain = classify_domain(classifiers, rule.domains)
            if domain is None or len(picked[domain]) >= rule.per_domain:
                continue
            if version is None:
                excluded.append({"name": name, "rank": rank, "domain": domain,
                                 "reason": "no default version on deps.dev"})
                continue
            candidate = SampledPackage(name, version, domain, rank)
            graph = fetch_graph(client, candidate)
            if not graph.dependencies:
                reason = graph.error or "no runtime dependencies in resolved graph"
                excluded.append({"name": name, "rank": rank, "domain": domain, "reason": reason})
                continue
            picked[domain].append(candidate)
            log.info("Selected %s %s (%s, rank %d)", name, version, domain, rank)

    for domain, chosen in picked.items():
        if len(chosen) < rule.per_domain:
            log.warning("Domain %s only has %d packages in the top %d",
                        domain, len(chosen), rule.candidate_pool)

    return {
        "rule": {
            "source": config.TOP_PYPI_URL,
            "source_snapshot": top.data.get("last_update"),
            "candidate_pool": rule.candidate_pool,
            "per_domain": rule.per_domain,
            "domains": {d: list(p) for d, p in rule.domains},
            "excluded_prefixes": list(rule.excluded_prefixes),
            "version_policy": "deps.dev default version at selection time",
        },
        "selected_at": top.fetched_at,
        "packages": [vars(p) for chosen in picked.values() for p in chosen],
        "excluded": excluded,
    }


def load_sample(path=config.SAMPLE_FILE) -> list[SampledPackage]:
    """Read the pinned sample written by ``select-sample``."""
    data = json.loads(path.read_text(encoding="utf-8"))
    return [SampledPackage(**p) for p in data["packages"]]
