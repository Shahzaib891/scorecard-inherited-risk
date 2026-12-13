"""Collect stage: resolved dependency graphs and source repositories from deps.dev."""

from __future__ import annotations

import logging
import re
from typing import Any
from urllib.parse import quote

from . import config
from .graph import walk_graph
from .http_client import CachedClient, parallel_map
from .models import PackageGraph, RepoMapping, ResolvedDependency, SampledPackage
from .resolve import RESOLVER_SYFT, record_path, resolve_with_syft

log = logging.getLogger(__name__)

_REPO_URL = re.compile(
    r"^(?:https?://|git\+https://|git://)?(?:www\.)?(github\.com|gitlab\.com)/([^/\s]+)/([^/\s#?]+)",
    re.IGNORECASE,
)


def _q(value: str) -> str:
    return quote(value, safe="")


def package_url(name: str) -> str:
    return f"{config.DEPSDEV_API}/systems/pypi/packages/{_q(name)}"


def version_url(name: str, version: str) -> str:
    return f"{package_url(name)}/versions/{_q(version)}"


def default_version(client: CachedClient, name: str) -> str | None:
    """Return the version deps.dev marks as default (latest stable release)."""
    response = client.get(package_url(name))
    if not response.found:
        return None
    for entry in response.data.get("versions", []):
        if entry.get("isDefault"):
            return entry["versionKey"]["version"]
    return None


def parse_dependency_graph(data: dict[str, Any]) -> list[ResolvedDependency]:
    """Turn a deps.dev ``:dependencies`` response into dependencies with depth.

    deps.dev returns a flat node list plus edges. A breadth-first walk from the
    SELF node gives each dependency its shortest distance from the root and one
    shortest path, which is what the report shows to explain *why* a package
    depends on something it never declared.
    """
    nodes = data.get("nodes") or []
    if not nodes:
        return []
    root = next((i for i, n in enumerate(nodes) if n.get("relation") == "SELF"), 0)
    children: dict[int, list[int]] = {}
    requirements: dict[int, set[str]] = {}
    for edge in data.get("edges") or []:
        children.setdefault(edge["fromNode"], []).append(edge["toNode"])
        if edge.get("requirement"):
            requirements.setdefault(edge["toNode"], set()).add(edge["requirement"])
    labels = {i: (n["versionKey"]["name"], n["versionKey"]["version"])
              for i, n in enumerate(nodes)}

    resolved = walk_graph(root, children, labels, requirements)
    if len(resolved) < len(nodes) - 1:
        reached = {d.name for d in resolved}
        for index, (name, _) in labels.items():
            if index != root and name not in reached:
                log.warning("Node %s is not reachable from the root; skipping", name)
    return resolved


NO_DEPSDEV_GRAPH = "deps.dev has no resolved graph"


def fetch_graph(client: CachedClient, package: SampledPackage) -> PackageGraph:
    """Fetch and parse the resolved dependency graph for a sampled package."""
    response = client.get(f"{version_url(package.name, package.version)}:dependencies")
    if not response.found:
        return PackageGraph(package, [], error=NO_DEPSDEV_GRAPH)
    error = response.data.get("error") or None
    if not response.data.get("nodes"):
        return PackageGraph(package, [], error=NO_DEPSDEV_GRAPH + (f" ({error})" if error else ""))
    if error:
        log.warning("deps.dev reported a resolution problem for %s: %s", package.name, error)
    return PackageGraph(package, parse_dependency_graph(response.data), error=error)


# First path segments on github.com that are site pages, not repository owners.
_GITHUB_RESERVED_OWNERS = frozenset({
    "sponsors", "orgs", "users", "features", "marketplace", "apps", "settings",
    "topics", "collections", "about", "enterprise", "site", "login", "pricing",
})


def is_plausible_repo(repo_id: str) -> bool:
    """Reject ids that point at a GitHub site page (e.g. github.com/sponsors/x)."""
    parts = repo_id.split("/")
    if len(parts) != 3 or not all(parts):
        return False
    return not (parts[0] == "github.com" and parts[1] in _GITHUB_RESERVED_OWNERS)


def normalize_repo_url(url: str) -> str | None:
    """Map a repository URL to a ``host/owner/repo`` id, or None if unrecognised."""
    match = _REPO_URL.match(url.strip())
    if not match:
        return None
    host, owner, repo = match.groups()
    repo = re.sub(r"\.git$", "", repo)
    repo_id = f"{host.lower()}/{owner.lower()}/{repo.lower()}"
    return repo_id if is_plausible_repo(repo_id) else None


def parse_repo_mapping(data: dict[str, Any] | None) -> RepoMapping:
    """Pick the source repository from a deps.dev version response.

    Preference order: deps.dev's own SOURCE_REPO project relation, then the
    package's SOURCE_REPO link if it is a recognisable GitHub/GitLab URL.
    Either is skipped if it points at a GitHub site page rather than a repo.
    """
    if not data:
        return RepoMapping(None)
    for project in data.get("relatedProjects") or []:
        if project.get("relationType") == "SOURCE_REPO":
            repo_id = project["projectKey"]["id"].lower()
            if is_plausible_repo(repo_id):
                return RepoMapping(repo_id, project.get("relationProvenance") or "UNKNOWN")
            log.info("Ignoring implausible repository mapping %s", repo_id)
    for link in data.get("links") or []:
        if link.get("label") == "SOURCE_REPO":
            repo_id = normalize_repo_url(link.get("url", ""))
            if repo_id:
                return RepoMapping(repo_id, "PACKAGE_LINK")
    return RepoMapping(None)


def fetch_repo_mapping(client: CachedClient, name: str, version: str) -> RepoMapping:
    response = client.get(version_url(name, version))
    return parse_repo_mapping(response.data if response.found else None)


def resolve_graph(client: CachedClient, package: SampledPackage, resolver: str) -> PackageGraph:
    """Graph for one package under the chosen resolver mode.

    ``deps.dev``: deps.dev only. ``syft``: always a real install read with Syft.
    ``auto``: deps.dev, falling back to Syft when deps.dev has no graph (all
    versions published from 2026-12-14). In ``auto`` a fallback that cannot run
    (no Syft, or offline without a saved resolution) keeps the deps.dev error
    instead of failing, so a run without Syft still completes and says why a
    graph is missing.
    """
    if resolver == RESOLVER_SYFT:
        return resolve_with_syft(package, client.offline)
    graph = fetch_graph(client, package)
    return with_syft_fallback(client, graph) if resolver == "auto" else graph


def with_syft_fallback(client: CachedClient, graph: PackageGraph) -> PackageGraph:
    """Replace a missing deps.dev graph with a Syft resolution when one can be made."""
    if not (graph.error or "").startswith(NO_DEPSDEV_GRAPH):
        return graph
    package = graph.package
    if client.offline and not record_path(package.name, package.version).exists():
        return graph
    fallback = resolve_with_syft(package, client.offline)
    if fallback.error:
        return PackageGraph(package, [], error=f"{graph.error}; {fallback.error}")
    log.info("Resolved %s %s with Syft (no deps.dev graph)", package.name, package.version)
    return fallback


def collect(
    client: CachedClient, sample: list[SampledPackage], resolver: str = "auto"
) -> tuple[list[PackageGraph], dict[tuple[str, str], RepoMapping]]:
    """Fetch graphs for the sample and repo mappings for every package version seen."""
    log.info("Collecting dependency graphs for %d packages (resolver: %s)", len(sample), resolver)
    # Installs are heavy and share pip's cache, so Syft resolutions run one at a time.
    if resolver == RESOLVER_SYFT:
        graphs = [resolve_with_syft(p, client.offline) for p in sample]
    else:
        graphs = parallel_map(lambda p: fetch_graph(client, p), sample)
        if resolver == "auto":
            graphs = [with_syft_fallback(client, g) for g in graphs]

    versions = {(p.name, p.version) for p in sample}
    for graph in graphs:
        versions.update((d.name, d.version) for d in graph.dependencies)
    ordered = sorted(versions)
    log.info("Resolving source repositories for %d package versions", len(ordered))
    mappings = parallel_map(lambda nv: fetch_repo_mapping(client, *nv), ordered)
    return graphs, dict(zip(ordered, mappings))
