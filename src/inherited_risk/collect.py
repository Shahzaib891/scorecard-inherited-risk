"""Collect stage: resolved dependency graphs and source repositories from deps.dev."""

from __future__ import annotations

import logging
import re
from collections import deque
from collections.abc import Hashable, Iterable, Mapping
from typing import Any
from urllib.parse import quote

from . import config
from .http_client import CachedClient, parallel_map
from .models import PackageGraph, RepoMapping, ResolvedDependency, SampledPackage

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


def walk_graph(
    root: Hashable,
    children: Mapping[Hashable, Iterable[Hashable]],
    labels: Mapping[Hashable, tuple[str, str]],
    requirements: Mapping[Hashable, set[str]],
) -> list[ResolvedDependency]:
    """Breadth-first walk from ``root`` giving each node its depth and one shortest path.

    ``labels`` maps a node to its (name, version); ``requirements`` to the
    specifiers on its incoming edges. Nodes not reachable from the root are
    left out. Both resolvers (deps.dev and Syft) share this walk, so depth and
    path mean the same thing whichever produced the graph.
    """
    parent: dict[Hashable, Hashable | None] = {root: None}
    depth = {root: 0}
    queue = deque([root])
    while queue:
        current = queue.popleft()
        for child in children.get(current, ()):
            if child not in depth:
                depth[child] = depth[current] + 1
                parent[child] = current
                queue.append(child)

    resolved = []
    for node, (name, version) in labels.items():
        if node == root or node not in depth:
            continue
        path: list[str] = []
        step: Hashable | None = node
        while step is not None and step != root:
            path.append(labels[step][0])
            step = parent[step]
        resolved.append(
            ResolvedDependency(
                name=name,
                version=version,
                depth=depth[node],
                path=tuple(reversed(path)),
                requirement=",".join(sorted(requirements.get(node, ()))),
            )
        )
    return sorted(resolved, key=lambda d: (d.depth, d.name))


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


def fetch_graph(client: CachedClient, package: SampledPackage) -> PackageGraph:
    """Fetch and parse the resolved dependency graph for a sampled package."""
    response = client.get(f"{version_url(package.name, package.version)}:dependencies")
    if not response.found:
        return PackageGraph(package, [], error="deps.dev has no resolved graph")
    error = response.data.get("error") or None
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


def collect(
    client: CachedClient, sample: list[SampledPackage]
) -> tuple[list[PackageGraph], dict[tuple[str, str], RepoMapping]]:
    """Fetch graphs for the sample and repo mappings for every package version seen."""
    log.info("Collecting dependency graphs for %d packages", len(sample))
    graphs = parallel_map(lambda p: fetch_graph(client, p), sample)

    versions = {(p.name, p.version) for p in sample}
    for graph in graphs:
        versions.update((d.name, d.version) for d in graph.dependencies)
    ordered = sorted(versions)
    log.info("Resolving source repositories for %d package versions", len(ordered))
    mappings = parallel_map(lambda nv: fetch_repo_mapping(client, *nv), ordered)
    return graphs, dict(zip(ordered, mappings))
