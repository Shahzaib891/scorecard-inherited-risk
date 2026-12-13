"""Shortest-path walk shared by both resolvers (deps.dev and Syft)."""

from __future__ import annotations

from collections import deque
from collections.abc import Hashable, Iterable, Mapping

from .models import ResolvedDependency


def walk_graph(
    root: Hashable,
    children: Mapping[Hashable, Iterable[Hashable]],
    labels: Mapping[Hashable, tuple[str, str]],
    requirements: Mapping[Hashable, set[str]],
) -> list[ResolvedDependency]:
    """Breadth-first walk from ``root`` giving each node its depth and one shortest path.

    ``labels`` maps a node to its (name, version); ``requirements`` to the
    specifiers on its incoming edges. Nodes not reachable from the root are
    left out. Both resolvers share this walk, so depth and path mean the same
    thing whichever produced the graph.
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
