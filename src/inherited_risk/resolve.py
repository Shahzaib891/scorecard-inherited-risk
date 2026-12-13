"""Fallback resolver: install a package into a throwaway venv and read it back with Syft.

deps.dev stops computing dependency graphs for versions published from
2026-12-14 (google/deps.dev#427). For such a version this module resolves the
graph from a real install instead:

1. create an isolated virtual environment with the running interpreter,
2. ``pip install --only-binary=:all: name==version`` (wheels only, so no
   package build code runs),
3. catalog its site-packages with Syft,
4. keep a small resolution record in ``data/resolved/``: every installed PyPI
   package, its ``Requires-Dist`` lines, Syft's dependency edges, and the
   environment the install ran in, plus a CycloneDX SBOM beside it.

The record is what later runs read, so ``--offline`` reproduces a Syft-resolved
graph exactly, on any machine. Markers in ``Requires-Dist`` are evaluated
against the environment stored in the record, not the current one.
"""

from __future__ import annotations

import json
import logging
import os
import platform
import shutil
import subprocess
import sys
import tempfile
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from packaging.markers import default_environment
from packaging.requirements import InvalidRequirement, Requirement

from . import config
from .graph import walk_graph
from .http_client import OfflineCacheMiss
from .models import PackageGraph, ResolvedDependency, SampledPackage
from .sbom import normalize

log = logging.getLogger(__name__)

RESOLVED_DIR = config.DATA_DIR / "resolved"
RESOLVER_DEPSDEV = "deps.dev"
RESOLVER_SYFT = "syft"
INSTALL_TIMEOUT_SECONDS = 900


class ResolverUnavailable(RuntimeError):
    """Syft or pip could not produce a resolution for this package."""


def record_path(name: str, version: str, directory: Path = RESOLVED_DIR) -> Path:
    return directory / f"{normalize(name)}-{version}.resolution.json"


def sbom_path(name: str, version: str, directory: Path = RESOLVED_DIR) -> Path:
    return directory / f"{normalize(name)}-{version}.cdx.json"


# --- Pure parsing: Syft JSON -> record -> graph -------------------------------------


def trim_syft_json(document: dict[str, Any]) -> dict[str, Any]:
    """Keep only what the graph needs from Syft's native JSON output.

    Syft lists every installed file; a resolution needs the PyPI packages,
    their declared requirements and the ``dependency-of`` edges between them.
    """
    packages = []
    ids = set()
    for artifact in document.get("artifacts") or []:
        if not (artifact.get("purl") or "").startswith("pkg:pypi/"):
            continue
        ids.add(artifact["id"])
        packages.append({
            "id": artifact["id"],
            "name": normalize(artifact["name"]),
            "version": artifact["version"],
            "requires_dist": list((artifact.get("metadata") or {}).get("requiresDist") or []),
        })
    # Syft: "parent" is the dependency, "child" the package that depends on it.
    edges = sorted(
        [rel["child"], rel["parent"]]
        for rel in document.get("artifactRelationships") or []
        if rel.get("type") == "dependency-of" and rel["parent"] in ids and rel["child"] in ids
    )
    return {"packages": sorted(packages, key=lambda p: p["name"]), "dependencies": edges}


def edge_specifier(requires_dist: list[str], dependency: str,
                   environment: dict[str, str]) -> set[str]:
    """Specifiers a package declares for ``dependency`` under the recorded environment.

    Lines whose marker is false here (another platform, another Python) are
    ignored. If only extra-gated lines mention the dependency, it was installed
    through an extra, so those lines are used.
    """
    plain, via_extra = set(), set()
    for line in requires_dist:
        try:
            requirement = Requirement(line)
        except InvalidRequirement:
            log.debug("Unparseable Requires-Dist %r", line)
            continue
        if normalize(requirement.name) != dependency:
            continue
        specifier = str(requirement.specifier)
        marker = requirement.marker
        if marker is None or marker.evaluate({**environment, "extra": ""}):
            plain.add(specifier)
        elif "extra" in str(marker):
            via_extra.add(specifier)
    return {s for s in (plain or via_extra) if s}


def graph_from_record(record: dict[str, Any]) -> list[ResolvedDependency]:
    """Dependencies of the record's root package with depth, path and requirement."""
    by_id = {p["id"]: p for p in record["packages"]}
    root_name = normalize(record["package"])
    root = next((p["id"] for p in record["packages"] if p["name"] == root_name), None)
    if root is None:
        raise ValueError(f"{root_name} is not among the installed packages in the record")

    children: dict[str, list[str]] = {}
    requirements: dict[str, set[str]] = {}
    environment = record.get("environment") or {}
    for dependent, dependency in record["dependencies"]:
        children.setdefault(dependent, []).append(dependency)
        requirements.setdefault(dependency, set()).update(
            edge_specifier(by_id[dependent]["requires_dist"], by_id[dependency]["name"],
                           environment)
        )
    for targets in children.values():
        targets.sort(key=lambda i: by_id[i]["name"])
    labels = {i: (p["name"], p["version"]) for i, p in by_id.items()}
    return walk_graph(root, children, labels, requirements)


# --- Side effects: install, scan, cache ---------------------------------------------


def _syft_version(syft: str) -> str:
    output = subprocess.run([syft, "version"], capture_output=True, text=True, check=True).stdout
    for line in output.splitlines():
        if line.startswith("Version:"):
            return line.split(":", 1)[1].strip()
    return "unknown"


def _run(command: list[str], **kwargs: Any) -> subprocess.CompletedProcess:
    try:
        return subprocess.run(command, capture_output=True, text=True, check=True,
                              timeout=INSTALL_TIMEOUT_SECONDS, **kwargs)
    except subprocess.CalledProcessError as exc:
        detail = (exc.stderr or exc.stdout or "").strip().splitlines()[-1:] or ["no output"]
        raise ResolverUnavailable(f"{Path(command[0]).name} failed: {detail[0]}") from exc
    except subprocess.TimeoutExpired as exc:
        raise ResolverUnavailable(f"{Path(command[0]).name} timed out") from exc


def install_and_scan(name: str, version: str, directory: Path = RESOLVED_DIR) -> dict[str, Any]:
    """Install ``name==version`` in a temporary venv, scan it with Syft and save the record."""
    syft = shutil.which("syft")
    if not syft:
        raise ResolverUnavailable("Syft is not on PATH (https://github.com/anchore/syft)")

    spec = f"{name}=={version}"
    directory.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(prefix="inherited-risk-", ignore_cleanup_errors=True) as tmp:
        venv = Path(tmp) / "venv"
        _run([sys.executable, "-m", "venv", str(venv)])
        python = venv / ("Scripts/python.exe" if os.name == "nt" else "bin/python")
        log.info("Installing %s into an isolated environment", spec)
        _run([str(python), "-m", "pip", "install", "--quiet", "--disable-pip-version-check",
              "--only-binary=:all:", spec])
        site_packages = _run(
            [str(python), "-c", "import sysconfig; print(sysconfig.get_paths()['purelib'])"]
        ).stdout.strip()

        raw = Path(tmp) / "syft.json"
        sbom = sbom_path(name, version, directory)
        env = {**os.environ, "SYFT_FILE_METADATA_SELECTION": "none"}
        _run([syft, f"dir:{site_packages}", "--quiet", "--source-name", normalize(name),
              "--source-version", version,
              "-o", f"syft-json={raw}", "-o", f"cyclonedx-json={sbom}"], env=env)
        trimmed = trim_syft_json(json.loads(raw.read_text(encoding="utf-8")))

    record = {
        "package": normalize(name),
        "version": version,
        "resolver": RESOLVER_SYFT,
        "generated_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "install_command": f"pip install --only-binary=:all: {spec}",
        "syft_version": _syft_version(syft),
        "python": platform.python_version(),
        "platform": sys.platform,
        # Evaluated with this interpreter, which is the one the venv was built from.
        "environment": dict(default_environment()),
        **trimmed,
    }
    path = record_path(name, version, directory)
    path.write_text(json.dumps(record, indent=1) + "\n", encoding="utf-8", newline="\n")
    return record


def resolve_with_syft(
    package: SampledPackage, offline: bool, directory: Path = RESOLVED_DIR
) -> PackageGraph:
    """Graph for ``package`` from its saved resolution record, creating it if allowed.

    Offline, a missing record raises :class:`OfflineCacheMiss` like any other
    uncached input. A failed install or scan becomes the graph's error.
    """
    path = record_path(package.name, package.version, directory)
    if path.exists():
        record = json.loads(path.read_text(encoding="utf-8"))
    elif offline:
        raise OfflineCacheMiss(f"No saved Syft resolution for {package.name} {package.version}")
    else:
        try:
            record = install_and_scan(package.name, package.version, directory)
        except ResolverUnavailable as exc:
            log.warning("Syft resolution failed for %s: %s", package.name, exc)
            return PackageGraph(package, [], error=f"Syft resolution failed: {exc}",
                                resolver=RESOLVER_SYFT)
    return PackageGraph(package, graph_from_record(record), resolver=RESOLVER_SYFT)
