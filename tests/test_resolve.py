import json
from pathlib import Path
from types import SimpleNamespace

import pytest

from inherited_risk import collect as collect_module
from inherited_risk import resolve
from inherited_risk.collect import NO_DEPSDEV_GRAPH, collect, resolve_graph
from inherited_risk.http_client import OfflineCacheMiss
from inherited_risk.models import PackageGraph, ResolvedDependency, SampledPackage
from inherited_risk.resolve import (
    edge_specifier,
    graph_from_record,
    resolve_with_syft,
    trim_syft_json,
)

FIXTURES = Path(__file__).parent / "fixtures"
LINUX_310 = {"sys_platform": "linux", "python_version": "3.10", "platform_system": "Linux",
             "os_name": "posix", "python_full_version": "3.10.12"}
PKG = SampledPackage("demo", "1.0", "test", 1)


def _artifact(id_: str, name: str, version: str, requires=(), purl=True) -> dict:
    return {"id": id_, "name": name, "version": version,
            "purl": f"pkg:pypi/{name}@{version}" if purl else "",
            "metadata": {"requiresDist": list(requires)}}


def _syft_doc() -> dict:
    # demo -> Alpha_Lib -> gamma, demo -> beta -> gamma; pip is installed but unrelated.
    return {
        "artifacts": [
            _artifact("r", "demo", "1.0", ["Alpha_Lib>=2", "beta<3,>=1", "docs-tool; extra == 'docs'"]),
            _artifact("a", "Alpha_Lib", "2.5", ["gamma>=0.9"]),
            _artifact("b", "beta", "1.2", ["gamma"]),
            _artifact("g", "gamma", "1.1"),
            _artifact("p", "pip", "25.0"),
            _artifact("x", "launcher.exe", "1.0", purl=False),
        ],
        "artifactRelationships": [
            {"parent": "a", "child": "r", "type": "dependency-of"},
            {"parent": "b", "child": "r", "type": "dependency-of"},
            {"parent": "g", "child": "a", "type": "dependency-of"},
            {"parent": "g", "child": "b", "type": "dependency-of"},
            {"parent": "x", "child": "r", "type": "dependency-of"},
            {"parent": "r", "child": "file-1", "type": "contains"},
        ],
    }


def _record(doc: dict, package: str = "demo", environment: dict | None = None) -> dict:
    return {"package": package, "version": "1.0", "environment": environment or LINUX_310,
            **trim_syft_json(doc)}


def test_trim_keeps_pypi_packages_and_dependency_edges_only():
    trimmed = trim_syft_json(_syft_doc())
    assert [p["name"] for p in trimmed["packages"]] == ["alpha-lib", "beta", "demo", "gamma", "pip"]
    assert trimmed["dependencies"] == [["a", "g"], ["b", "g"], ["r", "a"], ["r", "b"]]


def test_graph_from_record_gives_depth_path_and_requirements():
    deps = {d.name: d for d in graph_from_record(_record(_syft_doc()))}

    assert set(deps) == {"alpha-lib", "beta", "gamma"}  # pip is not reachable from demo
    assert deps["alpha-lib"] == ResolvedDependency("alpha-lib", "2.5", 1, ("alpha-lib",), ">=2")
    assert deps["beta"].requirement == "<3,>=1"
    # Shortest path is deterministic (children sorted by name); "gamma" alone has no bound.
    assert deps["gamma"].depth == 2 and deps["gamma"].path == ("alpha-lib", "gamma")
    assert deps["gamma"].requirement == ">=0.9"


def test_markers_are_evaluated_against_the_recorded_environment():
    lines = ['colorama>=0.4; sys_platform == "win32"', 'tomli>=2; python_version < "3.11"',
             'tomli>=1; python_version >= "3.11"', "attrs>=23; extra == 'dev'"]
    assert edge_specifier(lines, "tomli", LINUX_310) == {">=2"}
    assert edge_specifier(lines, "tomli", {**LINUX_310, "python_version": "3.12"}) == {">=1"}
    assert edge_specifier(lines, "colorama", LINUX_310) == set()
    # Only reachable through an extra: the extra's line is the one that applies.
    assert edge_specifier(lines, "attrs", LINUX_310) == {">=23"}


def test_real_pytest_record_matches_depsdev_plus_the_windows_only_dependency():
    record = json.loads((FIXTURES / "pytest-9.2.0.resolution.json").read_text(encoding="utf-8"))
    deps = {d.name: (d.version, d.requirement) for d in graph_from_record(record)}

    # Same versions and requirement strings deps.dev published for pytest 9.2.0 ...
    assert deps["iniconfig"] == ("2.3.1", ">=2")
    assert deps["packaging"] == ("26.4", ">=24")
    assert deps["pluggy"] == ("1.7.0", "<2,>=1.6")
    assert deps["pygments"] == ("2.21.0", ">=2.15")
    # ... plus colorama, which a Windows install really gets (sys_platform == "win32").
    assert deps["colorama"] == ("0.4.6", ">=0.4,>=0.4.6")
    assert set(deps) == {"colorama", "iniconfig", "packaging", "pluggy", "pygments"}


def test_missing_root_in_record_is_an_error():
    with pytest.raises(ValueError):
        graph_from_record(_record(_syft_doc(), package="absent"))


def test_saved_record_is_used_and_offline_miss_raises(tmp_path):
    with pytest.raises(OfflineCacheMiss):
        resolve_with_syft(PKG, offline=True, directory=tmp_path)

    resolve.record_path("demo", "1.0", tmp_path).write_text(
        json.dumps(_record(_syft_doc())), encoding="utf-8")
    graph = resolve_with_syft(PKG, offline=True, directory=tmp_path)
    assert graph.resolver == "syft" and graph.error is None
    assert [d.name for d in graph.dependencies] == ["alpha-lib", "beta", "gamma"]


def test_failed_install_becomes_the_graph_error(tmp_path, monkeypatch):
    def fail(*_args, **_kwargs):
        raise resolve.ResolverUnavailable("Syft is not on PATH")

    monkeypatch.setattr(resolve, "install_and_scan", fail)
    graph = resolve_with_syft(PKG, offline=False, directory=tmp_path)
    assert graph.dependencies == [] and "Syft is not on PATH" in graph.error


class _Client:
    """deps.dev stub: 404 for every graph, empty metadata for everything else."""

    def __init__(self, offline: bool, graph_found: bool = False) -> None:
        self.offline = offline
        self.graph_found = graph_found

    def get(self, url: str):
        if url.endswith(":dependencies"):
            nodes = [{"versionKey": {"name": "demo", "version": "1.0"}, "relation": "SELF"},
                     {"versionKey": {"name": "dep", "version": "2.0"}, "relation": "DIRECT"}]
            data = {"nodes": nodes, "edges": [{"fromNode": 0, "toNode": 1}]}
            return SimpleNamespace(found=self.graph_found, data=data if self.graph_found else None)
        return SimpleNamespace(found=False, data=None)


def _syft_stub(calls: list):
    def fake(package, offline):
        calls.append(package.name)
        return PackageGraph(package, [ResolvedDependency("x", "1", 1, ("x",))], resolver="syft")
    return fake


def test_auto_falls_back_to_syft_only_when_depsdev_has_no_graph(monkeypatch):
    calls: list[str] = []
    monkeypatch.setattr(collect_module, "resolve_with_syft", _syft_stub(calls))

    with_graph = resolve_graph(_Client(offline=False, graph_found=True), PKG, "auto")
    assert with_graph.resolver == "deps.dev" and calls == []

    without_graph = resolve_graph(_Client(offline=False), PKG, "auto")
    assert without_graph.resolver == "syft" and calls == ["demo"]

    depsdev_only = resolve_graph(_Client(offline=False), PKG, "deps.dev")
    assert depsdev_only.error == NO_DEPSDEV_GRAPH and calls == ["demo"]


def test_auto_offline_without_saved_resolution_keeps_the_depsdev_error(monkeypatch, tmp_path):
    calls: list[str] = []
    monkeypatch.setattr(collect_module, "resolve_with_syft", _syft_stub(calls))
    monkeypatch.setattr(collect_module, "record_path", lambda n, v: tmp_path / "missing.json")

    graph = resolve_graph(_Client(offline=True), PKG, "auto")
    assert graph.error == NO_DEPSDEV_GRAPH and graph.resolver == "deps.dev" and calls == []


def test_failed_fallback_keeps_both_reasons(monkeypatch):
    monkeypatch.setattr(collect_module, "resolve_with_syft",
                        lambda p, offline: PackageGraph(p, [], error="Syft resolution failed: x",
                                                        resolver="syft"))
    graph = resolve_graph(_Client(offline=False), PKG, "auto")
    assert graph.error == f"{NO_DEPSDEV_GRAPH}; Syft resolution failed: x"


def test_syft_mode_resolves_every_package_and_rows_carry_the_resolver(monkeypatch):
    calls: list[str] = []
    monkeypatch.setattr(collect_module, "resolve_with_syft", _syft_stub(calls))
    graphs, repos = collect(_Client(offline=False, graph_found=True), [PKG], resolver="syft")
    assert calls == ["demo"] and graphs[0].resolver == "syft"
    assert set(repos) == {("demo", "1.0"), ("x", "1")}
