from inherited_risk.collect import normalize_repo_url, parse_dependency_graph, parse_repo_mapping


def _node(name: str, relation: str) -> dict:
    return {"versionKey": {"system": "PYPI", "name": name, "version": "1.0"},
            "relation": relation, "bundled": False, "errors": []}


def test_graph_depth_uses_shortest_path_in_a_diamond():
    # root -> a -> c, root -> b -> c, c -> d
    data = {
        "nodes": [_node("root", "SELF"), _node("a", "DIRECT"), _node("b", "DIRECT"),
                  _node("c", "INDIRECT"), _node("d", "INDIRECT")],
        "edges": [{"fromNode": 0, "toNode": 1}, {"fromNode": 0, "toNode": 2},
                  {"fromNode": 1, "toNode": 3}, {"fromNode": 2, "toNode": 3},
                  {"fromNode": 3, "toNode": 4}],
    }
    deps = {d.name: d for d in parse_dependency_graph(data)}

    assert set(deps) == {"a", "b", "c", "d"}
    assert deps["a"].is_direct and deps["a"].path == ("a",)
    assert deps["c"].depth == 2 and deps["c"].path == ("a", "c")
    assert deps["d"].depth == 3 and deps["d"].path == ("a", "c", "d")


def test_graph_with_no_nodes_is_empty():
    assert parse_dependency_graph({"nodes": [], "edges": []}) == []


def test_repo_mapping_prefers_depsdev_relation_and_keeps_provenance():
    data = {
        "relatedProjects": [{"projectKey": {"id": "github.com/Psf/Requests"},
                             "relationProvenance": "UNVERIFIED_METADATA",
                             "relationType": "SOURCE_REPO"}],
        "links": [{"label": "SOURCE_REPO", "url": "https://github.com/other/repo"}],
    }
    mapping = parse_repo_mapping(data)
    assert mapping.repo_id == "github.com/psf/requests"
    assert mapping.provenance == "UNVERIFIED_METADATA"


def test_repo_mapping_falls_back_to_package_link_then_to_none():
    linked = parse_repo_mapping(
        {"links": [{"label": "SOURCE_REPO", "url": "https://github.com/pallets/flask.git"}]}
    )
    assert linked.repo_id == "github.com/pallets/flask"
    assert linked.provenance == "PACKAGE_LINK"

    unmapped = parse_repo_mapping(
        {"links": [{"label": "SOURCE_REPO", "url": "https://example.org/project"}]}
    )
    assert unmapped.repo_id is None
    assert parse_repo_mapping(None).repo_id is None


def test_github_site_pages_are_not_accepted_as_repositories():
    # Real case: hatchling's metadata maps to a GitHub Sponsors page.
    data = {
        "relatedProjects": [{"projectKey": {"id": "github.com/sponsors/ofek"},
                             "relationProvenance": "UNVERIFIED_METADATA",
                             "relationType": "SOURCE_REPO"}],
        "links": [{"label": "SOURCE_REPO", "url": "https://github.com/pypa/hatch"}],
    }
    assert parse_repo_mapping(data).repo_id == "github.com/pypa/hatch"
    assert parse_repo_mapping({"relatedProjects": data["relatedProjects"]}).repo_id is None


def test_requirements_from_all_incoming_edges_are_combined():
    data = {
        "nodes": [_node("root", "SELF"), _node("a", "DIRECT"), _node("c", "INDIRECT")],
        "edges": [{"fromNode": 0, "toNode": 1, "requirement": ">=1"},
                  {"fromNode": 0, "toNode": 2, "requirement": ">=2"},
                  {"fromNode": 1, "toNode": 2, "requirement": "<4,>=2.5"}],
    }
    deps = {d.name: d for d in parse_dependency_graph(data)}
    assert deps["c"].requirement == "<4,>=2.5,>=2"


def test_normalize_repo_url_variants():
    assert normalize_repo_url("git+https://github.com/A/B.git") == "github.com/a/b"
    assert normalize_repo_url("https://gitlab.com/group/proj/-/tree/main") == "gitlab.com/group/proj"
    assert normalize_repo_url("https://pypi.org/project/x") is None
