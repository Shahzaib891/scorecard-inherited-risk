"""SBOM parsing and SBOM-versus-deps.dev comparison."""

from inherited_risk.sbom import (
    STATUS_MATCH,
    STATUS_ONLY_DEPSDEV,
    STATUS_ONLY_SBOM,
    STATUS_TOOLING,
    STATUS_VERSION_DIFFERS,
    compare,
    normalize,
    parse_cyclonedx,
    summarize,
)


def test_parse_cyclonedx_keeps_pypi_components_with_normalized_names():
    document = {"components": [
        {"name": "Jinja2", "version": "3.1.6", "purl": "pkg:pypi/jinja2@3.1.6"},
        {"name": "typing_extensions", "version": "4.15.0",
         "purl": "pkg:pypi/typing-extensions@4.15.0"},
        {"name": "some-file", "type": "file"},
    ]}
    assert parse_cyclonedx(document) == {"jinja2": "3.1.6", "typing-extensions": "4.15.0"}
    assert parse_cyclonedx({}) == {}


def test_normalize_follows_pep_503():
    assert normalize("Typing_Extensions") == normalize("typing.extensions") == "typing-extensions"


def test_compare_classifies_every_name_and_skips_the_root():
    sbom = {"pytest": "9.2.0", "pluggy": "1.6.0", "colorama": "0.4.6",
            "pygments": "2.21.0", "pip": "25.0"}
    depsdev = {"pluggy": "1.6.0", "pygments": "2.20.0", "exceptiongroup": "1.3.0"}
    statuses = {r.dependency: r.status for r in compare("pytest", sbom, depsdev)}
    assert statuses == {
        "pluggy": STATUS_MATCH,
        "pygments": STATUS_VERSION_DIFFERS,
        "colorama": STATUS_ONLY_SBOM,
        "exceptiongroup": STATUS_ONLY_DEPSDEV,
        "pip": STATUS_TOOLING,
    }


def test_versions_compare_by_pep_440_not_by_string():
    rows = compare("pkg", {"packaging": "26.4", "idna": "3.22"},
                   {"packaging": "26.4.0", "idna": "3.21"})
    statuses = {r.dependency: r.status for r in rows}
    assert statuses == {"packaging": STATUS_MATCH, "idna": STATUS_VERSION_DIFFERS}


def test_summary_leaves_installer_tooling_out_of_agreement():
    rows = compare("pkg", {"a": "1", "pip": "25"}, {"a": "1", "b": "2"})
    summary = summarize("pkg", "1.0", rows)
    assert summary["dependencies_compared"] == 2
    assert summary["exact_agreement"] == 0.5
    assert summary["installer_tooling"] == ["pip"]
