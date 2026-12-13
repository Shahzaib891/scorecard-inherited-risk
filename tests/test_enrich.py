from inherited_risk.enrich import (
    SOURCE_DEPSDEV,
    SOURCE_SCORECARD_API,
    lowest_allowed_version,
    merge_aliases,
    merge_scorecard_sources,
    parse_depsdev_project,
    parse_osv_vulnerability,
    parse_scorecard_api,
    sample_versions_evenly,
)
from inherited_risk.models import ScorecardResult, Vulnerability

API_RESPONSE = {
    "date": "2026-11-30",
    "repo": {"name": "github.com/psf/requests"},
    "score": 7.7,
    "checks": [
        {"name": "Maintained", "score": 3, "reason": "few commits"},
        {"name": "Branch-Protection", "score": -1, "reason": "internal error"},
    ],
}

DEPSDEV_RESPONSE = {
    "projectKey": {"id": "github.com/psf/requests"},
    "scorecard": {
        "date": "2026-08-24T00:00:00Z",
        "overallScore": 8.2,
        "checks": [{"name": "Code-Review", "score": 8, "reason": "11/13 approved"}],
    },
}


def test_parse_scorecard_api_response():
    result = parse_scorecard_api(API_RESPONSE, "github.com/psf/requests")
    assert result.overall == 7.7
    assert result.date == "2026-11-30"
    assert result.source == SOURCE_SCORECARD_API
    assert result.checks == {"Maintained": 3, "Branch-Protection": -1}
    assert result.reasons["Maintained"] == "few commits"


def test_parse_depsdev_project_response():
    result = parse_depsdev_project(DEPSDEV_RESPONSE, "github.com/psf/requests")
    assert result.overall == 8.2
    assert result.date == "2026-08-24"
    assert result.source == SOURCE_DEPSDEV
    assert result.checks == {"Code-Review": 8}


def test_missing_scorecard_data_parses_to_none():
    assert parse_scorecard_api(None, "x") is None
    assert parse_depsdev_project({"projectKey": {"id": "x"}}, "x") is None
    assert parse_depsdev_project(None, "x") is None


def _card(repo: str, source: str) -> ScorecardResult:
    return ScorecardResult(repo, 5.0, "2026-01-01", source)


def test_source_with_higher_coverage_is_primary_and_other_fills_gaps():
    repos = ["r1", "r2", "r3"]
    api = {"r1": _card("r1", SOURCE_SCORECARD_API)}
    depsdev = {"r1": _card("r1", SOURCE_DEPSDEV), "r2": _card("r2", SOURCE_DEPSDEV)}

    chosen, coverage = merge_scorecard_sources(repos, api, depsdev)

    assert coverage["primary"] == SOURCE_DEPSDEV
    assert coverage["filled_by_fallback"] == 0
    assert chosen["r1"].source == SOURCE_DEPSDEV
    assert chosen["r3"] is None
    assert coverage["either"] == 2


def test_tie_in_coverage_prefers_fresher_scorecard_api_and_fills_from_depsdev():
    repos = ["r1", "r2"]
    api = {"r1": _card("r1", SOURCE_SCORECARD_API)}
    depsdev = {"r2": _card("r2", SOURCE_DEPSDEV)}

    chosen, coverage = merge_scorecard_sources(repos, api, depsdev)

    assert coverage["primary"] == SOURCE_SCORECARD_API
    assert coverage["filled_by_fallback"] == 1
    assert chosen["r2"].source == SOURCE_DEPSDEV


def test_osv_aliases_are_merged_and_highest_severity_kept():
    ghsa = Vulnerability("GHSA-aaaa", ("CVE-1", "PYSEC-1"), "flaw", "HIGH", "2025-01-02")
    pysec = Vulnerability("PYSEC-1", ("CVE-1",), "", "UNKNOWN", "2025-01-01")
    other = Vulnerability("GHSA-bbbb", (), "other", "LOW", "2025-03-01")

    merged = merge_aliases([pysec, other, ghsa])

    assert [v.id for v in merged] == ["GHSA-aaaa", "GHSA-bbbb"]
    assert merged[0].severity == "HIGH"
    assert set(merged[0].aliases) == {"CVE-1", "PYSEC-1"}
    assert merged[0].published == "2025-01-01"


def test_lowest_allowed_version_respects_specifiers_and_skips_prereleases():
    versions = ["1.0", "1.9", "2.0rc1", "2.0", "2.5", "3.0", "not-a-version"]
    assert lowest_allowed_version(">=2", versions) == "2.0"
    assert lowest_allowed_version("<3,>=2.1", versions) == "2.5"
    assert lowest_allowed_version("", versions) == "1.0"
    assert lowest_allowed_version(">=9", versions) is None
    assert lowest_allowed_version("this is not a specifier", versions) is None


def test_versions_for_rename_probe_span_publication_history():
    versions = [{"versionKey": {"version": str(i)}, "publishedAt": f"2020-01-{i + 1:02d}"}
                for i in range(10)]
    picked = sample_versions_evenly(list(reversed(versions)), 4)
    assert picked[0] == "0" and picked[-1] == "9" and len(picked) == 4
    assert sample_versions_evenly(versions[:2], 6) == ["0", "1"]
    assert sample_versions_evenly([], 6) == []


def test_withdrawn_osv_record_is_ignored():
    assert parse_osv_vulnerability({"id": "GHSA-x", "withdrawn": "2025-01-01T00:00:00Z"}) is None
    parsed = parse_osv_vulnerability(
        {"id": "PYSEC-2", "details": "line one\nline two", "published": "2025-05-05T00:00:00Z"}
    )
    assert parsed.summary == "line one"
    assert parsed.severity == "UNKNOWN"
