"""Finished-vs-abandoned rule for Maintained = 0 and the signal parsers behind it."""

from dataclasses import replace

from inherited_risk import config
from inherited_risk.activity import download_trend, release_history
from inherited_risk.analyze import (
    MAINTENANCE_ABANDONED,
    MAINTENANCE_STABLE,
    MAINTENANCE_UNCLEAR,
    assess_maintenance,
)
from inherited_risk.http_client import _HostRateLimiter
from inherited_risk.models import ActivitySignals

RULE = config.MaintenanceRule()

FINISHED = ActivitySignals(
    dependency="tinylib",
    repo_id="github.com/example/tinylib",
    as_of="2026-12-01",
    latest_version="2.0.0",
    first_release="2015-01-01",
    last_release="2025-06-01",
    release_count=20,
    last_commit="2025-06-01",
    archived=False,
    open_issues=10,
    closed_issues=90,
    inactive_classifier=False,
    latest_release_advisories=0,
    downloads_recent_90d=1000,
    downloads_prior_90d=1000,
)


def test_long_history_recent_release_and_steady_use_is_finished():
    assert assess_maintenance(FINISHED, RULE).label == MAINTENANCE_STABLE


def test_any_warning_sign_means_likely_abandoned():
    for change in (
        {"archived": True},
        {"inactive_classifier": True},
        {"latest_release_advisories": 2},
        {"last_commit": "2022-01-01", "last_release": "2022-01-01",
         "open_issues": 80, "closed_issues": 20},
    ):
        result = assess_maintenance(replace(FINISHED, **change), RULE)
        assert result.label == MAINTENANCE_ABANDONED, change
        assert result.warning_signs


def test_old_but_tidy_project_is_unclear_not_abandoned():
    # No commit for years, but most issues are closed: not enough to call it abandoned.
    signals = replace(FINISHED, last_commit="2021-01-01", last_release="2021-01-01")
    result = assess_maintenance(signals, RULE)
    assert result.label == MAINTENANCE_UNCLEAR
    assert "not met" in result.explanation


def test_short_history_is_unclear():
    result = assess_maintenance(replace(FINISHED, release_count=4), RULE)
    assert result.label == MAINTENANCE_UNCLEAR


def test_falling_downloads_block_finished():
    result = assess_maintenance(replace(FINISHED, downloads_recent_90d=600), RULE)
    assert result.label == MAINTENANCE_UNCLEAR


def test_missing_data_never_counts_as_finished():
    result = assess_maintenance(replace(FINISHED, open_issues=None), RULE)
    assert result.label == MAINTENANCE_UNCLEAR
    assert "no data for" in result.explanation


def test_release_history_ignores_prereleases_and_uses_default_version():
    data = {"versions": [
        {"versionKey": {"version": "1.0"}, "publishedAt": "2018-01-01T00:00:00Z"},
        {"versionKey": {"version": "2.0"}, "publishedAt": "2020-01-01T00:00:00Z",
         "isDefault": True},
        {"versionKey": {"version": "3.0rc1"}, "publishedAt": "2021-01-01T00:00:00Z"},
    ]}
    assert release_history(data) == {
        "latest_version": "2.0", "first_release": "2018-01-01",
        "last_release": "2020-01-01", "release_count": 2,
    }
    assert release_history(None)["release_count"] is None


def test_download_trend_compares_last_90_days_with_previous_90():
    rows = [{"category": "without_mirrors", "date": f"d{i:03d}", "downloads": 1 if i < 90 else 2}
            for i in range(180)]
    rows.append({"category": "with_mirrors", "date": "d000", "downloads": 999})
    assert download_trend({"data": rows}) == (180, 90)
    assert download_trend({"data": rows[:100]}) == (None, None)


def test_rate_limiter_uses_the_most_specific_path_prefix():
    limiter = _HostRateLimiter({"api.github.com": 1.0, "api.github.com/search": 6.5})
    assert limiter.key_for("https://api.github.com/search/issues?q=x") == "api.github.com/search"
    assert limiter.key_for("https://api.github.com/repos/a/b") == "api.github.com"
