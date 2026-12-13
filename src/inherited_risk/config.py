"""Central configuration: paths, API endpoints, sampling rule and risk thresholds.

Every number that influences a finding lives here so it can be reviewed in one
place and changed without touching the pipeline code.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parents[2]
DATA_DIR = PROJECT_ROOT / "data"
CACHE_DIR = DATA_DIR / "cache"
SAMPLE_FILE = DATA_DIR / "sample.json"
RESULTS_DIR = PROJECT_ROOT / "results"

DEPSDEV_API = "https://api.deps.dev/v3"
SCORECARD_API = "https://api.securityscorecards.dev"
OSV_API = "https://api.osv.dev/v1"
PYPISTATS_API = "https://pypistats.org/api"
PYPI_API = "https://pypi.org/pypi"
GITHUB_API = "https://api.github.com"
TOP_PYPI_URL = "https://hugovk.dev/top-pypi-packages/top-pypi-packages.min.json"

# Minimum seconds between two requests to the same host.
RATE_LIMIT_SECONDS = {
    "api.deps.dev": 0.1,
    "api.securityscorecards.dev": 0.2,
    "api.osv.dev": 0.1,
    "pypi.org": 0.1,
    "hugovk.dev": 0.5,
    "api.github.com": 1.0,
    # Unauthenticated GitHub search allows 10 requests per minute.
    "api.github.com/search": 6.5,
    "pypistats.org": 1.0,
}
# Optional: a GitHub token raises GitHub's rate limits. It is sent only to
# api.github.com and never written to the cache.
GITHUB_TOKEN_ENV = "GITHUB_TOKEN"
# Older releases checked per package when looking for a former repository name.
RENAME_PROBE_VERSIONS = 6
MAX_RETRIES = 5
REQUEST_TIMEOUT_SECONDS = 60
MAX_WORKERS = 4


@dataclass(frozen=True)
class SamplingRule:
    """The reproducible rule used to choose the package sample (see DESIGN.md)."""

    candidate_pool: int = 300
    per_domain: int = 4
    # Checked in order; a package belongs to the first domain whose prefix matches
    # one of its PyPI Trove classifiers.
    domains: tuple[tuple[str, tuple[str, ...]], ...] = (
        ("ml", ("Topic :: Scientific/Engineering :: Artificial Intelligence",)),
        ("security", ("Topic :: Security",)),
        (
            "web",
            (
                "Framework :: Django",
                "Framework :: Flask",
                "Framework :: FastAPI",
                "Topic :: Internet :: WWW/HTTP :: WSGI",
                "Topic :: Internet :: WWW/HTTP :: HTTP Servers",
                "Topic :: Internet :: WWW/HTTP :: Dynamic Content",
            ),
        ),
        ("data", ("Topic :: Scientific/Engineering", "Topic :: Database")),
        (
            "devtools",
            (
                "Topic :: Software Development :: Build Tools",
                "Topic :: Software Development :: Testing",
                "Topic :: Software Development :: Libraries :: Application Frameworks",
            ),
        ),
    )
    excluded_prefixes: tuple[str, ...] = ("types-",)


@dataclass(frozen=True)
class Thresholds:
    """Cut-offs that turn raw scores into the categories used in the findings."""

    good_overall: float = 7.0
    low_overall: float = 4.0
    # A check scoring at or below this value (0-10 scale) counts as failing.
    # -1 means "inconclusive / not applicable" and is never counted as a failure.
    check_fail_at_or_below: int = 4
    # A score of 0 on any of these checks flags a dependency regardless of its
    # overall score, because a weighted average can hide them.
    critical_checks: tuple[str, ...] = ("Dangerous-Workflow", "Maintained")
    sensitivity_good: tuple[float, ...] = (6.0, 7.0, 8.0)
    sensitivity_low: tuple[float, ...] = (3.0, 4.0, 5.0)


@dataclass(frozen=True)
class MaintenanceRule:
    """Rule that separates "finished" from "abandoned" when Maintained scores 0.

    Scorecard's Maintained check only looks at the last 90 days, so a small,
    complete library and an abandoned one look identical to it. The rule below
    uses longer-term public signals instead. It is deliberately conservative:
    a dependency is called "likely stable/finished" only when every condition
    holds and no warning sign is present; missing data leads to "unclear".
    """

    # Warning signs, any one of which makes the dependency "likely abandoned":
    # the repository is archived, the package declares "Development Status ::
    # 7 - Inactive", its newest release has public advisories, or there has been
    # no commit for this long while most issues stay open.
    abandoned_after_days_without_commit: int = 730
    abandoned_open_issue_share: float = 0.5
    # Conditions that must all hold for "likely stable/finished".
    stable_min_history_years: float = 3.0
    stable_min_releases: int = 10
    stable_max_days_since_activity: int = 730
    stable_max_open_issue_share: float = 0.5
    stable_max_download_decline: float = 0.25


# Rough effort a maintainer needs to move a failing check, used to report
# "where help is needed" rather than who is at fault. These are the author's
# estimates from the Scorecard check documentation, not official values.
FIX_EFFORT = {
    "Security-Policy": "low",
    "License": "low",
    "Token-Permissions": "low",
    "Dependency-Update-Tool": "low",
    "Branch-Protection": "low",
    "Dangerous-Workflow": "low",
    "Webhooks": "low",
    "Pinned-Dependencies": "medium",
    "SAST": "medium",
    "Packaging": "medium",
    "Binary-Artifacts": "medium",
    "Signed-Releases": "medium",
    "CII-Best-Practices": "medium",
    "CI-Tests": "medium",
    "Vulnerabilities": "medium",
    "Code-Review": "high",
    "Fuzzing": "high",
    "Maintained": "high",
    "Contributors": "high",
}


@dataclass(frozen=True)
class Settings:
    """Bundle of configuration passed through the pipeline."""

    sampling: SamplingRule = field(default_factory=SamplingRule)
    thresholds: Thresholds = field(default_factory=Thresholds)
    maintenance: MaintenanceRule = field(default_factory=MaintenanceRule)
    offline: bool = False
