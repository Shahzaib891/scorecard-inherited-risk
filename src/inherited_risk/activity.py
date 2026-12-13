"""Long-term maintenance signals for dependencies that score 0 on Scorecard's Maintained check.

Maintained = 0 means "no commits or issue activity in the last 90 days". That
describes an abandoned project, but also a small library that is simply
finished. This module gathers public signals with a longer horizon so the two
cases can be told apart (the rule itself lives in ``analyze.assess_maintenance``):

* release history and newest release date - deps.dev
* last commit, archived flag, open/closed issue counts - GitHub REST API
* lifecycle classifier ("Development Status :: 7 - Inactive") - PyPI
* daily downloads for the last 180 days - pypistats.org
* advisories against the newest release - OSV (filled in by the enrich stage)
"""

from __future__ import annotations

import logging
from datetime import date
from typing import Any

import requests
from packaging.version import InvalidVersion, Version

from . import config
from .collect import package_url
from .http_client import CachedClient, CachedResponse
from .models import ActivitySignals
from .sample import fetch_classifiers

log = logging.getLogger(__name__)

INACTIVE_CLASSIFIER = "Development Status :: 7 - Inactive"
_GITHUB_PREFIX = "github.com/"


def _safe_get(client: CachedClient, url: str, trim: Any = None) -> CachedResponse | None:
    """GET that turns a failed request into missing data instead of a crashed run."""
    try:
        return client.get(url, trim=trim)
    except (requests.HTTPError, RuntimeError) as exc:
        log.warning("No activity data from %s: %s", url, exc)
        return None


def release_history(data: dict[str, Any] | None) -> dict[str, Any]:
    """Newest stable version, first/last release dates and stable release count.

    Uses a deps.dev /systems/pypi/packages/{name} response. Pre-releases are
    left out so a burst of release candidates does not look like activity.
    """
    stable = []
    for entry in (data or {}).get("versions") or []:
        raw = entry["versionKey"]["version"]
        try:
            if Version(raw).is_prerelease:
                continue
        except InvalidVersion:
            continue
        stable.append(entry)
    dates = sorted(e["publishedAt"][:10] for e in stable if e.get("publishedAt"))
    default = next((e for e in stable if e.get("isDefault")), None)
    return {
        "latest_version": default["versionKey"]["version"] if default else None,
        "first_release": dates[0] if dates else None,
        "last_release": ((default or {}).get("publishedAt") or "")[:10]
        or (dates[-1] if dates else None),
        "release_count": len(stable) if stable else None,
    }


def download_trend(data: dict[str, Any] | None) -> tuple[int | None, int | None]:
    """Downloads in the last 90 days and the 90 days before, without mirrors.

    Uses a pypistats.org /packages/{name}/overall response. Returns (None, None)
    when fewer than 180 days of data are available.
    """
    rows = sorted(
        (r["date"], int(r["downloads"]))
        for r in (data or {}).get("data") or []
        if r.get("category") == "without_mirrors"
    )
    if len(rows) < 180:
        return None, None
    window = [d for _, d in rows[-180:]]
    return sum(window[90:]), sum(window[:90])


def _github(client: CachedClient, repo_id: str) -> dict[str, Any]:
    """Archived flag, last commit date and issue counts for a github.com repository."""
    if not repo_id.startswith(_GITHUB_PREFIX):
        return {}
    slug = repo_id[len(_GITHUB_PREFIX):]
    base = f"{config.GITHUB_API}/repos/{slug}"
    signals: dict[str, Any] = {}

    repo = _safe_get(client, base, trim=lambda d: {
        "full_name": d.get("full_name"), "archived": d.get("archived"),
        "pushed_at": d.get("pushed_at"),
    })
    if repo and repo.found:
        signals["archived"] = repo.data.get("archived")

    commits = _safe_get(client, f"{base}/commits?per_page=1", trim=lambda d: [
        {"date": c["commit"]["committer"]["date"]} for c in d[:1]
    ])
    if commits and commits.found and commits.data:
        signals["last_commit"] = commits.data[0]["date"][:10]

    for state in ("open", "closed"):
        search = _safe_get(
            client,
            f"{config.GITHUB_API}/search/issues?q=repo:{slug}+is:issue+is:{state}&per_page=1",
            trim=lambda d: {"total_count": d.get("total_count")},
        )
        if search and search.found:
            signals[f"{state}_issues"] = search.data.get("total_count")
    return signals


def collect_activity(client: CachedClient, dependency: str, repo_id: str) -> ActivitySignals:
    """Gather every available signal for one dependency; unavailable ones stay None."""
    versions = _safe_get(client, package_url(dependency))
    history = release_history(versions.data if versions and versions.found else None)

    classifiers = None
    if history["latest_version"]:
        try:
            classifiers = fetch_classifiers(client, dependency, history["latest_version"])
        except (requests.HTTPError, RuntimeError) as exc:
            log.warning("No PyPI classifiers for %s: %s", dependency, exc)

    stats = _safe_get(
        client, f"{config.PYPISTATS_API}/packages/{dependency.lower()}/overall?mirrors=false"
    )
    recent, prior = download_trend(stats.data if stats and stats.found else None)

    fetched = [r.fetched_at for r in (versions, stats) if r is not None]
    as_of = max(fetched)[:10] if fetched else date.today().isoformat()

    return ActivitySignals(
        dependency=dependency,
        repo_id=repo_id,
        as_of=as_of,
        inactive_classifier=None if classifiers is None else INACTIVE_CLASSIFIER in classifiers,
        downloads_recent_90d=recent,
        downloads_prior_90d=prior,
        **history,
        **_github(client, repo_id),
    )
