"""Enrich stage: OpenSSF Scorecard results per repository and OSV advisories per version."""

from __future__ import annotations

import logging
from dataclasses import replace
from typing import Any
from urllib.parse import quote

import requests
from packaging.specifiers import InvalidSpecifier, SpecifierSet
from packaging.version import InvalidVersion, Version

from . import config
from .activity import collect_activity
from .collect import fetch_repo_mapping, package_url
from .http_client import CachedClient, parallel_map
from .models import (
    SEVERITY_ORDER,
    ActivitySignals,
    Dataset,
    PackageGraph,
    RepoMapping,
    ScorecardResult,
    Vulnerability,
)

log = logging.getLogger(__name__)

SOURCE_SCORECARD_API = "scorecard-api"
SOURCE_DEPSDEV = "deps.dev"
_OSV_BATCH_SIZE = 500


# --- Scorecard -------------------------------------------------------------------


def parse_scorecard_api(data: dict[str, Any] | None, repo_id: str) -> ScorecardResult | None:
    """Parse a response from api.securityscorecards.dev/projects/{repo}."""
    if not data or data.get("score") is None:
        return None
    checks = data.get("checks") or []
    return ScorecardResult(
        repo_id=repo_id,
        overall=float(data["score"]),
        date=str(data.get("date", ""))[:10],
        source=SOURCE_SCORECARD_API,
        checks={c["name"]: int(c["score"]) for c in checks},
        reasons={c["name"]: c.get("reason") or "" for c in checks},
    )


def parse_depsdev_project(data: dict[str, Any] | None, repo_id: str) -> ScorecardResult | None:
    """Parse the ``scorecard`` block of a deps.dev /v3/projects/{id} response."""
    scorecard = (data or {}).get("scorecard")
    if not scorecard or scorecard.get("overallScore") is None:
        return None
    checks = scorecard.get("checks") or []
    return ScorecardResult(
        repo_id=repo_id,
        overall=float(scorecard["overallScore"]),
        date=str(scorecard.get("date", ""))[:10],
        source=SOURCE_DEPSDEV,
        checks={c["name"]: int(c["score"]) for c in checks},
        reasons={c["name"]: c.get("reason") or "" for c in checks},
    )


def fetch_scorecard_api(client: CachedClient, repo_id: str) -> ScorecardResult | None:
    response = client.get(f"{config.SCORECARD_API}/projects/{repo_id}")
    return parse_scorecard_api(response.data if response.found else None, repo_id)


def fetch_depsdev_scorecard(client: CachedClient, repo_id: str) -> ScorecardResult | None:
    response = client.get(f"{config.DEPSDEV_API}/projects/{quote(repo_id, safe='')}")
    return parse_depsdev_project(response.data if response.found else None, repo_id)


def merge_scorecard_sources(
    repo_ids: list[str],
    api_results: dict[str, ScorecardResult | None],
    depsdev_results: dict[str, ScorecardResult | None],
) -> tuple[dict[str, ScorecardResult | None], dict[str, object]]:
    """Use the source with higher coverage as primary and the other to fill gaps.

    Ties go to the Scorecard API because it is refreshed more often. The
    returned coverage summary is written into summary.json so the choice is
    auditable.
    """
    api_hits = sum(1 for r in repo_ids if api_results.get(r))
    depsdev_hits = sum(1 for r in repo_ids if depsdev_results.get(r))
    if api_hits >= depsdev_hits:
        primary, fallback = api_results, depsdev_results
        primary_name, fallback_name = SOURCE_SCORECARD_API, SOURCE_DEPSDEV
    else:
        primary, fallback = depsdev_results, api_results
        primary_name, fallback_name = SOURCE_DEPSDEV, SOURCE_SCORECARD_API

    chosen: dict[str, ScorecardResult | None] = {}
    for repo_id in repo_ids:
        chosen[repo_id] = primary.get(repo_id) or fallback.get(repo_id)

    coverage = {
        "repositories": len(repo_ids),
        "scorecard_api": api_hits,
        "depsdev": depsdev_hits,
        "either": sum(1 for r in repo_ids if chosen[r]),
        "primary": primary_name,
        "fallback": fallback_name,
        "filled_by_fallback": sum(
            1 for r in repo_ids if not primary.get(r) and fallback.get(r)
        ),
    }
    return chosen, coverage


def fetch_scorecards(
    client: CachedClient, repo_ids: list[str]
) -> tuple[dict[str, ScorecardResult | None], dict[str, object]]:
    log.info("Fetching Scorecard results for %d repositories from both sources", len(repo_ids))
    api = dict(zip(repo_ids, parallel_map(lambda r: fetch_scorecard_api(client, r), repo_ids)))
    depsdev = dict(
        zip(repo_ids, parallel_map(lambda r: fetch_depsdev_scorecard(client, r), repo_ids))
    )
    return merge_scorecard_sources(repo_ids, api, depsdev)


# --- Renamed repositories --------------------------------------------------------


def sample_versions_evenly(versions: list[dict[str, Any]], count: int) -> list[str]:
    """Pick up to ``count`` versions spread evenly over publication history."""
    ordered = sorted(versions, key=lambda v: v.get("publishedAt") or "")
    if not ordered:
        return []
    n = len(ordered)
    k = min(count, n)
    indexes = sorted({round(i * (n - 1) / max(k - 1, 1)) for i in range(k)})
    return [ordered[i]["versionKey"]["version"] for i in indexes]


def former_repo_names(client: CachedClient, package: str, current_repo: str) -> list[str]:
    """Repository ids that older releases of ``package`` pointed to, if different."""
    response = client.get(package_url(package))
    if not response.found:
        return []
    names: list[str] = []
    for version in sample_versions_evenly(
        response.data.get("versions") or [], config.RENAME_PROBE_VERSIONS
    ):
        repo_id = fetch_repo_mapping(client, package, version).repo_id
        if repo_id and repo_id != current_repo and repo_id not in names:
            names.append(repo_id)
    return names


def github_redirects_to(client: CachedClient, old_repo: str, new_repo: str) -> bool:
    """True if GitHub resolves ``old_repo`` to ``new_repo`` (i.e. it was renamed/moved)."""
    prefix = "github.com/"
    if not (old_repo.startswith(prefix) and new_repo.startswith(prefix)):
        return False
    try:
        response = client.get(
            f"{config.GITHUB_API}/repos/{old_repo[len(prefix):]}",
            trim=lambda d: {"full_name": d.get("full_name")},
        )
    except (requests.HTTPError, RuntimeError) as exc:
        log.warning("Could not verify %s -> %s on GitHub: %s", old_repo, new_repo, exc)
        return False
    full_name = (response.data or {}).get("full_name") or ""
    return response.found and full_name.lower() == new_repo[len(prefix):]


def recover_renamed_repositories(
    client: CachedClient,
    unscored: list[str],
    repos: dict[tuple[str, str], RepoMapping],
    primary: str,
) -> dict[str, ScorecardResult]:
    """Find Scorecard results stored under a verified former repository name.

    Scorecard's data is keyed by repository name, so a project that moved
    (e.g. tiangolo/fastapi -> fastapi/fastapi) can look unscored under its new
    name. A former name is only used when GitHub confirms it redirects to the
    current repository, so the score is known to describe the same project.
    """
    packages_by_repo: dict[str, set[str]] = {}
    for (name, _), mapping in repos.items():
        if mapping.repo_id:
            packages_by_repo.setdefault(mapping.repo_id, set()).add(name)

    fetchers = [fetch_scorecard_api, fetch_depsdev_scorecard]
    if primary == SOURCE_DEPSDEV:
        fetchers.reverse()

    recovered: dict[str, ScorecardResult] = {}
    for repo in unscored:
        for package in sorted(packages_by_repo.get(repo, ())):
            for old in former_repo_names(client, package, repo):
                if not github_redirects_to(client, old, repo):
                    continue
                card = next((c for f in fetchers if (c := f(client, old))), None)
                if card:
                    recovered[repo] = replace(card, repo_id=repo, scored_as=old)
                    log.info("Scored %s via its former name %s", repo, old)
                    break
            if repo in recovered:
                break
    return recovered


# --- OSV -------------------------------------------------------------------------


def parse_osv_vulnerability(data: dict[str, Any]) -> Vulnerability | None:
    """Parse an OSV /v1/vulns/{id} record; withdrawn advisories return None."""
    if data.get("withdrawn"):
        return None
    severity = str((data.get("database_specific") or {}).get("severity") or "UNKNOWN").upper()
    if severity not in SEVERITY_ORDER:
        severity = "UNKNOWN"
    return Vulnerability(
        id=data["id"],
        aliases=tuple(sorted(data.get("aliases") or [])),
        summary=_first_line(data.get("summary") or data.get("details") or ""),
        severity=severity,
        published=str(data.get("published", ""))[:10],
    )


def _first_line(text: str, limit: int = 200) -> str:
    lines = text.strip().splitlines()
    return lines[0][:limit] if lines else ""


def merge_aliases(vulns: list[Vulnerability]) -> list[Vulnerability]:
    """Collapse advisories that describe the same issue under different ids.

    OSV often returns e.g. a GHSA and a PYSEC record for one flaw. Records
    sharing any id or alias are merged; the GHSA id is preferred as the label
    and the highest severity is kept.
    """
    groups: list[tuple[set[str], list[Vulnerability]]] = []
    for vuln in vulns:
        ids = {vuln.id, *vuln.aliases}
        overlapping = [g for g in groups if g[0] & ids]
        merged_ids, merged = set(ids), [vuln]
        for group in overlapping:
            merged_ids |= group[0]
            merged.extend(group[1])
            groups.remove(group)
        groups.append((merged_ids, merged))

    result = []
    for ids, members in groups:
        label = sorted(members, key=lambda v: (not v.id.startswith("GHSA-"), v.id))[0]
        severity = max((v.severity for v in members), key=SEVERITY_ORDER.index)
        result.append(
            Vulnerability(
                id=label.id,
                aliases=tuple(sorted(ids - {label.id})),
                summary=label.summary or next((v.summary for v in members if v.summary), ""),
                severity=severity,
                published=min(v.published for v in members),
            )
        )
    return sorted(result, key=lambda v: v.id)


def _query_batch(client: CachedClient, queries: list[dict[str, Any]]) -> list[list[str]]:
    """Run OSV querybatch, following per-query pagination tokens."""
    ids: list[list[str]] = []
    for start in range(0, len(queries), _OSV_BATCH_SIZE):
        chunk = queries[start : start + _OSV_BATCH_SIZE]
        response = client.post(f"{config.OSV_API}/querybatch", {"queries": chunk})
        if not response.found:
            raise RuntimeError("OSV querybatch returned no data")
        for query, result in zip(chunk, response.data.get("results", [])):
            found = [v["id"] for v in result.get("vulns") or []]
            token = result.get("next_page_token")
            while token:
                page = client.post(
                    f"{config.OSV_API}/querybatch",
                    {"queries": [{**query, "page_token": token}]},
                ).data["results"][0]
                found.extend(v["id"] for v in page.get("vulns") or [])
                token = page.get("next_page_token")
            ids.append(found)
    return ids


def fetch_vulnerabilities(
    client: CachedClient, versions: list[tuple[str, str]]
) -> dict[tuple[str, str], list[Vulnerability]]:
    """Return de-duplicated public OSV advisories for each (package, version)."""
    log.info("Querying OSV for %d package versions", len(versions))
    queries = [
        {"package": {"name": name, "ecosystem": "PyPI"}, "version": version}
        for name, version in versions
    ]
    ids_per_version = _query_batch(client, queries)
    unique_ids = sorted({i for ids in ids_per_version for i in ids})
    log.info("Fetching %d OSV advisory records", len(unique_ids))
    records = parallel_map(lambda i: client.get(f"{config.OSV_API}/vulns/{i}"), unique_ids)
    details = {
        i: parse_osv_vulnerability(r.data) for i, r in zip(unique_ids, records) if r.found
    }
    result = {}
    for key, ids in zip(versions, ids_per_version):
        vulns = [details[i] for i in ids if details.get(i)]
        result[key] = merge_aliases(vulns)
    return result


# --- Version floors ----------------------------------------------------------------


def lowest_allowed_version(requirement: str, versions: list[str]) -> str | None:
    """Lowest final release satisfying ``requirement`` (all versions if it is empty).

    This is the oldest version a resolver may legitimately keep installed, so
    advisories against it show what the declared range still permits.
    """
    try:
        spec = SpecifierSet(requirement)
    except InvalidSpecifier:
        log.debug("Unparseable requirement %r", requirement)
        return None
    allowed = []
    for raw in versions:
        try:
            parsed = Version(raw)
        except InvalidVersion:
            continue
        if spec.contains(parsed, prereleases=False):
            allowed.append((parsed, raw))
    return min(allowed)[1] if allowed else None


def compute_floors(
    client: CachedClient, graphs: list[PackageGraph]
) -> dict[tuple[str, str], str]:
    """Map (sampled package, dependency) to the lowest version its constraints allow."""
    names = sorted({d.name for g in graphs for d in g.dependencies})
    responses = parallel_map(lambda n: client.get(package_url(n)), names)
    known = {
        name: [v["versionKey"]["version"] for v in (r.data or {}).get("versions") or []]
        for name, r in zip(names, responses)
    }
    floors = {}
    for graph in graphs:
        for dep in graph.dependencies:
            floor = lowest_allowed_version(dep.requirement, known.get(dep.name, []))
            if floor:
                floors[(graph.package.name, dep.name)] = floor
    return floors


# --- Stage entry point ---------------------------------------------------------


def enrich(
    client: CachedClient,
    graphs: list[PackageGraph],
    repos: dict[tuple[str, str], RepoMapping],
) -> Dataset:
    """Attach Scorecard and OSV data to the collected graphs."""
    repo_ids = sorted({m.repo_id for m in repos.values() if m.repo_id})
    scorecards, coverage = fetch_scorecards(client, repo_ids)
    unscored = [r for r in repo_ids if scorecards[r] is None]
    recovered = recover_renamed_repositories(client, unscored, repos, str(coverage["primary"]))
    scorecards.update(recovered)
    coverage["recovered_via_former_name"] = len(recovered)
    coverage["scored_total"] = sum(1 for r in repo_ids if scorecards[r])

    activity = fetch_activity(client, graphs, repos, scorecards)
    latest_versions = {(a.dependency, a.latest_version) for a in activity.values()
                       if a.latest_version}

    floors = compute_floors(client, graphs)
    floor_versions = {(dep, floor) for (_, dep), floor in floors.items()}
    vulnerabilities = fetch_vulnerabilities(
        client, sorted(set(repos) | floor_versions | latest_versions)
    )
    activity = {
        name: replace(signals, latest_release_advisories=len(
            vulnerabilities.get((name, signals.latest_version), [])
        )) if signals.latest_version else signals
        for name, signals in activity.items()
    }
    return Dataset(
        graphs=graphs,
        repos=repos,
        scorecards=scorecards,
        vulnerabilities=vulnerabilities,
        scorecard_coverage=coverage,
        floors=floors,
        activity=activity,
    )


def fetch_activity(
    client: CachedClient,
    graphs: list[PackageGraph],
    repos: dict[tuple[str, str], RepoMapping],
    scorecards: dict[str, ScorecardResult | None],
) -> dict[str, ActivitySignals]:
    """Collect maintenance signals for every dependency whose repository has Maintained = 0."""
    targets: dict[str, str] = {}
    for graph in graphs:
        for dep in graph.dependencies:
            repo_id = repos.get((dep.name, dep.version), RepoMapping(None)).repo_id
            card = scorecards.get(repo_id) if repo_id else None
            if card and card.checks.get("Maintained") == 0:
                targets[dep.name] = repo_id
    log.info("Collecting maintenance signals for %d dependencies with Maintained = 0",
             len(targets))
    names = sorted(targets)
    results = [collect_activity(client, name, targets[name]) for name in names]
    return dict(zip(names, results))
