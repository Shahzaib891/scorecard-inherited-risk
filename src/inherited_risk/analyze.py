"""Analyze stage: classify dependencies, explain every flag and compute the answers.

Vocabulary used throughout:

* tier        - good / moderate / low by overall Scorecard score, or "unscored"
                when no score is available (never silently dropped).
* finding     - one explained reason a dependency is flagged for one package.
* risky       - a dependency with at least one finding of kind vulnerability,
                low_score or critical_check. "unscored" is reported separately:
                unknown is not the same as risky, and not the same as safe.
"""

from __future__ import annotations

from collections import Counter, defaultdict
from dataclasses import asdict, dataclass, replace
from datetime import date
from statistics import median
from typing import Any

from . import config
from .models import (
    SEVERITY_ORDER,
    ActivitySignals,
    Dataset,
    RepoMapping,
    ResolvedDependency,
    ScorecardResult,
    Vulnerability,
)

TIER_GOOD = "good"
TIER_MODERATE = "moderate"
TIER_LOW = "low"
TIER_UNSCORED = "unscored"

KIND_VULNERABILITY = "vulnerability"
KIND_LOW_SCORE = "low_score"
KIND_CRITICAL_CHECK = "critical_check"
KIND_UNSCORED = "unscored"
# Informational: the declared version range still admits a release with public
# advisories. Not counted as "risky" because the resolved version is not affected.
KIND_VULNERABLE_FLOOR = "vulnerable_floor"
RISK_KINDS = (KIND_VULNERABILITY, KIND_LOW_SCORE, KIND_CRITICAL_CHECK)

UNSCORED_NO_REPO = "no_repo_mapping"
UNSCORED_NOT_SCORED = "repo_not_scored"


# --- Classification rules --------------------------------------------------------


def score_tier(overall: float | None, thresholds: config.Thresholds) -> str:
    """Map an overall Scorecard score to a tier; None means unscored."""
    if overall is None:
        return TIER_UNSCORED
    if overall >= thresholds.good_overall:
        return TIER_GOOD
    if overall < thresholds.low_overall:
        return TIER_LOW
    return TIER_MODERATE


def failing_checks(scorecard: ScorecardResult, thresholds: config.Thresholds) -> list[str]:
    """Checks scoring 0..threshold. A score of -1 (inconclusive) is not a failure."""
    return sorted(
        name
        for name, score in scorecard.checks.items()
        if 0 <= score <= thresholds.check_fail_at_or_below
    )


def inconclusive_checks(scorecard: ScorecardResult) -> list[str]:
    return sorted(name for name, score in scorecard.checks.items() if score < 0)


@dataclass(frozen=True)
class Finding:
    """One explained reason a dependency is flagged for a sampled package."""

    package: str
    dependency: str
    dependency_version: str
    depth: int
    path: str
    kind: str
    detail: str
    severity: str
    explanation: str


def assess_dependency(
    package: str,
    dependency: ResolvedDependency,
    mapping: RepoMapping,
    scorecard: ScorecardResult | None,
    vulnerabilities: list[Vulnerability],
    thresholds: config.Thresholds,
) -> list[Finding]:
    """Return every finding for one dependency of one package, each with a reason."""
    path = " > ".join((package, *dependency.path))
    via = "directly" if dependency.is_direct else f"transitively via {path}"
    label = f"{dependency.name} {dependency.version}"

    def finding(kind: str, detail: str, severity: str, explanation: str) -> Finding:
        return Finding(package, dependency.name, dependency.version, dependency.depth,
                       path, kind, detail, severity, explanation)

    findings = [
        finding(
            KIND_VULNERABILITY,
            vuln.id,
            vuln.severity,
            f"{label} (used {via}) is affected by public advisory {vuln.id}"
            f" [{vuln.severity}]: {vuln.summary}",
        )
        for vuln in vulnerabilities
    ]

    if mapping.repo_id is None:
        findings.append(finding(
            KIND_UNSCORED, UNSCORED_NO_REPO, "info",
            f"{label} (used {via}) has no source repository on deps.dev, so it cannot be scored.",
        ))
        return findings
    if scorecard is None:
        findings.append(finding(
            KIND_UNSCORED, UNSCORED_NOT_SCORED, "info",
            f"{label} (used {via}) maps to {mapping.repo_id}, which has no Scorecard result"
            " in either data source.",
        ))
        return findings

    repo_text = mapping.repo_id
    if scorecard.scored_as:
        repo_text += f" (scored under its former name {scorecard.scored_as})"

    if score_tier(scorecard.overall, thresholds) == TIER_LOW:
        weakest = sorted(
            ((n, s) for n, s in scorecard.checks.items() if s >= 0), key=lambda x: (x[1], x[0])
        )[:3]
        weakest_text = ", ".join(f"{n} {s}/10" for n, s in weakest)
        findings.append(finding(
            KIND_LOW_SCORE, f"{scorecard.overall:.1f}", "medium",
            f"{label} (used {via}) comes from {repo_text}, overall Scorecard"
            f" {scorecard.overall:.1f}/10 (below {thresholds.low_overall:g})."
            f" Weakest checks: {weakest_text}.",
        ))

    for check in thresholds.critical_checks:
        if scorecard.checks.get(check) == 0:
            reason = scorecard.reasons.get(check, "")
            findings.append(finding(
                KIND_CRITICAL_CHECK, check, "high",
                f"{label} (used {via}) comes from {repo_text}, which scores 0/10 on"
                f" {check}: {reason}",
            ))
    return findings


def assess_floor(
    package: str,
    dependency: ResolvedDependency,
    floor: str | None,
    floor_vulnerabilities: list[Vulnerability],
) -> Finding | None:
    """Flag a declared range whose lowest allowed release has public advisories."""
    if not floor or floor == dependency.version or not floor_vulnerabilities:
        return None
    severity = max((v.severity for v in floor_vulnerabilities), key=SEVERITY_ORDER.index)
    ids = ", ".join(v.id for v in floor_vulnerabilities[:5])
    more = len(floor_vulnerabilities) - 5
    bound = (f"requires {dependency.name} {dependency.requirement}"
             if dependency.requirement else f"puts no lower bound on {dependency.name}")
    return Finding(
        package, dependency.name, dependency.version, dependency.depth,
        " > ".join((package, *dependency.path)), KIND_VULNERABLE_FLOOR, floor, severity,
        f"The dependency chain {bound}, so {dependency.name} {floor} is still an allowed"
        f" install. That release has {len(floor_vulnerabilities)} public advisories"
        f" ({ids}{f' and {more} more' if more > 0 else ''}). The resolved version"
        f" {dependency.version} is not affected; raising the lower bound would close this gap.",
    )


# --- Maintained = 0: finished or abandoned? ---------------------------------------

MAINTENANCE_STABLE = "likely stable/finished"
MAINTENANCE_ABANDONED = "likely abandoned"
MAINTENANCE_UNCLEAR = "unclear"


@dataclass(frozen=True)
class MaintenanceAssessment:
    """Outcome of the finished-vs-abandoned rule for one dependency."""

    dependency: str
    label: str
    warning_signs: tuple[str, ...]
    # (condition, met) where met is None when the data was not available.
    stable_conditions: tuple[tuple[str, bool | None], ...]
    explanation: str


def _days_between(earlier: str, later: str) -> int:
    return (date.fromisoformat(later[:10]) - date.fromisoformat(earlier[:10])).days


def open_issue_share(signals: ActivitySignals) -> float | None:
    if signals.open_issues is None or signals.closed_issues is None:
        return None
    total = signals.open_issues + signals.closed_issues
    return signals.open_issues / total if total else 0.0


def download_change(signals: ActivitySignals) -> float | None:
    """Relative change of the last 90 days of downloads against the 90 before."""
    if not signals.downloads_recent_90d or not signals.downloads_prior_90d:
        return None
    return signals.downloads_recent_90d / signals.downloads_prior_90d - 1


def assess_maintenance(
    signals: ActivitySignals, rule: config.MaintenanceRule
) -> MaintenanceAssessment:
    """Classify a Maintained = 0 dependency as likely finished, likely abandoned or unclear.

    Any warning sign gives "likely abandoned". Otherwise every stable condition
    must be met for "likely stable/finished"; a failed or unknown condition
    gives "unclear", so missing data never makes a dependency look safer.
    """
    as_of = signals.as_of
    share = open_issue_share(signals)
    commit_age = _days_between(signals.last_commit, as_of) if signals.last_commit else None

    warnings: list[str] = []
    if signals.archived:
        warnings.append("its repository is archived on GitHub")
    if signals.inactive_classifier:
        warnings.append("the package declares 'Development Status :: 7 - Inactive'")
    if signals.latest_release_advisories:
        warnings.append(f"its newest release {signals.latest_version} has"
                        f" {signals.latest_release_advisories} public advisories")
    if (commit_age is not None and commit_age > rule.abandoned_after_days_without_commit
            and share is not None and share > rule.abandoned_open_issue_share):
        warnings.append(f"no commit for {commit_age} days while {share:.0%} of issues are open")

    history_years = (_days_between(signals.first_release, as_of) / 365.25
                     if signals.first_release else None)
    activity_dates = [d for d in (signals.last_release, signals.last_commit) if d]
    last_activity = _days_between(max(activity_dates), as_of) if activity_dates else None
    change = download_change(signals)

    def check(known: bool, met: bool) -> bool | None:
        return met if known else None

    conditions = (
        (f"at least {rule.stable_min_history_years:g} years and {rule.stable_min_releases}"
         " releases of history",
         check(history_years is not None and signals.release_count is not None,
               (history_years or 0) >= rule.stable_min_history_years
               and (signals.release_count or 0) >= rule.stable_min_releases)),
        (f"a release or commit in the last {rule.stable_max_days_since_activity} days",
         check(last_activity is not None,
               (last_activity or 0) <= rule.stable_max_days_since_activity)),
        (f"no more than {rule.stable_max_open_issue_share:.0%} of issues open",
         check(share is not None, (share or 0) <= rule.stable_max_open_issue_share)),
        (f"downloads not down by more than {rule.stable_max_download_decline:.0%}"
         " (last 90 days vs the 90 before)",
         check(change is not None, (change or 0) >= -rule.stable_max_download_decline)),
    )

    if warnings:
        label = MAINTENANCE_ABANDONED
        explanation = "Warning sign: " + "; ".join(warnings) + "."
    elif all(met for _, met in conditions):
        label = MAINTENANCE_STABLE
        explanation = ("No warning signs, and every stability condition holds: "
                       + "; ".join(c for c, _ in conditions) + ".")
    else:
        label = MAINTENANCE_UNCLEAR
        failed = [c for c, met in conditions if met is False]
        unknown = [c for c, met in conditions if met is None]
        parts = []
        if failed:
            parts.append("not met: " + "; ".join(failed))
        if unknown:
            parts.append("no data for: " + "; ".join(unknown))
        explanation = "No warning signs, but " + ", ".join(parts) + "."
    return MaintenanceAssessment(signals.dependency, label, tuple(warnings), conditions,
                                 explanation)


# --- Analysis --------------------------------------------------------------------


@dataclass
class Analysis:
    packages: list[dict[str, Any]]
    dependencies: list[dict[str, Any]]
    findings: list[Finding]
    summary: dict[str, Any]


def _share(part: int, whole: int) -> float | None:
    return round(part / whole, 3) if whole else None


def analyze(
    dataset: Dataset,
    thresholds: config.Thresholds = config.Thresholds(),
    maintenance_rule: config.MaintenanceRule = config.MaintenanceRule(),
) -> Analysis:
    """Build the per-package, per-dependency and finding tables plus summary metrics."""
    package_rows: list[dict[str, Any]] = []
    dependency_rows: list[dict[str, Any]] = []
    findings: list[Finding] = []
    maintenance = {
        name: assess_maintenance(signals, maintenance_rule)
        for name, signals in dataset.activity.items()
    }

    def scorecard_for(name: str, version: str) -> tuple[RepoMapping, ScorecardResult | None]:
        mapping = dataset.repos.get((name, version), RepoMapping(None))
        return mapping, dataset.scorecards.get(mapping.repo_id) if mapping.repo_id else None

    for graph in dataset.graphs:
        pkg = graph.package
        mapping, own = scorecard_for(pkg.name, pkg.version)
        own_vulns = dataset.vulnerabilities.get((pkg.name, pkg.version), [])
        package_findings: list[Finding] = []

        for dep in graph.dependencies:
            dep_mapping, dep_card = scorecard_for(dep.name, dep.version)
            dep_vulns = dataset.vulnerabilities.get((dep.name, dep.version), [])
            dep_findings = assess_dependency(
                pkg.name, dep, dep_mapping, dep_card, dep_vulns, thresholds
            )
            floor = dataset.floors.get((pkg.name, dep.name))
            floor_vulns = dataset.vulnerabilities.get((dep.name, floor), []) if floor else []
            floor_finding = assess_floor(pkg.name, dep, floor, floor_vulns)
            if floor_finding:
                dep_findings.append(floor_finding)
            package_findings.extend(dep_findings)
            kinds = {f.kind for f in dep_findings}
            dependency_rows.append({
                "package": pkg.name,
                "dependency": dep.name,
                "version": dep.version,
                "depth": dep.depth,
                "relation": "direct" if dep.is_direct else "transitive",
                "path": " > ".join((pkg.name, *dep.path)),
                "resolver": graph.resolver,
                "repo": dep_mapping.repo_id or "",
                "repo_provenance": dep_mapping.provenance or "",
                "scorecard_overall": dep_card.overall if dep_card else None,
                "scorecard_source": dep_card.source if dep_card else "",
                "scorecard_date": dep_card.date if dep_card else "",
                "scored_as": (dep_card.scored_as or "") if dep_card else "",
                "tier": score_tier(dep_card.overall if dep_card else None, thresholds),
                "failing_checks": ";".join(failing_checks(dep_card, thresholds)) if dep_card else "",
                "vulnerabilities": ";".join(v.id for v in dep_vulns),
                "requirement": dep.requirement,
                "lowest_allowed": floor or "",
                "lowest_allowed_advisories": len(floor_vulns) if floor != dep.version else 0,
                "risky": bool(kinds & set(RISK_KINDS)),
                "risk_reasons": ";".join(k for k in RISK_KINDS if k in kinds),
                "maintenance_assessment": (
                    maintenance[dep.name].label if dep.name in maintenance else ""
                ),
            })
        findings.extend(package_findings)

        risky = [f for f in package_findings if f.kind in RISK_KINDS]
        risky_deps = {f.dependency for f in risky}
        package_rows.append({
            "package": pkg.name,
            "version": pkg.version,
            "domain": pkg.domain,
            "download_rank": pkg.download_rank,
            "repo": mapping.repo_id or "",
            "scorecard_overall": own.overall if own else None,
            "scorecard_source": own.source if own else "",
            "scorecard_date": own.date if own else "",
            "scored_as": (own.scored_as or "") if own else "",
            "tier": score_tier(own.overall if own else None, thresholds),
            "own_vulnerabilities": len(own_vulns),
            "direct_dependencies": sum(1 for d in graph.dependencies if d.is_direct),
            "transitive_dependencies": sum(1 for d in graph.dependencies if not d.is_direct),
            "risky_dependencies": len(risky_deps),
            "risky_direct_dependencies": len({f.dependency for f in risky if f.depth == 1}),
            "vulnerable_dependencies": len(
                {f.dependency for f in risky if f.kind == KIND_VULNERABILITY}
            ),
            "low_score_dependencies": len(
                {f.dependency for f in risky if f.kind == KIND_LOW_SCORE}
            ),
            "critical_check_dependencies": len(
                {f.dependency for f in risky if f.kind == KIND_CRITICAL_CHECK}
            ),
            "unscored_dependencies": len(
                {f.dependency for f in package_findings if f.kind == KIND_UNSCORED}
            ),
            "vulnerable_floor_dependencies": len(
                {f.dependency for f in package_findings if f.kind == KIND_VULNERABLE_FLOOR}
            ),
            "inherits_risk": bool(risky_deps),
            "resolver": graph.resolver,
            "graph_error": graph.error or "",
        })

    summary = _summarize(dataset, package_rows, dependency_rows, findings, thresholds)
    summary["graph_resolvers"] = {
        "packages": dict(sorted(Counter(g.resolver for g in dataset.graphs).items())),
        "without_graph": sorted(
            g.package.name for g in dataset.graphs if g.error and not g.dependencies
        ),
    }
    summary["maintained_zero_review"] = _maintained_review(
        dataset, package_rows, findings, maintenance, maintenance_rule
    )
    return Analysis(package_rows, dependency_rows, findings, summary)


def _summarize(
    dataset: Dataset,
    packages: list[dict[str, Any]],
    dependencies: list[dict[str, Any]],
    findings: list[Finding],
    thresholds: config.Thresholds,
) -> dict[str, Any]:
    return {
        "q2_hidden_dependency_risk": _hidden_risk(packages, dependencies),
        "q3_shared_weak_points": _shared_weak_points(dependencies, findings, len(packages)),
        "q1_common_check_gaps": _check_gaps(dataset, dependencies, thresholds),
        "permissive_version_floors": _permissive_floors(dependencies),
        "missing_data": _missing_data(dependencies, findings),
        "depth": _depth_profile(dependencies),
        "sensitivity": _sensitivity(packages, dependencies, thresholds),
        "critical_check_sensitivity": _critical_check_sensitivity(packages, findings, thresholds),
        "scorecard_coverage": dataset.scorecard_coverage,
        "scorecard_dates": _scorecard_dates(dataset),
        "thresholds": asdict(thresholds),
    }


def _hidden_risk(packages: list[dict[str, Any]], deps: list[dict[str, Any]]) -> dict[str, Any]:
    """Q2: how often do well-scored packages depend on risky packages?"""

    def block(rows: list[dict[str, Any]]) -> dict[str, Any]:
        n = len(rows)
        names = {r["package"] for r in rows}
        transitive_only = sum(
            1 for r in rows if r["inherits_risk"] and r["risky_direct_dependencies"] == 0
        )
        return {
            "packages": n,
            "inherit_any_risk": sum(r["inherits_risk"] for r in rows),
            "share_inherit_any_risk": _share(sum(r["inherits_risk"] for r in rows), n),
            "via_direct_dependency": sum(r["risky_direct_dependencies"] > 0 for r in rows),
            "only_via_transitive": transitive_only,
            "with_vulnerable_dependency": sum(r["vulnerable_dependencies"] > 0 for r in rows),
            "with_low_score_dependency": sum(r["low_score_dependencies"] > 0 for r in rows),
            "with_critical_check_dependency": sum(
                r["critical_check_dependencies"] > 0 for r in rows
            ),
            "with_unscored_dependency": sum(r["unscored_dependencies"] > 0 for r in rows),
            "with_vulnerable_floor_dependency": sum(
                r["vulnerable_floor_dependencies"] > 0 for r in rows
            ),
            "median_dependencies": median(
                [r["direct_dependencies"] + r["transitive_dependencies"] for r in rows]
            ) if rows else None,
            "dependency_edges": sum(1 for d in deps if d["package"] in names),
            "risky_dependency_edges": sum(1 for d in deps if d["package"] in names and d["risky"]),
        }

    tiers = Counter(r["tier"] for r in packages)
    return {
        "sample_tiers": dict(tiers),
        "well_scored": block([r for r in packages if r["tier"] == TIER_GOOD]),
        "all_packages": block(packages),
    }


def _shared_weak_points(
    deps: list[dict[str, Any]], findings: list[Finding], n_packages: int
) -> list[dict[str, Any]]:
    """Q3: risky dependencies ranked by how many sampled packages pull them in."""
    by_dep: dict[str, dict[str, Any]] = {}
    for row in deps:
        if not row["risky"]:
            continue
        entry = by_dep.setdefault(row["dependency"], {
            "dependency": row["dependency"],
            "repo": row["repo"],
            "scorecard_overall": row["scorecard_overall"],
            "packages": set(),
            "direct_for": set(),
            "reasons": set(),
            "failing_checks": row["failing_checks"],
        })
        entry["packages"].add(row["package"])
        if row["relation"] == "direct":
            entry["direct_for"].add(row["package"])
        entry["reasons"].update(row["risk_reasons"].split(";"))

    details: dict[str, set[str]] = defaultdict(set)
    for f in findings:
        if f.kind in (KIND_VULNERABILITY, KIND_CRITICAL_CHECK):
            details[f.dependency].add(f.detail)

    ranked = sorted(by_dep.values(), key=lambda e: (-len(e["packages"]), e["dependency"]))
    return [
        {
            "dependency": e["dependency"],
            "repo": e["repo"],
            "scorecard_overall": e["scorecard_overall"],
            "packages_affected": len(e["packages"]),
            "share_of_sample": _share(len(e["packages"]), n_packages),
            "direct_for": len(e["direct_for"]),
            "risk_reasons": sorted(r for r in e["reasons"] if r),
            "advisories_and_critical_checks": sorted(details[e["dependency"]]),
            "failing_checks": [c for c in e["failing_checks"].split(";") if c],
            "packages": sorted(e["packages"]),
        }
        for e in ranked
    ]


def _check_gaps(
    dataset: Dataset, deps: list[dict[str, Any]], thresholds: config.Thresholds
) -> list[dict[str, Any]]:
    """Q1: failure rate of each Scorecard check across unique dependency repositories.

    Counted per repository, not per edge, so a repository used by many packages
    does not dominate the ranking.
    """
    repos = sorted({d["repo"] for d in deps if d["repo"] and dataset.scorecards.get(d["repo"])})
    stats: dict[str, Counter] = defaultdict(Counter)
    for repo in repos:
        card = dataset.scorecards[repo]
        for check, score in card.checks.items():
            if score < 0:
                stats[check]["inconclusive"] += 1
            else:
                stats[check]["evaluated"] += 1
                if score <= thresholds.check_fail_at_or_below:
                    stats[check]["failing"] += 1
    rows = [
        {
            "check": check,
            "evaluated_repos": c["evaluated"],
            "failing_repos": c["failing"],
            "failing_share": _share(c["failing"], c["evaluated"]),
            "inconclusive_repos": c["inconclusive"],
            "fix_effort": config.FIX_EFFORT.get(check, "unknown"),
        }
        for check, c in stats.items()
    ]
    return sorted(rows, key=lambda r: (-(r["failing_share"] or 0), r["check"]))


def _permissive_floors(deps: list[dict[str, Any]]) -> dict[str, Any]:
    """Dependencies whose declared range still allows a release with advisories."""
    flagged = [d for d in deps if d["lowest_allowed_advisories"] > 0]
    by_dep: dict[str, dict[str, Any]] = {}
    for row in flagged:
        entry = by_dep.setdefault(row["dependency"], {
            "dependency": row["dependency"], "packages": set(), "lowest_allowed": set(),
            "max_advisories": 0,
        })
        entry["packages"].add(row["package"])
        entry["lowest_allowed"].add(row["lowest_allowed"])
        entry["max_advisories"] = max(entry["max_advisories"], row["lowest_allowed_advisories"])
    ranked = sorted(by_dep.values(), key=lambda e: (-len(e["packages"]), e["dependency"]))
    return {
        "dependency_edges": len(flagged),
        "share_of_edges": _share(len(flagged), len(deps)),
        "unique_dependencies": len(by_dep),
        "edges_without_lower_bound": sum(1 for d in flagged if not d["requirement"]),
        "by_dependency": [
            {
                "dependency": e["dependency"],
                "packages_affected": len(e["packages"]),
                "lowest_allowed_versions": sorted(e["lowest_allowed"]),
                "max_advisories": e["max_advisories"],
                "packages": sorted(e["packages"]),
            }
            for e in ranked
        ],
    }


def _missing_data(deps: list[dict[str, Any]], findings: list[Finding]) -> dict[str, Any]:
    unique = {(d["dependency"], d["version"]): d for d in deps}
    reasons = {
        (f.dependency, f.dependency_version): f.detail
        for f in findings
        if f.kind == KIND_UNSCORED
    }
    reason_counts = Counter(reasons.values())
    provenance = Counter(d["repo_provenance"] or "none" for d in unique.values())
    unscored_edges = sum(1 for d in deps if d["tier"] == TIER_UNSCORED)
    return {
        "unique_dependencies": len(unique),
        "unscored_unique_dependencies": len(reasons),
        "unscored_share_unique": _share(len(reasons), len(unique)),
        "unscored_reasons": dict(reason_counts),
        "unscored_dependency_edges": unscored_edges,
        "unscored_share_edges": _share(unscored_edges, len(deps)),
        "unscored_dependencies": sorted({k[0] for k in reasons}),
        "repo_mapping_provenance": dict(provenance),
    }


def _depth_profile(deps: list[dict[str, Any]]) -> dict[str, Any]:
    by_depth = Counter(d["depth"] for d in deps)
    risky_by_depth = Counter(d["depth"] for d in deps if d["risky"])
    risky_total = sum(risky_by_depth.values())
    return {
        "edges_by_depth": {str(k): v for k, v in sorted(by_depth.items())},
        "risky_edges_by_depth": {str(k): v for k, v in sorted(risky_by_depth.items())},
        "max_depth": max(by_depth) if by_depth else 0,
        "share_of_risky_edges_transitive": _share(
            sum(v for k, v in risky_by_depth.items() if k > 1), risky_total
        ),
    }


def _sensitivity(
    packages: list[dict[str, Any]],
    deps: list[dict[str, Any]],
    thresholds: config.Thresholds,
) -> list[dict[str, Any]]:
    """Recompute the Q2 headline for a grid of good/low cut-offs.

    Vulnerability and critical-check flags do not depend on these cut-offs, so
    only the low-score part of "risky" changes.
    """
    non_score_risk = {
        (d["package"], d["dependency"])
        for d in deps
        if {KIND_VULNERABILITY, KIND_CRITICAL_CHECK} & set(d["risk_reasons"].split(";"))
    }
    grid = []
    for good in thresholds.sensitivity_good:
        well = [p for p in packages
                if p["scorecard_overall"] is not None and p["scorecard_overall"] >= good]
        for low in thresholds.sensitivity_low:
            inheriting = low_only = 0
            for p in well:
                pkg_deps = [d for d in deps if d["package"] == p["package"]]
                low_hit = any(
                    d["scorecard_overall"] is not None and d["scorecard_overall"] < low
                    for d in pkg_deps
                )
                other_hit = any((p["package"], d["dependency"]) in non_score_risk for d in pkg_deps)
                inheriting += low_hit or other_hit
                low_only += low_hit
            grid.append({
                "good_at_least": good,
                "low_below": low,
                "well_scored_packages": len(well),
                "inherit_any_risk": inheriting,
                "share_inherit_any_risk": _share(inheriting, len(well)),
                "with_low_score_dependency": low_only,
            })
    return grid


def _critical_check_sensitivity(
    packages: list[dict[str, Any]], findings: list[Finding], thresholds: config.Thresholds
) -> list[dict[str, Any]]:
    """Recompute the Q2 headline with each critical check switched off in turn.

    "Maintained" scores 0 for a project with no activity in 90 days, which also
    describes small libraries that are simply finished. Showing the headline
    with and without each critical check makes that dependence visible.
    """
    well = {p["package"] for p in packages if p["tier"] == TIER_GOOD}
    variants: list[tuple[str, tuple[str, ...]]] = [("all critical checks", thresholds.critical_checks)]
    variants += [(f"without {c}", tuple(x for x in thresholds.critical_checks if x != c))
                 for c in thresholds.critical_checks]
    variants.append(("no critical checks", ()))
    rows = []
    for label, enabled in variants:
        flagged = {
            f.package for f in findings
            if f.package in well and (
                f.kind in (KIND_VULNERABILITY, KIND_LOW_SCORE)
                or (f.kind == KIND_CRITICAL_CHECK and f.detail in enabled)
            )
        }
        rows.append({
            "variant": label,
            "critical_checks": list(enabled),
            "well_scored_packages": len(well),
            "inherit_any_risk": len(flagged),
            "share_inherit_any_risk": _share(len(flagged), len(well)),
        })
    return rows


def _maintained_review(
    dataset: Dataset,
    packages: list[dict[str, Any]],
    findings: list[Finding],
    maintenance: dict[str, MaintenanceAssessment],
    rule: config.MaintenanceRule,
) -> dict[str, Any]:
    """Finished-vs-abandoned review of Maintained = 0 dependencies and its effect on Q2.

    The adjusted headline keeps every other flag and drops a Maintained flag
    only when the dependency is classified "likely stable/finished".
    """
    finished = {n for n, a in maintenance.items() if a.label == MAINTENANCE_STABLE}

    def counts(f: Finding) -> bool:
        if f.kind not in RISK_KINDS:
            return False
        return not (f.kind == KIND_CRITICAL_CHECK and f.detail == "Maintained"
                    and f.dependency in finished)

    still_flagged = {f.package for f in findings if counts(f)}

    def block(rows: list[dict[str, Any]]) -> dict[str, Any]:
        before = sum(r["inherits_risk"] for r in rows)
        after = sum(r["package"] in still_flagged for r in rows)
        return {
            "packages": len(rows),
            "inherit_any_risk": before,
            "inherit_risk_if_finished_not_counted": after,
            "share_before": _share(before, len(rows)),
            "share_after": _share(after, len(rows)),
        }

    other_reasons: dict[str, set[str]] = defaultdict(set)
    flagged_for: dict[str, set[str]] = defaultdict(set)
    for f in findings:
        if f.kind in RISK_KINDS and f.detail != "Maintained":
            other_reasons[f.dependency].add(f.kind)
        if f.kind == KIND_CRITICAL_CHECK and f.detail == "Maintained":
            flagged_for[f.dependency].add(f.package)

    rows = []
    for name in sorted(maintenance):
        assessment, signals = maintenance[name], dataset.activity[name]
        rows.append({
            "dependency": name,
            "repo": signals.repo_id,
            "assessment": assessment.label,
            "explanation": assessment.explanation,
            "warning_signs": list(assessment.warning_signs),
            "stable_conditions": [
                {"condition": c, "met": met} for c, met in assessment.stable_conditions
            ],
            "maintained_is_only_flag": not other_reasons[name],
            "other_flags": sorted(other_reasons[name]),
            "packages": sorted(flagged_for[name]),
            "open_issue_share": _round(open_issue_share(signals)),
            "download_change_90d": _round(download_change(signals)),
            "signals": asdict(signals),
        })
    sensitivity = []
    well_scored = [p for p in packages if p["tier"] == TIER_GOOD]
    for min_releases in (5, 10, 20):
        for max_days in (365, 730, 1095):
            variant = replace(rule, stable_min_releases=min_releases,
                              stable_max_days_since_activity=max_days)
            finished_here = {
                n for n, s in dataset.activity.items()
                if assess_maintenance(s, variant).label == MAINTENANCE_STABLE
            }
            flagged_here = {f.package for f in findings if f.kind in RISK_KINDS and not (
                f.kind == KIND_CRITICAL_CHECK and f.detail == "Maintained"
                and f.dependency in finished_here)}
            sensitivity.append({
                "stable_min_releases": min_releases,
                "stable_max_days_since_activity": max_days,
                "likely_finished": len(finished_here),
                "well_scored_inheriting": sum(p["package"] in flagged_here for p in well_scored),
                "well_scored_packages": len(well_scored),
            })

    return {
        "rule": asdict(rule),
        "rule_sensitivity": sensitivity,
        "dependencies_reviewed": len(rows),
        "assessments": dict(Counter(a.label for a in maintenance.values())),
        "dependencies": rows,
        "q2_adjusted": {
            "well_scored": block([p for p in packages if p["tier"] == TIER_GOOD]),
            "all_packages": block(packages),
        },
    }


def _round(value: float | None) -> float | None:
    return None if value is None else round(value, 3)


def _scorecard_dates(dataset: Dataset) -> dict[str, Any]:
    dates = sorted(c.date for c in dataset.scorecards.values() if c and c.date)
    sources = Counter(c.source for c in dataset.scorecards.values() if c)
    return {
        "oldest": dates[0] if dates else None,
        "newest": dates[-1] if dates else None,
        "results_by_source": dict(sources),
    }
