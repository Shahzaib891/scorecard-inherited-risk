import pytest

from inherited_risk.analyze import (
    KIND_CRITICAL_CHECK,
    KIND_LOW_SCORE,
    KIND_UNSCORED,
    KIND_VULNERABILITY,
    KIND_VULNERABLE_FLOOR,
    RISK_KINDS,
    UNSCORED_NO_REPO,
    UNSCORED_NOT_SCORED,
    analyze,
    assess_dependency,
    assess_floor,
    failing_checks,
    score_tier,
)
from inherited_risk.config import Thresholds
from inherited_risk.models import (
    Dataset,
    PackageGraph,
    RepoMapping,
    ResolvedDependency,
    SampledPackage,
    ScorecardResult,
    Vulnerability,
)

TH = Thresholds()


@pytest.mark.parametrize(
    ("score", "tier"),
    [(None, "unscored"), (7.0, "good"), (6.99, "moderate"), (4.0, "moderate"),
     (3.99, "low"), (0.0, "low"), (10.0, "good")],
)
def test_score_tier_boundaries(score, tier):
    assert score_tier(score, TH) == tier


def test_inconclusive_check_is_not_a_failure():
    card = ScorecardResult("r", 5.0, "d", "s", checks={"A": -1, "B": 4, "C": 5, "D": 0})
    assert failing_checks(card, TH) == ["B", "D"]


DEP = ResolvedDependency("child", "1.0", depth=2, path=("mid", "child"))


def test_dependency_without_repo_is_unscored_not_dropped():
    findings = assess_dependency("root", DEP, RepoMapping(None), None, [], TH)
    assert [(f.kind, f.detail) for f in findings] == [(KIND_UNSCORED, UNSCORED_NO_REPO)]
    assert "root > mid > child" in findings[0].explanation


def test_dependency_with_repo_but_no_scorecard_is_unscored():
    findings = assess_dependency("root", DEP, RepoMapping("github.com/o/r"), None, [], TH)
    assert [(f.kind, f.detail) for f in findings] == [(KIND_UNSCORED, UNSCORED_NOT_SCORED)]


def test_vulnerability_is_reported_even_when_unscored():
    vuln = Vulnerability("GHSA-1", (), "bad parsing", "HIGH", "2025-01-01")
    kinds = {f.kind for f in assess_dependency("root", DEP, RepoMapping(None), None, [vuln], TH)}
    assert kinds == {KIND_VULNERABILITY, KIND_UNSCORED}


def test_critical_check_flags_dependency_with_good_overall_score():
    card = ScorecardResult("github.com/o/r", 8.5, "d", "s",
                           checks={"Maintained": 0, "Dangerous-Workflow": 10},
                           reasons={"Maintained": "0 commits in 90 days"})
    findings = assess_dependency("root", DEP, RepoMapping("github.com/o/r"), card, [], TH)
    assert [(f.kind, f.detail) for f in findings] == [(KIND_CRITICAL_CHECK, "Maintained")]
    assert "0 commits in 90 days" in findings[0].explanation


def test_low_overall_score_is_explained_with_weakest_checks():
    card = ScorecardResult("github.com/o/r", 3.1, "d", "s",
                           checks={"Code-Review": 0, "Fuzzing": 1, "License": 10, "SAST": -1})
    findings = assess_dependency("root", DEP, RepoMapping("github.com/o/r"), card, [], TH)
    assert [f.kind for f in findings] == [KIND_LOW_SCORE]
    assert "Code-Review 0/10" in findings[0].explanation
    assert "SAST" not in findings[0].explanation


def test_vulnerable_floor_is_informational_and_needs_a_different_version():
    vuln = Vulnerability("GHSA-old", (), "old bug", "MODERATE", "2020-01-01")
    dep = ResolvedDependency("lib", "3.0", 1, ("lib",), requirement=">=1.0")

    finding = assess_floor("root", dep, "1.0", [vuln])
    assert finding.kind == KIND_VULNERABLE_FLOOR
    assert finding.kind not in RISK_KINDS
    assert ">=1.0" in finding.explanation and "GHSA-old" in finding.explanation
    assert assess_floor("root", dep, "3.0", [vuln]) is None
    assert assess_floor("root", dep, "1.0", []) is None


def test_analyze_reports_unscored_share_and_keeps_unknown_separate_from_risky():
    pkg = SampledPackage("root", "1.0", "web", 1)
    deps = [ResolvedDependency("weak", "1.0", 1, ("weak",)),
            ResolvedDependency("unknown", "2.0", 2, ("weak", "unknown"))]
    dataset = Dataset(
        graphs=[PackageGraph(pkg, deps)],
        repos={("root", "1.0"): RepoMapping("github.com/o/root"),
               ("weak", "1.0"): RepoMapping("github.com/o/weak"),
               ("unknown", "2.0"): RepoMapping(None)},
        scorecards={"github.com/o/root": ScorecardResult("github.com/o/root", 8.0, "d", "s"),
                    "github.com/o/weak": ScorecardResult("github.com/o/weak", 2.0, "d", "s")},
        vulnerabilities={},
        scorecard_coverage={},
    )

    result = analyze(dataset, TH)

    package = result.packages[0]
    assert package["tier"] == "good"
    assert package["inherits_risk"] is True
    assert package["risky_dependencies"] == 1
    assert package["unscored_dependencies"] == 1
    missing = result.summary["missing_data"]
    assert missing["unscored_unique_dependencies"] == 1
    assert missing["unscored_share_unique"] == 0.5
    rows = {r["dependency"]: r for r in result.dependencies}
    assert rows["unknown"]["tier"] == "unscored" and rows["unknown"]["risky"] is False
    shared = result.summary["q3_shared_weak_points"]
    assert [s["dependency"] for s in shared] == ["weak"]
