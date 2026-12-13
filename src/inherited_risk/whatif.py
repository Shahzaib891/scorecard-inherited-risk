"""Recompute the Q2 headline from the published tables under different rules.

The dashboard's threshold controls call this instead of re-running the
pipeline. It reads only the CSV rows in results/, so the published numbers and
the interactive ones come from the same data. The tests check that the default
settings reproduce summary.json exactly.
"""

from __future__ import annotations

import math
from collections.abc import Iterable, Mapping
from dataclasses import dataclass, field
from typing import Any

FINISHED_LABEL = "likely stable/finished"


@dataclass(frozen=True)
class Rules:
    good_at_least: float = 7.0
    low_below: float = 4.0
    critical_checks: tuple[str, ...] = ("Dangerous-Workflow", "Maintained")
    # Drop Maintained flags on dependencies classified "likely stable/finished".
    skip_finished_maintained: bool = False


@dataclass
class Q2Result:
    well_scored: list[str] = field(default_factory=list)
    inheriting: list[str] = field(default_factory=list)
    # Package -> {dependency -> reasons} for every flagged dependency.
    reasons: dict[str, dict[str, list[str]]] = field(default_factory=dict)

    @property
    def share(self) -> float | None:
        return len(self.inheriting) / len(self.well_scored) if self.well_scored else None


def _score(value: Any) -> float | None:
    if value is None or value == "":
        return None
    try:
        score = float(value)
    except (TypeError, ValueError):
        return None
    return None if math.isnan(score) else score


def critical_zeroes(findings: Iterable[Mapping[str, Any]]) -> set[tuple[str, str]]:
    """(dependency, check) pairs that scored 0 on a critical check, from findings.csv rows."""
    return {(f["dependency"], f["detail"]) for f in findings if f["kind"] == "critical_check"}


def recompute(
    packages: Iterable[Mapping[str, Any]],
    dependencies: Iterable[Mapping[str, Any]],
    zeroes: set[tuple[str, str]],
    rules: Rules,
) -> Q2Result:
    """Which packages with overall score >= ``good_at_least`` have a flagged dependency."""
    by_package: dict[str, list[Mapping[str, Any]]] = {}
    for row in dependencies:
        by_package.setdefault(row["package"], []).append(row)

    result = Q2Result()
    for pkg in packages:
        score = _score(pkg["scorecard_overall"])
        if score is None or score < rules.good_at_least:
            continue
        result.well_scored.append(pkg["package"])
        flagged: dict[str, list[str]] = {}
        for dep in by_package.get(pkg["package"], []):
            reasons = []
            if dep.get("vulnerabilities"):
                reasons.append("known vulnerability")
            dep_score = _score(dep["scorecard_overall"])
            if dep_score is not None and dep_score < rules.low_below:
                reasons.append(f"overall score {dep_score:.1f} < {rules.low_below:g}")
            for check in rules.critical_checks:
                if (dep["dependency"], check) not in zeroes:
                    continue
                if (check == "Maintained" and rules.skip_finished_maintained
                        and dep.get("maintenance_assessment") == FINISHED_LABEL):
                    continue
                reasons.append(f"{check} = 0")
            if reasons:
                flagged[dep["dependency"]] = reasons
        if flagged:
            result.inheriting.append(pkg["package"])
            result.reasons[pkg["package"]] = flagged
    return result
