"""Report stage: write the CSV tables and summary.json to results/."""

from __future__ import annotations

import csv
import json
import logging
from dataclasses import asdict
from pathlib import Path
from typing import Any

from .analyze import Analysis

log = logging.getLogger(__name__)

PUBLIC_DATA_NOTE = (
    "Only public advisories from OSV.dev are reported. Scores are point-in-time "
    "OpenSSF Scorecard results and describe repository practices, not the people "
    "who maintain them."
)


def _write_csv(path: Path, rows: list[dict[str, Any]]) -> None:
    if not rows:
        path.write_text("", encoding="utf-8")
        return
    with path.open("w", newline="", encoding="utf-8") as handle:
        writer = csv.DictWriter(handle, fieldnames=list(rows[0]))
        writer.writeheader()
        for row in rows:
            writer.writerow({k: "" if v is None else v for k, v in row.items()})


def write_results(
    analysis: Analysis, results_dir: Path, run_metadata: dict[str, Any]
) -> dict[str, Path]:
    """Write packages.csv, dependencies.csv, findings.csv and summary.json."""
    results_dir.mkdir(parents=True, exist_ok=True)
    paths = {
        "packages": results_dir / "packages.csv",
        "dependencies": results_dir / "dependencies.csv",
        "findings": results_dir / "findings.csv",
        "summary": results_dir / "summary.json",
    }
    _write_csv(paths["packages"], analysis.packages)
    _write_csv(paths["dependencies"], analysis.dependencies)
    _write_csv(paths["findings"], [asdict(f) for f in analysis.findings])

    summary = {"run": run_metadata, "note": PUBLIC_DATA_NOTE, **analysis.summary}
    paths["summary"].write_text(json.dumps(summary, indent=2), encoding="utf-8")
    for name, path in paths.items():
        log.info("Wrote %s", path)
    return paths


def headline(analysis: Analysis) -> str:
    """A short plain-text answer printed at the end of a run."""
    q2 = analysis.summary["q2_hidden_dependency_risk"]
    well = q2["well_scored"]
    missing = analysis.summary["missing_data"]
    shared = analysis.summary["q3_shared_weak_points"][:3]
    gaps = analysis.summary["q1_common_check_gaps"][:3]
    review = analysis.summary["maintained_zero_review"]
    adjusted = review["q2_adjusted"]["well_scored"]
    lines = [
        f"Sample tiers: {q2['sample_tiers']}",
        f"Well-scored packages inheriting risk: {well['inherit_any_risk']}/{well['packages']}"
        f" (direct: {well['via_direct_dependency']}, transitive only:"
        f" {well['only_via_transitive']})",
        f"Maintained = 0 review: {review['assessments']}; well-scored packages still"
        f" inheriting risk if 'likely finished' is not counted:"
        f" {adjusted['inherit_risk_if_finished_not_counted']}/{adjusted['packages']}",
        f"Unscored dependencies: {missing['unscored_unique_dependencies']}/"
        f"{missing['unique_dependencies']} ({missing['unscored_share_unique']})",
        "Most shared risky dependencies: "
        + ", ".join(f"{s['dependency']} ({s['packages_affected']})" for s in shared),
        "Most failed checks: "
        + ", ".join(f"{g['check']} ({g['failing_share']})" for g in gaps),
    ]
    return "\n".join(lines)
