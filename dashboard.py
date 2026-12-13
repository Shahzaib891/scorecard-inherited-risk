"""Streamlit dashboard for the inherited-risk results.

Run with:  streamlit run dashboard.py
Reads only the files in results/, so it works offline after a pipeline run.
"""

from __future__ import annotations

import json
from pathlib import Path

import altair as alt
import pandas as pd
import streamlit as st

RESULTS = Path(__file__).resolve().parent / "results"
BAR_COLOR = "#257de0"
KIND_LABELS = {
    "vulnerability": "Known vulnerability (OSV)",
    "low_score": "Low overall Scorecard score",
    "critical_check": "Critical Scorecard check at 0",
    "unscored": "Unscored (no data)",
    "vulnerable_floor": "Version range still allows a vulnerable release",
}


@st.cache_data
def load() -> tuple[dict, pd.DataFrame, pd.DataFrame, pd.DataFrame]:
    summary = json.loads((RESULTS / "summary.json").read_text(encoding="utf-8"))
    packages = pd.read_csv(RESULTS / "packages.csv")
    dependencies = pd.read_csv(RESULTS / "dependencies.csv", keep_default_na=False)
    findings = pd.read_csv(RESULTS / "findings.csv", keep_default_na=False)
    return summary, packages, dependencies, findings


def pct(value: float | None) -> str:
    return "n/a" if value is None else f"{value:.0%}"


def headline(summary: dict) -> None:
    q2 = summary["q2_hidden_dependency_risk"]
    well = q2["well_scored"]
    missing = summary["missing_data"]
    shared = summary["q3_shared_weak_points"]
    cols = st.columns(4)
    cols[0].metric(
        "Well-scored packages inheriting risk",
        f"{well['inherit_any_risk']} / {well['packages']}",
        help="Packages with overall Scorecard >= the 'good' threshold that have at least one"
        " dependency with a known vulnerability, a low score, or a critical check at 0.",
    )
    cols[1].metric(
        "...of which only through transitive deps",
        f"{well['only_via_transitive']}",
        help="Risk that never appears in the package's own requirements list.",
    )
    cols[2].metric(
        "Dependencies without a Scorecard result",
        pct(missing["unscored_share_unique"]),
        help="Unique dependency versions with no repo mapping or no Scorecard result."
        " Reported as 'unscored', never treated as safe.",
    )
    top = shared[0] if shared else None
    cols[3].metric(
        "Most shared risky dependency",
        top["dependency"] if top else "none",
        f"used by {top['packages_affected']} sampled packages" if top else None,
        delta_color="off",
    )


def maintained_review(summary: dict) -> None:
    review = summary.get("maintained_zero_review")
    if not review:
        return
    st.subheader("Is Maintained = 0 a risk?")
    adjusted = review["q2_adjusted"]["well_scored"]
    st.caption(
        "Scorecard's Maintained check only looks at the last 90 days, so a finished library"
        " and an abandoned one both score 0. Each such dependency is reviewed with longer-term"
        " public signals (release history, last commit, issue backlog, advisories on the"
        " newest release, download trend). The rule is in DESIGN.md."
    )
    cols = st.columns(3)
    cols[0].metric("Well-scored packages inheriting risk", f"{adjusted['inherit_any_risk']}"
                   f" / {adjusted['packages']}", help="All flags counted.")
    cols[1].metric("...if 'likely finished' Maintained flags are not counted",
                   f"{adjusted['inherit_risk_if_finished_not_counted']} / {adjusted['packages']}")
    cols[2].metric("Dependencies reviewed", review["dependencies_reviewed"],
                   ", ".join(f"{v} {k}" for k, v in review["assessments"].items()),
                   delta_color="off")
    rows = pd.DataFrame([
        {
            "dependency": d["dependency"],
            "assessment": d["assessment"],
            "first release": d["signals"]["first_release"],
            "last release": d["signals"]["last_release"],
            "releases": d["signals"]["release_count"],
            "last commit": d["signals"]["last_commit"],
            "open issues": d["open_issue_share"],
            "downloads 90d vs prior": d["download_change_90d"],
            "only flag": d["maintained_is_only_flag"],
            "why": d["explanation"],
        }
        for d in review["dependencies"]
    ])
    st.dataframe(rows, hide_index=True, width="stretch", column_config={
        "open issues": st.column_config.NumberColumn(format="percent"),
        "downloads 90d vs prior": st.column_config.NumberColumn(format="percent"),
    })


def check_gaps(summary: dict) -> None:
    st.subheader("Which Scorecard checks fail most often among dependencies?")
    st.caption(
        "Share of unique dependency repositories scoring 0-"
        f"{summary['thresholds']['check_fail_at_or_below']} on each check. Inconclusive"
        " results (-1) are excluded from the denominator. Fix effort is an estimate of how"
        " much maintainer work it takes to improve the check, to show where help is needed."
    )
    gaps = pd.DataFrame(summary["q1_common_check_gaps"])
    if gaps.empty:
        st.info("No Scorecard data available.")
        return
    gaps["label"] = gaps["check"] + " (" + gaps["fix_effort"] + " effort)"
    chart = (
        alt.Chart(gaps)
        .mark_bar(color=BAR_COLOR, cornerRadiusEnd=4, height=14)
        .encode(
            x=alt.X("failing_share:Q", title="Share of dependency repos failing",
                    axis=alt.Axis(format="%", grid=True), scale=alt.Scale(domain=[0, 1])),
            y=alt.Y("label:N", sort="-x", title=None),
            tooltip=[
                alt.Tooltip("check:N", title="Check"),
                alt.Tooltip("failing_share:Q", title="Failing", format=".0%"),
                alt.Tooltip("failing_repos:Q", title="Failing repos"),
                alt.Tooltip("evaluated_repos:Q", title="Evaluated repos"),
                alt.Tooltip("inconclusive_repos:Q", title="Inconclusive"),
                alt.Tooltip("fix_effort:N", title="Fix effort"),
            ],
        )
        .properties(height=alt.Step(22))
    )
    st.altair_chart(chart, width="stretch")
    with st.expander("Table view"):
        st.dataframe(gaps.drop(columns="label"), hide_index=True, width="stretch")


def shared_weak_points(summary: dict) -> None:
    st.subheader("Shared packages that may need support")
    st.caption(
        "Dependencies with a known vulnerability, a low score or a critical check at 0,"
        " ranked by how many sampled packages pull them in. One improvement here helps"
        " every package listed."
    )
    shared = pd.DataFrame(summary["q3_shared_weak_points"])
    if shared.empty:
        st.success("No risky dependencies found.")
        return
    for column in ("risk_reasons", "advisories_and_critical_checks", "failing_checks", "packages"):
        shared[column] = shared[column].apply(lambda items: ", ".join(items))
    st.dataframe(
        shared,
        hide_index=True,
        width="stretch",
        column_config={
            "share_of_sample": st.column_config.NumberColumn(format="percent"),
            "scorecard_overall": st.column_config.NumberColumn("Scorecard", format="%.1f"),
        },
    )


def drill_down(packages: pd.DataFrame, dependencies: pd.DataFrame, findings: pd.DataFrame) -> None:
    st.subheader("Why is a package flagged?")
    options = packages.sort_values(["inherits_risk", "package"], ascending=[False, True])
    name = st.selectbox(
        "Package",
        options["package"],
        format_func=lambda n: f"{n}  ({'flagged' if options.set_index('package').loc[n, 'inherits_risk'] else 'not flagged'})",
    )
    pkg = packages.set_index("package").loc[name]
    score = "unscored" if pd.isna(pkg["scorecard_overall"]) else f"{pkg['scorecard_overall']:.1f}/10"
    cols = st.columns(4)
    cols[0].metric("Own Scorecard", score, pkg["tier"], delta_color="off")
    cols[1].metric("Direct / transitive deps",
                   f"{pkg['direct_dependencies']} / {pkg['transitive_dependencies']}")
    cols[2].metric("Risky dependencies", int(pkg["risky_dependencies"]))
    cols[3].metric("Unscored dependencies", int(pkg["unscored_dependencies"]))
    st.caption(f"{name} {pkg['version']} · domain: {pkg['domain']} · repo: {pkg['repo'] or 'unknown'}")

    pkg_findings = findings[findings["package"] == name]
    risky = pkg_findings[~pkg_findings["kind"].isin(["unscored", "vulnerable_floor"])]
    if risky.empty:
        st.success("No dependency of this package has a known vulnerability, a low score or"
                   " a critical check at 0.")
    for dependency, group in risky.groupby("dependency", sort=False):
        first = group.iloc[0]
        with st.expander(f"{dependency} {first['dependency_version']} — depth {first['depth']}"
                         f" — path: {first['path']}", expanded=True):
            for _, row in group.iterrows():
                st.markdown(f"**{KIND_LABELS.get(row['kind'], row['kind'])}** — {row['explanation']}")

    floors = pkg_findings[pkg_findings["kind"] == "vulnerable_floor"]
    if not floors.empty:
        with st.expander(f"{len(floors)} declared version ranges still allow a vulnerable"
                         " release (informational, not counted as risk)"):
            for _, row in floors.iterrows():
                st.markdown(f"- **{row['dependency']}** ({row['path']}): {row['explanation']}")

    unscored = pkg_findings[pkg_findings["kind"] == "unscored"]
    if not unscored.empty:
        with st.expander(f"{len(unscored)} dependencies could not be scored"):
            for _, row in unscored.iterrows():
                st.markdown(f"- {row['explanation']}")

    with st.expander("All resolved dependencies"):
        st.dataframe(dependencies[dependencies["package"] == name].drop(columns="package"),
                     hide_index=True, width="stretch")


def method_notes(summary: dict) -> None:
    st.subheader("Data quality and robustness")
    coverage = summary["scorecard_coverage"]
    missing = summary["missing_data"]
    st.markdown(
        f"- Scorecard coverage: {coverage['scorecard_api']} of {coverage['repositories']}"
        f" repositories from the Scorecard API, {coverage['depsdev']} from deps.dev."
        f" Primary source: **{coverage['primary']}**; {coverage['filled_by_fallback']} filled"
        f" from {coverage['fallback']}.\n"
        f"- Unscored dependencies: {missing['unscored_unique_dependencies']} of"
        f" {missing['unique_dependencies']} ({pct(missing['unscored_share_unique'])}), by reason:"
        f" {missing['unscored_reasons']}.\n"
        f"- Repository mapping provenance: {missing['repo_mapping_provenance']}."
    )
    st.markdown(
        f"- Scores found under a verified former repository name (renamed or transferred"
        f" projects): {coverage.get('recovered_via_former_name', 0)}."
    )
    st.markdown("**Which critical check drives the headline?** Q2 with each one switched off:")
    st.dataframe(pd.DataFrame(summary["critical_check_sensitivity"]).drop(columns="critical_checks"),
                 hide_index=True, width="stretch")
    st.markdown("**Does the answer depend on the score thresholds?** Q2 recomputed over a grid:")
    st.dataframe(pd.DataFrame(summary["sensitivity"]), hide_index=True, width="stretch")
    floors = summary["permissive_version_floors"]
    st.markdown(
        f"**Version ranges.** {floors['dependency_edges']} dependency links"
        f" ({pct(floors['share_of_edges'])}) declare a range whose lowest allowed release has"
        " public advisories. The resolved versions are not affected, so this is shown as a"
        " hygiene signal, not as inherited risk."
    )
    st.dataframe(pd.DataFrame(floors["by_dependency"]).assign(
        lowest_allowed_versions=lambda d: d["lowest_allowed_versions"].apply(", ".join),
        packages=lambda d: d["packages"].apply(", ".join)),
        hide_index=True, width="stretch")


def main() -> None:
    st.set_page_config(page_title="Inherited supply chain risk (PyPI)", layout="wide")
    st.title("Do well-scored PyPI packages inherit risk from their dependencies?")
    if not (RESULTS / "summary.json").exists():
        st.error("No results found. Run `python -m inherited_risk run` first.")
        return
    summary, packages, dependencies, findings = load()
    run = summary["run"]
    st.caption(
        f"{run['sample_size']} packages · data collected {run['data_collected_from'][:10]} to"
        f" {run['data_collected_to'][:10]} · {summary['note']} Independent proof of concept;"
        " not an official OpenSSF project."
    )
    headline(summary)
    st.divider()
    maintained_review(summary)
    st.divider()
    drill_down(packages, dependencies, findings)
    st.divider()
    left, right = st.columns(2)
    with left:
        check_gaps(summary)
    with right:
        shared_weak_points(summary)
    st.divider()
    method_notes(summary)


main()
