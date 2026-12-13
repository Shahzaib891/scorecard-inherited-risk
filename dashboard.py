"""Streamlit dashboard for the inherited-risk results.

Run with:  streamlit run dashboard.py

Reads only the committed files in results/ (no API calls), so it works offline
and on Streamlit Community Cloud. Seven pages: Overview, Hidden risk, Shared
weak points, Common gaps, Package explorer, Data reliability, Method &
limitations.
"""

from __future__ import annotations

import json
import sys
from dataclasses import dataclass
from pathlib import Path

import pandas as pd
import plotly.graph_objects as go
import streamlit as st

ROOT = Path(__file__).resolve().parent
RESULTS = ROOT / "results"
sys.path.insert(0, str(ROOT / "src"))

from inherited_risk.whatif import Rules, critical_zeroes, recompute  # noqa: E402

REPO_URL = "https://github.com/Shahzaib891/scorecard-inherited-risk"

# Colours follow one palette: blue for data series, status colours only for
# state and always next to a text label, grey for "no data".
BLUE = "#257de0"
EFFORT_RAMP = {"low": "#84b9f3", "medium": "#257de0", "high": "#0f4a96"}
STATUS = {"good": "#0aac23", "warning": "#fbb315", "critical": "#dc3c3d"}
NO_DATA = "#9c9c9c"
INK = "#191919"
INK_MUTED = "#5f6368"
GRID = "#ececec"

KIND_LABELS = {
    "vulnerability": "Known vulnerability (OSV)",
    "low_score": "Low overall Scorecard score",
    "critical_check": "Critical Scorecard check at 0",
    "unscored": "Unscored (no data)",
    "vulnerable_floor": "Version range still allows a vulnerable release",
}
ASSESSMENT_STATUS = {
    "likely stable/finished": ("good", "Likely stable/finished"),
    "unclear": ("neutral", "Unclear"),
    "likely abandoned": ("critical", "Likely abandoned"),
}

CSS = """
<style>
.block-container {padding-top: 2.2rem; max-width: 1180px;}
h1 {font-size: 1.9rem !important; letter-spacing: -0.01em;}
h2 {font-size: 1.35rem !important; margin-top: 0.6rem !important;}
h3 {font-size: 1.1rem !important;}
[data-testid="stMetric"] {background: #ffffff;}
[data-testid="stMetricValue"] {font-size: 1.7rem;}
[data-testid="stMetricLabel"] p {font-size: 0.85rem; color: #5f6368;}
[data-testid="stMetricLabel"], [data-testid="stMetricLabel"] * {
    white-space: normal !important; overflow: visible !important; text-overflow: clip !important;}
[data-testid="stMetricDelta"] {font-size: 0.8rem;}
.lede {font-size: 1.05rem; line-height: 1.6; color: #2b2b2b; max-width: 60rem;}
.badge {display: inline-block; padding: 0.1rem 0.55rem; border-radius: 999px;
        font-size: 0.8rem; font-weight: 600; border: 1px solid; margin-right: 0.3rem;}
.badge-good {color: #0a6b1b; background: #e7f6ea; border-color: #0aac23;}
.badge-critical {color: #a32020; background: #fdecec; border-color: #dc3c3d;}
.badge-warning {color: #7a5200; background: #fff5dc; border-color: #fbb315;}
.badge-neutral {color: #444; background: #f1f1f1; border-color: #9c9c9c;}
.note {font-size: 0.85rem; color: #5f6368;}
</style>
"""


# --- Data ------------------------------------------------------------------------


@dataclass
class Data:
    summary: dict
    packages: pd.DataFrame
    dependencies: pd.DataFrame
    findings: pd.DataFrame
    sbom: list[dict]


@st.cache_data
def load() -> Data:
    summary = json.loads((RESULTS / "summary.json").read_text(encoding="utf-8"))
    sbom_path = RESULTS / "sbom_comparison.json"
    return Data(
        summary=summary,
        packages=pd.read_csv(RESULTS / "packages.csv"),
        dependencies=pd.read_csv(RESULTS / "dependencies.csv", keep_default_na=False),
        findings=pd.read_csv(RESULTS / "findings.csv", keep_default_na=False),
        sbom=json.loads(sbom_path.read_text(encoding="utf-8")) if sbom_path.exists() else [],
    )


def pct(value: float | None, digits: int = 0) -> str:
    return "n/a" if value is None else f"{value:.{digits}%}"


def badge(text: str, status: str) -> str:
    return f'<span class="badge badge-{status}">{text}</span>'


def style(fig: go.Figure, height: int, legend: bool = True) -> go.Figure:
    """One chart style for every figure: quiet grid, thin marks, readable hover."""
    fig.update_layout(
        template="plotly_white",
        height=height,
        margin=dict(l=8, r=16, t=36 if legend else 8, b=8),
        font=dict(family="Inter, Segoe UI, Helvetica, Arial, sans-serif", size=13, color=INK),
        hoverlabel=dict(bgcolor="white", bordercolor="#d0d0d0", font_size=12),
        showlegend=legend,
        legend=dict(orientation="h", yanchor="bottom", y=1.0, x=0, title_text=""),
        barcornerradius=4,
        bargap=0.45,
    )
    fig.update_xaxes(gridcolor=GRID, zeroline=False, linecolor="#d0d0d0", ticks="")
    fig.update_yaxes(gridcolor=GRID, zeroline=False, linecolor="#d0d0d0", ticks="")
    return fig


def kpi(col, label: str, value, note: str | None = None, help: str | None = None) -> None:
    """A bordered metric tile. ``note`` is context text, never shown as an up/down change."""
    col.metric(label, value, note, delta_color="off", delta_arrow="off", border=True, help=help)


def show(fig: go.Figure) -> None:
    st.plotly_chart(fig, width="stretch", config={"displayModeBar": False})


def page_header(title: str, question: str | None = None) -> None:
    st.title(title)
    if question:
        st.markdown(f'<p class="lede">{question}</p>', unsafe_allow_html=True)


# --- Pages -----------------------------------------------------------------------


def overview(d: Data) -> None:
    s = d.summary
    well = s["q2_hidden_dependency_risk"]["well_scored"]
    adjusted = s["maintained_zero_review"]["q2_adjusted"]["well_scored"]
    depth = s["depth"]
    missing = s["missing_data"]
    floors = s["permissive_version_floors"]

    page_header(
        "Do well-scored PyPI packages inherit risk from their dependencies?",
        f"A proof of concept on {s['run']['sample_size']} popular PyPI packages, joining"
        " deps.dev dependency graphs with OpenSSF Scorecard and OSV. <b>Short answer:</b>"
        f" {well['inherit_any_risk']} of {well['packages']} well-scored packages depend on a"
        " flagged package, mostly through dependencies they never declare. Every one of"
        " those flags is Scorecard's 90-day <i>Maintained</i> check on a library that"
        " longer-term signals describe as likely finished. In this sample, the inherited"
        " risk is mostly a property of the metric.",
    )

    risky_links = sum(depth["risky_edges_by_depth"].values())
    transitive = sum(v for k, v in depth["risky_edges_by_depth"].items() if int(k) > 1)
    cols = st.columns(5)
    kpi(cols[0], "Well-scored, inherit a flag", f"{well['inherit_any_risk']} / {well['packages']}",
        "all flags counted",
        help="Packages with overall Scorecard >= 7 that have at least one dependency with a"
        " known vulnerability, a low score (< 4) or a critical check at 0.")
    kpi(cols[1], "Well-scored, inherit a flag",
        f"{adjusted['inherit_risk_if_finished_not_counted']} / {adjusted['packages']}",
        "finished libs excluded",
        help="Maintained = 0 is not counted for dependencies that longer-term signals classify"
        " as likely stable/finished. See Hidden risk.")
    kpi(cols[2], "Flagged links, transitive", f"{transitive} / {risky_links}",
        pct(depth["share_of_risky_edges_transitive"]),
        help="Flagged package-to-dependency links below depth 1.")
    kpi(cols[3], "Dependencies unscored",
        f"{missing['unscored_unique_dependencies']} / {missing['unique_dependencies']}",
        pct(missing["unscored_share_unique"], 1),
        help="No repository or no Scorecard result. Reported as unknown, never as safe.")
    kpi(cols[4], "Ranges allow a vulnerable release",
        f"{floors['dependency_edges']} / {sum(s['depth']['edges_by_depth'].values())}",
        pct(floors["share_of_edges"]),
        help="Informational: the resolved (newest) versions are not affected.")

    st.subheader("Each sampled package, by its own Scorecard score")
    st.caption("Packages at or above the dashed line count as well-scored. Red bars have at"
               " least one flagged dependency under the default rules.")
    scored = d.packages.dropna(subset=["scorecard_overall"]).sort_values("scorecard_overall")
    fig = go.Figure()
    for flag, name, color in ((False, "No flagged dependency", BLUE),
                              (True, "Has a flagged dependency", STATUS["critical"])):
        part = scored[scored["inherits_risk"] == flag]
        fig.add_bar(
            x=part["scorecard_overall"], y=part["package"], orientation="h", name=name,
            marker_color=color, text=part["scorecard_overall"].map("{:.1f}".format),
            textposition="outside", cliponaxis=False,
            customdata=part[["domain", "risky_dependencies", "unscored_dependencies"]],
            hovertemplate="<b>%{y}</b><br>Scorecard %{x:.1f}<br>Domain %{customdata[0]}"
            "<br>Flagged dependencies %{customdata[1]}<br>Unscored dependencies"
            " %{customdata[2]}<extra></extra>",
        )
    good = s["thresholds"]["good_overall"]
    fig.add_vline(x=good, line_dash="dash", line_color=INK_MUTED, line_width=1,
                  annotation_text=f"well-scored ≥ {good:g}", annotation_position="top",
                  annotation_font_color=INK_MUTED)
    fig.update_xaxes(range=[0, 10], title="Overall Scorecard score (0-10)")
    fig.update_yaxes(categoryorder="array", categoryarray=list(scored["package"]))
    show(style(fig, 34 + 26 * len(scored)))
    unscored = d.packages[d.packages["scorecard_overall"].isna()]["package"].tolist()
    if unscored:
        st.caption(f"Not shown, no Scorecard result: {', '.join(unscored)}.")

    st.subheader("What the data says")
    shared = s["q3_shared_weak_points"]
    gaps = s["q1_common_check_gaps"]
    st.markdown(
        f"- **Hidden risk (Q2).** {well['inherit_any_risk']} of {well['packages']} well-scored"
        f" packages inherit a flag; {well['only_via_transitive']} of them only through"
        f" transitive dependencies. No resolved dependency has a known OSV advisory.\n"
        f"- **Shared weak points (Q3).** "
        + ", ".join(f"{x['dependency']} ({x['packages_affected']} packages)" for x in shared[:2])
        + " are the most shared flagged dependencies.\n"
        f"- **Common gaps (Q1).** The checks that fail most often among dependencies are "
        + ", ".join(f"{g['check']} ({pct(g['failing_share'])})" for g in gaps[:3]) + ".\n"
        f"- **Missing data.** {missing['unscored_unique_dependencies']} of"
        f" {missing['unique_dependencies']} dependencies could not be scored. They are"
        " reported as unknown, not as safe."
    )
    st.info("Scores describe repository practices at one point in time, not the people who"
            " maintain them. Shared dependencies are shown as places where support would"
            " reach many packages.", icon=":material/volunteer_activism:")


def hidden_risk(d: Data) -> None:
    s = d.summary
    page_header("Hidden risk",
                "How often do well-scored packages depend on low-scoring or vulnerable"
                " packages? Change the rules below; the result is recomputed from the"
                " published tables.")

    t = s["thresholds"]
    with st.container(border=True):
        c1, c2, c3 = st.columns([1, 1, 1.4])
        good = c1.slider("Well-scored package: overall score at least", 5.0, 9.0,
                         float(t["good_overall"]), 0.5)
        low = c2.slider("Flag a dependency below this overall score", 2.0, 6.0,
                        float(t["low_overall"]), 0.5)
        checks = c3.multiselect("Flag a dependency when one of these checks is 0",
                                t["critical_checks"], default=t["critical_checks"])
        skip = st.toggle("Do not flag Maintained = 0 on dependencies classified as likely"
                         " stable/finished", value=False)

    records = d.dependencies.to_dict("records")
    rules = Rules(good_at_least=good, low_below=low, critical_checks=tuple(checks),
                  skip_finished_maintained=skip)
    result = recompute(d.packages.to_dict("records"), records,
                       critical_zeroes(d.findings.to_dict("records")), rules)
    default = s["q2_hidden_dependency_risk"]["well_scored"]

    cols = st.columns(3)
    kpi(cols[0], "Well-scored packages", len(result.well_scored),
        f"published: {default['packages']}")
    kpi(cols[1], "...that inherit at least one flag",
        f"{len(result.inheriting)} / {len(result.well_scored)}",
        f"published: {default['inherit_any_risk']} / {default['packages']}")
    kpi(cols[2], "Share", pct(result.share), f"published: {pct(default['share_inherit_any_risk'])}")

    if result.inheriting:
        path_of = {(r["package"], r["dependency"]): r for r in records}
        rows = [
            {"package": pkg, "dependency": dep,
             "relation": path_of[(pkg, dep)]["relation"],
             "path": path_of[(pkg, dep)]["path"], "why": "; ".join(reasons)}
            for pkg, deps in result.reasons.items() for dep, reasons in deps.items()
        ]
        st.dataframe(pd.DataFrame(rows), hide_index=True, width="stretch")
    elif result.well_scored:
        st.success("Under these rules, no well-scored package has a flagged dependency.")

    st.subheader("Where in the graph the flags sit")
    st.caption("Package-to-dependency links by depth (1 = declared directly), default rules.")
    by_depth = pd.DataFrame({
        "depth": [int(k) for k in s["depth"]["edges_by_depth"]],
        "links": list(s["depth"]["edges_by_depth"].values()),
    })
    by_depth["flagged"] = by_depth["depth"].astype(str).map(
        s["depth"]["risky_edges_by_depth"]).fillna(0).astype(int)
    by_depth["other"] = by_depth["links"] - by_depth["flagged"]
    fig = go.Figure()
    fig.add_bar(x=by_depth["depth"], y=by_depth["other"], name="Not flagged",
                marker=dict(color=BLUE, line=dict(color="white", width=2)),
                hovertemplate="Depth %{x}: %{y} links not flagged<extra></extra>")
    fig.add_bar(x=by_depth["depth"], y=by_depth["flagged"], name="Flagged",
                marker=dict(color=STATUS["critical"], line=dict(color="white", width=2)),
                text=by_depth["flagged"].where(by_depth["flagged"] > 0, ""),
                textposition="outside",
                hovertemplate="Depth %{x}: %{y} flagged links<extra></extra>")
    fig.update_layout(barmode="stack")
    fig.update_xaxes(title="Depth", dtick=1)
    fig.update_yaxes(title="Links", range=[0, by_depth["links"].max() * 1.15])
    show(style(fig, 300))
    st.caption(f"{pct(s['depth']['share_of_risky_edges_transitive'])} of flagged links are"
               " transitive: they never appear in the package's own requirements.")

    maintained_review(d)
    version_ranges(d)


def maintained_review(d: Data) -> None:
    review = d.summary["maintained_zero_review"]
    adjusted = review["q2_adjusted"]
    st.subheader("Is Maintained = 0 a risk?")
    st.markdown(
        "Scorecard's *Maintained* check only looks at the last 90 days, so a small library"
        " that is complete and one that is abandoned both score 0. Each such dependency is"
        " reviewed with longer-term public signals and a fixed rule (DESIGN.md): any warning"
        " sign means **likely abandoned**; every stability condition is needed for **likely"
        " stable/finished**; anything else, including missing data, is **unclear**."
    )
    cols = st.columns(3)
    for col, (key, label) in zip(cols, (("well_scored", "Well-scored packages"),
                                        ("all_packages", "All packages"))):
        block = adjusted[key]
        kpi(col, f"{label} inheriting a flag",
            f"{block['inherit_risk_if_finished_not_counted']} / {block['packages']}",
            f"{block['inherit_any_risk']} when every Maintained flag counts")
    counts = review["assessments"]
    kpi(cols[2], "Dependencies reviewed", review["dependencies_reviewed"],
        ", ".join(f"{v} {k}" for k, v in counts.items()))

    grid = pd.DataFrame(review.get("rule_sensitivity", []))
    if not grid.empty:
        low, high = grid["well_scored_inheriting"].min(), grid["well_scored_inheriting"].max()
        with st.expander(f"Is the rule tuned to the answer? Across {len(grid)} threshold"
                         f" variants, {low}-{high} of {grid['well_scored_packages'].iloc[0]}"
                         " well-scored packages still inherit a flag"):
            st.caption("The rule was written after seeing the data, so its two most important"
                       " thresholds are varied here.")
            st.dataframe(grid.drop(columns="well_scored_packages"), hide_index=True,
                         width="stretch", column_config={
                             "stable_min_releases": "min. stable releases",
                             "stable_max_days_since_activity": "release or commit within (days)",
                             "likely_finished": f"likely finished (of {len(review['dependencies'])})",
                             "well_scored_inheriting": "well-scored packages inheriting"})

    for row in review["dependencies"]:
        sig = row["signals"]
        status, label = ASSESSMENT_STATUS.get(row["assessment"], ("neutral", row["assessment"]))
        with st.container(border=True):
            st.markdown(
                f"**{row['dependency']}** {badge(label, status)}"
                f'<span class="note">used by {", ".join(row["packages"])}'
                f'{"" if row["maintained_is_only_flag"] else " · also flagged for: " + ", ".join(row["other_flags"])}'
                "</span>",
                unsafe_allow_html=True,
            )
            c = st.columns(5)
            c[0].markdown(f"<span class='note'>Releases</span><br>{sig['release_count']} since"
                          f" {(sig['first_release'] or '?')[:4]}", unsafe_allow_html=True)
            c[1].markdown(f"<span class='note'>Newest release</span><br>{sig['last_release']}",
                          unsafe_allow_html=True)
            c[2].markdown(f"<span class='note'>Last commit</span><br>{sig['last_commit']}",
                          unsafe_allow_html=True)
            c[3].markdown(f"<span class='note'>Issues open</span><br>"
                          f"{pct(row['open_issue_share'])}", unsafe_allow_html=True)
            change = row["download_change_90d"]
            c[4].markdown("<span class='note'>Downloads, 90 d vs prior</span><br>"
                          + ("n/a" if change is None else f"{change:+.0%}"),
                          unsafe_allow_html=True)
            st.caption("No warning signs; all four stability conditions hold."
                       if row["assessment"] == "likely stable/finished" else row["explanation"])


def version_ranges(d: Data) -> None:
    floors = d.summary["permissive_version_floors"]
    st.subheader("Version ranges that still allow a vulnerable release")
    st.markdown(
        f"Informational, not counted above. {floors['dependency_edges']} links"
        f" ({pct(floors['share_of_edges'])}) declare a range whose lowest allowed release has"
        " public OSV advisories. The resolved (newest) versions are not affected; an"
        " environment that never upgrades could be. Raising the lower bound closes the gap."
    )
    table = pd.DataFrame(floors["by_dependency"])
    table["lowest_allowed_versions"] = table["lowest_allowed_versions"].apply(", ".join)
    table["packages"] = table["packages"].apply(", ".join)
    st.dataframe(table, hide_index=True, width="stretch", column_config={
        "packages_affected": st.column_config.NumberColumn("packages affected"),
        "lowest_allowed_versions": "lowest allowed",
        "max_advisories": st.column_config.NumberColumn("advisories at that release"),
    })


def shared_weak_points(d: Data) -> None:
    s = d.summary
    page_header("Shared weak points",
                "Do many packages rely on the same few flagged dependencies? These are the"
                " places where one improvement would help every package listed.")
    shared = pd.DataFrame(s["q3_shared_weak_points"])
    if shared.empty:
        st.success("No flagged dependencies under the default rules.")
        return
    assessments = {r["dependency"]: r["assessment"]
                   for r in s["maintained_zero_review"]["dependencies"]}
    shared["why"] = shared.apply(
        lambda r: ", ".join(f"{c} = 0" if c in s["thresholds"]["critical_checks"] else c
                            for c in r["advisories_and_critical_checks"])
        + (f", overall {r['scorecard_overall']:.1f}" if "low_score" in r["risk_reasons"] else ""),
        axis=1)
    shared = shared.sort_values(["packages_affected", "dependency"], ascending=[True, False])
    fig = go.Figure(go.Bar(
        x=shared["packages_affected"], y=shared["dependency"], orientation="h",
        marker_color=BLUE, text=shared["why"], textposition="outside", cliponaxis=False,
        customdata=shared["packages"].apply(", ".join),
        hovertemplate="<b>%{y}</b><br>%{x} sampled packages: %{customdata}<extra></extra>",
    ))
    fig.update_xaxes(title="Sampled packages that depend on it", dtick=1,
                     range=[0, shared["packages_affected"].max() + 1.5])
    show(style(fig, 60 + 34 * len(shared), legend=False))

    table = shared.sort_values(["packages_affected", "dependency"], ascending=[False, True])
    table = table.assign(
        maintenance=table["dependency"].map(assessments).fillna(""),
        packages=table["packages"].apply(", ".join),
    )[["dependency", "scorecard_overall", "why", "maintenance", "packages", "direct_for"]]
    st.dataframe(table, hide_index=True, width="stretch", column_config={
        "scorecard_overall": st.column_config.NumberColumn("Scorecard", format="%.1f"),
        "why": "flagged for", "maintenance": "Maintained = 0 review",
        "packages": "sampled packages that use it", "direct_for": "declared directly by",
    })

    st.subheader("Shared permissive version ranges")
    floors = pd.DataFrame(s["permissive_version_floors"]["by_dependency"]).head(8)
    floors = floors.sort_values(["packages_affected", "dependency"], ascending=[True, False])
    versions = floors["lowest_allowed_versions"].apply(", ".join)
    fig = go.Figure(go.Bar(
        x=floors["packages_affected"], y=floors["dependency"], orientation="h",
        marker_color=BLUE,
        text=[f"allows {v} ({n} {'advisory' if n == 1 else 'advisories'})"
              for v, n in zip(versions, floors["max_advisories"])],
        textposition="outside", cliponaxis=False,
        customdata=floors[["max_advisories"]].assign(v=versions),
        hovertemplate="<b>%{y}</b><br>%{x} packages allow %{customdata[1]}"
        " (%{customdata[0]} advisories)<extra></extra>",
    ))
    fig.update_xaxes(title="Sampled packages whose range allows a vulnerable release", dtick=1,
                     range=[0, floors["packages_affected"].max() * 1.6])
    show(style(fig, 60 + 30 * len(floors), legend=False))


def common_gaps(d: Data) -> None:
    s = d.summary
    page_header("Common gaps",
                "Which Scorecard checks fail most often among dependencies? Counted once per"
                " repository, so a dependency used by many packages does not dominate.")
    gaps = pd.DataFrame(s["q1_common_check_gaps"]).dropna(subset=["failing_share"])
    gaps = gaps.sort_values("failing_share")
    fig = go.Figure()
    for effort in ("low", "medium", "high"):
        part = gaps[gaps["fix_effort"] == effort]
        fig.add_bar(
            x=part["failing_share"], y=part["check"], orientation="h",
            name=f"{effort} effort", marker_color=EFFORT_RAMP[effort],
            text=part["failing_repos"].astype(str) + " / " + part["evaluated_repos"].astype(str),
            textposition="outside", cliponaxis=False,
            customdata=part[["failing_repos", "evaluated_repos", "inconclusive_repos"]],
            hovertemplate="<b>%{y}</b><br>%{x:.0%} failing (%{customdata[0]} of"
            " %{customdata[1]} repos)<br>%{customdata[2]} inconclusive, not counted"
            "<extra></extra>",
        )
    fig.update_xaxes(range=[0, 1.12], tickformat=".0%", title="Share of dependency repositories"
                     f" scoring 0-{s['thresholds']['check_fail_at_or_below']}")
    fig.update_yaxes(categoryorder="array", categoryarray=list(gaps["check"]))
    show(style(fig, 70 + 28 * len(gaps)))
    st.caption("Fix effort is my own estimate of the maintainer work needed to improve each"
               " check, from the Scorecard documentation; it is not an official value."
               " Inconclusive results (-1) are left out of the denominator.")
    low_effort = gaps[(gaps["fix_effort"] == "low") & (gaps["failing_share"] >= 0.4)]
    if not low_effort.empty:
        st.markdown("**Where help could go furthest:** "
                    + ", ".join(f"{r.check} ({r.failing_share:.0%})"
                                for r in low_effort.sort_values("failing_share",
                                                                ascending=False).itertuples())
                    + " fail often and are low-effort settings or files, so templates or"
                    " tooling could move many dependencies at once.")
    with st.expander("Table view"):
        st.dataframe(gaps.sort_values("failing_share", ascending=False), hide_index=True,
                     width="stretch",
                     column_config={"failing_share": st.column_config.NumberColumn(
                         format="percent")})


def dependency_graph(name: str, deps: pd.DataFrame) -> go.Figure:
    """Layered graph: depth on the x axis, shortest paths as edges, status as colour."""
    rows = deps.to_dict("records")
    parent = {r["dependency"]: r["path"].split(" > ")[-2] for r in rows}
    position = {name: (0, 0.0)}
    for depth in sorted({r["depth"] for r in rows}):
        layer = sorted((r for r in rows if r["depth"] == depth),
                       key=lambda r: (position[parent[r["dependency"]]][1], r["dependency"]))
        for i, r in enumerate(layer):
            position[r["dependency"]] = (depth, i - (len(layer) - 1) / 2)

    on_flagged_path = set()
    for r in rows:
        if r["risky"]:
            on_flagged_path.update(r["path"].split(" > "))

    fig = go.Figure()
    for highlighted in (False, True):
        xs, ys = [], []
        for r in rows:
            child, par = r["dependency"], parent[r["dependency"]]
            if (child in on_flagged_path and par in on_flagged_path) != highlighted:
                continue
            xs += [position[par][0], position[child][0], None]
            ys += [position[par][1], position[child][1], None]
        fig.add_scatter(x=xs, y=ys, mode="lines", hoverinfo="skip", showlegend=False,
                        line=dict(color=STATUS["critical"] if highlighted else "#c8ccd2",
                                  width=2.2 if highlighted else 1.2))

    def status(r: dict) -> str:
        if r["risky"]:
            return "Flagged"
        if r["tier"] == "unscored":
            return "Unscored (no data)"
        return "Not flagged"

    colors = {"Flagged": STATUS["critical"], "Unscored (no data)": NO_DATA,
              "Not flagged": BLUE}
    # Edges leave a node to the right, so nodes with children get their label on top.
    has_children = set(parent.values())
    for label, color in colors.items():
        part = [r for r in rows if status(r) == label]
        if not part:
            continue
        fig.add_scatter(
            x=[position[r["dependency"]][0] for r in part],
            y=[position[r["dependency"]][1] for r in part],
            mode="markers+text", name=label, text=[r["dependency"] for r in part],
            textposition=["top center" if r["dependency"] in has_children else "middle right"
                          for r in part],
            textfont=dict(size=12, color=INK),
            marker=dict(size=13, color=color, line=dict(color="white", width=2)),
            customdata=[[r["version"], r["scorecard_overall"] or "none", r["path"],
                         r["risk_reasons"].replace(";", ", ") or "none"] for r in part],
            hovertemplate="<b>%{text} %{customdata[0]}</b><br>Scorecard %{customdata[1]}"
            "<br>Flags: %{customdata[3]}<br>%{customdata[2]}<extra></extra>",
        )
    fig.add_scatter(x=[0], y=[0], mode="markers+text", name="Selected package",
                    text=[name], textposition="middle left",
                    textfont=dict(size=13, color=INK),
                    marker=dict(size=17, color=INK, symbol="diamond",
                                line=dict(color="white", width=2)),
                    hovertemplate=f"<b>{name}</b><extra></extra>")
    max_depth = max((r["depth"] for r in rows), default=1)
    widest = max((sum(1 for r in rows if r["depth"] == k) for k in range(1, max_depth + 1)),
                 default=1)
    fig.update_xaxes(range=[-0.9, max_depth + 0.9], tickvals=list(range(max_depth + 1)),
                     ticktext=["package"] + [f"depth {k}" for k in range(1, max_depth + 1)],
                     showgrid=False)
    fig.update_yaxes(visible=False, range=[-(widest / 2) - 0.5, widest / 2 + 0.5])
    return style(fig, max(300, 30 * widest + 80))


def package_explorer(d: Data) -> None:
    page_header("Package explorer",
                "Why is a package flagged? Pick a package to see its dependency graph, every"
                " flag with the chain that leads to it, and Scorecard's own reason.")
    # Well-scored packages with a flag first: they are the cases Q2 is about.
    options = d.packages.assign(well=d.packages["tier"] == "good").sort_values(
        ["inherits_risk", "well", "package"], ascending=[False, False, True])
    flagged = dict(zip(options["package"], options["inherits_risk"]))
    name = st.selectbox(
        "Package", options["package"],
        format_func=lambda n: f"{n}  ·  {'has a flagged dependency' if flagged[n] else 'no flag'}",
    )
    pkg = d.packages.set_index("package").loc[name]
    score = "unscored" if pd.isna(pkg["scorecard_overall"]) else f"{pkg['scorecard_overall']:.1f}"
    cols = st.columns(4)
    kpi(cols[0], "Own Scorecard", score, pkg["tier"])
    kpi(cols[1], "Direct / transitive dependencies",
        f"{pkg['direct_dependencies']} / {pkg['transitive_dependencies']}")
    kpi(cols[2], "Flagged dependencies", int(pkg["risky_dependencies"]))
    kpi(cols[3], "Unscored dependencies", int(pkg["unscored_dependencies"]))
    st.caption(f"{name} {pkg['version']} · domain {pkg['domain']} · download rank"
               f" #{pkg['download_rank']} · repository {pkg['repo'] or 'unknown'}"
               + (f" (scored as {pkg['scored_as']})" if isinstance(pkg["scored_as"], str)
                  and pkg["scored_as"] else ""))

    deps = d.dependencies[d.dependencies["package"] == name]
    if not deps.empty:
        show(dependency_graph(name, deps))
        st.caption("Red edges trace the shortest chain from the package to each flagged"
                   " dependency. Hover a node for its version, score and flags.")

    pkg_findings = d.findings[d.findings["package"] == name]
    risky = pkg_findings[~pkg_findings["kind"].isin(["unscored", "vulnerable_floor"])]
    st.subheader("Why it is flagged")
    if risky.empty:
        st.success("No dependency of this package has a known vulnerability, a low score or a"
                   " critical check at 0.")
    review = {r["dependency"]: r for r in d.summary["maintained_zero_review"]["dependencies"]}
    for dependency, group in risky.groupby("dependency", sort=False):
        first = group.iloc[0]
        relation = "direct" if first["depth"] == 1 else f"depth {first['depth']}"
        with st.expander(f"{dependency} {first['dependency_version']}  ·  {relation}  ·"
                         f"  {first['path']}", expanded=True):
            for _, row in group.iterrows():
                st.markdown(f"**{KIND_LABELS.get(row['kind'], row['kind'])}.** {row['explanation']}")
            if dependency in review and (group["detail"] == "Maintained").any():
                status, label = ASSESSMENT_STATUS.get(review[dependency]["assessment"],
                                                      ("neutral", "Unclear"))
                st.markdown(f"Maintained = 0 review: {badge(label, status)}"
                            f"<span class='note'>{review[dependency]['explanation']}</span>",
                            unsafe_allow_html=True)

    floors = pkg_findings[pkg_findings["kind"] == "vulnerable_floor"]
    if not floors.empty:
        with st.expander(f"{len(floors)} declared version ranges still allow a vulnerable"
                         " release (informational, not counted as a flag)"):
            for _, row in floors.iterrows():
                st.markdown(f"- **{row['dependency']}** ({row['path']}): {row['explanation']}")
    unscored = pkg_findings[pkg_findings["kind"] == "unscored"]
    if not unscored.empty:
        with st.expander(f"{len(unscored)} dependencies could not be scored"):
            for _, row in unscored.iterrows():
                st.markdown(f"- {row['explanation']}")
    with st.expander("All resolved dependencies"):
        st.dataframe(deps.drop(columns="package"), hide_index=True, width="stretch")


def data_reliability(d: Data) -> None:
    s = d.summary
    page_header("Data reliability",
                "How complete and how trustworthy is the data behind each number?")
    cov = s["scorecard_coverage"]
    missing = s["missing_data"]
    dates = s["scorecard_dates"]

    st.subheader("Scorecard coverage")
    steps = pd.DataFrame({
        "stage": ["Scorecard API", "deps.dev", "Either source",
                  "After renamed-repository recovery"],
        "repos": [cov["scorecard_api"], cov["depsdev"], cov["either"], cov["scored_total"]],
    })
    fig = go.Figure(go.Bar(
        x=steps["repos"], y=steps["stage"], orientation="h", marker_color=BLUE,
        text=steps["repos"].map(lambda v: f"{v} of {cov['repositories']}"),
        textposition="outside", cliponaxis=False,
        hovertemplate="%{y}: %{x} repositories with a Scorecard result<extra></extra>",
    ))
    fig.update_xaxes(range=[0, cov["repositories"] * 1.18], title="Repositories with a result")
    fig.update_yaxes(categoryorder="array", categoryarray=list(steps["stage"])[::-1])
    show(style(fig, 210, legend=False))
    st.markdown(
        f"Both sources are queried for every repository. Primary source:"
        f" **{cov['primary']}** (tie on coverage, fresher data); {cov['filled_by_fallback']}"
        f" gaps filled from {cov['fallback']}. {cov['recovered_via_former_name']} repositories"
        " were found under a former name that GitHub confirms redirects to the current one."
        f" Scorecard dates range from {dates['oldest']} to {dates['newest']}; every row"
        " records its own source and date."
    )
    renamed = d.dependencies[d.dependencies["scored_as"] != ""][["repo", "scored_as"]]
    own = d.packages.dropna(subset=["scored_as"])[["repo", "scored_as"]]
    renamed = pd.concat([renamed, own]).drop_duplicates().sort_values("repo")
    if not renamed.empty:
        st.dataframe(renamed.rename(columns={"repo": "repository in package metadata",
                                             "scored_as": "Scorecard result found under"}),
                     hide_index=True, width="stretch")

    st.subheader("Unscored dependencies")
    cols = st.columns(3)
    kpi(cols[0], "Unique dependencies unscored",
        f"{missing['unscored_unique_dependencies']} / {missing['unique_dependencies']}",
        pct(missing["unscored_share_unique"], 1))
    reasons = missing["unscored_reasons"]
    kpi(cols[1], "Repository has no Scorecard result", reasons.get("repo_not_scored", 0))
    kpi(cols[2], "No repository known", reasons.get("no_repo_mapping", 0))
    st.caption("Unscored: " + ", ".join(missing["unscored_dependencies"]) + ".")

    st.subheader("How reliable are the repository links?")
    prov = missing["repo_mapping_provenance"]
    st.markdown(
        f"{prov.get('UNVERIFIED_METADATA', 0)} of {missing['unique_dependencies']} dependency"
        " versions link to their repository through `UNVERIFIED_METADATA`: the package names"
        " its own repository and nothing checks the claim. One link in this run was clearly"
        " wrong (hatchling pointed to a GitHub Sponsors page) and is corrected by a filter."
        " Attestations and SLSA provenance would make these links verifiable."
    )

    st.subheader("Declared graph versus a real install (Syft SBOMs)")
    if not d.sbom:
        st.info("No SBOM comparison found. Run scripts/generate_sboms.ps1 and"
                " `python -m inherited_risk compare-sboms`.")
        return
    table = pd.DataFrame([{
        "package": r["package"],
        "dependencies": r["dependencies_compared"],
        "same name": r["same_name"],
        "same name and version": r["same_name_and_version"],
        "only installed": ", ".join(r["only_in_sbom"]) or "-",
        "only in deps.dev": ", ".join(r["only_in_depsdev"]) or "-",
        "version differs": ", ".join(r["version_differs"]) or "-",
    } for r in d.sbom])
    st.dataframe(table, hide_index=True, width="stretch")
    st.caption("CycloneDX SBOMs generated with Syft from clean Windows virtual environments"
               " (data/sboms/). Installer tooling such as pip is left out. DESIGN.md explains"
               " each difference.")


def method(d: Data) -> None:
    s = d.summary
    run = s["run"]
    page_header("Method & limitations")
    st.markdown(
        "1. **Sample.** The top 300 PyPI projects by downloads (top-pypi-packages snapshot"
        f" {run['sample_rule']['source_snapshot'][:10]}), assigned to domains by their own Trove"
        " classifiers. Packages without dependencies are excluded; the first 4 per domain are"
        " pinned to an exact version.\n"
        "2. **Collect.** deps.dev resolved dependency graphs (depth and shortest path for every"
        " dependency) and the source repository of every package version. deps.dev stops"
        " computing graphs for versions published from 2026-12-14; those are resolved from a"
        " real install scanned with Syft instead. Graphs in this run: "
        + ", ".join(f"{n} from {r}" for r, n in
                    s.get("graph_resolvers", {}).get("packages", {}).items())
        + ".\n"
        "3. **Enrich.** Scorecard results from the Scorecard API and deps.dev, renamed"
        " repositories recovered through verified GitHub redirects, OSV advisories for resolved"
        " versions and for the lowest version each range allows, and long-term maintenance"
        " signals for every Maintained = 0 dependency.\n"
        "4. **Analyze.** Tiers, explained findings, unscored kept as its own category.\n"
        "5. **Report.** CSV and JSON in results/, read by this dashboard."
    )
    t = s["thresholds"]
    st.subheader("Rules")
    st.dataframe(pd.DataFrame([
        ("Well-scored package", f"overall Scorecard ≥ {t['good_overall']:g}"),
        ("Low-scoring dependency", f"overall Scorecard < {t['low_overall']:g}"),
        ("Failing check (Q1)", f"score 0-{t['check_fail_at_or_below']}; -1 is inconclusive"),
        ("Critical checks", " or ".join(t["critical_checks"]) + " at 0"),
        ("Known vulnerability", "public OSV advisory for the resolved version"),
    ], columns=["rule", "value"]), hide_index=True, width="stretch")

    st.subheader("Does the answer depend on the thresholds?")
    grid = pd.DataFrame(s["sensitivity"])
    pivot = grid.pivot(index="good_at_least", columns="low_below", values="share_inherit_any_risk")
    labels = grid.assign(label=[
        f"{int(a)} / {int(b)}" for a, b in zip(grid["inherit_any_risk"],
                                                 grid["well_scored_packages"])]).pivot(
        index="good_at_least", columns="low_below", values="label")
    fig = go.Figure(go.Heatmap(
        z=pivot.values, x=[f"low < {c:g}" for c in pivot.columns],
        y=[f"good ≥ {i:g}" for i in pivot.index], text=labels.values,
        texttemplate="%{text}", textfont=dict(size=14),
        colorscale=[[0, "#cce3fd"], [1, "#1757ac"]], zmin=0, zmax=1, showscale=False,
        xgap=2, ygap=2,
        hovertemplate="%{y}, %{x}: %{text} well-scored packages inherit a flag<extra></extra>",
    ))
    show(style(fig, 230, legend=False))
    st.caption("Each cell: well-scored packages that inherit a flag / well-scored packages."
               " Darker means a larger share.")
    st.subheader("Does the answer depend on the critical checks?")
    st.dataframe(pd.DataFrame(s["critical_check_sensitivity"]).drop(columns="critical_checks"),
                 hide_index=True, width="stretch", column_config={
                     "variant": "rule variant",
                     "well_scored_packages": "well-scored packages",
                     "inherit_any_risk": "inherit a flag",
                     "share_inherit_any_risk": st.column_config.NumberColumn(
                         "share", format="percent")})

    st.subheader("Limitations")
    st.markdown(
        "- **Small sample:** 20 packages, 4 per domain. The numbers illustrate the method;"
        " they are not estimates for PyPI.\n"
        "- **Point in time:** scores and advisories change weekly; each row records its date.\n"
        "- **Declared graphs:** deps.dev resolves the newest allowed versions without extras."
        " Real installs differ (see Data reliability).\n"
        "- **Unverified repository links:** almost all are self-declared.\n"
        "- **Maintained = 0 review:** my own heuristic with hand-picked thresholds; it says"
        " 'likely', not 'certain'.\n"
        "- **Only public data:** published OSV advisories and public Scorecard results."
    )
    st.markdown(f"Full reasoning, trade-offs and related work: [DESIGN.md]({REPO_URL}/blob/main/"
                f"DESIGN.md) · source: [GitHub]({REPO_URL})")


PAGES = {
    "overview": ("Overview", ":material/dashboard:", overview),
    "hidden-risk": ("Hidden risk", ":material/account_tree:", hidden_risk),
    "shared": ("Shared weak points", ":material/hub:", shared_weak_points),
    "gaps": ("Common gaps", ":material/checklist:", common_gaps),
    "explorer": ("Package explorer", ":material/search:", package_explorer),
    "reliability": ("Data reliability", ":material/verified:", data_reliability),
    "method": ("Method & limitations", ":material/menu_book:", method),
}


def render(key: str) -> None:
    """Render one page by key (used by the tests and by the navigation)."""
    if not (RESULTS / "summary.json").exists():
        st.error("No results found. Run `python -m inherited_risk run` first.")
        return
    PAGES[key][2](load())


def main() -> None:
    st.set_page_config(page_title="Inherited supply chain risk · PyPI", layout="wide",
                       page_icon=":material/account_tree:")
    st.markdown(CSS, unsafe_allow_html=True)
    pages = [
        st.Page(lambda key=key: render(key), title=title, icon=icon, url_path=key,
                default=(key == "overview"))
        for key, (title, icon, _) in PAGES.items()
    ]
    current = st.navigation(pages)
    with st.sidebar:
        st.markdown("**Inherited supply chain risk**")
        if (RESULTS / "summary.json").exists():
            run = load().summary["run"]
            st.caption(f"{run['sample_size']} PyPI packages · data collected"
                       f" {run['data_collected_from'][:10]}")
        st.caption("Independent proof of concept for an LFX mentorship application."
                   " Not an official OpenSSF project. Only public OSV advisories are reported.")
    current.run()


if __name__ == "__main__":
    main()
