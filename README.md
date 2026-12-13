# scorecard-inherited-risk

[![tests](https://github.com/Shahzaib891/scorecard-inherited-risk/actions/workflows/tests.yml/badge.svg)](https://github.com/Shahzaib891/scorecard-inherited-risk/actions/workflows/tests.yml)

> Independent proof of concept prepared for my LFX mentorship application. Not an official OpenSSF project.

**Question.** Do PyPI packages with good OpenSSF Scorecard results still inherit
risk from weak or vulnerable dependencies? **Short answer from a 20-package
sample:** they can, and mostly through dependencies they never declare. 3 of the
7 well-scored packages (Scorecard ≥ 7) depend on a flagged package, 2 of them
only transitively. However, every one of those flags is Scorecard's 90-day
`Maintained` check on a small, widely shared library. Longer-term public signals
classify those libraries as likely finished rather than abandoned, which brings
the count to 0 of 7 (0 or 1 across reasonable variants of that rule). In this
sample, then, the inherited risk is mostly a property of the metric. No resolved
dependency had a known public vulnerability, but a quarter of declared version
ranges still allow a release that does. Almost one dependency in five (18.5%)
could not be scored at all. That share is reported, not hidden.

![Overview page of the dashboard](docs/screenshots/1-overview.png)

## Key findings

Data collected on 2026-12-13. Sample: 20 packages across ml, security, web,
data and devtools, pinned to exact versions (`data/sample.json`). All numbers
come from `results/summary.json`; the sample is too small for population
estimates, so the numbers show what the method finds, not rates for PyPI.

**Q2: hidden dependency risk (main question)**

- 7 of the 20 sampled packages are well-scored (overall Scorecard ≥ 7.0).
- **3 of those 7 inherit a flag**: huggingface-hub, pytest and pytest-asyncio.
  - Only pytest reaches its flagged dependency (pygments) directly.
  - The other two reach theirs through chains such as
    `huggingface-hub > httpx2 > httpcore2 > h11`.
- **8 of the 11 flagged package-to-dependency links are transitive.**
- **Every one of these flags is `Maintained = 0`** (no commits or issue activity
  in 90 days). With that check switched off, 0 of 7 well-scored packages inherit
  a flag.
- **Score thresholds matter less than that check.** Over good ∈ {6, 7, 8} and
  low ∈ {3, 4, 5}, the share stays at 33-43%. It drops to 0% only at good ≥ 8,
  where just one package qualifies.
- **No resolved dependency has a known OSV advisory**, because deps.dev resolves
  to the newest allowed releases. However, **31 of 122 dependency links (25%)
  declare a range whose lowest allowed release has public advisories**.
  - `langchain-core > langsmith > requests` allows urllib3 1.26.0 (12 advisories).
  - alembic places no lower bound on Mako.
  - This is reported separately and not counted as inherited risk.

**Is Maintained = 0 a risk?**

Scorecard's `Maintained` check looks only at the last 90 days, so a library that
is complete and an abandoned one both score 0. For each of the 7 dependencies
flagged this way, the pipeline collects public signals with a longer horizon:

- release history (deps.dev);
- last commit and archived status (GitHub);
- the share of issues still open (GitHub);
- advisories against the newest release (OSV);
- the download trend (pypistats.org).

It then applies a fixed, conservative rule
([DESIGN.md](DESIGN.md#is-maintained--0-a-risk-finished-versus-abandoned)).

- **5 likely stable/finished**: h11, httpcore, pygments, shellingham and
  trove-classifiers.
  - Each has 13 to 128 releases since 2006-2020 and a release or commit in the
    last two years.
  - At most 36% of each one's issues are open.
  - Downloads are steady or growing, at most 13% down.
- **2 unclear**: mdurl and sniffio. Both have too few releases (4 and 6) for the
  rule to call them finished.
- **0 likely abandoned**: no archived repository, no inactive classifier and no
  advisory against a newest release.
- **Effect on Q2.** If a `Maintained` flag is not counted for "likely finished"
  dependencies:
  - well-scored packages inheriting a flag go from **3 of 7 to 0 of 7**;
  - across all 20 packages the count goes from 7 to 2: typer (via mdurl and
    shellingham, which also have low overall scores) and langchain-core (via
    sniffio).
- **Robustness.** I wrote the rule after seeing the data, so I tested it against
  its own thresholds: minimum releases 5, 10 or 20, combined with activity within
  1, 2 or 3 years. In all 9 variants, **0 or 1 of 7** well-scored packages still
  inherit a flag, never 3. The one that can remain is huggingface-hub through
  h11, whose last release was 598 days before data collection.

This is a statement about the metric, not about the maintainers: these are
mature libraries that rarely need changes.

**Q3: shared weak points**

- **h11 and pygments are the most shared flagged dependencies.** Each is reached
  by 3 of the 20 sampled packages:
  - h11 by huggingface-hub, tokenizers and langchain-core;
  - pygments by pytest, pytest-asyncio and typer.
- Both are flagged only for `Maintained = 0` and are classified as likely
  finished, so "shared" here does not mean "weak".
- The other five flagged dependencies each affect one package: httpcore, mdurl,
  shellingham, sniffio and trove-classifiers.
- For permissive version ranges, anyio (4 packages), httpx2, pygments and pyyaml
  (3 each) are the most shared.

**Q1: common gaps among dependencies** (the 7 most-failed checks, counted per
unique dependency repository)

| Check | Failing | Fix effort (estimate) |
|---|---|---|
| CII-Best-Practices | 47 of 52 (90%) | medium |
| Branch-Protection | 25 of 32 (78%), 20 inconclusive | low |
| SAST | 39 of 51 (76%) | medium |
| Signed-Releases | 11 of 17 (65%), 35 inconclusive | medium |
| Pinned-Dependencies | 30 of 51 (59%) | medium |
| Token-Permissions | 25 of 51 (49%) | low |
| Fuzzing | 22 of 52 (42%) | high |

Security-Policy (22 of 52, 42%, low effort) ties with Fuzzing.
Branch-Protection, Token-Permissions and Security-Policy are low-effort settings
or files, so templates or tooling could move many dependencies at once.

**Missing data**

- 12 of 65 unique dependencies (18.5%) are **unscored**:
  - 11 have a repository that Scorecard has not scored;
  - 1 (protobuf) has no repository mapping.
- **6 renamed repositories were recovered.** They looked unscored only because
  they had been renamed or transferred; for example, fastapi/fastapi was scored
  as tiangolo/fastapi. The pipeline found their scores under the former name and
  confirmed each rename through a GitHub redirect.
- **Both Scorecard sources covered 58 of 76 repositories.** The Scorecard API was
  used as primary (fresher data), and deps.dev filled 2 gaps.

**Declared graph versus a real install (Syft SBOMs)**

I generated CycloneDX SBOMs with Syft for clean installs of three sampled
packages (Windows, Python 3.13) and compared them with deps.dev's resolved
graphs:

| Package | Same name and version | Differences and why |
|---|---|---|
| fastapi 0.168.0 | 10 of 10 | none |
| huggingface-hub 2.7.0 | 13 of 15 | colorama installed (Windows-only marker in tqdm); filelock 4.5.3 installed vs 4.5.1 in deps.dev (graph computed before the newest release) |
| pytest 9.2.0 | 4 of 5 | colorama installed (`sys_platform == "win32"` marker) |

Overall, 27 of 30 dependencies agree exactly. deps.dev's graph is a good proxy
for a fresh install, but not for every platform or Python version. Details are
in [DESIGN.md](DESIGN.md#4-depth-direct-versus-transitive), and the SBOMs are in
`data/sboms/`.

## Dashboard

`streamlit run dashboard.py` opens seven pages. They read only the files in
`results/`.

| Page | What it answers |
|---|---|
| Overview | the headline numbers and each package's own score |
| Hidden risk | Q2, with sliders for every threshold; the Maintained review; permissive version ranges |
| Shared weak points | Q3: which flagged dependencies many packages share |
| Common gaps | Q1: most-failed checks, with fix-effort estimates |
| Package explorer | the dependency graph of one package, with the chain to each flagged dependency and Scorecard's own reason |
| Data reliability | Scorecard coverage, renamed repositories, unscored dependencies, the SBOM comparison |
| Method & limitations | rules, sensitivity tables, limitations |

| Hidden risk | Package explorer |
|---|---|
| ![Hidden risk page](docs/screenshots/2-hidden-risk.png) | ![Package explorer page](docs/screenshots/5-explorer.png) |

Screenshots of every page are in [docs/screenshots](docs/screenshots).

Live dashboard: https://scorecard-inherited-risk.streamlit.app/

The dashboard makes no API calls, so a deployed copy shows exactly the numbers
in this README. To deploy it on
[Streamlit Community Cloud](https://share.streamlit.io):

1. Sign in at share.streamlit.io with the GitHub account that owns the
   repository, then click **Create app**.
2. Choose **Deploy a public app from GitHub**.
3. Fill in:
   - **Repository**: `Shahzaib891/scorecard-inherited-risk`
   - **Branch**: `main`
   - **Main file path**: `dashboard.py`
4. Optional: under **Advanced settings**, choose Python 3.12.
5. Click **Deploy**. Dependencies install from `requirements.txt`, and the theme
   comes from `.streamlit/config.toml`. No secrets are needed.

## How to run

Requires Python 3.10 or newer. Commands are for Windows PowerShell; on macOS or
Linux, use `source .venv/bin/activate` instead of the second line.

```powershell
python -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install -r requirements.txt

python -m inherited_risk run            # collect -> enrich -> analyze -> report
streamlit run dashboard.py              # open the dashboard at http://localhost:8501
```

- **Reproduce offline.** `python -m inherited_risk run --offline` reproduces the
  published results from the committed cache in `data/cache/`, without network
  access. CI does this on every push and fails if any result changes.
- **Rebuild the sample.** `python -m inherited_risk select-sample` rebuilds
  `data/sample.json` from the sampling rule. Delete `data/cache/` first to start
  from fresh data; the new run then records its own collection date.
- **Run the tests.** `pytest`. CI runs them on Python 3.10-3.12 on Ubuntu and
  Windows.
- **Regenerate the SBOMs.** `.\scripts\generate_sboms.ps1` needs Syft
  (`winget install Anchore.Syft`). `python -m inherited_risk compare-sboms` then
  compares them with the deps.dev graphs.
- **Choose the resolver.** `--resolver auto` is the default: deps.dev, with a
  Syft-scanned install when deps.dev has no graph. `--resolver syft` resolves
  every package by installing it. `--resolver deps.dev` never installs anything.
  The Syft modes need Syft on `PATH`.
- **Refresh the screenshots.** `python scripts/take_screenshots.py` needs
  `pip install playwright` and `python -m playwright install chromium`.
- **Optional: `GITHUB_TOKEN`.** Setting it raises GitHub's API rate limit for a
  fresh online run. The token is sent only to api.github.com and never written to
  the cache.
- **Monthly online run.** A scheduled GitHub Actions workflow (`pipeline.yml`)
  repeats the run with fresh data and uploads `results/` as an artifact. It never
  commits automatically.

Outputs in `results/`:

| File | One row per |
|---|---|
| `packages.csv` | sampled package: score, tier, counts of flagged and unscored dependencies, resolver |
| `dependencies.csv` | package → dependency link: depth, path, resolver, repository, score, failing checks, version range, Maintained review |
| `findings.csv` | explained reason a dependency is flagged, in plain English |
| `summary.json` | answers to Q1-Q3, missing-data shares, sensitivity tables, Maintained review, run metadata |
| `sbom_comparison.csv` / `.json` | dependency in an SBOM or a deps.dev graph, with its match status |

## Method

1. **Sample.** The top 300 PyPI projects by downloads, assigned to domains by
   their own Trove classifiers. Packages without dependencies are excluded, and
   the first 4 per domain are pinned to the deps.dev default version.
2. **Collect.** deps.dev gives the resolved dependency graph (depth and shortest
   path for every node) and the source repository of every package version. When
   deps.dev has no graph, a Syft scan of a real install replaces it.
3. **Enrich.**
   - Scorecard results come from both the Scorecard API and deps.dev, with
     coverage measured and the source recorded per row.
   - Renamed repositories are recovered through verified former names.
   - OSV `querybatch` provides public advisories for resolved versions and for
     the lowest version each range allows.
   - Long-term maintenance signals are collected for every `Maintained = 0`
     dependency.
4. **Analyze.**
   - Tiers: good ≥ 7, low < 4.
   - Critical checks: `Dangerous-Workflow` and `Maintained` at 0.
   - Unscored is kept as its own category.
   - Every flag becomes a finding with an explanation.
5. **Report.** CSV, JSON and the dashboard.

Every choice, with its trade-offs, related work and the questions I would like
to discuss with mentors, is in **[DESIGN.md](DESIGN.md)**.

## deps.dev graph deprecation

**What changes.** From 2026-12-14, deps.dev stops computing dependency graphs for
newly published npm, PyPI, Cargo and Maven versions
([google/deps.dev#427](https://github.com/google/deps.dev/issues/427)). Existing
graphs stay on the API until 2027-05-20, and in the BigQuery dataset
indefinitely. Direct requirements, metadata, repository links, Scorecard results
and advisories continue.

**Why the results here are unaffected.** The sample is pinned to versions chosen
on 2026-12-13, all with graphs computed before the cut-off. Every response is
cached in `data/cache/`, and `run --offline` reproduces every published number
without the API. CI checks this on every push.

**Migration path.**

- **Now:** `--resolver auto` (the default) falls back to a real install when
  deps.dev has no graph. It installs the package in a throwaway venv (wheels
  only), scans it with Syft, and saves a small record in `data/resolved/` so
  offline runs reproduce it. Every row records which resolver produced it.
- **Tested:** on pytest 9.2.0 the fallback matches deps.dev's versions and
  requirement strings, and also finds the Windows-only `colorama`.
- **Mentorship:** Syft SBOMs of real installs become the primary input, fed into
  GUAC, with deps.dev's BigQuery dataset for historical graphs.

[DESIGN.md](DESIGN.md#depsdev-graph-deprecation) has the details and limits.

## Limitations

- **Small sample.** 20 packages, 4 per domain, and only 7 well-scored. The
  numbers illustrate the method; they are not estimates for PyPI.
- **PyPI only.** Other ecosystems have different resolvers, metadata and
  Scorecard coverage.
- **Point-in-time data.** Scores and advisories change weekly. Scorecard dates in
  this run range from 2026-08-24 to 2026-12-13; each row records its own date.
- **Declared graphs, not installed environments.** deps.dev resolves the newest
  allowed versions, without optional extras, for one platform and Python version.
  The SBOM check found Windows-only dependencies that the graphs miss.
- **Unverified repository links.** Almost all PyPI repository links are
  self-declared (`UNVERIFIED_METADATA`). One mapping in this run was clearly
  wrong (a GitHub Sponsors page) and was corrected by a filter.
- **The Maintained review is a heuristic.** I wrote it after seeing the data, and
  its thresholds are my own. Its sensitivity is published, and it says "likely",
  not "certain".
- **Syft is a cross-check and a fallback, and GUAC is not used yet.** All 20
  graphs in this run come from deps.dev. A Syft graph describes one platform and
  Python version, so compare rows by their `resolver`. DESIGN.md explains the
  plan.
- Only **public** OSV advisories are reported. Fix-effort labels are my own
  estimates.

## Next steps

These are aligned with the mentorship plan:

1. **Tooling (weeks 1-4):**
   - Make Syft SBOMs of real installs the primary input and ingest them into
     GUAC.
   - Attach OSV and Scorecard through GUAC's certifiers, replacing the
     hand-written collect and enrich stages.
   - Use deps.dev's BigQuery dataset for historical graphs (versions published
     before 2026-12-14) and `GetRequirements` for declared ranges.

   This follows the retirement of deps.dev's pre-computed graphs.
2. **More ecosystems:** npm and Maven, where dependency graphs are deeper and
   depth limits start to matter.
3. **Larger, fairer sample:** hundreds of packages, ranked or stratified by OpenSSF
   Criticality Score instead of downloads.
4. **Better signals:**
   - validate the finished-versus-abandoned rule on a larger sample and with
     maintainers (for example, time-to-fix of past advisories);
   - verify repository links through attestations;
   - measure lock files instead of the newest resolution.
5. **Reporting:** a per-check "where help is needed" view that the OpenSSF
   community can act on, reviewed with maintainers before publication.

## License

[MIT](LICENSE)
