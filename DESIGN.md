# Design decisions

This document records the choices made in this proof of concept, why they were
made, what they cost, and what I would like to explore with mentors. It follows
the open design questions of the BEAR project ("Measuring Inherited Supply Chain
Risk Across Open Source Ecosystems").

All numbers below come from the run recorded in `results/summary.json`
(data collected 2026-12-13, top-PyPI snapshot of 2026-12-01). They describe a
sample of 20 packages and should be read as an illustration of the method, not
as a measurement of PyPI as a whole.

## Pipeline at a glance

```
data/sample.json ──► collect ──► enrich ──► analyze ──► report ──► results/*.csv, summary.json
 (pinned sample)     deps.dev     Scorecard   tiers,      CSV/JSON        │
                     graph +      (2 sources) findings,                   ▼
                     repo map     OSV         Q1-Q3                  dashboard.py
```

| Stage | Module | Input | Output |
|---|---|---|---|
| sample | `sample.py` | top-PyPI list, PyPI classifiers, deps.dev | 20 pinned `name==version` |
| collect | `collect.py` | deps.dev `:dependencies` and version endpoints | resolved graph with depth and path; repo per version |
| enrich | `enrich.py`, `activity.py` | Scorecard API, deps.dev projects, OSV, GitHub, PyPI, pypistats | scores per repo, advisories per version, version floors, maintenance signals |
| analyze | `analyze.py` | everything above | tiers, explained findings, answers to Q1-Q3 |
| report | `report.py` | analysis | `packages.csv`, `dependencies.csv`, `findings.csv`, `summary.json` |
| fallback resolver | `resolve.py`, `graph.py` | pip install into a temporary venv, Syft | graph for a version deps.dev has no graph for, saved in `data/resolved/` |
| SBOM check | `sbom.py` | Syft CycloneDX SBOMs in `data/sboms/`, `dependencies.csv` | `sbom_comparison.csv`, `.json` |
| what-if | `whatif.py` | the published CSVs | Q2 recomputed for the dashboard's threshold controls (tested against `summary.json`) |

Every HTTP response, including 404s, is cached in `data/cache/` with its URL and
fetch time. `python -m inherited_risk run --offline` reproduces the results
without network access and fails loudly if anything is missing from the cache.

---

## 1. Sampling: is it fair and diverse?

**Choice.** A mechanical rule instead of a hand-picked list:

1. Start from the top 300 PyPI projects by 30-day downloads
   ([hugovk/top-pypi-packages](https://hugovk.dev/top-pypi-packages/), snapshot 2026-12-01).
2. Pin each project to the version deps.dev marks as default (latest stable).
3. Assign a domain from that release's PyPI Trove classifiers, checked in a fixed
   priority order (first match wins):

   | Domain | Classifier prefixes |
   |---|---|
   | ml | `Topic :: Scientific/Engineering :: Artificial Intelligence` |
   | security | `Topic :: Security` |
   | web | `Framework :: Django/Flask/FastAPI`, `Topic :: Internet :: WWW/HTTP :: WSGI / HTTP Servers / Dynamic Content` |
   | data | `Topic :: Scientific/Engineering`, `Topic :: Database` |
   | devtools | `Topic :: Software Development :: Build Tools / Testing / Libraries :: Application Frameworks` |

4. Exclude `types-*` stub packages and projects whose resolved graph is empty or
   missing.
5. Walk the list in download order and keep the first 4 eligible projects per
   domain.

Result: 20 packages between download rank 9 (cryptography) and 218 (authlib).
Eleven higher-ranked candidates were excluded and are listed in
`data/sample.json` with the reason: ten have no runtime dependencies (for
example numpy, markupsafe, tqdm, pluggy, pip) and one (soupsieve) has no
resolved graph on deps.dev.

**Reasoning.** Download rank is public and recomputable. Classifiers are chosen by
the maintainers themselves, so I am not the one deciding which domain a package
belongs to. Packages without dependencies are excluded because the question is
about *inherited* risk: including them would add guaranteed "no inherited risk"
results and make the answer look better than it is. The exclusions are reported,
not hidden.

**Change made during the work.** My first rule had a `cli` domain using
`Topic :: Terminals`, `Topic :: System :: Shells` and
`Environment :: Console :: Curses`. Those classifiers are rare among popular
packages: the rule only found two CLI packages in the top 400 and had to go down
to rank #941 (progressbar2) to fill the domain. A domain filled from that far down
is not comparable with the others, so I replaced it with `devtools` (Build Tools,
Testing, Application Frameworks), which fills from the top 130: pytest (#24),
hatchling (#88), typer (#115) and pytest-asyncio (#127). The broader
`Environment :: Console` classifier was rejected because it also matches
libraries such as typing-extensions.

**Trade-offs.**

- Download counts reward packages that are installed as dependencies of other
  packages, so the "top" list is partly a list of infrastructure, not of things
  people choose directly.
- Classifiers are optional and inconsistent. Some well-known packages (for
  example rich) never match a domain, and the priority order decides ties
  (huggingface-hub carries both AI and data classifiers and lands in `ml`).
- Four packages per domain is enough to exercise the method, not to compare
  domains with each other.

**To explore with mentors.**

- **OpenSSF Criticality Score** as the ranking signal instead of downloads. It
  measures how much the ecosystem depends on a project rather than how often it is
  downloaded, which is closer to the question "where would a weakness hurt most".
  A stratified sample (top, middle and long tail of criticality) would also show
  whether inherited risk differs between famous and ordinary packages.
- Whether the domain split is useful at all for the final study, or whether
  sampling by dependency-graph size would be more informative.

---

## 2. Thresholds: what counts as good or low?

**Choice.** All cut-offs live in `src/inherited_risk/config.py`.

| Rule | Value | Meaning |
|---|---|---|
| good package | overall Scorecard ≥ 7.0 | the population we ask Q2 about |
| low dependency | overall Scorecard < 4.0 | flagged as `low_score` |
| failing check | score 0-4 | counted in Q1 |
| inconclusive check | score -1 | reported separately, never counted as a failure |
| critical checks | `Dangerous-Workflow` = 0 or `Maintained` = 0 | flagged as `critical_check` even if the overall score is fine |
| vulnerability | any public OSV advisory for the resolved version | flagged as `vulnerability` |

A dependency is **risky** if it has at least one of `vulnerability`, `low_score`
or `critical_check`.

**Reasoning.** The overall Scorecard score is a weighted average, and an average
can hide a single severe problem: a repository can score 7 while having a
dangerous workflow. So individual checks are used for the severe cases, and the
overall score is used for broad weakness. `Dangerous-Workflow` was chosen because
it describes a concrete attack path into a project. `Maintained` was chosen
because an unmaintained dependency cannot ship a fix when one is needed.

**What the data showed.** The headline depends heavily on one of these choices,
and the report says so:

| Variant | Well-scored packages inheriting risk |
|---|---|
| both critical checks (default) | 3 of 7 |
| without `Dangerous-Workflow` | 3 of 7 |
| without `Maintained` | 0 of 7 |
| no critical checks | 0 of 7 |

All three flagged well-scored packages are flagged only because of
`Maintained = 0` on small libraries such as h11 and pygments. Scorecard gives 0
when there were no commits and no issue activity in the last 90 days, and that
describes "finished" software as well as abandoned software. This is the main
caveat on the Q2 result, so the next subsection tests it.

### Is Maintained = 0 a risk? Finished versus abandoned

For every dependency whose repository scores 0 on `Maintained`, the pipeline
collects longer-term public signals (`activity.py`) and classifies the dependency
with a fixed rule (`analyze.assess_maintenance`, thresholds in
`config.MaintenanceRule`).

| Signal | Source |
|---|---|
| first release, newest release, number of stable releases | deps.dev package versions |
| last commit on the default branch, archived flag | GitHub REST API |
| open and closed issues (pull requests excluded) | GitHub search API |
| `Development Status :: 7 - Inactive` classifier | PyPI metadata of the newest release |
| public advisories against the newest release | OSV |
| downloads in the last 90 days against the 90 before (without mirrors) | pypistats.org |

**The rule.**

1. **Likely abandoned** if any warning sign is present: the repository is
   archived; the package declares itself inactive; the newest release has public
   advisories (a known problem with no fixed release); or there has been no commit
   for more than 2 years while more than half of all issues are open.
2. **Likely stable/finished** if there is no warning sign and *all* of these
   hold: at least 3 years and 10 stable releases of history; a release or commit
   in the last 2 years; no more than half of all issues open; downloads not down by
   more than 25%.
3. **Unclear** otherwise, including whenever a signal could not be collected.
   Missing data can never make a dependency look finished.

The rule is conservative on purpose: "finished" needs evidence, while a single
warning sign is enough for "abandoned". The thresholds (2 years, 3 years, 10
releases, 50%, 25%) are my own judgement, not established values, and like the
score thresholds they live in one place so they can be challenged.

**Result (signals collected 2026-12-13).**

| Dependency | First release | Stable releases | Newest release | Last commit | Open issues | Downloads (90 d vs prior) | Assessment |
|---|---|---|---|---|---|---|---|
| h11 | 2016 | 13 | 2025-04-24 | 2025-04-24 | 33% | +9% | likely stable/finished |
| httpcore | 2019 | 64 | 2025-04-24 | 2025-10-13 | 7% | +5% | likely stable/finished |
| pygments | 2006 | 67 | 2026-08-17 | 2026-09-27 | 23% | -3% | likely stable/finished |
| shellingham | 2018 | 21 | 2023-10-24 | 2026-03-13 | 23% | -13% | likely stable/finished |
| trove-classifiers | 2020 | 128 | 2026-09-21 | 2026-09-21 | 36% | -13% | likely stable/finished |
| mdurl | 2021 | 4 | 2022-08-14 | 2025-09-24 | 50% | +5% | unclear (too few releases) |
| sniffio | 2018 | 6 | 2024-02-25 | 2026-03-06 | 50% | +5% | unclear (too few releases) |

None of the seven shows a warning sign: no archived repository, no inactive
classifier, no advisory against a newest release. mdurl and sniffio are tiny
libraries with very few releases, so the rule does not have enough history to
call them finished; they stay "unclear" rather than being guessed either way.

**Effect on Q2.** If a `Maintained` flag is not counted when the dependency is
"likely stable/finished" (every other flag is kept):

| | All flags | "Likely finished" not counted |
|---|---|---|
| well-scored packages inheriting risk | 3 of 7 | 0 of 7 |
| all sampled packages inheriting risk | 7 of 20 | 2 of 20 |

The two remaining packages are typer (shellingham and mdurl also have a low
overall score, and mdurl is "unclear") and langchain-core (sniffio is
"unclear"). In this sample, then, the risk that well-scored packages inherit is
almost entirely the "no activity in 90 days" signal applied to mature, widely used
libraries. I read this as a finding about the metric rather than about the
packages: a 90-day activity window is a weak proxy for "will a fix ship when
needed", especially for small libraries that rarely need one.

**Was the rule tuned to the answer?** I wrote this rule after seeing which
dependencies had `Maintained = 0`, so a fair question is whether the thresholds
were picked to make the flags disappear. Two checks address that.

First, the thresholds were not fitted to any outcome. They are round numbers,
and the rule's own structure (any warning sign means abandoned; missing data
means unclear) works against "finished".

Second, `summary.json → maintained_zero_review.rule_sensitivity` recomputes the
result for 9 variants of the two thresholds that matter most:

| Minimum stable releases | Release or commit within | Likely finished (of 7) | Well-scored packages still inheriting |
|---|---|---|---|
| 5 | 1 / 2 / 3 years | 4 / 6 / 6 | 1 / 0 / 0 of 7 |
| 10 (default) | 1 / 2 / 3 years | 3 / 5 / 5 | 1 / 0 / 0 of 7 |
| 20 | 1 / 2 / 3 years | 3 / 4 / 4 | 1 / 1 / 1 of 7 |

In every variant the answer is 0 or 1 of 7, never the 3 of 7 obtained when
every `Maintained` flag counts. The single remaining package is
huggingface-hub through h11, which needs either a 2-year activity window or
fewer than 20 releases to count as finished. Its last release and last commit
were on 2025-04-24, 598 days before the data was collected. The conclusion
"mostly a metric effect" therefore holds across reasonable thresholds. The
exact count does not, and should not be quoted as more precise than "0 or 1".

**Limits of the rule.** Issue counts include issues that are simply feature
requests; download trends of transitive dependencies follow their parents rather
than reflecting their own health; and a library can look finished right up to
the day a vulnerability is reported. The rule says "likely", and the dashboard
shows each signal next to the label so a reader can disagree with it.

The score thresholds matter less. Over a grid of good ∈ {6, 7, 8} and
low ∈ {3, 4, 5} (`summary.json → sensitivity`), the share of well-scored packages
inheriting risk ranges from 33% to 43%, except at good ≥ 8, where only one
package (cryptography, 8.5) qualifies and it inherits nothing.

**Trade-offs.** Fixed thresholds are easy to explain, and anyone can change them
in one file, but any single value is arbitrary. Treating every check equally in
Q1 ignores that Scorecard itself rates some checks as more important than others.

**To explore with mentors.**

- Whether the finished-versus-abandoned rule above should become the default
  definition of "unmaintained", and which signals OpenSSF would trust most (for
  example time-to-fix of past advisories, which would need GitHub Security
  Advisory history).
- Whether to use Scorecard's own risk levels per check instead of my two
  critical checks.
- Whether a dependency's score should be weighted by how many paths lead to it.

---

## 3. Missing data: unscored dependencies

**Choice.** A dependency without a score is never dropped. It is classified as
`unscored`, with one of two reasons:

- `no_repo_mapping`: deps.dev knows no source repository for the package;
- `repo_not_scored`: there is a repository, but neither Scorecard source has a
  result for it.

"Unscored" is reported next to "risky" but never merged with it: unknown is not
the same as risky, and not the same as safe.

**Numbers from this run.**

| | Count |
|---|---|
| unique dependency versions | 65 |
| unscored | 12 (18.5%) |
| ...because no repository mapping | 1 (protobuf) |
| ...because the repository has no Scorecard result | 11 |
| package-to-dependency links pointing at an unscored dependency | 21 of 122 (17.2%) |
| well-scored packages with at least one unscored dependency | 4 of 7 |

Among the sampled packages themselves, only onnxruntime is unscored: deps.dev
has no source repository for it.

**Choosing between the two Scorecard sources.** The Scorecard API
(api.securityscorecards.dev) and deps.dev's project endpoint both publish
Scorecard results. In the first API test, the Scorecard API was fresher
(2026-11-30 against 2026-08-24 for psf/requests) but missed
certifi/python-certifi, which deps.dev had. Rather than guess, the pipeline queries
both for every repository and measures coverage:

| Source | Repositories with a result (of 76) |
|---|---|
| Scorecard API | 58 |
| deps.dev | 58 |
| either | 60 |

Coverage was equal, so the tie-break rule chose the Scorecard API as primary
because it is refreshed more often. deps.dev filled 2 gaps (certifi and rich,
both dated 2026-08-24). The source and date of each score are recorded in every
row.

**Renamed repositories.** Several "unscored" repositories turned out to be scored
under their old names. Scorecard results are keyed by repository name, and the
packages point to the new one:

| Package metadata says | Scorecard result is under |
|---|---|
| github.com/fastapi/fastapi | github.com/tiangolo/fastapi |
| github.com/fastapi/typer | github.com/tiangolo/typer |
| github.com/kludex/starlette | github.com/encode/starlette |
| github.com/authlib/authlib | github.com/lepture/authlib |
| github.com/cpburnz/python-pathspec | github.com/cpburnz/python-path-specification |
| github.com/python-poetry/tomlkit | github.com/sdispater/tomlkit |

For every repository still unscored, the pipeline looks at which repository up
to six older releases of the same package pointed to (spread over its release
history). An older name is used only if the GitHub API confirms that it now
redirects to the current repository, which proves both names describe the same
project. The six recoveries above were all found this way, without a manual list,
and each is marked in the `scored_as` column. Without this step, three of the 20
sampled packages (fastapi, typer, authlib) would have been unscored.

**Uncertain repository mappings (`UNVERIFIED_METADATA`).** deps.dev labels how it
learned each package-to-repository link. Of the 65 dependency versions in this
run, 64 are linked with `UNVERIFIED_METADATA` (the remaining one has no link at
all): the package claims the repository in its own metadata and nothing checks
the claim. In practice this means:

- a package could point at a repository it was not built from, and inherit that
  repository's good score;
- mappings can simply be wrong. hatchling's metadata points to
  `github.com/sponsors/ofek`, a GitHub Sponsors page. The pipeline rejects GitHub
  site paths (`sponsors`, `orgs`, ...) and falls back to the package's
  `SOURCE_REPO` link (`github.com/pypa/hatch`).

Every row keeps the provenance label so results can later be filtered to verified
links only.

**Trade-offs.** The rename recovery adds GitHub API calls (unauthenticated, 60
per hour; setting `GITHUB_TOKEN` raises the limit and the token is never cached)
and may use an older Scorecard date. Keeping unscored dependencies
visible makes the headline less tidy, but dropping them would bias the result
toward packages that happen to be on GitHub and in Scorecard's weekly scan.

**To explore with mentors.**

- How to turn `UNVERIFIED_METADATA` into verified links. Sigstore or PyPI Trusted
  Publishing attestations and SLSA provenance could prove which repository built
  a release; deps.dev already exposes `slsaProvenances` and `attestations`
  fields (both empty for requests 2.32.5 when I tested the API).
- Whether to request Scorecard runs for the 11 unscored repositories, or use
  Scorecard's CLI for them, instead of leaving them unknown.

---

## 4. Depth: direct versus transitive

**Choice.** Use the full resolved graph from deps.dev, at any depth, and record
for each dependency its shortest distance from the root and one shortest path
(for example `huggingface-hub > httpx2 > httpcore2 > h11`).

**Reasoning.** Transitive dependencies are installed and run just like direct
ones. Cutting the graph at depth 1 would miss most of the risk: in this run,
8 of the 11 risky package-to-dependency links (72.7%) are transitive, and 2 of
the 3 well-scored packages that inherit risk do so only through transitive
dependencies. Recording the path keeps the explanation readable: the report says
*through which chain* a package reaches the weak dependency.

| Depth | Package-to-dependency links | Risky links |
|---|---|---|
| 1 (direct) | 62 | 3 |
| 2 | 46 | 4 |
| 3 | 13 | 3 |
| 4 | 1 | 1 |

The graphs in this sample are shallow (maximum depth 4, median 4 dependencies per
package), so there was no need to cut them. For larger ecosystems such as npm,
a depth limit or path weighting may be needed for performance and readability.

**What "resolved" means.** deps.dev resolves each package to the newest versions
allowed by its constraints, without optional extras (`requests[socks]` does not
pull in PySocks). Dependencies behind environment markers (for example
Windows-only ones) may be resolved for a single platform; I have not verified
which one deps.dev assumes. This is roughly what a fresh install gets, not what an
existing environment or a lock file contains.

**Version floors.** Because the resolved versions are the newest ones, no
resolved dependency had a known OSV advisory in this run. That does not mean the
declared ranges are safe. For every dependency the pipeline intersects all
requirements pointing at it and asks OSV about the *lowest* release the range
still allows:

- 31 of 122 package-to-dependency links (25.4%) allow a release with public
  advisories, across 18 different dependencies;
- 12 of 20 sampled packages, and 4 of the 7 well-scored ones, have at least one;
- examples: `langchain-core > langsmith > requests > urllib3` allows
  urllib3 1.26.0 (12 advisories); huggingface-hub and tokenizers allow
  filelock 3.10.0 (30 advisories); alembic requires Mako with no lower bound,
  so Mako 0.1.0 (5 advisories) is still allowed.

This is reported as `vulnerable_floor`, an informational category that is *not*
counted as inherited risk, because nobody is forced to install the old version.
It is a cheap fix for maintainers (raise the lower bound) and a real exposure for
environments that never upgrade.

**Checking the declared graph against real installs (Syft SBOMs).** To see how
far deps.dev's resolved graph is from what an installer actually produces, I
installed three sampled packages into clean virtual environments. This was on
Windows with Python 3.13.2, on 2026-12-13. I then generated CycloneDX 1.7 SBOMs
of each environment with Syft 1.57.2 (`scripts/generate_sboms.ps1`, output in
`data/sboms/`). `python -m inherited_risk compare-sboms` matches the PyPI
components by normalized name and compares versions by PEP 440 equality. The
results are in `results/sbom_comparison.csv` and `.json`.

| Package | Dependencies compared | Same name | Same name and version | Only in the install | Version differs |
|---|---|---|---|---|---|
| fastapi 0.168.0 | 10 | 10 | 10 | - | - |
| huggingface-hub 2.7.0 | 15 | 14 | 13 | colorama | filelock (installed 4.5.3, deps.dev 4.5.1) |
| pytest 9.2.0 | 5 | 4 | 4 | colorama | - |

Overall, 27 of 30 dependencies agree exactly and 28 of 30 by name. Nothing in
deps.dev's graphs was missing from the installs. The differences have three
causes:

- **Platform markers.** colorama is declared only for Windows: pytest requires
  `colorama>=0.4; sys_platform == "win32"`, and tqdm (a huggingface-hub
  dependency) requires `colorama; platform_system == "Windows"`. deps.dev's graphs
  leave it out, so its resolution evidently assumes a non-Windows platform. A
  Windows user therefore runs a dependency this analysis never scored.
- **Python-version markers agree here.** pytest also declares `exceptiongroup`
  and `tomli` for `python_version < "3.11"`. They are in neither deps.dev's graph
  nor the Python 3.13 install, so deps.dev appears to resolve for a recent Python.
  On Python 3.10 the install would contain two dependencies the graph does not.
- **Resolution time.** deps.dev's graph for huggingface-hub pins filelock 4.5.1,
  although deps.dev itself already listed 4.5.3 (released 2026-12-13 04:21 UTC)
  as the newest version when the data was collected. Graphs are computed at an
  earlier point and lag fresh releases. pip resolves at install time.

Two smaller points came out of building the comparison:

- deps.dev writes versions such as `26.4.0` where the installed metadata says
  `26.4`. A naive string comparison reported four false "version differs" rows,
  which PEP 440 comparison removes.
- Syft also lists installer tooling (pip) and pip's Windows launcher executables.
  These are reported separately and left out of the agreement figures.

So for these three packages the declared graph is a good approximation of a
fresh install, but not of every platform or Python version. This is why the
mentorship plan uses Syft SBOMs of real environments as the input for GUAC.

**To explore with mentors.** Whether the study should measure the newest
resolution, the lowest allowed resolution, or real lock files and SBOMs. That is
exactly where Syft (SBOMs of real environments) and GUAC (linking SBOMs, OSV and
Scorecard in one graph) come in.

---

## 5. Fair reporting: show where help is needed

**Choice.** The outputs are written to point at practices and shared packages
that need support, not at people.

- **Checks, ranked by how often they fail, with a fix-effort estimate.** Q1
  ranks checks across unique dependency repositories (so a repository used by
  many packages is counted once) and labels each with low, medium or high effort.
  The labels are my own estimates from the Scorecard documentation and are marked
  as such.
- **Shared dependencies framed as places where support has the most reach.**
  Q3 ranks risky dependencies by how many sampled packages pull them in. The
  dashboard calls this section "Shared packages that may need support".
- **Every flag carries Scorecard's own reason**, for example "0 commit(s) and 0
  issue activity found in the last 90 days", so a reader sees the measured fact
  and not just a red label.
- **No maintainer ranking.** There is no list of the "worst" projects or people.
  Scores are described as properties of repositories at a point in time.
- **Only public data**: OSV advisories that are already published, and Scorecard
  results that are already public.

**What it shows in this run (Q1, top of the list).**

| Check | Failing / evaluated repos | Share | Effort |
|---|---|---|---|
| CII-Best-Practices | 47 / 52 | 90% | medium |
| Branch-Protection | 25 / 32 (20 inconclusive) | 78% | low |
| SAST | 39 / 51 | 76% | medium |
| Signed-Releases | 11 / 17 (35 inconclusive) | 65% | medium |
| Pinned-Dependencies | 30 / 51 | 59% | medium |
| Token-Permissions | 25 / 51 | 49% | low |
| Security-Policy | 22 / 52 | 42% | low |

Several common failures are low-effort settings or files (Branch-Protection,
Token-Permissions, Security-Policy), which suggests that templates or tooling help
could move many dependencies at once. Signed-Releases is inconclusive for most
repositories (35 of 52) and Branch-Protection for 20 of 52, so their shares rest
on fewer data points than the others.

**Trade-offs.** Ranking shared dependencies still names projects. I chose to name
them because a support program needs to know where to go, but the wording, the
reasons and the absence of any "worst" list are meant to keep the focus on help.

**To explore with mentors.** How OpenSSF would like such results communicated,
and whether results about individual projects should be shared with maintainers
before they are published.

---

## Related work

Two studies by Zahan, Williams and colleagues at NC State are the closest prior
work. I checked the bibliographic details against arXiv and Crossref; the
summaries below stay within what the papers' abstracts state.

- N. Zahan, P. Kanakiya, B. Hambleton, S. Shohan and L. Williams,
  "OpenSSF Scorecard: On the Path Toward Ecosystem-Wide Automated Security
  Metrics," *IEEE Security & Privacy*, vol. 21, no. 6, pp. 76-88, Nov. 2023.
  doi:[10.1109/MSEC.2023.3279773](https://doi.org/10.1109/MSEC.2023.3279773).
  Preprint: [arXiv:2208.03412](https://arxiv.org/abs/2208.03412).
  It evaluates how applicable the Scorecard tool is, and compares security
  practices and gaps between the npm and PyPI ecosystems.
- N. Zahan, S. Shohan, D. Harris and L. Williams, "Do Software Security Practices
  Yield Fewer Vulnerabilities?," in *Proc. IEEE/ACM 45th Int. Conf. on Software
  Engineering: Software Engineering in Practice (ICSE-SEIP)*, 2023, pp. 292-303.
  doi:[10.1109/ICSE-SEIP58684.2023.00032](https://doi.org/10.1109/ICSE-SEIP58684.2023.00032).
  Preprint: [arXiv:2210.14884](https://arxiv.org/abs/2210.14884).
  It models the number of externally reported vulnerabilities of npm and PyPI
  packages from their Scorecard check scores.
  - Maintained, Code Review, Branch Protection and Security Policy came out as the
    most important practices.
  - The models explained little of the variation (R² of 9-12%).
  - Reported vulnerabilities *rose* with the aggregate score.

**How this PoC differs.** Both studies treat each package on its own: its
Scorecard results are compared with its own ecosystem or its own vulnerabilities.
This PoC asks a different question: what a package *inherits* from the
packages it depends on, including transitive ones it never declares. It does that
by:

- joining Scorecard and OSV onto resolved dependency graphs, and recording depth
  and path for every dependency;
- measuring how often well-scored packages sit on top of weak or unscored ones
  (Q2), and which weak dependencies are shared by many packages (Q3);
- reporting unscored dependencies, renamed repositories and permissive version
  ranges as their own categories, because an inherited view multiplies every
  gap in coverage.

The ICSE-SEIP result also bears on the `Maintained` discussion above. That study
found Maintained among the most influential practices, yet the low R² and the
rising vulnerability counts mean no single check score predicts outcomes well.
That supports reporting `Maintained = 0` with its context (finished or
abandoned) instead of as a verdict on its own.

## deps.dev graph deprecation

**What changes.** deps.dev announced in
[google/deps.dev#427](https://github.com/google/deps.dev/issues/427)
(2026-12-03) that it stops computing dependency graphs:

- From **2026-12-14** there are no new graphs, and no new dependent counts, for
  newly published npm, Cargo, Maven and PyPI versions.
- Graphs computed before then stay on the v3 API until **2027-05-20**. They stay
  in the BigQuery dataset (`DependencyGraphEdges` and related tables)
  indefinitely.
- Everything else this PoC uses from deps.dev continues:
  - direct requirements (`GetRequirements`);
  - package and version metadata;
  - repository links and project data;
  - Scorecard results and advisories.

Their reason matches what section 4 found. A pre-computed graph is one of many
valid graphs. The accurate picture comes from lock files, SBOMs or build records.

**Why the published results are unaffected.**

- The sample is pinned to versions chosen on 2026-12-13, so every graph was
  computed before the cut-off.
- Every response is cached in `data/cache/` with its fetch time.
- `run --offline` reproduces the results from that cache, and CI checks this on
  every push.

After 2027-05-20 an online rerun of the same sample can no longer fetch these
graphs from the API, but the committed cache still reproduces every number.

**The fallback.** `python -m inherited_risk run --resolver auto` is the default
and uses deps.dev first. When deps.dev has no graph for a version, the package is
resolved from a real install:

1. Create an isolated temporary virtual environment.
2. Run `pip install --only-binary=:all: name==version`. Wheels only, so no
   package build code runs.
3. Scan site-packages with Syft.
4. Keep a small record in `data/resolved/`:
   - every installed PyPI package;
   - its `Requires-Dist` lines;
   - Syft's dependency edges;
   - the marker environment of the install;
   - a CycloneDX SBOM beside it.

The record makes the fallback reproducible offline, on any machine. Markers are
evaluated against the environment stored in the record, not the current one.
Depth and path come from the same breadth-first walk as the deps.dev graphs. The
requirement on each edge is taken from `Requires-Dist`, so the version-floor
analysis still works.

Other modes:

- `--resolver syft` resolves every package this way.
- `--resolver deps.dev` never installs anything.

Every row of `packages.csv` and `dependencies.csv` has a `resolver` column, and
`summary.json` counts graphs per resolver. All 20 graphs in this run come from
deps.dev.

**Check against deps.dev.** I resolved pytest 9.2.0 through the fallback on
Windows (Python 3.14, Syft 1.57.2). It found the same four dependencies and
versions as deps.dev, with identical requirement strings: `iniconfig >=2`,
`packaging >=24`, `pluggy <2,>=1.6` and `pygments >=2.15`. It also found
`colorama`, which a Windows install really receives through
`sys_platform == "win32"`. This record is a test fixture
(`tests/fixtures/pytest-9.2.0.resolution.json`).

**Limits of the fallback.**

- A Syft graph describes one platform and one Python version, so it can contain
  dependencies a deps.dev graph would not. Use the `resolver` column to compare
  like with like.
- A package without a compatible wheel fails. The failure is kept as the graph's
  error, not hidden.
- If Syft is not installed, `auto` keeps the deps.dev error and reports it, so a
  run still completes.
- `select-sample` still asks deps.dev for a graph to check that a candidate has
  dependencies. Re-sampling versions published after 2026-12-14 needs
  `GetRequirements` for that check. It is a small change, but not done yet.

## Why GUAC is not used yet, and Syft's role so far

Both are part of the mentorship plan (weeks 1-4 are tool setup). This short PoC
uses them in a limited way on purpose:

- **Syft** generates SBOMs from real artifacts (environments, containers). It
  plays two roles here:
  - a cross-check: three SBOMs compared with deps.dev, with 27 of 30
    dependencies agreeing exactly (section 4);
  - the resolver fallback for versions deps.dev no longer covers (see above).

  Because deps.dev is retiring its graphs, Syft SBOMs of real installs are the
  planned main input for the mentorship.
- **GUAC** ingests SBOMs, OSV and Scorecard into one queryable graph. With 20
  packages, plain Python dictionaries do the same job and are easier to check by
  hand. At ecosystem scale and across npm, Maven and PyPI, GUAC's graph and its
  certifier integrations replace most of `collect.py` and `enrich.py`.

The data model here (package version → repository → Scorecard result, package
version → advisories, with provenance kept on each link) was chosen to map
directly onto GUAC's nodes, so the move should be a change of data source rather
than a rewrite of the analysis.

The planned pipeline for the mentorship is:

1. Syft SBOMs of real installs are the primary input, ingested into GUAC.
2. OSV and Scorecard are attached in GUAC through its certifiers.
3. deps.dev's BigQuery dataset supplies historical graphs, such as how inherited
   risk changed over time, for versions published before 2026-12-14.
4. `GetRequirements` supplies declared ranges for the version-floor analysis.
