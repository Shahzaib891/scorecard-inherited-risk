# scorecard-inherited-risk

> Independent proof of concept prepared for my LFX mentorship application. Not an official OpenSSF project.

**Question.** Do PyPI packages with good OpenSSF Scorecard results still inherit
risk from weak or vulnerable dependencies? **Short answer from a 20-package
sample:** sometimes, and almost always through a dependency the package never
declares. 3 of the 7 well-scored packages (Scorecard ≥ 7) depend on a package
that is flagged, 2 of them only transitively. All three flags come from small,
widely shared libraries scoring 0 on Scorecard's `Maintained` check. Longer-term
public signals classify those libraries as likely finished rather than
abandoned; counted that way, 0 of 7 well-scored packages inherit risk. So in
this sample, the inherited risk is mostly the 90-day activity metric applied to
mature libraries. No
resolved dependency had a known public vulnerability, but a quarter of the
declared version ranges still allow a release that does. About one dependency in
five could not be scored at all, and that share is reported, not hidden.

## Key findings

Data collected on 2026-12-13. Sample: 20 packages across ml, security, web,
data and devtools, pinned to exact versions (`data/sample.json`). All numbers
come from `results/summary.json`.

**Q2: hidden dependency risk (main question)**

- 7 of the 20 sampled packages are well-scored (overall Scorecard ≥ 7.0).
- **3 of those 7 inherit risk**: huggingface-hub, pytest and pytest-asyncio.
  Only pytest reaches the flagged dependency directly (pygments); the other two
  reach it through chains such as `huggingface-hub > httpx2 > httpcore2 > h11`.
- Across all risky package-to-dependency links, **8 of 11 (73%) are transitive**.
- Every one of these flags is `Maintained = 0` (no commits or issue activity in
  90 days). If that check is switched off, **0 of 7** well-scored packages inherit
  risk. The next section tests whether those flags are justified. Changing the score thresholds (good ∈ {6, 7, 8}, low ∈ {3, 4, 5}) moves the
  share between 0% and 43%. Most of the grid stays at 33-43%; it only drops to 0%
  at good ≥ 8, where just one package qualifies.
- **No resolved dependency has a known OSV advisory**, because deps.dev resolves
  to the newest allowed releases. However, **31 of 122 dependency links (25%)
  declare a range whose lowest allowed release has public advisories**. Examples:
  `langchain-core > langsmith > requests` allows urllib3 1.26.0 (12 advisories),
  and alembic places no lower bound on Mako. This is reported separately and not
  counted as inherited risk.

**Is Maintained = 0 a risk?**

Scorecard's `Maintained` check looks only at the last 90 days, so a library that
is complete and an abandoned one both score 0. For each of the 7 dependencies
flagged this way, the pipeline collects public signals with a longer horizon:

- release history (deps.dev);
- last commit and archived status (GitHub);
- the share of issues still open (GitHub);
- advisories against the newest release (OSV);
- the download trend (pypistats.org).

It then applies a fixed, conservative rule (see [DESIGN.md](DESIGN.md#is-maintained--0-a-risk-finished-versus-abandoned)).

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
- If a `Maintained` flag is not counted for "likely finished" dependencies,
  well-scored packages inheriting risk go from **3 of 7 to 0 of 7**. Across all
  20 packages the count goes from 7 to 2: typer (via mdurl and shellingham, which
  also have low scores) and langchain-core (via sniffio).

This is a statement about the metric, not about the maintainers: these are
mature libraries that rarely need changes.

**Q3: shared weak points**

- h11 (reached by huggingface-hub, tokenizers and langchain-core) and pygments
  (pytest, pytest-asyncio, typer) are the most shared flagged dependencies. Each
  is reached by 3 of the 20 sampled packages. The remaining five flagged
  dependencies (httpcore, mdurl, shellingham, sniffio, trove-classifiers) each
  affect one package.
- For version ranges, anyio (4 packages), httpx2, pygments and pyyaml (3 each)
  are the most shared.

**Q1: common gaps among dependencies** (unique dependency repositories)

| Check | Failing | Fix effort (estimate) |
|---|---|---|
| CII-Best-Practices | 47 of 52 (90%) | medium |
| Branch-Protection | 25 of 32 (78%), 20 inconclusive | low |
| SAST | 39 of 51 (76%) | medium |
| Pinned-Dependencies | 30 of 51 (59%) | medium |
| Token-Permissions | 25 of 51 (49%) | low |
| Security-Policy | 22 of 52 (42%) | low |

**Missing data**

- 12 of 65 unique dependencies (18.5%) are **unscored**: 11 have a repository
  that Scorecard has not scored, and 1 (protobuf) has no repository mapping.
- 6 repositories looked unscored only because they had been renamed or
  transferred (for example fastapi/fastapi was scored as tiangolo/fastapi). The
  pipeline found their scores under the former name and confirmed each rename
  through a GitHub redirect.
- The Scorecard API and deps.dev each covered 58 of 76 repositories. The
  Scorecard API was used as primary (fresher data), and deps.dev filled 2 gaps.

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

- `python -m inherited_risk run --offline` reproduces the published results from
  the committed cache in `data/cache/`, without network access.
- `python -m inherited_risk select-sample` rebuilds `data/sample.json` from the
  sampling rule. Delete `data/cache/` first to start from fresh data; the new run
  then records its own collection date.
- `pytest` runs the tests.
- Optional: set `GITHUB_TOKEN` to raise GitHub's API rate limit for a fresh
  online run. It is sent only to api.github.com and never written to the cache.

Outputs in `results/`:

| File | One row per |
|---|---|
| `packages.csv` | sampled package: score, tier, counts of risky/unscored dependencies |
| `dependencies.csv` | package → dependency link: depth, path, repo, score, failing checks, version range |
| `findings.csv` | explained reason a dependency is flagged, in plain English |
| `summary.json` | answers to Q1-Q3, missing-data shares, sensitivity tables, run metadata |

The dashboard shows the headline numbers, a per-package drill-down that explains
*why* a package is flagged (which dependency, through which path, which check or
advisory, with Scorecard's own reason text), the most-failed checks, and the
shared dependencies that may need support.

## Method

1. **Sample.** The top 300 PyPI projects by downloads, assigned to domains by
   their own Trove classifiers. Packages without dependencies are excluded, and
   the first 4 per domain are pinned to the deps.dev default version.
2. **Collect.** deps.dev gives the resolved dependency graph (depth and shortest
   path for every node) and the source repository of every package version.
3. **Enrich.** Scorecard results from both the Scorecard API and deps.dev, with
   coverage measured and the source recorded per row. Renamed repositories are
   recovered through verified former names. OSV `querybatch` provides public
   advisories for resolved versions and for the lowest version each range allows.
4. **Analyze.** Tiers (good ≥ 7, low < 4), critical checks (`Dangerous-Workflow`
   and `Maintained` at 0), and unscored kept as its own category. Every flag
   becomes a finding with an explanation.
5. **Report.** CSV, JSON and the dashboard.

Every choice, with its trade-offs and the questions I would like to discuss with
mentors, is in **[DESIGN.md](DESIGN.md)**.

## Limitations

- **Small sample.** 20 packages, 4 per domain. The numbers illustrate the method;
  they are not estimates for PyPI.
- **PyPI only.** Other ecosystems have different resolvers, metadata and
  Scorecard coverage.
- **Point-in-time data.** Scores and advisories change weekly. Scorecard dates in
  this run range from 2026-08-24 to 2026-12-13; each row records its own date.
- **Declared graphs, not installed environments.** deps.dev resolves the newest
  allowed versions without optional extras. Real environments and lock files can
  differ in both directions.
- **Unverified repository links.** Almost all PyPI repository links are
  self-declared (`UNVERIFIED_METADATA`). One mapping in this run was clearly
  wrong (a GitHub Sponsors page) and was corrected by a filter.
- **`Maintained` conflates finished and abandoned projects**, and the Q2
  headline depends on it. The finished-versus-abandoned rule is my own
  heuristic with hand-picked thresholds; it says "likely", not "certain".
- **No GUAC or Syft yet.** They are the planned next step. DESIGN.md explains why
  they were left out of a short PoC.
- Only **public** OSV advisories are reported. Fix-effort labels are my own
  estimates.

## Next steps

These are aligned with the mentorship plan:

1. **Tooling (weeks 1-4):** set up Syft and GUAC. Generate SBOMs for real
   environments with Syft and ingest them, OSV and Scorecard into GUAC, replacing
   the hand-written collect/enrich stages.
2. **More ecosystems:** npm and Maven, where dependency graphs are deeper and
   depth limits start to matter.
3. **Larger, fairer sample:** hundreds of packages, ranked or stratified by OpenSSF
   Criticality Score instead of downloads.
4. **Better signals:** validate the finished-versus-abandoned rule on a larger
   sample and with maintainers (for example, time-to-fix of past advisories); verified repository links through attestations; lock
   files instead of newest resolution.
5. **Reporting:** a per-check "where help is needed" view that the OpenSSF
   community can act on, reviewed with maintainers before publication.

## License

[MIT](LICENSE)
