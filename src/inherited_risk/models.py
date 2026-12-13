"""Typed records passed between the collect, enrich, analyze and report stages."""

from __future__ import annotations

from dataclasses import dataclass, field

# OSV/GHSA severity labels from least to most severe.
SEVERITY_ORDER = ("UNKNOWN", "LOW", "MODERATE", "HIGH", "CRITICAL")


@dataclass(frozen=True)
class SampledPackage:
    """A package chosen by the sampling rule, pinned to one version."""

    name: str
    version: str
    domain: str
    download_rank: int


@dataclass(frozen=True)
class ResolvedDependency:
    """One node of a package's resolved dependency graph.

    ``depth`` is the length of the shortest path from the root package (1 for a
    direct dependency) and ``path`` is that shortest path, root excluded,
    ending in this dependency.
    """

    name: str
    version: str
    depth: int
    path: tuple[str, ...]
    # PEP 440 specifiers from every edge pointing at this node, comma-joined.
    requirement: str = ""

    @property
    def is_direct(self) -> bool:
        return self.depth == 1


@dataclass(frozen=True)
class RepoMapping:
    """Source repository that deps.dev associates with a package version.

    ``repo_id`` is None when deps.dev knows no repository for the package.
    ``provenance`` records how deps.dev learned the link (for PyPI this is
    usually UNVERIFIED_METADATA, i.e. self-declared by the package).
    """

    repo_id: str | None
    provenance: str | None = None


@dataclass(frozen=True)
class ScorecardResult:
    """Scorecard scores for one repository from one data source."""

    repo_id: str
    overall: float
    date: str
    source: str
    checks: dict[str, int] = field(default_factory=dict)
    reasons: dict[str, str] = field(default_factory=dict)
    # Set when the score was found under a verified former name of the repository.
    scored_as: str | None = None


@dataclass(frozen=True)
class Vulnerability:
    """A public OSV advisory affecting a specific package version."""

    id: str
    aliases: tuple[str, ...]
    summary: str
    severity: str
    published: str


@dataclass(frozen=True)
class ActivitySignals:
    """Public maintenance signals for a dependency whose repository scores 0 on Maintained.

    Every field is optional because each comes from a different public API;
    a missing value is kept as None rather than guessed. Ages are measured
    from ``as_of``, the date the signals were collected, so a cached rerun
    gives the same answer.
    """

    dependency: str
    repo_id: str
    as_of: str
    latest_version: str | None = None
    first_release: str | None = None
    last_release: str | None = None
    release_count: int | None = None
    last_commit: str | None = None
    archived: bool | None = None
    open_issues: int | None = None
    closed_issues: int | None = None
    inactive_classifier: bool | None = None
    latest_release_advisories: int | None = None
    downloads_recent_90d: int | None = None
    downloads_prior_90d: int | None = None


@dataclass
class PackageGraph:
    """The resolved dependency graph of one sampled package.

    ``resolver`` records where the graph came from: "deps.dev" (its
    pre-computed graph) or "syft" (a real install read back with Syft).
    """

    package: SampledPackage
    dependencies: list[ResolvedDependency]
    error: str | None = None
    resolver: str = "deps.dev"


@dataclass
class Dataset:
    """Everything collected and enriched for one pipeline run."""

    graphs: list[PackageGraph]
    repos: dict[tuple[str, str], RepoMapping]
    scorecards: dict[str, ScorecardResult | None]
    vulnerabilities: dict[tuple[str, str], list[Vulnerability]]
    scorecard_coverage: dict[str, object]
    # (sampled package, dependency) -> lowest version the declared ranges allow.
    floors: dict[tuple[str, str], str] = field(default_factory=dict)
    # Dependency name -> maintenance signals, collected for Maintained = 0 only.
    activity: dict[str, ActivitySignals] = field(default_factory=dict)
