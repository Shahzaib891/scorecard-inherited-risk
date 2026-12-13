"""Compare Syft CycloneDX SBOMs of real installs with deps.dev's resolved graphs.

deps.dev resolves a package's declared requirements in the abstract; an SBOM
records what one installer actually put into one environment on one platform.
Comparing the two shows where the declared graph used by this PoC differs from
reality (platform markers, Python-version markers, extras, installer tooling,
newer releases).
"""

from __future__ import annotations

import csv
import json
import logging
import re
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any

from packaging.version import InvalidVersion, Version

from . import config

log = logging.getLogger(__name__)

SBOM_DIR = config.DATA_DIR / "sboms"
# Present in every virtual environment, not dependencies of the package.
INSTALLER_TOOLING = frozenset({"pip", "setuptools", "wheel"})

STATUS_MATCH = "match"
STATUS_VERSION_DIFFERS = "version differs"
STATUS_ONLY_SBOM = "only in SBOM"
STATUS_ONLY_DEPSDEV = "only in deps.dev"
STATUS_TOOLING = "installer tooling"


def normalize(name: str) -> str:
    """PEP 503 name normalization, so 'Jinja2' and 'jinja2' compare equal."""
    return re.sub(r"[-_.]+", "-", name).lower()


def parse_cyclonedx(document: dict[str, Any]) -> dict[str, str]:
    """Map normalized PyPI package name to version from a CycloneDX JSON SBOM."""
    packages: dict[str, str] = {}
    for component in document.get("components") or []:
        purl = component.get("purl") or ""
        if not purl.startswith("pkg:pypi/"):
            continue
        packages[normalize(component["name"])] = component.get("version", "")
    return packages


def same_version(a: str, b: str) -> bool:
    """PEP 440 equality: deps.dev writes '26.4.0' where pip installs '26.4'."""
    try:
        return Version(a) == Version(b)
    except InvalidVersion:
        return a == b


@dataclass(frozen=True)
class ComparisonRow:
    package: str
    dependency: str
    status: str
    sbom_version: str
    depsdev_version: str


def compare(
    package: str, sbom: dict[str, str], depsdev: dict[str, str]
) -> list[ComparisonRow]:
    """Classify every dependency name found in either source.

    ``sbom`` and ``depsdev`` map normalized names to versions; the root package
    itself is excluded from both.
    """
    root = normalize(package)
    rows = []
    for name in sorted((set(sbom) | set(depsdev)) - {root}):
        installed, resolved = sbom.get(name, ""), depsdev.get(name, "")
        if name in INSTALLER_TOOLING and not resolved:
            status = STATUS_TOOLING
        elif installed and resolved:
            status = STATUS_MATCH if same_version(installed, resolved) else STATUS_VERSION_DIFFERS
        elif installed:
            status = STATUS_ONLY_SBOM
        else:
            status = STATUS_ONLY_DEPSDEV
        rows.append(ComparisonRow(package, name, status, installed, resolved))
    return rows


def summarize(package: str, root_version: str, rows: list[ComparisonRow]) -> dict[str, Any]:
    """Per-package agreement figures; installer tooling is left out of the denominator."""
    counted = [r for r in rows if r.status != STATUS_TOOLING]
    names_both = sum(r.status in (STATUS_MATCH, STATUS_VERSION_DIFFERS) for r in counted)
    exact = sum(r.status == STATUS_MATCH for r in counted)
    return {
        "package": package,
        "sbom_root_version": root_version,
        "dependencies_compared": len(counted),
        "same_name": names_both,
        "same_name_and_version": exact,
        "name_agreement": round(names_both / len(counted), 3) if counted else None,
        "exact_agreement": round(exact / len(counted), 3) if counted else None,
        "version_differs": [r.dependency for r in counted if r.status == STATUS_VERSION_DIFFERS],
        "only_in_sbom": [r.dependency for r in counted if r.status == STATUS_ONLY_SBOM],
        "only_in_depsdev": [r.dependency for r in counted if r.status == STATUS_ONLY_DEPSDEV],
        "installer_tooling": [r.dependency for r in rows if r.status == STATUS_TOOLING],
    }


def compare_all(
    sbom_dir: Path = SBOM_DIR, results_dir: Path = config.RESULTS_DIR
) -> list[dict[str, Any]]:
    """Compare every data/sboms/*.cdx.json with results/dependencies.csv and write results."""
    with (results_dir / "dependencies.csv").open(encoding="utf-8") as handle:
        graph_rows = list(csv.DictReader(handle))

    summaries, all_rows = [], []
    for path in sorted(sbom_dir.glob("*.cdx.json")):
        document = json.loads(path.read_text(encoding="utf-8-sig"))
        package = path.name.removesuffix(".cdx.json")
        sbom = parse_cyclonedx(document)
        depsdev = {normalize(r["dependency"]): r["version"]
                   for r in graph_rows if r["package"] == package}
        if not depsdev:
            log.warning("%s is not in results/dependencies.csv; skipped", package)
            continue
        rows = compare(package, sbom, depsdev)
        all_rows.extend(rows)
        summaries.append(summarize(package, sbom.get(normalize(package), ""), rows))

    with (results_dir / "sbom_comparison.csv").open("w", newline="", encoding="utf-8") as out:
        writer = csv.DictWriter(out, fieldnames=list(ComparisonRow.__dataclass_fields__))
        writer.writeheader()
        writer.writerows(asdict(r) for r in all_rows)
    (results_dir / "sbom_comparison.json").write_text(
        json.dumps(summaries, indent=2), encoding="utf-8"
    )
    return summaries
