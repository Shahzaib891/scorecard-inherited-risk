"""The dashboard's what-if recomputation must agree with the published summary."""

import csv
import json
from pathlib import Path

import pytest

from inherited_risk.whatif import Rules, critical_zeroes, recompute

RESULTS = Path(__file__).resolve().parents[1] / "results"

pytestmark = pytest.mark.skipif(
    not (RESULTS / "summary.json").exists(), reason="no pipeline results"
)


def _rows(name):
    with (RESULTS / name).open(encoding="utf-8") as handle:
        return list(csv.DictReader(handle))


@pytest.fixture(scope="module")
def data():
    summary = json.loads((RESULTS / "summary.json").read_text(encoding="utf-8"))
    return (summary, _rows("packages.csv"), _rows("dependencies.csv"),
            critical_zeroes(_rows("findings.csv")))


def test_default_rules_reproduce_the_headline(data):
    summary, packages, deps, zeroes = data
    result = recompute(packages, deps, zeroes, Rules())
    well = summary["q2_hidden_dependency_risk"]["well_scored"]
    assert len(result.well_scored) == well["packages"]
    assert len(result.inheriting) == well["inherit_any_risk"]


def test_threshold_grid_matches_the_sensitivity_table(data):
    summary, packages, deps, zeroes = data
    for cell in summary["sensitivity"]:
        rules = Rules(good_at_least=cell["good_at_least"], low_below=cell["low_below"])
        result = recompute(packages, deps, zeroes, rules)
        assert len(result.well_scored) == cell["well_scored_packages"], cell
        assert len(result.inheriting) == cell["inherit_any_risk"], cell


def test_critical_check_variants_match(data):
    summary, packages, deps, zeroes = data
    for variant in summary["critical_check_sensitivity"]:
        rules = Rules(critical_checks=tuple(variant["critical_checks"]))
        assert len(recompute(packages, deps, zeroes, rules).inheriting) == \
            variant["inherit_any_risk"], variant["variant"]


def test_skipping_finished_maintained_flags_matches_the_review(data):
    summary, packages, deps, zeroes = data
    adjusted = summary["maintained_zero_review"]["q2_adjusted"]
    result = recompute(packages, deps, zeroes, Rules(skip_finished_maintained=True))
    assert len(result.inheriting) == adjusted["well_scored"]["inherit_risk_if_finished_not_counted"]
