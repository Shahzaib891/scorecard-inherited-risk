"""Every dashboard page renders from the committed results without errors."""

import json
from pathlib import Path

import pandas as pd
import pytest

ROOT = Path(__file__).resolve().parents[1]

pytest.importorskip("streamlit")
pytest.importorskip("plotly")
if not (ROOT / "results" / "summary.json").exists():
    pytest.skip("no pipeline results to render", allow_module_level=True)

from streamlit.testing.v1 import AppTest  # noqa: E402


def _page(root: str, key: str) -> None:
    import sys

    sys.path.insert(0, root)
    import dashboard

    dashboard.render(key)


def page_app(key: str) -> AppTest:
    return AppTest.from_function(_page, args=(str(ROOT), key), default_timeout=60).run()


PAGE_KEYS = ["overview", "hidden-risk", "shared", "gaps", "explorer", "reliability", "method"]


@pytest.mark.parametrize("key", PAGE_KEYS)
def test_every_page_renders_without_errors(key):
    app = page_app(key)
    assert not app.exception, app.exception
    assert app.title or app.subheader


def test_full_app_with_navigation_renders():
    app = AppTest.from_file(str(ROOT / "dashboard.py"), default_timeout=60).run()
    assert not app.exception
    assert app.title[0].value.startswith("Do well-scored PyPI packages")


def test_hidden_risk_defaults_show_the_published_headline():
    summary = json.loads((ROOT / "results" / "summary.json").read_text(encoding="utf-8"))
    well = summary["q2_hidden_dependency_risk"]["well_scored"]
    app = page_app("hidden-risk")
    values = [m.value for m in app.metric]
    assert f"{well['inherit_any_risk']} / {well['packages']}" in values


def test_hidden_risk_toggle_applies_the_maintained_review():
    summary = json.loads((ROOT / "results" / "summary.json").read_text(encoding="utf-8"))
    adjusted = summary["maintained_zero_review"]["q2_adjusted"]["well_scored"]
    app = page_app("hidden-risk")
    app.toggle[0].set_value(True).run()
    assert not app.exception
    values = [m.value for m in app.metric]
    assert (f"{adjusted['inherit_risk_if_finished_not_counted']} / {adjusted['packages']}"
            in values)


def test_explorer_explains_every_flag_for_every_package():
    packages = pd.read_csv(ROOT / "results" / "packages.csv")
    findings = pd.read_csv(ROOT / "results" / "findings.csv", keep_default_na=False)
    app = page_app("explorer")
    for name in packages["package"]:
        app.selectbox[0].set_value(name).run()
        assert not app.exception, name
        shown = " ".join(m.value for m in app.markdown) + " ".join(
            e.label for e in app.expander)
        for dependency in findings.query("package == @name and kind != 'unscored'")["dependency"]:
            assert dependency in shown, (name, dependency)
