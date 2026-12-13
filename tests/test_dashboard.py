from pathlib import Path

import pandas as pd
import pytest

ROOT = Path(__file__).resolve().parents[1]

pytest.importorskip("streamlit")
if not (ROOT / "results" / "summary.json").exists():
    pytest.skip("no pipeline results to render", allow_module_level=True)

from streamlit.testing.v1 import AppTest  # noqa: E402


def test_dashboard_renders_every_section_without_errors():
    app = AppTest.from_file(str(ROOT / "dashboard.py"), default_timeout=60).run()
    assert not app.exception
    subheaders = [s.value for s in app.subheader]
    assert "Why is a package flagged?" in subheaders
    assert "Shared packages that may need support" in subheaders


def test_drill_down_renders_for_every_package_and_explains_flags():
    packages = pd.read_csv(ROOT / "results" / "packages.csv")
    findings = pd.read_csv(ROOT / "results" / "findings.csv", keep_default_na=False)
    app = AppTest.from_file(str(ROOT / "dashboard.py"), default_timeout=60).run()
    for name in packages["package"]:
        app.selectbox[0].set_value(name).run()
        assert not app.exception, name
        shown = " ".join(m.value for m in app.markdown)
        for dependency in findings.query("package == @name and kind != 'unscored'")["dependency"]:
            assert dependency in shown, (name, dependency)
