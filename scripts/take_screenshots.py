"""Capture a screenshot of every dashboard page into docs/screenshots/.

Starts the dashboard on a local port, opens each page in headless Chromium
(Playwright) and saves a full-length PNG. Usage:

    pip install playwright
    python -m playwright install chromium
    python scripts/take_screenshots.py
"""

from __future__ import annotations

import subprocess
import sys
import time
import urllib.request
from pathlib import Path

from playwright.sync_api import sync_playwright

ROOT = Path(__file__).resolve().parents[1]
OUT = ROOT / "docs" / "screenshots"
PORT = 8599
BASE = f"http://localhost:{PORT}"
PAGES = ["overview", "hidden-risk", "shared", "gaps", "explorer", "reliability", "method"]
WIDTH = 1400


def wait_for_server(timeout: float = 60) -> None:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        try:
            with urllib.request.urlopen(f"{BASE}/_stcore/health", timeout=2) as response:
                if response.status == 200:
                    return
        except OSError:
            time.sleep(0.5)
    raise TimeoutError("dashboard did not start")


def capture(page, key: str, index: int) -> Path:
    page.set_viewport_size({"width": WIDTH, "height": 900})
    page.goto(f"{BASE}/{'' if key == 'overview' else key}")
    page.wait_for_selector("h1", timeout=60_000)
    page.wait_for_function(
        "() => !document.querySelector('[data-testid=\"stStatusWidget\"]')", timeout=60_000
    )
    page.wait_for_timeout(2500)  # let Plotly finish drawing
    height = page.evaluate(
        "() => { const m = document.querySelector('[data-testid=\"stMain\"]');"
        " return m ? m.scrollHeight : document.body.scrollHeight; }"
    )
    page.set_viewport_size({"width": WIDTH, "height": int(height) + 40})
    page.wait_for_timeout(1500)
    path = OUT / f"{index}-{key}.png"
    page.screenshot(path=str(path), full_page=True)
    return path


def main() -> int:
    OUT.mkdir(parents=True, exist_ok=True)
    server = subprocess.Popen(
        [sys.executable, "-m", "streamlit", "run", str(ROOT / "dashboard.py"),
         "--server.port", str(PORT), "--server.headless", "true"],
        cwd=ROOT, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
    )
    try:
        wait_for_server()
        with sync_playwright() as playwright:
            # The full Chromium build in headless mode renders like a desktop browser.
            browser = playwright.chromium.launch(channel="chromium")
            page = browser.new_page(device_scale_factor=1)
            for index, key in enumerate(PAGES, start=1):
                print(capture(page, key, index))
            browser.close()
    finally:
        server.terminate()
        server.wait(timeout=20)
    return 0


if __name__ == "__main__":
    sys.exit(main())
