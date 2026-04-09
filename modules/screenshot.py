"""
modules/screenshot.py — Screenshot capture module for ReconX v2.

Attempts screenshot capture via (in priority order):
  1. playwright (headless Chromium) — best quality
  2. wkhtmltoimage — lighter fallback
  3. Graceful skip with log message if neither is available

Screenshots are saved to: output/<target>/<timestamp>/screenshots/

made by @offseckalki
"""

from __future__ import annotations

import subprocess
import shutil
import threading
import re
import time
from pathlib import Path
from typing import Callable

from utils.logger import ReconLogger

MAX_SCREENSHOTS = 15   # cap to avoid running forever


def _safe_filename(url: str) -> str:
    """Convert a URL into a filesystem-safe name."""
    s = re.sub(r"^https?://", "", url).rstrip("/")
    return re.sub(r"[^\w.-]", "_", s)[:80] + ".png"


def _try_playwright(url: str, out_path: str, log: ReconLogger) -> bool:
    """Take a screenshot using playwright sync API. Returns True on success."""
    try:
        from playwright.sync_api import sync_playwright
        with sync_playwright() as pw:
            browser = pw.chromium.launch(headless=True, args=["--no-sandbox"])
            page    = browser.new_page(viewport={"width": 1280, "height": 800})
            page.goto(url, timeout=15000, wait_until="domcontentloaded")
            time.sleep(1.5)   # let JS settle
            page.screenshot(path=out_path, full_page=False)
            browser.close()
        return True
    except Exception as exc:
        log.debug(f"[Screenshot] playwright failed for {url}: {exc}")
        return False


def _try_wkhtmltoimage(url: str, out_path: str, log: ReconLogger) -> bool:
    """Take a screenshot using wkhtmltoimage. Returns True on success."""
    if not shutil.which("wkhtmltoimage"):
        return False
    try:
        ret = subprocess.run(
            ["wkhtmltoimage", "--quiet", "--format", "png",
             "--width", "1280", url, out_path],
            capture_output=True, timeout=20,
        )
        return ret.returncode == 0 and Path(out_path).exists()
    except Exception as exc:
        log.debug(f"[Screenshot] wkhtmltoimage failed: {exc}")
        return False


def run_screenshot(
    target:        str,
    probe_results: list[dict],
    output_dir:    str,
    log:           ReconLogger,
    line_callback: Callable[[str], None],
    done_callback: Callable[[list], None],
    prog_callback: Callable[[int], None] | None = None,
) -> None:
    """
    Capture screenshots of live URLs discovered in probe_results.
    done_callback receives a list of saved screenshot paths (strings).
    """

    def _run():
        # Check tool availability
        has_playwright = False
        try:
            from playwright.sync_api import sync_playwright  # noqa: F401
            has_playwright = True
        except ImportError:
            pass

        has_wkhtmltoimage = bool(shutil.which("wkhtmltoimage"))

        if not has_playwright and not has_wkhtmltoimage:
            msg = ("[Screenshot] ⚠  No screenshot tool found. "
                   "Install playwright (`pip install playwright && playwright install chromium`) "
                   "or wkhtmltoimage to enable screenshots.")
            line_callback(msg)
            log.warning(msg)
            done_callback([])
            return

        tool = "playwright" if has_playwright else "wkhtmltoimage"
        line_callback(f"[Screenshot] ▶  Using {tool} for screenshots.")

        if not probe_results:
            line_callback("[Screenshot] ⚠  No live URLs to screenshot.")
            done_callback([])
            return

        scr_dir = Path(output_dir) / "screenshots"
        scr_dir.mkdir(parents=True, exist_ok=True)

        # Only 200 pages, capped
        urls   = [r["url"] for r in probe_results if r.get("status", 0) == 200][:MAX_SCREENSHOTS]
        total  = len(urls)
        saved  = []

        line_callback(f"[Screenshot] ▶  Capturing {total} screenshot(s) …")

        for i, url in enumerate(urls, 1):
            fname   = _safe_filename(url)
            out_path = str(scr_dir / fname)

            success = (
                _try_playwright(url, out_path, log)
                if has_playwright
                else _try_wkhtmltoimage(url, out_path, log)
            )

            if success:
                saved.append(out_path)
                line_callback(f"[Screenshot]   ✔  {url}  →  screenshots/{fname}")
                log.info(f"[Screenshot] Saved: {out_path}")
            else:
                line_callback(f"[Screenshot]   ✘  Failed: {url}")

            if prog_callback:
                prog_callback(int(i / total * 100))

        line_callback(f"[Screenshot] ✔  {len(saved)}/{total} screenshot(s) saved → {scr_dir}")
        done_callback(saved)

    threading.Thread(target=_run, daemon=True).start()
