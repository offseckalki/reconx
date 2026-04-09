"""
modules/js_collector.py — JavaScript file harvester for ReconX v2.

Extracts all .js file URLs from live HTTP probe results.
Saves them to output/<target>/js_files.txt for offline analysis
(e.g. with LinkFinder, SecretFinder).

made by @offseckalki
"""

from __future__ import annotations

import re
import threading
from pathlib import Path
from typing import Callable
from urllib.parse import urljoin, urlparse

from utils.logger import ReconLogger

try:
    import requests
    import urllib3
    urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)
    _HAS_REQUESTS = True
except ImportError:
    _HAS_REQUESTS = False

try:
    from bs4 import BeautifulSoup
    _HAS_BS4 = True
except ImportError:
    _HAS_BS4 = False

TIMEOUT = 8
# Matches inline script src or href ending in .js
_JS_RE = re.compile(r'(?:src|href)\s*=\s*["\']([^"\']+\.js(?:\?[^"\']*)?)["\']', re.I)


def _extract_js_from_html(base_url: str, html: str) -> list[str]:
    """Return absolute JS URLs referenced in an HTML page."""
    js_urls = []
    if _HAS_BS4:
        soup = BeautifulSoup(html, "html.parser")
        tags = soup.find_all("script", src=True)
        for tag in tags:
            src = tag.get("src", "")
            if src:
                js_urls.append(urljoin(base_url, src))
    else:
        # Regex fallback
        for m in _JS_RE.finditer(html):
            js_urls.append(urljoin(base_url, m.group(1)))

    # Deduplicate
    seen, out = set(), []
    for u in js_urls:
        if u not in seen:
            seen.add(u)
            out.append(u)
    return out


def run_js_collector(
    target:        str,
    probe_results: list[dict],
    output_dir:    str,
    log:           ReconLogger,
    line_callback: Callable[[str], None],
    done_callback: Callable[[list], None],
) -> None:
    """
    Fetch each live URL from probe_results and collect JS file references.
    done_callback receives a deduplicated list of JS URLs (strings).
    """

    def _run():
        if not _HAS_REQUESTS:
            line_callback("[JSCollect] ✘ 'requests' library not installed.")
            done_callback([])
            return

        if not probe_results:
            line_callback("[JSCollect] ⚠  No live URLs to collect JS from.")
            done_callback([])
            return

        # Only take 200/30x pages, max 20 to avoid hammering
        targets = [r["url"] for r in probe_results if r.get("status", 0) < 400][:20]
        line_callback(f"[JSCollect] ▶  Collecting JS from {len(targets)} page(s) …")
        log.info(f"[JSCollect] Starting JS collection from {len(targets)} URLs")

        all_js: set[str] = set()

        for url in targets:
            try:
                resp = requests.get(
                    url, timeout=TIMEOUT,
                    verify=False,
                    headers={"User-Agent": "ReconX/2.0"},
                )
                js_found = _extract_js_from_html(url, resp.text)
                for js_url in js_found:
                    if js_url not in all_js:
                        all_js.add(js_url)
                        line_callback(f"[JSCollect]   {js_url}")
            except Exception as exc:
                log.debug(f"[JSCollect] {url} failed: {exc}")

        sorted_js = sorted(all_js)

        # Save to file
        out_file = Path(output_dir) / "js_files.txt"
        out_file.write_text("\n".join(sorted_js), encoding="utf-8")
        log.info(f"[JSCollect] Saved {len(sorted_js)} JS URLs → {out_file}")

        line_callback(f"[JSCollect] ✔  {len(sorted_js)} JS file(s) collected.")
        done_callback(sorted_js)

    threading.Thread(target=_run, daemon=True).start()
