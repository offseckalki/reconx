"""
modules/http_probe.py — HTTP probing of subdomains for ReconX v2.

Probes every discovered subdomain (+ the root target) for:
  • HTTP status code
  • Page title
  • Server header (tech detection)
  • Response time

Uses a thread pool for concurrent probing.
made by @offseckalki
"""

from __future__ import annotations

import re
import threading
import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from typing import Callable

from utils.logger import ReconLogger

try:
    import requests
    import urllib3
    urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)
    _HAS_REQUESTS = True
except ImportError:
    _HAS_REQUESTS = False

TIMEOUT    = 8
MAX_PROBES = 10   # concurrent requests


def _extract_title(html: str) -> str:
    """Extract <title> text from HTML."""
    m = re.search(r"<title[^>]*>([^<]{1,200})</title>", html, re.IGNORECASE)
    return m.group(1).strip()[:80] if m else ""


def _detect_tech(headers: dict, html: str) -> str:
    """Basic technology fingerprinting from headers."""
    techs = []
    hdrs  = {k.lower(): v for k, v in headers.items()}
    srv   = hdrs.get("server", "")
    pw    = hdrs.get("x-powered-by", "")

    if srv:   techs.append(srv.split("/")[0])
    if pw:    techs.append(pw)

    # Cookie-based hints
    cookies = hdrs.get("set-cookie", "").lower()
    if "phpsessid" in cookies:    techs.append("PHP")
    if "jsessionid" in cookies:   techs.append("Java/JSP")
    if "asp.net_sessionid" in cookies: techs.append("ASP.NET")
    if "laravel_session" in cookies:   techs.append("Laravel")
    if "django" in cookies:            techs.append("Django")

    # HTML meta hints
    if re.search(r'name=["\']generator["\'][^>]*wordpress', html, re.I):
        techs.append("WordPress")
    if re.search(r'name=["\']generator["\'][^>]*joomla', html, re.I):
        techs.append("Joomla")
    if re.search(r'name=["\']generator["\'][^>]*drupal', html, re.I):
        techs.append("Drupal")

    # CDN / WAF hints
    if "cloudflare" in srv.lower():        techs.append("Cloudflare")
    if hdrs.get("x-cache", ""):            techs.append("Cache")
    if hdrs.get("x-varnish", ""):          techs.append("Varnish")

    seen, deduped = set(), []
    for t in techs:
        if t and t not in seen:
            seen.add(t); deduped.append(t)
    return ", ".join(deduped[:4])


def _probe_single(url: str, retries: int = 1) -> dict | None:
    """Probe a single URL and return a result dict or None on failure."""
    for attempt in range(retries + 1):
        try:
            t0   = time.perf_counter()
            resp = requests.get(
                url, timeout=TIMEOUT,
                allow_redirects=True,
                verify=False,
                headers={"User-Agent": "ReconX/2.0"},
            )
            ms     = f"{(time.perf_counter() - t0)*1000:.0f}ms"
            title  = _extract_title(resp.text[:8192])
            tech   = _detect_tech(dict(resp.headers), resp.text[:8192])
            server = dict(resp.headers).get("Server", "")
            return {
                "url":     resp.url,
                "status":  resp.status_code,
                "title":   title,
                "server":  server,
                "tech":    tech,
                "latency": ms,
            }
        except Exception:
            if attempt < retries:
                time.sleep(0.5)
    return None


def run_http_probe(
    target:        str,
    subdomains:    list[str],
    output_dir:    str,
    log:           ReconLogger,
    line_callback: Callable[[str], None],
    done_callback: Callable[[list], None],
    prog_callback: Callable[[int], None] | None = None,
    retries:       int = 1,
) -> None:

    def _run():
        if not _HAS_REQUESTS:
            line_callback("[HTTPProbe] ✘ 'requests' library not installed.")
            done_callback([])
            return

        # Build URL list: target + subdomains
        hosts = [target] + list(subdomains)
        urls: list[str] = []
        for h in hosts:
            h = h.strip()
            if not h:
                continue
            if h.startswith(("http://", "https://")):
                urls.append(h)
            else:
                urls.append(f"https://{h}")
                urls.append(f"http://{h}")

        # Deduplicate while preserving order
        seen_u, unique_urls = set(), []
        for u in urls:
            if u not in seen_u:
                seen_u.add(u)
                unique_urls.append(u)

        total   = len(unique_urls)
        results = []
        done    = 0

        line_callback(f"[HTTPProbe] ▶  Probing {total} URL(s) …")
        log.info(f"[HTTPProbe] Probing {total} URLs")

        def probe(url: str):
            nonlocal done
            r = _probe_single(url, retries=retries)
            done += 1
            if prog_callback:
                prog_callback(int(done / total * 100))
            return r

        # Skip HTTPS→HTTP duplicates if HTTPS succeeded
        live_hosts_seen: set[str] = set()

        with ThreadPoolExecutor(max_workers=MAX_PROBES) as pool:
            future_to_url = {pool.submit(probe, u): u for u in unique_urls}
            for fut in as_completed(future_to_url):
                r = fut.result()
                if r:
                    # Dedup: only keep first successful response per host
                    host_key = re.sub(r"^https?://", "", r["url"]).split("/")[0]
                    if host_key not in live_hosts_seen:
                        live_hosts_seen.add(host_key)
                        results.append(r)
                        line_callback(
                            f"[HTTPProbe]  {r['status']}  {r['url'][:60]}"
                            + (f"  [{r['title'][:40]}]" if r['title'] else "")
                        )

        results.sort(key=lambda x: x["status"])
        line_callback(f"[HTTPProbe] ✔  {len(results)} live URL(s) found.")
        done_callback(results)

    threading.Thread(target=_run, daemon=True).start()
