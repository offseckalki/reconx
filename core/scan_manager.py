"""
core/scan_manager.py — Centralized scan orchestration engine for ReconX v2.

ScanManager:
  • Accepts a target + module selection
  • Spawns each module in its own thread (max 3 concurrent)
  • Emits Qt signals for live logging, per-module progress and results
  • Enforces timeouts and retry logic
  • Collects all results for final report generation

made by @offseckalki
"""

from __future__ import annotations

import threading
import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from datetime import datetime
from pathlib import Path
from typing import Any, Callable

from PySide6.QtCore import QObject, Signal

from utils.logger import ReconLogger
from utils.parser import save_results
from utils.reporter import generate_html_report


# ── Standard result envelope ─────────────────────────────────────────────────

def make_result(module: str, status: str, data: Any = None, error: str = "") -> dict:
    """
    Standardised result envelope used by every module.
    status: "running" | "success" | "failed" | "skipped"
    """
    return {
        "module":    module,
        "status":    status,
        "data":      data or [],
        "error":     error,
        "timestamp": datetime.now().isoformat(),
    }


# ── Qt signals container ─────────────────────────────────────────────────────

class ManagerSignals(QObject):
    # (level, message)
    log          = Signal(str, str)
    # (module_name, status)   status: running|success|failed|skipped
    module_state = Signal(str, str)
    # (module_name, list_of_dicts_or_strings)
    result       = Signal(str, list)
    # () — everything done
    all_done     = Signal()
    # (module_name, int 0-100)
    progress     = Signal(str, int)


# ── ScanManager ──────────────────────────────────────────────────────────────

class ScanManager:
    """
    Orchestrates all reconnaissance modules for a single target.

    Usage
    -----
    mgr = ScanManager(target, output_dir, modules_enabled, signals)
    mgr.start()   # non-blocking — runs everything in threads
    mgr.stop()    # request graceful abort
    """

    MAX_WORKERS = 3          # parallel module threads
    TIMEOUT     = 300        # seconds per module before kill
    MAX_RETRIES = 2          # HTTP-based modules only

    def __init__(
        self,
        target:   str,
        output_dir: str,
        modules:  dict[str, bool],   # {"nmap": True, "dir": False, ...}
        signals:  ManagerSignals,
    ):
        self.target     = target
        self.output_dir = output_dir
        self.modules    = modules
        self.signals    = signals
        self._stop_evt  = threading.Event()
        self._results:  dict[str, Any] = {}

        # Logger (also fires signals.log)
        self.log = ReconLogger(
            target=target,
            log_callback=lambda lvl, msg: signals.log.emit(lvl, msg),
        )
        self._emit = signals.log.emit   # shorthand

    # ── Public ───────────────────────────────────────────────────────────────

    def start(self):
        """Launch the orchestration thread (returns immediately)."""
        t = threading.Thread(target=self._run, daemon=True, name="ScanManager")
        t.start()

    def stop(self):
        """Signal all running modules to abort."""
        self._stop_evt.set()
        self.log.warning("⚠  Abort requested by user.")

    # ── Internal orchestration ────────────────────────────────────────────────

    def _run(self):
        self.log.info(f"{'─'*64}")
        self.log.info(f"  ReconX v2   |   Target: {self.target}")
        self.log.info(f"  Output dir : {self.output_dir}")
        self.log.info(f"{'─'*64}")

        # ── Phase 0: Live host check (always runs first, sequentially)
        if not self._stop_evt.is_set():
            self._run_module("live_host")

        # ── Phase 1: Parallel — nmap, subdomains, dir, headers
        phase1 = [m for m in ("nmap", "dir", "subdomain", "headers")
                  if self.modules.get(m)]

        if phase1 and not self._stop_evt.is_set():
            with ThreadPoolExecutor(max_workers=self.MAX_WORKERS) as pool:
                futs = {pool.submit(self._run_module, m): m for m in phase1}
                for fut in as_completed(futs):
                    if self._stop_evt.is_set():
                        break
                    try:
                        fut.result()
                    except Exception as exc:
                        mod = futs[fut]
                        self.log.error(f"[{mod}] Unhandled exception: {exc}")

        # ── Phase 2: HTTP probe on discovered subdomains (sequential)
        if self.modules.get("http_probe") and not self._stop_evt.is_set():
            self._run_module("http_probe")

        # ── Phase 3: JS collector on probed live URLs
        if self.modules.get("js_collector") and not self._stop_evt.is_set():
            self._run_module("js_collector")

        # ── Phase 4: Screenshots (slowest — last)
        if self.modules.get("screenshot") and not self._stop_evt.is_set():
            self._run_module("screenshot")

        # ── Save consolidated JSON ────────────────────────────────────────
        if not self._stop_evt.is_set():
            self._save_all()
            self._generate_report()

        self.log.info("✔  All modules finished.")
        self.signals.all_done.emit()

    def _run_module(self, module_name: str):
        """Import and execute a single module with timeout + retry logic."""
        if self._stop_evt.is_set():
            self.signals.module_state.emit(module_name, "skipped")
            return

        self.signals.module_state.emit(module_name, "running")
        self.log.info(f"[{module_name}] Starting …")

        line_cb    = lambda msg: self._emit("INFO", msg)
        prog_cb    = lambda pct: self.signals.progress.emit(module_name, pct)

        done_event = threading.Event()
        result_box: list[Any] = []   # mutable container for thread result

        def done_cb(data):
            result_box.append(data)
            done_event.set()

        try:
            self._dispatch(module_name, line_cb, prog_cb, done_cb)
        except Exception as exc:
            self.log.error(f"[{module_name}] Dispatch error: {exc}")
            self.signals.module_state.emit(module_name, "failed")
            self._results[module_name] = []
            return

        # Wait with timeout
        finished = done_event.wait(timeout=self.TIMEOUT)

        if not finished:
            self.log.warning(f"[{module_name}] Timed out after {self.TIMEOUT}s.")
            self.signals.module_state.emit(module_name, "failed")
            self._results[module_name] = []
            return

        data = result_box[0] if result_box else []
        self._results[module_name] = data
        self.signals.result.emit(module_name, data if isinstance(data, list) else [])
        self.signals.module_state.emit(module_name, "success")
        self.signals.progress.emit(module_name, 100)

    def _dispatch(self, module_name: str, line_cb, prog_cb, done_cb):
        """Route module_name to the correct module function."""
        t  = self.target
        od = self.output_dir

        if module_name == "nmap":
            from modules.nmap_scan import run_nmap
            run_nmap(t, od, self.log, line_cb, done_cb)

        elif module_name == "dir":
            from modules.dir_scan import run_dir_scan
            run_dir_scan(t, od, self.log, line_cb, done_cb, prog_cb)

        elif module_name == "subdomain":
            from modules.subdomain_scan import run_subdomain_scan
            run_subdomain_scan(t, od, self.log, line_cb, done_cb)

        elif module_name == "headers":
            from modules.http_headers import run_header_check
            run_header_check(t, od, self.log, line_cb, done_cb,
                             retries=self.MAX_RETRIES)

        elif module_name == "live_host":
            from modules.live_host import run_live_host_check
            run_live_host_check(t, od, self.log, line_cb, done_cb)

        elif module_name == "http_probe":
            from modules.http_probe import run_http_probe
            subs = self._results.get("subdomain", [])
            run_http_probe(t, subs, od, self.log, line_cb, done_cb, prog_cb,
                           retries=self.MAX_RETRIES)

        elif module_name == "js_collector":
            from modules.js_collector import run_js_collector
            probe_data = self._results.get("http_probe", [])
            run_js_collector(t, probe_data, od, self.log, line_cb, done_cb)

        elif module_name == "screenshot":
            from modules.screenshot import run_screenshot
            probe_data = self._results.get("http_probe", [])
            run_screenshot(t, probe_data, od, self.log, line_cb, done_cb, prog_cb)

        else:
            raise ValueError(f"Unknown module: {module_name}")

    # ── Persistence & reporting ───────────────────────────────────────────────

    def _save_all(self):
        all_data = {
            "target":      self.target,
            "timestamp":   datetime.now().isoformat(),
            "ports":       self._results.get("nmap",       []),
            "directories": self._results.get("dir",        []),
            "subdomains":  self._results.get("subdomain",  []),
            "headers":     self._results.get("headers",    []),
            "live_hosts":  self._results.get("live_host",  []),
            "http_probe":  self._results.get("http_probe", []),
            "js_files":    self._results.get("js_collector", []),
        }
        path = save_results(all_data, self.output_dir, "results.json")
        self.log.info(f"✔  Results saved → {path}")

    def _generate_report(self):
        try:
            ts   = Path(self.output_dir).name  # last component is the timestamp
            rpt  = generate_html_report(
                target     = self.target,
                timestamp  = ts,
                output_dir = self.output_dir,
                results    = {
                    "ports":       self._results.get("nmap",         []),
                    "directories": self._results.get("dir",          []),
                    "subdomains":  self._results.get("subdomain",    []),
                    "headers":     self._results.get("headers",      []),
                    "live_hosts":  self._results.get("live_host",    []),
                    "http_probe":  self._results.get("http_probe",   []),
                    "js_files":    self._results.get("js_collector", []),
                },
            )
            self.log.info(f"✔  HTML report → {rpt}")
            self._emit("INFO", f"[Report] ✔  HTML report saved: {rpt}")
        except Exception as exc:
            self.log.error(f"Report generation failed: {exc}")
