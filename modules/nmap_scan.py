"""
modules/nmap_scan.py — Nmap integration for ReconX v2.
made by @offseckalki
"""

from __future__ import annotations

import subprocess
import shutil
import threading
from pathlib import Path
from typing import Callable

from utils.parser import parse_nmap_xml
from utils.logger import ReconLogger


def is_nmap_available() -> bool:
    return shutil.which("nmap") is not None


def run_nmap(
    target:        str,
    output_dir:    str,
    log:           ReconLogger,
    line_callback: Callable[[str], None],
    done_callback: Callable[[list], None],
) -> None:
    """
    Run nmap -sC -sV -O --open -oX.
    Streams stdout to line_callback; calls done_callback(ports_list) on finish.
    """

    def _run():
        if not is_nmap_available():
            msg = "✘ nmap not found on PATH. Install nmap and retry."
            log.error(msg)
            line_callback(f"[Nmap] {msg}")
            done_callback([])
            return

        xml_out = str(Path(output_dir) / "nmap.xml")
        cmd = [
            "nmap",
            "-sC", "-sV", "-O",
            "--open",
            "-T4",            # faster timing
            "-oX", xml_out,
            target,
        ]

        log.info(f"[Nmap] {' '.join(cmd)}")
        line_callback(f"[Nmap] ▶  {' '.join(cmd)}")

        try:
            proc = subprocess.Popen(
                cmd,
                stdout=subprocess.PIPE,
                stderr=subprocess.STDOUT,
                text=True, bufsize=1,
            )
            for line in proc.stdout:            # type: ignore[union-attr]
                s = line.rstrip()
                if s:
                    log.debug(f"[Nmap] {s}")
                    line_callback(f"[Nmap] {s}")
            proc.wait()
        except FileNotFoundError:
            done_callback([])
            return
        except Exception as exc:
            log.error(f"[Nmap] {exc}")
            line_callback(f"[Nmap] ✘ Error: {exc}")
            done_callback([])
            return

        ports = parse_nmap_xml(xml_out)
        line_callback(f"[Nmap] ✔  {len(ports)} open port(s) found.")
        done_callback(ports)

    threading.Thread(target=_run, daemon=True).start()
