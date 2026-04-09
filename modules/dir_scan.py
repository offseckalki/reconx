"""
modules/dir_scan.py — Directory bruteforce module for ReconX v2.
CRITICAL FIX: proper URL formatting, wordlist handling, output parsing.
made by @offseckalki
"""

from __future__ import annotations

import subprocess
import shutil
import threading
import os
import re
from pathlib import Path
from typing import Callable

from utils.logger import ReconLogger

# ── Wordlist search order ─────────────────────────────────────────────────────

WORDLIST_CANDIDATES = [
    "/usr/share/wordlists/dirb/common.txt",
    "/usr/share/wordlists/dirbuster/directory-list-2.3-small.txt",
    "/usr/share/seclists/Discovery/Web-Content/common.txt",
    "/opt/seclists/Discovery/Web-Content/common.txt",
    "/usr/share/seclists/Discovery/Web-Content/raft-small-words.txt",
    "wordlist.txt",   # local fallback
]

# ── Built-in mini wordlist written when nothing else is found ─────────────────

BUILTIN = """
admin administrator login wp-admin wp-login.php dashboard panel manage
api api/v1 api/v2 swagger swagger-ui docs graphql rest
backup backups config configuration settings uploads upload
files images static assets css js fonts
robots.txt sitemap.xml .env .git .htaccess crossdomain.xml
phpmyadmin pma mysql database db adminer
test testing dev development staging qa prod
shell cmd exec system phpinfo info status health ping version
register signup password forgot reset change-password
user users account accounts profile me self
search cart checkout payment pay invoice orders
old bak tmp temp logs log data export import
server-status server-info xmlrpc.php readme.txt license.txt
""".strip().split()


def is_gobuster_available() -> bool:
    return shutil.which("gobuster") is not None


def _ensure_wordlist(output_dir: str) -> tuple[str, bool]:
    """
    Find a usable wordlist.
    Returns (path, is_builtin_fallback).
    """
    for p in WORDLIST_CANDIDATES:
        if Path(p).exists():
            return p, False

    # Generate fallback inside output dir
    fb = Path(output_dir) / "_wordlist.txt"
    fb.write_text("\n".join(BUILTIN), encoding="utf-8")
    return str(fb), True


def _normalize_url(target: str) -> str:
    """Ensure the target has an http(s):// prefix."""
    t = target.strip().rstrip("/")
    if t.startswith(("http://", "https://")):
        return t
    return f"http://{t}"


# ── Gobuster output line parser ───────────────────────────────────────────────
# Handles formats:
#   /admin                (Status: 301) [Size: 0] [--> http://host/admin/]
#   /login                (Status: 200) [Size: 4096]
#   /.git/HEAD            (Status: 200) [Size: 23]

_LINE_RE = re.compile(
    r"^(?P<path>/\S*)"                       # path starting with /
    r"\s+\(Status:\s*(?P<code>\d{3})\)"      # (Status: NNN)
    r"(?:.*?\[Size:\s*(?P<size>\d+)\])?"     # optional [Size: NNN]
    r"(?:.*?-->\s*(?P<redir>\S+))?"          # optional redirect
)


def _parse_line(line: str) -> dict | None:
    """Return a dict if the line contains a valid gobuster result, else None."""
    line = line.strip()
    if not line:
        return None
    # Skip gobuster banner/progress lines
    if line.startswith(("=", "/", "Error", "Progress:", "[+]", "[-]", "[*]", "[")):
        # "[+]" prefix lines are gobuster banners; skip them
        if not line.startswith("/"):
            return None

    m = _LINE_RE.search(line)
    if not m:
        return None

    return {
        "path":     m.group("path"),
        "status":   int(m.group("code")),
        "size":     m.group("size") or "—",
        "redirect": (m.group("redir") or "").rstrip(","),
    }


# ── Main module function ──────────────────────────────────────────────────────

def run_dir_scan(
    target:        str,
    output_dir:    str,
    log:           ReconLogger,
    line_callback: Callable[[str], None],
    done_callback: Callable[[list], None],
    prog_callback: Callable[[int], None] | None = None,
    wordlist:      str | None = None,
    extensions:    str = "php,html,txt,js,json,xml,bak",
) -> None:
    """
    Run gobuster directory scan and return structured results.

    done_callback receives:
      [{"path": "/admin", "status": 301, "size": "0", "redirect": "..."}, ...]
    """

    def _run():
        if not is_gobuster_available():
            msg = "✘ gobuster not found on PATH. Install gobuster and retry."
            log.error(msg)
            line_callback(f"[DirScan] {msg}")
            done_callback([])
            return

        # ── Wordlist ──────────────────────────────────────────────────────
        if wordlist and Path(wordlist).exists():
            wl, is_builtin = wordlist, False
        else:
            wl, is_builtin = _ensure_wordlist(output_dir)

        if is_builtin:
            line_callback(f"[DirScan] ⚠  No system wordlist found — using built-in {len(BUILTIN)}-word list.")
        log.info(f"[DirScan] Wordlist: {wl}")

        # ── URL normalisation ─────────────────────────────────────────────
        url     = _normalize_url(target)
        out_txt = str(Path(output_dir) / "gobuster.txt")

        cmd = [
            "gobuster", "dir",
            "-u", url,
            "-w", wl,
            "-x", extensions,
            "-q",             # quiet: no banner
            "--no-error",     # suppress error messages
            "-t", "25",       # threads
            "-o", out_txt,
            "--timeout", "10s",
        ]

        log.info(f"[DirScan] {' '.join(cmd)}")
        line_callback(f"[DirScan] ▶  {' '.join(cmd)}")

        accumulated: list[dict] = []

        try:
            proc = subprocess.Popen(
                cmd,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
                bufsize=1,
            )

            # Stream stdout
            for raw_line in proc.stdout:              # type: ignore[union-attr]
                s = raw_line.rstrip()
                if s:
                    log.debug(f"[DirScan] {s}")
                    line_callback(f"[DirScan] {s}")
                    parsed = _parse_line(s)
                    if parsed:
                        accumulated.append(parsed)
                        # Emit incremental progress (every 10 finds)
                        if prog_callback and len(accumulated) % 10 == 0:
                            prog_callback(min(90, len(accumulated)))

            # Capture stderr (gobuster may write errors there)
            stderr_out = proc.stderr.read()           # type: ignore[union-attr]
            if stderr_out.strip():
                log.debug(f"[DirScan] stderr: {stderr_out.strip()}")

            proc.wait()

        except FileNotFoundError:
            line_callback("[DirScan] ✘ gobuster binary not found.")
            done_callback([])
            return
        except Exception as exc:
            log.error(f"[DirScan] {exc}")
            line_callback(f"[DirScan] ✘ Error: {exc}")
            done_callback([])
            return

        # ── Also parse the -o output file (gobuster is more reliable there) ─
        if Path(out_txt).exists():
            file_text = Path(out_txt).read_text(encoding="utf-8", errors="replace")
            seen_paths = {r["path"] for r in accumulated}
            for raw_line in file_text.splitlines():
                parsed = _parse_line(raw_line)
                if parsed and parsed["path"] not in seen_paths:
                    accumulated.append(parsed)
                    seen_paths.add(parsed["path"])

        # Deduplicate and sort
        seen, final = set(), []
        for r in accumulated:
            if r["path"] not in seen:
                seen.add(r["path"])
                final.append(r)
        final.sort(key=lambda x: (x["status"], x["path"]))

        line_callback(f"[DirScan] ✔  {len(final)} path(s) found.")
        done_callback(final)

    threading.Thread(target=_run, daemon=True).start()
