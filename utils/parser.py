"""
utils/parser.py — Result parsers for every ReconX module.
made by @offseckalki
"""

import xml.etree.ElementTree as ET
import re
import json
from pathlib import Path
from typing import Any


# ── Nmap XML ─────────────────────────────────────────────────────────────────

def parse_nmap_xml(xml_path: str) -> list[dict]:
    """Parse nmap XML → list of open-port dicts."""
    path = Path(xml_path)
    if not path.exists():
        return []
    ports = []
    try:
        root = ET.parse(xml_path).getroot()
        for host in root.findall("host"):
            for pe in host.findall(".//port"):
                st = pe.find("state")
                if st is None or st.get("state") != "open":
                    continue
                svc = pe.find("service") or ET.Element("service")
                ports.append({
                    "port":     pe.get("portid", "?"),
                    "protocol": pe.get("protocol", "tcp"),
                    "state":    "open",
                    "service":  svc.get("name", "unknown"),
                    "product":  svc.get("product", ""),
                    "version":  svc.get("version", ""),
                    "extra":    svc.get("extrainfo", ""),
                })
    except ET.ParseError:
        pass
    return ports


# ── Gobuster ─────────────────────────────────────────────────────────────────

# Matches:  /path                (Status: 200) [Size: 1234]
# Also:     /path                (Status: 301) [--> /path/]
_GOBB = re.compile(
    r"(?P<path>/[^\s]*)\s+\(Status:\s*(?P<code>\d+)\)"
    r"(?:.*?\[Size:\s*(?P<size>\d+)\])?"
    r"(?:.*?-->\s*(?P<redir>\S+))?"
)

def parse_gobuster_output(raw: str) -> list[dict]:
    """Parse gobuster stdout/file → structured directory list."""
    results, seen = [], set()
    for line in raw.splitlines():
        line = line.strip()
        if not line or line.startswith(("=", "Error", "//", "Progress")):
            continue
        m = _GOBB.search(line)
        if m:
            path = m.group("path").strip()
            if path in seen:
                continue
            seen.add(path)
            results.append({
                "path":     path,
                "status":   int(m.group("code")),
                "size":     m.group("size") or "—",
                "redirect": m.group("redir") or "",
            })
    return results


# ── Subfinder ────────────────────────────────────────────────────────────────

def parse_subfinder_output(raw: str) -> list[str]:
    """One subdomain per line → sorted deduplicated list."""
    seen, out = set(), []
    for line in raw.splitlines():
        sub = line.strip().lower()
        if sub and sub not in seen:
            seen.add(sub)
            out.append(sub)
    return sorted(out)


# ── HTTP security headers ─────────────────────────────────────────────────────

SECURITY_HEADERS = [
    ("Strict-Transport-Security",    "max-age should be ≥ 31536000"),
    ("Content-Security-Policy",      "Prevents XSS and data injection"),
    ("X-Content-Type-Options",       "Should be 'nosniff'"),
    ("X-Frame-Options",              "Should be DENY or SAMEORIGIN"),
    ("Referrer-Policy",              "Controls referrer information"),
    ("Permissions-Policy",           "Controls browser feature access"),
    ("X-XSS-Protection",             "Legacy XSS filter (still useful)"),
    ("Cache-Control",                "Controls caching behavior"),
    ("Cross-Origin-Opener-Policy",   "Isolates browsing context"),
    ("Cross-Origin-Resource-Policy", "Controls cross-origin reads"),
]

def parse_http_headers(headers: dict) -> list[dict]:
    norm = {k.lower(): v for k, v in headers.items()}
    result = []
    for hdr, desc in SECURITY_HEADERS:
        val  = norm.get(hdr.lower())
        risk = _header_risk(hdr, val)
        result.append({
            "header":  hdr,
            "present": "✔ Yes" if val else "✘ No",
            "value":   val or "—",
            "risk":    risk,
            "note":    desc,
        })
    return result

def _header_risk(hdr: str, val: str | None) -> str:
    if val is None:
        return "HIGH"
    hdr_l = hdr.lower()
    if "strict-transport" in hdr_l:
        m = re.search(r"max-age=(\d+)", val or "")
        return "MEDIUM" if not m or int(m.group(1)) < 31536000 else "OK"
    if "x-frame" in hdr_l:
        return "OK" if val.upper() in ("DENY", "SAMEORIGIN") else "MEDIUM"
    if "x-content-type" in hdr_l:
        return "OK" if "nosniff" in val.lower() else "MEDIUM"
    return "OK"


# ── JSON persistence ─────────────────────────────────────────────────────────

def save_results(data: Any, output_dir: str, filename: str) -> str:
    out = Path(output_dir) / filename
    out.parent.mkdir(parents=True, exist_ok=True)
    with open(out, "w", encoding="utf-8") as fh:
        json.dump(data, fh, indent=2, default=str)
    return str(out)
