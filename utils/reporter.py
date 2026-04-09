"""
utils/reporter.py — Generates a professional HTML recon report.
made by @offseckalki
"""

from __future__ import annotations
import json
from datetime import datetime
from pathlib import Path
from typing import Any


# ── HTML template ─────────────────────────────────────────────────────────────

_STYLE = """
:root{--bg:#0d0f14;--bg2:#12151c;--bg3:#1a1e28;--border:#252a36;
      --accent:#00ff9d;--accent2:#00c9ff;--red:#ff4d6d;--yellow:#ffb86c;
      --text:#e2e8f0;--dim:#64748b;}
*{box-sizing:border-box;margin:0;padding:0;}
body{background:var(--bg);color:var(--text);font-family:'Courier New',monospace;padding:24px;}
.header{border-bottom:1px solid var(--accent);padding-bottom:16px;margin-bottom:32px;}
.logo{font-size:28px;font-weight:bold;color:var(--accent);letter-spacing:6px;}
.tagline{font-size:11px;color:var(--dim);letter-spacing:2px;margin-top:4px;}
.meta{font-size:11px;color:var(--dim);margin-top:8px;}
.meta span{color:var(--accent2);margin-right:24px;}
.section{margin-bottom:36px;}
.section-title{font-size:13px;font-weight:bold;color:var(--accent2);
  letter-spacing:3px;border-bottom:1px solid var(--border);padding-bottom:8px;margin-bottom:16px;}
table{width:100%;border-collapse:collapse;font-size:12px;}
th{background:var(--bg3);color:var(--accent);padding:8px 12px;
   text-align:left;letter-spacing:1px;border:1px solid var(--border);}
td{background:var(--bg2);padding:7px 12px;border:1px solid var(--border);
   vertical-align:top;word-break:break-all;}
tr:hover td{background:var(--bg3);}
.badge{display:inline-block;padding:2px 8px;border-radius:3px;font-size:10px;font-weight:bold;}
.ok{color:#22c55e;border:1px solid #22c55e;}
.warn{color:var(--yellow);border:1px solid var(--yellow);}
.fail{color:var(--red);border:1px solid var(--red);}
.info-box{background:var(--bg2);border:1px solid var(--border);border-radius:6px;
  padding:16px;margin-bottom:16px;}
.stat{display:inline-block;margin-right:32px;}
.stat-val{font-size:28px;font-weight:bold;color:var(--accent);}
.stat-lbl{font-size:10px;color:var(--dim);letter-spacing:2px;margin-top:2px;}
.no-data{color:var(--dim);font-size:12px;padding:12px;text-align:center;}
footer{margin-top:48px;border-top:1px solid var(--border);padding-top:12px;
  font-size:10px;color:var(--dim);text-align:center;letter-spacing:2px;}
"""

def _badge(text: str, risk: str = "") -> str:
    cls = {"OK": "ok", "MEDIUM": "warn", "HIGH": "fail", "LOW": "ok"}.get(risk.upper(), "ok")
    return f'<span class="badge {cls}">{text}</span>'

def _status_badge(code: int | str) -> str:
    try:
        c = int(code)
        cls = "ok" if c < 300 else ("warn" if c < 400 else "fail")
    except Exception:
        cls = "warn"
    return f'<span class="badge {cls}">{code}</span>'

def _table(headers: list[str], rows: list[list[str]], empty_msg: str = "No data found") -> str:
    if not rows:
        return f'<p class="no-data">{empty_msg}</p>'
    ths = "".join(f"<th>{h}</th>" for h in headers)
    trs = ""
    for row in rows:
        tds = "".join(f"<td>{cell}</td>" for cell in row)
        trs += f"<tr>{tds}</tr>"
    return f"<table><thead><tr>{ths}</tr></thead><tbody>{trs}</tbody></table>"


# ── Public function ───────────────────────────────────────────────────────────

def generate_html_report(
    target:     str,
    timestamp:  str,
    output_dir: str,
    results:    dict[str, Any],
) -> str:
    """
    Build an HTML report from all scan results and write to disk.

    Parameters
    ----------
    results keys expected:
        ports, directories, subdomains, headers,
        live_hosts, http_probe, js_files
    """
    ts_human = datetime.strptime(timestamp, "%Y%m%d_%H%M%S").strftime("%d %b %Y  %H:%M:%S")

    ports       = results.get("ports",       [])
    dirs        = results.get("directories", [])
    subs        = results.get("subdomains",  [])
    headers     = results.get("headers",     [])
    live_hosts  = results.get("live_hosts",  [])
    http_probe  = results.get("http_probe",  [])
    js_files    = results.get("js_files",    [])

    # ── Summary stats ────────────────────────────────────────────────────
    stats_html = f"""
    <div class="info-box" style="display:flex;gap:48px;">
      <div class="stat"><div class="stat-val">{len(ports)}</div><div class="stat-lbl">OPEN PORTS</div></div>
      <div class="stat"><div class="stat-val">{len(dirs)}</div><div class="stat-lbl">DIRECTORIES</div></div>
      <div class="stat"><div class="stat-val">{len(subs)}</div><div class="stat-lbl">SUBDOMAINS</div></div>
      <div class="stat"><div class="stat-val">{len(live_hosts)}</div><div class="stat-lbl">LIVE HOSTS</div></div>
      <div class="stat"><div class="stat-val">{len(js_files)}</div><div class="stat-lbl">JS FILES</div></div>
      <div class="stat"><div class="stat-val">{sum(1 for h in headers if h.get("risk")=="HIGH")}</div><div class="stat-lbl">HEADER RISKS</div></div>
    </div>"""

    # ── Ports table ───────────────────────────────────────────────────────
    ports_rows = [
        [f'<b style="color:#00ff9d">{p["port"]}/{p["protocol"]}</b>',
         p.get("service",""), p.get("product",""),
         f'{p.get("version","")} {p.get("extra","")}']
        for p in ports
    ]
    ports_html = _table(["Port/Proto","Service","Product","Version/Extra"], ports_rows, "No open ports found")

    # ── Directories table ─────────────────────────────────────────────────
    dirs_rows = [
        [f'<code>{d["path"]}</code>',
         _status_badge(d.get("status","?")),
         d.get("size","—"),
         d.get("redirect","")]
        for d in dirs
    ]
    dirs_html = _table(["Path","Status","Size","Redirect"], dirs_rows, "No directories found")

    # ── Subdomains table ──────────────────────────────────────────────────
    subs_rows = [[f'<code>{s}</code>'] for s in subs]
    subs_html = _table(["Subdomain"], subs_rows, "No subdomains found")

    # ── Live hosts ────────────────────────────────────────────────────────
    live_rows = [
        [h.get("host",""), _status_badge(h.get("status","")),
         h.get("method",""), h.get("latency","")]
        for h in live_hosts
    ]
    live_html = _table(["Host","Status","Method","Latency"], live_rows, "No live hosts detected")

    # ── HTTP probe ────────────────────────────────────────────────────────
    probe_rows = [
        [f'<a href="{p.get("url","")}" style="color:var(--accent2)">{p.get("url","")}</a>',
         _status_badge(p.get("status","?")),
         p.get("title",""),
         p.get("server",""),
         p.get("tech","")]
        for p in http_probe
    ]
    probe_html = _table(["URL","Status","Title","Server","Tech"], probe_rows, "No HTTP probe data")

    # ── JS files ──────────────────────────────────────────────────────────
    js_rows = [[f'<a href="{js}" style="color:var(--accent2)">{js}</a>'] for js in js_files]
    js_html = _table(["JS File URL"], js_rows, "No JS files found")

    # ── Security headers ──────────────────────────────────────────────────
    hdr_rows = [
        [h["header"],
         h["present"],
         _badge(h.get("risk","—"), h.get("risk","")),
         f'<small style="color:var(--dim)">{h.get("value","—")}</small>',
         f'<small>{h.get("note","")}</small>']
        for h in headers
    ]
    hdr_html = _table(["Header","Present","Risk","Value","Notes"], hdr_rows, "No header data")

    # ── Assemble full HTML ─────────────────────────────────────────────────
    html = f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width,initial-scale=1.0">
<title>ReconX Report — {target}</title>
<style>{_STYLE}</style>
</head>
<body>

<div class="header">
  <div class="logo">◈ RECONX</div>
  <div class="tagline">Automated Reconnaissance Framework  //  made by @offseckalki</div>
  <div class="meta">
    <span>TARGET: {target}</span>
    <span>SCAN: {ts_human}</span>
    <span>OUTPUT: {output_dir}</span>
  </div>
</div>

<div class="section">
  <div class="section-title">EXECUTIVE SUMMARY</div>
  {stats_html}
</div>

<div class="section">
  <div class="section-title">OPEN PORTS  ({len(ports)})</div>
  {ports_html}
</div>

<div class="section">
  <div class="section-title">LIVE HOSTS  ({len(live_hosts)})</div>
  {live_html}
</div>

<div class="section">
  <div class="section-title">HTTP PROBE  ({len(http_probe)})</div>
  {probe_html}
</div>

<div class="section">
  <div class="section-title">SUBDOMAINS  ({len(subs)})</div>
  {subs_html}
</div>

<div class="section">
  <div class="section-title">DIRECTORIES  ({len(dirs)})</div>
  {dirs_html}
</div>

<div class="section">
  <div class="section-title">SECURITY HEADERS  ANALYSIS</div>
  {hdr_html}
</div>

<div class="section">
  <div class="section-title">JS FILES  ({len(js_files)})</div>
  {js_html}
</div>

<footer>◈ RECONX v2  //  made by @offseckalki  //  {ts_human}  //  FOR AUTHORIZED PENETRATION TESTING ONLY</footer>
</body>
</html>
"""

    out = Path(output_dir) / "report.html"
    out.write_text(html, encoding="utf-8")
    return str(out)
