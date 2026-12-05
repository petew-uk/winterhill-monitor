#!/usr/bin/env python3
import datetime
import html
import ipaddress
import json
import logging
import logging.handlers
import os
import re
import sys
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

BASE_DIR = os.path.expanduser("~/winterhill_monitor")
STATIC_DIR = os.path.join(BASE_DIR, "static")
LATEST_JSON = os.path.join(STATIC_DIR, "latest.json")
PSI_SI_JSON = os.path.join(STATIC_DIR, "psi_si.json")
ACCESS_LOG = os.path.join(BASE_DIR, "access.log")

# cloudflared runs on the same host, so listen on loopback only by default.
# Listens on every interface (the LAN dashboard) by default; set
# WINTERHILL_BIND=127.0.0.1 to keep it on this machine only, e.g. behind a proxy.
BIND_HOST = os.environ.get("WINTERHILL_BIND", "0.0.0.0")
BIND_PORT = int(os.environ.get("WINTERHILL_PORT", "8080"))

# Only these files are ever served from /static/.
STATIC_FILES = {"signal_chart.png", "cn_chart.png"}

# Refuse to parse state files beyond this size (protects against a hostile
# off-air stream inflating psi_si.json).
MAX_JSON_BYTES = 32 * 1024 * 1024

ACCESS_LOG_MAX_BYTES = 5 * 1024 * 1024
ACCESS_LOG_BACKUPS = 3

SECURITY_HEADERS = {
    "X-Content-Type-Options": "nosniff",
    "X-Frame-Options": "DENY",
    "Referrer-Policy": "no-referrer",
    "Content-Security-Policy": (
        "default-src 'none'; img-src 'self'; style-src 'unsafe-inline'; "
        "base-uri 'none'; form-action 'none'; frame-ancestors 'none'"
    ),
}

_json_cache = {}
_json_lock = threading.Lock()

_access_logger = logging.getLogger("winterhill.access")
_access_logger.propagate = False
_access_logger.setLevel(logging.INFO)
_UNPRINTABLE_RE = re.compile(r"[^\x20-\x7e]")


def load_json(path, fallback):
    """Load a scanner state file, cached by mtime/size.

    A missing, oversized, partially written or corrupt file never raises: the
    last good copy is returned if there is one, else the fallback.
    """
    try:
        st = os.stat(path)
    except OSError:
        return fallback
    key = (st.st_mtime_ns, st.st_size)
    with _json_lock:
        cached = _json_cache.get(path)
    if cached and cached[0] == key:
        return cached[1]
    last_good = cached[1] if cached else fallback
    if st.st_size > MAX_JSON_BYTES:
        return last_good
    try:
        with open(path, "r", encoding="utf-8") as f:
            data = json.load(f)
    except (OSError, ValueError):
        return last_good
    with _json_lock:
        _json_cache[path] = (key, data)
    return data


def static_version(name):
    """Cache-busting token that only changes when the file itself changes."""
    try:
        return int(os.stat(os.path.join(STATIC_DIR, name)).st_mtime)
    except OSError:
        return 0


def setup_access_log():
    handler = logging.handlers.RotatingFileHandler(
        ACCESS_LOG, maxBytes=ACCESS_LOG_MAX_BYTES, backupCount=ACCESS_LOG_BACKUPS, encoding="utf-8"
    )
    handler.setFormatter(logging.Formatter("%(message)s"))
    _access_logger.addHandler(handler)


def _clean(value, limit):
    """Strip control/non-ASCII characters and truncate a value before logging."""
    return _UNPRINTABLE_RE.sub("?", str(value))[:limit]


def _is_loopback(addr):
    try:
        return ipaddress.ip_address(addr).is_loopback
    except ValueError:
        return False


def layout_page(title, active_path, last_time, tdt_time, tot_time, body_html):
    nav_items = [
        ("/", "Overview & Charts"),
        ("/pat", "PAT (0x0000)"),
        ("/pmt", "PMT & Codecs"),
        ("/nit", "NIT (0x0010)"),
        ("/sdt", "SDT (0x0011)"),
        ("/epg", "SI Now & Next (0x0012)"),
        ("/pids", "PID Map"),
        ("/about", "About"),
    ]
    nav_links = ""
    for href, label in nav_items:
        cls = "nav-link active" if href == active_path else "nav-link"
        nav_links += f'<a class="{cls}" href="{href}">{html.escape(label)}</a>'

    tdt_badge = ""
    if tdt_time:
        tdt_badge = f'<div class="timestamp" title="Time &amp; Date Table (PID 0x0014, table 0x70)">Time from TDT: <strong>{html.escape(tdt_time)}</strong></div>'

    tot_badge = ""
    if tot_time:
        tot_badge = f'<div class="timestamp" title="Time Offset Table (PID 0x0014, table 0x73)">TOT: <strong>{html.escape(tot_time)}</strong></div>'

    return f"""<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <meta http-equiv="refresh" content="120">
    <title>{html.escape(title)} — Winter Hill Monitor</title>
    <style>
        * {{ box-sizing: border-box; }}
        body {{ font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif; background: #f1f5f9; color: #0f172a; margin: 0; padding: 20px; -webkit-text-size-adjust: 100%; }}
        .container {{ max-width: 1280px; margin: auto; }}
        .header {{ background: #1e293b; color: white; padding: 18px 24px; border-radius: 10px 10px 0 0; display: flex; justify-content: space-between; align-items: center; flex-wrap: wrap; gap: 12px; }}
        .header h1 {{ margin: 0; font-size: 1.35rem; }}
        .header-badges {{ display: flex; align-items: center; gap: 8px; flex-wrap: wrap; }}
        .nav {{ background: #0f172a; padding: 0 16px; border-radius: 0 0 10px 10px; display: flex; flex-wrap: wrap; gap: 4px; }}
        .nav-link {{ color: #cbd5e1; text-decoration: none; padding: 11px 14px; font-size: 0.89rem; font-weight: 600; border-bottom: 3px solid transparent; white-space: nowrap; }}
        .nav-link:hover {{ color: white; background: #1e293b; }}
        .nav-link.active {{ color: #60a5fa; border-bottom-color: #3b82f6; }}
        .timestamp {{ background: #334155; padding: 7px 12px; border-radius: 6px; font-size: 0.84rem; }}
        .charts {{ display: grid; grid-template-columns: repeat(auto-fit, minmax(460px, 1fr)); gap: 20px; margin-top: 20px; }}
        .card {{ background: white; padding: 18px 20px; border-radius: 10px; box-shadow: 0 1px 3px rgba(0,0,0,0.08); margin-top: 20px; }}
        .charts .card {{ margin-top: 0; }}
        img {{ width: 100%; height: auto; border-radius: 6px; display: block; }}
        .table-wrap {{ width: 100%; overflow-x: auto; -webkit-overflow-scrolling: touch; }}
        table {{ width: 100%; border-collapse: collapse; margin-top: 10px; font-size: 0.9rem; }}
        th, td {{ padding: 9px 11px; text-align: left; border-bottom: 1px solid #e2e8f0; vertical-align: top; }}
        th {{ background: #f8fafc; font-weight: 600; color: #334155; white-space: nowrap; }}
        tr:hover {{ background: #f8fafc; }}
        details {{ border: 1px solid #e2e8f0; border-radius: 8px; margin-top: 10px; background: #ffffff; }}
        summary {{ padding: 12px 15px; font-weight: 600; cursor: pointer; background: #f8fafc; border-radius: 8px; display: flex; justify-content: space-between; align-items: center; gap: 10px; }}
        summary:hover {{ background: #f1f5f9; }}
        details[open] summary {{ border-bottom: 1px solid #e2e8f0; border-radius: 8px 8px 0 0; }}
        details.inline-priv {{ margin-top: 6px; border-color: #cbd5e1; }}
        details.inline-priv summary {{ padding: 8px 11px; font-size: 0.85rem; background: #eff6ff; color: #1d4ed8; }}
        details.inline-codec {{ margin-top: 8px; border-color: #cbd5e1; }}
        details.inline-codec summary {{ padding: 8px 11px; font-size: 0.85rem; background: #f0fdf4; color: #166534; }}
        .badge {{ display: inline-block; padding: 3px 8px; border-radius: 999px; font-size: 0.78rem; font-weight: 700; white-space: nowrap; }}
        .badge-ok {{ background: #dcfce7; color: #166534; }}
        .badge-err {{ background: #fee2e2; color: #991b1b; }}
        .mono {{ font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace; font-size: 0.85rem; }}
        .hex-box {{ background: #0f172a; color: #e2e8f0; padding: 8px 10px; border-radius: 6px; font-family: monospace; font-size: 0.82rem; word-break: break-all; margin-top: 6px; }}
        .codec-grid {{ display: grid; grid-template-columns: repeat(auto-fit, minmax(260px, 1fr)); gap: 12px; padding: 10px; }}
        .codec-box {{ border: 1px solid #e2e8f0; border-radius: 6px; padding: 10px; background: #f8fafc; font-size: 0.88rem; }}
        .about-section {{ line-height: 1.65; color: #1e293b; font-size: 0.96rem; }}
        .about-section h2 {{ color: #0f172a; border-bottom: 2px solid #e2e8f0; padding-bottom: 6px; margin-top: 24px; font-size: 1.18rem; }}
        .about-section h2:first-child {{ margin-top: 0; }}
        .about-section ul {{ padding-left: 20px; }}
        .about-section li {{ margin-bottom: 10px; }}
        .footer {{ margin-top: 24px; padding: 14px 20px; background: #ffffff; border-radius: 10px; box-shadow: 0 1px 3px rgba(0,0,0,0.06); display: flex; justify-content: space-between; align-items: center; flex-wrap: wrap; gap: 10px; font-size: 0.86rem; color: #475569; }}

        @media (max-width: 768px) {{
            body {{ padding: 8px; }}
            .header {{ padding: 14px; border-radius: 8px 8px 0 0; }}
            .header h1 {{ font-size: 1.18rem; }}
            .header-badges {{ width: 100%; }}
            .timestamp {{ font-size: 0.82rem; padding: 6px 10px; width: 100%; }}
            .nav {{ padding: 4px 8px; overflow-x: auto; flex-wrap: nowrap; -webkit-overflow-scrolling: touch; border-radius: 0 0 8px 8px; }}
            .nav-link {{ padding: 11px 12px; font-size: 0.9rem; }}
            .charts {{ grid-template-columns: 1fr; gap: 12px; margin-top: 12px; }}
            .card {{ padding: 14px 12px; margin-top: 12px; border-radius: 8px; }}
            summary {{ padding: 12px; font-size: 0.92rem; flex-direction: column; align-items: flex-start; gap: 4px; }}
            table {{ font-size: 0.88rem; }}
            th, td {{ padding: 8px 9px; }}
            .footer {{ padding: 12px; font-size: 0.84rem; }}
        }}
    </style>
</head>
<body>
<div class="container">
    <div class="header">
        <div>
            <h1>Winter Hill Transmitter Monitor</h1>
            <div style="font-size:0.84rem; color:#cbd5e1; margin-top:3px;">DVB-T / DVB-T2 RF Telemetry, Bitrate &amp; MPEG PSI/SI Analyzer</div>
        </div>
        <div class="header-badges">
            {tdt_badge}
            {tot_badge}
            <div class="timestamp">Last Scan: <strong>{html.escape(last_time)}</strong></div>
        </div>
    </div>
    <nav class="nav">{nav_links}</nav>
    {body_html}
    <footer class="footer">
        <div>Live UHF Reception &amp; PSI/SI Telemetry — Winter Hill Transmitting Station (UK)</div>
        <div>Automated 10-Minute Multiplex Sweep</div>
    </footer>
</div>
</body>
</html>"""


def page_overview():
    data = load_json(LATEST_JSON, {"last_scan_time": "No scan recorded yet", "tdt_time": None, "tot_time": None, "results": []})
    last_time = data.get("last_scan_time", "Unknown")
    results = data.get("results", [])

    mux_rows = ""
    mux_dropdowns = ""
    for r in results:
        badge = '<span class="badge badge-ok">LOCKED</span>' if r.get("locked") else '<span class="badge badge-err">NO LOCK</span>'
        sig = f"{r['signal_dbm']:.2f} dBm" if r.get("signal_dbm") is not None else "-"
        cn = f"{r['cn_db']:.2f} dB" if r.get("cn_db") is not None else "-"
        tot_mbps = f"{r.get('total_mbps', 0.0):.2f} Mbps" if r.get("locked") else "-"
        null_mbps = f"{r.get('null_mbps', 0.0):.2f} Mbps" if r.get("locked") else "-"

        mux_rows += f"""
        <tr>
            <td><strong>Ch {r['uhf']}</strong></td>
            <td>{html.escape(r['mux_name'])}</td>
            <td>{r['freq'] / 1e6:.0f} MHz</td>
            <td>{html.escape(r['system'])}</td>
            <td>{badge}</td>
            <td>{sig}</td>
            <td>{cn}</td>
            <td><strong>{tot_mbps}</strong></td>
            <td style="color:#475569;">{null_mbps}</td>
            <td class="mono">{html.escape(str(r.get('post_ber', 'N/A')))}</td>
            <td>{r.get('ucb', 0)}</td>
        </tr>"""

        channels = r.get("channels", [])
        inner_rows = ""
        for ch in channels:
            sid_hex = f"0x{ch['sid']:04X}" if ch.get("sid") is not None else "-"
            kbps = ch.get("kbps", 0.0)
            mbps = ch.get("mbps", 0.0)
            rate_str = f"<strong>{mbps:.2f} Mbps</strong> ({kbps:.0f} kbps)" if kbps > 0 else "-"
            inner_rows += f"""
            <tr>
                <td><strong>{html.escape(str(ch.get('lcn_display', '-')))}</strong></td>
                <td><strong>{html.escape(ch.get('name', ''))}</strong></td>
                <td>{html.escape(ch.get('provider', '-'))}</td>
                <td>{rate_str}</td>
                <td class="mono">{ch.get('sid', '-')} ({sid_hex})</td>
            </tr>"""
        if not inner_rows:
            inner_rows = '<tr><td colspan="5" style="color:#64748b;">No services locked on this multiplex.</td></tr>'

        mux_dropdowns += f"""
        <details>
            <summary>
                <span>Ch {r['uhf']} — {html.escape(r['mux_name'])} ({r['freq']/1e6:.0f} MHz, {html.escape(r['system'])}) — Mux Rate: {tot_mbps}</span>
                <span style="color:#475569; font-size:0.85rem;">{len(channels)} Services &#9662;</span>
            </summary>
            <div style="padding:10px 12px;" class="table-wrap">
                <table>
                    <thead>
                        <tr>
                            <th>LCN</th>
                            <th>Channel / Service Name</th>
                            <th>Operator</th>
                            <th>A/V Bitrate</th>
                            <th>Service ID</th>
                        </tr>
                    </thead>
                    <tbody>{inner_rows}</tbody>
                </table>
            </div>
        </details>"""

    body = f"""
    <div class="charts">
        <div class="card"><img src="/static/signal_chart.png?t={static_version('signal_chart.png')}" alt="Signal dBm Bar Chart"></div>
        <div class="card"><img src="/static/cn_chart.png?t={static_version('cn_chart.png')}" alt="C/N Bar Chart"></div>
    </div>

    <div class="card">
        <h2 style="margin-top:0; font-size:1.12rem;">Multiplex RF, Bitrate &amp; Error Rate Summary</h2>
        <div class="table-wrap">
            <table>
                <thead>
                    <tr>
                        <th>UHF Ch</th><th>Multiplex</th><th>Frequency</th><th>Standard</th>
                        <th>Status</th><th>Signal (dBm)</th><th>C/N (dB)</th>
                        <th>Mux Bitrate</th><th>Null Stuffing</th><th>Post-BER</th><th>UCB</th>
                    </tr>
                </thead>
                <tbody>{mux_rows}</tbody>
            </table>
        </div>
    </div>

    <div class="card">
        <h2 style="margin-top:0; font-size:1.12rem;">Discovered Logical Channel Numbers, Bitrates &amp; Services</h2>
        {mux_dropdowns}
    </div>"""
    return layout_page("Overview", "/", last_time, data.get("tdt_time"), data.get("tot_time"), body)


def page_pat():
    psi = load_json(PSI_SI_JSON, {"last_scan_time": "No scan recorded yet", "tdt_time": None, "tot_time": None, "muxes": []})
    sections = ""
    for m in psi.get("muxes", []):
        rows = ""
        for p in m.get("pat", []):
            rows += f"""
            <tr>
                <td class="mono">{p['ts_id']} (0x{p['ts_id']:04X})</td>
                <td class="mono">{p['program_number']} (0x{p['program_number']:04X})</td>
                <td><strong>{html.escape(p['service_name'])}</strong></td>
                <td>{html.escape(p.get('provider', '-'))}</td>
                <td class="mono">{p['pmt_pid']} ({p['pmt_pid_hex']})</td>
            </tr>"""
        if not rows:
            rows = '<tr><td colspan="5" style="color:#64748b;">No PAT captured (multiplex not locked).</td></tr>'

        sections += f"""
        <details>
            <summary>
                <span>Ch {m['uhf']} — {html.escape(m['mux_name'])} ({m['freq']/1e6:.0f} MHz)</span>
                <span style="color:#475569; font-size:0.85rem;">{len(m.get('pat', []))} Programs &#9662;</span>
            </summary>
            <div style="padding:10px 12px;" class="table-wrap">
                <table>
                    <thead><tr><th>TS ID</th><th>Program (SID)</th><th>Mapped Service</th><th>Operator</th><th>PMT / NIT PID</th></tr></thead>
                    <tbody>{rows}</tbody>
                </table>
            </div>
        </details>"""

    body = f"""<div class="card"><h2 style="margin-top:0; font-size:1.15rem;">Program Association Table (PAT — PID 0x0000)</h2>{sections}</div>"""
    return layout_page("PAT Table", "/pat", psi.get("last_scan_time", "Unknown"), psi.get("tdt_time"), psi.get("tot_time"), body)


def render_private_tables_html(tables):
    if not tables:
        return '<div style="padding:8px; color:#64748b; font-size:0.85rem;">No complete section headers captured in sample window.</div>'
    blocks = ""
    for t in tables:
        strs_html = ""
        if t.get("strings"):
            items = "".join(f"<li><code>{html.escape(s)}</code></li>" for s in t["strings"])
            strs_html = f'<div style="margin-top:4px;"><strong>Decoded Text / URLs:</strong><ul style="margin:4px 0; padding-left:20px;">{items}</ul></div>'
        blocks += f"""
        <div style="border-top:1px solid #e2e8f0; padding:8px 10px; font-size:0.85rem;">
            <div><strong>{html.escape(t['table_name'])}</strong> (Table ID <span class="mono">{html.escape(t['table_id_hex'])}</span>, {t['length']} bytes)</div>
            {strs_html}
            <div class="hex-box">{html.escape(t['hex_preview'])}</div>
        </div>"""
    return blocks


def render_codecs_html(codecs):
    if not codecs:
        return '<div style="padding:10px; color:#64748b; font-size:0.85rem;">No audio/video elementary frame headers decoded in this sample window.</div>'
    cards = ""
    for idx, c in enumerate(codecs):
        kv_rows = ""
        for k, v in c.get("details", {}).items():
            kv_rows += f"<div><span style='color:#475569;'>{html.escape(k)}:</span> <strong>{html.escape(str(v))}</strong></div>"
        cards += f"""
        <div class="codec-box">
            <div style="font-weight:700; color:#0f172a; margin-bottom:6px; border-bottom:1px solid #cbd5e1; padding-bottom:4px;">
                Stream {idx} — {html.escape(c['type'])} (PID <span class="mono">{c['pid']} / {c['pid_hex']}</span>)
            </div>
            {kv_rows}
        </div>"""
    return f'<div class="codec-grid">{cards}</div>'


def page_pmt():
    psi = load_json(PSI_SI_JSON, {"last_scan_time": "No scan recorded yet", "tdt_time": None, "tot_time": None, "muxes": []})
    sections = ""
    for m in psi.get("muxes", []):
        # Decoded private sections are stored once per PID (not copied into every stream).
        priv_by_pid = {p.get("pid"): p.get("tables", []) for p in m.get("private_sections", [])}
        pmt_cards = ""
        for pmt in m.get("pmt", []):
            s_rows = ""
            for st in pmt.get("streams", []):
                desc_html = html.escape(st["description"])
                if st.get("stream_type") == 0x05:
                    priv_tables = st.get("private_decoded") or priv_by_pid.get(st.get("es_pid"), [])
                    priv_body = render_private_tables_html(priv_tables)
                    desc_html += f"""
                    <details class="inline-priv">
                        <summary>Inspect Private Section ({len(priv_tables)} table(s)) &#9662;</summary>
                        {priv_body}
                    </details>"""

                s_rows += f"""
                <tr>
                    <td class="mono">{st['es_pid']} ({st['es_pid_hex']})</td>
                    <td class="mono">{st['stream_type_hex']}</td>
                    <td>{desc_html}</td>
                    <td>{html.escape(st['language'])}</td>
                    <td><strong>{st.get('kbps', 0.0):.1f} kbps</strong></td>
                </tr>"""
            tot_k = pmt.get("total_kbps", 0.0)
            codecs = pmt.get("codecs", [])
            codec_dropdown = f"""
            <details class="inline-codec">
                <summary>Codec Details ({len(codecs)} stream(s)) &#9662;</summary>
                {render_codecs_html(codecs)}
            </details>"""

            pmt_cards += f"""
            <div style="border:1px solid #cbd5e1; border-radius:6px; padding:10px 12px; margin-bottom:12px;">
                <div style="font-weight:700; color:#1e293b; margin-bottom:6px; line-height:1.45;">
                    {html.escape(pmt['service_name'])} <span style="font-weight:normal; color:#475569;">({html.escape(pmt.get('provider', '-'))})</span> — SID {pmt['program_number']} | A/V Bitrate: <span style="color:#2563eb;">{tot_k/1000.0:.2f} Mbps ({tot_k:.0f} kbps)</span> | PMT: <span class="mono">{pmt['pmt_pid_hex']}</span> | PCR: <span class="mono">{pmt['pcr_pid_hex']}</span>
                </div>
                <div class="table-wrap">
                    <table>
                        <thead><tr><th>ES PID</th><th>Type</th><th>Component Description</th><th>Lang</th><th>Bitrate</th></tr></thead>
                        <tbody>{s_rows}</tbody>
                    </table>
                </div>
                {codec_dropdown}
            </div>"""
        if not pmt_cards:
            pmt_cards = '<p style="color:#64748b;">No PMT sections captured for this multiplex.</p>'

        sections += f"""
        <details>
            <summary>
                <span>Ch {m['uhf']} — {html.escape(m['mux_name'])} ({m['freq']/1e6:.0f} MHz) — Mux Total: {m.get('total_mbps', 0.0):.2f} Mbps</span>
                <span style="color:#475569; font-size:0.85rem;">{len(m.get('pmt', []))} Program Maps &#9662;</span>
            </summary>
            <div style="padding:10px 12px;">{pmt_cards}</div>
        </details>"""

    body = f"""<div class="card"><h2 style="margin-top:0; font-size:1.15rem;">Program Map Tables (PMT — Elementary Streams, Codecs &amp; Private Sections)</h2>{sections}</div>"""
    return layout_page("PMT & Codecs", "/pmt", psi.get("last_scan_time", "Unknown"), psi.get("tdt_time"), psi.get("tot_time"), body)


def page_nit():
    psi = load_json(PSI_SI_JSON, {"last_scan_time": "No scan recorded yet", "tdt_time": None, "tot_time": None, "muxes": []})
    sections = ""
    for m in psi.get("muxes", []):
        nit = m.get("nit", {})
        net_name = html.escape(nit.get("network_name") or "Unknown")
        net_id = nit.get("network_id")
        net_id_str = f"{net_id} (0x{net_id:04X})" if net_id is not None else "-"

        ts_rows = ""
        for t in nit.get("transports", []):
            ts_rows += f"""
            <tr>
                <td>{html.escape(t['scope'])}</td>
                <td class="mono">{t['ts_id']} (0x{t['ts_id']:04X})</td>
                <td class="mono">{t['orig_net_id']} (0x{t['orig_net_id']:04X})</td>
                <td>{html.escape(t['frequency'])}</td>
                <td>{html.escape(t['bandwidth'])}</td>
                <td>{html.escape(t['constellation'])}</td>
                <td><strong>{html.escape(t.get('guard_interval', '-'))}</strong></td>
                <td><strong>{html.escape(t.get('code_rate', '-'))}</strong></td>
            </tr>"""
        if not ts_rows:
            ts_rows = '<tr><td colspan="8" style="color:#64748b;">No NIT transport descriptors captured.</td></tr>'

        lcn_rows = ""
        for l_item in nit.get("lcns", []):
            vis_str = "Visible" if l_item.get("visible", True) else "Hidden"
            lcn_rows += f"""
            <tr>
                <td><strong>{l_item['lcn']}</strong></td>
                <td>{html.escape(l_item['service_name'])}</td>
                <td>{html.escape(l_item.get('provider', '-'))}</td>
                <td class="mono">{l_item['service_id']} (0x{l_item['service_id']:04X})</td>
                <td class="mono">{l_item['ts_id']}</td>
                <td>{vis_str}</td>
            </tr>"""
        if not lcn_rows:
            lcn_rows = '<tr><td colspan="6" style="color:#64748b;">No LCN descriptors (0x83) captured.</td></tr>'

        sections += f"""
        <details>
            <summary>
                <span>Ch {m['uhf']} — {html.escape(m['mux_name'])} | Network: {net_name} (ID: {net_id_str})</span>
                <span style="color:#475569; font-size:0.85rem;">{len(nit.get('lcns', []))} LCN Entries &#9662;</span>
            </summary>
            <div style="padding:10px 12px;">
                <h3 style="margin:4px 0 8px 0; font-size:0.98rem;">Transport Stream &amp; OFDM Delivery Parameters (PID 0x0010)</h3>
                <div class="table-wrap">
                    <table>
                        <thead>
                            <tr>
                                <th>Scope</th><th>TS ID</th><th>Orig Net ID</th><th>RF Frequency</th>
                                <th>Bandwidth</th><th>Modulation</th><th>Guard Interval</th><th>Code Rate</th>
                            </tr>
                        </thead>
                        <tbody>{ts_rows}</tbody>
                    </table>
                </div>
                <h3 style="margin:18px 0 8px 0; font-size:0.98rem;">UK Logical Channel Number Descriptor (0x83)</h3>
                <div class="table-wrap">
                    <table>
                        <thead><tr><th>LCN</th><th>Service Name</th><th>Operator</th><th>Service ID</th><th>TS ID</th><th>Visibility</th></tr></thead>
                        <tbody>{lcn_rows}</tbody>
                    </table>
                </div>
            </div>
        </details>"""

    body = f"""<div class="card"><h2 style="margin-top:0; font-size:1.15rem;">Network Information Table (NIT — PID 0x0010)</h2>{sections}</div>"""
    return layout_page("NIT Table", "/nit", psi.get("last_scan_time", "Unknown"), psi.get("tdt_time"), psi.get("tot_time"), body)


def page_sdt():
    psi = load_json(PSI_SI_JSON, {"last_scan_time": "No scan recorded yet", "tdt_time": None, "tot_time": None, "muxes": []})
    sections = ""
    for m in psi.get("muxes", []):
        rows = ""
        for s in m.get("sdt", []):
            rows += f"""
            <tr>
                <td>{html.escape(s['scope'])}</td>
                <td class="mono">{s['ts_id']} (0x{s['ts_id']:04X})</td>
                <td class="mono">{s['service_id']} (0x{s['service_id']:04X})</td>
                <td><strong>{html.escape(s['service_name'])}</strong></td>
                <td>{html.escape(s['provider'])}</td>
                <td>{html.escape(s['service_type'])}</td>
                <td>{html.escape(s['running_status'])}</td>
                <td class="mono">{html.escape(s['eit_flags'])}</td>
                <td>{html.escape(s['scrambled'])}</td>
            </tr>"""
        if not rows:
            rows = '<tr><td colspan="9" style="color:#64748b;">No SDT sections captured for this multiplex.</td></tr>'

        sections += f"""
        <details>
            <summary>
                <span>Ch {m['uhf']} — {html.escape(m['mux_name'])} ({m['freq']/1e6:.0f} MHz)</span>
                <span style="color:#475569; font-size:0.85rem;">{len(m.get('sdt', []))} SDT Entries &#9662;</span>
            </summary>
            <div style="padding:10px 12px;" class="table-wrap">
                <table>
                    <thead>
                        <tr>
                            <th>Table</th><th>TS ID</th><th>Service ID</th><th>Service Name</th>
                            <th>Provider / Operator</th><th>Type</th><th>Status</th><th>EIT</th><th>CA</th>
                        </tr>
                    </thead>
                    <tbody>{rows}</tbody>
                </table>
            </div>
        </details>"""

    body = f"""<div class="card"><h2 style="margin-top:0; font-size:1.15rem;">Service Description Table (SDT — PID 0x0011, Descriptor 0x48)</h2>{sections}</div>"""
    return layout_page("SDT Table", "/sdt", psi.get("last_scan_time", "Unknown"), psi.get("tdt_time"), psi.get("tot_time"), body)


def page_epg():
    psi = load_json(PSI_SI_JSON, {"last_scan_time": "No scan recorded yet", "tdt_time": None, "tot_time": None, "muxes": []})
    sections = ""
    for m in psi.get("muxes", []):
        rows = ""
        for item in m.get("epg", []):
            now_ev = item.get("now") or {}
            nxt_ev = item.get("next") or {}
            now_html = (
                f"<strong>{html.escape(now_ev.get('title', '-'))}</strong><br>"
                f"<span style='font-size:0.82rem; color:#475569;'>{html.escape(now_ev.get('start', ''))} ({html.escape(now_ev.get('duration', ''))})</span><br>"
                f"<span style='font-size:0.84rem; color:#334155;'>{html.escape(now_ev.get('synopsis', ''))}</span>"
                if now_ev else "<span style='color:#94a3b8;'>No data</span>"
            )
            nxt_html = (
                f"<strong>{html.escape(nxt_ev.get('title', '-'))}</strong><br>"
                f"<span style='font-size:0.82rem; color:#475569;'>{html.escape(nxt_ev.get('start', ''))} ({html.escape(nxt_ev.get('duration', ''))})</span><br>"
                f"<span style='font-size:0.84rem; color:#334155;'>{html.escape(nxt_ev.get('synopsis', ''))}</span>"
                if nxt_ev else "<span style='color:#94a3b8;'>No data</span>"
            )
            rows += f"""
            <tr>
                <td><strong>{html.escape(str(item.get('lcn_display', '-')))}</strong></td>
                <td><strong>{html.escape(item.get('service_name', ''))}</strong></td>
                <td style="min-width:210px;">{now_html}</td>
                <td style="min-width:210px;">{nxt_html}</td>
            </tr>"""
        if not rows:
            rows = '<tr><td colspan="4" style="color:#64748b;">No EIT Present/Following (PID 0x0012) events captured.</td></tr>'

        sections += f"""
        <details>
            <summary>
                <span>Ch {m['uhf']} — {html.escape(m['mux_name'])} ({m['freq']/1e6:.0f} MHz)</span>
                <span style="color:#475569; font-size:0.85rem;">{len(m.get('epg', []))} Services &#9662;</span>
            </summary>
            <div style="padding:10px 12px;" class="table-wrap">
                <table>
                    <thead><tr><th>LCN</th><th>Service</th><th>NOW (Present Event)</th><th>NEXT (Following Event)</th></tr></thead>
                    <tbody>{rows}</tbody>
                </table>
            </div>
        </details>"""

    body = f"""<div class="card"><h2 style="margin-top:0; font-size:1.15rem;">Service Information (SI) — EIT Now &amp; Next (PID 0x0012)</h2>{sections}</div>"""
    return layout_page("SI Now & Next", "/epg", psi.get("last_scan_time", "Unknown"), psi.get("tdt_time"), psi.get("tot_time"), body)


def page_pids():
    psi = load_json(PSI_SI_JSON, {"last_scan_time": "No scan recorded yet", "tdt_time": None, "tot_time": None, "muxes": []})
    sections = ""
    for m in psi.get("muxes", []):
        rows = ""
        for p in m.get("pids", []):
            rows += f"""
            <tr>
                <td class="mono"><strong>{p['pid']} ({p['pid_hex']})</strong></td>
                <td>{p['packets']:,}</td>
                <td><strong>{p.get('kbps', 0.0):.1f} kbps</strong></td>
                <td>{p['share_pct']:.2f}%</td>
                <td>{html.escape(p['role'])}</td>
            </tr>"""
        if not rows:
            rows = '<tr><td colspan="5" style="color:#64748b;">No transport stream packets captured.</td></tr>'

        sections += f"""
        <details>
            <summary>
                <span>Ch {m['uhf']} — {html.escape(m['mux_name'])} ({m['freq']/1e6:.0f} MHz) — Total: {m.get('total_mbps', 0.0):.2f} Mbps (Null: {m.get('null_mbps', 0.0):.2f} Mbps)</span>
                <span style="color:#475569; font-size:0.85rem;">{len(m.get('pids', []))} Active PIDs &#9662;</span>
            </summary>
            <div style="padding:10px 12px;" class="table-wrap">
                <table>
                    <thead><tr><th>PID (Dec / Hex)</th><th>Packets</th><th>Bitrate</th><th>Share</th><th>Identified Function / Elementary Stream</th></tr></thead>
                    <tbody>{rows}</tbody>
                </table>
            </div>
        </details>"""

    body = f"""<div class="card"><h2 style="margin-top:0; font-size:1.15rem;">Transport Stream PID Allocation &amp; Bitrates</h2>{sections}</div>"""
    return layout_page("PID Map", "/pids", psi.get("last_scan_time", "Unknown"), psi.get("tdt_time"), psi.get("tot_time"), body)


def page_about():
    data = load_json(LATEST_JSON, {"last_scan_time": "No scan recorded yet", "tdt_time": None, "tot_time": None})
    body = """
    <div class="card about-section">
        <h2>System Architecture &amp; How It Works</h2>
        <p>
            This monitoring station continuously tracks live UHF DVB-T and DVB-T2 multiplexes broadcast from the <strong>Winter Hill Transmitting Station</strong> (Lancashire, UK). It runs autonomously on a <strong>Raspberry Pi 5</strong> running <strong>Raspberry Pi OS Lite (64-bit, Debian 13 Trixie, Linux 6.18)</strong>, fitted with an NVMe SSD and an official <strong>Raspberry Pi TV HAT</strong> (built around the Sony CXD2880 silicon demodulator, interfaced over the Pi's 50 MHz SPI bus).
        </p>
        <p>
            Every 10 minutes, a scheduled background scanner sweeps all 7 active Winter Hill UHF channels (<code>Ch 29 COM4</code>, <code>Ch 31 COM5</code>, <code>Ch 32 BBC A</code>, <code>Ch 34 D3&amp;4</code>, <code>Ch 35 BBC B HD</code>, <code>Ch 37 COM6</code>, and <code>Ch 40 Local TV</code>). For each multiplex, the system locks the RF carrier, samples physical-layer signal quality, captures a raw 188-byte MPEG-2 Transport Stream slice, parses the broadcast PSI/SI tables, probes elementary audio/video stream codecs, and updates the live web dashboard and hourly historical logs.
        </p>

        <h2>Core Components &amp; Software Toolchain</h2>
        <ul>
            <li>
                <strong><code>channels.conf</code> (DVBv5 Tuning &amp; Service Reference File):</strong>
                Generated initially using <code>dvbv5-scan</code> against the UK Winter Hill transmitter profile. It stores the exact RF centre frequencies (in Hz), delivery systems (<code>DVB-T</code> vs. <code>DVB-T2</code>), modulation parameters, and discovered Service IDs (<code>SID</code>) for every TV and radio channel, giving the scanner a fast, deterministic lookup table for tuning each multiplex.
            </li>
            <li>
                <strong><code>dvb-tools</code> (<code>dvbv5-scan</code>, <code>dvbv5-zap</code>, <code>dvb-fe-tool</code>):</strong>
                The official LinuxTV DVBv5 command-line utility suite (<code>libdvbv5</code>) that communicates directly with the kernel's <code>/dev/dvb/adapter0</code> frontend and demux drivers:
                <ul>
                    <li><code>dvbv5-scan</code>: Used during initial setup to sweep Winter Hill's UHF frequencies and build <code>channels.conf</code>.</li>
                    <li><code>dvbv5-zap</code>: Tunes the Sony CXD2880 demodulator to each multiplex frequency and opens the full hardware transport stream demux (<code>/dev/dvb/adapter0/dvr0</code>) in passive full-TS mode (<code>-P -r</code>) so the entire multiplex—not just a single channel—can be captured.</li>
                    <li><code>dvb-fe-tool</code>: Queries the demodulator's frontend status registers (<code>--femon</code>) once locked to record live RF <strong>Signal Level (dBm)</strong>, <strong>Carrier-to-Noise Ratio (C/N in dB)</strong>, <strong>Pre/Post-Viterbi/LDPC Bit Error Rates (BER)</strong>, and <strong>Uncorrected Blocks (UCB)</strong>.</li>
                </ul>
            </li>
            <li>
                <strong>Custom Python 3 Telemetry &amp; PSI/SI Parser (<code>scanner.py</code> &amp; <code>matplotlib</code>):</strong>
                Reads a raw <code>.ts</code> capture (8.5 seconds by default, set by <code>WINTERHILL_CAPTURE_SECONDS</code>) from <code>dvr0</code> per multiplex and synchronizes on <code>0x47</code> 188-byte packet boundaries:
                <ul>
                    <li><strong>Bitrate Metering:</strong> Counts packets per PID over a monotonic clock window to calculate exact total multiplex capacity (Mbps), <code>0x1FFF</code> null-packet stuffing headroom, and individual A/V service bitrates (isolating audio/video elementary streams from shared MHEG/DSM-CC carousels).</li>
                    <li><strong>PSI/SI Section Reassembly:</strong> Reconstructs multi-packet MPEG sections to decode the <strong>PAT (<code>0x0000</code>)</strong>, <strong>PMT</strong>, <strong>NIT (<code>0x0010</code> — frequencies, guard intervals, code rates, and UK LCNs)</strong>, <strong>SDT (<code>0x0011</code> — service names, providers, and running status)</strong>, <strong>EIT Now &amp; Next (<code>0x0012</code> — including UK Freeview HD <code>0x1F</code> context-dependent Huffman EPG decompression via <code>freesat_huffman_tables.py</code>)</strong>, <strong>TDT/TOT (<code>0x0014</code> — UTC and UK local time offsets)</strong>, and <strong>Private Sections (<code>0x05</code> — HbbTV AIT URLs &amp; signaling)</strong>.</li>
                    <li><strong>Telemetry Rendering &amp; Storage:</strong> Generates updated RF Signal and C/N bar charts via <code>matplotlib</code>, serves live JSON snapshots to the dashboard, and appends hourly baseline records to SQLite (<code>winterhill.db</code>) and CSV (<code>winterhill_history.csv</code>).</li>
                </ul>
            </li>
            <li>
                <strong><code>ffprobe</code> (FFmpeg Media Analyzer):</strong>
                Inspects the captured transport stream slice to extract deep elementary-stream metadata—reporting exact video codecs (<code>MPEG-2</code> / <code>H.264 AVC</code>), profiles/levels, resolutions (<code>1920x1080</code>, <code>720x576</code>), frame rates, pixel formats, and audio sample rates/channel layouts.
            </li>
            <li>
                <strong>Diagnostic &amp; Reference DVB Toolkits (<code>dvbsnoop</code> &amp; <code>TSDuck</code>):</strong>
                Used alongside development for low-level protocol verification and hex/descriptor validation:
                <ul>
                    <li><code>dvbsnoop</code>: A classic Linux DVB/MPEG stream analyzer used to inspect raw PSI/SI section headers, descriptor tags, and PES packets in human-readable hex/text trees during parser development.</li>
                    <li><code>TSDuck</code> (<code>tsp</code> / <code>tstables</code>): An open-source broadcast transport stream toolkit used as an engineering reference for verifying UK D-Book descriptor layouts, PID continuity, and carousel repetition intervals.</li>
                </ul>
            </li>
            <li>
                <strong>Python HTTP Dashboard &amp; Cloudflare Tunnel:</strong>
                A lightweight, dependency-free Python web server (<code>web_server.py</code>) renders the multi-tab interface and serves live data over an encrypted outbound <strong>Cloudflare Tunnel</strong>, keeping the host Raspberry Pi completely isolated with zero open inbound router ports.
            </li>
            <li>
                <strong>Source Code &amp; Documentation:</strong>
                Full project code and architecture notes are published on GitHub at <a href="https://github.com/petew-uk/winterhill-monitor" target="_blank" rel="noopener">github.com/petew-uk/winterhill-monitor</a>.
            </li>
        </ul>
    </div>"""
    return layout_page("About", "/about", data.get("last_scan_time", "Unknown"), data.get("tdt_time"), data.get("tot_time"), body)


ROUTES = {
    "/": page_overview,
    "/pat": page_pat,
    "/pmt": page_pmt,
    "/nit": page_nit,
    "/sdt": page_sdt,
    "/epg": page_epg,
    "/pids": page_pids,
    "/about": page_about,
}


class MonitorHandler(BaseHTTPRequestHandler):
    # Drop connections that stall instead of blocking a worker forever.
    timeout = 10

    def _send_body(self, status, content_type, body, cache_control=None):
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        if cache_control:
            self.send_header("Cache-Control", cache_control)
        for name, value in SECURITY_HEADERS.items():
            self.send_header(name, value)
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        try:
            self._handle_get()
        except Exception as exc:
            print(f"Error serving {_clean(self.path, 200)}: {exc!r}", file=sys.stderr)
            try:
                self.send_error(503)
            except Exception:
                pass

    def _handle_get(self):
        path = self.path.split("?")[0]
        if path == "/robots.txt":
            self._send_body(200, "text/plain; charset=utf-8", b"User-agent: *\nDisallow: /\n")
            return

        if path in ROUTES:
            content = ROUTES[path]().encode("utf-8")
            self._send_body(200, "text/html; charset=utf-8", content, cache_control="no-cache")
            return

        if path.startswith("/static/"):
            name = path[len("/static/"):]
            if name in STATIC_FILES:
                try:
                    with open(os.path.join(STATIC_DIR, name), "rb") as f:
                        img = f.read()
                except OSError:
                    img = None
                if img is not None:
                    self._send_body(200, "image/png", img, cache_control="public, max-age=60")
                    return

        self.send_error(404)

    def log_message(self, format, *args):
        if not _access_logger.handlers:
            return
        try:
            ts = datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S")
            peer = self.client_address[0]
            client_ip, country = peer, "LAN"
            headers = getattr(self, "headers", None)
            # Only trust Cloudflare's headers when the request came from the local tunnel daemon.
            if headers is not None and _is_loopback(peer):
                client_ip = headers.get("CF-Connecting-IP", peer)
                country = headers.get("CF-IPCountry", "LAN")
            _access_logger.info(
                "[%s] %s (%s) %s %s",
                ts,
                _clean(client_ip, 64),
                _clean(country, 8),
                _clean(getattr(self, "command", "-"), 16),
                _clean(getattr(self, "path", "-"), 512),
            )
        except Exception:
            pass


if __name__ == "__main__":
    setup_access_log()
    server = ThreadingHTTPServer((BIND_HOST, BIND_PORT), MonitorHandler)
    print(f"Winter Hill Monitor Webpage running on http://{BIND_HOST}:{BIND_PORT}")
    server.serve_forever()
