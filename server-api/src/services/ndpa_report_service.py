"""
NDPA Compliance Report Service - Red & White Theme
"""
from datetime import datetime
from sqlalchemy import text
from sqlalchemy.orm import Session

NDPA_CONTROLS = [
    {"id":"NDPA-3.1","title":"Data Security — Endpoint Protection",
     "requirement":"Organizations shall implement appropriate technical measures to protect personal data, including endpoint security controls on all devices that process or store personal data.",
     "checks":["disk_encryption","firewall","auto_updates"]},
    {"id":"NDPA-3.2","title":"Access Control",
     "requirement":"Organizations shall restrict access to personal data to authorized personnel only, through password policies, screen lock, and access management.",
     "checks":["password_policy","screen_lock","rdp_disabled"]},
    {"id":"NDPA-3.3","title":"Vulnerability Management",
     "requirement":"Organizations shall maintain a process for identifying and remediating known vulnerabilities in software used to process personal data.",
     "checks":["vulnerability_scan","patch_management"]},
    {"id":"NDPA-3.4","title":"Software Lifecycle Management",
     "requirement":"Organizations shall ensure that software which has reached end-of-life and no longer receives security updates is not used to process personal data.",
     "checks":["eol_detection"]},
    {"id":"NDPA-4.1","title":"Incident Detection and Response",
     "requirement":"Organizations shall implement mechanisms to detect security incidents and respond promptly to minimize impact on personal data.",
     "checks":["findings_open","findings_critical"]},
    {"id":"NDPA-5.1","title":"Data Processor Oversight",
     "requirement":"Where data processors (third-party software) are used, organizations shall ensure they meet minimum security standards.",
     "checks":["software_inventory"]},
]

def _status_badge(s):
    styles = {
        "COMPLIANT":           "background:#e8f5ee;color:#1a7a4a;border:1px solid rgba(26,122,74,0.3)",
        "PARTIALLY_COMPLIANT": "background:#fef3cd;color:#b45309;border:1px solid rgba(180,83,9,0.3)",
        "NON_COMPLIANT":       "background:#f5e6e9;color:#c8102e;border:1px solid rgba(200,16,46,0.3)",
        "UNKNOWN":             "background:#f0ebe5;color:#7a7268;border:1px solid #e8e3de",
    }
    st = styles.get(s, styles["UNKNOWN"])
    return f'<span style="{st};padding:3px 12px;border-radius:4px;font-size:11px;font-weight:700;font-family:DM Mono,monospace">{s}</span>'

def _sev_badge(s):
    styles = {
        "CRITICAL":"background:#f5e6e9;color:#9b0a22;border:1px solid rgba(155,10,34,0.3)",
        "HIGH":"background:#f5e6e9;color:#c8102e;border:1px solid rgba(200,16,46,0.3)",
        "MEDIUM":"background:#fef3cd;color:#b45309;border:1px solid rgba(180,83,9,0.3)",
        "LOW":"background:#eff6ff;color:#1d4ed8;border:1px solid rgba(29,78,216,0.3)",
        "INFO":"background:#f0ebe5;color:#7a7268;border:1px solid #e8e3de",
    }
    st = styles.get(s, styles["INFO"])
    return f'<span style="{st};padding:2px 8px;border-radius:3px;font-size:10px;font-weight:700;font-family:DM Mono,monospace">{s}</span>'

def generate_ndpa_report(db: Session, device_id: str | None = None, group_id: str | None = None) -> str:
    now = datetime.utcnow()

    if device_id:
        device_filter = "WHERE d.device_id = :did"
        params = {"did": device_id}
    elif group_id:
        device_filter = "WHERE d.group_id = :gid"
        params = {"gid": group_id}
    else:
        device_filter = ""
        params = {}

    findings_filter = ""
    if device_id:
        findings_filter = "WHERE f.device_id = :did"
    elif group_id:
        findings_filter = "WHERE d.group_id = :gid"

    devices = db.execute(text(f"""
        SELECT d.device_id, d.hostname, d.os_version, d.status, d.last_seen,
               dcs.overall_status
        FROM devices d
        LEFT JOIN device_compliance_state dcs ON d.device_id = dcs.device_id
        {device_filter} ORDER BY d.hostname
    """), params).fetchall()

    findings_all = db.execute(text(f"""
        SELECT f.finding_id, f.device_id, d.hostname, f.cve, f.severity,
               f.title, f.state, f.created_at
        FROM findings f
        JOIN devices d ON f.device_id = d.device_id
        {findings_filter} ORDER BY f.severity, f.created_at DESC
    """), params).fetchall()

    open_f     = [f for f in findings_all if f[6] == "OPEN"]
    critical_f = [f for f in open_f if f[4] == "CRITICAL"]
    resolved_f = [f for f in findings_all if f[6] == "RESOLVED"]
    eol_f      = [f for f in findings_all if f[3] == "EOL"]

    total   = len(devices)
    comp    = sum(1 for d in devices if d[5] == "COMPLIANT")
    rate    = round((comp / total * 100) if total else 0)

    def ctrl_status(c):
        if "findings_critical" in c["checks"] and critical_f: return "NON_COMPLIANT"
        if "findings_open" in c["checks"] and len(open_f) > 5: return "PARTIALLY_COMPLIANT"
        if "eol_detection" in c["checks"] and eol_f: return "NON_COMPLIANT"
        if "vulnerability_scan" in c["checks"]:
            if critical_f: return "NON_COMPLIANT"
            if open_f: return "PARTIALLY_COMPLIANT"
        if not total: return "UNKNOWN"
        if comp == total: return "COMPLIANT"
        if comp == 0: return "NON_COMPLIANT"
        return "PARTIALLY_COMPLIANT"

    border_colors = {"COMPLIANT":"#1a7a4a","PARTIALLY_COMPLIANT":"#b45309","NON_COMPLIANT":"#c8102e","UNKNOWN":"#d4cdc6"}

    controls_html = ""
    overall_statuses = []
    for c in NDPA_CONTROLS:
        st = ctrl_status(c)
        overall_statuses.append(st)
        bc = border_colors.get(st, "#d4cdc6")
        controls_html += f"""<div style="background:white;border:1px solid #e8e3de;border-left:4px solid {bc};border-radius:8px;padding:18px 20px;margin-bottom:12px">
          <div style="display:flex;justify-content:space-between;align-items:center;margin-bottom:8px">
            <div style="display:flex;align-items:center;gap:10px">
              <span style="font-family:DM Mono,monospace;font-size:11px;font-weight:600;color:#c8102e;background:#f5e6e9;padding:3px 8px;border-radius:4px">{c["id"]}</span>
              <span style="font-size:14px;font-weight:700;color:#1a1a1a">{c["title"]}</span>
            </div>
            {_status_badge(st)}
          </div>
          <p style="font-size:12px;color:#7a7268;margin:0;line-height:1.6">{c["requirement"]}</p>
        </div>"""

    nc = overall_statuses.count("NON_COMPLIANT")
    pc = overall_statuses.count("PARTIALLY_COMPLIANT")
    overall = "NON_COMPLIANT" if nc >= 2 else ("PARTIALLY_COMPLIANT" if pc >= 1 or nc == 1 else "COMPLIANT")
    rate_color = "#1a7a4a" if rate >= 80 else ("#b45309" if rate >= 50 else "#c8102e")
    scope_text = (f"Device: {devices[0][1]}" if device_id and devices else f"All Devices ({total} endpoints)")

    dev_rows = ""
    for d in devices:
        cs = d[5] or "UNKNOWN"
        dot = "#1a7a4a" if d[3] == "ACTIVE" else "#7a7268"
        dev_rows += f"""<tr style="border-bottom:1px solid #f0ebe5">
          <td style="padding:10px 14px;font-weight:600;color:#1a1a1a">{d[1]}</td>
          <td style="padding:10px 14px;font-size:12px;color:#7a7268;font-family:DM Mono,monospace">{d[2] or "Unknown"}</td>
          <td style="padding:10px 14px"><span style="display:inline-flex;align-items:center;gap:5px;font-size:12px">
            <span style="width:6px;height:6px;border-radius:50%;background:{dot};display:inline-block"></span>{d[3]}</span></td>
          <td style="padding:10px 14px">{_status_badge(cs)}</td>
          <td style="padding:10px 14px;font-size:11px;color:#7a7268;font-family:DM Mono,monospace">{str(d[4]).split(".")[0] if d[4] else "Never"}</td>
        </tr>"""

    find_rows = ""
    for f in findings_all[:50]:
        sev = f[4] or "UNKNOWN"
        state = f[6] or "OPEN"
        sst = ("background:#e8f5ee;color:#1a7a4a;border:1px solid rgba(26,122,74,0.3)"
               if state == "RESOLVED" else "background:#f5e6e9;color:#c8102e;border:1px solid rgba(200,16,46,0.3)")
        find_rows += f"""<tr style="border-bottom:1px solid #f0ebe5">
          <td style="padding:10px 14px;font-size:12px;font-weight:600;color:#1a1a1a">{f[5] or "—"}</td>
          <td style="padding:10px 14px;font-weight:600;color:#c8102e;font-size:12px">{f[2]}</td>
          <td style="padding:10px 14px;font-family:DM Mono,monospace;font-size:11px;color:#c8102e">{f[3] or "—"}</td>
          <td style="padding:10px 14px">{_sev_badge(sev)}</td>
          <td style="padding:10px 14px"><span style="{sst};padding:2px 8px;border-radius:3px;font-size:10px;font-weight:700;font-family:DM Mono,monospace">{state}</span></td>
        </tr>"""

    res_rate = round(len(resolved_f) / (len(findings_all) or 1) * 100)

    return f"""<!DOCTYPE html><html lang="en"><head><meta charset="UTF-8">
<title>NDPA Compliance Report — AVPCM-ZT</title>
<link href="https://fonts.googleapis.com/css2?family=DM+Sans:wght@400;500;600;700&family=DM+Mono&family=Syne:wght@700;800&display=swap" rel="stylesheet">
<style>*{{box-sizing:border-box;margin:0;padding:0}}body{{background:#f8f7f5;color:#1a1a1a;font-family:DM Sans,sans-serif;padding:40px;font-size:14px;line-height:1.6}}
.wrap{{max-width:960px;margin:0 auto}}h2{{font-family:Syne,sans-serif;font-weight:700;font-size:1rem;letter-spacing:.05em;margin:28px 0 14px}}
.lbl{{font-family:DM Sans,sans-serif;font-weight:600;font-size:.65rem;letter-spacing:.08em;text-transform:uppercase;color:#7a7268;display:block;margin-bottom:4px}}
table{{width:100%;border-collapse:collapse}}th{{font-family:DM Sans,sans-serif;font-weight:600;font-size:.65rem;letter-spacing:.06em;text-transform:uppercase;color:#7a7268;padding:10px 14px;border-bottom:2px solid #e8e3de;text-align:left;background:#f0ebe5}}
@media print{{body{{background:white;padding:20px}}*{{print-color-adjust:exact;-webkit-print-color-adjust:exact}}}}</style></head>
<body><div class="wrap">

<div style="background:white;border:1px solid #e8e3de;border-radius:12px;padding:28px 32px;margin-bottom:20px;border-top:4px solid #c8102e">
  <div style="display:flex;justify-content:space-between;align-items:flex-start">
    <div>
      <div style="display:flex;align-items:center;gap:10px;margin-bottom:10px">
        <div style="width:30px;height:30px;background:linear-gradient(135deg,#c8102e,#9b0a22);border-radius:7px;display:flex;align-items:center;justify-content:center">
          <svg width="14" height="14" viewBox="0 0 16 16" fill="white"><path d="M8 1L14 4.5V11.5L8 15L2 11.5V4.5L8 1Z" fill-opacity=".9"/><circle cx="8" cy="8" r="2.5" fill="white"/></svg>
        </div>
        <span style="font-family:Syne,sans-serif;font-weight:800;font-size:1.15rem;letter-spacing:-.02em">AVPCM<span style="color:#c8102e">-ZT</span></span>
      </div>
      <div style="font-family:DM Mono,monospace;font-size:.65rem;color:#7a7268;letter-spacing:.08em;text-transform:uppercase;margin-bottom:3px">Nigeria Data Protection Act 2023 — Compliance Report</div>
      <div style="font-size:.8rem;color:#a89f96">Endpoint Security &amp; Compliance Manager</div>
    </div>
    <div style="text-align:right">
      <div class="lbl">Generated</div>
      <div style="font-family:DM Mono,monospace;font-size:.85rem;font-weight:500">{now.strftime("%Y-%m-%d %H:%M UTC")}</div>
      <div style="font-size:.75rem;color:#7a7268;margin-top:3px">Scope: {scope_text}</div>
    </div>
  </div>
</div>

<div style="display:grid;grid-template-columns:repeat(5,1fr);gap:10px;margin-bottom:20px">
  <div style="background:white;border:1px solid #e8e3de;border-radius:10px;padding:14px;text-align:center">
    <div class="lbl">Overall</div><div style="margin-top:5px">{_status_badge(overall)}</div>
  </div>
  <div style="background:white;border:1px solid #e8e3de;border-left:3px solid #c8102e;border-radius:10px;padding:14px;text-align:center">
    <div class="lbl">Devices</div>
    <div style="font-family:Syne,sans-serif;font-weight:800;font-size:1.8rem;color:#c8102e">{total}</div>
  </div>
  <div style="background:white;border:1px solid #e8e3de;border-left:3px solid {rate_color};border-radius:10px;padding:14px;text-align:center">
    <div class="lbl">Compliance</div>
    <div style="font-family:Syne,sans-serif;font-weight:800;font-size:1.8rem;color:{rate_color}">{rate}%</div>
  </div>
  <div style="background:white;border:1px solid #e8e3de;border-left:3px solid #b45309;border-radius:10px;padding:14px;text-align:center">
    <div class="lbl">Open Findings</div>
    <div style="font-family:Syne,sans-serif;font-weight:800;font-size:1.8rem;color:#b45309">{len(open_f)}</div>
  </div>
  <div style="background:white;border:1px solid #e8e3de;border-left:3px solid #9b0a22;border-radius:10px;padding:14px;text-align:center">
    <div class="lbl">Critical</div>
    <div style="font-family:Syne,sans-serif;font-weight:800;font-size:1.8rem;color:#9b0a22">{len(critical_f)}</div>
  </div>
</div>

<h2>NDPA Control Assessment</h2>
{controls_html}

<h2>Endpoint Inventory</h2>
<div style="background:white;border:1px solid #e8e3de;border-radius:10px;overflow:hidden;margin-bottom:20px">
  <table><thead><tr><th>Hostname</th><th>OS Version</th><th>Status</th><th>Compliance</th><th>Last Seen</th></tr></thead>
  <tbody>{dev_rows or '<tr><td colspan="5" style="padding:20px;text-align:center;color:#7a7268;font-size:12px">No devices</td></tr>'}</tbody></table>
</div>

<h2>Security Findings ({len(findings_all)} Total)</h2>
<div style="background:white;border:1px solid #e8e3de;border-radius:10px;overflow:hidden;margin-bottom:20px">
  <table><thead><tr><th>Title</th><th>Device</th><th>CVE</th><th>Severity</th><th>State</th></tr></thead>
  <tbody>{find_rows or '<tr><td colspan="5" style="padding:20px;text-align:center;color:#7a7268;font-size:12px">No findings</td></tr>'}</tbody></table>
</div>

<h2>Remediation Summary</h2>
<div style="display:grid;grid-template-columns:repeat(4,1fr);gap:10px;margin-bottom:28px">
  <div style="background:white;border:1px solid #e8e3de;border-radius:10px;padding:14px;text-align:center">
    <div class="lbl">Open</div>
    <div style="font-family:Syne,sans-serif;font-weight:800;font-size:1.5rem;color:#c8102e">{len(open_f)}</div>
  </div>
  <div style="background:white;border:1px solid #e8e3de;border-radius:10px;padding:14px;text-align:center">
    <div class="lbl">Resolved</div>
    <div style="font-family:Syne,sans-serif;font-weight:800;font-size:1.5rem;color:#1a7a4a">{len(resolved_f)}</div>
  </div>
  <div style="background:white;border:1px solid #e8e3de;border-radius:10px;padding:14px;text-align:center">
    <div class="lbl">EOL Software</div>
    <div style="font-family:Syne,sans-serif;font-weight:800;font-size:1.5rem;color:#b45309">{len(eol_f)}</div>
  </div>
  <div style="background:white;border:1px solid #e8e3de;border-radius:10px;padding:14px;text-align:center">
    <div class="lbl">Resolution Rate</div>
    <div style="font-family:Syne,sans-serif;font-weight:800;font-size:1.5rem;color:#1d4ed8">{res_rate}%</div>
  </div>
</div>

<div style="border-top:1px solid #e8e3de;padding-top:14px;text-align:center">
  <div style="font-family:DM Mono,monospace;font-size:.65rem;color:#a89f96;letter-spacing:.05em">
    Generated by AVPCM-ZT v2.0 &nbsp;·&nbsp; {now.strftime("%Y-%m-%d")} &nbsp;·&nbsp;
    This report is confidential and intended for compliance review purposes only
  </div>
</div>

</div></body></html>"""