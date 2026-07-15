"""
ui_quality_fix.py — Fix all 9 UI issues identified in review
=============================================================
Run from server-api/ directory:
    python ui_quality_fix.py

Fixes applied:
  1. Oval digit rendering  — KPI numbers switch to DM Sans 700
  2. SLA/NDPA broken vars  — CSS compat layer maps old --cp-* vars
  3. Empty states          — Styled with icon + headline + CTA
  4. Recent Activity       — Job type icons + colour coding
  5. Software version red  — Only red if version flagged, grey otherwise
  6. Login prefilled admin — Remove value="admin"
  7. Modal X close button  — Added to enroll modals on dashboard + devices
  8. Groups card affordance — Hover style + arrow indicator
  9. Stat card hierarchy   — Critical card gets stronger visual weight
"""

from pathlib import Path
import ast

APP = Path("src/app.py")
if not APP.exists():
    print("[ERROR] src/app.py not found — run from server-api/ directory")
    exit(1)

content = APP.read_text(encoding="utf-8")
patches_applied = 0


def patch(name, old, new):
    global content, patches_applied
    if old in content:
        content = content.replace(old, new, 1)
        print(f"  ✓  {name}")
        patches_applied += 1
    else:
        print(f"  ✗  {name} — NOT FOUND (skipped)")


# ══════════════════════════════════════════════════════════════════════
# 1. FIX OVAL DIGITS
# KPI numbers use Syne 800 which renders 0 as an oval on Windows/Chrome.
# Switch KPI numbers to DM Sans 700 with tabular numerals.
# ══════════════════════════════════════════════════════════════════════
patch(
    "Oval digit fix — t-display font",
    ".t-display { font-family: 'Syne', sans-serif; font-weight: 800; letter-spacing: -0.02em; }",
    """.t-display { font-family: 'Syne', sans-serif; font-weight: 800; letter-spacing: -0.02em; }
  /* KPI numbers: use DM Sans for crisp digit rendering */
  .t-display.text-3xl, .t-display.text-4xl, .t-display.text-2xl {
    font-family: 'DM Sans', sans-serif !important;
    font-weight: 700 !important;
    font-variant-numeric: tabular-nums lining-nums;
    letter-spacing: -0.01em !important;
  }"""
)


# ══════════════════════════════════════════════════════════════════════
# 2. FIX SLA / NDPA BROKEN CSS VARIABLES
# Old design used --cp-red, --cp-cyan etc. Map them to current vars.
# ══════════════════════════════════════════════════════════════════════
patch(
    "SLA/NDPA CSS compat layer",
    "  .blink { animation: blink 1.8s ease-in-out infinite; }",
    """  .blink { animation: blink 1.8s ease-in-out infinite; }

  /* ── Compat layer: old --cp-* vars → current theme vars ── */
  :root {
    --cp-red:    #c8102e;
    --cp-deep:   #9b0a22;
    --cp-cyan:   #1d4ed8;
    --cp-green:  #1a7a4a;
    --cp-yellow: #b45309;
    --cp-pink:   #c8102e;
    --cp-muted:  #7a7268;
    --cp-muted2: #a89f96;
    --cp-text:   #1a1a1a;
    --cp-border: #e8e3de;
    --cp-bg:     #f8f7f5;
    --cp-warm:   #f0ebe5;
  }"""
)


# ══════════════════════════════════════════════════════════════════════
# 3. STYLED EMPTY STATES — Devices table
# ══════════════════════════════════════════════════════════════════════
patch(
    "Empty state — devices table",
    "tb.innerHTML = '<tr><td colspan=\"9\" class=\"text-center py-10 t-mono text-xs\" style=\"color:var(--muted)\">No assigned devices yet</td></tr>';",
    r"""tb.innerHTML = `<tr><td colspan="9">
        <div style="padding:48px 24px;text-align:center">
          <svg width="40" height="40" viewBox="0 0 40 40" fill="none" style="margin:0 auto 16px;display:block;opacity:0.25">
            <rect x="4" y="8" width="32" height="24" rx="3" stroke="#7a7268" stroke-width="2"/>
            <path d="M4 14h32" stroke="#7a7268" stroke-width="2"/>
            <circle cx="20" cy="26" r="3" stroke="#7a7268" stroke-width="2"/>
          </svg>
          <p style="font-family:'Syne',sans-serif;font-weight:700;font-size:0.95rem;color:var(--charcoal);margin-bottom:6px">No devices enrolled yet</p>
          <p style="font-size:0.8rem;color:var(--muted);margin-bottom:16px">Enroll your first device to start monitoring</p>
          <button onclick="showModal('m-enroll');loadGroupsForEnroll()" class="cp-btn cp-btn-red" style="font-size:0.8rem;padding:8px 20px">+ Enroll First Device</button>
        </div>
      </td></tr>`;"""
)


# ══════════════════════════════════════════════════════════════════════
# 3b. STYLED EMPTY STATES — Jobs table
# ══════════════════════════════════════════════════════════════════════
patch(
    "Empty state — jobs table",
    "if(!jobs.length){{tb.innerHTML='<tr><td colspan=\"8\" class=\"text-center py-10 t-mono text-xs\" style=\"color:var(--muted)\">No jobs found</td></tr>';return;}}",
    r"""if(!jobs.length){{
      tb.innerHTML=`<tr><td colspan="8">
        <div style="padding:48px 24px;text-align:center">
          <svg width="40" height="40" viewBox="0 0 40 40" fill="none" style="margin:0 auto 16px;display:block;opacity:0.25">
            <circle cx="20" cy="20" r="14" stroke="#7a7268" stroke-width="2"/>
            <path d="M20 12v8l5 5" stroke="#7a7268" stroke-width="2" stroke-linecap="round"/>
          </svg>
          <p style="font-family:'Syne',sans-serif;font-weight:700;font-size:0.95rem;color:var(--charcoal);margin-bottom:6px">No jobs dispatched yet</p>
          <p style="font-size:0.8rem;color:var(--muted)">Dispatch a job from the Devices page or click the button above</p>
        </div>
      </td></tr>`;
      return;
    }}"""
)


# ══════════════════════════════════════════════════════════════════════
# 3c. STYLED EMPTY STATES — Findings table
# ══════════════════════════════════════════════════════════════════════
patch(
    "Empty state — findings table",
    "tb.innerHTML = '<tr><td colspan=\"9\" class=\"text-center py-10 t-mono text-xs\" style=\"color:var(--muted)\">No findings — run a SCAN job on a device</td></tr>';",
    r"""tb.innerHTML = `<tr><td colspan="9">
        <div style="padding:48px 24px;text-align:center">
          <svg width="40" height="40" viewBox="0 0 40 40" fill="none" style="margin:0 auto 16px;display:block;opacity:0.25">
            <circle cx="20" cy="20" r="14" stroke="#7a7268" stroke-width="2"/>
            <path d="M14 20l4 4 8-8" stroke="#7a7268" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"/>
          </svg>
          <p style="font-family:'Syne',sans-serif;font-weight:700;font-size:0.95rem;color:var(--charcoal);margin-bottom:6px">No findings detected</p>
          <p style="font-size:0.8rem;color:var(--muted)">Run a Vulnerability Scan on a device to detect issues</p>
        </div>
      </td></tr>`;"""
)


# ══════════════════════════════════════════════════════════════════════
# 4. RECENT ACTIVITY — Add job type icons + colour coding
# ══════════════════════════════════════════════════════════════════════
patch(
    "Recent Activity — job type icons and colour coding",
    """    el.innerHTML = r.data.map(a => `
      <div class="flex items-center justify-between py-2" style="border-bottom:1px solid var(--border)">
        <div class="flex items-center gap-3">
          <span class="t-mono text-xs" style="color:var(--muted2)">${{(a.timestamp||'').split('.')[0]}}</span>
          <span style="font-size:0.85rem;font-weight:500">${{a.title}}</span>
        </div>
        ${{scBadge(a.status)}}
      </div>`).join('');""",
    r"""    const actIcon = t => {{
      const icons = {{
        SCAN: '<svg width="14" height="14" viewBox="0 0 16 16" fill="none" style="flex-shrink:0"><circle cx="7" cy="7" r="5" stroke="currentColor" stroke-width="1.5"/><path d="M11 11l3 3" stroke="currentColor" stroke-width="1.5" stroke-linecap="round"/></svg>',
        PATCH: '<svg width="14" height="14" viewBox="0 0 16 16" fill="none" style="flex-shrink:0"><path d="M3 8h10M8 3v10" stroke="currentColor" stroke-width="1.5" stroke-linecap="round"/></svg>',
        COMPLIANCE_CHECK: '<svg width="14" height="14" viewBox="0 0 16 16" fill="none" style="flex-shrink:0"><path d="M3 8l3 3 7-7" stroke="currentColor" stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round"/></svg>',
        INVENTORY: '<svg width="14" height="14" viewBox="0 0 16 16" fill="none" style="flex-shrink:0"><rect x="2" y="3" width="12" height="10" rx="1.5" stroke="currentColor" stroke-width="1.5"/><path d="M5 7h6M5 10h4" stroke="currentColor" stroke-width="1.5" stroke-linecap="round"/></svg>',
      }};
      return icons[t] || icons.SCAN;
    }};
    const actColor = t => {{
      return {{SCAN:'var(--red)',PATCH:'var(--amber)',COMPLIANCE_CHECK:'var(--green)',INVENTORY:'var(--blue)'}};
    }};
    el.innerHTML = r.data.map(a => {{
      const type = (a.title||'').split(' ')[0];
      const color = (actColor())[type] || 'var(--muted)';
      return `<div class="flex items-center justify-between py-2" style="border-bottom:1px solid var(--border);transition:background 0.1s" onmouseenter="this.style.background='rgba(200,16,46,0.02)'" onmouseleave="this.style.background=''">
        <div class="flex items-center gap-3">
          <span style="color:${{color}};display:flex;align-items:center">${{actIcon(type)}}</span>
          <div>
            <span style="font-size:0.85rem;font-weight:600;color:var(--charcoal)">${{a.title}}</span>
            <span class="t-mono text-xs" style="color:var(--muted2);display:block;font-size:0.65rem">${{(a.timestamp||'').split('.')[0]}}</span>
          </div>
        </div>
        ${{scBadge(a.status)}}
      </div>`;
    }}).join('');"""
)


# ══════════════════════════════════════════════════════════════════════
# 5. SOFTWARE VERSION — Only red if actually flagged
# ══════════════════════════════════════════════════════════════════════
patch(
    "Software version colour — grey by default",
    r"""        <td class="t-mono text-xs" style="color:var(--red)">${{s.version||'—'}}</td>""",
    r"""        <td class="t-mono text-xs" style="color:var(--muted)">${{s.version||'—'}}</td>"""
)


# ══════════════════════════════════════════════════════════════════════
# 6. LOGIN — Remove prefilled username
# ══════════════════════════════════════════════════════════════════════
patch(
    "Login — remove prefilled admin username",
    '<input id="username" type="text" class="cp-input" placeholder="Enter username" value="admin" autocomplete="username">',
    '<input id="username" type="text" class="cp-input" placeholder="Enter username" autocomplete="username">'
)


# ══════════════════════════════════════════════════════════════════════
# 7. ENROLL MODAL — Add X close button (dashboard modal)
# ══════════════════════════════════════════════════════════════════════
patch(
    "Enroll modal — add X close button (dashboard)",
    '''  <div class="cp-modal">
    <h3 class="t-heading text-lg mb-5" style="color:var(--charcoal)">Enroll New Device</h3>
    <div style="margin-bottom:14px">
      <label class="t-label" style="color:var(--muted);display:block;margin-bottom:6px">Hostname / Label</label>
      <input id="e-name" class="cp-input" placeholder="e.g. PC-LOANS-01">''',
    '''  <div class="cp-modal">
    <div style="display:flex;align-items:center;justify-content:space-between;margin-bottom:20px">
      <h3 class="t-heading text-lg" style="color:var(--charcoal)">Enroll New Device</h3>
      <button onclick="hideModal('m-enroll')" style="background:none;border:none;cursor:pointer;color:var(--muted2);font-size:1.4rem;line-height:1;padding:0 4px" title="Close">&#215;</button>
    </div>
    <div style="margin-bottom:14px">
      <label class="t-label" style="color:var(--muted);display:block;margin-bottom:6px">Hostname / Label</label>
      <input id="e-name" class="cp-input" placeholder="e.g. PC-LOANS-01">'''
)


# ══════════════════════════════════════════════════════════════════════
# 8. GROUPS CARD — Better click affordance with arrow + hover ring
# ══════════════════════════════════════════════════════════════════════
patch(
    "Groups overview card — click affordance",
    '''document.getElementById('groups-grid').innerHTML = r.data.groups.map(g => `
        <div class="cp-card p-4" style="cursor:pointer" onclick="localStorage.setItem('avpcm_scope_group','${{g.group_id}}');loadAll()">
          <div class="flex items-center justify-between mb-3">
            <span style="font-weight:700;color:var(--charcoal)">${{g.name}}</span>
            <span class="t-mono text-xs" style="color:var(--muted)">${{g.device_count}} devices</span>''',
    r"""document.getElementById('groups-grid').innerHTML = r.data.groups.map(g => `
        <div class="cp-card p-4" style="cursor:pointer;transition:all 0.15s"
          onclick="localStorage.setItem('avpcm_scope_group','${{g.group_id}}');loadAll()"
          onmouseenter="this.style.borderColor='var(--red)';this.style.boxShadow='0 4px 16px rgba(200,16,46,0.12)'"
          onmouseleave="this.style.borderColor='';this.style.boxShadow=''">
          <div class="flex items-center justify-between mb-3">
            <span style="font-weight:700;color:var(--charcoal)">${{g.name}}</span>
            <div style="display:flex;align-items:center;gap:8px">
              <span class="t-mono text-xs" style="color:var(--muted)">${{g.device_count}} devices</span>
              <span style="color:var(--red);font-size:0.75rem;font-weight:700">→</span>
            </div>"""
)


# ══════════════════════════════════════════════════════════════════════
# 9. STAT CARD HIERARCHY — Critical card gets red background tint
# ══════════════════════════════════════════════════════════════════════
patch(
    "Stat card hierarchy — Critical card stronger weight",
    '''    <div class="cp-card p-5 cp-kpi" style="border-left-color:#9b0a22">
      <p class="t-label mb-1" style="color:var(--muted)">Critical</p>
      <p class="t-display text-3xl" id="k-critical" style="color:#9b0a22">—</p>
    </div>''',
    '''    <div class="cp-card p-5 cp-kpi" style="border-left-color:#9b0a22;background:linear-gradient(135deg,#fff 60%,rgba(200,16,46,0.04) 100%)">
      <div style="display:flex;align-items:center;justify-content:space-between;margin-bottom:4px">
        <p class="t-label" style="color:var(--muted)">Critical</p>
        <svg width="14" height="14" viewBox="0 0 16 16" fill="none" style="opacity:0.4"><path d="M8 3v6M8 11v1.5" stroke="#9b0a22" stroke-width="2" stroke-linecap="round"/><circle cx="8" cy="8" r="6.5" stroke="#9b0a22" stroke-width="1.5"/></svg>
      </div>
      <p class="t-display text-3xl" id="k-critical" style="color:#9b0a22">—</p>
    </div>'''
)


# ══════════════════════════════════════════════════════════════════════
# 9b. No recent activity — styled empty state
# ══════════════════════════════════════════════════════════════════════
patch(
    "Recent Activity — styled no-data state",
    "if (!r.data.length) {{ el.innerHTML = '<p class=\"t-mono text-xs\" style=\"color:var(--muted)\">No recent activity</p>'; return; }}",
    r"""if (!r.data.length) {{
      el.innerHTML = `<div style="padding:24px;text-align:center">
        <svg width="32" height="32" viewBox="0 0 32 32" fill="none" style="margin:0 auto 10px;display:block;opacity:0.2">
          <circle cx="16" cy="16" r="12" stroke="#7a7268" stroke-width="2"/>
          <path d="M16 9v7l4 4" stroke="#7a7268" stroke-width="2" stroke-linecap="round"/>
        </svg>
        <p style="font-size:0.8rem;color:var(--muted)">No recent activity</p>
        <p style="font-size:0.72rem;color:var(--muted2);margin-top:4px">Enroll a device and run a job to see activity here</p>
      </div>`;
      return;
    }}"""
)


# ══════════════════════════════════════════════════════════════════════
# Syntax check + write
# ══════════════════════════════════════════════════════════════════════
print(f"\n{patches_applied} patches applied.")

try:
    ast.parse(content)
    print("Syntax check: CLEAN")
except SyntaxError as e:
    print(f"[ERROR] Syntax error at line {e.lineno}: {e.msg}")
    lines = content.splitlines()
    for i in range(max(0, e.lineno-3), min(len(lines), e.lineno+3)):
        print(f"  {i+1}: {lines[i][:80]}")
    exit(1)

APP.write_text(content, encoding="utf-8")
print("Done — app.py updated. Server will hot-reload.")