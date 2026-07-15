"""
responsive_fix.py — Fix layout overflow and responsiveness
===========================================================
Run from server-api/ directory:
    python responsive_fix.py

Fixes:
  1. Body overflow-x hidden (stops horizontal scroll)
  2. Nav inner container uses 100% width on small screens
  3. Nav brand + right side don't overflow
  4. Page title scales with clamp()
  5. KPI grid reflows to 2-col on mobile
  6. Group overview grid reflows
  7. Page content padding tightens on mobile
  8. Tailwind grid classes get responsive overrides
"""

from pathlib import Path
import ast

APP = Path("src/app.py")
if not APP.exists():
    print("[ERROR] src/app.py not found — run from server-api/ directory")
    exit(1)

content = APP.read_text(encoding="utf-8")

# ── Patch 1: Add overflow-x:hidden + responsive fixes to body ─────────────
OLD_BODY = """  body {
    background: var(--bg); color: var(--text);
    font-family: 'DM Sans', sans-serif; min-height: 100vh;
    font-size: 14px; line-height: 1.6;
  }"""

NEW_BODY = """  html, body { overflow-x: hidden; max-width: 100vw; }
  body {
    background: var(--bg); color: var(--text);
    font-family: 'DM Sans', sans-serif; min-height: 100vh;
    font-size: 14px; line-height: 1.6;
  }"""

if OLD_BODY in content:
    content = content.replace(OLD_BODY, NEW_BODY, 1)
    print("Patch 1 applied (overflow-x hidden)")
else:
    print("Patch 1 NOT FOUND")

# ── Patch 2: Add comprehensive responsive CSS before </style> ─────────────
RESPONSIVE_CSS = """
  /* ═══════════════════════════════════════════════════
     RESPONSIVE LAYOUT FIXES
  ═══════════════════════════════════════════════════ */

  /* Nav: prevent inner container from overflowing */
  nav > div { box-sizing: border-box; width: 100%; }

  /* Nav links: hide scrollbar on overflow */
  #nav-links {
    scrollbar-width: none; -ms-overflow-style: none;
  }
  #nav-links::-webkit-scrollbar { display: none; }

  /* Page wrapper: always full width, controlled padding */
  .max-w-screen-2xl {
    width: 100%;
    box-sizing: border-box;
  }

  /* Page title: fluid font size */
  h1.t-display {
    font-size: clamp(1.5rem, 4vw, 2rem) !important;
    line-height: 1.15 !important;
  }

  /* ── 1024px — hide less-used nav links ── */
  @media (max-width: 1024px) {
    .nav-link[href*="/audit"],
    .nav-link[href*="/users"] { display: none; }
  }

  /* ── 860px — switch to hamburger ── */
  @media (max-width: 860px) {
    /* Nav right side: keep compact */
    #nav-actions { gap: 6px !important; }
    #nav-group-switcher select { max-width: 100px !important; font-size: 0.7rem !important; }
    #nav-impersonate-btn { display: none !important; }
    span#nav-role-badge { font-size: 0.55rem !important; padding: 2px 5px !important; }
  }

  /* ── 768px ── */
  @media (max-width: 768px) {
    /* Page padding */
    .max-w-screen-2xl.mx-auto.px-6 {
      padding-left: 14px !important;
      padding-right: 14px !important;
    }
    /* KPI grid: always 2 columns */
    .grid.grid-cols-2,
    .grid.grid-cols-3,
    .lg\\:grid-cols-6,
    .md\\:grid-cols-3 {
      grid-template-columns: repeat(2, 1fr) !important;
    }
    /* Quick actions + activity: stack */
    .lg\\:col-span-2 { grid-column: span 1 !important; }
    .lg\\:grid-cols-3 { grid-template-columns: 1fr !important; }
    /* Section header: stack vertically */
    .mb-8.flex.items-end.justify-between {
      flex-direction: column !important;
      align-items: flex-start !important;
      gap: 12px !important;
    }
    .mb-8.flex.items-end.justify-between > div:last-child {
      align-self: flex-start;
    }
    /* Enroll modal inputs */
    .cp-modal { width: calc(100vw - 32px) !important; max-width: none !important; padding: 20px 16px !important; }
    /* Table: horizontal scroll inside card */
    .cp-card.overflow-hidden { overflow-x: auto !important; }
    .cp-table { min-width: 600px; }
  }

  /* ── 480px ── */
  @media (max-width: 480px) {
    /* Nav brand */
    .nav-brand { font-size: 0.95rem !important; }
    .nav-badge  { display: none; }
    /* Buttons in page header: stack */
    .mb-8.flex.items-end.justify-between .flex.gap-3 {
      flex-wrap: wrap;
      gap: 8px !important;
    }
    /* KPI cards: compact */
    .cp-card.p-5.cp-kpi { padding: 12px 14px !important; }
    /* Group cards: single column */
    .xl\\:grid-cols-3,
    .md\\:grid-cols-2 { grid-template-columns: 1fr !important; }
    /* Stats inside policy/group cards */
    .grid.grid-cols-2.gap-2 { grid-template-columns: repeat(2, 1fr) !important; }
    /* KPI number */
    .t-display.text-3xl { font-size: 1.5rem !important; }
    /* Tab buttons: smaller */
    .tab-btn { padding: 8px 10px !important; font-size: 0.62rem !important; }
    /* Device detail grid */
    .grid.grid-cols-2.md\\:grid-cols-4 {
      grid-template-columns: repeat(2, 1fr) !important;
    }
  }

  /* ── Group overview cards ── */
  @media (max-width: 640px) {
    #groups-grid {
      grid-template-columns: 1fr !important;
    }
  }

  /* ── Ensure modal always fits viewport ── */
  .cp-modal-bg { padding: 12px; align-items: flex-start; padding-top: 40px; }
  @media (max-width: 540px) {
    .cp-modal-bg { padding: 8px; padding-top: 20px; }
  }

  /* ── Table: let it scroll on small screens ── */
  .cp-card.overflow-hidden {
    overflow-x: auto;
    -webkit-overflow-scrolling: touch;
  }

  /* ── Findings filter buttons: wrap ── */
  @media (max-width: 640px) {
    .cp-card.p-4.mb-6.flex { flex-wrap: wrap !important; }
  }
"""

STYLE_CLOSE = "</style>\n\"\"\""
if STYLE_CLOSE in content:
    content = content.replace(STYLE_CLOSE, RESPONSIVE_CSS + STYLE_CLOSE, 1)
    print("Patch 2 applied (comprehensive responsive CSS)")
else:
    print("Patch 2 NOT FOUND — check BASE_STYLES closing tag")

# ── Patch 3: Nav inner div — switch to 100% width with padding instead of max-width ──
OLD_NAV_DIV = '''  <div style="max-width:1440px;margin:0 auto;padding:0 24px;display:flex;align-items:center;justify-content:space-between;height:56px">'''
NEW_NAV_DIV = '''  <div style="width:100%;max-width:1440px;margin:0 auto;padding:0 16px;display:flex;align-items:center;justify-content:space-between;height:56px;box-sizing:border-box;min-width:0">'''

if OLD_NAV_DIV in content:
    content = content.replace(OLD_NAV_DIV, NEW_NAV_DIV, 1)
    print("Patch 3 applied (nav inner div width fix)")
else:
    print("Patch 3 NOT FOUND")

# ── Patch 4: Nav brand — add min-width:0 and flex-shrink ──────────────────
OLD_BRAND = '''    <div style="display:flex;align-items:center;gap:12px;flex-shrink:0">
      <div style="width:30px;height:30px;background:linear-gradient(135deg,#c8102e,#9b0a22);border-radius:8px;display:flex;align-items:center;justify-content:center">'''

NEW_BRAND = '''    <div style="display:flex;align-items:center;gap:8px;flex-shrink:0;min-width:0">
      <div style="width:30px;height:30px;background:linear-gradient(135deg,#c8102e,#9b0a22);border-radius:8px;display:flex;align-items:center;justify-content:center;flex-shrink:0">'''

if OLD_BRAND in content:
    content = content.replace(OLD_BRAND, NEW_BRAND, 1)
    print("Patch 4 applied (nav brand flex fix)")
else:
    print("Patch 4 NOT FOUND")

# ── Patch 5: Nav links container — add min-width:0 ────────────────────────
OLD_NAVLINKS = '''    <div style="display:flex;align-items:center;overflow-x:auto" id="nav-links">'''
NEW_NAVLINKS = '''    <div style="display:flex;align-items:center;overflow-x:auto;flex:1;min-width:0;margin:0 8px" id="nav-links">'''

if OLD_NAVLINKS in content:
    content = content.replace(OLD_NAVLINKS, NEW_NAVLINKS, 1)
    print("Patch 5 applied (nav links flex:1)")
else:
    print("Patch 5 NOT FOUND")

# ── Patch 6: Right side actions — add flex-shrink:0 ───────────────────────
OLD_ACTIONS = '''    <div style="display:flex;align-items:center;gap:10px;flex-shrink:0">'''
NEW_ACTIONS = '''    <div style="display:flex;align-items:center;gap:8px;flex-shrink:0;min-width:0">'''

if OLD_ACTIONS in content:
    content = content.replace(OLD_ACTIONS, NEW_ACTIONS, 1)
    print("Patch 6 applied (nav actions gap fix)")
else:
    print("Patch 6 NOT FOUND")

# ── Syntax check ──────────────────────────────────────────────────────────
try:
    ast.parse(content)
    print("\nSyntax check: CLEAN")
except SyntaxError as e:
    print(f"\n[ERROR] Syntax error at line {e.lineno}: {e.msg}")
    lines = content.splitlines()
    for i in range(max(0, e.lineno-3), min(len(lines), e.lineno+3)):
        print(f"  {i+1}: {lines[i][:80]}")
    exit(1)

APP.write_text(content, encoding="utf-8")
print("\nDone — app.py updated. Server will hot-reload automatically.")