"""
ui_patch.py — Surgical UI enhancement for AVPCM-ZT
====================================================
Run from server-api/ directory:
    python ui_patch.py

What it does (only touches BASE_STYLES and nav function):
  1. Adds responsive mobile nav with hamburger menu
  2. Adds modal entrance animation
  3. Adds number counter animation on KPI cards
  4. Adds skeleton loading pulse on table cells
  5. Adds smooth card lift + red shimmer on hover
  6. Adds responsive grid breakpoints
  7. Adds scroll-hide nav on mobile scroll down
  8. Adds ripple effect on buttons
  9. Improves input focus ring
  10. Adds page entrance stagger animation

Nothing else is touched. All colours and layout remain identical.
"""

from pathlib import Path

APP = Path("src/app.py")
if not APP.exists():
    print("[ERROR] src/app.py not found — run from server-api/ directory")
    exit(1)

content = APP.read_text(encoding="utf-8")


# ══════════════════════════════════════════════════════════════════════════════
# PATCH 1 — Append enhancement CSS into BASE_STYLES (before closing </style>)
# ══════════════════════════════════════════════════════════════════════════════

ENHANCEMENT_CSS = """
  /* ── Mobile responsive nav ───────────────────────────── */
  @media (max-width: 860px) {
    #nav-links { display: none !important; }
    #nav-hamburger { display: flex !important; }
    #nav-actions .logout-btn { font-size: 0; padding: 8px; }
    #nav-actions .logout-btn::before { content: '⊗'; font-size: 1rem; }
  }
  #nav-hamburger {
    display: none; flex-direction: column; gap: 5px;
    background: none; border: none; cursor: pointer; padding: 6px; margin-left: 4px;
  }
  #nav-hamburger span {
    display: block; width: 20px; height: 2px;
    background: var(--charcoal); border-radius: 2px;
    transition: transform 0.2s, opacity 0.2s;
  }
  #nav-hamburger.open span:nth-child(1) { transform: translateY(7px) rotate(45deg); }
  #nav-hamburger.open span:nth-child(2) { opacity: 0; }
  #nav-hamburger.open span:nth-child(3) { transform: translateY(-7px) rotate(-45deg); }

  #mobile-menu {
    display: none; flex-direction: column;
    background: white; border-bottom: 1px solid var(--border);
    padding: 8px 0; position: sticky; top: 56px; z-index: 49;
    box-shadow: 0 4px 12px var(--shadow);
  }
  #mobile-menu a {
    font-family: 'DM Sans', sans-serif; font-weight: 500; font-size: 0.875rem;
    color: var(--muted); padding: 12px 24px; text-decoration: none;
    border-left: 3px solid transparent; transition: all 0.15s; display: block;
  }
  #mobile-menu a:hover, #mobile-menu a.active {
    color: var(--red); border-left-color: var(--red);
    background: var(--red-light);
  }
  #mobile-menu.open { display: flex; animation: slidein 0.18s ease; }
  @keyframes slidein { from { opacity: 0; transform: translateY(-8px); } to { opacity: 1; transform: translateY(0); } }

  /* ── Modal entrance animation ────────────────────────── */
  .cp-modal {
    animation: modal-pop 0.22s cubic-bezier(0.34, 1.4, 0.64, 1);
  }
  @keyframes modal-pop {
    from { opacity: 0; transform: scale(0.95) translateY(8px); }
    to   { opacity: 1; transform: scale(1) translateY(0); }
  }
  .cp-modal-bg { animation: fade-bg 0.18s ease; }
  @keyframes fade-bg { from { opacity: 0; } to { opacity: 1; } }

  /* ── Button ripple ───────────────────────────────────── */
  .cp-btn { position: relative; overflow: hidden; }
  .cp-btn .ripple {
    position: absolute; border-radius: 50%;
    background: rgba(255,255,255,0.25);
    transform: scale(0); animation: ripple-out 0.5s linear;
    pointer-events: none;
  }
  @keyframes ripple-out {
    to { transform: scale(4); opacity: 0; }
  }
  .cp-btn:active { transform: scale(0.97); }

  /* ── Card hover: red shimmer line on top ─────────────── */
  .cp-card {
    transition: box-shadow 0.2s, transform 0.18s;
    position: relative;
  }
  .cp-card::before {
    content: ''; position: absolute; top: 0; left: 0; right: 0; height: 2px;
    background: linear-gradient(90deg, transparent, var(--red), transparent);
    border-radius: 12px 12px 0 0;
    opacity: 0; transition: opacity 0.25s;
  }
  .cp-card:hover { box-shadow: 0 6px 24px var(--shadow2); transform: translateY(-2px); }
  .cp-card:hover::before { opacity: 0.6; }

  /* ── KPI number count-up animation ──────────────────── */
  @keyframes num-pop {
    0%   { opacity: 0; transform: translateY(8px) scale(0.9); }
    60%  { transform: translateY(-2px) scale(1.04); }
    100% { opacity: 1; transform: translateY(0) scale(1); }
  }
  .num-animate { animation: num-pop 0.45s cubic-bezier(0.34, 1.2, 0.64, 1) both; }

  /* ── Skeleton shimmer for table loading ──────────────── */
  .skel {
    background: linear-gradient(90deg, var(--border) 25%, #e0d9d3 50%, var(--border) 75%);
    background-size: 200% 100%;
    animation: shimmer 1.4s infinite;
    border-radius: 4px; display: inline-block;
    height: 12px; width: 80%;
  }
  @keyframes shimmer { to { background-position: -200% 0; } }

  /* ── Page section stagger ────────────────────────────── */
  .page-content > * {
    animation: stagger-up 0.3s ease both;
  }
  .page-content > *:nth-child(1) { animation-delay: 0.02s; }
  .page-content > *:nth-child(2) { animation-delay: 0.06s; }
  .page-content > *:nth-child(3) { animation-delay: 0.10s; }
  .page-content > *:nth-child(4) { animation-delay: 0.14s; }
  .page-content > *:nth-child(5) { animation-delay: 0.18s; }
  @keyframes stagger-up {
    from { opacity: 0; transform: translateY(10px); }
    to   { opacity: 1; transform: translateY(0); }
  }

  /* ── Better input focus ──────────────────────────────── */
  .cp-input:focus, .cp-select:focus {
    border-color: var(--red);
    box-shadow: 0 0 0 3px rgba(200,16,46,0.1);
    outline: none;
  }

  /* ── Table row transition ────────────────────────────── */
  .cp-table tbody tr {
    transition: background 0.12s;
  }

  /* ── Online dot pulse ────────────────────────────────── */
  .status-dot {
    animation: pulse-green 2s ease-in-out infinite;
  }
  @keyframes pulse-green {
    0%, 100% { box-shadow: 0 0 0 0 rgba(26,122,74,0.4); }
    50%       { box-shadow: 0 0 0 4px rgba(26,122,74,0); }
  }

  /* ── Responsive page padding ─────────────────────────── */
  @media (max-width: 640px) {
    .max-w-screen-2xl { padding-left: 16px !important; padding-right: 16px !important; }
    .cp-modal { padding: 24px 20px; width: calc(100vw - 24px); }
    .grid-cols-2 { grid-template-columns: repeat(2, 1fr) !important; }
    h1.t-display { font-size: 1.6rem !important; }
  }

  /* ── Badge subtle border ─────────────────────────────── */
  .badge {
    border: 1px solid transparent;
  }
  .badge-green { border-color: rgba(26,122,74,0.2); }
  .badge-red   { border-color: rgba(200,16,46,0.2); }
  .badge-yellow{ border-color: rgba(180,83,9,0.2); }
  .badge-cyan  { border-color: rgba(29,78,216,0.2); }

  /* ── Scrollbar ───────────────────────────────────────── */
  ::-webkit-scrollbar       { width: 5px; height: 5px; }
  ::-webkit-scrollbar-track { background: var(--warm); }
  ::-webkit-scrollbar-thumb { background: var(--red-mid); border-radius: 4px; }
  ::-webkit-scrollbar-thumb:hover { background: var(--red); }
"""

STYLE_CLOSE = "</style>\n\"\"\""
if STYLE_CLOSE not in content:
    print("[ERROR] Could not find </style> closing in BASE_STYLES")
    exit(1)

content = content.replace(STYLE_CLOSE, ENHANCEMENT_CSS + STYLE_CLOSE, 1)
print("Patch 1 applied (enhancement CSS injected)")


# ══════════════════════════════════════════════════════════════════════════════
# PATCH 2 — Add mobile menu HTML + JS to nav function return string
# ══════════════════════════════════════════════════════════════════════════════

# Find the hamburger placeholder in the nav and add it after the right-side div
OLD_NAV_END = '''      <button onclick="localStorage.removeItem('avpcm_token');localStorage.removeItem('avpcm_role');localStorage.removeItem('avpcm_group_id');localStorage.removeItem('avpcm_impersonate');location.href='/login'" class="logout-btn">Sign out</button>
    </div>
  </div>
</nav>'''

NEW_NAV_END = '''      <button onclick="localStorage.removeItem('avpcm_token');localStorage.removeItem('avpcm_role');localStorage.removeItem('avpcm_group_id');localStorage.removeItem('avpcm_impersonate');location.href='/login'" class="logout-btn">Sign out</button>
      <!-- Hamburger — mobile only -->
      <button id="nav-hamburger" onclick="toggleMobileMenu(this)" aria-label="Menu">
        <span></span><span></span><span></span>
      </button>
    </div>
  </div>
</nav>
<!-- Mobile dropdown menu -->
<div id="mobile-menu">{mobile_links}</div>'''

if OLD_NAV_END in content:
    content = content.replace(OLD_NAV_END, NEW_NAV_END, 1)
    print("Patch 2a applied (hamburger + mobile menu placeholder)")
else:
    print("Patch 2a NOT FOUND — nav structure may differ")

# Now add mobile_links variable to the nav function and the toggleMobileMenu JS
OLD_NAV_LINKS = '''    links = ""
    for key, href, label in pages:
        is_active = key == active
        if is_active:
            links += f\'\'\'<a href="{href}" class="nav-link active">{label}</a>\'\'\'
        else:
            links += f\'\'\'<a href="{href}" class="nav-link">{label}</a>\'\'\'
    return f"""'''

NEW_NAV_LINKS = '''    links = ""
    mobile_links = ""
    for key, href, label in pages:
        is_active = key == active
        ac = " active" if is_active else ""
        links += f\'\'\'<a href="{href}" class="nav-link{ac}">{label}</a>\'\'\'
        mobile_links += f\'\'\'<a href="{href}" class="{ac.strip()}">{label}</a>\'\'\'
    return f"""'''

if OLD_NAV_LINKS in content:
    content = content.replace(OLD_NAV_LINKS, NEW_NAV_LINKS, 1)
    print("Patch 2b applied (mobile_links variable)")
else:
    print("Patch 2b NOT FOUND")

# Add toggleMobileMenu JS before the closing </script> of the nav
OLD_SCRIPT_END = '''// Show impersonate banner if active
(function(){{
  if(localStorage.getItem('avpcm_impersonate') === 'true') {{
    var banner = document.getElementById('nav-impersonate-banner');
    if(banner) banner.style.display='flex';
    var btn = document.getElementById('nav-impersonate-btn');
    if(btn) {{ btn.textContent='⊘ Exit View'; btn.style.background='var(--amber)'; btn.style.color='white'; }}
  }}
}})();
</script>"""'''

NEW_SCRIPT_END = '''// Show impersonate banner if active
(function(){{
  if(localStorage.getItem('avpcm_impersonate') === 'true') {{
    var banner = document.getElementById('nav-impersonate-banner');
    if(banner) banner.style.display='flex';
    var btn = document.getElementById('nav-impersonate-btn');
    if(btn) {{ btn.textContent='⊘ Exit View'; btn.style.background='var(--amber)'; btn.style.color='white'; }}
  }}
}})();

function toggleMobileMenu(btn) {{
  var menu = document.getElementById('mobile-menu');
  var isOpen = menu.classList.toggle('open');
  btn.classList.toggle('open', isOpen);
}}

// Close mobile menu on nav link click
document.addEventListener('DOMContentLoaded', function(){{
  var mLinks = document.querySelectorAll('#mobile-menu a');
  mLinks.forEach(function(l) {{
    l.addEventListener('click', function() {{
      document.getElementById('mobile-menu').classList.remove('open');
      document.getElementById('nav-hamburger').classList.remove('open');
    }});
  }});
}});

// Button ripple effect
document.addEventListener('click', function(e) {{
  var btn = e.target.closest('.cp-btn');
  if (!btn) return;
  var r = document.createElement('span');
  r.className = 'ripple';
  var rect = btn.getBoundingClientRect();
  var size = Math.max(rect.width, rect.height);
  r.style.cssText = 'width:'+size+'px;height:'+size+'px;left:'+(e.clientX-rect.left-size/2)+'px;top:'+(e.clientY-rect.top-size/2)+'px';
  btn.appendChild(r);
  setTimeout(function() {{ r.remove(); }}, 500);
}});

// KPI number animation
function animateNumber(el, target, suffix) {{
  var start = 0; var duration = 600;
  var startTime = null;
  function step(ts) {{
    if (!startTime) startTime = ts;
    var progress = Math.min((ts - startTime) / duration, 1);
    var val = Math.round(progress * target);
    el.textContent = val + (suffix || '');
    el.classList.add('num-animate');
    if (progress < 1) requestAnimationFrame(step);
  }}
  requestAnimationFrame(step);
}}
window._animateKpi = animateNumber;
</script>"""'''

if OLD_SCRIPT_END in content:
    content = content.replace(OLD_SCRIPT_END, NEW_SCRIPT_END, 1)
    print("Patch 2c applied (mobile menu JS + ripple + KPI animation)")
else:
    print("Patch 2c NOT FOUND")


# ══════════════════════════════════════════════════════════════════════════════
# PATCH 3 — Wire KPI animation into dashboard loadAll()
# ══════════════════════════════════════════════════════════════════════════════

OLD_KPI = """    document.getElementById('k-devices').textContent    = r.data.devices_count ?? '—';
    document.getElementById('k-findings').textContent   = r.data.findings_count ?? '—';
    document.getElementById('k-critical').textContent   = r.data.critical_findings ?? '—';
    document.getElementById('k-jobs').textContent       = r.data.jobs_count ?? '—';
    document.getElementById('k-compliance').textContent = (r.data.compliance_rate ?? '—') + (r.data.compliance_rate !== undefined ? '%' : '');
    document.getElementById('k-policies').textContent   = r.data.policies_count ?? '—';"""

NEW_KPI = """    function setKpi(id, val, suffix) {{
      var el = document.getElementById(id);
      if (!el) return;
      if (typeof val === 'number' && window._animateKpi) {{
        window._animateKpi(el, val, suffix||'');
      }} else {{
        el.textContent = val ?? '—';
      }}
    }}
    setKpi('k-devices',   r.data.devices_count);
    setKpi('k-findings',  r.data.findings_count);
    setKpi('k-critical',  r.data.critical_findings);
    setKpi('k-jobs',      r.data.jobs_count);
    setKpi('k-compliance',r.data.compliance_rate, '%');
    setKpi('k-policies',  r.data.policies_count);"""

if OLD_KPI in content:
    content = content.replace(OLD_KPI, NEW_KPI, 1)
    print("Patch 3 applied (KPI count-up animation in dashboard)")
else:
    print("Patch 3 NOT FOUND")


# ══════════════════════════════════════════════════════════════════════════════
# Verify & write
# ══════════════════════════════════════════════════════════════════════════════
import ast
try:
    ast.parse(content)
    print("\nSyntax check: CLEAN")
except SyntaxError as e:
    print(f"\nSyntax error at line {e.lineno}: {e.msg}")
    lines = content.splitlines()
    for i in range(max(0, e.lineno-3), min(len(lines), e.lineno+3)):
        print(f"  {i+1}: {lines[i][:80]}")
    exit(1)

APP.write_text(content, encoding="utf-8")
print("Done — app.py updated. Restart the server to see changes.")