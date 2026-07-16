from fastapi import FastAPI, Request, Response, Depends
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import HTMLResponse, RedirectResponse, JSONResponse
from fastapi.staticfiles import StaticFiles
from pathlib import Path
from contextlib import asynccontextmanager
from slowapi import Limiter, _rate_limit_exceeded_handler
from slowapi.util import get_remote_address
from slowapi.errors import RateLimitExceeded
from slowapi.middleware import SlowAPIMiddleware
from src.logging_config import setup_logging
import asyncio
from src.routes.agents import router as agents_router
from src.routes.jobs import router as jobs_router
from src.routes.scans import router as scans_router
from src.routes.policies import router as policies_router
from src.routes.dashboard import router as dashboard_router
from src.routes.health import router as health_router
from src.routes.tenants import router as tenants_router
from src.routes.compliance import router as compliance_router
from src.routes.performance_config import router as performance_router
from src.middleware import (
    TenantContextMiddleware, SecurityHeadersMiddleware, RequestLoggingMiddleware
)
# Phase 5 policy upload handler removed — no import
from src.monitoring.metrics import MetricsCollector, ErrorTracker
from src.error_handlers import register_exception_handlers
from src.services.cache_service import CacheService
from src.services.background_jobs import BackgroundJobService
from src.services.query_optimizer import QueryOptimizer
from src.services.auth_service import (
    verify_admin_token, login_admin, ensure_default_admin,
    get_scope_from_token, create_network_admin, register_organisation, UserScope,
    logout_user, refresh_access_token
)
from src.services.group_service import (
    create_group, list_groups, get_group, update_group, delete_group,
    assign_device_to_group, get_all_group_stats, get_group_stats,
    list_users, set_user_status, reset_user_password
)
from src.db.database import get_db, SessionLocal as _SessionLocal
from sqlalchemy import text

limiter = Limiter(key_func=get_remote_address, default_limits=["200/minute"])

# ── Audit logging helper ──────────────────────────────────────────────────────
def _audit_log(db, scope, action: str, target_type: str = None,
               target_id: str = None, target_name: str = None, detail: str = None,
               request: "Request" = None):
    """Log a Super Admin action to the audit_logs table."""
    try:
        import uuid as _uuid
        from sqlalchemy import text as _text
        ip = None
        if request:
            ip = request.client.host if request.client else None
        db.execute(_text("""
            INSERT INTO audit_logs (log_id, user_id, username, role, action,
                                    target_type, target_id, target_name, detail, ip_address)
            VALUES (:lid, :uid, :uname, :role, :action,
                    :ttype, :tid, :tname, :detail, :ip)
        """), {
            "lid": str(_uuid.uuid4()),
            "uid": scope.user_id if scope else None,
            "uname": None,
            "role": scope.role if scope else None,
            "action": action,
            "ttype": target_type,
            "tid": target_id,
            "tname": target_name,
            "detail": detail,
            "ip": ip,
        })
        db.commit()
    except Exception as e:
        print(f"[audit] Failed to log action {action}: {e}")


async def _offline_detection_loop():
    from sqlalchemy import text
    await asyncio.sleep(30)
    while True:
        try:
            db = _SessionLocal()
            db.execute(text("""
                UPDATE devices SET status = 'DEGRADED'
                WHERE status = 'ACTIVE'
                AND last_seen IS NOT NULL
                AND EXTRACT(EPOCH FROM (NOW() - last_seen)) > 180
            """))
            db.execute(text("""
                UPDATE devices SET status = 'OFFLINE_SUSPECTED'
                WHERE status IN ('ACTIVE','DEGRADED')
                AND last_seen IS NOT NULL
                AND EXTRACT(EPOCH FROM (NOW() - last_seen)) > 600
            """))
            db.commit()
            db.close()
        except Exception as e:
            print(f"[offline] {e}")
        await asyncio.sleep(60)

async def _init_phase4c_services():
    """Initialize Phase 4C caching and job services."""
    try:
        # Initialize Redis caching
        redis_ready = CacheService.init_redis(host="localhost", port=6379, db=0)
        if redis_ready:
            print("[startup] Phase 4C: Redis cache service initialized")
        else:
            print("[startup] Phase 4C: Redis cache not available (using no-op fallback)")
        
        # Initialize RQ background jobs
        BackgroundJobService.init_queue(queue_name="avpcm")
        print("[startup] Phase 4C: Background job queue initialized")
    except Exception as e:
        print(f"[startup] Phase 4C: Service initialization error: {e}")

# Phase 5 policy management initialization removed

@asynccontextmanager
async def lifespan(app: FastAPI):
    # Initialize logging on startup
    log_files = setup_logging(log_dir="logs")
    print(f"[startup] Logging configured:")
    print(f"  - All logs: logs/app.log")
    print(f"  - Errors: logs/errors.log")
    print(f"  - Requests: logs/requests.log")
    print(f"  - Tenant: logs/tenant.log")
    print(f"  - Database: logs/database.log")
    
    db = _SessionLocal()
    ensure_default_admin(db)
    
    # Phase 4C: Initialize performance services
    await _init_phase4c_services()
    
    # Phase 4C: Enable database query logging and optimization
    from src.db.database import engine
    QueryOptimizer.enable_query_logging(engine)
    print("[startup] Phase 4C: Query optimizer and profiling enabled")
    
    # Phase 5 policy initialization removed
    
    db.close()
    task = asyncio.create_task(_offline_detection_loop())
    yield
    task.cancel()

app = FastAPI(title="AVPCM-ZT", lifespan=lifespan)
app.state.limiter = limiter
app.add_exception_handler(RateLimitExceeded, _rate_limit_exceeded_handler)

# ── Phase 4A: Register Global Exception Handlers ──────────────────────────────
from src.error_handlers import register_exception_handlers
register_exception_handlers(app)

# ── Phase 4A: Security & Middleware Stack ──────────────────────────────────────
# Order matters — middleware executes bottom-to-top, so applies top-to-bottom in responses
app.add_middleware(RequestLoggingMiddleware)  # Outermost: log all requests
app.add_middleware(SecurityHeadersMiddleware)  # Add security headers
app.add_middleware(TenantContextMiddleware)  # Set tenant context from JWT
app.add_middleware(SlowAPIMiddleware)  # Rate limiting
app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],  # TODO: Configure for production
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
    expose_headers=["X-Request-ID", "X-RateLimit-Limit", "X-RateLimit-Remaining"],
)
app.include_router(agents_router)
app.include_router(jobs_router)
app.include_router(scans_router)
app.include_router(policies_router)
app.include_router(dashboard_router)
app.include_router(health_router)
app.include_router(tenants_router)
app.include_router(compliance_router)
app.include_router(performance_router)  # Phase 4C: Performance management

# Register global exception handlers
register_exception_handlers(app)

_static_dir = Path(__file__).resolve().parents[1] / "static"
if _static_dir.exists():
    app.mount("/static", StaticFiles(directory=str(_static_dir)), name="static")

# ── Shared CSS + fonts injected into every page ───────────────────────────────
BASE_STYLES = """
<script>(function(){var p=location.pathname;var pub=['/login','/register'];var isPublic=pub.some(function(x){return p===x||p.startsWith(x);});if(!isPublic&&!localStorage.getItem('avpcm_token')){location.replace('/login');}})();</script>
<script>document.addEventListener('DOMContentLoaded',function(){if(window.axios){axios.defaults.headers.common['Authorization']='Bearer '+(localStorage.getItem('avpcm_token')||'');}})</script>
<link rel="preconnect" href="https://fonts.googleapis.com">
<link href="https://fonts.googleapis.com/css2?family=DM+Sans:wght@300;400;500;600;700&family=DM+Mono:wght@400;500&family=Syne:wght@600;700;800&display=swap" rel="stylesheet">
<script src="https://cdn.tailwindcss.com"></script>
<script src="https://unpkg.com/axios/dist/axios.min.js"></script>
<style>
  :root {
    --bg:        #f8f7f5;
    --surface:   #ffffff;
    --card:      #ffffff;
    --border:    #e8e3de;
    --border2:   #d4cdc6;
    --red:       #c8102e;
    --red-deep:  #9b0a22;
    --red-light: #f5e6e9;
    --red-mid:   #e8b4bc;
    --charcoal:  #1a1a1a;
    --dark:      #2d2d2d;
    --text:      #1a1a1a;
    --muted:     #7a7268;
    --muted2:    #a89f96;
    --warm:      #f0ebe5;
    --green:     #1a7a4a;
    --green-bg:  #e8f5ee;
    --amber:     #b45309;
    --amber-bg:  #fef3cd;
    --blue:      #1d4ed8;
    --blue-bg:   #eff6ff;
    --shadow:    rgba(26,26,26,0.08);
    --shadow2:   rgba(26,26,26,0.15);
  }
  * { box-sizing: border-box; margin: 0; padding: 0; }
  html, body { overflow-x: hidden; max-width: 100vw; }
  body {
    background: var(--bg); color: var(--text);
    font-family: 'DM Sans', sans-serif; min-height: 100vh;
    font-size: 14px; line-height: 1.6;
  }
  body::before {
    content: ''; position: fixed; inset: 0; pointer-events: none; z-index: 0;
    background:
      radial-gradient(ellipse 70% 50% at 100% 0%, rgba(200,16,46,0.04) 0%, transparent 60%),
      radial-gradient(ellipse 50% 40% at 0% 100%, rgba(200,16,46,0.03) 0%, transparent 60%);
  }

  /* ── Typography ── */
  .t-display { font-family: 'Syne', sans-serif; font-weight: 800; letter-spacing: -0.02em; }
  /* KPI numbers: use DM Sans for crisp digit rendering */
  .t-display.text-3xl, .t-display.text-4xl, .t-display.text-2xl {
    font-family: 'DM Sans', sans-serif !important;
    font-weight: 700 !important;
    font-variant-numeric: tabular-nums lining-nums;
    letter-spacing: -0.01em !important;
  }
  .t-heading { font-family: 'Syne', sans-serif; font-weight: 700; }
  .t-mono    { font-family: 'DM Mono', monospace; }
  .t-label   { font-family: 'DM Sans', sans-serif; font-weight: 600; font-size: 0.7rem; letter-spacing: 0.08em; text-transform: uppercase; }

  /* ── Cards ── */
  .cp-card {
    background: var(--card); border: 1px solid var(--border);
    border-radius: 12px; position: relative; overflow: hidden;
    box-shadow: 0 1px 3px var(--shadow), 0 1px 2px var(--shadow);
    transition: box-shadow 0.2s;
  }
  .cp-card:hover { box-shadow: 0 4px 12px var(--shadow2); }
  .cp-card-red {
    background: var(--red); color: white;
    border: none; border-radius: 12px;
    box-shadow: 0 4px 16px rgba(200,16,46,0.25);
  }

  /* ── Buttons ── */
  .cp-btn {
    font-family: 'DM Sans', sans-serif; font-weight: 600; font-size: 0.8rem;
    letter-spacing: 0.02em; padding: 9px 20px; border-radius: 8px;
    cursor: pointer; transition: all 0.15s; border: none; display: inline-flex;
    align-items: center; gap: 6px; white-space: nowrap;
  }
  .cp-btn-red    { background: var(--red); color: white; }
  .cp-btn-red:hover { background: var(--red-deep); box-shadow: 0 4px 12px rgba(200,16,46,0.3); transform: translateY(-1px); }
  .cp-btn-outline { background: white; color: var(--red); border: 1.5px solid var(--red); }
  .cp-btn-outline:hover { background: var(--red-light); }
  .cp-btn-ghost  { background: var(--warm); color: var(--dark); border: 1px solid var(--border); }
  .cp-btn-ghost:hover { background: var(--border); }
  .cp-btn-green  { background: var(--green); color: white; }
  .cp-btn-green:hover { background: #155e3a; box-shadow: 0 4px 12px rgba(26,122,74,0.3); transform: translateY(-1px); }
  .cp-btn-amber  { background: var(--amber); color: white; }
  .cp-btn-amber:hover { background: #92400e; transform: translateY(-1px); }
  .cp-btn-blue   { background: var(--blue); color: white; }
  .cp-btn-blue:hover { background: #1e40af; transform: translateY(-1px); }
  .cp-btn-dark   { background: var(--charcoal); color: white; }
  .cp-btn-dark:hover { background: var(--dark); transform: translateY(-1px); }

  /* aliases for old code */
  .cp-btn-cyan   { background: var(--red); color: white; }
  .cp-btn-cyan:hover { background: var(--red-deep); box-shadow: 0 4px 12px rgba(200,16,46,0.3); transform: translateY(-1px); }
  .cp-btn-pink   { background: var(--warm); color: var(--muted); border: 1px solid var(--border); }
  .cp-btn-pink:hover { background: var(--border); }
  .cp-btn-yellow { background: var(--amber); color: white; }
  .cp-btn-yellow:hover { background: #92400e; transform: translateY(-1px); }

  /* ── Inputs ── */
  .cp-input {
    background: var(--surface); border: 1.5px solid var(--border2);
    color: var(--text); font-family: 'DM Sans', sans-serif; font-size: 0.875rem;
    padding: 10px 14px; width: 100%; outline: none; border-radius: 8px;
    transition: border-color 0.15s, box-shadow 0.15s;
  }
  .cp-input:focus { border-color: var(--red); box-shadow: 0 0 0 3px rgba(200,16,46,0.1); }
  .cp-input::placeholder { color: var(--muted2); }
  .cp-select {
    background: var(--surface); border: 1.5px solid var(--border2); color: var(--text);
    font-family: 'DM Sans', sans-serif; font-weight: 500; font-size: 0.875rem;
    padding: 10px 14px; width: 100%; outline: none; border-radius: 8px;
    cursor: pointer; appearance: none;
    background-image: url("data:image/svg+xml,%3Csvg xmlns='http://www.w3.org/2000/svg' width='12' height='8' viewBox='0 0 12 8'%3E%3Cpath d='M1 1l5 5 5-5' stroke='%237a7268' stroke-width='1.5' fill='none' stroke-linecap='round'/%3E%3C/svg%3E");
    background-repeat: no-repeat; background-position: right 14px center;
    padding-right: 36px;
  }
  .cp-select:focus { border-color: var(--red); box-shadow: 0 0 0 3px rgba(200,16,46,0.1); }

  /* ── Table ── */
  .cp-table { width: 100%; border-collapse: collapse; }
  .cp-table th {
    font-family: 'DM Sans', sans-serif; font-weight: 600; font-size: 0.7rem;
    letter-spacing: 0.06em; text-transform: uppercase; color: var(--muted);
    padding: 12px 16px; border-bottom: 2px solid var(--border);
    text-align: left; background: var(--warm); white-space: nowrap;
  }
  .cp-table th:first-child { border-radius: 0; }
  .cp-table td { padding: 13px 16px; border-bottom: 1px solid var(--border); font-size: 0.875rem; color: var(--text); vertical-align: middle; }
  .cp-table tr:last-child td { border-bottom: none; }
  .cp-table tr:hover td { background: rgba(200,16,46,0.02); }
  .cp-table tbody tr { transition: background 0.1s; }

  /* ── Badges ── */
  .badge {
    display: inline-flex; align-items: center;
    font-family: 'DM Mono', monospace; font-size: 0.65rem; font-weight: 500;
    letter-spacing: 0.05em; padding: 3px 9px; border-radius: 4px;
    text-transform: uppercase; white-space: nowrap;
  }
  .badge-green  { color: var(--green);  background: var(--green-bg); }
  .badge-red    { color: var(--red);    background: var(--red-light); }
  .badge-yellow { color: var(--amber);  background: var(--amber-bg); }
  .badge-cyan   { color: var(--blue);   background: var(--blue-bg); }
  .badge-pink   { color: var(--red-deep); background: var(--red-light); }
  .badge-orange { color: var(--amber);  background: var(--amber-bg); }
  .badge-gray   { color: var(--muted);  background: var(--warm); }

  /* ── Modal ── */
  .cp-modal-bg {
    position: fixed; inset: 0; background: rgba(26,26,26,0.5);
    backdrop-filter: blur(6px); z-index: 100;
    display: flex; align-items: center; justify-content: center;
  }
  .cp-modal {
    background: var(--surface); border: 1px solid var(--border);
    border-radius: 16px; max-width: 520px; width: 90%; padding: 32px;
    position: relative; box-shadow: 0 20px 60px rgba(26,26,26,0.2);
  }
  .cp-modal::before {
    content: ''; position: absolute; top: 0; left: 0; right: 0; height: 3px;
    background: var(--red); border-radius: 16px 16px 0 0;
  }

  /* ── Section title ── */
  .cp-section-title {
    font-family: 'DM Sans', sans-serif; font-weight: 600; font-size: 0.7rem;
    letter-spacing: 0.08em; text-transform: uppercase; color: var(--muted);
    margin-bottom: 16px; display: flex; align-items: center; gap: 10px;
  }
  .cp-section-title::after { content: ''; flex: 1; height: 1px; background: var(--border); }

  /* ── KPI ── */
  .cp-kpi { border-left: 3px solid; padding-left: 16px; }

  /* ── Scrollbar ── */
  .cp-scrollbar::-webkit-scrollbar { width: 4px; }
  .cp-scrollbar::-webkit-scrollbar-track { background: var(--warm); }
  .cp-scrollbar::-webkit-scrollbar-thumb { background: var(--red-mid); border-radius: 4px; }

  /* ── Toast ── */
  .toast-container { position: fixed; bottom: 24px; right: 24px; z-index: 999; display: flex; flex-direction: column; gap: 8px; }
  .toast {
    font-family: 'DM Sans', sans-serif; font-weight: 500; font-size: 0.8rem;
    padding: 12px 18px; border-radius: 10px; border-left: 3px solid;
    background: white; box-shadow: 0 4px 20px var(--shadow2);
    animation: toastin 0.25s cubic-bezier(0.34,1.56,0.64,1);
    max-width: 320px;
  }
  @keyframes toastin { from { transform: translateX(30px); opacity: 0; } to { transform: translateX(0); opacity: 1; } }

  /* ── Tabs ── */
  .tab-btn {
    font-family: 'DM Sans', sans-serif; font-weight: 600; font-size: 0.75rem;
    letter-spacing: 0.03em; text-transform: uppercase; padding: 10px 18px;
    border-bottom: 2px solid transparent; cursor: pointer; color: var(--muted);
    transition: all 0.15s; background: none; border-top: none; border-left: none; border-right: none;
  }
  .tab-btn.active { color: var(--red); border-bottom-color: var(--red); }
  .tab-btn:hover { color: var(--text); }

  /* ── Corner decorations (compatibility) ── */
  .corner-tl, .corner-tr, .corner-bl, .corner-br { position: absolute; width: 12px; height: 12px; }
  .corner-tl { top: -1px; left: -1px; border-top: 2px solid var(--red); border-left: 2px solid var(--red); border-radius: 2px 0 0 0; }
  .corner-tr { top: -1px; right: -1px; border-top: 2px solid var(--red); border-right: 2px solid var(--red); border-radius: 0 2px 0 0; }
  .corner-bl { bottom: -1px; left: -1px; border-bottom: 2px solid var(--red); border-left: 2px solid var(--red); border-radius: 0 0 0 2px; }
  .corner-br { bottom: -1px; right: -1px; border-bottom: 2px solid var(--red); border-right: 2px solid var(--red); border-radius: 0 0 2px 0; }

  /* ── Scan line removed — clean theme ── */
  .scan-line { display: none; }

  /* ── Blink kept for status indicators ── */
  .blink { animation: blink 1.8s ease-in-out infinite; }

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
  }
  @keyframes blink { 0%,100% { opacity:1; } 50% { opacity:0.3; } }

  /* ── Glow aliases ── */
  .cp-glow-cyan { box-shadow: 0 0 0 3px rgba(200,16,46,0.15) !important; border-color: var(--red) !important; }
  .cp-glow-pink { box-shadow: 0 0 0 3px rgba(200,16,46,0.1) !important; }

  /* ── Utility ── */
  .cp-mono { font-family: 'DM Mono', monospace; }
  .cp-title { font-family: 'Syne', sans-serif; font-weight: 800; letter-spacing: -0.02em; }
  .divider { height: 1px; background: var(--border); margin: 20px 0; }
  .text-red { color: var(--red); }
  .text-muted { color: var(--muted); }
  .bg-warm { background: var(--warm); }

  /* ── Page fade in ── */
  @keyframes pagein { from { opacity: 0; transform: translateY(6px); } to { opacity: 1; transform: translateY(0); } }
  .page-content { animation: pagein 0.3s ease; }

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
    .lg\:grid-cols-6,
    .md\:grid-cols-3 {
      grid-template-columns: repeat(2, 1fr) !important;
    }
    /* Quick actions + activity: stack */
    .lg\:col-span-2 { grid-column: span 1 !important; }
    .lg\:grid-cols-3 { grid-template-columns: 1fr !important; }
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
    .xl\:grid-cols-3,
    .md\:grid-cols-2 { grid-template-columns: 1fr !important; }
    /* Stats inside policy/group cards */
    .grid.grid-cols-2.gap-2 { grid-template-columns: repeat(2, 1fr) !important; }
    /* KPI number */
    .t-display.text-3xl { font-size: 1.5rem !important; }
    /* Tab buttons: smaller */
    .tab-btn { padding: 8px 10px !important; font-size: 0.62rem !important; }
    /* Device detail grid */
    .grid.grid-cols-2.md\:grid-cols-4 {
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
</style>
"""

def nav(active: str) -> str:
    role = "SUPER_ADMIN"
    pages = [("dashboard","/dashboard","Overview"),("devices","/devices","Devices"),
             ("policies","/policies","Policies"),("findings","/findings","Findings"),
             ("jobs","/jobs","Jobs"),("sla","/sla","SLA"),("ndpa","/reports/ndpa","NDPA"),
             ("groups","/groups","Groups"),("users","/users","Users"),("audit","/audit","Audit")]
    links = ""
    mobile_links = ""
    for key, href, label in pages:
        is_active = key == active
        ac = " active" if is_active else ""
        links += f'''<a href="{href}" class="nav-link{ac}">{label}</a>'''
        mobile_links += f'''<a href="{href}" class="{ac.strip()}">{label}</a>'''
    return f"""
<nav style="background:white;border-bottom:1px solid #e8e3de;position:sticky;top:0;z-index:50;box-shadow:0 1px 4px rgba(26,26,26,0.06)">
  <style>
    .nav-link {{
      font-family:'DM Sans',sans-serif; font-weight:500; font-size:0.8rem;
      color:#7a7268; padding:18px 14px; display:inline-block;
      border-bottom:2px solid transparent; transition:all 0.15s;
      text-decoration:none; white-space:nowrap;
    }}
    .nav-link:hover {{ color:#1a1a1a; border-bottom-color:#e8e3de; }}
    .nav-link.active {{ color:#c8102e; border-bottom-color:#c8102e; font-weight:600; }}
    .nav-brand {{ font-family:'Syne',sans-serif; font-weight:800; font-size:1.1rem; letter-spacing:-0.02em; color:#1a1a1a; text-decoration:none; }}
    .nav-badge {{ font-family:'DM Mono',monospace; font-size:0.6rem; background:#f0ebe5; color:#7a7268; padding:2px 7px; border-radius:4px; border:1px solid #e8e3de; }}
    .status-dot {{ width:6px; height:6px; background:#1a7a4a; border-radius:50%; display:inline-block; box-shadow:0 0 0 2px rgba(26,122,74,0.2); }}
    .logout-btn {{
      font-family:'DM Sans',sans-serif; font-weight:600; font-size:0.75rem;
      color:#c8102e; background:none; border:1.5px solid #c8102e; border-radius:7px;
      padding:6px 14px; cursor:pointer; transition:all 0.15s; text-decoration:none;
    }}
    .logout-btn:hover {{ background:#f5e6e9; }}
  </style>
  <div style="width:100%;max-width:1440px;margin:0 auto;padding:0 16px;display:flex;align-items:center;justify-content:space-between;height:56px;box-sizing:border-box;min-width:0">
    <div style="display:flex;align-items:center;gap:8px;flex-shrink:0;min-width:0">
      <div style="width:30px;height:30px;background:linear-gradient(135deg,#c8102e,#9b0a22);border-radius:8px;display:flex;align-items:center;justify-content:center;flex-shrink:0">
        <svg width="16" height="16" viewBox="0 0 16 16" fill="white"><path d="M8 1L14 4.5V11.5L8 15L2 11.5V4.5L8 1Z" fill-opacity="0.9"/><circle cx="8" cy="8" r="2.5" fill="white"/></svg>
      </div>
      <a href="/dashboard" class="nav-brand">AVPCM<span style="color:#c8102e">-ZT</span></a>
      <span class="nav-badge">v2.0</span>
    </div>
    <div style="display:flex;align-items:center;overflow-x:auto;flex:1;min-width:0;margin:0 8px" id="nav-links">{links}</div>
    <div style="display:flex;align-items:center;gap:8px;flex-shrink:0;min-width:0">
      <!-- Group Switcher (Super Admin only) -->
      <div id="nav-group-switcher" style="display:none;align-items:center;gap:6px">
        <select id="nav-group-select" onchange="switchGroupScope()" style="font-family:'DM Sans',sans-serif;font-size:0.75rem;border:1.5px solid var(--border2);border-radius:7px;padding:5px 10px;background:white;color:var(--dark);cursor:pointer;outline:none">
          <option value="">All Groups</option>
        </select>
      </div>
      <!-- Impersonate Toggle (Super Admin only) -->
      <button id="nav-impersonate-btn" onclick="toggleImpersonate()" style="display:none;font-family:'DM Sans',sans-serif;font-size:0.75rem;font-weight:600;background:none;border:1px solid var(--border);border-radius:7px;padding:5px 12px;cursor:pointer;color:var(--muted);align-items:center;gap:4px">👁 Impersonate</button>
      <div style="display:flex;align-items:center;gap:6px">
        <span class="status-dot blink"></span>
        <span style="font-family:'DM Mono',monospace;font-size:0.7rem;color:#1a7a4a;font-weight:500">ONLINE</span>
      </div>
      <span id="nav-role-badge" style="font-family:'DM Mono',monospace;font-size:0.65rem;background:#f5e6e9;color:#c8102e;padding:3px 8px;border-radius:4px;font-weight:500"></span>
      <button onclick="localStorage.removeItem('avpcm_token');localStorage.removeItem('avpcm_role');localStorage.removeItem('avpcm_group_id');localStorage.removeItem('avpcm_impersonate');location.href='/login'" class="logout-btn">Sign out</button>
      <!-- Hamburger — mobile only -->
      <button id="nav-hamburger" onclick="toggleMobileMenu(this)" aria-label="Menu">
        <span></span><span></span><span></span>
      </button>
    </div>
  </div>
</nav>
<!-- Mobile dropdown menu -->
<div id="mobile-menu">{mobile_links}</div>
<!-- Impersonate Banner -->
<div id="nav-impersonate-banner" style="display:none;background:var(--amber);color:white;padding:8px 24px;font-family:'DM Sans',sans-serif;font-size:0.8rem;font-weight:600;align-items:center;justify-content:space-between;position:sticky;top:56px;z-index:49">
  <span>👁 Viewing as Network Admin — Impersonate mode active</span>
  <button onclick="toggleImpersonate()" style="background:rgba(255,255,255,0.2);border:none;color:white;padding:4px 12px;border-radius:5px;cursor:pointer;font-weight:600;font-size:0.75rem">Exit</button>
</div>
<script>
(function(){{
  var role = localStorage.getItem('avpcm_role') || 'SUPER_ADMIN';
  var badge = document.getElementById('nav-role-badge');
  if(badge) badge.textContent = role === 'SUPER_ADMIN' ? 'SUPER ADMIN' : 'NET ADMIN';

  if(role === 'NETWORK_ADMIN') {{
    var links = document.querySelectorAll('#nav-links a');
    links.forEach(function(l) {{
      if(l.href.includes('/groups') || l.href.includes('/users') || l.href.includes('/audit')) l.style.display='none';
    }});
  }}

  // Super Admin: show group switcher
  if(role === 'SUPER_ADMIN') {{
    var switcher = document.getElementById('nav-group-switcher');
    if(switcher) {{
      switcher.style.display='flex';
      // Load groups into switcher
      fetch('/api/groups').then(r=>r.json()).then(data=>{{
        var sel = document.getElementById('nav-group-select');
        if(!sel) return;
        sel.innerHTML = '<option value="">All Groups</option>';
        // Recursively flatten the full group tree into the dropdown
        function appendGroupOptions(groups, depth) {{
          (groups||[]).forEach(function(g) {{
            var o = document.createElement('option');
            o.value = g.group_id;
            o.textContent = (depth > 0 ? ('  '.repeat(depth) + '↳ ') : '') + g.name;
            sel.appendChild(o);
            if(g.subgroups && g.subgroups.length) appendGroupOptions(g.subgroups, depth + 1);
          }});
        }}
        appendGroupOptions(data.groups||[], 0);
        // Restore saved scope
        var saved = localStorage.getItem('avpcm_scope_group');
        if(saved) sel.value = saved;
      }}).catch(function(){{}});
    }}

    var impBtn = document.getElementById('nav-impersonate-btn');
    if(impBtn) impBtn.style.display='inline-flex';
  }}
}})();

function switchGroupScope() {{
  var sel = document.getElementById('nav-group-select');
  var gid = sel.value;
  localStorage.setItem('avpcm_scope_group', gid);
  // Reload current page to apply scope
  window.location.reload();
}}

function toggleImpersonate() {{
  var current = localStorage.getItem('avpcm_impersonate') === 'true';
  if(!current) {{
    var gid = document.getElementById('nav-group-select').value;
    if(!gid) {{ alert('Select a group to impersonate first'); return; }}
    localStorage.setItem('avpcm_impersonate', 'true');
    localStorage.setItem('avpcm_impersonate_group', gid);
    document.getElementById('nav-impersonate-btn').textContent = '⊘ Exit View';
    document.getElementById('nav-impersonate-btn').style.background = 'var(--amber)';
    document.getElementById('nav-impersonate-btn').style.color = 'white';
    document.getElementById('nav-impersonate-banner').style.display='flex';
  }} else {{
    localStorage.removeItem('avpcm_impersonate');
    localStorage.removeItem('avpcm_impersonate_group');
    document.getElementById('nav-impersonate-btn').textContent = '👁 Impersonate';
    document.getElementById('nav-impersonate-btn').style.background = 'none';
    document.getElementById('nav-impersonate-btn').style.color = 'var(--muted)';
    document.getElementById('nav-impersonate-banner').style.display='none';
  }}
}}

// Show impersonate banner if active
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
</script>"""

def policy_type_help_js() -> str:
    return """
const POLICY_TYPE_HINTS = {
  disk_encryption: 'Verifies BitLocker is enabled on the system drive.',
  rdp_disabled: 'Checks and disables Remote Desktop if not required.',
  firewall: 'Ensures Windows Defender Firewall is active for all profiles.',
  auto_updates: 'Ensures Windows Update is configured to install security patches automatically.',
  patch_management: 'Verifies there are no pending Windows updates and installs missing updates.',
  screen_lock: 'Verifies automatic screen lock timeout is configured.',
  password_policy: 'Checks password complexity, length, and expiry settings.',
  antivirus: 'Ensures endpoint antivirus is active and real-time protection is enabled.',
  blacklisted_software: 'Detects applications that are forbidden by policy.',
};
function updatePolicyTypeHelp(el) {
  const help = document.getElementById('p-type-help');
  if (!help) return;
  help.textContent = POLICY_TYPE_HINTS[el.value] || 'Select a policy type to view guidance.';
}
"""


def policy_modal() -> str:
    return """
<!-- Policy Modal -->
<div id="m-policy" class="cp-modal-bg hidden">
  <div class="cp-modal">
    <h3 class="t-heading text-lg mb-5" style="color:var(--charcoal)">Create Policy</h3>
    <div style="margin-bottom:14px">
      <label class="t-label" style="color:var(--muted);display:block;margin-bottom:6px">Policy Name</label>
      <input id="p-name" class="cp-input" placeholder="e.g. Firewall Enforcement">
    </div>
    <div style="margin-bottom:14px">
      <label class="t-label" style="color:var(--muted);display:block;margin-bottom:6px">Type</label>
      <select id="p-type" class="cp-select" onchange="updatePolicyTypeHelp(this)">
        <option value="">Select policy type</option>
        <option value="disk_encryption">Disk Encryption (BitLocker)</option>
        <option value="rdp_disabled">RDP Security</option>
        <option value="firewall">Firewall Enforcement</option>
        <option value="auto_updates">Auto Updates</option>
        <option value="patch_management">Patch Management</option>
        <option value="screen_lock">Screen Lock</option>
        <option value="password_policy">Password Policy</option>
        <option value="antivirus">Antivirus Protection</option>
        <option value="blacklisted_software">Blacklisted Software</option>
      </select>
      <p id="p-type-help" class="text-xs" style="color:var(--muted);margin-top:10px;line-height:1.5;min-height:40px">Select a policy type to view guidance.</p>
    </div>
    <div style="margin-bottom:20px">
      <label class="t-label" style="color:var(--muted);display:block;margin-bottom:6px">Description</label>
      <textarea id="p-desc" class="cp-input resize-none" style="height:70px" placeholder="Optional description"></textarea>
    </div>
    <div class="flex gap-3">
      <button onclick="doCreatePolicy()" class="cp-btn cp-btn-green flex-1">Create</button>
      <button onclick="hideModal('m-policy')" class="cp-btn cp-btn-ghost flex-1">Cancel</button>
    </div>
  </div>
</div>
"""

TOAST_JS = """
const _toastContainer = document.createElement('div');
_toastContainer.className = 'toast-container';
document.body.appendChild(_toastContainer);
function toast(msg, type='ok') {
  const styles = {
    ok:   'color:#1a7a4a;border-color:#1a7a4a',
    err:  'color:#c8102e;border-color:#c8102e',
    warn: 'color:#b45309;border-color:#b45309',
    info: 'color:#1d4ed8;border-color:#1d4ed8'
  };
  const t = document.createElement('div');
  t.className = 'toast';
  t.style.cssText = styles[type] || styles.ok;
  t.textContent = msg;
  _toastContainer.appendChild(t);
  setTimeout(()=>t.remove(), 4000);
}
function showModal(id){document.getElementById(id).classList.remove('hidden')}
function hideModal(id){document.getElementById(id).classList.add('hidden')}
"""




# ── Startup ────────────────────────────────────────────────────────────────────
@app.on_event("startup")
def startup():
    from src.db.database import SessionLocal
    db = SessionLocal()
    try:
        ensure_default_admin(db)
    finally:
        db.close()


# ── Login page ─────────────────────────────────────────────────────────────────
@app.get("/register", response_class=HTMLResponse)
def register_page():
    return f"""<!DOCTYPE html><html lang="en"><head><meta charset="UTF-8">
<title>AVPCM-ZT — Register Organisation</title>{BASE_STYLES}
<style>
  body {{ background: linear-gradient(135deg, #f8f7f5 0%, #f0ebe5 100%); }}
  .login-wrap {{ min-height:100vh; display:flex; }}
  .login-left {{
    width: 420px; flex-shrink: 0; background: var(--charcoal);
    display: flex; flex-direction: column; justify-content: space-between;
    padding: 48px 40px; position: relative; overflow: hidden;
  }}
  .login-left::before {{
    content: ''; position: absolute; top: -80px; right: -80px;
    width: 300px; height: 300px; border-radius: 50%;
    background: rgba(255,255,255,0.04);
  }}
  .login-left::after {{
    content: ''; position: absolute; bottom: -60px; left: -60px;
    width: 240px; height: 240px; border-radius: 50%;
    background: rgba(0,0,0,0.12);
  }}
  .login-right {{
    flex: 1; display: flex; align-items: center; justify-content: center; padding: 40px;
  }}
  .login-card {{ width: 100%; max-width: 420px; }}
  @media (max-width: 720px) {{
    .login-left {{ display: none; }}
    body {{ background: white; }}
  }}
</style>
</head>
<body>
<div class="login-wrap">
  <!-- Left panel -->
  <div class="login-left">
    <div style="position:relative;z-index:1">
      <div style="display:flex;align-items:center;gap:10px;margin-bottom:48px">
        <div style="width:36px;height:36px;background:rgba(255,255,255,0.1);border-radius:10px;display:flex;align-items:center;justify-content:center">
          <svg width="18" height="18" viewBox="0 0 16 16" fill="white"><path d="M8 1L14 4.5V11.5L8 15L2 11.5V4.5L8 1Z" fill-opacity="0.9"/><circle cx="8" cy="8" r="2.5" fill="white"/></svg>
        </div>
        <span style="font-family:'Syne',sans-serif;font-weight:800;font-size:1.1rem;color:white;letter-spacing:-0.02em">AVPCM-ZT</span>
      </div>
      <h2 style="font-family:'Syne',sans-serif;font-weight:800;font-size:2rem;color:white;line-height:1.2;margin-bottom:16px;letter-spacing:-0.03em">Register your organisation</h2>
      <p style="color:rgba(255,255,255,0.6);font-size:0.9rem;line-height:1.6">Each organisation gets a fully isolated workspace. Your Super Admin account manages devices, policies, sub-groups, and Network Admins — all scoped to your org.</p>
    </div>
    <div style="position:relative;z-index:1">
      <div style="display:flex;flex-direction:column;gap:14px">
        <div style="display:flex;align-items:center;gap:12px">
          <div style="width:28px;height:28px;background:rgba(255,255,255,0.08);border-radius:8px;display:flex;align-items:center;justify-content:center;flex-shrink:0">
            <svg width="12" height="12" fill="none" viewBox="0 0 16 16"><rect x="2" y="2" width="5" height="5" rx="1" fill="white"/><rect x="9" y="2" width="5" height="5" rx="1" fill="white"/><rect x="2" y="9" width="5" height="5" rx="1" fill="white"/><rect x="9" y="9" width="5" height="5" rx="1" fill="white" fill-opacity="0.4"/></svg>
          </div>
          <p style="color:rgba(255,255,255,0.7);font-size:0.8rem">Create unlimited sub-groups and device hierarchies</p>
        </div>
        <div style="display:flex;align-items:center;gap:12px">
          <div style="width:28px;height:28px;background:rgba(255,255,255,0.08);border-radius:8px;display:flex;align-items:center;justify-content:center;flex-shrink:0">
            <svg width="12" height="12" fill="none" viewBox="0 0 16 16"><circle cx="8" cy="8" r="6" stroke="white" stroke-width="1.5"/><path d="M8 5v3l2 2" stroke="white" stroke-width="1.5" stroke-linecap="round"/></svg>
          </div>
          <p style="color:rgba(255,255,255,0.7);font-size:0.8rem">Fully isolated — no other org can see your data</p>
        </div>
        <div style="display:flex;align-items:center;gap:12px">
          <div style="width:28px;height:28px;background:rgba(255,255,255,0.08);border-radius:8px;display:flex;align-items:center;justify-content:center;flex-shrink:0">
            <svg width="12" height="12" fill="none" viewBox="0 0 16 16"><path d="M8 2L3 5v4c0 2.5 2 4.5 5 5 3-0.5 5-2.5 5-5V5L8 2z" stroke="white" stroke-width="1.5" stroke-linejoin="round"/></svg>
          </div>
          <p style="color:rgba(255,255,255,0.7);font-size:0.8rem">NDPA-compliant reports scoped to your organisation</p>
        </div>
      </div>
    </div>
  </div>

  <!-- Right panel -->
  <div class="login-right">
    <div class="login-card">
      <div style="margin-bottom:32px">
        <div style="display:flex;align-items:center;gap:8px;margin-bottom:20px">
          <div style="width:6px;height:6px;background:var(--charcoal);border-radius:50%"></div>
          <span style="font-family:'DM Mono',monospace;font-size:0.7rem;color:var(--muted);letter-spacing:0.05em">NEW ORGANISATION</span>
        </div>
        <h1 style="font-family:'Syne',sans-serif;font-weight:800;font-size:1.8rem;color:var(--charcoal);letter-spacing:-0.03em;margin-bottom:8px">Create your workspace</h1>
        <p style="color:var(--muted);font-size:0.875rem">Set up your organisation and Super Admin account. Takes 10 seconds.</p>
      </div>

      <div id="err" class="hidden" style="background:#fef2f4;border:1px solid #fca5a5;border-radius:8px;padding:12px 16px;margin-bottom:20px;color:#c8102e;font-size:0.85rem"></div>
      <div id="ok-msg" class="hidden" style="background:var(--green-bg);border:1px solid rgba(26,122,74,0.3);border-radius:8px;padding:12px 16px;margin-bottom:20px;color:var(--green);font-size:0.85rem"></div>

      <div style="margin-bottom:16px">
        <label style="display:block;font-weight:600;font-size:0.8rem;color:var(--dark);margin-bottom:6px">Organisation Name</label>
        <input id="org-name" type="text" class="cp-input" placeholder="e.g. Zenith Bank, Lagos">
      </div>
      <div style="margin-bottom:16px">
        <label style="display:block;font-weight:600;font-size:0.8rem;color:var(--dark);margin-bottom:6px">Super Admin Username</label>
        <input id="username" type="text" class="cp-input" placeholder="e.g. admin_zenith" autocomplete="username">
      </div>
      <div style="margin-bottom:8px">
        <label style="display:block;font-weight:600;font-size:0.8rem;color:var(--dark);margin-bottom:6px">Password</label>
        <input id="password" type="password" class="cp-input" placeholder="Min. 8 characters" autocomplete="new-password">
      </div>
      <div style="margin-bottom:28px">
        <label style="display:block;font-weight:600;font-size:0.8rem;color:var(--dark);margin-bottom:6px">Confirm Password</label>
        <input id="confirm" type="password" class="cp-input" placeholder="Re-enter password" onkeydown="if(event.key==='Enter')doRegister()">
      </div>

      <button onclick="doRegister()" class="cp-btn" style="width:100%;padding:12px 20px;font-size:0.875rem;border-radius:10px;justify-content:center;background:var(--charcoal);color:white;border:none;cursor:pointer" id="reg-btn">
        Create Organisation
      </button>

      <p style="text-align:center;margin-top:16px;font-size:0.8rem">
        Already have an account? <a href="/login" style="color:var(--red);font-weight:600;text-decoration:none">Sign in →</a>
      </p>
    </div>
  </div>
</div>

<script>
async function doRegister() {{
  const org  = document.getElementById('org-name').value.trim();
  const user = document.getElementById('username').value.trim();
  const pass = document.getElementById('password').value;
  const conf = document.getElementById('confirm').value;
  const err  = document.getElementById('err');
  const ok   = document.getElementById('ok-msg');
  const btn  = document.getElementById('reg-btn');

  err.classList.add('hidden');
  ok.classList.add('hidden');

  if (!org)  {{ err.textContent = 'Organisation name is required'; err.classList.remove('hidden'); return; }}
  if (!user) {{ err.textContent = 'Username is required'; err.classList.remove('hidden'); return; }}
  if (!pass) {{ err.textContent = 'Password is required'; err.classList.remove('hidden'); return; }}
  if (pass !== conf) {{ err.textContent = 'Passwords do not match'; err.classList.remove('hidden'); return; }}
  if (pass.length < 8) {{ err.textContent = 'Password must be at least 8 characters'; err.classList.remove('hidden'); return; }}

  btn.textContent = 'Creating...'; btn.disabled = true;

  try {{
    const r = await fetch('/auth/register', {{
      method: 'POST',
      headers: {{'Content-Type': 'application/json'}},
      body: JSON.stringify({{org_name: org, username: user, password: pass}})
    }});
    const data = await r.json();
    if (data.ok) {{
      ok.innerHTML = `Organisation <strong>${{data.org_name}}</strong> created. Redirecting to login...`;
      ok.classList.remove('hidden');
      btn.textContent = 'Done!';
      setTimeout(() => window.location.href = '/login', 2000);
    }} else {{
      err.textContent = data.error || 'Registration failed';
      err.classList.remove('hidden');
      btn.textContent = 'Create Organisation'; btn.disabled = false;
    }}
  }} catch(e) {{
    err.textContent = 'Connection error — is the server running?';
    err.classList.remove('hidden');
    btn.textContent = 'Create Organisation'; btn.disabled = false;
  }}
}}
</script></body></html>"""


from pydantic import BaseModel as _BM
class _RegisterReq(_BM):
    org_name:  str
    username:  str
    password:  str

@app.post("/auth/register")
def auth_register(req: _RegisterReq, db=Depends(get_db)):
    from src.services.auth_service import register_organisation
    result = register_organisation(db, req.org_name, req.username, req.password)
    if not result["ok"]:
        return JSONResponse({"ok": False, "error": result["error"]}, status_code=400)
    return {"ok": True, "org_name": result["org_name"], "group_id": result["group_id"]}


@app.get("/login", response_class=HTMLResponse)
def login_page():
    return f"""<!DOCTYPE html><html lang="en"><head><meta charset="UTF-8">
<title>AVPCM-ZT — Sign In</title>{BASE_STYLES}
<style>
  body {{ background: linear-gradient(135deg, #f8f7f5 0%, #f0ebe5 100%); }}
  .login-wrap {{ min-height:100vh; display:flex; }}
  .login-left {{
    width: 420px; flex-shrink: 0; background: var(--red);
    display: flex; flex-direction: column; justify-content: space-between;
    padding: 48px 40px; position: relative; overflow: hidden;
  }}
  .login-left::before {{
    content: ''; position: absolute; top: -80px; right: -80px;
    width: 300px; height: 300px; border-radius: 50%;
    background: rgba(255,255,255,0.06);
  }}
  .login-left::after {{
    content: ''; position: absolute; bottom: -60px; left: -60px;
    width: 240px; height: 240px; border-radius: 50%;
    background: rgba(0,0,0,0.08);
  }}
  .login-right {{
    flex: 1; display: flex; align-items: center; justify-content: center; padding: 40px;
  }}
  .login-card {{ width: 100%; max-width: 400px; }}
  @media (max-width: 720px) {{
    .login-left {{ display: none; }}
    body {{ background: white; }}
  }}
</style>
</head>
<body>
<div class="login-wrap">
  <!-- Left panel -->
  <div class="login-left">
    <div style="position:relative;z-index:1">
      <div style="display:flex;align-items:center;gap:10px;margin-bottom:48px">
        <div style="width:36px;height:36px;background:rgba(255,255,255,0.2);border-radius:10px;display:flex;align-items:center;justify-content:center">
          <svg width="18" height="18" viewBox="0 0 16 16" fill="white"><path d="M8 1L14 4.5V11.5L8 15L2 11.5V4.5L8 1Z" fill-opacity="0.9"/><circle cx="8" cy="8" r="2.5" fill="white"/></svg>
        </div>
        <span style="font-family:'Syne',sans-serif;font-weight:800;font-size:1.1rem;color:white;letter-spacing:-0.02em">AVPCM-ZT</span>
      </div>
      <h2 style="font-family:'Syne',sans-serif;font-weight:800;font-size:2rem;color:white;line-height:1.2;margin-bottom:16px;letter-spacing:-0.03em">Automated Vulnerability & Patch Management</h2>
      <p style="color:rgba(255,255,255,0.7);font-size:0.9rem;line-height:1.6">Zero Trust endpoint security platform for enterprise environments. Monitor, detect, and remediate threats across your entire infrastructure.</p>
    </div>
    <div style="position:relative;z-index:1">
      <div style="display:flex;gap:24px">
        <div><p style="font-family:'Syne',sans-serif;font-weight:700;font-size:1.5rem;color:white">Zero Trust</p><p style="color:rgba(255,255,255,0.6);font-size:0.75rem">Architecture</p></div>
        <div><p style="font-family:'Syne',sans-serif;font-weight:700;font-size:1.5rem;color:white">Real-time</p><p style="color:rgba(255,255,255,0.6);font-size:0.75rem">Monitoring</p></div>
        <div><p style="font-family:'Syne',sans-serif;font-weight:700;font-size:1.5rem;color:white">NDPA</p><p style="color:rgba(255,255,255,0.6);font-size:0.75rem">Compliant</p></div>
      </div>
    </div>
  </div>

  <!-- Right panel -->
  <div class="login-right">
    <div class="login-card">
      <div style="margin-bottom:36px">
        <div style="display:flex;align-items:center;gap:8px;margin-bottom:24px">
          <div style="width:6px;height:6px;background:var(--red);border-radius:50%"></div>
          <span style="font-family:'DM Mono',monospace;font-size:0.7rem;color:var(--muted);letter-spacing:0.05em">SECURE ACCESS</span>
        </div>
        <h1 style="font-family:'Syne',sans-serif;font-weight:800;font-size:1.8rem;color:var(--charcoal);letter-spacing:-0.03em;margin-bottom:8px">Sign in to your account</h1>
        <p style="color:var(--muted);font-size:0.875rem">Enter your credentials to access the security console.</p>
      </div>

      <div id="err" class="hidden" style="background:#fef2f4;border:1px solid #fca5a5;border-radius:8px;padding:12px 16px;margin-bottom:20px;color:#c8102e;font-size:0.85rem"></div>

      <div style="margin-bottom:16px">
        <label style="display:block;font-weight:600;font-size:0.8rem;color:var(--dark);margin-bottom:6px">Username</label>
        <input id="username" type="text" class="cp-input" placeholder="Enter username" autocomplete="username">
      </div>
      <div style="margin-bottom:28px">
        <label style="display:block;font-weight:600;font-size:0.8rem;color:var(--dark);margin-bottom:6px">Password</label>
        <input id="password" type="password" class="cp-input" placeholder="Enter password" onkeydown="if(event.key==='Enter')doLogin()" autocomplete="current-password">
      </div>

      <button onclick="doLogin()" class="cp-btn cp-btn-red" style="width:100%;padding:12px 20px;font-size:0.875rem;border-radius:10px;justify-content:center" id="login-btn">
        Sign In
      </button>

      <p style="text-align:center;margin-top:12px;font-size:0.8rem"><a href="/register" style="color:var(--red);font-weight:600;text-decoration:none">Register your organisation →</a></p>
    </div>
  </div>
</div>

<script>
async function doLogin() {{
  const u = document.getElementById('username').value;
  const p = document.getElementById('password').value;
  const err = document.getElementById('err');
  const btn = document.getElementById('login-btn');
  err.classList.add('hidden');
  btn.textContent = 'Signing in...';
  btn.disabled = true;
  try {{
    const r = await fetch('/auth/login', {{
      method:'POST', headers:{{'Content-Type':'application/json'}},
      body: JSON.stringify({{username:u, password:p}})
    }});
    const data = await r.json();
    if (data.ok) {{
      localStorage.setItem('avpcm_token', data.token);
      localStorage.setItem('avpcm_role', data.role || 'SUPER_ADMIN');
      localStorage.setItem('avpcm_group_id', data.group_id || '');
      document.cookie = 'avpcm_token=' + data.token + ';path=/;max-age=28800;SameSite=Lax';
      window.location.href = '/dashboard';
    }} else {{
      err.textContent = data.error || 'Authentication failed';
      err.classList.remove('hidden');
      btn.textContent = 'Sign In';
      btn.disabled = false;
    }}
  }} catch(e) {{
    err.textContent = 'Connection error — is the server running?';
    err.classList.remove('hidden');
    btn.textContent = 'Sign In';
    btn.disabled = false;
  }}
}}
// Redirect if already logged in — verify token is still valid first
const token = localStorage.getItem('avpcm_token');
if (token) {{
  fetch('/auth/verify', {{headers: {{'Authorization': 'Bearer ' + token}}}})
    .then(r => r.json())
    .then(d => {{
      if (d.ok) {{ window.location.href = '/dashboard'; }}
      else {{ localStorage.removeItem('avpcm_token'); document.cookie = 'avpcm_token=;expires=Thu, 01 Jan 1970 00:00:00 GMT;path=/'; }}
    }})
    .catch(() => {{ localStorage.removeItem('avpcm_token'); document.cookie = 'avpcm_token=;expires=Thu, 01 Jan 1970 00:00:00 GMT;path=/'; }});
}}
</script></body></html>"""

# ── Auth endpoint ──────────────────────────────────────────────────────────────
from pydantic import BaseModel as _BM
class _LoginReq(_BM):
    username: str
    password: str

class _RefreshTokenReq(_BM):
    refresh_token: str

@app.post("/auth/login")
def auth_login(req: _LoginReq, request: Request, db = Depends(get_db)):
    """
    Authenticate user and issue access + refresh tokens.
    
    Phase 1 Security: Uses Argon2id password hashing and JWT tokens with refresh support.
    """
    ip_address = request.client.host if request.client else None
    user_agent = request.headers.get("user-agent")
    
    result = login_admin(db, req.username, req.password, ip_address, user_agent)
    if not result["ok"]:
        return JSONResponse({"ok": False, "error": result["error"]}, status_code=401)
    
    response = JSONResponse({
        "ok": True,
        "access_token": result["access_token"],
        "refresh_token": result["refresh_token"],
        "token_type": result["token_type"],
        "role": result.get("role", "SUPER_ADMIN"),
        "group_id": result.get("group_id"),
        "user_id": result.get("user_id"),
    })
    
    # Set access token in secure cookie for browser-based clients
    response.set_cookie(
        "avpcm_token",
        result["access_token"],
        httponly=True,
        secure=True,
        samesite="Strict",
        max_age=900  # 15 minutes
    )
    
    return response


@app.post("/auth/refresh")
def auth_refresh(req: _RefreshTokenReq, db = Depends(get_db)):
    """
    Exchange a refresh token for a new access token.
    
    Phase 1 Security: Supports token refresh without re-authentication.
    """
    result = refresh_access_token(db, req.refresh_token)
    if not result["ok"]:
        return JSONResponse({"ok": False, "error": result["error"]}, status_code=401)
    
    response = JSONResponse({
        "ok": True,
        "access_token": result["access_token"],
        "token_type": result["token_type"],
    })
    
    response.set_cookie(
        "avpcm_token",
        result["access_token"],
        httponly=True,
        secure=True,
        samesite="Strict",
        max_age=900  # 15 minutes
    )
    
    return response


@app.post("/auth/logout")
def auth_logout(request: Request, db = Depends(get_db)):
    """
    Logout user and revoke tokens.
    
    Phase 1 Security: Invalidates all sessions and revokes refresh token.
    """
    token = request.cookies.get("avpcm_token") or \
            request.headers.get("Authorization", "").replace("Bearer ", "")
    
    if token:
        try:
            from src.services.token_service import verify_token
            payload = verify_token(token, token_type="access")
            user_id = payload.get("user_id")
            
            # Attempt to revoke the refresh token if provided
            refresh_token = request.headers.get("X-Refresh-Token")
            logout_user(db, user_id, refresh_token)
        except Exception:
            pass
    
    response = JSONResponse({"ok": True})
    response.delete_cookie("avpcm_token")
    return response


@app.get("/auth/me")
def auth_me(request: Request, db = Depends(get_db)):
    """Get current user info from token."""
    token = request.cookies.get("avpcm_token") or \
            request.headers.get("Authorization", "").replace("Bearer ", "")
    
    if not token:
        return JSONResponse({"ok": False, "error": "Unauthorized"}, status_code=401)
    
    scope = get_scope_from_token(token, db)
    if not scope:
        return JSONResponse({"ok": False, "error": "Invalid token"}, status_code=401)
    
    return {
        "ok": True,
        "user_id": scope.user_id,
        "role": scope.role,
        "group_id": scope.group_id,
    }


@app.get("/auth/verify")
def auth_verify(request: Request):
    token = request.cookies.get("avpcm_token") or \
            request.headers.get("Authorization", "").replace("Bearer ", "")
    return {"ok": bool(token and verify_admin_token(token))}


@app.get("/api/audit")
def api_audit_log(request: Request, limit: int = 200, db = Depends(get_db)):
    from src.services.auth_service import get_scope_from_token
    token = request.cookies.get("avpcm_token") or             request.headers.get("Authorization", "").replace("Bearer ", "")
    if not token:
        return JSONResponse({"logs": []})
    scope = get_scope_from_token(token, db)
    if not scope or scope.is_network_admin():
        return JSONResponse({"logs": [], "error": "Forbidden"}, status_code=403)
    from sqlalchemy import text as _t
    rows = db.execute(_t("""
        SELECT log_id, user_id, action, detail, created_at
        FROM audit_logs ORDER BY created_at DESC LIMIT :limit
    """), {"limit": limit}).fetchall()
    return {"logs": [{"log_id": r[0], "user_id": r[1], "action": r[2],
                      "detail": r[3], "created_at": str(r[4])} for r in rows]}


# ── Auth guard middleware for dashboard pages ──────────────────────────────────
# UI pages that require a user session
PROTECTED_PREFIXES = ["/dashboard", "/devices", "/policies", "/findings", "/jobs", "/sla", "/reports", "/api/dashboard", "/api/groups", "/api/users", "/api/devices", "/api/audit", "/groups", "/users", "/audit"]
# Agent-facing API routes use device tokens handled inside the route — exempt from user session check
PUBLIC_PATHS = ["/login", "/register", "/auth/", "/agents/", "/scans/", "/jobs/", "/policies/", "/static/"]
# NOTE: /api/ is NOT public — scope is injected for all API calls
# Agent-facing routes (/agents/, /scans/, /jobs/, /policies/) use device auth not user tokens

@app.middleware("http")
async def auth_guard(request: Request, call_next):
    path = request.url.path
    # Only protect HTML dashboard pages
    is_protected = any(path.startswith(p) for p in PROTECTED_PREFIXES)
    is_public    = any(path.startswith(p) for p in PUBLIC_PATHS) or path == "/"
    if is_protected and not is_public:
        # Check cookie
        token = request.cookies.get("avpcm_token")
        if not token:
            response = RedirectResponse(url="/login", status_code=302)
            response.delete_cookie("avpcm_token")
            return response
        from src.db.database import SessionLocal as _SL
        _db = _SL()
        try:
            scope = get_scope_from_token(token, _db)
        finally:
            _db.close()
        if not scope:
            response = RedirectResponse(url="/login", status_code=302)
            response.delete_cookie("avpcm_token")
            return response
        request.state.scope = scope
    return await call_next(request)


# ── Device offline detection ───────────────────────────────────────────────────
@app.post("/api/internal/check-device-health")
def check_device_health(db = Depends(get_db)):
    """
    Mark devices as DEGRADED or OFFLINE_SUSPECTED based on missed heartbeats.
    Call this on a schedule (e.g. every 5 minutes via a cron or background task).
    """
    from sqlalchemy import text as _t
    try:
        # DEGRADED: no heartbeat for > 15 minutes
        db.execute(_t("""
            UPDATE devices SET status = 'DEGRADED'
            WHERE status = 'ACTIVE'
            AND last_seen < datetime('now', '-15 minutes')
        """))
        # OFFLINE_SUSPECTED: no heartbeat for > 30 minutes
        db.execute(_t("""
            UPDATE devices SET status = 'OFFLINE_SUSPECTED'
            WHERE status IN ('ACTIVE', 'DEGRADED')
            AND last_seen < datetime('now', '-30 minutes')
        """))
        db.commit()
        return {"ok": True, "message": "Device health check complete"}
    except Exception as e:
        return {"ok": False, "error": str(e)}

# ── Dashboard ──────────────────────────────────────────────────────────────────
@app.get("/", response_class=HTMLResponse)
def root(): return RedirectResponse(url="/dashboard")

@app.get("/dashboard", response_class=HTMLResponse)
def dashboard():
    return f"""<!DOCTYPE html><html lang="en"><head><meta charset="UTF-8">
<title>AVPCM-ZT // OVERVIEW</title>{BASE_STYLES}</head>
<body>
{nav("dashboard")}
<div class="max-w-screen-2xl mx-auto px-6 py-8 page-content" style="position:relative;z-index:1">

  <!-- Header -->
  <div class="mb-8 flex items-end justify-between">
    <div>
      <p class="t-label mb-1" style="color:var(--muted)">System Status Overview</p>
      <h1 class="t-display text-3xl" style="color:var(--charcoal)">Security Dashboard</h1>
    </div>
    <div class="flex gap-3">
      <button onclick="loadAll()" class="cp-btn cp-btn-ghost">&#8635; Refresh</button>
      <button onclick="showModal('m-enroll');loadGroupsForEnroll()" class="cp-btn cp-btn-red">+ Enroll Device</button>
    </div>
  </div>

  <!-- Group overview — Super Admin only -->
  <div id="groups-overview" class="hidden mb-8">
    <div class="flex items-center gap-3 mb-4">
      <span class="t-label" style="color:var(--muted)">Groups Overview</span>
      <span style="flex:1;height:1px;background:var(--border)"></span>
    </div>
    <div id="groups-grid" class="grid grid-cols-1 md:grid-cols-2 xl:grid-cols-3 gap-4"></div>
  </div>

  <!-- KPI Grid -->
  <div class="grid grid-cols-2 md:grid-cols-3 lg:grid-cols-6 gap-4 mb-8">
    <div class="cp-card p-5 cp-kpi" style="border-left-color:var(--red)">
      <p class="t-label mb-1" style="color:var(--muted)">Active Devices</p>
      <p class="t-display text-3xl" id="k-devices" style="color:var(--red)">—</p>
    </div>
    <div class="cp-card p-5 cp-kpi" style="border-left-color:var(--red-deep)">
      <p class="t-label mb-1" style="color:var(--muted)">Open Findings</p>
      <p class="t-display text-3xl" id="k-findings" style="color:var(--red-deep)">—</p>
    </div>
    <div class="cp-card p-5 cp-kpi" style="border-left-color:#9b0a22;background:linear-gradient(135deg,#fff 60%,rgba(200,16,46,0.04) 100%)">
      <div style="display:flex;align-items:center;justify-content:space-between;margin-bottom:4px">
        <p class="t-label" style="color:var(--muted)">Critical</p>
        <svg width="14" height="14" viewBox="0 0 16 16" fill="none" style="opacity:0.4"><path d="M8 3v6M8 11v1.5" stroke="#9b0a22" stroke-width="2" stroke-linecap="round"/><circle cx="8" cy="8" r="6.5" stroke="#9b0a22" stroke-width="1.5"/></svg>
      </div>
      <p class="t-display text-3xl" id="k-critical" style="color:#9b0a22">—</p>
    </div>
    <div class="cp-card p-5 cp-kpi" style="border-left-color:var(--amber)">
      <p class="t-label mb-1" style="color:var(--muted)">Active Jobs</p>
      <p class="t-display text-3xl" id="k-jobs" style="color:var(--amber)">—</p>
    </div>
    <div class="cp-card p-5 cp-kpi" style="border-left-color:var(--green)">
      <p class="t-label mb-1" style="color:var(--muted)">Compliance</p>
      <p class="t-display text-3xl" id="k-compliance" style="color:var(--green)">—</p>
    </div>
    <div class="cp-card p-5 cp-kpi" style="border-left-color:var(--blue)">
      <p class="t-label mb-1" style="color:var(--muted)">Policies</p>
      <p class="t-display text-3xl" id="k-policies" style="color:var(--blue)">—</p>
    </div>
  </div>

  <!-- Quick Actions + Activity -->
  <div class="grid grid-cols-1 lg:grid-cols-3 gap-6">
    <!-- Quick Actions -->
    <div class="cp-card p-5">
      <div class="cp-section-title">Quick Actions</div>
      <div style="display:flex;flex-direction:column;gap:10px">
        <button onclick="showModal('m-enroll');loadGroupsForEnroll()" class="cp-btn cp-btn-red" style="justify-content:flex-start">
          <svg width="14" height="14" viewBox="0 0 16 16" fill="none"><circle cx="8" cy="8" r="6.5" stroke="white" stroke-width="1.5"/><path d="M8 5v6M5 8h6" stroke="white" stroke-width="1.5" stroke-linecap="round"/></svg>
          Enroll Device
        </button>
        <button onclick="showModal('m-policy')" class="cp-btn cp-btn-green" style="justify-content:flex-start">
          <svg width="14" height="14" viewBox="0 0 16 16" fill="none"><path d="M3 4h10M3 8h7M3 12h5" stroke="white" stroke-width="1.5" stroke-linecap="round"/></svg>
          Create Policy
        </button>
        <button onclick="showModal('m-job')" class="cp-btn cp-btn-amber" style="justify-content:flex-start">
          <svg width="14" height="14" viewBox="0 0 16 16" fill="none"><path d="M5 3l8 5-8 5V3z" fill="white"/></svg>
          Dispatch Job
        </button>
      </div>
    </div>

    <!-- Recent Activity -->
    <div class="cp-card p-5 lg:col-span-2">
      <div class="cp-section-title">Recent Activity</div>
      <div id="activity" style="display:flex;flex-direction:column;gap:8px">
        <p class="t-mono text-xs" style="color:var(--muted)">Loading...</p>
      </div>
    </div>
  </div>
</div>

<!-- Enroll Modal -->
<div id="m-enroll" class="cp-modal-bg hidden">
  <div class="cp-modal">
    <div style="display:flex;align-items:center;justify-content:space-between;margin-bottom:20px">
      <h3 class="t-heading text-lg" style="color:var(--charcoal)">Enroll New Device</h3>
      <button onclick="hideModal('m-enroll')" style="background:none;border:none;cursor:pointer;color:var(--muted2);font-size:1.4rem;line-height:1;padding:0 4px" title="Close">&#215;</button>
    </div>
    <div style="margin-bottom:14px">
      <label class="t-label" style="color:var(--muted);display:block;margin-bottom:6px">Hostname / Label</label>
      <input id="e-name" class="cp-input" placeholder="e.g. PC-LOANS-01">
    </div>
    <div style="margin-bottom:14px">
      <label class="t-label" style="color:var(--muted);display:block;margin-bottom:6px">IP Address</label>
      <input id="e-ip" class="cp-input" placeholder="e.g. 192.168.1.10">
    </div>
    <div id="e-group-wrap" style="margin-bottom:20px">
      <label class="t-label" style="color:var(--muted);display:block;margin-bottom:6px">Assign to Group</label>
      <select id="e-group" class="cp-select"><option value="">Unassigned (assign later)</option></select>
    </div>
    <div id="e-result" class="hidden" style="background:var(--green-bg);border:1px solid rgba(26,122,74,0.3);border-radius:10px;padding:16px;margin-bottom:20px">
      <p class="t-label mb-1" style="color:var(--green)">Provisioning Code — paste into agent when prompted</p>
      <div style="display:flex;gap:8px;align-items:flex-start;margin-bottom:10px">
        <p id="e-code" class="t-mono text-xs" style="color:var(--charcoal);font-weight:600;word-break:break-all;flex:1"></p>
        <button onclick="navigator.clipboard.writeText(document.getElementById('e-code').textContent).then(()=>toast('Provisioning code copied!'))" class="cp-btn cp-btn-ghost" style="padding:4px 10px;font-size:11px;flex-shrink:0">Copy</button>
      </div>
      <p class="t-label mb-1" style="color:var(--muted);font-size:10px">Raw key (reference)</p>
      <p id="e-key" class="t-mono" style="color:var(--muted2);font-size:10px;word-break:break-all"></p>
      <p id="e-expiry" class="t-mono text-xs mt-2" style="color:var(--amber)"></p>
    </div>
    <div class="flex gap-3">
      <button onclick="doEnroll()" class="cp-btn cp-btn-red flex-1" id="enroll-btn">Generate Key</button>
      <button onclick="hideModal('m-enroll')" class="cp-btn cp-btn-ghost flex-1">Close</button>
    </div>
  </div>
</div>

{policy_modal()}

<!-- Job Modal -->
<div id="m-job" class="cp-modal-bg hidden">
  <div class="cp-modal">
    <h3 class="t-heading text-lg mb-5" style="color:var(--charcoal)">Dispatch Job</h3>
    <div style="margin-bottom:14px">
      <label class="t-label" style="color:var(--muted);display:block;margin-bottom:6px">Device</label>
      <select id="j-device" class="cp-select"><option value="">Select device</option></select>
    </div>
    <div style="margin-bottom:20px">
      <label class="t-label" style="color:var(--muted);display:block;margin-bottom:6px">Job Type</label>
      <select id="j-type" class="cp-select">
        <option value="">Select type</option>
        <option value="SCAN">Vulnerability Scan</option>
        <option value="PATCH">Patch / Remediation</option>
        <option value="COMPLIANCE_CHECK">Compliance Check</option>
        <option value="INVENTORY">Inventory Collection</option>
      </select>
    </div>
    <div class="flex gap-3">
      <button onclick="doCreateJob()" class="cp-btn cp-btn-amber flex-1">Dispatch</button>
      <button onclick="hideModal('m-job')" class="cp-btn cp-btn-ghost flex-1">Cancel</button>
    </div>
  </div>
</div>

<script>
{TOAST_JS}
const isSA = (localStorage.getItem('avpcm_role') || 'SUPER_ADMIN') === 'SUPER_ADMIN';
const scBadge = s => `<span class="badge ${{s==='OPEN'?'badge-red':s==='SUCCESS'?'badge-green':s==='PENDING'?'badge-yellow':s==='RUNNING'?'badge-cyan':'badge-gray'}}">${{s}}</span>`;

function getScopeParams() {{
  const gid = localStorage.getItem('avpcm_impersonate') === 'true'
    ? localStorage.getItem('avpcm_impersonate_group')
    : localStorage.getItem('avpcm_scope_group');
  return gid ? '?scope_group_id=' + gid : '';
}}

function loadAll() {{
  const params = getScopeParams();
  axios.get('/api/dashboard/stats' + params).then(r => {{
    function setKpi(id, val, suffix) {{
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
    setKpi('k-policies',  r.data.policies_count);

    // Group overview for Super Admin
    if (isSA && r.data.groups && r.data.groups.length > 0) {{
      document.getElementById('groups-overview').classList.remove('hidden');
      const rateColor = p => p >= 80 ? 'var(--green)' : p >= 50 ? 'var(--amber)' : 'var(--red)';
      document.getElementById('groups-grid').innerHTML = r.data.groups.map(g => `
        <div class="cp-card p-4" style="cursor:pointer;transition:all 0.15s"
          onclick="localStorage.setItem('avpcm_scope_group','${{g.group_id}}');loadAll()"
          onmouseenter="this.style.borderColor='var(--red)';this.style.boxShadow='0 4px 16px rgba(200,16,46,0.12)'"
          onmouseleave="this.style.borderColor='';this.style.boxShadow=''">
          <div class="flex items-center justify-between mb-3">
            <span style="font-weight:700;color:var(--charcoal)">${{g.name}}</span>
            <div style="display:flex;align-items:center;gap:8px">
              <span class="t-mono text-xs" style="color:var(--muted)">${{g.device_count}} devices</span>
              <span style="color:var(--red);font-size:0.75rem;font-weight:700">→</span>
            </div>
          </div>
          <div class="grid grid-cols-2 gap-3">
            <div style="text-align:center">
              <p class="t-display text-xl" style="color:var(--red)">${{g.findings_count}}</p>
              <p class="t-label text-xs" style="color:var(--muted)">Findings</p>
            </div>
            <div style="text-align:center">
              <p class="t-display text-xl" style="color:${{rateColor(g.compliance_rate)}}">${{g.compliance_rate}}%</p>
              <p class="t-label text-xs" style="color:var(--muted)">Compliant</p>
            </div>
          </div>
        </div>`).join('');

      if (r.data.unassigned_count > 0) {{
        document.getElementById('groups-grid').innerHTML += `
          <div class="cp-card p-4" style="border:1px dashed var(--border2)">
            <div class="flex items-center justify-between">
              <span style="font-weight:600;color:var(--muted)">Unassigned</span>
              <a href="/devices" style="font-size:0.75rem;color:var(--red);font-weight:600">Assign →</a>
            </div>
            <p class="t-display text-2xl mt-2" style="color:var(--amber)">${{r.data.unassigned_count}}</p>
            <p class="t-label text-xs" style="color:var(--muted)">devices awaiting assignment</p>
          </div>`;
      }}
    }}
  }}).catch(() => {{}});

  axios.get('/api/dashboard/recent-activity' + params).then(r => {{
    const el = document.getElementById('activity');
    if (!r.data.length) {{
      el.innerHTML = `<div style="padding:24px;text-align:center">
        <svg width="32" height="32" viewBox="0 0 32 32" fill="none" style="margin:0 auto 10px;display:block;opacity:0.2">
          <circle cx="16" cy="16" r="12" stroke="#7a7268" stroke-width="2"/>
          <path d="M16 9v7l4 4" stroke="#7a7268" stroke-width="2" stroke-linecap="round"/>
        </svg>
        <p style="font-size:0.8rem;color:var(--muted)">No recent activity</p>
        <p style="font-size:0.72rem;color:var(--muted2);margin-top:4px">Enroll a device and run a job to see activity here</p>
      </div>`;
      return;
    }}
    const actIcon = t => {{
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
    }}).join('');
  }}).catch(() => {{}});
}}

function loadGroupsForEnroll() {{
  if (!isSA) {{ const w = document.getElementById('e-group-wrap'); if(w) w.style.display='none'; return; }}
  axios.get('/api/groups').then(r => {{
    const sel = document.getElementById('e-group');
    if (!sel) return;
    const groups = r.data.groups || [];
    const orgGid = localStorage.getItem('avpcm_group_id') || '';
    if (orgGid) {{
      // Org-bound Super Admin: device must land in their org — no unassigned option
      sel.innerHTML = '';
      const lbl = document.querySelector('#e-group-wrap label');
      if (lbl) lbl.textContent = 'Sub-group (optional — defaults to org root)';
      groups.forEach(g => {{
        const o = document.createElement('option'); o.value=g.group_id; o.textContent=g.name+' (root)'; sel.appendChild(o);
        (g.subgroups||[]).forEach(s => {{
          const so = document.createElement('option'); so.value=s.group_id; so.textContent='  ↳ '+s.name; sel.appendChild(so);
        }});
      }});
    }} else {{
      sel.innerHTML = '<option value="">Unassigned (assign later)</option>';
      groups.forEach(g => {{
        const o = document.createElement('option'); o.value=g.group_id; o.textContent=g.name; sel.appendChild(o);
      }});
    }}
  }});
}}

function doEnroll() {{
  const name=document.getElementById('e-name').value.trim(), ip=document.getElementById('e-ip').value.trim();
  const gEl=document.getElementById('e-group'), group_id=gEl?gEl.value||null:null;
  if(!name||!ip){{toast('Hostname and IP required','err');return;}}
  const btn=document.getElementById('enroll-btn'); btn.textContent='Generating...'; btn.disabled=true;
  axios.post('/api/dashboard/devices/enroll',null,{{params:{{device_name:name,device_ip:ip,group_id:group_id}}}})
    .then(r=>{{
      document.getElementById('e-code').textContent=r.data.provisioning_code||'';
      document.getElementById('e-key').textContent=r.data.enrollment_key;
      document.getElementById('e-expiry').textContent='Expires: '+r.data.expires_at;
      document.getElementById('e-result').classList.remove('hidden');
      document.getElementById('e-name').value=''; document.getElementById('e-ip').value='';
      if(gEl) gEl.value='';
      btn.textContent='Generate Another'; btn.disabled=false;
      loadAll(); toast('Key generated — valid 24 hours');
    }}).catch(e=>{{toast(e.response?.data?.detail||'Failed','err'); btn.textContent='Generate Key'; btn.disabled=false;}});
}}

{policy_type_help_js()}
function doCreatePolicy() {{

  const name=document.getElementById('p-name').value.trim(), type=document.getElementById('p-type').value, desc=document.getElementById('p-desc').value.trim();
  if(!name||!type){{toast('Name and type required','err');return;}}
  axios.post('/api/dashboard/policies/create',null,{{params:{{name,description:desc||'Policy: '+type,policy_type:type}}}})
    .then(r=>{{hideModal('m-policy');loadAll();toast('Policy "'+r.data.name+'" created');
      document.getElementById('p-name').value=''; document.getElementById('p-type').value=''; document.getElementById('p-desc').value='';
      updatePolicyTypeHelp(document.getElementById('p-type'));
    }}).catch(e=>toast(e.response?.data?.detail||'Failed','err'));
}}

function doCreateJob() {{
  const device=document.getElementById('j-device').value, type=document.getElementById('j-type').value;
  if(!device||!type){{toast('Select device and type','err');return;}}
  axios.post('/jobs/create',{{device_id:device,type,payload:{{}}}})
    .then(()=>{{hideModal('m-job');loadAll();toast('Job dispatched');}})
    .catch(e=>toast(e.response?.data?.detail||'Failed','err'));
}}

document.getElementById('j-device').addEventListener('focus',()=>{{
  axios.get('/api/dashboard/devices').then(r=>{{
    const s=document.getElementById('j-device'); s.innerHTML='<option value="">Select device</option>';
    (r.data.devices||[]).forEach(d=>{{const o=document.createElement('option');o.value=d.id;o.textContent=d.name+' ['+d.status+']';s.appendChild(o);}});
  }});
}});

window.addEventListener('load', loadAll);
</script></body></html>"""


# ── Devices ────────────────────────────────────────────────────────────────────
@app.get("/devices", response_class=HTMLResponse)
def devices_page():
    return f"""<!DOCTYPE html><html lang="en"><head><meta charset="UTF-8"><title>AVPCM-ZT // DEVICES</title>{BASE_STYLES}</head>
<body>
{nav("devices")}
<div class="max-w-screen-2xl mx-auto px-6 py-8 page-content" style="position:relative;z-index:1">
  <div class="mb-8 flex items-end justify-between">
    <div>
      <p class="t-label mb-1" style="color:var(--muted)">Endpoint Management</p>
      <h1 class="t-display text-3xl" style="color:var(--charcoal)">Devices</h1>
    </div>
    <div class="flex gap-3">
      <button onclick="showModal('m-enroll');loadGroupsForEnroll()" class="cp-btn cp-btn-red">+ Enroll Device</button>
      <button onclick="loadDevices()" class="cp-btn cp-btn-ghost">&#8635; Refresh</button>
    </div>
  </div>

  <!-- Unassigned banner — Super Admin only -->
  <div id="unassigned-banner" class="hidden cp-card p-4 mb-4" style="border-left:4px solid var(--amber);background:var(--amber-bg)">
    <div class="flex items-center justify-between">
      <div>
        <p class="t-label" style="color:var(--amber)">Unassigned Devices</p>
        <p class="text-xs mt-1" style="color:var(--muted)">These devices are not visible to any Network Admin until assigned to a group.</p>
      </div>
      <span id="unassigned-count" class="t-display text-2xl" style="color:var(--amber)">0</span>
    </div>
  </div>

  <!-- Unassigned Devices Table — Super Admin only -->
  <div id="unassigned-section" class="hidden mb-8">
    <div class="flex items-center gap-3 mb-3">
      <span class="t-label" style="color:var(--amber)">Unassigned</span>
      <span style="flex:1;height:1px;background:var(--amber-bg)"></span>
    </div>
    <div class="cp-card overflow-hidden" style="border:1px solid rgba(180,83,9,0.3)">
      <table class="cp-table">
        <thead><tr>
          <th>Hostname</th><th>IP</th><th>OS</th><th>Status</th><th>Enrolled</th><th>Actions</th>
        </tr></thead>
        <tbody id="unassigned-body"></tbody>
      </table>
    </div>
  </div>

  <!-- Assigned Devices Table -->
  <div class="cp-card overflow-hidden">
    <table class="cp-table">
      <thead><tr>
        <th>Hostname</th><th>IP Address</th><th>OS</th><th>Agent</th>
        <th>Group</th><th>Status</th><th>Compliance</th><th>Last Seen</th><th>Actions</th>
      </tr></thead>
      <tbody id="devices-body">
        <tr><td colspan="9" class="text-center py-10 t-mono text-xs" style="color:var(--muted)">Loading...</td></tr>
      </tbody>
    </table>
  </div>
</div>

<!-- Enroll Modal -->
<div id="m-enroll" class="cp-modal-bg hidden">
  <div class="cp-modal">
    <h3 class="t-heading text-lg mb-5" style="color:var(--charcoal)">Enroll New Device</h3>
    <div style="margin-bottom:14px">
      <label class="t-label" style="color:var(--muted);display:block;margin-bottom:6px">Device Hostname / Label</label>
      <input id="e-name" class="cp-input" placeholder="e.g. PC-LOANS-01">
    </div>
    <div style="margin-bottom:14px">
      <label class="t-label" style="color:var(--muted);display:block;margin-bottom:6px">IP Address</label>
      <input id="e-ip" class="cp-input" placeholder="e.g. 192.168.1.10">
    </div>
    <div id="e-group-wrap" style="margin-bottom:20px">
      <label class="t-label" style="color:var(--muted);display:block;margin-bottom:6px">
        Assign to Group
        <span style="color:var(--muted2);font-weight:400;text-transform:none;letter-spacing:0"> — leave blank to assign later</span>
      </label>
      <select id="e-group" class="cp-select">
        <option value="">Unassigned (assign later)</option>
      </select>
    </div>
    <!-- Key result box -->
    <div id="e-result" class="hidden" style="background:var(--green-bg);border:1px solid rgba(26,122,74,0.3);border-radius:10px;padding:16px;margin-bottom:20px">
      <p class="t-label mb-1" style="color:var(--green)">Provisioning Code — paste into agent when prompted</p>
      <div style="display:flex;gap:8px;align-items:flex-start;margin-bottom:10px">
        <p id="e-code" class="t-mono text-xs" style="color:var(--charcoal);font-weight:600;word-break:break-all;flex:1"></p>
        <button onclick="navigator.clipboard.writeText(document.getElementById('e-code').textContent).then(()=>toast('Provisioning code copied!'))" class="cp-btn cp-btn-ghost" style="padding:4px 10px;font-size:11px;flex-shrink:0">Copy</button>
      </div>
      <p class="t-label mb-1" style="color:var(--muted);font-size:10px">Raw key (reference)</p>
      <p id="e-key" class="t-mono" style="color:var(--muted2);font-size:10px;word-break:break-all"></p>
      <div style="display:flex;align-items:center;gap:8px;margin-top:10px">
        <svg width="14" height="14" viewBox="0 0 16 16" fill="none"><circle cx="8" cy="8" r="7" stroke="#b45309" stroke-width="1.5"/><path d="M8 5v4M8 11v.5" stroke="#b45309" stroke-width="1.5" stroke-linecap="round"/></svg>
        <p id="e-expiry" class="t-mono text-xs" style="color:var(--amber)"></p>
      </div>
    </div>
    <div class="flex gap-3">
      <button onclick="doEnroll()" class="cp-btn cp-btn-red flex-1" id="enroll-btn">Generate Key</button>
      <button onclick="hideModal('m-enroll');resetEnrollForm()" class="cp-btn cp-btn-ghost flex-1">Close</button>
    </div>
  </div>
</div>

<!-- Reassign Device Modal -->
<div id="m-reassign" class="cp-modal-bg hidden">
  <div class="cp-modal">
    <h3 class="t-heading text-lg mb-2" style="color:var(--charcoal)">Assign Device to Group</h3>
    <p class="text-xs mb-5" style="color:var(--muted)">Device: <strong id="r-dev-name" style="color:var(--charcoal)"></strong></p>
    <input id="r-dev-id" type="hidden">
    <div style="margin-bottom:20px">
      <label class="t-label" style="color:var(--muted);display:block;margin-bottom:6px">Select Group</label>
      <select id="r-group" class="cp-select">
        <option value="">Unassigned</option>
      </select>
    </div>
    <div class="flex gap-3">
      <button onclick="doReassign()" class="cp-btn cp-btn-red flex-1">Assign</button>
      <button onclick="hideModal('m-reassign')" class="cp-btn cp-btn-ghost flex-1">Cancel</button>
    </div>
  </div>
</div>

<!-- Job Modal -->
<div id="m-job" class="cp-modal-bg hidden">
  <div class="cp-modal">
    <h3 class="t-heading text-lg mb-1" style="color:var(--charcoal)">Dispatch Job</h3>
    <p class="text-xs mb-4" style="color:var(--muted)">Device: <strong id="j-dev-name"></strong></p>
    <input id="j-dev-id" type="hidden">
    <div style="margin-bottom:20px">
      <label class="t-label" style="color:var(--muted);display:block;margin-bottom:6px">Job Type</label>
      <select id="j-type" class="cp-select">
        <option value="">Select job type</option>
        <option value="SCAN">Vulnerability Scan</option>
        <option value="PATCH">Patch / Remediation</option>
        <option value="COMPLIANCE_CHECK">Compliance Check</option>
        <option value="INVENTORY">Inventory Collection</option>
      </select>
    </div>
    <div class="flex gap-3">
      <button onclick="doCreateJob()" class="cp-btn cp-btn-red flex-1">Dispatch</button>
      <button onclick="hideModal('m-job')" class="cp-btn cp-btn-ghost flex-1">Cancel</button>
    </div>
  </div>
</div>

<!-- Assign Policy Modal -->
<div id="m-assign" class="cp-modal-bg hidden">
  <div class="cp-modal">
    <h3 class="t-heading text-lg mb-1" style="color:var(--charcoal)">Assign Policy</h3>
    <p class="text-xs mb-4" style="color:var(--muted)">Device: <strong id="a-dev-name"></strong></p>
    <input id="a-dev-id" type="hidden">
    <div style="margin-bottom:20px">
      <label class="t-label" style="color:var(--muted);display:block;margin-bottom:6px">Policy</label>
      <select id="a-policy" class="cp-select"><option value="">Select policy</option></select>
    </div>
    <div class="flex gap-3">
      <button onclick="doAssign()" class="cp-btn cp-btn-green flex-1">Assign</button>
      <button onclick="hideModal('m-assign')" class="cp-btn cp-btn-ghost flex-1">Cancel</button>
    </div>
  </div>
</div>

<script>
{TOAST_JS}
const role = localStorage.getItem('avpcm_role') || 'SUPER_ADMIN';
const isSA = role === 'SUPER_ADMIN';
const scBadge = s => `<span class="badge ${{s==='ACTIVE'?'badge-green':s==='INACTIVE'?'badge-gray':'badge-yellow'}}">${{s}}</span>`;
const csBadge = s => `<span class="badge ${{s==='COMPLIANT'?'badge-green':s==='NON_COMPLIANT'?'badge-red':s==='PARTIALLY_COMPLIANT'?'badge-yellow':'badge-gray'}}">${{s||'UNKNOWN'}}</span>`;

function loadDevices() {{
  axios.get('/api/dashboard/devices').then(r => {{
    const all = r.data.devices || [];
    const unassigned = all.filter(d => d.is_unassigned);
    const assigned = all.filter(d => !d.is_unassigned);
    const tb = document.getElementById('devices-body');

    // Unassigned section — Super Admin only
    if (isSA && unassigned.length > 0) {{
      document.getElementById('unassigned-banner').classList.remove('hidden');
      document.getElementById('unassigned-section').classList.remove('hidden');
      document.getElementById('unassigned-count').textContent = unassigned.length;
      document.getElementById('unassigned-body').innerHTML = unassigned.map(d => `
        <tr style="background:rgba(180,83,9,0.03)">
          <td><a href="/devices/${{d.id}}" style="font-weight:700;color:var(--amber)">${{d.name}}</a></td>
          <td class="t-mono text-xs" style="color:var(--muted)">${{d.ip}}</td>
          <td class="text-xs" style="color:var(--muted)">${{d.os}}</td>
          <td>${{scBadge(d.status)}}</td>
          <td class="t-mono text-xs" style="color:var(--muted)">${{(d.created_at||'').split('.')[0]}}</td>
          <td>
            <a href="/devices/${{d.id}}" style="font-size:0.75rem;color:var(--blue);font-weight:600;margin-right:10px">Detail</a>
            <button onclick="openReassign('${{d.id}}','${{d.name}}')" style="font-size:0.75rem;color:var(--red);font-weight:600;background:none;border:none;cursor:pointer">Assign to Group</button>
          </td>
        </tr>`).join('');
    }} else {{
      document.getElementById('unassigned-banner').classList.add('hidden');
      document.getElementById('unassigned-section').classList.add('hidden');
    }}

    if (!assigned.length) {{
      tb.innerHTML = `<tr><td colspan="9">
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
      </td></tr>`;
      return;
    }}

    tb.innerHTML = assigned.map(d => `
      <tr>
        <td><a href="/devices/${{d.id}}" style="font-weight:700;color:var(--red)">${{d.name}}</a></td>
        <td class="t-mono text-xs" style="color:var(--muted)">${{d.ip}}</td>
        <td class="text-xs" style="color:var(--muted)">${{d.os}}</td>
        <td class="t-mono text-xs" style="color:var(--muted)">${{d.agent_version}}</td>
        <td class="text-xs" style="color:var(--muted)">${{d.group_name||'—'}}</td>
        <td>${{scBadge(d.status)}}</td>
        <td>${{csBadge(d.compliance_status)}}</td>
        <td class="t-mono text-xs" style="color:var(--muted)">${{(d.last_seen||'Never').split('.')[0]}}</td>
        <td style="white-space:nowrap">
          <a href="/devices/${{d.id}}" style="font-size:0.75rem;color:var(--blue);font-weight:600;margin-right:8px">Detail</a>
          <button onclick="openJob('${{d.id}}','${{d.name}}')" style="font-size:0.75rem;color:var(--amber);font-weight:600;background:none;border:none;cursor:pointer;margin-right:8px">Job</button>
          <button onclick="openAssign('${{d.id}}','${{d.name}}')" style="font-size:0.75rem;color:var(--green);font-weight:600;background:none;border:none;cursor:pointer;margin-right:8px">Policy</button>
          ${{isSA ? `<button onclick="openReassign('${{d.id}}','${{d.name}}')" style="font-size:0.75rem;color:var(--muted);font-weight:600;background:none;border:none;cursor:pointer">Move</button>` : ''}}
        </td>
      </tr>`).join('');
  }}).catch(() => toast('Failed to load devices', 'err'));
}}

// Enroll
function loadGroupsForEnroll() {{
  const role  = localStorage.getItem('avpcm_role') || 'SUPER_ADMIN';
  const orgGid = localStorage.getItem('avpcm_group_id') || '';
  const wrap  = document.getElementById('e-group-wrap');
  if (role !== 'SUPER_ADMIN') {{
    // Network admin keys auto-assign to their group — hide the selector
    if (wrap) wrap.style.display = 'none';
    return;
  }}
  axios.get('/api/groups').then(r => {{
    const sel = document.getElementById('e-group');
    if (!sel) return;
    const groups = r.data.groups || [];
    if (orgGid) {{
      // Org-bound Super Admin: device must land in their org — no unassigned option
      sel.innerHTML = '';
      const lbl = wrap ? wrap.querySelector('label') : null;
      if (lbl) lbl.innerHTML = 'Sub-group <span style="color:var(--muted2);font-weight:400;text-transform:none;letter-spacing:0"> — defaults to org root if left on first option</span>';
      groups.forEach(g => {{
        const o = document.createElement('option');
        o.value = g.group_id; o.textContent = g.name + ' (root)';
        sel.appendChild(o);
        (g.subgroups || []).forEach(s => {{
          const so = document.createElement('option');
          so.value = s.group_id; so.textContent = '  ↳ ' + s.name;
          sel.appendChild(so);
        }});
      }});
    }} else {{
      // Platform-level admin: can leave unassigned
      sel.innerHTML = '<option value="">Unassigned (assign later)</option>';
      groups.forEach(g => {{
        const o = document.createElement('option');
        o.value = g.group_id; o.textContent = g.name;
        sel.appendChild(o);
        (g.subgroups || []).forEach(s => {{
          const so = document.createElement('option');
          so.value = s.group_id; so.textContent = '  ↳ ' + s.name;
          sel.appendChild(so);
        }});
      }});
    }}
  }});
}}

function doEnroll() {{
  const name = document.getElementById('e-name').value.trim();
  const ip   = document.getElementById('e-ip').value.trim();
  const gEl  = document.getElementById('e-group');
  const group_id = gEl ? gEl.value || null : null;
  if (!name || !ip) {{ toast('Hostname and IP are required', 'err'); return; }}
  const btn = document.getElementById('enroll-btn');
  btn.textContent = 'Generating...'; btn.disabled = true;
  axios.post('/api/dashboard/devices/enroll', null, {{params: {{device_name: name, device_ip: ip, group_id: group_id}}}})
    .then(r => {{
      document.getElementById('e-code').textContent = r.data.provisioning_code || '';
      document.getElementById('e-key').textContent = r.data.enrollment_key;
      document.getElementById('e-expiry').textContent = 'Expires in 24 hours — ' + r.data.expires_at;
      document.getElementById('e-result').classList.remove('hidden');
      document.getElementById('e-name').value = '';
      document.getElementById('e-ip').value = '';
      if (gEl) gEl.value = '';
      btn.textContent = 'Generate Another'; btn.disabled = false;
      loadDevices();
      toast('Key generated — valid for 24 hours');
    }}).catch(e => {{
      toast(e.response?.data?.detail || 'Failed to generate key', 'err');
      btn.textContent = 'Generate Key'; btn.disabled = false;
    }});
}}

function resetEnrollForm() {{
  document.getElementById('e-name').value = '';
  document.getElementById('e-ip').value = '';
  document.getElementById('e-result').classList.add('hidden');
  document.getElementById('e-key').textContent = '';
  document.getElementById('enroll-btn').textContent = 'Generate Key';
  document.getElementById('enroll-btn').disabled = false;
}}

// Reassign
function openReassign(id, name) {{
  document.getElementById('r-dev-id').value = id;
  document.getElementById('r-dev-name').textContent = name;
  const sel = document.getElementById('r-group');
  sel.innerHTML = '<option value="">Unassigned</option>';
  axios.get('/api/groups').then(r => {{
    (r.data.groups || []).forEach(g => {{
      const o = document.createElement('option'); o.value = g.group_id; o.textContent = g.name; sel.appendChild(o);
      (g.subgroups || []).forEach(s => {{
        const so = document.createElement('option'); so.value = s.group_id; so.textContent = '  ↳ ' + s.name; sel.appendChild(so);
      }});
    }});
  }});
  showModal('m-reassign');
}}

function doReassign() {{
  const did = document.getElementById('r-dev-id').value;
  const gid = document.getElementById('r-group').value || null;
  axios.put('/api/devices/' + did + '/group', {{group_id: gid}})
    .then(() => {{ hideModal('m-reassign'); loadDevices(); toast('Device assigned to group'); }})
    .catch(e => toast(e.response?.data?.error || 'Failed', 'err'));
}}

// Job
function openJob(id, name) {{
  document.getElementById('j-dev-id').value = id;
  document.getElementById('j-dev-name').textContent = name;
  document.getElementById('j-type').value = '';
  showModal('m-job');
}}

function doCreateJob() {{
  const device = document.getElementById('j-dev-id').value;
  const type   = document.getElementById('j-type').value;
  if (!type) {{ toast('Select a job type', 'err'); return; }}
  axios.post('/jobs/create', {{device_id: device, type, payload: {{}}}})
    .then(() => {{ hideModal('m-job'); toast('Job dispatched'); }})
    .catch(e => toast(e.response?.data?.detail || 'Failed', 'err'));
}}

// Policy assign
function openAssign(id, name) {{
  document.getElementById('a-dev-id').value = id;
  document.getElementById('a-dev-name').textContent = name;
  axios.get('/api/dashboard/policies').then(r => {{
    const sel = document.getElementById('a-policy');
    sel.innerHTML = '<option value="">Select policy</option>';
    (r.data.policies || []).forEach(p => {{
      const o = document.createElement('option'); o.value = p.id; o.textContent = p.name; sel.appendChild(o);
    }});
    if (!r.data.policies?.length) {{ toast('Create a policy first', 'warn'); return; }}
    showModal('m-assign');
  }});
}}

function doAssign() {{
  const pid = document.getElementById('a-policy').value;
  const did = document.getElementById('a-dev-id').value;
  if (!pid) {{ toast('Select a policy', 'err'); return; }}
  axios.post('/policies/assign', {{policy_id: pid, device_id: did}})
    .then(() => {{ hideModal('m-assign'); loadDevices(); toast('Policy assigned'); }})
    .catch(e => toast(e.response?.data?.detail || 'Failed', 'err'));
}}

window.addEventListener('load', loadDevices);
</script></body></html>"""


# ── Device Detail ──────────────────────────────────────────────────────────────
@app.get("/devices/{device_id}", response_class=HTMLResponse)
def device_detail(device_id: str):
    return f"""<!DOCTYPE html><html lang="en"><head><meta charset="UTF-8">
<title>AVPCM-ZT // DEVICE DETAIL</title>{BASE_STYLES}</head>
<body>
{nav("devices")}
<div class="max-w-screen-2xl mx-auto px-6 py-8 page-content" style="position:relative;z-index:1">

  <div class="mb-5">
    <a href="/devices" style="font-size:0.8rem;color:var(--muted);text-decoration:none;font-weight:500">← Back to Devices</a>
  </div>

  <!-- Device Header Card -->
  <div id="device-header" class="cp-card p-6 mb-6">
    <p class="t-mono text-xs" style="color:var(--muted)">Loading...</p>
  </div>

  <!-- Tabs -->
  <div style="display:flex;gap:0;margin-bottom:0;border-bottom:2px solid var(--border)">
    <button class="tab-btn active" onclick="switchTab('software',this)">Software</button>
    <button class="tab-btn" onclick="switchTab('jobs',this)">Jobs (60d)</button>
    <button class="tab-btn" onclick="switchTab('findings',this)">Findings</button>
    <button class="tab-btn" onclick="switchTab('policies',this)">Policies</button>
    <button class="tab-btn" onclick="switchTab('compliance',this)">Compliance</button>
  </div>

  <!-- Tab Panels -->
  <div id="tab-software"   class="tab-panel cp-card overflow-hidden mt-0" style="border-top:none;border-radius:0 0 12px 12px"></div>
  <div id="tab-jobs"       class="tab-panel cp-card overflow-hidden mt-0 hidden" style="border-top:none;border-radius:0 0 12px 12px"></div>
  <div id="tab-findings"   class="tab-panel cp-card overflow-hidden mt-0 hidden" style="border-top:none;border-radius:0 0 12px 12px"></div>
  <div id="tab-policies"   class="tab-panel cp-card overflow-hidden mt-0 hidden" style="border-top:none;border-radius:0 0 12px 12px"></div>
  <div id="tab-compliance" class="tab-panel cp-card overflow-hidden mt-0 hidden" style="border-top:none;border-radius:0 0 12px 12px"></div>
</div>

<script>
{TOAST_JS}
const DID = '{device_id}';

const scBadge  = s => `<span class="badge ${{s==='ACTIVE'?'badge-green':s==='INACTIVE'?'badge-gray':'badge-yellow'}}">${{s}}</span>`;
const sevBadge = s => `<span class="badge ${{({{CRITICAL:'badge-pink',HIGH:'badge-red',MEDIUM:'badge-yellow',LOW:'badge-cyan',INFO:'badge-gray'}})[s]||'badge-gray'}}">${{s}}</span>`;
const statBadge= s => `<span class="badge ${{({{SUCCESS:'badge-green',FAILED:'badge-red',RUNNING:'badge-cyan',PENDING:'badge-yellow',CLAIMED:'badge-orange'}})[s]||'badge-gray'}}">${{s}}</span>`;
const csBadge  = s => `<span class="badge ${{s==='COMPLIANT'?'badge-green':s==='NON_COMPLIANT'?'badge-red':s==='PARTIALLY_COMPLIANT'?'badge-yellow':'badge-gray'}}">${{s||'UNKNOWN'}}</span>`;
const typeBadge= t => `<span class="badge ${{({{SCAN:'badge-cyan',PATCH:'badge-orange',COMPLIANCE_CHECK:'badge-green',INVENTORY:'badge-yellow',VERIFY:'badge-pink'}})[t]||'badge-gray'}}">${{t}}</span>`;

function switchTab(name, btn) {{
  document.querySelectorAll('.tab-panel').forEach(p => p.classList.add('hidden'));
  document.querySelectorAll('.tab-btn').forEach(b => b.classList.remove('active'));
  document.getElementById('tab-'+name).classList.remove('hidden');
  btn.classList.add('active');
}}

function kpi(label, value, color) {{
  return `<div class="cp-card p-4 cp-kpi" style="border-left-color:${{color}}">
    <p class="t-label mb-1" style="color:var(--muted)">${{label}}</p>
    <p class="t-display text-2xl" style="color:${{color}}">${{value}}</p>
  </div>`;
}}

function loadDetail() {{
  axios.get('/api/dashboard/devices/'+DID).then(r => {{
    const d=r.data.device, sw=r.data.software||[], jobs=r.data.jobs||[],
          findings=r.data.findings||[], policies=r.data.policies||[],
          cs=r.data.compliance_state, reports=r.data.compliance_reports||[];

    // ── Header ──
    document.getElementById('device-header').innerHTML = `
      <div class="grid grid-cols-2 md:grid-cols-4 gap-6 mb-4">
        <div>
          <p class="t-label mb-1" style="color:var(--muted)">Hostname</p>
          <p class="t-display text-2xl" style="color:var(--red)">${{d.name}}</p>
        </div>
        <div>
          <p class="t-label mb-1" style="color:var(--muted)">Status</p>
          ${{scBadge(d.status)}}
        </div>
        <div>
          <p class="t-label mb-1" style="color:var(--muted)">IP Address</p>
          <p class="t-mono text-sm">${{d.ip||'Unknown'}}</p>
        </div>
        <div>
          <p class="t-label mb-1" style="color:var(--muted)">OS Version</p>
          <p class="text-sm" style="color:var(--muted)">${{d.os||'Unknown'}}</p>
        </div>
        <div>
          <p class="t-label mb-1" style="color:var(--muted)">Agent Version</p>
          <p class="t-mono text-xs" style="color:var(--muted2)">${{d.agent_version||'Unknown'}}</p>
        </div>
        <div>
          <p class="t-label mb-1" style="color:var(--muted)">Last Seen</p>
          <p class="t-mono text-xs" style="color:var(--muted2)">${{(d.last_seen||'Never').split('.')[0]}}</p>
        </div>
        <div>
          <p class="t-label mb-1" style="color:var(--muted)">Device ID</p>
          <p class="t-mono text-xs" style="color:var(--muted2)">${{d.id}}</p>
        </div>
        <div>
          <p class="t-label mb-1" style="color:var(--muted)">Enrolled</p>
          <p class="t-mono text-xs" style="color:var(--muted2)">${{(d.created_at||'').split('.')[0]}}</p>
        </div>
      </div>
      <div style="border-top:1px solid var(--border);padding-top:14px;display:flex;gap:10px">
        <button onclick="dispatchJob('SCAN')" class="cp-btn cp-btn-red" style="font-size:0.75rem;padding:7px 14px">Vulnerability Scan</button>
        <button onclick="dispatchJob('INVENTORY')" class="cp-btn cp-btn-ghost" style="font-size:0.75rem;padding:7px 14px">Inventory</button>
        <button onclick="dispatchJob('COMPLIANCE_CHECK')" class="cp-btn cp-btn-green" style="font-size:0.75rem;padding:7px 14px">Compliance Check</button>
        <button onclick="dispatchJob('PATCH')" class="cp-btn cp-btn-amber" style="font-size:0.75rem;padding:7px 14px">Patch All</button>
      </div>`;

    // ── Software ──
    document.getElementById('tab-software').innerHTML = `
      <div class="p-4 cp-section-title">Installed Software (${{sw.length}} packages)</div>
      <table class="cp-table"><thead><tr><th>Name</th><th>Version</th><th>Vendor</th><th>Source</th><th>Detected</th></tr></thead>
      <tbody>${{sw.map(s=>`<tr>
        <td style="font-weight:600">${{s.name}}</td>
        <td class="t-mono text-xs" style="color:var(--muted)">${{s.version||'—'}}</td>
        <td class="text-xs" style="color:var(--muted)">${{s.vendor||'—'}}</td>
        <td><span class="badge badge-gray">${{s.source||'registry'}}</span></td>
        <td class="t-mono text-xs" style="color:var(--muted)">${{(s.detected_at||'').split('.')[0]}}</td>
      </tr>`).join('')||'<tr><td colspan="5" class="text-center py-8 t-mono text-xs" style="color:var(--muted)">No software data — run INVENTORY job</td></tr>'}}</tbody></table>`;

    // ── Jobs ──
    document.getElementById('tab-jobs').innerHTML = `
      <div class="p-4 cp-section-title">Jobs — Last 60 Days (${{jobs.length}})</div>
      <table class="cp-table"><thead><tr><th>Job ID</th><th>Type</th><th>Status</th><th>Created</th><th>Completed</th><th>Message</th></tr></thead>
      <tbody>${{jobs.map(j=>`<tr>
        <td class="t-mono text-xs" style="color:var(--muted)">${{j.job_id.substring(0,18)}}...</td>
        <td>${{typeBadge(j.type)}}</td>
        <td>${{statBadge(j.status)}}</td>
        <td class="t-mono text-xs" style="color:var(--muted)">${{(j.created_at||'').split('.')[0]}}</td>
        <td class="t-mono text-xs" style="color:var(--muted)">${{(j.completed_at||'—').split('.')[0]}}</td>
        <td class="text-xs" style="color:var(--muted);max-width:200px;overflow:hidden;text-overflow:ellipsis">${{j.last_message||'—'}}</td>
      </tr>`).join('')||'<tr><td colspan="6" class="text-center py-8 t-mono text-xs" style="color:var(--muted)">No jobs in last 60 days</td></tr>'}}</tbody></table>`;

    // ── Findings ──
    document.getElementById('tab-findings').innerHTML = `
      <div class="p-4 cp-section-title">Security Findings (${{findings.length}})</div>
      <table class="cp-table"><thead><tr><th>Title / CVE</th><th>Severity</th><th>CVSS</th><th>Component</th><th>Fix</th><th>State</th><th>Detected</th></tr></thead>
      <tbody>${{findings.map(f=>`<tr>
        <td style="max-width:220px"><p style="font-weight:600;font-size:0.85rem">${{f.title||''}}</p>
          ${{f.cve ? `<p class="t-mono text-xs" style="color:var(--red)">${{f.cve}}</p>` : ''}}</td>
        <td>${{sevBadge(f.severity)}}</td>
        <td class="t-mono text-xs" style="color:var(--amber)">${{f.cvss||'—'}}</td>
        <td class="text-xs" style="color:var(--muted)">${{f.affected_component||'—'}}</td>
        <td><span class="badge ${{f.fix_available?'badge-green':'badge-red'}}">${{f.fix_available?'YES':'NO'}}</span></td>
        <td><span class="badge ${{f.state==='OPEN'?'badge-red':f.state==='RESOLVED'?'badge-green':'badge-gray'}}">${{f.state}}</span></td>
        <td class="t-mono text-xs" style="color:var(--muted)">${{(f.created_at||'').split('.')[0]}}</td>
      </tr>`).join('')||'<tr><td colspan="7" class="text-center py-8 t-mono text-xs" style="color:var(--muted)">No findings — run a SCAN job</td></tr>'}}</tbody></table>`;

    // ── Policies ──
    document.getElementById('tab-policies').innerHTML = `
      <div class="p-4 cp-section-title">Assigned Policies (${{policies.length}})</div>
      <table class="cp-table"><thead><tr><th>Policy Name</th><th>Description</th><th>Status</th><th>Assigned</th></tr></thead>
      <tbody>${{policies.map(p=>`<tr>
        <td style="font-weight:700;color:var(--green)">${{p.name}}</td>
        <td class="text-xs" style="color:var(--muted)">${{p.description||'—'}}</td>
        <td><span class="badge ${{p.status==='ACTIVE'?'badge-green':'badge-gray'}}">${{p.status}}</span></td>
        <td class="t-mono text-xs" style="color:var(--muted)">${{(p.assigned_at||'').split('.')[0]}}</td>
      </tr>`).join('')||'<tr><td colspan="4" class="text-center py-8 t-mono text-xs" style="color:var(--muted)">No policies assigned</td></tr>'}}</tbody></table>`;

    // ── Compliance ──
    const csHtml = cs ? `
      <div class="grid grid-cols-3 gap-4 p-4 mb-4">
        ${{kpi('Overall Status','—','var(--muted)')}}
        ${{kpi('Last Checked',(cs.last_checked_at||'Never').split('.')[0],'var(--muted)')}}
        ${{kpi('Updated',(cs.updated_at||'—').split('.')[0],'var(--muted)')}}
      </div>
      <div class="p-4 pt-0 flex items-center gap-3">
        <p class="t-label" style="color:var(--muted)">Overall Status</p>
        ${{csBadge(cs.overall_status)}}
      </div>` : `<p class="t-mono text-xs p-4" style="color:var(--muted)">No compliance state — assign a policy and run COMPLIANCE_CHECK</p>`;

    const reportsHtml = reports.length ? `
      <div class="p-4 cp-section-title">Compliance Reports (${{reports.length}})</div>
      <table class="cp-table"><thead><tr><th>Report ID</th><th>Policy</th><th>Status</th><th>Date</th></tr></thead>
      <tbody>${{reports.map(r=>`<tr>
        <td class="t-mono text-xs" style="color:var(--muted)">${{r.report_id.substring(0,18)}}...</td>
        <td style="font-weight:600;color:var(--green)">${{r.policy_name||'—'}}</td>
        <td>${{csBadge(r.overall_status)}}</td>
        <td class="t-mono text-xs" style="color:var(--muted)">${{(r.reported_at||'').split('.')[0]}}</td>
      </tr>`).join('')}}</tbody></table>` : '';

    document.getElementById('tab-compliance').innerHTML =
      `<div class="cp-section-title p-4">Compliance State</div>${{csHtml}}${{reportsHtml}}`;

  }}).catch(e => {{
    document.getElementById('device-header').innerHTML =
      `<p class="t-mono text-xs" style="color:var(--red)">Error loading device: ${{e.message}}</p>`;
  }});
}}

function dispatchJob(type) {{
  if(!confirm('Dispatch '+type+' job for this device?')) return;
  axios.post('/jobs/create', {{device_id: DID, type, payload: {{}}}})
    .then(() => {{ toast(type+' job dispatched'); loadDetail(); }})
    .catch(e => toast(e.response?.data?.detail||'Failed','err'));
}}

window.addEventListener('load', loadDetail);
</script></body></html>"""


# ── Policies ───────────────────────────────────────────────────────────────────
@app.get("/policies", response_class=HTMLResponse)
def policies_page():
    return f"""<!DOCTYPE html><html lang="en"><head><meta charset="UTF-8">
<title>AVPCM-ZT // POLICIES</title>{BASE_STYLES}</head>
<body>
{nav("policies")}
<div class="max-w-screen-2xl mx-auto px-6 py-8 page-content" style="position:relative;z-index:1">
  <div class="mb-8 flex items-end justify-between">
    <div>
      <p class="t-label mb-1" style="color:var(--muted)">Compliance Rule Engine</p>
      <h1 class="t-display text-3xl" style="color:var(--charcoal)">Policies</h1>
    </div>
    <button onclick="showModal('m-policy')" class="cp-btn cp-btn-red">+ Create Policy</button>
  </div>

  <!-- Policy Grid -->
  <div id="policy-grid" class="grid grid-cols-1 md:grid-cols-2 xl:grid-cols-3 gap-5 mb-8">
    <p class="t-mono text-xs" style="color:var(--muted)">Loading...</p>
  </div>

  <!-- Bulk Assign -->
  <div class="cp-card p-5 mb-8">
    <div class="cp-section-title">Bulk Assign Policy</div>
    <div class="grid grid-cols-1 md:grid-cols-3 gap-4 items-end">
      <div>
        <label class="t-label mb-2" style="color:var(--muted);display:block">Policy</label>
        <select id="bulk-policy" class="cp-select"><option value="">Select policy</option></select>
      </div>
      <div>
        <label class="t-label mb-2" style="color:var(--muted);display:block">Devices (hold Ctrl for multi)</label>
        <select id="bulk-devices" class="cp-select" multiple style="height:80px"><option value="">Loading...</option></select>
      </div>
      <div>
        <button onclick="doBulkAssign()" class="cp-btn cp-btn-green" style="width:100%">Assign to Selected</button>
      </div>
    </div>
  </div>

  <!-- Policy Type Reference -->
  <div class="cp-card p-5">
    <div class="cp-section-title">Policy Type Reference</div>
    <div class="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-3 gap-4">
      <div class="p-4" style="border:1px solid var(--border);border-radius:8px;border-left:3px solid var(--red)">
        <p class="t-label mb-1" style="color:var(--red)">Disk Encryption</p>
        <p class="text-xs" style="color:var(--muted)">Verifies BitLocker is enabled on system drive. Protects data at rest against physical theft.</p>
      </div>
      <div class="p-4" style="border:1px solid var(--border);border-radius:8px;border-left:3px solid var(--red)">
        <p class="t-label mb-1" style="color:var(--red)">RDP Security</p>
        <p class="text-xs" style="color:var(--muted)">Checks and disables Remote Desktop Protocol if not required. RDP is a common ransomware attack vector.</p>
      </div>
      <div class="p-4" style="border:1px solid var(--border);border-radius:8px;border-left:3px solid var(--red)">
        <p class="t-label mb-1" style="color:var(--red)">Firewall Enforcement</p>
        <p class="text-xs" style="color:var(--muted)">Ensures Windows Defender Firewall is active on all profiles. Blocks unauthorized network access.</p>
      </div>
      <div class="p-4" style="border:1px solid var(--border);border-radius:8px;border-left:3px solid var(--red)">
        <p class="t-label mb-1" style="color:var(--red)">Auto Updates</p>
        <p class="text-xs" style="color:var(--muted)">Ensures Windows Update is configured to automatically install security patches.</p>
      </div>
      <div class="p-4" style="border:1px solid var(--border);border-radius:8px;border-left:3px solid var(--red)">
        <p class="t-label mb-1" style="color:var(--red)">Patch Management</p>
        <p class="text-xs" style="color:var(--muted)">Verifies there are no pending Windows updates and can install missing updates automatically.</p>
      </div>
      <div class="p-4" style="border:1px solid var(--border);border-radius:8px;border-left:3px solid var(--red)">
        <p class="t-label mb-1" style="color:var(--red)">Screen Lock</p>
        <p class="text-xs" style="color:var(--muted)">Verifies automatic screen lock timeout is configured. Prevents unauthorized physical access.</p>
      </div>
      <div class="p-4" style="border:1px solid var(--border);border-radius:8px;border-left:3px solid var(--red)">
        <p class="t-label mb-1" style="color:var(--red)">Password Policy</p>
        <p class="text-xs" style="color:var(--muted)">Checks minimum password length, complexity, and expiry. Aligned with NDPA and NIST guidelines.</p>
      </div>
      <div class="p-4" style="border:1px solid var(--border);border-radius:8px;border-left:3px solid var(--red)">
        <p class="t-label mb-1" style="color:var(--red)">Antivirus Protection</p>
        <p class="text-xs" style="color:var(--muted)">Ensures endpoint antivirus is active and real-time protection is enabled.</p>
      </div>
      <div class="p-4" style="border:1px solid var(--border);border-radius:8px;border-left:3px solid var(--red)">
        <p class="t-label mb-1" style="color:var(--red)">Blacklisted Software</p>
        <p class="text-xs" style="color:var(--muted)">Detects and removes applications that are forbidden by policy.</p>
      </div>
    </div>
  </div>
</div>

{policy_modal()}

<!-- Assign Device Modal -->
<div id="m-assign" class="cp-modal-bg hidden">
  <div class="cp-modal">
    <h3 class="t-heading text-lg mb-1" style="color:var(--charcoal)">Assign Policy</h3>
    <p class="text-xs mb-5" style="color:var(--muted)">Policy: <strong id="a-policy-name" style="color:var(--red)"></strong></p>
    <input id="a-policy" type="hidden">
    <div style="margin-bottom:20px">
      <label class="t-label" style="color:var(--muted);display:block;margin-bottom:6px">Device</label>
      <select id="a-dev-id" class="cp-select"><option value="">Select device</option></select>
    </div>
    <div class="flex gap-3">
      <button onclick="doAssignFromPolicy()" class="cp-btn cp-btn-green flex-1">Assign</button>
      <button onclick="hideModal('m-assign')" class="cp-btn cp-btn-ghost flex-1">Cancel</button>
    </div>
  </div>
</div>

<!-- Policy Detail Modal -->
<div id="m-detail" class="cp-modal-bg hidden">
  <div class="cp-modal" style="max-width:680px;width:95%">
    <div class="flex items-center justify-between mb-4">
      <h3 id="detail-name" class="t-heading text-lg" style="color:var(--charcoal)"></h3>
      <button onclick="hideModal('m-detail')" style="background:none;border:none;cursor:pointer;color:var(--muted);font-size:1.4rem">&#215;</button>
    </div>
    <p id="detail-desc" class="text-xs mb-4" style="color:var(--muted)"></p>
    <div id="detail-stats" class="grid grid-cols-3 gap-4 mb-4"></div>
    <div id="detail-devices"></div>
  </div>
</div>

<script>
{TOAST_JS}
const csBadge = s => `<span class="badge ${{s==='COMPLIANT'?'badge-green':s==='NON_COMPLIANT'?'badge-red':s==='PARTIALLY_COMPLIANT'?'badge-yellow':'badge-gray'}}">${{s||'UNKNOWN'}}</span>`;
const scopeBadge = s => s==='global' ? '<span class="badge badge-cyan">GLOBAL</span>' : '<span class="badge badge-gray">GROUP</span>';

function loadPolicies() {{
  axios.get('/api/dashboard/policies').then(r => {{
    const grid = document.getElementById('policy-grid');
    const bulkPol = document.getElementById('bulk-policy');
    bulkPol.innerHTML = '<option value="">Select policy</option>';

    if (!r.data.policies?.length) {{
      grid.innerHTML = '<div class="cp-card p-8 text-center col-span-3"><p class="t-mono text-xs" style="color:var(--muted)">No policies — create one above</p></div>';
      return;
    }}

    r.data.policies.forEach(p => {{
      const o = document.createElement('option'); o.value=p.id; o.textContent=p.name; bulkPol.appendChild(o);
    }});

    const compPct = p => p.device_count > 0 ? Math.round((p.compliant_count/p.device_count)*100) : 0;
    const pctColor = p => p >= 80 ? 'var(--green)' : p >= 50 ? 'var(--amber)' : 'var(--red)';

    grid.innerHTML = r.data.policies.map(p => {{
      const pct = compPct(p);
      return `<div class="cp-card p-5">
        <div class="flex items-start justify-between mb-3">
          <div>
            <h3 style="font-weight:700;font-size:0.95rem;color:var(--charcoal);cursor:pointer" onclick="openDetail('${{p.id}}','${{p.name}}','${{p.description||''}}')">${{p.name}}</h3>
            <div style="display:flex;gap:6px;margin-top:5px">
              <span class="badge ${{p.status==='ACTIVE'?'badge-green':'badge-gray'}}">${{p.status}}</span>
              ${{scopeBadge(p.policy_scope)}}
              <span class="badge badge-gray">${{p.rules?.length||0}} rule(s)</span>
            </div>
          </div>
        </div>
        <p class="text-xs mb-4" style="color:var(--muted)">${{p.description||'No description'}}</p>
        <div class="grid grid-cols-3 gap-2 text-center mb-4">
          <div style="border:1px solid var(--border);border-radius:8px;padding:8px">
            <p class="t-display text-xl" style="color:var(--red)">${{p.device_count}}</p>
            <p class="t-label text-xs" style="color:var(--muted)">Devices</p>
          </div>
          <div style="border:1px solid var(--border);border-radius:8px;padding:8px">
            <p class="t-display text-xl" style="color:var(--green)">${{p.compliant_count}}</p>
            <p class="t-label text-xs" style="color:var(--muted)">Compliant</p>
          </div>
          <div style="border:1px solid var(--border);border-radius:8px;padding:8px">
            <p class="t-display text-xl" style="color:${{pctColor(pct)}}">${{pct}}%</p>
            <p class="t-label text-xs" style="color:var(--muted)">Rate</p>
          </div>
        </div>
        <div class="flex gap-2">
          <button onclick="openPolicyAssign('${{p.id}}','${{p.name}}')" class="cp-btn cp-btn-green flex-1" style="font-size:0.75rem;padding:7px">Assign to Device</button>
          <button onclick="openDetail('${{p.id}}','${{p.name}}','${{p.description||''}}')" class="cp-btn cp-btn-ghost flex-1" style="font-size:0.75rem;padding:7px">View Devices</button>
        </div>
      </div>`;
    }}).join('');
  }}).catch(() => toast('Failed to load policies','err'));

  axios.get('/api/dashboard/devices').then(r => {{
    const sel = document.getElementById('bulk-devices');
    sel.innerHTML = '';
    (r.data.devices||[]).forEach(d=>{{const o=document.createElement('option');o.value=d.id;o.textContent=d.name;sel.appendChild(o);}});
  }});
}}

function openDetail(id, name, desc) {{
  document.getElementById('detail-name').textContent = name;
  document.getElementById('detail-desc').textContent = desc;
  document.getElementById('detail-stats').innerHTML = '<p class="t-mono text-xs" style="color:var(--muted)">Loading...</p>';
  document.getElementById('detail-devices').innerHTML = '';
  showModal('m-detail');
  axios.get('/api/dashboard/policies/'+id+'/devices').then(r => {{
    const devs = r.data.devices || [];
    const comp = devs.filter(d=>d.compliance_status==='COMPLIANT').length;
    document.getElementById('detail-stats').innerHTML = `
      <div class="cp-card p-3 text-center"><p class="t-display text-2xl" style="color:var(--red)">${{devs.length}}</p><p class="t-label text-xs" style="color:var(--muted)">Enrolled</p></div>
      <div class="cp-card p-3 text-center"><p class="t-display text-2xl" style="color:var(--green)">${{comp}}</p><p class="t-label text-xs" style="color:var(--muted)">Compliant</p></div>
      <div class="cp-card p-3 text-center"><p class="t-display text-2xl" style="color:var(--red)">${{devs.length-comp}}</p><p class="t-label text-xs" style="color:var(--muted)">Non-Compliant</p></div>`;
    document.getElementById('detail-devices').innerHTML = devs.length ? `
      <table class="cp-table"><thead><tr><th>Hostname</th><th>Status</th><th>Compliance</th><th>Assigned</th></tr></thead>
      <tbody>${{devs.map(d=>`<tr>
        <td><a href="/devices/${{d.id}}" style="color:var(--red);font-weight:600">${{d.name}}</a></td>
        <td><span class="badge ${{d.status==='ACTIVE'?'badge-green':'badge-gray'}}">${{d.status}}</span></td>
        <td>${{csBadge(d.compliance_status)}}</td>
        <td class="t-mono text-xs" style="color:var(--muted)">${{(d.assigned_at||'').split('.')[0]}}</td>
      </tr>`).join('')}}</tbody></table>` : '<p class="t-mono text-xs" style="color:var(--muted)">No devices assigned</p>';
  }});
}}

{policy_type_help_js()}
function doCreatePolicy() {{
  const name=document.getElementById('p-name').value.trim(), type=document.getElementById('p-type').value, desc=document.getElementById('p-desc').value.trim();
  if(!name||!type){{toast('Name and type required','err');return;}}
  axios.post('/api/dashboard/policies/create',null,{{params:{{name,description:desc||'Policy: '+type,policy_type:type}}}})
    .then(r=>{{hideModal('m-policy');loadPolicies();toast('Policy created');
      document.getElementById('p-name').value=''; document.getElementById('p-type').value=''; document.getElementById('p-desc').value='';
      updatePolicyTypeHelp(document.getElementById('p-type'));
    }}).catch(e=>toast(e.response?.data?.detail||'Failed','err'));
}}

function doBulkAssign() {{
  const pid=document.getElementById('bulk-policy').value;
  const dids=Array.from(document.getElementById('bulk-devices').selectedOptions).map(o=>o.value);
  if(!pid){{toast('Select a policy','err');return;}}
  if(!dids.length){{toast('Select at least one device','err');return;}}
  axios.post('/api/dashboard/policies/'+pid+'/assign-multiple',null,{{params:{{device_ids:dids.join(',')}}}})
    .then(r=>{{loadPolicies();toast('Assigned to '+r.data.assigned.length+' device(s)');}})
    .catch(e=>toast(e.response?.data?.detail||'Failed','err'));
}}

function openPolicyAssign(policyId, policyName) {{
  document.getElementById('a-policy').value = policyId;
  document.getElementById('a-policy-name').textContent = policyName;
  axios.get('/api/dashboard/devices').then(r=>{{
    const sel=document.getElementById('a-dev-id');
    sel.innerHTML='<option value="">Select device</option>';
    (r.data.devices||[]).forEach(d=>{{const o=document.createElement('option');o.value=d.id;o.textContent=d.name+' ['+d.status+']';sel.appendChild(o);}});
    if(!r.data.devices?.length){{toast('No devices enrolled yet','warn');return;}}
    showModal('m-assign');
  }});
}}

function doAssignFromPolicy() {{
  const policyId=document.getElementById('a-policy').value, deviceId=document.getElementById('a-dev-id').value;
  if(!deviceId){{toast('Select a device','err');return;}}
  axios.post('/policies/assign',{{policy_id:policyId,device_id:deviceId}})
    .then(()=>{{hideModal('m-assign');loadPolicies();toast('Policy assigned');}})
    .catch(e=>toast(e.response?.data?.detail||'Assign failed','err'));
}}

window.addEventListener('load', loadPolicies);
</script></body></html>"""


# ── Findings ───────────────────────────────────────────────────────────────────
@app.get("/findings", response_class=HTMLResponse)
def findings_page():
    return f"""<!DOCTYPE html><html lang="en"><head><meta charset="UTF-8"><title>AVPCM-ZT // FINDINGS</title>{BASE_STYLES}</head>
<body>
{nav("findings")}
<div class="max-w-screen-2xl mx-auto px-6 py-8 page-content" style="position:relative;z-index:1">
  <div class="mb-8 flex items-end justify-between">
    <div>
      <p class="t-label mb-1" style="color:var(--muted)">Vulnerability Intelligence</p>
      <h1 class="t-display text-3xl" style="color:var(--charcoal)">Findings</h1>
    </div>
    <span id="findings-count" class="t-mono text-xs" style="color:var(--muted)"></span>
  </div>

  <!-- Filters -->
  <div class="cp-card p-4 mb-6" style="display:flex;flex-wrap:wrap;gap:8px;align-items:center">
    <span class="t-label" style="color:var(--muted)">State:</span>
    <button onclick="setFilter('state',null,this)" id="f-all" class="cp-btn cp-btn-red" style="padding:6px 14px;font-size:0.75rem">All</button>
    <button onclick="setFilter('state','OPEN',this)" id="f-open" class="cp-btn cp-btn-ghost" style="padding:6px 14px;font-size:0.75rem">Open</button>
    <button onclick="setFilter('state','RESOLVED',this)" id="f-resolved" class="cp-btn cp-btn-ghost" style="padding:6px 14px;font-size:0.75rem">Resolved</button>
    <button onclick="setFilter('state','IGNORED',this)" id="f-ignored" class="cp-btn cp-btn-ghost" style="padding:6px 14px;font-size:0.75rem">Ignored</button>
    <div style="width:1px;height:20px;background:var(--border);margin:0 4px"></div>
    <span class="t-label" style="color:var(--muted)">Severity:</span>
    <button onclick="setFilter('severity','CRITICAL',this)" id="f-critical" class="cp-btn cp-btn-ghost" style="padding:6px 14px;font-size:0.75rem;color:var(--red);border-color:var(--red)">Critical</button>
    <button onclick="setFilter('severity','HIGH',this)" id="f-high" class="cp-btn cp-btn-ghost" style="padding:6px 14px;font-size:0.75rem">High</button>
    <button onclick="setFilter('severity','MEDIUM',this)" id="f-medium" class="cp-btn cp-btn-ghost" style="padding:6px 14px;font-size:0.75rem">Medium</button>
    <button onclick="setFilter('severity','LOW',this)" id="f-low" class="cp-btn cp-btn-ghost" style="padding:6px 14px;font-size:0.75rem">Low</button>
    <button onclick="loadFindings()" class="cp-btn cp-btn-ghost" style="margin-left:auto;padding:6px 14px;font-size:0.75rem">&#8635; Refresh</button>
  </div>

  <div class="cp-card overflow-hidden">
    <table class="cp-table">
      <thead><tr>
        <th>Title / CVE</th><th>Device</th><th>Severity</th>
        <th>CVSS</th><th>Component</th><th>Fix</th><th>State</th><th>Detected</th><th>Actions</th>
      </tr></thead>
      <tbody id="findings-body">
        <tr><td colspan="9" class="text-center py-10 t-mono text-xs" style="color:var(--muted)">Loading...</td></tr>
      </tbody>
    </table>
  </div>
</div>

<!-- Finding Detail Modal -->
<div id="m-detail" class="cp-modal-bg hidden">
  <div class="cp-modal" style="max-width:680px;width:95%">
    <div class="flex items-center justify-between mb-4">
      <h3 id="detail-title" class="t-heading text-base" style="color:var(--charcoal);max-width:500px"></h3>
      <button onclick="hideModal('m-detail')" style="background:none;border:none;cursor:pointer;color:var(--muted);font-size:1.4rem">&#215;</button>
    </div>
    <div id="detail-content"></div>
  </div>
</div>

<script>
{TOAST_JS}
let curFilter = {{}};
let curFindings = [];

function setFilter(type, val, btn) {{
  curFilter = val === null ? {{}} : {{[type]: val}};
  document.querySelectorAll('[id^="f-"]').forEach(b => {{
    b.className = 'cp-btn cp-btn-ghost';
    b.style.cssText = 'padding:6px 14px;font-size:0.75rem';
  }});
  btn.className = 'cp-btn cp-btn-red';
  btn.style.cssText = 'padding:6px 14px;font-size:0.75rem';
  loadFindings();
}}

const sevBadge = s => {{
  const m = {{CRITICAL:'badge-pink',HIGH:'badge-red',MEDIUM:'badge-yellow',LOW:'badge-cyan',INFO:'badge-gray'}};
  return `<span class="badge ${{m[s]||'badge-gray'}}">${{s}}</span>`;
}};
const stateBadge = s => {{
  const m = {{OPEN:'badge-red',RESOLVED:'badge-green',IGNORED:'badge-gray'}};
  return `<span class="badge ${{m[s]||'badge-gray'}}">${{s}}</span>`;
}};

function loadFindings() {{
  const params = {{}};
  if (curFilter.state) params.state = curFilter.state;
  if (curFilter.severity) params.severity = curFilter.severity;
  const tb = document.getElementById('findings-body');
  tb.innerHTML = '<tr><td colspan="9" class="text-center py-10 t-mono text-xs" style="color:var(--muted)">Loading...</td></tr>';
  fetch('/api/dashboard/findings' + (Object.keys(params).length ? '?' + new URLSearchParams(params) : ''))
    .then(r => r.json())
    .then(data => {{
      curFindings = data.findings || [];
      if (data.error) {{
        tb.innerHTML = '<tr><td colspan="9" class="text-center py-6 t-mono text-xs" style="color:var(--red)">' + data.error + '</td></tr>';
        return;
      }}
      document.getElementById('findings-count').textContent = curFindings.length + ' findings';
      if (!curFindings.length) {{
        tb.innerHTML = `<tr><td colspan="9">
        <div style="padding:48px 24px;text-align:center">
          <svg width="40" height="40" viewBox="0 0 40 40" fill="none" style="margin:0 auto 16px;display:block;opacity:0.25">
            <circle cx="20" cy="20" r="14" stroke="#7a7268" stroke-width="2"/>
            <path d="M14 20l4 4 8-8" stroke="#7a7268" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"/>
          </svg>
          <p style="font-family:'Syne',sans-serif;font-weight:700;font-size:0.95rem;color:var(--charcoal);margin-bottom:6px">No findings detected</p>
          <p style="font-size:0.8rem;color:var(--muted)">Run a Vulnerability Scan on a device to detect issues</p>
        </div>
      </td></tr>`;
        return;
      }}
      tb.innerHTML = curFindings.map(f => `<tr>
        <td style="max-width:240px">
          <p style="font-weight:600;font-size:0.85rem;color:var(--charcoal)">${{f.title||f.cve||'Unknown'}}</p>
          ${{f.cve && f.cve!=='N/A' ? `<p class="t-mono text-xs" style="color:var(--red);margin-top:2px">${{f.cve}}</p>` : ''}}
        </td>
        <td><a href="/devices/${{f.device_id}}" style="color:var(--red);font-weight:600;font-size:0.85rem">${{f.hostname||f.device_id}}</a></td>
        <td>${{sevBadge(f.severity)}}</td>
        <td class="t-mono text-xs" style="color:var(--amber)">${{f.cvss||'—'}}</td>
        <td class="text-xs" style="color:var(--muted);max-width:120px;overflow:hidden;text-overflow:ellipsis">${{f.affected_component||'—'}}</td>
        <td><span class="badge ${{f.fix_available?'badge-green':'badge-red'}}">${{f.fix_available?'YES':'NO'}}</span></td>
        <td>${{stateBadge(f.state)}}</td>
        <td class="t-mono text-xs" style="color:var(--muted)">${{(f.created_at||'').split('.')[0]}}</td>
        <td style="white-space:nowrap">
          <button onclick="showDetail('${{f.id}}')" style="font-size:0.75rem;color:var(--blue);background:none;border:none;cursor:pointer;margin-right:8px;font-weight:600">View</button>
          ${{f.state==='OPEN' ? `<button onclick="resolveF('${{f.id}}')" style="font-size:0.75rem;color:var(--green);background:none;border:none;cursor:pointer;font-weight:600">Resolve</button>` : ''}}
        </td>
      </tr>`).join('');
    }})
    .catch(e => {{
      document.getElementById('findings-body').innerHTML = '<tr><td colspan="9" class="text-center py-6 t-mono text-xs" style="color:var(--red)">Request failed: ' + e.message + '</td></tr>';
    }});
}}

function showDetail(id) {{
  const f = curFindings.find(x => x.id === id);
  if (!f) return;
  document.getElementById('detail-title').textContent = f.title || f.cve || 'Finding Detail';
  document.getElementById('detail-content').innerHTML = `
    <div class="grid grid-cols-2 gap-4 mb-4">
      <div><p class="t-label text-xs" style="color:var(--muted)">Device</p><a href="/devices/${{f.device_id}}" style="color:var(--red);font-weight:600">${{f.hostname||f.device_id}}</a></div>
      <div><p class="t-label text-xs" style="color:var(--muted)">CVE</p><p class="t-mono text-sm" style="color:var(--red)">${{f.cve||'N/A'}}</p></div>
      <div><p class="t-label text-xs" style="color:var(--muted)">Severity</p>${{sevBadge(f.severity)}}</div>
      <div><p class="t-label text-xs" style="color:var(--muted)">CVSS Score</p><p class="t-mono font-bold" style="color:var(--amber)">${{f.cvss||'N/A'}}</p></div>
      <div><p class="t-label text-xs" style="color:var(--muted)">State</p>${{stateBadge(f.state)}}</div>
      <div><p class="t-label text-xs" style="color:var(--muted)">Fix Available</p><span class="badge ${{f.fix_available?'badge-green':'badge-red'}}">${{f.fix_available?'YES':'NO'}}</span></div>
      <div><p class="t-label text-xs" style="color:var(--muted)">Component</p><p style="font-size:0.85rem">${{f.affected_component||'Unknown'}}</p></div>
      <div><p class="t-label text-xs" style="color:var(--muted)">Detected</p><p class="t-mono text-xs" style="color:var(--muted)">${{(f.created_at||'').split('.')[0]}}</p></div>
    </div>
    ${{f.evidence ? `<div style="margin-bottom:12px"><p class="t-label text-xs mb-2" style="color:var(--muted)">Evidence</p><p class="t-mono text-xs p-3" style="background:var(--warm);border-radius:8px;border:1px solid var(--border)">${{f.evidence}}</p></div>` : ''}}
    ${{f.recommended_fix ? `<div><p class="t-label text-xs mb-2" style="color:var(--muted)">Recommended Fix</p><p class="text-sm p-3" style="background:var(--green-bg);border-radius:8px;border:1px solid rgba(26,122,74,0.2);color:var(--green)">${{f.recommended_fix}}</p></div>` : ''}}
    ${{f.state==='OPEN' ? `<div style="margin-top:16px;padding-top:16px;border-top:1px solid var(--border)"><button onclick="resolveF('${{f.id}}');hideModal('m-detail')" class="cp-btn cp-btn-green" style="font-size:0.8rem">Mark as Resolved</button></div>` : ''}}`;
  showModal('m-detail');
}}

function resolveF(id) {{
  fetch('/api/dashboard/findings/' + id + '/resolve', {{method:'POST'}})
    .then(r => r.json())
    .then(() => {{ toast('Finding resolved', 'ok'); loadFindings(); }})
    .catch(() => toast('Failed to resolve', 'err'));
}}

window.addEventListener('load', () => {{
  document.getElementById('f-all').style.cssText = 'padding:6px 14px;font-size:0.75rem';
  loadFindings();
}});
</script></body></html>"""


# ── Jobs ───────────────────────────────────────────────────────────────────────
@app.get("/jobs", response_class=HTMLResponse)
def jobs_page():
    return f"""<!DOCTYPE html><html lang="en"><head><meta charset="UTF-8"><title>AVPCM-ZT // JOBS</title>{BASE_STYLES}</head>
<body>
{nav("jobs")}
<div class="max-w-screen-2xl mx-auto px-6 py-8 page-content" style="position:relative;z-index:1">
  <div class="mb-8 flex items-end justify-between">
    <div>
      <p class="t-label mb-1" style="color:var(--muted)">Agent Task Queue</p>
      <h1 class="t-display text-3xl" style="color:var(--charcoal)">Jobs</h1>
    </div>
    <div class="flex gap-3">
      <button onclick="showModal('m-job')" class="cp-btn cp-btn-red">+ Dispatch Job</button>
      <button onclick="loadJobs()" class="cp-btn cp-btn-ghost">&#8635; Refresh</button>
    </div>
  </div>

  <!-- Filters -->
  <div class="cp-card p-4 mb-6" style="display:flex;flex-wrap:wrap;gap:8px;align-items:center">
    <span class="t-label" style="color:var(--muted)">Filter:</span>
    <button onclick="setFilter(null,this)" id="jf-all" class="cp-btn cp-btn-red" style="padding:6px 14px;font-size:0.75rem">All</button>
    <button onclick="setFilter('PENDING',this)" id="jf-pending" class="cp-btn cp-btn-ghost" style="padding:6px 14px;font-size:0.75rem">Pending</button>
    <button onclick="setFilter('SUCCESS',this)" id="jf-success" class="cp-btn cp-btn-ghost" style="padding:6px 14px;font-size:0.75rem">Success</button>
    <button onclick="setFilter('FAILED',this)" id="jf-failed" class="cp-btn cp-btn-ghost" style="padding:6px 14px;font-size:0.75rem">Failed</button>
  </div>

  <div class="cp-card overflow-hidden">
    <table class="cp-table">
      <thead><tr>
        <th style="width:40px"></th><th>Job Type</th><th>Device</th><th>Status</th>
        <th>Sub-jobs</th><th>Created</th><th>Completed</th><th>Message</th>
      </tr></thead>
      <tbody id="jobs-body">
        <tr><td colspan="8" class="text-center py-10 t-mono text-xs" style="color:var(--muted)">Loading...</td></tr>
      </tbody>
    </table>
  </div>
</div>

<!-- Dispatch Job Modal -->
<div id="m-job" class="cp-modal-bg hidden">
  <div class="cp-modal">
    <h3 class="t-heading text-lg mb-5" style="color:var(--charcoal)">Dispatch Job</h3>
    <div style="margin-bottom:14px">
      <label class="t-label" style="color:var(--muted);display:block;margin-bottom:6px">Device</label>
      <select id="j-device" class="cp-select"><option value="">Select device</option></select>
    </div>
    <div style="margin-bottom:20px">
      <label class="t-label" style="color:var(--muted);display:block;margin-bottom:6px">Job Type</label>
      <select id="j-type" class="cp-select">
        <option value="">Select type</option>
        <option value="SCAN">Vulnerability Scan</option>
        <option value="PATCH">Patch Remediation</option>
        <option value="COMPLIANCE_CHECK">Compliance Check</option>
        <option value="INVENTORY">Inventory Collection</option>
      </select>
    </div>
    <div class="flex gap-3">
      <button onclick="doCreateJob()" class="cp-btn cp-btn-red flex-1">Dispatch</button>
      <button onclick="hideModal('m-job')" class="cp-btn cp-btn-ghost flex-1">Cancel</button>
    </div>
  </div>
</div>

<!-- Sub-jobs Detail Modal -->
<div id="m-subjobs" class="cp-modal-bg hidden">
  <div class="cp-modal" style="max-width:800px;width:95%">
    <div class="flex items-center justify-between mb-4">
      <div>
        <h3 id="sj-title" class="t-heading text-lg" style="color:var(--charcoal)"></h3>
        <p id="sj-subtitle" class="text-xs mt-1" style="color:var(--muted)"></p>
      </div>
      <button onclick="hideModal('m-subjobs')" style="background:none;border:none;cursor:pointer;color:var(--muted);font-size:1.4rem;line-height:1">&#215;</button>
    </div>
    <div id="sj-summary" class="grid grid-cols-3 gap-3 mb-5"></div>
    <div style="max-height:400px;overflow-y:auto" class="cp-scrollbar">
      <table class="cp-table">
        <thead><tr><th>Type</th><th>Software</th><th>Status</th><th>Finding</th><th>Message</th></tr></thead>
        <tbody id="sj-body"></tbody>
      </table>
    </div>
  </div>
</div>

<script>
{TOAST_JS}
let curFilter = null;
const statusBadge = s => {{
  const m = {{SUCCESS:'badge-green',FAILED:'badge-red',PENDING:'badge-yellow',RUNNING:'badge-cyan',CLAIMED:'badge-orange'}};
  return `<span class="badge ${{m[s]||'badge-gray'}}">${{s}}</span>`;
}};
const typeBadge = t => {{
  const m = {{SCAN:'badge-cyan',PATCH:'badge-orange',COMPLIANCE_CHECK:'badge-green',INVENTORY:'badge-yellow',VERIFY:'badge-pink'}};
  return `<span class="badge ${{m[t]||'badge-gray'}}">${{t}}</span>`;
}};
function setFilter(s,btn) {{
  curFilter=s;
  document.querySelectorAll('[id^="jf-"]').forEach(b=>{{b.className='cp-btn cp-btn-ghost';b.style.padding='6px 14px';b.style.fontSize='0.75rem';}});
  btn.className='cp-btn cp-btn-red';btn.style.padding='6px 14px';btn.style.fontSize='0.75rem';
  loadJobs();
}}
function loadJobs() {{
  const p = new URLSearchParams({{limit:100}});
  if(curFilter) p.append('status',curFilter);
  const tb=document.getElementById('jobs-body');
  fetch('/jobs/grouped?'+p).then(r=>r.json()).then(data=>{{
    const jobs=data.jobs||[];
    if(!jobs.length){{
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
    }}
    tb.innerHTML=jobs.map(j=>{{
      const hasSub=j.sub_total>0;
      const subInfo=hasSub?`<div style="display:flex;gap:5px">
        <span class="badge badge-green">${{j.sub_success}} ok</span>
        ${{j.sub_failed?`<span class="badge badge-red">${{j.sub_failed}} failed</span>`:''}}
        ${{j.sub_pending?`<span class="badge badge-yellow">${{j.sub_pending}} pending</span>`:''}}
        </div>`:'<span style="color:var(--muted2);font-size:0.75rem">—</span>';
      return `<tr>
        <td style="padding:8px 12px">${{hasSub?`<button onclick="openSubJobs('${{j.job_id}}','${{j.type}}','${{j.hostname}}')" style="background:var(--red-light);border:none;cursor:pointer;color:var(--red);padding:3px 8px;border-radius:5px;font-size:0.7rem;font-weight:600">Details</button>`:''}}</td>
        <td>${{typeBadge(j.type)}}</td>
        <td style="font-weight:600;color:var(--red)">${{j.hostname}}</td>
        <td>${{statusBadge(j.status)}}</td>
        <td>${{subInfo}}</td>
        <td class="t-mono text-xs" style="color:var(--muted)">${{(j.created_at||'').split('.')[0]}}</td>
        <td class="t-mono text-xs" style="color:var(--muted)">${{(j.completed_at||'—').split('.')[0]}}</td>
        <td class="text-xs" style="color:var(--muted);max-width:180px;overflow:hidden;text-overflow:ellipsis;white-space:nowrap">${{j.last_message||'—'}}</td>
      </tr>`;
    }}).join('');
  }}).catch(()=>toast('Failed to load jobs','err'));
}}
function openSubJobs(jobId,jobType,hostname) {{
  document.getElementById('sj-title').textContent=jobType+' — Sub-job Details';
  document.getElementById('sj-subtitle').textContent='Device: '+hostname+' | Job ID: '+jobId.substring(0,18)+'...';
  document.getElementById('sj-body').innerHTML='<tr><td colspan="5" class="text-center py-6 t-mono text-xs" style="color:var(--muted)">Loading...</td></tr>';
  document.getElementById('sj-summary').innerHTML='';
  showModal('m-subjobs');
  fetch('/jobs/'+jobId+'/sub-jobs').then(r=>r.json()).then(data=>{{
    const subs=data.sub_jobs||[];
    const ok=subs.filter(s=>s.status==='SUCCESS').length;
    const fail=subs.filter(s=>s.status==='FAILED').length;
    const pend=subs.filter(s=>['PENDING','CLAIMED','RUNNING'].includes(s.status)).length;
    document.getElementById('sj-summary').innerHTML=`
      <div class="cp-card p-3 text-center" style="border-left:3px solid var(--green)"><p class="t-display text-2xl" style="color:var(--green)">${{ok}}</p><p class="t-label text-xs" style="color:var(--muted)">Succeeded</p></div>
      <div class="cp-card p-3 text-center" style="border-left:3px solid var(--red)"><p class="t-display text-2xl" style="color:var(--red)">${{fail}}</p><p class="t-label text-xs" style="color:var(--muted)">Failed</p></div>
      <div class="cp-card p-3 text-center" style="border-left:3px solid var(--amber)"><p class="t-display text-2xl" style="color:var(--amber)">${{pend}}</p><p class="t-label text-xs" style="color:var(--muted)">Pending</p></div>`;
    if(!subs.length){{document.getElementById('sj-body').innerHTML='<tr><td colspan="5" class="text-center py-6 text-xs" style="color:var(--muted)">No sub-jobs found</td></tr>';return;}}
    const sevMap={{CRITICAL:'badge-pink',HIGH:'badge-red',MEDIUM:'badge-yellow',LOW:'badge-cyan'}};
    document.getElementById('sj-body').innerHTML=subs.map(s=>{{
      const f=s.finding;
      return `<tr>
        <td>${{typeBadge(s.type)}}</td>
        <td style="font-size:0.8rem;max-width:140px;overflow:hidden;text-overflow:ellipsis">${{s.software_name||'—'}}</td>
        <td>${{statusBadge(s.status)}}</td>
        <td>${{f?`<span class="badge ${{sevMap[f.severity]||'badge-gray'}}">${{f.severity}}</span> <span class="badge ${{f.state==='RESOLVED'?'badge-green':'badge-red'}}" style="margin-left:3px">${{f.state}}</span>`:'—'}}</td>
        <td class="text-xs" style="color:var(--muted);max-width:180px;overflow:hidden;text-overflow:ellipsis">${{s.last_message||'—'}}</td>
      </tr>`;
    }}).join('');
  }}).catch(()=>{{document.getElementById('sj-body').innerHTML='<tr><td colspan="5" class="text-center py-4 text-xs" style="color:var(--red)">Failed to load</td></tr>';}});
}}
document.getElementById('j-device').addEventListener('focus',()=>{{
  axios.get('/api/dashboard/devices').then(r=>{{
    const s=document.getElementById('j-device');
    s.innerHTML='<option value="">Select device</option>';
    r.data.devices.forEach(d=>{{const o=document.createElement('option');o.value=d.id;o.textContent=d.name;s.appendChild(o);}});
  }});
}});
function doCreateJob(){{
  const device=document.getElementById('j-device').value,type=document.getElementById('j-type').value;
  if(!device||!type){{toast('Select device and type','err');return;}}
  axios.post('/jobs/create',{{device_id:device,type,payload:{{}}}})
    .then(()=>{{hideModal('m-job');loadJobs();toast('Job dispatched');}})
    .catch(e=>toast(e.response?.data?.detail||'Failed','err'));
}}
window.addEventListener('load',loadJobs);
</script></body></html>"""

# ── SLA Page ───────────────────────────────────────────────────────────────────
@app.get("/sla", response_class=HTMLResponse)
def sla_page():
    return f"""<!DOCTYPE html><html lang="en"><head><meta charset="UTF-8"><title>AVPCM-ZT // SLA</title>{BASE_STYLES}</head>
<body>
{nav("findings")}
<div class="max-w-screen-2xl mx-auto px-6 py-8" style="position:relative;z-index:1">
  <div class="mb-8 flex items-end justify-between">
    <div>
      <p class="cp-mono text-xs mb-1" style="color:var(--cp-muted)">// REMEDIATION SLA TRACKER</p>
      <h1 class="cp-title text-3xl font-black">SLA <span style="color:var(--cp-yellow)">TRACKING</span></h1>
    </div>
    <button onclick="loadSLA()" class="cp-btn cp-btn-cyan">↺ REFRESH</button>
  </div>

  <!-- Summary Cards -->
  <div class="grid grid-cols-3 gap-4 mb-8">
    <div class="cp-card p-5 cp-kpi" style="border-left-color:var(--cp-red)">
      <p class="cp-mono text-xs mb-1" style="color:var(--cp-muted)">SLA BREACHED</p>
      <p class="cp-title text-4xl font-black" id="sla-breached" style="color:var(--cp-red)">—</p>
      <p class="cp-mono text-xs mt-1" style="color:var(--cp-muted)">Past deadline</p>
    </div>
    <div class="cp-card p-5 cp-kpi" style="border-left-color:var(--cp-yellow)">
      <p class="cp-mono text-xs mb-1" style="color:var(--cp-muted)">AT RISK</p>
      <p class="cp-title text-4xl font-black" id="sla-risk" style="color:var(--cp-yellow)">—</p>
      <p class="cp-mono text-xs mt-1" style="color:var(--cp-muted)">75%+ of SLA used</p>
    </div>
    <div class="cp-card p-5 cp-kpi" style="border-left-color:var(--cp-green)">
      <p class="cp-mono text-xs mb-1" style="color:var(--cp-muted)">ON TRACK</p>
      <p class="cp-title text-4xl font-black" id="sla-ok" style="color:var(--cp-green)">—</p>
      <p class="cp-mono text-xs mt-1" style="color:var(--cp-muted)">Within SLA</p>
    </div>
  </div>

  <!-- SLA Rules Info -->
  <div class="cp-card p-4 mb-6">
    <div class="cp-section-title">SLA POLICY</div>
    <div class="grid grid-cols-4 gap-4 text-center">
      <div style="border:1px solid var(--cp-border);padding:12px">
        <p class="cp-title text-2xl font-black" style="color:var(--cp-pink)">3</p>
        <p class="cp-mono text-xs" style="color:var(--cp-muted)">DAYS — CRITICAL</p>
      </div>
      <div style="border:1px solid var(--cp-border);padding:12px">
        <p class="cp-title text-2xl font-black" style="color:var(--cp-red)">7</p>
        <p class="cp-mono text-xs" style="color:var(--cp-muted)">DAYS — HIGH</p>
      </div>
      <div style="border:1px solid var(--cp-border);padding:12px">
        <p class="cp-title text-2xl font-black" style="color:var(--cp-yellow)">30</p>
        <p class="cp-mono text-xs" style="color:var(--cp-muted)">DAYS — MEDIUM</p>
      </div>
      <div style="border:1px solid var(--cp-border);padding:12px">
        <p class="cp-title text-2xl font-black" style="color:var(--cp-cyan)">90</p>
        <p class="cp-mono text-xs" style="color:var(--cp-muted)">DAYS — LOW</p>
      </div>
    </div>
  </div>

  <!-- Breached -->
  <div class="cp-card overflow-hidden mb-6">
    <div class="p-4 cp-section-title" style="color:var(--cp-red)">SLA BREACHED</div>
    <table class="cp-table">
      <thead><tr><th>FINDING</th><th>DEVICE</th><th>CVE</th><th>SEVERITY</th><th>AGE</th><th>SLA</th><th>OVERDUE BY</th></tr></thead>
      <tbody id="tbl-breached"><tr><td colspan="7" class="text-center py-6 cp-mono text-xs" style="color:var(--cp-muted)">LOADING...</td></tr></tbody>
    </table>
  </div>

  <!-- At Risk -->
  <div class="cp-card overflow-hidden mb-6">
    <div class="p-4 cp-section-title" style="color:var(--cp-yellow)">AT RISK</div>
    <table class="cp-table">
      <thead><tr><th>FINDING</th><th>DEVICE</th><th>CVE</th><th>SEVERITY</th><th>AGE</th><th>SLA</th><th>REMAINING</th></tr></thead>
      <tbody id="tbl-risk"><tr><td colspan="7" class="text-center py-6 cp-mono text-xs" style="color:var(--cp-muted)">LOADING...</td></tr></tbody>
    </table>
  </div>
</div>

<script>
{TOAST_JS}
const sevBadge = s => ({{CRITICAL:'badge-pink',HIGH:'badge-red',MEDIUM:'badge-yellow',LOW:'badge-cyan'}})[s]||'badge-gray';

function renderRows(items, tbody, mode) {{
  const el = document.getElementById(tbody);
  if (!items.length) {{
    el.innerHTML='<tr><td colspan="7" class="text-center py-6 cp-mono text-xs" style="color:var(--cp-muted)">NONE</td></tr>'; return;
  }}
  el.innerHTML = items.map(f=>{{
    const remain = f.sla_days - f.age_days;
    const lastCol = mode==='breached'
      ? `<td class="cp-mono text-xs" style="color:var(--cp-red)">${{Math.abs(remain)}} DAYS OVERDUE</td>`
      : `<td class="cp-mono text-xs" style="color:var(--cp-yellow)">${{remain}} DAYS LEFT</td>`;
    return `<tr>
      <td class="cp-mono text-xs" style="color:var(--cp-muted)">${{f.finding_id.substring(0,16)}}...</td>
      <td><a href="/devices/${{f.device_id}}" style="color:var(--cp-cyan)">${{f.hostname}}</a></td>
      <td class="cp-mono text-xs" style="color:var(--cp-cyan)">${{f.cve}}</td>
      <td><span class="badge ${{sevBadge(f.severity)}}">${{f.severity}}</span></td>
      <td class="cp-mono text-xs">${{f.age_days}}d</td>
      <td class="cp-mono text-xs">${{f.sla_days}}d</td>
      ${{lastCol}}
    </tr>`;
  }}).join('');
}}

function loadSLA() {{
  axios.get('/api/dashboard/findings/sla').then(r=>{{
    document.getElementById('sla-breached').textContent = r.data.summary.breached;
    document.getElementById('sla-risk').textContent     = r.data.summary.at_risk;
    document.getElementById('sla-ok').textContent       = r.data.summary.on_track;
    renderRows(r.data.breached,'tbl-breached','breached');
    renderRows(r.data.at_risk,'tbl-risk','risk');
  }}).catch(()=>toast('Failed to load SLA data','err'));
}}
window.addEventListener('load',loadSLA);
</script></body></html>"""

@app.get("/audit", response_class=HTMLResponse)
def audit_page():
    return f"""<!DOCTYPE html><html lang="en"><head><meta charset="UTF-8">
<title>AVPCM-ZT // AUDIT LOG</title>{BASE_STYLES}</head>
<body>
{nav("audit")}
<div class="max-w-screen-2xl mx-auto px-6 py-8 page-content" style="position:relative;z-index:1">
  <div class="mb-8 flex items-end justify-between">
    <div>
      <p class="t-label mb-1" style="color:var(--muted)">Security Audit Trail</p>
      <h1 class="t-display text-3xl" style="color:var(--charcoal)">Audit Log</h1>
    </div>
    <button onclick="loadAudit()" class="cp-btn cp-btn-ghost">&#8635; Refresh</button>
  </div>
  <div class="cp-card overflow-hidden">
    <table class="cp-table">
      <thead><tr><th>Time</th><th>User</th><th>Action</th><th>Detail</th></tr></thead>
      <tbody id="audit-body">
        <tr><td colspan="4" class="text-center py-10 t-mono text-xs" style="color:var(--muted)">Loading...</td></tr>
      </tbody>
    </table>
  </div>
</div>
<script>
{TOAST_JS}
function loadAudit() {{
  fetch('/api/audit').then(r=>r.json()).then(data=>{{
    const tb = document.getElementById('audit-body');
    const logs = data.logs || [];
    if(!logs.length) {{
      tb.innerHTML='<tr><td colspan="4" class="text-center py-10 t-mono text-xs" style="color:var(--muted)">No audit events yet</td></tr>';
      return;
    }}
    tb.innerHTML = logs.map(l=>`<tr>
      <td class="t-mono text-xs" style="color:var(--muted)">${{(l.created_at||'').split('.')[0]}}</td>
      <td style="font-weight:600;color:var(--red)">${{l.user_id||'system'}}</td>
      <td><span class="badge badge-cyan">${{l.action}}</span></td>
      <td class="text-xs" style="color:var(--muted);max-width:400px">${{l.detail||'—'}}</td>
    </tr>`).join('');
  }}).catch(()=>toast('Failed to load audit log','err'));
}}
window.addEventListener('load', loadAudit);
</script></body></html>"""


# ── NDPA Report Page ───────────────────────────────────────────────────────────
@app.get("/reports/ndpa", response_class=HTMLResponse)
def ndpa_report_page():
    return f"""<!DOCTYPE html><html lang="en"><head><meta charset="UTF-8"><title>AVPCM-ZT // NDPA REPORT</title>{BASE_STYLES}</head>
<body>
{nav("dashboard")}
<div class="max-w-screen-2xl mx-auto px-6 py-8" style="position:relative;z-index:1">
  <div class="mb-8 flex items-end justify-between">
    <div>
      <p class="cp-mono text-xs mb-1" style="color:var(--cp-muted)">// REGULATORY COMPLIANCE</p>
      <h1 class="cp-title text-3xl font-black">NDPA <span style="color:var(--cp-cyan)">REPORT</span></h1>
    </div>
    <div class="flex gap-3">
      <button onclick="loadReport(null)" class="cp-btn cp-btn-cyan">ALL DEVICES</button>
      <button onclick="window.open('/api/dashboard/reports/ndpa','_blank')" class="cp-btn cp-btn-green">OPEN FULL REPORT</button>
      <button onclick="syncNVD()" class="cp-btn cp-btn-yellow">⟳ SYNC NVD FEED</button>
    </div>
  </div>

  <!-- Device Selector -->
  <div class="cp-card p-5 mb-6">
    <div class="cp-section-title">SCOPE SELECTOR</div>
    <div class="flex gap-4 items-end">
      <div class="flex-1">
        <p class="cp-mono text-xs mb-2" style="color:var(--cp-muted)">SELECT SPECIFIC DEVICE (OPTIONAL)</p>
        <select id="report-device" class="cp-select">
          <option value="">All Devices</option>
        </select>
      </div>
      <button onclick="loadReport(document.getElementById('report-device').value||null)" class="cp-btn cp-btn-cyan">GENERATE REPORT</button>
    </div>
  </div>

  <!-- Report Frame -->
  <div class="cp-card overflow-hidden" style="height:800px">
    <iframe id="report-frame" style="width:100%;height:100%;border:none;background:#030712"></iframe>
  </div>
</div>

<script>
{TOAST_JS}
function loadReport(deviceId) {{
  const url = '/api/dashboard/reports/ndpa' + (deviceId ? '?device_id='+deviceId : '');
  document.getElementById('report-frame').src = url;
}}
function syncNVD() {{
  toast('Syncing NVD feed...','info');
  axios.post('/api/dashboard/admin/nvd-sync',null,{{params:{{days_back:30}}}})
    .then(r=>toast('NVD sync: '+r.data.new+' new CVEs added'))
    .catch(e=>toast(e.response?.data?.detail||'Sync failed','err'));
}}
document.addEventListener('DOMContentLoaded',()=>{{
  axios.get('/api/dashboard/devices').then(r=>{{
    const sel=document.getElementById('report-device');
    r.data.devices.forEach(d=>{{const o=document.createElement('option');o.value=d.id;o.textContent=d.name;sel.appendChild(o);}});
  }});
  loadReport(null);
}});
</script></body></html>"""

# ═══════════════════════════════════════════════════════════════════════════════
# DEVICE GROUPS FEATURE
# ═══════════════════════════════════════════════════════════════════════════════

# ── Scope helper ──────────────────────────────────────────────────────────────
def get_scope(request: Request) -> UserScope:
    """Extract UserScope from request state (injected by auth_guard)."""
    scope = getattr(request.state, "scope", None)
    if scope:
        return scope
    # Fallback for API endpoints called directly (agents, etc.)
    token = request.cookies.get("avpcm_token") or \
            request.headers.get("Authorization", "").replace("Bearer ", "")
    if token:
        from src.db.database import SessionLocal as _SL
        _db = _SL()
        try:
            s = get_scope_from_token(token, _db)
            if s:
                return s
        finally:
            _db.close()
    return UserScope(user_id="unknown", role="SUPER_ADMIN", group_id=None)


# ── Groups API ────────────────────────────────────────────────────────────────

from pydantic import BaseModel as _BM2

class _CreateGroupReq(_BM2):
    name: str
    description: str | None = None
    parent_group_id: str | None = None

class _UpdateGroupReq(_BM2):
    name: str | None = None
    description: str | None = None

class _AssignDeviceReq(_BM2):
    group_id: str | None = None

class _CreateUserReq(_BM2):
    username: str
    password: str
    group_id: str

class _ResetPasswordReq(_BM2):
    new_password: str


def _attach_subgroups_recursive(db, groups: list) -> list:
    """Recursively attach subgroups at every depth level."""
    for g in groups:
        children = list_groups(db, parent_group_id=g["group_id"])
        if children:
            g["subgroups"] = _attach_subgroups_recursive(db, children)
        else:
            g["subgroups"] = []
    return groups


@app.get("/api/groups")
def api_list_groups(request: Request, db=Depends(get_db)):
    scope = get_scope(request)
    if scope.is_network_admin():
        # Network admin: their group + full sub-tree
        groups = list_groups(db, parent_group_id=None)
        groups = [g for g in groups if g["group_id"] == scope.group_id]
        _attach_subgroups_recursive(db, groups)
    elif scope.is_super_admin() and scope.group_id:
        # Org-bound Super Admin: their root org + full sub-tree
        groups = list_groups(db, parent_group_id=None)
        groups = [g for g in groups if g["group_id"] == scope.group_id]
        _attach_subgroups_recursive(db, groups)
    else:
        # Platform-level admin: everything, full tree
        groups = list_groups(db, parent_group_id=None)
        _attach_subgroups_recursive(db, groups)
    return {"groups": groups}


@app.post("/api/groups")
def api_create_group(req: _CreateGroupReq, request: Request, db=Depends(get_db)):
    scope = get_scope(request)
    if scope.is_network_admin():
        # Network admin can only create sub-groups within their own group
        if not req.parent_group_id or req.parent_group_id != scope.group_id:
            return JSONResponse({"ok": False, "error": "Network admins can only create sub-groups within their own group"}, status_code=403)
    elif scope.is_super_admin() and scope.group_id:
        # Org-bound Super Admin can only create sub-groups within their org tree
        if req.parent_group_id is None:
            # Force the parent to be their root org (can't create a new root-level org)
            req.parent_group_id = scope.group_id
        else:
            # Validate the parent is within their org
            if req.parent_group_id != scope.group_id:
                # Check it's a sub-group of their org
                row = db.execute(text("SELECT group_id FROM device_groups WHERE group_id=:gid AND parent_group_id=:pid"),
                                 {"gid": req.parent_group_id, "pid": scope.group_id}).fetchone()
                if not row:
                    return JSONResponse({"ok": False, "error": "Parent group is outside your organisation"}, status_code=403)
    result = create_group(db, req.name, req.description, req.parent_group_id, scope.user_id)
    _audit_log(db, scope, "CREATE_GROUP", "group", result.get("group_id"), req.name,
               f"Created group '{req.name}'" + (f" under parent {req.parent_group_id}" if req.parent_group_id else ""))
    return result


@app.put("/api/groups/{group_id}")
def api_update_group(group_id: str, req: _UpdateGroupReq, request: Request, db=Depends(get_db)):
    scope = get_scope(request)
    if scope.is_network_admin() and scope.group_id != group_id:
        return JSONResponse({"ok": False, "error": "Forbidden"}, status_code=403)
    return update_group(db, group_id, req.name, req.description)


@app.delete("/api/groups/{group_id}")
def api_delete_group(group_id: str, request: Request, db=Depends(get_db)):
    scope = get_scope(request)
    if scope.is_network_admin():
        return JSONResponse({"ok": False, "error": "Forbidden"}, status_code=403)
    result = delete_group(db, group_id)
    if result.get("ok"):
        _audit_log(db, scope, "DELETE_GROUP", "group", group_id, detail=f"Deleted group {group_id}")
    return result


@app.get("/api/groups/{group_id}/stats")
def api_group_stats(group_id: str, request: Request, db=Depends(get_db)):
    scope = get_scope(request)
    if scope.is_network_admin() and scope.group_id != group_id:
        return JSONResponse({"ok": False, "error": "Forbidden"}, status_code=403)
    return get_group_stats(db, group_id)


@app.put("/api/devices/{device_id}/group")
def api_assign_device_group(device_id: str, req: _AssignDeviceReq,
                             request: Request, db=Depends(get_db)):
    scope = get_scope(request)
    if scope.is_network_admin():
        return JSONResponse({"ok": False, "error": "Only Super Admin can reassign devices"}, status_code=403)
    result = assign_device_to_group(db, device_id, req.group_id)
    _audit_log(db, scope, "REASSIGN_DEVICE", "device", device_id,
               detail=f"Reassigned device {device_id} to group {req.group_id}")
    return result


# ── Users API ─────────────────────────────────────────────────────────────────

@app.get("/api/users")
def api_list_users(request: Request, db=Depends(get_db)):
    scope = get_scope(request)
    if scope.is_network_admin():
        return JSONResponse({"ok": False, "error": "Forbidden"}, status_code=403)
    return {"users": list_users(db)}


@app.post("/api/users")
def api_create_user(req: _CreateUserReq, request: Request, db=Depends(get_db)):
    scope = get_scope(request)
    if scope.is_network_admin():
        return JSONResponse({"ok": False, "error": "Only Super Admin can create users"}, status_code=403)
    result = create_network_admin(db, req.username, req.password, req.group_id, scope.user_id)
    if result.get("ok"):
        _audit_log(db, scope, "CREATE_USER", "user", result.get("user_id"), req.username,
                   f"Created Network Admin '{req.username}' for group {req.group_id}")
    return result


@app.put("/api/users/{user_id}/status")
def api_set_user_status(user_id: str, request: Request, db=Depends(get_db)):
    scope = get_scope(request)
    if scope.is_network_admin():
        return JSONResponse({"ok": False, "error": "Forbidden"}, status_code=403)
    body = request.query_params.get("status", "ACTIVE")
    return set_user_status(db, user_id, body)


@app.post("/api/users/{user_id}/reset-password")
def api_reset_password(user_id: str, req: _ResetPasswordReq,
                        request: Request, db=Depends(get_db)):
    scope = get_scope(request)
    if scope.is_network_admin():
        return JSONResponse({"ok": False, "error": "Forbidden"}, status_code=403)
    return reset_user_password(db, user_id, req.new_password)


# ── Groups Management Page ─────────────────────────────────────────────────────

@app.get("/groups", response_class=HTMLResponse)
def groups_page():
    return f"""<!DOCTYPE html><html lang="en"><head><meta charset="UTF-8">
<title>AVPCM-ZT // GROUPS</title>{BASE_STYLES}</head>
<body>
{nav("groups")}
<div class="max-w-screen-2xl mx-auto px-6 py-8" style="position:relative;z-index:1">
  <div class="mb-8 flex items-end justify-between">
    <div>
      <p class="cp-mono text-xs mb-1" style="color:var(--cp-muted)">// MULTI-TENANCY MANAGEMENT</p>
      <h1 class="cp-title text-3xl font-black">DEVICE <span style="color:var(--cp-cyan)">GROUPS</span></h1>
    </div>
    <div id="sa-controls" class="flex gap-3">
      <button onclick="showModal('m-group')" class="cp-btn cp-btn-cyan">+ CREATE GROUP</button>
    </div>
  </div>

  <!-- Group Cards -->
  <div id="group-grid" class="grid grid-cols-1 md:grid-cols-2 xl:grid-cols-3 gap-5 mb-8">
    <p class="cp-mono text-xs" style="color:var(--cp-muted)">LOADING...</p>
  </div>
</div>

<!-- Create Group Modal -->
<div id="m-group" class="cp-modal-bg hidden">
  <div class="cp-modal" style="position:relative">
    <div class="corner-tl"></div><div class="corner-tr"></div><div class="corner-bl"></div><div class="corner-br"></div>
    <h3 class="cp-title text-lg mb-5" style="color:var(--cp-cyan)">CREATE GROUP</h3>
    <input id="g-name" class="cp-input mb-3" placeholder="Group name (e.g. Loans Department)">
    <textarea id="g-desc" class="cp-input mb-3 resize-none" style="height:70px" placeholder="Description (optional)"></textarea>
    <select id="g-parent" class="cp-select mb-4">
      <option value="">Top-level group (no parent)</option>
    </select>
    <div class="flex gap-3">
      <button onclick="doCreateGroup()" class="cp-btn cp-btn-cyan flex-1">CREATE</button>
      <button onclick="hideModal('m-group')" class="cp-btn cp-btn-pink flex-1">CANCEL</button>
    </div>
  </div>
</div>

<!-- Assign Device Modal -->
<div id="m-assign-device" class="cp-modal-bg hidden">
  <div class="cp-modal" style="position:relative">
    <div class="corner-tl"></div><div class="corner-tr"></div><div class="corner-bl"></div><div class="corner-br"></div>
    <h3 class="cp-title text-lg mb-1" style="color:var(--cp-yellow)">REASSIGN DEVICE</h3>
    <p class="cp-mono text-xs mb-4" style="color:var(--cp-muted)">DEVICE: <span id="ad-dev-name" style="color:var(--cp-cyan)"></span></p>
    <input id="ad-dev-id" type="hidden">
    <select id="ad-group" class="cp-select mb-4"><option value="">Unassigned</option></select>
    <div class="flex gap-3">
      <button onclick="doAssignDevice()" class="cp-btn cp-btn-yellow flex-1">REASSIGN</button>
      <button onclick="hideModal('m-assign-device')" class="cp-btn cp-btn-pink flex-1">CANCEL</button>
    </div>
  </div>
</div>

<script>
{TOAST_JS}
const role = localStorage.getItem('avpcm_role') || 'SUPER_ADMIN';
if (role !== 'SUPER_ADMIN') document.getElementById('sa-controls').classList.add('hidden');

function loadGroups() {{
  axios.get('/api/groups').then(r => {{
    const grid = document.getElementById('group-grid');
    const groups = r.data.groups;

    // Populate parent selector
    const sel = document.getElementById('g-parent');
    sel.innerHTML = '<option value="">Top-level group (no parent)</option>';
    groups.forEach(g => {{ const o = document.createElement('option'); o.value = g.group_id; o.textContent = g.name; sel.appendChild(o); }});

    // Also populate assign device group selector
    const asel = document.getElementById('ad-group');
    asel.innerHTML = '<option value="">Unassigned</option>';
    groups.forEach(g => {{ const o = document.createElement('option'); o.value = g.group_id; o.textContent = g.name; asel.appendChild(o); }});

    if (!groups.length) {{
      grid.innerHTML = '<div class="cp-card p-8 text-center col-span-3"><p class="cp-mono text-xs" style="color:var(--cp-muted)">NO GROUPS — CREATE ONE ABOVE</p></div>'; return;
    }}

    grid.innerHTML = groups.map(g => `
      <div class="cp-card p-5">
        <div class="flex items-start justify-between mb-3">
          <h3 class="font-bold text-base" style="color:var(--cp-cyan)">${{g.name}}</h3>
          ${{role==='SUPER_ADMIN' ? `<button onclick="deleteGroup('${{g.group_id}}')" class="cp-mono text-xs" style="color:var(--cp-red)">DELETE</button>` : ''}}
        </div>
        <p class="text-xs mb-4" style="color:var(--cp-muted)">${{g.description || 'No description'}}</p>
        <div class="grid grid-cols-2 gap-2 text-center mb-3">
          <div style="border:1px solid var(--cp-border);padding:8px">
            <p class="cp-title text-xl font-black" style="color:var(--cp-cyan)">${{g.device_count}}</p>
            <p class="cp-mono text-xs" style="color:var(--cp-muted)">DEVICES</p>
          </div>
          <div style="border:1px solid var(--cp-border);padding:8px">
            <p class="cp-title text-sm font-bold" style="color:var(--cp-green)">${{g.network_admin || '—'}}</p>
            <p class="cp-mono text-xs" style="color:var(--cp-muted)">ADMIN</p>
          </div>
        </div>
        ${{g.subgroups && g.subgroups.length ? `
          <div class="mt-3 pt-3" style="border-top:1px solid var(--cp-border)">
            <p class="cp-mono text-xs mb-2" style="color:var(--cp-muted)">SUB-GROUPS</p>
            ${{g.subgroups.map(s => `<div class="flex items-center justify-between py-1"><span class="text-xs" style="color:var(--cp-text)">${{s.name}}</span><span class="cp-mono text-xs" style="color:var(--cp-muted)">${{s.device_count}} devices</span></div>`).join('')}}
          </div>` : ''}}
      </div>`).join('');
  }}).catch(() => toast('Failed to load groups', 'err'));
}}

function doCreateGroup() {{
  const name = document.getElementById('g-name').value.trim();
  const desc = document.getElementById('g-desc').value.trim();
  const parent = document.getElementById('g-parent').value || null;
  if (!name) {{ toast('Name required', 'err'); return; }}
  axios.post('/api/groups', {{name, description: desc, parent_group_id: parent}})
    .then(() => {{ hideModal('m-group'); loadGroups(); toast('Group created'); }})
    .catch(e => toast(e.response?.data?.error || 'Failed', 'err'));
}}

function deleteGroup(gid) {{
  if (!confirm('Delete this group? It must have no devices or sub-groups.')) return;
  axios.delete('/api/groups/' + gid)
    .then(r => {{ if (r.data.ok) {{ loadGroups(); toast('Group deleted'); }} else toast(r.data.error, 'err'); }})
    .catch(e => toast(e.response?.data?.error || 'Failed', 'err'));
}}

function doAssignDevice() {{
  const did = document.getElementById('ad-dev-id').value;
  const gid = document.getElementById('ad-group').value || null;
  axios.put('/api/devices/' + did + '/group', {{group_id: gid}})
    .then(() => {{ hideModal('m-assign-device'); loadGroups(); toast('Device reassigned'); }})
    .catch(e => toast(e.response?.data?.error || 'Failed', 'err'));
}}

window.addEventListener('load', loadGroups);
</script></body></html>"""


# ── User Management Page ───────────────────────────────────────────────────────

@app.get("/users", response_class=HTMLResponse)
def users_page():
    return f"""<!DOCTYPE html><html lang="en"><head><meta charset="UTF-8">
<title>AVPCM-ZT // USERS</title>{BASE_STYLES}</head>
<body>
{nav("users")}
<div class="max-w-screen-2xl mx-auto px-6 py-8" style="position:relative;z-index:1">
  <div class="mb-8 flex items-end justify-between">
    <div>
      <p class="cp-mono text-xs mb-1" style="color:var(--cp-muted)">// ADMINISTRATOR ACCOUNTS</p>
      <h1 class="cp-title text-3xl font-black">USER <span style="color:var(--cp-green)">MANAGEMENT</span></h1>
    </div>
    <button onclick="showModal('m-user')" class="cp-btn cp-btn-green">+ CREATE NETWORK ADMIN</button>
  </div>

  <div class="cp-card overflow-hidden">
    <table class="cp-table">
      <thead><tr><th>USERNAME</th><th>ROLE</th><th>GROUP</th><th>STATUS</th><th>LAST LOGIN</th><th>ACTIONS</th></tr></thead>
      <tbody id="users-body"><tr><td colspan="6" class="text-center py-10 cp-mono text-xs" style="color:var(--cp-muted)">LOADING...</td></tr></tbody>
    </table>
  </div>
</div>

<!-- Create User Modal -->
<div id="m-user" class="cp-modal-bg hidden">
  <div class="cp-modal" style="position:relative">
    <div class="corner-tl"></div><div class="corner-tr"></div><div class="corner-bl"></div><div class="corner-br"></div>
    <h3 class="cp-title text-lg mb-5" style="color:var(--cp-green)">CREATE NETWORK ADMIN</h3>
    <input id="u-name" class="cp-input mb-3" placeholder="Username">
    <input id="u-pass" type="password" class="cp-input mb-3" placeholder="Password">
    <select id="u-group" class="cp-select mb-4"><option value="">Loading groups...</option></select>
    <div class="flex gap-3">
      <button onclick="doCreateUser()" class="cp-btn cp-btn-green flex-1">CREATE</button>
      <button onclick="hideModal('m-user')" class="cp-btn cp-btn-pink flex-1">CANCEL</button>
    </div>
  </div>
</div>

<!-- Reset Password Modal -->
<div id="m-reset" class="cp-modal-bg hidden">
  <div class="cp-modal" style="position:relative">
    <div class="corner-tl"></div><div class="corner-tr"></div><div class="corner-bl"></div><div class="corner-br"></div>
    <h3 class="cp-title text-lg mb-5" style="color:var(--cp-yellow)">RESET PASSWORD</h3>
    <input id="r-uid" type="hidden">
    <input id="r-pass" type="password" class="cp-input mb-4" placeholder="New password">
    <div class="flex gap-3">
      <button onclick="doReset()" class="cp-btn cp-btn-yellow flex-1">RESET</button>
      <button onclick="hideModal('m-reset')" class="cp-btn cp-btn-pink flex-1">CANCEL</button>
    </div>
  </div>
</div>

<script>
{TOAST_JS}
function loadUsers() {{
  axios.get('/api/users').then(r => {{
    const tb = document.getElementById('users-body');
    if (!r.data.users.length) {{
      tb.innerHTML = '<tr><td colspan="6" class="text-center py-10 cp-mono text-xs" style="color:var(--cp-muted)">NO USERS</td></tr>'; return;
    }}
    tb.innerHTML = r.data.users.map(u => `<tr>
      <td class="font-bold" style="color:var(--cp-cyan)">${{u.username}}</td>
      <td><span class="badge ${{u.role==='SUPER_ADMIN'?'badge-pink':'badge-cyan'}}">${{u.role}}</span></td>
      <td class="text-xs" style="color:var(--cp-muted)">${{u.group_name || 'ALL GROUPS'}}</td>
      <td><span class="badge ${{u.status==='ACTIVE'?'badge-green':'badge-red'}}">${{u.status}}</span></td>
      <td class="cp-mono text-xs" style="color:var(--cp-muted)">${{(u.last_login||'Never').split('.')[0]}}</td>
      <td>
        <button onclick="toggleStatus('${{u.user_id}}','${{u.status}}')" class="cp-mono text-xs mr-3" style="color:var(--cp-yellow)">
          ${{u.status==='ACTIVE'?'DISABLE':'ENABLE'}}
        </button>
        <button onclick="openReset('${{u.user_id}}')" class="cp-mono text-xs" style="color:var(--cp-cyan)">RESET PW</button>
      </td>
    </tr>`).join('');
  }}).catch(() => toast('Failed to load users', 'err'));
}}

function loadGroupsForSelect() {{
  axios.get('/api/groups').then(r => {{
    const sel = document.getElementById('u-group');
    sel.innerHTML = '<option value="">Select group</option>';
    r.data.groups.forEach(g => {{ const o = document.createElement('option'); o.value = g.group_id; o.textContent = g.name; sel.appendChild(o); }});
  }});
}}

function doCreateUser() {{
  const username = document.getElementById('u-name').value.trim();
  const password = document.getElementById('u-pass').value;
  const group_id = document.getElementById('u-group').value;
  if (!username || !password || !group_id) {{ toast('All fields required', 'err'); return; }}
  axios.post('/api/users', {{username, password, group_id}})
    .then(r => {{ if (r.data.ok) {{ hideModal('m-user'); loadUsers(); toast('Network admin created'); }} else toast(r.data.error, 'err'); }})
    .catch(e => toast(e.response?.data?.error || 'Failed', 'err'));
}}

function toggleStatus(uid, current) {{
  const newStatus = current === 'ACTIVE' ? 'DISABLED' : 'ACTIVE';
  axios.put('/api/users/' + uid + '/status?status=' + newStatus)
    .then(() => {{ loadUsers(); toast('Status updated'); }})
    .catch(() => toast('Failed', 'err'));
}}

function openReset(uid) {{
  document.getElementById('r-uid').value = uid;
  document.getElementById('r-pass').value = '';
  showModal('m-reset');
}}

function doReset() {{
  const uid = document.getElementById('r-uid').value;
  const pw = document.getElementById('r-pass').value;
  if (!pw) {{ toast('Enter new password', 'err'); return; }}
  axios.post('/api/users/' + uid + '/reset-password', {{new_password: pw}})
    .then(() => {{ hideModal('m-reset'); toast('Password reset'); }})
    .catch(() => toast('Failed', 'err'));
}}

document.getElementById('m-user').addEventListener('click', e => {{ if (e.target === document.getElementById('m-user')) hideModal('m-user'); }});
window.addEventListener('load', () => {{ loadUsers(); loadGroupsForSelect(); }});
</script></body></html>"""



# ── Audit Log API ─────────────────────────────────────────────────────────────

@app.get("/api/audit-logs")
def api_audit_logs(request: Request, limit: int = 100, db=Depends(get_db)):
    scope = get_scope(request)
    if scope.is_network_admin():
        return JSONResponse({"ok": False, "error": "Forbidden"}, status_code=403)
    try:
        from sqlalchemy import text as _t2
        rows = db.execute(_t2("""
            SELECT log_id, user_id, action, detail, created_at
            FROM audit_logs ORDER BY created_at DESC LIMIT :limit
        """), {"limit": limit}).fetchall()
        return {"logs": [dict(zip(
            ["log_id","user_id","username","role","action","target_type",
             "target_id","target_name","detail","ip_address","created_at"], r
        )) for r in rows]}
    except Exception as e:
        return {"logs": [], "error": str(e)}


# ── Add loadGroupsForEnroll call to devices page on modal open ────────────────
# (handled in JS via the modal open event)