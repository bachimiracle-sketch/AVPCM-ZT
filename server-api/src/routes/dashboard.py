from fastapi import APIRouter, Depends, HTTPException, Request
from sqlalchemy import text
from sqlalchemy.orm import Session
from src.db.database import get_db
import base64 as _b64
import hashlib as _hashlib
import hmac as _hmac
import os as _os

_SIGNING_KEY   = _os.getenv("PROVISIONING_SIGNING_KEY", "change-me-in-production-avpcm-zt")
_SERVER_URL    = _os.getenv("SERVER_PUBLIC_URL", "http://localhost:8000")

def generate_provisioning_code(enrollment_key: str, tenant_id: str,
                                tenant_name: str, server_url=None) -> str:
    url = (server_url or _SERVER_URL).rstrip("/")
    msg = f"{enrollment_key}:{tenant_id or ''}".encode()
    sig = _hmac.new(_SIGNING_KEY.encode(), msg, _hashlib.sha256).hexdigest()[:24]
    import json as _json
    raw = _json.dumps({"v":1,"url":url,"key":enrollment_key,
                       "tid":tenant_id or "","tname":tenant_name or "Default",
                       "sig":sig}, separators=(",",":"))
    return _b64.urlsafe_b64encode(raw.encode()).decode().rstrip("=")
from typing import Optional, Any, Dict
from datetime import datetime
import uuid

router = APIRouter(prefix="/api/dashboard", tags=["dashboard"])


def _audit_log(db, scope, action: str, target_type: str = None,
               target_id: str = None, detail: str = None):
    """Log a Super Admin action. Silently skips if audit_logs table doesn't exist."""
    try:
        db.execute(text("""
            INSERT INTO audit_logs (log_id, user_id, action, detail, created_at)
            VALUES (:lid, :uid, :action, :detail, CURRENT_TIMESTAMP)
        """), {
            "lid": str(uuid.uuid4()),
            "uid": getattr(scope, "user_id", str(scope)),
            "action": action,
            "detail": f"{detail or ''} [target:{target_type}:{target_id}]".strip(),
        })
    except Exception:
        pass  # audit log failure must never break main flow


def _get_scope(request: Request):
    # Primary: injected by auth_guard middleware
    scope = getattr(request.state, "scope", None)
    if scope:
        return scope
    # Fallback: read token directly (e.g. agent internal calls)
    token = request.cookies.get("avpcm_token") or             request.headers.get("Authorization", "").replace("Bearer ", "")
    if token:
        from src.db.database import SessionLocal as _SL
        from src.services.auth_service import get_scope_from_token
        _db = _SL()
        try:
            s = get_scope_from_token(token, _db)
            if s:
                return s
        finally:
            _db.close()
    # Final fallback — safe default for system/agent calls
    from src.services.auth_service import UserScope
    return UserScope(user_id="system", role="SUPER_ADMIN", group_id=None)


def _gf(scope, alias: str = "d") -> str:
    if scope.is_super_admin():
        return ""
    return f"AND {alias}.group_id = '{scope.group_id}'"


@router.get("/stats")
def get_dashboard_stats(request: Request, db: Session = Depends(get_db),
                        scope_group_id: Optional[str] = None):
    scope = _get_scope(request)
    # Group switcher / impersonate: SA can scope to a specific group
    if scope.is_super_admin() and scope_group_id:
        from src.services.auth_service import UserScope
        scope = UserScope(user_id=scope.user_id, role="NETWORK_ADMIN", group_id=scope_group_id)
    gf = _gf(scope)
    try:
        devices_count = db.execute(text(f"SELECT COUNT(*) FROM devices d WHERE d.status = 'ACTIVE' {gf}")).scalar() or 0
        findings_count = db.execute(text(f"SELECT COUNT(*) FROM findings f JOIN devices d ON f.device_id = d.device_id WHERE f.state = 'OPEN' {gf}")).scalar() or 0
        jobs_count = db.execute(text(f"SELECT COUNT(*) FROM jobs j JOIN devices d ON j.device_id = d.device_id WHERE j.status IN ('PENDING','CLAIMED','RUNNING') {gf}")).scalar() or 0
        if scope.is_network_admin():
            policies_count = db.execute(text(f"SELECT COUNT(*) FROM policies p WHERE p.policy_scope = 'global' OR p.group_id = '{scope.group_id}'")).scalar() or 0
        else:
            policies_count = db.execute(text("SELECT COUNT(*) FROM policies")).scalar() or 0
        cr = db.execute(text(f"SELECT COUNT(DISTINCT dcs.device_id), COUNT(CASE WHEN dcs.overall_status='COMPLIANT' THEN 1 END) FROM device_compliance_state dcs JOIN devices d ON d.device_id = dcs.device_id WHERE 1=1 {gf}")).fetchone()
        compliance_rate = int((cr[1] / cr[0]) * 100) if cr and cr[0] else 0
        critical_findings = db.execute(text(f"SELECT COUNT(*) FROM findings f JOIN devices d ON f.device_id = d.device_id WHERE f.state='OPEN' AND f.severity='CRITICAL' {gf}")).scalar() or 0
        result = {"devices_count": devices_count, "findings_count": findings_count, "jobs_count": jobs_count, "compliance_rate": compliance_rate, "policies_count": policies_count, "critical_findings": critical_findings, "role": scope.role, "group_id": scope.group_id}
        if scope.is_super_admin():
            groups = db.execute(text("SELECT g.group_id, g.name, COUNT(DISTINCT d.device_id) as device_count, COUNT(DISTINCT CASE WHEN f.state='OPEN' THEN f.finding_id END) as findings_count, COUNT(DISTINCT CASE WHEN dcs.overall_status='COMPLIANT' THEN dcs.device_id END) as compliant_count, COUNT(DISTINCT dcs.device_id) as compliance_total FROM device_groups g LEFT JOIN devices d ON d.group_id = g.group_id AND d.status='ACTIVE' LEFT JOIN findings f ON f.device_id = d.device_id LEFT JOIN device_compliance_state dcs ON dcs.device_id = d.device_id WHERE g.parent_group_id IS NULL GROUP BY g.group_id")).fetchall()
            result["groups"] = [{"group_id": g[0], "name": g[1], "device_count": g[2], "findings_count": g[3], "compliance_rate": round((g[4]/g[5])*100) if g[5] else 0} for g in groups]
            result["unassigned_count"] = db.execute(text("SELECT COUNT(*) FROM devices WHERE group_id IS NULL AND status='ACTIVE'")).scalar() or 0
        return result
    except Exception as e:
        print(f"[stats error] {e}")
        return {"devices_count": 0, "findings_count": 0, "jobs_count": 0, "compliance_rate": 0, "policies_count": 0, "critical_findings": 0, "role": scope.role, "group_id": scope.group_id}


@router.get("/recent-activity")
def get_recent_activity(request: Request, db: Session = Depends(get_db), limit: int = 15):
    scope = _get_scope(request)
    gf = _gf(scope)
    try:
        jobs = db.execute(text(f"SELECT j.job_id, j.type, j.status, j.created_at, d.hostname FROM jobs j JOIN devices d ON j.device_id = d.device_id WHERE 1=1 {gf} ORDER BY j.created_at DESC LIMIT :limit"), {"limit": limit}).fetchall()
        return [{"type": "job", "title": f"{j[1]} on {j[4] or j[0][:8]}", "status": j[2], "timestamp": str(j[3]), "job_id": str(j[0])} for j in jobs]
    except Exception as e:
        return []


@router.get("/devices")
def get_devices(request: Request, db: Session = Depends(get_db),
                scope_group_id: Optional[str] = None):
    scope = _get_scope(request)
    if scope.is_super_admin() and scope_group_id:
        from src.services.auth_service import UserScope
        scope = UserScope(user_id=scope.user_id, role="NETWORK_ADMIN", group_id=scope_group_id)
    try:
        if scope.is_super_admin():
            rows = db.execute(text("SELECT d.device_id, d.hostname, d.ip_address, d.os_version, d.agent_version, d.status, d.last_seen, d.created_at, d.group_id, g.name as group_name, dcs.overall_status FROM devices d LEFT JOIN device_compliance_state dcs ON d.device_id = dcs.device_id LEFT JOIN device_groups g ON d.group_id = g.group_id ORDER BY d.group_id NULLS FIRST, d.created_at DESC")).fetchall()
            return {"devices": [{"id": r[0], "name": r[1] or r[0], "ip": r[2] or "Unknown", "os": r[3] or "Unknown", "agent_version": r[4] or "Unknown", "status": r[5], "last_seen": str(r[6]) if r[6] else "Never", "created_at": str(r[7]), "group_id": r[8], "group_name": r[9] or "Unassigned", "compliance_status": r[10] or "UNKNOWN", "is_unassigned": r[8] is None} for r in rows]}
        else:
            rows = db.execute(text("SELECT d.device_id, d.hostname, d.ip_address, d.os_version, d.agent_version, d.status, d.last_seen, d.created_at, dcs.overall_status FROM devices d LEFT JOIN device_compliance_state dcs ON d.device_id = dcs.device_id WHERE d.group_id = :gid ORDER BY d.created_at DESC"), {"gid": scope.group_id}).fetchall()
            return {"devices": [{"id": r[0], "name": r[1] or r[0], "ip": r[2] or "Unknown", "os": r[3] or "Unknown", "agent_version": r[4] or "Unknown", "status": r[5], "last_seen": str(r[6]) if r[6] else "Never", "created_at": str(r[7]), "group_id": scope.group_id, "group_name": None, "compliance_status": r[8] or "UNKNOWN", "is_unassigned": False} for r in rows]}
    except Exception as e:
        print(f"[devices error] {e}")
        return {"devices": []}


@router.get("/devices/{device_id}")
def get_device_detail(device_id: str, request: Request, db: Session = Depends(get_db)):
    scope = _get_scope(request)
    try:
        if scope.is_network_admin():
            check = db.execute(text("SELECT 1 FROM devices WHERE device_id = :did AND group_id = :gid"), {"did": device_id, "gid": scope.group_id}).fetchone()
            if not check:
                raise HTTPException(status_code=403, detail="Access denied")
        d = db.execute(text("SELECT device_id, hostname, ip_address, os_version, agent_version, status, last_seen, created_at, group_id FROM devices WHERE device_id = :id"), {"id": device_id}).fetchone()
        if not d:
            raise HTTPException(status_code=404, detail="Device not found")
        software = db.execute(text("SELECT sc.name, sc.version, sc.vendor, ds.install_path, ds.detected_at FROM device_software ds JOIN software_catalog sc ON ds.software_catalog_id = sc.software_catalog_id WHERE ds.device_id = :id ORDER BY sc.name"), {"id": device_id}).fetchall()
        jobs = db.execute(text("SELECT job_id, type, status, payload, created_at, claimed_at, completed_at, last_message FROM jobs WHERE device_id = :id AND created_at >= datetime('now', '-60 days') ORDER BY created_at DESC"), {"id": device_id}).fetchall()
        findings = db.execute(text("SELECT finding_id, cve, severity, cvss, title, affected_component, evidence, fix_available, recommended_fix, state, created_at FROM findings WHERE device_id = :id ORDER BY created_at DESC"), {"id": device_id}).fetchall()
        policies = db.execute(text("SELECT p.policy_id, p.name, p.description, p.status, pa.assigned_at FROM policy_assignments pa JOIN policies p ON pa.policy_id = p.policy_id WHERE pa.device_id = :id"), {"id": device_id}).fetchall()
        cs = db.execute(text("SELECT overall_status, last_checked_at, updated_at FROM device_compliance_state WHERE device_id = :id"), {"id": device_id}).fetchone()
        reports = db.execute(text("SELECT cr.report_id, cr.overall_status, cr.reported_at, p.name FROM compliance_reports cr LEFT JOIN policies p ON cr.policy_id = p.policy_id WHERE cr.device_id = :id ORDER BY cr.reported_at DESC LIMIT 20"), {"id": device_id}).fetchall()
        return {
            "device": {"id": d[0], "name": d[1], "ip": d[2], "os": d[3], "agent_version": d[4], "status": d[5], "last_seen": str(d[6]), "created_at": str(d[7]), "group_id": d[8]},
            "software": [{"name": s[0], "version": s[1], "vendor": s[2], "install_path": s[3], "detected_at": str(s[4])} for s in software],
            "jobs": [{"job_id": str(j[0]), "type": j[1], "status": j[2], "payload": j[3], "created_at": str(j[4]), "claimed_at": str(j[5]) if j[5] else None, "completed_at": str(j[6]) if j[6] else None, "last_message": j[7]} for j in jobs],
            "findings": [{"id": str(f[0]), "cve": f[1], "severity": f[2], "cvss": f[3], "title": f[4], "affected_component": f[5], "evidence": f[6], "fix_available": bool(f[7]), "recommended_fix": f[8], "state": f[9], "created_at": str(f[10])} for f in findings],
            "policies": [{"id": str(p[0]), "name": p[1], "description": p[2], "status": p[3], "assigned_at": str(p[4])} for p in policies],
            "compliance_state": {"overall_status": cs[0], "last_checked_at": str(cs[1]), "updated_at": str(cs[2])} if cs else None,
            "compliance_reports": [{"report_id": str(r[0]), "overall_status": r[1], "reported_at": str(r[2]), "policy_name": r[3]} for r in reports],
        }
    except HTTPException:
        raise
    except Exception as e:
        raise HTTPException(status_code=500, detail=str(e))


@router.post("/devices/enroll")
def enroll_device_ui(request: Request, device_name: Optional[str] = None,
                     device_ip: Optional[str] = None, group_id: Optional[str] = None,
                     db: Session = Depends(get_db)):
    scope = _get_scope(request)
    try:
        from datetime import datetime, timedelta

        key_id         = str(uuid.uuid4())
        enrollment_key = "enk_" + uuid.uuid4().hex
        expires_at     = (datetime.utcnow() + timedelta(hours=24)).isoformat()

        # ── Determine which group this device will be enrolled into ───────────
        if scope.is_network_admin():
            # Network Admin: always their own group, no choice
            assigned_group = scope.group_id

        elif scope.is_super_admin() and scope.group_id:
            # Org-bound Super Admin: can assign to their root org or a sub-group.
            # Devices must always land inside their org — never unassigned,
            # and never in a group that belongs to a different organisation.
            if group_id and group_id != scope.group_id:
                # A specific sub-group was chosen — validate it belongs to this org
                valid = db.execute(
                    text("""SELECT group_id FROM device_groups
                            WHERE group_id = :gid AND parent_group_id = :pid"""),
                    {"gid": group_id, "pid": scope.group_id},
                ).fetchone()
                if not valid:
                    raise HTTPException(
                        status_code=403,
                        detail="Selected group is outside your organisation"
                    )
                assigned_group = group_id
            else:
                # No sub-group selected → default to root org group
                assigned_group = scope.group_id

        else:
            # Platform-level admin (no group_id): can assign to any group or leave unassigned
            assigned_group = group_id or None

        # Resolve tenant name for the provisioning code display
        tenant_name = "Default"
        if assigned_group:
            grp = db.execute(
                text("SELECT name FROM device_groups WHERE group_id = :gid"),
                {"gid": assigned_group},
            ).mappings().first()
            if grp:
                tenant_name = grp["name"]

        # Audit log
        _audit_log(db, scope, "ENROLL_KEY_GENERATED",
                   target_type="enrollment_key", target_id=key_id,
                   detail=f"Key for device '{device_name}' ({device_ip}), group={assigned_group}")

        db.execute(text("""
            INSERT INTO enrollment_keys (key_id, enrollment_key, status, group_id, created_at, expires_at)
            VALUES (:key_id, :enrollment_key, 'UNUSED', :group_id, CURRENT_TIMESTAMP, :expires_at)
        """), {"key_id": key_id, "enrollment_key": enrollment_key,
               "group_id": assigned_group, "expires_at": expires_at})
        db.commit()

        # Build the self-contained provisioning code. This embeds the server URL so
        # the agent never accepts a free-form URL from the operator at runtime.
        provisioning_code = generate_provisioning_code(
            enrollment_key=enrollment_key,
            tenant_id=assigned_group or "",
            tenant_name=tenant_name,
        )

        return {
            "enrollment_key":    enrollment_key,       # kept for display / backwards compat
            "provisioning_code": provisioning_code,    # what the agent actually uses
            "tenant_id":         assigned_group,
            "tenant_name":       tenant_name,
            "expires_at":        expires_at,
            "message":           "Provisioning code expires in 24 hours.",
        }
    except Exception as e:
        db.rollback()
        raise HTTPException(status_code=500, detail=str(e))


@router.get("/policies")
def get_policies(request: Request, db: Session = Depends(get_db)):
    scope = _get_scope(request)
    try:
        if scope.is_super_admin():
            rows = db.execute(text("SELECT p.policy_id, p.name, p.description, p.status, p.created_at, p.policy_scope, p.group_id, g.name as group_name, COUNT(pa.device_id) as device_count FROM policies p LEFT JOIN policy_assignments pa ON p.policy_id = pa.policy_id LEFT JOIN device_groups g ON p.group_id = g.group_id GROUP BY p.policy_id ORDER BY p.created_at DESC")).fetchall()
        else:
            rows = db.execute(text(f"SELECT p.policy_id, p.name, p.description, p.status, p.created_at, p.policy_scope, p.group_id, NULL as group_name, COUNT(pa.device_id) as device_count FROM policies p LEFT JOIN policy_assignments pa ON p.policy_id = pa.policy_id WHERE p.policy_scope = 'global' OR p.group_id = '{scope.group_id}' GROUP BY p.policy_id ORDER BY p.created_at DESC")).fetchall()
        result = []
        for p in rows:
            rules = db.execute(text("SELECT rule_id, check_type, mode, action, parameters FROM policy_rules WHERE policy_id = :pid"), {"pid": str(p[0])}).fetchall()
            compliant = db.execute(text("SELECT COUNT(*) FROM device_compliance_state WHERE policy_id = :pid AND overall_status = 'COMPLIANT'"), {"pid": str(p[0])}).scalar() or 0
            result.append({"id": str(p[0]), "name": p[1], "description": p[2] or "", "status": p[3], "created_at": str(p[4]), "policy_scope": p[5] or "group", "group_id": p[6], "group_name": p[7] or "Global", "device_count": p[8], "compliant_count": compliant, "rules": [{"rule_id": str(r[0]), "check_type": r[1], "mode": r[2], "action": r[3], "parameters": r[4]} for r in rules], "is_global": p[5] == "global", "can_edit": scope.is_super_admin() or p[6] == scope.group_id})
        return {"policies": result}
    except Exception as e:
        import traceback; traceback.print_exc()
        return {"policies": [], "error": str(e)}


@router.get("/policies/{policy_id}/devices")
def get_policy_devices(policy_id: str, request: Request, db: Session = Depends(get_db)):
    scope = _get_scope(request)
    try:
        if scope.is_network_admin():
            rows = db.execute(text(f"SELECT d.device_id, d.hostname, d.status, d.last_seen, dcs.overall_status, pa.assigned_at FROM policy_assignments pa JOIN devices d ON pa.device_id = d.device_id LEFT JOIN device_compliance_state dcs ON d.device_id = dcs.device_id AND dcs.policy_id = pa.policy_id WHERE pa.policy_id = :pid AND d.group_id = '{scope.group_id}'"), {"pid": policy_id}).fetchall()
        else:
            rows = db.execute(text("SELECT d.device_id, d.hostname, d.status, d.last_seen, dcs.overall_status, pa.assigned_at FROM policy_assignments pa JOIN devices d ON pa.device_id = d.device_id LEFT JOIN device_compliance_state dcs ON d.device_id = dcs.device_id AND dcs.policy_id = pa.policy_id WHERE pa.policy_id = :pid"), {"pid": policy_id}).fetchall()
        return {"devices": [{"id": r[0], "name": r[1], "status": r[2], "last_seen": str(r[3]), "compliance_status": r[4] or "UNKNOWN", "assigned_at": str(r[5])} for r in rows]}
    except Exception as e:
        return {"devices": []}


# Maps policy display name keywords to their compliance check_type and default mode
POLICY_TYPE_MAP = {
    "disk_encryption":       "disk_encryption_enabled",
    "bitlocker":             "disk_encryption_enabled",
    "encryption":            "disk_encryption_enabled",
    "device encryption":     "disk_encryption_enabled",
    "rdp":                   "rdp_disabled",
    "rdp_disabled":          "rdp_disabled",
    "remote desktop":        "rdp_disabled",
    "remote access":         "rdp_disabled",
    "remote":                "rdp_disabled",
    "firewall":              "firewall_enabled",
    "firewall_enabled":      "firewall_enabled",
    "auto_update":           "auto_updates_enabled",
    "auto_updates":          "auto_updates_enabled",
    "windows update":        "auto_updates_enabled",
    "update":                "auto_updates_enabled",
    "windows updates":       "auto_updates_enabled",
    "patch":                 "patch_management",
    "patch_management":      "patch_management",
    "patches":               "patch_management",
    "security update":       "patch_management",
    "software update":       "patch_management",
    "screen_lock":           "screen_lock",
    "screen lock":           "screen_lock",
    "screensaver":           "screen_lock",
    "password":              "password_policy",
    "password_policy":       "password_policy",
    "password rules":        "password_policy",
    "antivirus":             "antivirus_running",
    "antivirus_running":     "antivirus_running",
    "antimalware":           "antivirus_running",
    "malware":               "antivirus_running",
    "defender":              "antivirus_running",
    "blacklist":             "blacklisted_software",
    "blocklist":             "blacklisted_software",
    "blacklisted_software":  "blacklisted_software",
}

def _infer_check_type(name: str) -> str | None:
    """Infer check_type from policy name."""
    name_lower = name.lower()
    for keyword, check_type in POLICY_TYPE_MAP.items():
        if keyword in name_lower:
            return check_type
    return None


def _get_check_type(policy_type: str | None) -> str | None:
    """Map an explicit policy_type value to a compliance check_type."""
    if not policy_type:
        return None
    return POLICY_TYPE_MAP.get(policy_type.lower())

@router.post("/policies/create")
def create_policy_ui(request: Request, name: str, description: str = "", policy_type: Optional[str] = None, type: Optional[str] = None, policy_scope: str = "group", db: Session = Depends(get_db)):
    scope = _get_scope(request)
    try:
        policy_id = str(uuid.uuid4())
        if scope.is_network_admin():
            actual_scope = "group"
            group_id = scope.group_id
        else:
            actual_scope = policy_scope
            group_id = None
        db.execute(text("INSERT INTO policies (policy_id, name, description, policy_scope, group_id, created_at, updated_at, status) VALUES (:pid, :name, :desc, :scope, :gid, CURRENT_TIMESTAMP, CURRENT_TIMESTAMP, 'ACTIVE')"), {"pid": policy_id, "name": name, "desc": description, "scope": actual_scope, "gid": group_id})

        # Auto-insert the matching compliance rule based on explicit type or policy name
        selected_type = policy_type or type
        check_type = _get_check_type(selected_type) or _infer_check_type(name)
        if check_type:
            rule_id = str(uuid.uuid4())
            db.execute(text("""
                INSERT INTO policy_rules (rule_id, policy_id, check_type, mode, action, parameters)
                VALUES (:rid, :pid, :check_type, 'assess', 'alert', '{}')
            """), {"rid": rule_id, "pid": policy_id, "check_type": check_type})
            print(f"[policy] Auto-inserted rule: {check_type} for policy {name}")
        else:
            print(f"[policy] No auto-rule for policy name or type: {name} / {selected_type} — add rules manually via API")

        db.commit()
        return {"policy_id": policy_id, "name": name, "policy_scope": actual_scope, "check_type": check_type, "message": "Policy created" + (f" with rule: {check_type}" if check_type else " (no matching rule — assign rules via API)")}
    except Exception as e:
        db.rollback()
        raise HTTPException(status_code=500, detail=str(e))


@router.post("/policies/{policy_id}/assign-multiple")
def assign_policy_multiple(policy_id: str, request: Request, db: Session = Depends(get_db), device_ids: str = ""):
    scope = _get_scope(request)
    try:
        ids = [d.strip() for d in device_ids.split(",") if d.strip()]
        assigned, skipped = [], []
        for device_id in ids:
            if scope.is_network_admin():
                dev = db.execute(text("SELECT 1 FROM devices WHERE device_id = :did AND group_id = :gid"), {"did": device_id, "gid": scope.group_id}).fetchone()
                if not dev:
                    skipped.append(device_id); continue
            existing = db.execute(text("SELECT 1 FROM policy_assignments WHERE policy_id=:pid AND device_id=:did"), {"pid": policy_id, "did": device_id}).fetchone()
            if existing:
                skipped.append(device_id); continue
            db.execute(text("INSERT INTO policy_assignments (assignment_id, policy_id, device_id, assigned_at) VALUES (:aid, :pid, :did, CURRENT_TIMESTAMP)"), {"aid": str(uuid.uuid4()), "pid": policy_id, "did": device_id})
            assigned.append(device_id)
        db.commit()
        return {"assigned": assigned, "skipped": skipped}
    except Exception as e:
        db.rollback()
        raise HTTPException(status_code=500, detail=str(e))


@router.get("/findings")
def get_findings(request: Request, db: Session = Depends(get_db), state: Optional[str] = None,
                 severity: Optional[str] = None, device_id: Optional[str] = None,
                 limit: int = 100, scope_group_id: Optional[str] = None):
    scope = _get_scope(request)
    if scope.is_super_admin() and scope_group_id:
        from src.services.auth_service import UserScope
        scope = UserScope(user_id=scope.user_id, role="NETWORK_ADMIN", group_id=scope_group_id)
    try:
        conditions = []
        params: Dict[str, Any] = {"limit": limit}
        if scope.is_network_admin():
            conditions.append(f"d.group_id = '{scope.group_id}'")
        if state and state.upper() in ("OPEN", "RESOLVED", "IGNORED"):
            conditions.append("f.state = :state"); params["state"] = state.upper()
        if severity and severity.upper() in ("CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"):
            conditions.append("f.severity = :severity"); params["severity"] = severity.upper()
        if device_id:
            conditions.append("f.device_id = :device_id"); params["device_id"] = device_id
        where = ("WHERE " + " AND ".join(conditions)) if conditions else ""
        rows = db.execute(text(f"SELECT f.finding_id, f.device_id, d.hostname, f.cve, f.severity, f.cvss, f.title, f.affected_component, f.evidence, f.fix_available, f.recommended_fix, f.state, f.created_at, d.group_id FROM findings f JOIN devices d ON f.device_id = d.device_id {where} ORDER BY f.created_at DESC LIMIT :limit"), params).fetchall()
        return {"findings": [{"id": str(r[0]), "device_id": r[1], "hostname": r[2] or r[1], "cve": r[3] or "N/A", "severity": r[4] or "UNKNOWN", "cvss": r[5], "title": r[6] or r[3] or "Unknown", "affected_component": r[7], "evidence": r[8], "fix_available": bool(r[9]), "recommended_fix": r[10], "state": r[11], "created_at": str(r[12]), "group_id": r[13]} for r in rows]}
    except Exception as e:
        import traceback; traceback.print_exc()
        return {"findings": [], "error": str(e)}


@router.get("/findings/sla")
def get_sla_status(request: Request, db: Session = Depends(get_db)):
    scope = _get_scope(request)
    gf = _gf(scope)
    try:
        rows = db.execute(text(f"SELECT f.finding_id, f.device_id, d.hostname, f.cve, f.severity, f.title, f.state, f.created_at, CAST(EXTRACT(EPOCH FROM (NOW() - f.created_at)) / 86400 AS INTEGER) as age_days FROM findings f JOIN devices d ON f.device_id = d.device_id WHERE f.state = 'OPEN' {gf} ORDER BY f.severity, age_days DESC")).fetchall()
        SLA_DAYS = {"CRITICAL": 3, "HIGH": 7, "MEDIUM": 30, "LOW": 90}
        breached, at_risk, on_track = [], [], []
        for r in rows:
            sev = r[4] or "LOW"; age_days = r[8] or 0; sla_days = SLA_DAYS.get(sev, 90); pct = round((age_days / sla_days) * 100)
            item = {"finding_id": str(r[0]), "device_id": str(r[1]), "hostname": r[2], "cve": r[3] or "N/A", "severity": sev, "title": r[5] or "Unknown", "age_days": age_days, "sla_days": sla_days, "sla_pct": pct, "sla_status": "BREACHED" if pct >= 100 else ("AT_RISK" if pct >= 75 else "ON_TRACK")}
            if pct >= 100: breached.append(item)
            elif pct >= 75: at_risk.append(item)
            else: on_track.append(item)
        return {"breached": breached, "at_risk": at_risk, "on_track": on_track, "summary": {"total_open": len(rows), "breached": len(breached), "at_risk": len(at_risk), "on_track": len(on_track)}}
    except Exception as e:
        import traceback; traceback.print_exc()
        return {"breached": [], "at_risk": [], "on_track": [], "summary": {}, "error": str(e)}


@router.post("/findings/{finding_id}/resolve")
def resolve_finding(finding_id: str, request: Request, db: Session = Depends(get_db)):
    scope = _get_scope(request)
    try:
        if scope.is_network_admin():
            check = db.execute(text("SELECT 1 FROM findings f JOIN devices d ON f.device_id = d.device_id WHERE f.finding_id = :fid AND d.group_id = :gid"), {"fid": finding_id, "gid": scope.group_id}).fetchone()
            if not check:
                raise HTTPException(status_code=403, detail="Access denied")
        db.execute(text("UPDATE findings SET state='RESOLVED' WHERE finding_id=:id"), {"id": finding_id})
        db.commit()
        return {"message": "Finding resolved"}
    except HTTPException:
        raise
    except Exception as e:
        db.rollback(); raise HTTPException(status_code=500, detail=str(e))


@router.post("/findings/{finding_id}/ignore")
def ignore_finding(finding_id: str, request: Request, db: Session = Depends(get_db)):
    scope = _get_scope(request)
    try:
        if scope.is_network_admin():
            check = db.execute(text("SELECT 1 FROM findings f JOIN devices d ON f.device_id = d.device_id WHERE f.finding_id = :fid AND d.group_id = :gid"), {"fid": finding_id, "gid": scope.group_id}).fetchone()
            if not check:
                raise HTTPException(status_code=403, detail="Access denied")
        db.execute(text("UPDATE findings SET state='IGNORED' WHERE finding_id=:id"), {"id": finding_id})
        db.commit()
        return {"message": "Finding ignored"}
    except HTTPException:
        raise
    except Exception as e:
        db.rollback(); raise HTTPException(status_code=500, detail=str(e))


@router.get("/jobs")
def get_jobs(request: Request, db: Session = Depends(get_db), status: Optional[str] = None,
             job_type: Optional[str] = None, device_id: Optional[str] = None,
             limit: int = 100, scope_group_id: Optional[str] = None):
    scope = _get_scope(request)
    if scope.is_super_admin() and scope_group_id:
        from src.services.auth_service import UserScope
        scope = UserScope(user_id=scope.user_id, role="NETWORK_ADMIN", group_id=scope_group_id)
    try:
        conditions = []
        params: Dict[str, Any] = {"limit": limit}
        if scope.is_network_admin():
            conditions.append(f"d.group_id = '{scope.group_id}'")
        if status:
            conditions.append("j.status = :status"); params["status"] = status.upper()
        if job_type:
            conditions.append("j.type = :type"); params["type"] = job_type.upper()
        if device_id:
            conditions.append("j.device_id = :device_id"); params["device_id"] = device_id
        where = ("WHERE " + " AND ".join(conditions)) if conditions else ""
        rows = db.execute(text(f"SELECT j.job_id, j.device_id, d.hostname, j.type, j.status, j.payload, j.created_at, j.claimed_at, j.completed_at, j.last_message, d.group_id, g.name FROM jobs j JOIN devices d ON j.device_id = d.device_id LEFT JOIN device_groups g ON d.group_id = g.group_id {where} ORDER BY j.created_at DESC LIMIT :limit"), params).fetchall()
        return {"jobs": [{"job_id": str(r[0]), "device_id": r[1], "hostname": r[2] or r[1], "type": r[3], "status": r[4], "payload": r[5], "created_at": str(r[6]), "claimed_at": str(r[7]) if r[7] else None, "completed_at": str(r[8]) if r[8] else None, "last_message": r[9], "group_id": r[10], "group_name": r[11] or "Unassigned"} for r in rows]}
    except Exception as e:
        return {"jobs": []}


@router.get("/compliance/reports")
def get_compliance_reports(request: Request, db: Session = Depends(get_db), limit: int = 50):
    scope = _get_scope(request)
    gf = _gf(scope)
    try:
        rows = db.execute(text(f"SELECT cr.report_id, cr.device_id, d.hostname, cr.policy_id, p.name, cr.overall_status, cr.reported_at FROM compliance_reports cr LEFT JOIN devices d ON cr.device_id = d.device_id LEFT JOIN policies p ON cr.policy_id = p.policy_id WHERE 1=1 {gf} ORDER BY cr.reported_at DESC LIMIT :limit"), {"limit": limit}).fetchall()
        return {"reports": [{"report_id": str(r[0]), "device_id": r[1], "hostname": r[2] or r[1], "policy_id": str(r[3]), "policy_name": r[4] or "Unknown", "overall_status": r[5], "reported_at": str(r[6])} for r in rows]}
    except Exception as e:
        return {"reports": []}





@router.get("/reports/ndpa")
def get_ndpa_report(request: Request, device_id: Optional[str] = None, db: Session = Depends(get_db)):
    scope = _get_scope(request)
    from src.services.ndpa_report_service import generate_ndpa_report
    from fastapi.responses import HTMLResponse
    group_id = scope.group_id if scope.is_network_admin() else None
    html = generate_ndpa_report(db, device_id=device_id, group_id=group_id)
    return HTMLResponse(content=html)


@router.post("/admin/nvd-sync")
def trigger_nvd_sync(request: Request, days_back: int = 30, dry_run: bool = False):
    scope = _get_scope(request)
    if scope.is_network_admin():
        raise HTTPException(status_code=403, detail="Super Admin only")
    try:
        from src.services.nvd_sync_service import sync_nvd
        result = sync_nvd(days_back=days_back, dry_run=dry_run)
        return {"ok": True, **result}
    except Exception as e:
        raise HTTPException(status_code=500, detail=str(e))