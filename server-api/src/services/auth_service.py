"""
src/services/auth_service.py

Token-based authentication with role + group_id scope embedded in sessions.
Roles: SUPER_ADMIN | NETWORK_ADMIN

SECURITY IMPROVEMENTS (Phase 1):
- Argon2id password hashing (replacing SHA-256)
- JWT tokens with access/refresh token pattern
- Token revocation support
- Session tracking with device info
- Enhanced audit logging
"""

import os
import uuid
import json
from datetime import datetime, timedelta
from sqlalchemy import text
from typing import Optional

# Import new security services
from src.services.password_service import (
    hash_password, verify_password, enforce_password_policy,
    PasswordValidationError, PasswordHashingError
)
from src.services.token_service import (
    create_access_token, create_refresh_token, verify_token,
    revoke_refresh_token, is_token_revoked,
    TokenVerificationError, TokenGenerationError
)
from src.services.tenant_service import (
    create_default_tenant, set_tenant_context,
    TenantError, TenantNotFoundError
)

DEFAULT_ADMIN_USERNAME = os.getenv("ADMIN_USERNAME", "admin")
DEFAULT_ADMIN_PASSWORD = os.getenv("ADMIN_PASSWORD", "Admin@1234!")


# ── User Scope ────────────────────────────────────────────────────────────────

class UserScope:
    """Injected into every authenticated request."""

    def __init__(self, user_id: str, role: str, group_id: str | None, tenant_id: str = None):
        self.user_id  = user_id
        self.role     = role
        self.group_id = group_id
        self.tenant_id = tenant_id or "default"  # Default tenant for backwards compatibility

    def is_super_admin(self) -> bool:
        return self.role == "SUPER_ADMIN"

    def is_network_admin(self) -> bool:
        return self.role == "NETWORK_ADMIN"

    def device_filter(self, alias: str = "devices") -> str:
        """
        Return a SQL WHERE fragment to scope devices by role:
          - Platform admin (Super Admin, no group_id): sees all devices
          - Org Super Admin (Super Admin with group_id): sees devices in their
            root org group AND all direct sub-groups of that org
          - Network Admin: sees only devices in their exact group
        """
        if self.is_super_admin() and not self.group_id:
            return ""  # platform-level admin — unrestricted
        if self.is_super_admin() and self.group_id:
            return (
                f"AND ({alias}.group_id = '{self.group_id}' OR "
                f"{alias}.group_id IN "
                f"(SELECT group_id FROM device_groups "
                f"WHERE parent_group_id = '{self.group_id}'))"
            )
        return f"AND {alias}.group_id = '{self.group_id}'"

    def group_filter(self) -> str:
        """
        Return a SQL WHERE fragment to scope policies/findings via device join.
        Mirrors device_filter() but references the devices table alias.
        """
        if self.is_super_admin() and not self.group_id:
            return ""
        if self.is_super_admin() and self.group_id:
            return (
                f"AND (devices.group_id = '{self.group_id}' OR "
                f"devices.group_id IN "
                f"(SELECT group_id FROM device_groups "
                f"WHERE parent_group_id = '{self.group_id}'))"
            )
        return f"AND devices.group_id = '{self.group_id}'"


# ── Public API ────────────────────────────────────────────────────────────────

def ensure_default_admin(db) -> None:
    """Seed default SUPER_ADMIN on first boot with default tenant."""
    row = db.execute(text("SELECT COUNT(*) FROM users")).scalar()
    if row and row > 0:
        return

    user_id = str(uuid.uuid4())
    now      = datetime.utcnow().isoformat()

    try:
        # Create default tenant first
        tenant_id = create_default_tenant(db)
        
        # Hash password
        password_hash = hash_password(DEFAULT_ADMIN_PASSWORD)
    except (PasswordHashingError, TenantError) as e:
        print(f"[auth] CRITICAL: Failed to initialize: {str(e)}")
        return

    db.execute(text("""
        INSERT INTO users (user_id, username, password_hash, status, role, tenant_id, created_at)
        VALUES (:uid, :uname, :phash, 'ACTIVE', 'SUPER_ADMIN', :tid, :now)
    """), {"uid": user_id, "uname": DEFAULT_ADMIN_USERNAME,
           "phash": password_hash, "tid": tenant_id, "now": now})

    db.commit()
    print(f"[auth] Default SUPER_ADMIN created — username: '{DEFAULT_ADMIN_USERNAME}', tenant: '{tenant_id}'")
    print(f"[auth] SECURITY: Using Argon2id for password hashing")


def login_admin(db, username: str, password: str, ip_address: str = None, user_agent: str = None) -> dict:
    """
    Validate credentials and issue access + refresh tokens.
    
    Args:
        db: Database session
        username: User's username
        password: User's password
        ip_address: Requesting IP address (for audit)
        user_agent: User agent string (for session tracking)
        
    Returns:
        Dict with tokens and user info, or error
    """
    row = db.execute(
        text("""SELECT user_id, password_hash, status, role, group_id, tenant_id
                FROM users WHERE username = :u"""),
        {"u": username},
    ).fetchone()

    if not row:
        _audit_failed_login(db, username, "Invalid username", ip_address)
        return {"ok": False, "error": "Invalid username or password"}

    user_id, stored_hash, status, role, group_id, tenant_id = row

    if status != "ACTIVE":
        _audit_failed_login(db, username, "Account disabled", ip_address)
        return {"ok": False, "error": "Account is disabled"}

    # Verify password using Argon2id
    if not verify_password(password, stored_hash):
        _audit_failed_login(db, username, "Invalid password", ip_address)
        return {"ok": False, "error": "Invalid username or password"}

    # Generate tokens with tenant context
    try:
        access_token = create_access_token(user_id, username, role, group_id, tenant_id)
        refresh_token = create_refresh_token(user_id)
    except TokenGenerationError as e:
        print(f"[auth] Failed to generate tokens: {str(e)}")
        return {"ok": False, "error": "Token generation failed"}

    # Store session with tokens
    session_id = str(uuid.uuid4())
    now = datetime.utcnow()
    
    # Session expires when access token expires (15 minutes)
    expires_at = now + timedelta(minutes=15)

    meta = json.dumps({
        "role": role,
        "group_id": group_id,
        "user_id": user_id,
        "username": username,
    })

    db.execute(text("""
        INSERT INTO admin_sessions
            (session_id, user_id, token, access_token, refresh_token, created_at, expires_at,
             last_activity, ip_address, user_agent, meta)
        VALUES (:sid, :uid, :tok, :atoken, :rtoken, :now, :exp, :now, :ip, :ua, :meta)
    """), {
        "sid": session_id,
        "uid": user_id,
        "tok": access_token,  # Backwards compat with existing SQLite schema
        "atoken": access_token,
        "rtoken": refresh_token,
        "now": now.isoformat(),
        "exp": expires_at.isoformat(),
        "ip": ip_address,
        "ua": user_agent,
        "meta": meta,
    })

    db.execute(
        text("UPDATE users SET last_login = :now WHERE user_id = :uid"),
        {"now": now.isoformat(), "uid": user_id},
    )

    # Audit log successful login
    _audit_log(db, user_id, username, "LOGIN_SUCCESS", ip_address)

    db.commit()
    return {
        "ok": True,
        "access_token": access_token,
        "refresh_token": refresh_token,
        "token_type": "Bearer",
        "role": role,
        "group_id": group_id,
        "user_id": user_id,        "tenant_id": tenant_id,    }


def refresh_access_token(db, refresh_token: str) -> dict:
    """
    Validate refresh token and issue new access token.
    
    Args:
        db: Database session
        refresh_token: Refresh token from login
        
    Returns:
        Dict with new access token, or error
    """
    try:
        payload = verify_token(refresh_token, token_type="refresh")
    except TokenVerificationError as e:
        return {"ok": False, "error": f"Invalid refresh token: {str(e)}"}

    # Check if refresh token has been revoked
    jti = payload.get("jti")
    if jti and is_token_revoked(db, jti):
        return {"ok": False, "error": "Refresh token has been revoked"}

    # Fetch user info
    user_id = payload.get("user_id")
    row = db.execute(
        text("SELECT username, role, group_id FROM users WHERE user_id = :uid"),
        {"uid": user_id}
    ).fetchone()

    if not row:
        return {"ok": False, "error": "User not found"}

    username, role, group_id = row

    # Generate new access token
    try:
        new_access_token = create_access_token(user_id, username, role, group_id)
    except TokenGenerationError as e:
        return {"ok": False, "error": f"Token generation failed: {str(e)}"}

    return {
        "ok": True,
        "access_token": new_access_token,
        "token_type": "Bearer",
    }


def verify_admin_token(token: str) -> bool:
    """Return True if token is valid and non-expired."""
    from src.db.database import SessionLocal
    db = SessionLocal()
    try:
        return bool(get_scope_from_token(token, db))
    finally:
        db.close()


def get_scope_from_token(token: str, db) -> UserScope | None:
    """
    Validate JWT token and return a UserScope object, or None if invalid/expired.
    Also lazily cleans expired sessions and sets tenant context for RLS.
    """
    try:
        payload = verify_token(token, token_type="access")
    except TokenVerificationError:
        return None

    # Lazy cleanup of expired sessions
    now = datetime.utcnow().isoformat()
    db.execute(text("DELETE FROM admin_sessions WHERE expires_at <= :now"), {"now": now})
    db.commit()

    # Update last activity
    user_id = payload.get("user_id")
    try:
        db.execute(
            text("UPDATE admin_sessions SET last_activity = :now WHERE user_id = :uid LIMIT 1"),
            {"now": datetime.utcnow().isoformat(), "uid": user_id}
        )
        db.commit()
    except Exception:
        pass

    # Extract tenant context from token and set database session
    tenant_id = payload.get("tenant_id", "default")
    set_tenant_context(db, tenant_id)

    return UserScope(
        user_id=payload.get("user_id"),
        role=payload.get("role", "SUPER_ADMIN"),
        group_id=payload.get("group_id"),
        tenant_id=tenant_id,
    )


def logout_user(db, user_id: str, refresh_token: str = None) -> bool:
    """
    Logout a user by revoking their refresh token and invalidating sessions.
    
    Args:
        db: Database session
        user_id: User ID to logout
        refresh_token: Optional refresh token to revoke
        
    Returns:
        True if successful
    """
    try:
        # Revoke refresh token if provided
        if refresh_token:
            try:
                payload = verify_token(refresh_token, token_type="refresh")
                jti = payload.get("jti")
                if jti:
                    revoke_refresh_token(db, jti, user_id)
            except TokenVerificationError:
                pass

        # Invalidate all sessions for this user
        db.execute(
            text("DELETE FROM admin_sessions WHERE user_id = :uid"),
            {"uid": user_id}
        )
        db.commit()

        _audit_log(db, user_id, None, "LOGOUT", None)
        return True
    except Exception as e:
        print(f"[auth] Failed to logout user: {str(e)}")
        return False


def register_organisation(db, org_name: str, username: str, password: str) -> dict:
    """
    Public registration flow — creates an organisation and its Super Admin in one transaction.

    Steps:
      1. Validate inputs and password policy
      2. Check uniqueness of org and username
      3. Create the root device_group for the organisation
      4. Create a SUPER_ADMIN user bound to that group
      5. Roll back everything on any failure (atomic)

    The resulting Super Admin can log in immediately and will see only their org's data.
    """
    import re

    # ── Input validation ──────────────────────────────────────────────────────
    org_name = org_name.strip()
    username = username.strip()

    if not org_name or len(org_name) < 2:
        return {"ok": False, "error": "Organisation name must be at least 2 characters"}
    if not username or len(username) < 3:
        return {"ok": False, "error": "Username must be at least 3 characters"}
    if not re.match(r'^[a-zA-Z0-9_\-\.]+$', username):
        return {"ok": False, "error": "Username may only contain letters, numbers, underscores, hyphens, and dots"}

    # Enforce password policy (Phase 1 requirement)
    try:
        enforce_password_policy(password)
    except PasswordValidationError as e:
        return {"ok": False, "error": str(e)}

    # ── Check uniqueness ──────────────────────────────────────────────────────
    existing_org = db.execute(
        text("SELECT group_id FROM device_groups WHERE LOWER(name) = LOWER(:name)"),
        {"name": org_name}
    ).fetchone()
    if existing_org:
        return {"ok": False, "error": "An organisation with that name already exists"}

    existing_user = db.execute(
        text("SELECT user_id FROM users WHERE LOWER(username) = LOWER(:u)"),
        {"u": username}
    ).fetchone()
    if existing_user:
        return {"ok": False, "error": "Username is already taken"}

    # ── Create org + Super Admin atomically ───────────────────────────────────
    try:
        password_hash = hash_password(password)
    except PasswordHashingError as e:
        return {"ok": False, "error": f"Password hashing failed: {str(e)}"}

    try:
        group_id = "grp_" + uuid.uuid4().hex[:12]
        user_id  = str(uuid.uuid4())
        now      = datetime.utcnow().isoformat()

        # 1. Root group = the organisation
        db.execute(text("""
            INSERT INTO device_groups (group_id, name, description, created_by, created_at)
            VALUES (:gid, :name, :desc, :created_by, :now)
        """), {
            "gid":        group_id,
            "name":       org_name,
            "desc":       f"Root organisation group for {org_name}",
            "created_by": user_id,
            "now":        now,
        })

        # 2. Super Admin user scoped to this org (with Argon2id password)
        db.execute(text("""
            INSERT INTO users (user_id, username, password_hash, status, role, group_id, created_at)
            VALUES (:uid, :uname, :phash, 'ACTIVE', 'SUPER_ADMIN', :gid, :now)
        """), {
            "uid":   user_id,
            "uname": username,
            "phash": password_hash,
            "gid":   group_id,
            "now":   now,
        })

        db.commit()
        print(f"[auth] Organisation '{org_name}' registered — Super Admin: '{username}' gid={group_id}")
        print(f"[auth] SECURITY: Password stored with Argon2id")
        return {
            "ok":         True,
            "group_id":   group_id,
            "user_id":    user_id,
            "org_name":   org_name,
            "username":   username,
        }

    except Exception as e:
        db.rollback()
        return {"ok": False, "error": f"Registration failed: {str(e)}"}


def create_network_admin(db, username: str, password: str, group_id: str, created_by: str) -> dict:
    """
    Super Admin only — create a Network Admin scoped to a group.
    
    Args:
        db: Database session
        username: Admin username
        password: Admin password
        group_id: Group to scope to
        created_by: User ID of creator (for audit)
        
    Returns:
        Dict with user info or error
    """
    existing = db.execute(
        text("SELECT user_id FROM users WHERE username = :u"), {"u": username}
    ).fetchone()
    if existing:
        return {"ok": False, "error": "Username already exists"}

    # Enforce password policy
    try:
        enforce_password_policy(password)
    except PasswordValidationError as e:
        return {"ok": False, "error": str(e)}

    try:
        password_hash = hash_password(password)
    except PasswordHashingError as e:
        return {"ok": False, "error": f"Password hashing failed: {str(e)}"}

    user_id = str(uuid.uuid4())
    now     = datetime.utcnow().isoformat()

    db.execute(text("""
        INSERT INTO users (user_id, username, password_hash, status, role, group_id, created_at)
        VALUES (:uid, :uname, :phash, 'ACTIVE', 'NETWORK_ADMIN', :gid, :now)
    """), {"uid": user_id, "uname": username,
           "phash": password_hash, "gid": group_id, "now": now})

    # Audit log
    _audit_log(db, created_by, None, "CREATE_NETWORK_ADMIN", None, target_id=user_id, target_name=username)

    db.commit()
    return {"ok": True, "user_id": user_id}


# ── Audit Logging ─────────────────────────────────────────────────────────────

def _audit_log(db, user_id: str, username: str = None, action: str = None,
               ip_address: str = None, target_type: str = None, target_id: str = None,
               target_name: str = None, detail: str = None) -> None:
    """Log an authentication-related action."""
    try:
        db.execute(text("""
            INSERT INTO audit_logs (log_id, user_id, username, action, target_type,
                                    target_id, target_name, detail, ip_address)
            VALUES (:lid, :uid, :uname, :action, :ttype, :tid, :tname, :detail, :ip)
        """), {
            "lid": str(uuid.uuid4()),
            "uid": user_id,
            "uname": username,
            "action": action,
            "ttype": target_type,
            "tid": target_id,
            "tname": target_name,
            "detail": detail,
            "ip": ip_address,
        })
        db.commit()
    except Exception as e:
        print(f"[audit] Failed to log action: {str(e)}")


def _audit_failed_login(db, username: str, reason: str, ip_address: str = None) -> None:
    """Log a failed login attempt."""
    _audit_log(db, None, username, "LOGIN_FAILED", ip_address, detail=reason)


# ---------------------- FastAPI dependency helpers -------------------------
from fastapi import Header, HTTPException


def _extract_bearer_token(authorization: Optional[str]) -> str:
    if not authorization:
        raise HTTPException(status_code=401, detail="Missing Authorization header")
    if not authorization.startswith("Bearer "):
        raise HTTPException(status_code=401, detail="Invalid Authorization header")
    return authorization.split(" ", 1)[1]


def require_auth(authorization: Optional[str] = Header(None)) -> dict:
    """FastAPI dependency: validate access token and return user info dict."""
    token = _extract_bearer_token(authorization)
    from src.db.database import SessionLocal
    db = SessionLocal()
    try:
        scope = get_scope_from_token(token, db)
        if not scope:
            raise HTTPException(status_code=401, detail="Invalid or expired token")
        return {"user_id": scope.user_id, "role": scope.role, "group_id": scope.group_id, "tenant_id": scope.tenant_id}
    finally:
        db.close()


def require_admin(authorization: Optional[str] = Header(None)) -> dict:
    """FastAPI dependency: require admin-level access (SUPER_ADMIN or NETWORK_ADMIN)."""
    user = require_auth(authorization)
    role = user.get("role")
    if role not in ("SUPER_ADMIN", "NETWORK_ADMIN"):
        raise HTTPException(status_code=403, detail="Admin privileges required")
    return user