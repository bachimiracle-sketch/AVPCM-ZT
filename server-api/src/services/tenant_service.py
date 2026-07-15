"""
Tenant management service for multi-tenancy support.

Handles:
- Tenant CRUD operations
- Tenant context propagation
- Tenant quota enforcement
- Subscription tier management
"""

import uuid
from datetime import datetime
from typing import Optional, Dict, Tuple
from sqlalchemy import text
from sqlalchemy.orm import Session


class TenantError(Exception):
    """Tenant-related error."""
    pass


class TenantNotFoundError(TenantError):
    """Tenant not found."""
    pass


class TenantQuotaExceededError(TenantError):
    """Tenant quota exceeded."""
    pass


# Default tenant (for backwards compatibility during migration)
DEFAULT_TENANT_ID = "default"
DEFAULT_TENANT_NAME = "Default Organization"

# Subscription tier limits
SUBSCRIPTION_LIMITS = {
    "FREE": {"max_devices": 10, "max_users": 2},
    "STANDARD": {"max_devices": 100, "max_users": 5},
    "PREMIUM": {"max_devices": 1000, "max_users": 20},
    "ENTERPRISE": {"max_devices": -1, "max_users": -1},  # Unlimited
}


def create_default_tenant(db: Session) -> str:
    """Create default tenant for backwards compatibility."""
    try:
        existing = db.execute(
            text("SELECT tenant_id FROM tenants WHERE tenant_id = :tid"),
            {"tid": DEFAULT_TENANT_ID}
        ).scalar()
        
        if existing:
            return DEFAULT_TENANT_ID
        
        now = datetime.utcnow().isoformat()
        db.execute(text("""
            INSERT INTO tenants (tenant_id, name, description, region, subscription_tier, status, created_at)
            VALUES (:tid, :name, :desc, 'NG', 'ENTERPRISE', 'ACTIVE', :now)
        """), {
            "tid": DEFAULT_TENANT_ID,
            "name": DEFAULT_TENANT_NAME,
            "desc": "Default organization for legacy systems",
            "now": now
        })
        db.commit()
        print(f"[tenant] Created default tenant: {DEFAULT_TENANT_ID}")
        return DEFAULT_TENANT_ID
    except Exception as e:
        print(f"[tenant] Failed to create default tenant: {str(e)}")
        raise


def create_tenant(db: Session, name: str, region: str = "NG", 
                 subscription_tier: str = "STANDARD", description: str = None) -> Tuple[str, Dict]:
    """
    Create a new tenant.
    
    Args:
        db: Database session
        name: Tenant name
        region: Region code (default: NG for Nigeria)
        subscription_tier: STANDARD, PREMIUM, ENTERPRISE (default: STANDARD)
        description: Optional description
    
    Returns:
        Tuple of (tenant_id, tenant_data)
    """
    tenant_id = str(uuid.uuid4())
    now = datetime.utcnow().isoformat()
    
    try:
        limits = SUBSCRIPTION_LIMITS.get(subscription_tier, SUBSCRIPTION_LIMITS["STANDARD"])
        
        db.execute(text("""
            INSERT INTO tenants 
            (tenant_id, name, description, region, subscription_tier, max_devices, max_users, status, created_at)
            VALUES (:tid, :name, :desc, :region, :tier, :max_dev, :max_usr, 'ACTIVE', :now)
        """), {
            "tid": tenant_id,
            "name": name,
            "desc": description or f"{name} tenant",
            "region": region,
            "tier": subscription_tier,
            "max_dev": limits["max_devices"],
            "max_usr": limits["max_users"],
            "now": now
        })
        db.commit()
        
        print(f"[tenant] Created tenant: {tenant_id} ({name}, {subscription_tier})")
        
        return tenant_id, {
            "tenant_id": tenant_id,
            "name": name,
            "region": region,
            "subscription_tier": subscription_tier,
            "status": "ACTIVE",
            "created_at": now
        }
    except Exception as e:
        db.rollback()
        raise TenantError(f"Failed to create tenant: {str(e)}")


def get_tenant(db: Session, tenant_id: str) -> Optional[Dict]:
    """Get tenant details."""
    try:
        row = db.execute(
            text("""
                SELECT tenant_id, name, description, region, subscription_tier, 
                       max_devices, max_users, status, created_at, updated_at
                FROM tenants WHERE tenant_id = :tid
            """),
            {"tid": tenant_id}
        ).fetchone()
        
        if not row:
            raise TenantNotFoundError(f"Tenant not found: {tenant_id}")
        
        return {
            "tenant_id": row[0],
            "name": row[1],
            "description": row[2],
            "region": row[3],
            "subscription_tier": row[4],
            "max_devices": row[5],
            "max_users": row[6],
            "status": row[7],
            "created_at": row[8],
            "updated_at": row[9]
        }
    except Exception as e:
        raise TenantError(f"Failed to get tenant: {str(e)}")


def update_tenant(db: Session, tenant_id: str, **kwargs) -> Dict:
    """Update tenant settings."""
    allowed_fields = {"name", "description", "subscription_tier", "status"}
    updates = {k: v for k, v in kwargs.items() if k in allowed_fields}
    
    if not updates:
        raise TenantError("No valid fields to update")
    
    try:
        set_clause = ", ".join([f"{k} = :{k}" for k in updates.keys()])
        updates["tid"] = tenant_id
        updates["now"] = datetime.utcnow().isoformat()
        
        db.execute(text(f"""
            UPDATE tenants 
            SET {set_clause}, updated_at = :now
            WHERE tenant_id = :tid
        """), updates)
        db.commit()
        
        print(f"[tenant] Updated tenant: {tenant_id}")
        return get_tenant(db, tenant_id)
    except Exception as e:
        db.rollback()
        raise TenantError(f"Failed to update tenant: {str(e)}")


def check_device_quota(db: Session, tenant_id: str) -> bool:
    """Check if tenant can add more devices."""
    try:
        result = db.execute(text("""
            SELECT t.max_devices, COUNT(d.device_id) as device_count
            FROM tenants t
            LEFT JOIN devices d ON t.tenant_id = d.tenant_id
            WHERE t.tenant_id = :tid
            GROUP BY t.max_devices
        """), {"tid": tenant_id}).fetchone()
        
        if not result:
            raise TenantNotFoundError(f"Tenant not found: {tenant_id}")
        
        max_devices, device_count = result[0], result[1] or 0
        
        # -1 means unlimited
        if max_devices == -1:
            return True
        
        return device_count < max_devices
    except Exception as e:
        raise TenantError(f"Failed to check device quota: {str(e)}")


def check_user_quota(db: Session, tenant_id: str) -> bool:
    """Check if tenant can add more users."""
    try:
        result = db.execute(text("""
            SELECT t.max_users, COUNT(u.user_id) as user_count
            FROM tenants t
            LEFT JOIN users u ON t.tenant_id = u.tenant_id
            WHERE t.tenant_id = :tid
            GROUP BY t.max_users
        """), {"tid": tenant_id}).fetchone()
        
        if not result:
            raise TenantNotFoundError(f"Tenant not found: {tenant_id}")
        
        max_users, user_count = result[0], result[1] or 0
        
        # -1 means unlimited
        if max_users == -1:
            return True
        
        return user_count < max_users
    except Exception as e:
        raise TenantError(f"Failed to check user quota: {str(e)}")


def get_tenant_usage(db: Session, tenant_id: str) -> Dict:
    """Get tenant resource usage."""
    try:
        row = db.execute(text("""
            SELECT 
                COUNT(DISTINCT d.device_id) as device_count,
                COUNT(DISTINCT u.user_id) as user_count,
                COUNT(DISTINCT f.finding_id) as finding_count,
                COUNT(DISTINCT j.job_id) as job_count
            FROM tenants t
            LEFT JOIN devices d ON t.tenant_id = d.tenant_id
            LEFT JOIN users u ON t.tenant_id = u.tenant_id
            LEFT JOIN findings f ON t.tenant_id = f.tenant_id
            LEFT JOIN jobs j ON t.tenant_id = j.tenant_id
            WHERE t.tenant_id = :tid
        """), {"tid": tenant_id}).fetchone()
        
        if not row:
            raise TenantNotFoundError(f"Tenant not found: {tenant_id}")
        
        return {
            "device_count": row[0] or 0,
            "user_count": row[1] or 0,
            "finding_count": row[2] or 0,
            "job_count": row[3] or 0
        }
    except Exception as e:
        raise TenantError(f"Failed to get tenant usage: {str(e)}")


def set_tenant_context(db: Session, tenant_id: str) -> None:
    """Set the current tenant context for the database session.
    
    This enables Row-Level Security (RLS) policies to filter data by tenant.
    Must be called at the start of each request.
    
    Args:
        db: Database session
        tenant_id: Tenant ID to set as context
    """
    try:
        db.execute(text(f"SET app.tenant_id = '{tenant_id}'"))
    except Exception as e:
        print(f"[tenant] Warning: Failed to set tenant context: {str(e)}")


def verify_tenant_access(db: Session, tenant_id: str, user_id: str) -> bool:
    """Verify that a user has access to a tenant."""
    try:
        result = db.execute(text("""
            SELECT user_id FROM users 
            WHERE user_id = :uid AND tenant_id = :tid AND status = 'ACTIVE'
        """), {"uid": user_id, "tid": tenant_id}).scalar()
        
        return result is not None
    except Exception as e:
        print(f"[tenant] Failed to verify tenant access: {str(e)}")
        return False
