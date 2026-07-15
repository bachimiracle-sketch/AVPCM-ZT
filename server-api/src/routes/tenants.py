"""
Tenant management routes for multi-tenancy support.

Endpoints:
- GET /tenants/me — Current tenant info
- GET /tenants/{tenant_id} — Get tenant details
- POST /tenants — Create new tenant (admin only)
- PUT /tenants/{tenant_id} — Update tenant (admin only)
- GET /tenants/{tenant_id}/usage — Get tenant resource usage
"""

from fastapi import APIRouter, Depends, HTTPException, status
from sqlalchemy.orm import Session
from src.db.database import get_db
from src.services.auth_service import get_scope_from_token
from src.services.tenant_service import (
    get_tenant, create_tenant, update_tenant, get_tenant_usage,
    TenantNotFoundError, TenantError
)
from typing import Optional

router = APIRouter(prefix="/tenants", tags=["Tenants"])


def get_current_user(request):
    """Dependency to extract and validate user from request headers."""
    auth_header = request.headers.get("Authorization", "")
    if not auth_header.startswith("Bearer "):
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Missing token")
    
    token = auth_header.replace("Bearer ", "").strip()
    return token


@router.get("/me")
def get_current_tenant(request, db: Session = Depends(get_db)):
    """Get current user's tenant info."""
    try:
        from src.services.auth_service import get_scope_from_token
        
        auth_header = request.headers.get("Authorization", "")
        if not auth_header.startswith("Bearer "):
            raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Missing token")
        
        token = auth_header.replace("Bearer ", "").strip()
        scope = get_scope_from_token(token, db)
        
        if not scope:
            raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid token")
        
        tenant = get_tenant(db, scope.tenant_id)
        return {"ok": True, "tenant": tenant}
    except TenantNotFoundError as e:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=str(e))
    except TenantError as e:
        raise HTTPException(status_code=status.HTTP_500_INTERNAL_SERVER_ERROR, detail=str(e))


@router.get("/{tenant_id}")
def get_tenant_info(tenant_id: str, request, db: Session = Depends(get_db)):
    """Get tenant info by ID."""
    try:
        # Verify authorization
        from src.services.auth_service import get_scope_from_token
        auth_header = request.headers.get("Authorization", "")
        if not auth_header.startswith("Bearer "):
            raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Missing token")
        
        token = auth_header.replace("Bearer ", "").strip()
        scope = get_scope_from_token(token, db)
        if not scope:
            raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid token")
        
        # Only super admins can view other tenants
        if scope.tenant_id != tenant_id and not scope.is_super_admin():
            raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Access denied")
        
        tenant = get_tenant(db, tenant_id)
        return {"ok": True, "tenant": tenant}
    except TenantNotFoundError as e:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=str(e))
    except TenantError as e:
        raise HTTPException(status_code=status.HTTP_500_INTERNAL_SERVER_ERROR, detail=str(e))


@router.post("")
def create_new_tenant(request, tenant_data: dict, db: Session = Depends(get_db)):
    """Create a new tenant (super admin only)."""
    try:
        from src.services.auth_service import get_scope_from_token
        auth_header = request.headers.get("Authorization", "")
        if not auth_header.startswith("Bearer "):
            raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Missing token")
        
        token = auth_header.replace("Bearer ", "").strip()
        scope = get_scope_from_token(token, db)
        if not scope or not scope.is_super_admin():
            raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Super admin only")
        
        tenant_id, tenant = create_tenant(
            db,
            name=tenant_data.get("name"),
            region=tenant_data.get("region", "NG"),
            subscription_tier=tenant_data.get("subscription_tier", "STANDARD"),
            description=tenant_data.get("description")
        )
        
        return {"ok": True, "tenant_id": tenant_id, "tenant": tenant}
    except TenantError as e:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(e))


@router.put("/{tenant_id}")
def update_tenant_info(tenant_id: str, request, updates: dict, db: Session = Depends(get_db)):
    """Update tenant info (admin only)."""
    try:
        from src.services.auth_service import get_scope_from_token
        auth_header = request.headers.get("Authorization", "")
        if not auth_header.startswith("Bearer "):
            raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Missing token")
        
        token = auth_header.replace("Bearer ", "").strip()
        scope = get_scope_from_token(token, db)
        if not scope or (scope.tenant_id != tenant_id and not scope.is_super_admin()):
            raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Access denied")
        
        updated = update_tenant(db, tenant_id, **updates)
        return {"ok": True, "tenant": updated}
    except TenantNotFoundError:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Tenant not found")
    except TenantError as e:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(e))


@router.get("/{tenant_id}/usage")
def get_tenant_resource_usage(tenant_id: str, request, db: Session = Depends(get_db)):
    """Get tenant resource usage (devices, users, findings, jobs)."""
    try:
        from src.services.auth_service import get_scope_from_token
        auth_header = request.headers.get("Authorization", "")
        if not auth_header.startswith("Bearer "):
            raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Missing token")
        
        token = auth_header.replace("Bearer ", "").strip()
        scope = get_scope_from_token(token, db)
        if not scope or (scope.tenant_id != tenant_id and not scope.is_super_admin()):
            raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Access denied")
        
        tenant = get_tenant(db, tenant_id)
        usage = get_tenant_usage(db, tenant_id)
        
        return {
            "ok": True,
            "tenant_id": tenant_id,
            "usage": usage,
            "quota": {
                "max_devices": tenant.get("max_devices"),
                "max_users": tenant.get("max_users"),
            },
            "utilization": {
                "devices_pct": round((usage["device_count"] / max(tenant["max_devices"], 1)) * 100) if tenant["max_devices"] > 0 else 0,
                "users_pct": round((usage["user_count"] / max(tenant["max_users"], 1)) * 100) if tenant["max_users"] > 0 else 0,
            }
        }
    except TenantNotFoundError:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Tenant not found")
    except TenantError as e:
        raise HTTPException(status_code=status.HTTP_500_INTERNAL_SERVER_ERROR, detail=str(e))
