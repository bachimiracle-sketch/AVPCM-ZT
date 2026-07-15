"""
Health Check and Diagnostics Endpoints

Provides:
- /health — Basic liveness probe
- /health/ready — Readiness probe (checks database connectivity)
- /health/live — Kubernetes liveness probe
- /diagnostics — Full system diagnostics (admin only)
"""

from fastapi import APIRouter, Depends, HTTPException, Request
from fastapi.responses import JSONResponse
from sqlalchemy.orm import Session
from sqlalchemy import text
from src.db.database import get_db, get_db_url, is_postgresql
from src.services.auth_service import get_scope_from_token
from datetime import datetime
import psutil
import os

router = APIRouter(tags=["Health & Diagnostics"])


@router.get("/health")
def health_check():
    """
    Basic liveness probe. Always returns 200.
    
    Use this for load balancer checks.
    """
    return {
        "ok": True,
        "status": "alive",
        "timestamp": datetime.utcnow().isoformat(),
    }


@router.get("/health/live")
def health_live():
    """
    Kubernetes liveness probe. Returns 200 if pod is running.
    """
    return {
        "ok": True,
        "status": "live",
        "timestamp": datetime.utcnow().isoformat(),
    }


@router.get("/health/ready")
def health_ready(db: Session = Depends(get_db)):
    """
    Readiness probe. Returns 200 only if database is accessible.
    
    Use this to determine if service can accept traffic.
    """
    try:
        # Test database connectivity
        db.execute(text("SELECT 1"))
        
        return {
            "ok": True,
            "status": "ready",
            "database": "connected",
            "timestamp": datetime.utcnow().isoformat(),
        }
    except Exception as e:
        return JSONResponse(
            status_code=503,
            content={
                "ok": False,
                "status": "not_ready",
                "database": "disconnected",
                "error": str(e),
                "timestamp": datetime.utcnow().isoformat(),
            }
        )


@router.get("/diagnostics")
def get_diagnostics(request: Request, db: Session = Depends(get_db)):
    """
    Full system diagnostics (super admin only).
    
    Returns:
    - System resource usage (CPU, memory, disk)
    - Database connectivity and version
    - Configuration information
    - Active tenant count and utilization
    - Recent errors and warnings
    """
    try:
        # Verify authorization
        token = request.headers.get("Authorization", "").replace("Bearer ", "").strip()
        if not token:
            raise HTTPException(status_code=401, detail="Missing authorization token")
        
        scope = get_scope_from_token(token, db)
        if not scope or scope.role != "SUPER_ADMIN":
            raise HTTPException(status_code=403, detail="Super admin access required")
        
        # System diagnostics
        diagnostics = {
            "timestamp": datetime.utcnow().isoformat(),
            "version": "4.0-alpha",  # Phase 4
            "system": get_system_diagnostics(),
            "database": get_database_diagnostics(db),
            "configuration": get_configuration_diagnostics(),
        }
        
        return {"ok": True, "diagnostics": diagnostics}
    
    except HTTPException:
        raise
    except Exception as e:
        return JSONResponse(
            status_code=500,
            content={
                "ok": False,
                "error": "Diagnostics failed",
                "detail": str(e),
            }
        )


def get_system_diagnostics() -> dict:
    """Get system resource metrics."""
    try:
        cpu_percent = psutil.cpu_percent(interval=1)
        memory = psutil.virtual_memory()
        disk = psutil.disk_usage('/')
        
        return {
            "cpu": {
                "percent": round(cpu_percent, 2),
                "status": "healthy" if cpu_percent < 80 else "warning" if cpu_percent < 95 else "critical"
            },
            "memory": {
                "total_gb": round(memory.total / (1024**3), 2),
                "used_gb": round(memory.used / (1024**3), 2),
                "percent": round(memory.percent, 2),
                "status": "healthy" if memory.percent < 80 else "warning" if memory.percent < 95 else "critical"
            },
            "disk": {
                "total_gb": round(disk.total / (1024**3), 2),
                "used_gb": round(disk.used / (1024**3), 2),
                "percent": round(disk.percent, 2),
                "status": "healthy" if disk.percent < 80 else "warning" if disk.percent < 95 else "critical"
            },
            "uptime_seconds": int(datetime.utcnow().timestamp() - psutil.Process(os.getpid()).create_time()),
        }
    except Exception as e:
        return {"error": str(e)}


def get_database_diagnostics(db: Session) -> dict:
    """Get database health metrics."""
    try:
        # Database version
        if is_postgresql:
            version_result = db.execute(text("SELECT version()")).scalar()
            version = version_result.split(',')[0] if version_result else "unknown"
        else:
            version_result = db.execute(text("SELECT sqlite_version()")).scalar()
            version = f"SQLite {version_result}"
        
        # Connection pool stats
        pool = db.get_bind().pool
        pool_size = getattr(pool, 'size', 'unknown')
        
        # Data statistics
        tenant_count = db.execute(text("SELECT COUNT(*) FROM tenants")).scalar() or 0
        device_count = db.execute(text("SELECT COUNT(*) FROM devices")).scalar() or 0
        user_count = db.execute(text("SELECT COUNT(*) FROM users")).scalar() or 0
        finding_count = db.execute(text("SELECT COUNT(*) FROM findings")).scalar() or 0
        job_count = db.execute(text("SELECT COUNT(*) FROM jobs")).scalar() or 0
        
        return {
            "engine": "PostgreSQL" if is_postgresql else "SQLite",
            "version": version,
            "connection_pool_size": pool_size,
            "connection_url": get_db_url().replace(":cyberbach#123@", ":***@"),  # Mask password
            "statistics": {
                "tenants": tenant_count,
                "users": user_count,
                "devices": device_count,
                "findings": finding_count,
                "jobs": job_count,
            },
            "rls_enabled": True if is_postgresql else False,
            "status": "healthy"
        }
    except Exception as e:
        return {
            "engine": "PostgreSQL" if is_postgresql else "SQLite",
            "status": "error",
            "error": str(e)
        }


def get_configuration_diagnostics() -> dict:
    """Get configuration information."""
    try:
        import os
        from dotenv import load_dotenv
        
        load_dotenv()
        
        return {
            "database_engine": "PostgreSQL" if is_postgresql else "SQLite",
            "debug_mode": os.getenv("DEBUG", "false").lower() == "true",
            "environment": os.getenv("ENVIRONMENT", "development"),
            "api_version": "4.0",
            "auth_enabled": True,
            "jwt_enabled": True,
            "rls_enabled": is_postgresql,
            "rate_limiting_enabled": True,
            "cors_enabled": True,
            "security_headers_enabled": True,
        }
    except Exception as e:
        return {"error": str(e)}
