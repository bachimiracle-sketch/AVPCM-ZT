"""
Phase 4B + 4D: Compliance & Monitoring API Endpoints

Endpoints:
- /compliance/audit — Audit trail
- /compliance/reports — Compliance reports (GDPR, SOC2)
- /compliance/retention — Data retention policies
- /monitoring/metrics — Prometheus metrics
- /monitoring/performance — Performance statistics
- /monitoring/errors — Error tracking
- /monitoring/traces — Distributed tracing
"""

from fastapi import APIRouter, Depends, HTTPException, Request
from fastapi.responses import JSONResponse, PlainTextResponse
from sqlalchemy.orm import Session
from src.db.database import get_db
from src.services.auth_service import get_scope_from_token
from src.compliance.audit_service import (
    AuditService, DataRetentionService, ComplianceReportService
)
from src.monitoring.metrics import (
    MetricsCollector, DistributedTracing, PerformanceMonitor, ErrorTracker
)
from typing import Optional

router = APIRouter(tags=["Compliance & Monitoring"])


# ── Phase 4B: Compliance Endpoints ────────────────────────────────────────────

@router.get("/compliance/audit")
def get_audit_trail(
    request: Request,
    db: Session = Depends(get_db),
    actor_id: Optional[str] = None,
    action: Optional[str] = None,
    resource_type: Optional[str] = None,
    status: Optional[str] = None,
    limit: int = 100,
    offset: int = 0,
):
    """Get audit trail (admin only)."""
    try:
        token = request.headers.get("Authorization", "").replace("Bearer ", "").strip()
        if not token:
            raise HTTPException(status_code=401, detail="Unauthorized")
        
        scope = get_scope_from_token(token, db)
        if not scope or scope.role != "SUPER_ADMIN":
            raise HTTPException(status_code=403, detail="Super admin only")
        
        filters = {}
        if actor_id:
            filters["actor_id"] = actor_id
        if action:
            filters["action"] = action
        if resource_type:
            filters["resource_type"] = resource_type
        if status:
            filters["status"] = status
        
        audit_logs = AuditService.get_audit_trail(
            db,
            scope.tenant_id,
            filters=filters,
            limit=limit,
            offset=offset,
        )
        
        return {
            "ok": True,
            "audit_logs": audit_logs,
            "count": len(audit_logs),
            "limit": limit,
            "offset": offset,
        }
    except HTTPException:
        raise
    except Exception as e:
        raise HTTPException(status_code=500, detail=str(e))


@router.post("/compliance/retention-policy")
def set_retention_policy(
    request: Request,
    retention_days: int,
    resource_types: Optional[list] = None,
    db: Session = Depends(get_db),
):
    """Set data retention policy for tenant (admin only)."""
    try:
        token = request.headers.get("Authorization", "").replace("Bearer ", "").strip()
        if not token:
            raise HTTPException(status_code=401, detail="Unauthorized")
        
        scope = get_scope_from_token(token, db)
        if not scope or scope.role != "SUPER_ADMIN":
            raise HTTPException(status_code=403, detail="Super admin only")
        
        policy_id = DataRetentionService.set_retention_policy(
            db,
            scope.tenant_id,
            retention_days=retention_days,
            resource_types=resource_types,
        )
        
        return {
            "ok": True,
            "policy_id": policy_id,
            "retention_days": retention_days,
            "resource_types": resource_types or "all",
        }
    except HTTPException:
        raise
    except Exception as e:
        raise HTTPException(status_code=500, detail=str(e))


@router.post("/compliance/cleanup")
def trigger_data_cleanup(
    request: Request,
    dry_run: bool = True,
    db: Session = Depends(get_db),
):
    """Trigger data cleanup based on retention policies (admin only)."""
    try:
        token = request.headers.get("Authorization", "").replace("Bearer ", "").strip()
        if not token:
            raise HTTPException(status_code=401, detail="Unauthorized")
        
        scope = get_scope_from_token(token, db)
        if not scope or scope.role != "SUPER_ADMIN":
            raise HTTPException(status_code=403, detail="Super admin only")
        
        stats = DataRetentionService.cleanup_expired_data(db, dry_run=dry_run)
        
        return {
            "ok": True,
            "dry_run": dry_run,
            "stats": stats,
        }
    except HTTPException:
        raise
    except Exception as e:
        raise HTTPException(status_code=500, detail=str(e))


@router.get("/compliance/reports/gdpr")
def get_gdpr_report(
    request: Request,
    db: Session = Depends(get_db),
    user_id: Optional[str] = None,
    date_from: Optional[str] = None,
    date_to: Optional[str] = None,
):
    """Generate GDPR data export report (admin only)."""
    try:
        token = request.headers.get("Authorization", "").replace("Bearer ", "").strip()
        if not token:
            raise HTTPException(status_code=401, detail="Unauthorized")
        
        scope = get_scope_from_token(token, db)
        if not scope or scope.role != "SUPER_ADMIN":
            raise HTTPException(status_code=403, detail="Super admin only")
        
        report = ComplianceReportService.generate_gdpr_report(
            db,
            scope.tenant_id,
            user_id=user_id,
            date_from=date_from,
            date_to=date_to,
        )
        
        return {"ok": True, "report": report}
    except HTTPException:
        raise
    except Exception as e:
        raise HTTPException(status_code=500, detail=str(e))


@router.get("/compliance/reports/soc2")
def get_soc2_report(
    request: Request,
    db: Session = Depends(get_db),
):
    """Generate SOC 2 compliance report (admin only)."""
    try:
        token = request.headers.get("Authorization", "").replace("Bearer ", "").strip()
        if not token:
            raise HTTPException(status_code=401, detail="Unauthorized")
        
        scope = get_scope_from_token(token, db)
        if not scope or scope.role != "SUPER_ADMIN":
            raise HTTPException(status_code=403, detail="Super admin only")
        
        report = ComplianceReportService.generate_soc2_report(db, scope.tenant_id)
        
        return {"ok": True, "report": report}
    except HTTPException:
        raise
    except Exception as e:
        raise HTTPException(status_code=500, detail=str(e))


# ── Phase 4D: Monitoring Endpoints ────────────────────────────────────────────

@router.get("/metrics", response_class=PlainTextResponse)
def export_metrics():
    """Export metrics in Prometheus format (no auth required for scraping)."""
    return MetricsCollector.export_prometheus()


@router.get("/monitoring/performance")
def get_performance_stats(
    request: Request,
    db: Session = Depends(get_db),
):
    """Get endpoint and database performance statistics (admin only)."""
    try:
        token = request.headers.get("Authorization", "").replace("Bearer ", "").strip()
        if not token:
            raise HTTPException(status_code=401, detail="Unauthorized")
        
        scope = get_scope_from_token(token, db)
        if not scope or scope.role != "SUPER_ADMIN":
            raise HTTPException(status_code=403, detail="Super admin only")
        
        endpoint_perf = PerformanceMonitor.get_endpoint_performance(db)
        database_perf = PerformanceMonitor.get_database_performance(db)
        tenant_usage = PerformanceMonitor.get_tenant_resource_usage(db, scope.tenant_id)
        
        return {
            "ok": True,
            "endpoints": endpoint_perf,
            "database": database_perf,
            "tenant_usage": tenant_usage,
        }
    except HTTPException:
        raise
    except Exception as e:
        raise HTTPException(status_code=500, detail=str(e))


@router.get("/monitoring/errors")
def get_error_summary(
    request: Request,
    hours: int = 24,
):
    """Get error summary and statistics."""
    try:
        token = request.headers.get("Authorization", "").replace("Bearer ", "").strip()
        if not token:
            raise HTTPException(status_code=401, detail="Unauthorized")
        
        # Any authenticated user can view errors
        summary = ErrorTracker.get_error_summary(hours=hours)
        
        return {
            "ok": True,
            "period_hours": hours,
            "errors": summary,
        }
    except HTTPException:
        raise
    except Exception as e:
        raise HTTPException(status_code=500, detail=str(e))


@router.get("/monitoring/traces/{trace_id}")
def get_trace(
    request: Request,
    trace_id: str,
):
    """Get distributed trace details."""
    try:
        token = request.headers.get("Authorization", "").replace("Bearer ", "").strip()
        if not token:
            raise HTTPException(status_code=401, detail="Unauthorized")
        
        trace = DistributedTracing.export_trace(trace_id)
        
        if not trace:
            raise HTTPException(status_code=404, detail="Trace not found")
        
        return {
            "ok": True,
            "trace": trace,
        }
    except HTTPException:
        raise
    except Exception as e:
        raise HTTPException(status_code=500, detail=str(e))


@router.get("/monitoring/health-summary")
def get_health_summary(
    request: Request,
    db: Session = Depends(get_db),
):
    """Get overall system health summary."""
    try:
        token = request.headers.get("Authorization", "").replace("Bearer ", "").strip()
        if not token:
            raise HTTPException(status_code=401, detail="Unauthorized")
        
        scope = get_scope_from_token(token, db)
        if not scope:
            raise HTTPException(status_code=401, detail="Invalid token")
        
        # Get error summary
        error_summary = ErrorTracker.get_error_summary(hours=1)
        error_count = sum(e.get("count", 0) for e in error_summary.values())
        
        # Get performance stats
        db_perf = PerformanceMonitor.get_database_performance(db)
        
        # Overall status
        if error_count > 10:
            status = "DEGRADED"
        elif error_count > 5:
            status = "WARNING"
        else:
            status = "HEALTHY"
        
        return {
            "ok": True,
            "status": status,
            "errors_1h": error_count,
            "slow_queries_24h": db_perf.get("slow_queries", 0),
            "database": "connected" if db_perf else "disconnected",
        }
    except HTTPException:
        raise
    except Exception as e:
        raise HTTPException(status_code=500, detail=str(e))
