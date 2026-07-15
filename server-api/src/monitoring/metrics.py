"""
Phase 4D: Monitoring & Observability

Provides:
- Prometheus metrics collection
- Request tracing (distributed tracing support)
- Performance monitoring (endpoint latency, query timing)
- Error tracking and alerting
- System health dashboards
"""

import time
import json
from typing import Dict, Optional, List
from datetime import datetime, timedelta
from dataclasses import dataclass, asdict
from collections import defaultdict
from sqlalchemy import text
from sqlalchemy.orm import Session


@dataclass
class Metric:
    """Prometheus-compatible metric."""
    name: str
    value: float
    labels: Dict[str, str] = None
    timestamp: float = None
    help_text: str = None
    
    def to_prometheus(self) -> str:
        """Convert to Prometheus text format."""
        if self.labels:
            label_str = ",".join(f'{k}="{v}"' for k, v in self.labels.items())
            return f'{self.name}{{{label_str}}} {self.value}'
        return f'{self.name} {self.value}'


class MetricsCollector:
    """Collect and export Prometheus metrics."""
    
    # In-memory metrics storage (would be Redis in production)
    _metrics = defaultdict(list)
    
    @staticmethod
    def record_http_request(
        method: str,
        path: str,
        status_code: int,
        duration_ms: float,
        tenant_id: str = "default",
    ):
        """Record HTTP request metric."""
        labels = {
            "method": method,
            "path": path,
            "status": str(status_code),
            "tenant": tenant_id,
        }
        
        MetricsCollector._metrics["http_requests_total"].append(
            Metric("http_requests_total", 1, labels)
        )
        
        MetricsCollector._metrics["http_request_duration_ms"].append(
            Metric("http_request_duration_ms", duration_ms, labels)
        )
    
    @staticmethod
    def record_database_query(
        query_type: str,
        table: str,
        duration_ms: float,
        tenant_id: str = "default",
        success: bool = True,
    ):
        """Record database query metric."""
        labels = {
            "type": query_type,
            "table": table,
            "tenant": tenant_id,
            "success": "true" if success else "false",
        }
        
        MetricsCollector._metrics["db_queries_total"].append(
            Metric("db_queries_total", 1, labels)
        )
        
        MetricsCollector._metrics["db_query_duration_ms"].append(
            Metric("db_query_duration_ms", duration_ms, labels)
        )
    
    @staticmethod
    def record_error(
        error_type: str,
        endpoint: str,
        status_code: int,
        tenant_id: str = "default",
    ):
        """Record error metric."""
        labels = {
            "type": error_type,
            "endpoint": endpoint,
            "status": str(status_code),
            "tenant": tenant_id,
        }
        
        MetricsCollector._metrics["errors_total"].append(
            Metric("errors_total", 1, labels)
        )
    
    @staticmethod
    def record_tenant_activity(
        tenant_id: str,
        action: str,
        resource_type: str,
    ):
        """Record tenant activity metric."""
        labels = {
            "tenant": tenant_id,
            "action": action,
            "resource": resource_type,
        }
        
        MetricsCollector._metrics["tenant_operations_total"].append(
            Metric("tenant_operations_total", 1, labels)
        )
    
    @staticmethod
    def get_metrics() -> List[Metric]:
        """Get all collected metrics for export."""
        all_metrics = []
        for metric_list in MetricsCollector._metrics.values():
            all_metrics.extend(metric_list)
        
        # Keep only recent metrics (last 24 hours)
        now = time.time()
        all_metrics = [m for m in all_metrics if m.timestamp is None or now - m.timestamp < 86400]
        
        MetricsCollector._metrics.clear()
        for m in all_metrics:
            MetricsCollector._metrics[m.name].append(m)
        
        return all_metrics
    
    @staticmethod
    def export_prometheus() -> str:
        """Export metrics in Prometheus text format."""
        metrics = MetricsCollector.get_metrics()
        
        lines = []
        lines.append("# HELP http_requests_total Total HTTP requests")
        lines.append("# TYPE http_requests_total counter")
        lines.append("# HELP http_request_duration_ms HTTP request duration in milliseconds")
        lines.append("# TYPE http_request_duration_ms histogram")
        lines.append("# HELP db_queries_total Total database queries")
        lines.append("# TYPE db_queries_total counter")
        lines.append("# HELP errors_total Total errors")
        lines.append("# TYPE errors_total counter")
        
        for metric in metrics:
            lines.append(metric.to_prometheus())
        
        return "\n".join(lines)


class DistributedTracing:
    """Support for distributed tracing (X-Trace-ID)."""
    
    # Trace storage (would be Jaeger/Zipkin in production)
    _traces = {}
    
    @staticmethod
    def start_trace(trace_id: str, parent_id: Optional[str] = None) -> Dict:
        """Start a new trace."""
        trace = {
            "trace_id": trace_id,
            "parent_id": parent_id,
            "start_time": time.time(),
            "spans": [],
        }
        DistributedTracing._traces[trace_id] = trace
        return trace
    
    @staticmethod
    def add_span(
        trace_id: str,
        span_name: str,
        duration_ms: float,
        attributes: Optional[Dict] = None,
    ):
        """Add a span to a trace."""
        if trace_id not in DistributedTracing._traces:
            DistributedTracing.start_trace(trace_id)
        
        span = {
            "name": span_name,
            "duration_ms": duration_ms,
            "timestamp": datetime.utcnow().isoformat(),
            "attributes": attributes or {},
        }
        
        DistributedTracing._traces[trace_id]["spans"].append(span)
    
    @staticmethod
    def get_trace(trace_id: str) -> Optional[Dict]:
        """Retrieve a trace."""
        return DistributedTracing._traces.get(trace_id)
    
    @staticmethod
    def export_trace(trace_id: str) -> Optional[Dict]:
        """Export trace for analysis."""
        trace = DistributedTracing._traces.get(trace_id)
        if not trace:
            return None
        
        trace["duration_ms"] = (time.time() - trace["start_time"]) * 1000
        return trace


class PerformanceMonitor:
    """Monitor system performance."""
    
    @staticmethod
    def get_endpoint_performance(db: Session) -> List[Dict]:
        """Get performance stats per endpoint from logs."""
        try:
            # Aggregate request logs by endpoint
            query = """
                SELECT 
                    method,
                    path,
                    COUNT(*) as request_count,
                    AVG(CAST(duration_ms AS FLOAT)) as avg_duration_ms,
                    MAX(CAST(duration_ms AS FLOAT)) as max_duration_ms,
                    MIN(CAST(duration_ms AS FLOAT)) as min_duration_ms,
                    SUM(CASE WHEN status_code >= 400 THEN 1 ELSE 0 END) as error_count
                FROM request_logs
                WHERE created_at > NOW() - INTERVAL '24 hours'
                GROUP BY method, path
                ORDER BY avg_duration_ms DESC
            """
            
            # Note: This requires request_logs table to be populated
            # For now, return empty list as placeholder
            return []
        except Exception as e:
            print(f"[performance] Failed to get stats: {str(e)}")
            return []
    
    @staticmethod
    def get_database_performance(db: Session) -> Dict:
        """Get database performance metrics."""
        try:
            # Get slow query count (> 100ms)
            slow_queries = db.execute(text("""
                SELECT COUNT(*) FROM query_logs
                WHERE duration_ms > 100
                AND created_at > NOW() - INTERVAL '24 hours'
            """)).scalar() or 0
            
            # Get average query time
            avg_duration = db.execute(text("""
                SELECT AVG(CAST(duration_ms AS FLOAT)) FROM query_logs
                WHERE created_at > NOW() - INTERVAL '24 hours'
            """)).scalar() or 0
            
            return {
                "total_queries_24h": db.execute(text(
                    "SELECT COUNT(*) FROM query_logs WHERE created_at > NOW() - INTERVAL '24 hours'"
                )).scalar() or 0,
                "slow_queries": slow_queries,
                "avg_duration_ms": float(avg_duration),
                "slow_query_percentage": (slow_queries / max(1, 1000)) * 100,  # Placeholder
            }
        except Exception as e:
            print(f"[performance] Database stats failed: {str(e)}")
            return {"error": str(e)}
    
    @staticmethod
    def get_tenant_resource_usage(db: Session, tenant_id: str) -> Dict:
        """Get tenant resource usage for capacity planning."""
        try:
            device_count = db.execute(text(
                "SELECT COUNT(*) FROM devices WHERE tenant_id = :tid"
            ), {"tid": tenant_id}).scalar() or 0
            
            user_count = db.execute(text(
                "SELECT COUNT(*) FROM users WHERE tenant_id = :tid"
            ), {"tid": tenant_id}).scalar() or 0
            
            finding_count = db.execute(text(
                "SELECT COUNT(*) FROM findings WHERE tenant_id = :tid"
            ), {"tid": tenant_id}).scalar() or 0
            
            job_count = db.execute(text(
                "SELECT COUNT(*) FROM jobs WHERE tenant_id = :tid"
            ), {"tid": tenant_id}).scalar() or 0
            
            storage_gb = db.execute(text(
                "SELECT SUM(size_bytes) / (1024*1024*1024) FROM findings WHERE tenant_id = :tid"
            ), {"tid": tenant_id}).scalar() or 0
            
            return {
                "tenant_id": tenant_id,
                "devices": device_count,
                "users": user_count,
                "findings": finding_count,
                "jobs": job_count,
                "storage_gb": float(storage_gb),
            }
        except Exception as e:
            print(f"[performance] Tenant usage failed: {str(e)}")
            return {"error": str(e)}


class ErrorTracker:
    """Track and analyze errors for alerting."""
    
    # Error history (would be time-series DB in production)
    _errors = defaultdict(list)
    
    @staticmethod
    def record_error(
        error_type: str,
        message: str,
        endpoint: str,
        status_code: int,
        tenant_id: str = "default",
        request_id: Optional[str] = None,
    ):
        """Record an error occurrence."""
        error = {
            "timestamp": datetime.utcnow().isoformat(),
            "type": error_type,
            "message": message,
            "endpoint": endpoint,
            "status": status_code,
            "tenant": tenant_id,
            "request_id": request_id,
        }
        
        ErrorTracker._errors[error_type].append(error)
        
        # Check for alert conditions
        ErrorTracker._check_alert_conditions(error_type)
    
    @staticmethod
    def _check_alert_conditions(error_type: str):
        """Check if error rate exceeds thresholds."""
        errors = ErrorTracker._errors[error_type]
        
        # Alert if > 10 errors in last minute
        one_minute_ago = datetime.utcnow() - timedelta(minutes=1)
        recent_errors = [
            e for e in errors
            if datetime.fromisoformat(e["timestamp"]) > one_minute_ago
        ]
        
        if len(recent_errors) > 10:
            print(f"[alert] High error rate for {error_type}: {len(recent_errors)} errors in 1 minute")
    
    @staticmethod
    def get_error_summary(hours: int = 24) -> Dict:
        """Get error summary for reporting."""
        cutoff = datetime.utcnow() - timedelta(hours=hours)
        
        summary = {}
        for error_type, errors in ErrorTracker._errors.items():
            recent = [
                e for e in errors
                if datetime.fromisoformat(e["timestamp"]) > cutoff
            ]
            
            if recent:
                summary[error_type] = {
                    "count": len(recent),
                    "endpoints": list(set(e["endpoint"] for e in recent)),
                    "first_occurrence": recent[0]["timestamp"],
                    "last_occurrence": recent[-1]["timestamp"],
                }
        
        return summary
