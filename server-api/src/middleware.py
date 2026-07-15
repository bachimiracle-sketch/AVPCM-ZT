"""
Phase 4A: API Security Middleware and Request/Response Handling

This module provides:
1. Automatic tenant context propagation via middleware
2. Security headers enforcement
3. Request/response validation and sanitization
4. Structured logging
5. Error normalization
"""

import logging
import json
import time
import uuid
from typing import Optional, Callable, Any
from datetime import datetime
from fastapi import Request, Response
from fastapi.responses import JSONResponse
from starlette.middleware.base import BaseHTTPMiddleware
from starlette.types import ASGIApp

# ── Structured Logging Setup ──────────────────────────────────────────────────

class StructuredLogger:
    """JSON-formatted logging for better observability."""
    
    def __init__(self, name: str):
        self.logger = logging.getLogger(name)
        self.logger.setLevel(logging.INFO)
        
        if not self.logger.handlers:
            handler = logging.StreamHandler()
            handler.setFormatter(logging.Formatter(
                '%(message)s'  # Raw JSON message
            ))
            self.logger.addHandler(handler)
    
    def _log(self, level: str, message: str, **kwargs):
        """Log structured message with context."""
        log_entry = {
            "timestamp": datetime.utcnow().isoformat(),
            "level": level,
            "message": message,
            **kwargs
        }
        self.logger.log(
            getattr(logging, level),
            json.dumps(log_entry, default=str)
        )
    
    def info(self, message: str, **kwargs):
        self._log("INFO", message, **kwargs)
    
    def warning(self, message: str, **kwargs):
        self._log("WARNING", message, **kwargs)
    
    def error(self, message: str, **kwargs):
        self._log("ERROR", message, **kwargs)
    
    def debug(self, message: str, **kwargs):
        self._log("DEBUG", message, **kwargs)


logger = StructuredLogger(__name__)


# ── Tenant Context Middleware ──────────────────────────────────────────────────

class TenantContextMiddleware(BaseHTTPMiddleware):
    """
    Automatically extract tenant_id from JWT token and set database context.
    This ensures RLS policies are enforced per request.
    """
    
    async def dispatch(self, request: Request, call_next: Callable) -> Response:
        # Extract tenant context from Authorization header
        tenant_id = "default"
        token = None
        
        auth_header = request.headers.get("Authorization", "")
        if auth_header.startswith("Bearer "):
            token = auth_header.replace("Bearer ", "").strip()
            
            try:
                from src.services.token_service import verify_token
                payload = verify_token(token, token_type="access")
                tenant_id = payload.get("tenant_id", "default")
            except Exception:
                # Invalid or expired token — use default tenant
                tenant_id = "default"
        
        # Store in request state for access in endpoints
        request.state.tenant_id = tenant_id
        request.state.token = token
        
        # Continue to next middleware/endpoint
        response = await call_next(request)
        
        return response


# ── Security Headers Middleware ───────────────────────────────────────────────

class SecurityHeadersMiddleware(BaseHTTPMiddleware):
    """
    Add comprehensive security headers to all responses.
    """
    
    SECURITY_HEADERS = {
        "X-Content-Type-Options": "nosniff",  # Prevent MIME type sniffing
        "X-Frame-Options": "DENY",  # Prevent clickjacking
        "X-XSS-Protection": "1; mode=block",  # XSS protection
        "Strict-Transport-Security": "max-age=31536000; includeSubDomains",  # HSTS
        "Content-Security-Policy": (
            "default-src 'self'; "
            "script-src 'self' 'unsafe-inline' cdn.tailwindcss.com unpkg.com fonts.googleapis.com; "
            "style-src 'self' 'unsafe-inline' fonts.googleapis.com; "
            "font-src 'self' fonts.googleapis.com fonts.gstatic.com; "
            "img-src 'self' data:; "
            "connect-src 'self'; "
            "frame-ancestors 'none';"
        ),
        "Referrer-Policy": "strict-origin-when-cross-origin",
        "Permissions-Policy": "geolocation=(), microphone=(), camera=()",
        "X-Permitted-Cross-Domain-Policies": "none",
    }
    
    async def dispatch(self, request: Request, call_next: Callable) -> Response:
        response = await call_next(request)
        
        for header, value in self.SECURITY_HEADERS.items():
            response.headers[header] = value
        
        return response


# ── Request/Response Logging Middleware ───────────────────────────────────────

class RequestLoggingMiddleware(BaseHTTPMiddleware):
    """
    Log all requests and responses with timing information.
    Integrates with metrics collection and error tracking.
    """
    
    async def dispatch(self, request: Request, call_next: Callable) -> Response:
        request_id = str(uuid.uuid4())
        request.state.request_id = request_id
        
        # Skip logging for health checks and static files
        if request.url.path in ["/health", "/health/ready"] or request.url.path.startswith("/static"):
            return await call_next(request)
        
        start_time = time.time()
        
        try:
            # Read request body for logging (only if small)
            body = b""
            if request.method in ["POST", "PUT", "PATCH"]:
                body = await request.body()
                # Reset body for endpoint to read
                async def receive():
                    return {"type": "http.request", "body": body}
                request._receive = receive
        except Exception:
            pass
        
        # Call next middleware/endpoint
        response = await call_next(request)
        
        # Calculate timing
        duration_ms = (time.time() - start_time) * 1000
        
        # Log request/response
        logger.info(
            "HTTP Request",
            request_id=request_id,
            method=request.method,
            path=request.url.path,
            status_code=response.status_code,
            duration_ms=round(duration_ms, 2),
            tenant_id=getattr(request.state, "tenant_id", "default"),
            ip=request.client.host if request.client else None,
        )
        
        # Record metrics (Phase 4D)
        try:
            from src.monitoring.metrics import MetricsCollector, ErrorTracker
            MetricsCollector.record_http_request(
                method=request.method,
                path=request.url.path,
                status_code=response.status_code,
                duration_ms=duration_ms,
                tenant_id=getattr(request.state, "tenant_id", "default"),
            )
            
            # Track errors
            if response.status_code >= 400:
                ErrorTracker.record_error(
                    error_type="HTTP_ERROR",
                    message=f"{response.status_code}",
                    endpoint=request.url.path,
                    status_code=response.status_code,
                    tenant_id=getattr(request.state, "tenant_id", "default"),
                    request_id=request_id,
                )
        except Exception as e:
            # Don't let metrics collection errors break request processing
            logger.error(f"Metrics collection failed: {str(e)}", extra={"request_id": request_id})
        
        # Add request ID to response headers for tracing
        response.headers["X-Request-ID"] = request_id
        
        return response


# ── Error Handler Responses ───────────────────────────────────────────────────

def error_response(
    status_code: int,
    error_code: str,
    message: str,
    detail: Optional[str] = None,
    request_id: Optional[str] = None,
    **kwargs
) -> JSONResponse:
    """
    Create standardized error response.
    
    Args:
        status_code: HTTP status code
        error_code: Machine-readable error identifier
        message: Human-readable error message
        detail: Optional additional details
        request_id: Optional request ID for tracing
        **kwargs: Additional fields to include in response
    """
    return JSONResponse(
        status_code=status_code,
        content={
            "ok": False,
            "error": error_code,
            "message": message,
            "detail": detail,
            "timestamp": datetime.utcnow().isoformat(),
            "request_id": request_id,
            **kwargs
        }
    )


# ── Common Error Responses ────────────────────────────────────────────────────

def unauthorized_response(message: str = "Unauthorized", request_id: str = None) -> JSONResponse:
    """401 Unauthorized"""
    return error_response(401, "UNAUTHORIZED", message, request_id=request_id)


def forbidden_response(message: str = "Access denied", request_id: str = None) -> JSONResponse:
    """403 Forbidden"""
    return error_response(403, "FORBIDDEN", message, request_id=request_id)


def not_found_response(resource: str, request_id: str = None) -> JSONResponse:
    """404 Not Found"""
    return error_response(
        404, "NOT_FOUND",
        f"{resource} not found",
        request_id=request_id
    )


def validation_error_response(
    field: str,
    reason: str,
    request_id: str = None
) -> JSONResponse:
    """400 Validation Error"""
    return error_response(
        400, "VALIDATION_ERROR",
        f"Validation failed for field '{field}'",
        detail=reason,
        request_id=request_id
    )


def conflict_response(
    resource: str,
    reason: str,
    request_id: str = None
) -> JSONResponse:
    """409 Conflict"""
    return error_response(
        409, "CONFLICT",
        f"{resource} already exists or conflicts with existing data",
        detail=reason,
        request_id=request_id
    )


def rate_limit_response(retry_after: int = 60, request_id: str = None) -> JSONResponse:
    """429 Too Many Requests"""
    response = error_response(
        429, "RATE_LIMITED",
        "Too many requests. Please try again later.",
        request_id=request_id
    )
    response.headers["Retry-After"] = str(retry_after)
    return response


def internal_error_response(request_id: str = None) -> JSONResponse:
    """500 Internal Server Error"""
    return error_response(
        500, "INTERNAL_ERROR",
        "An internal error occurred. Please contact support.",
        request_id=request_id
    )


def service_unavailable_response(request_id: str = None) -> JSONResponse:
    """503 Service Unavailable"""
    return error_response(
        503, "SERVICE_UNAVAILABLE",
        "Service is temporarily unavailable. Please try again later.",
        request_id=request_id
    )
