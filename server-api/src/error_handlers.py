"""
Phase 4A: Global Exception Handlers

Provides standardized error responses for:
- Authentication/Authorization errors
- Validation errors
- Tenant isolation errors
- Database errors
- Rate limiting
- Unexpected exceptions
"""

from fastapi import FastAPI, Request
from fastapi.responses import JSONResponse
from fastapi.exceptions import RequestValidationError
from src.middleware import (
    error_response, unauthorized_response, forbidden_response,
    not_found_response, validation_error_response, conflict_response,
    rate_limit_response, internal_error_response, service_unavailable_response
)
from src.services.tenant_service import (
    TenantError, TenantNotFoundError, TenantQuotaExceededError
)
from src.services.password_service import (
    PasswordHashingError, PasswordValidationError
)
from src.services.token_service import (
    TokenGenerationError, TokenVerificationError
)
from sqlalchemy.exc import IntegrityError, OperationalError, ProgrammingError
from slowapi.errors import RateLimitExceeded
import logging

logger = logging.getLogger(__name__)


def register_exception_handlers(app: FastAPI):
    """Register all global exception handlers."""
    
    @app.exception_handler(RequestValidationError)
    async def validation_exception_handler(request: Request, exc: RequestValidationError):
        """Handle request validation errors."""
        errors = exc.errors()
        if errors:
            first_error = errors[0]
            field = ".".join(str(x) for x in first_error.get("loc", ["unknown"]))
            message = first_error.get("msg", "Validation failed")
            
            return validation_error_response(
                field=field,
                reason=message,
                request_id=getattr(request.state, "request_id", None)
            )
        
        return validation_error_response(
            field="request",
            reason="Request validation failed",
            request_id=getattr(request.state, "request_id", None)
        )
    
    @app.exception_handler(TenantNotFoundError)
    async def tenant_not_found_handler(request: Request, exc: TenantNotFoundError):
        """Handle tenant not found errors."""
        return not_found_response(
            "Tenant",
            request_id=getattr(request.state, "request_id", None)
        )
    
    @app.exception_handler(TenantQuotaExceededError)
    async def tenant_quota_exceeded_handler(request: Request, exc: TenantQuotaExceededError):
        """Handle tenant quota exceeded errors."""
        return error_response(
            status_code=429,
            error_code="QUOTA_EXCEEDED",
            message="Tenant resource quota exceeded",
            detail=str(exc),
            request_id=getattr(request.state, "request_id", None)
        )
    
    @app.exception_handler(TenantError)
    async def tenant_error_handler(request: Request, exc: TenantError):
        """Handle general tenant errors."""
        return error_response(
            status_code=400,
            error_code="TENANT_ERROR",
            message="Tenant operation failed",
            detail=str(exc),
            request_id=getattr(request.state, "request_id", None)
        )
    
    @app.exception_handler(TokenVerificationError)
    async def token_verification_handler(request: Request, exc: TokenVerificationError):
        """Handle token verification errors."""
        return unauthorized_response(
            "Invalid or expired token",
            request_id=getattr(request.state, "request_id", None)
        )
    
    @app.exception_handler(TokenGenerationError)
    async def token_generation_handler(request: Request, exc: TokenGenerationError):
        """Handle token generation errors."""
        logger.error(f"Token generation failed: {str(exc)}")
        return error_response(
            status_code=500,
            error_code="TOKEN_GENERATION_FAILED",
            message="Failed to generate security token",
            request_id=getattr(request.state, "request_id", None)
        )
    
    @app.exception_handler(PasswordHashingError)
    async def password_hashing_handler(request: Request, exc: PasswordHashingError):
        """Handle password hashing errors."""
        logger.error(f"Password hashing failed: {str(exc)}")
        return internal_error_response(
            request_id=getattr(request.state, "request_id", None)
        )
    
    @app.exception_handler(IntegrityError)
    async def integrity_error_handler(request: Request, exc: IntegrityError):
        """Handle database integrity constraint violations."""
        error_detail = str(exc.orig) if hasattr(exc, "orig") else str(exc)
        
        # Common patterns
        if "unique constraint" in error_detail.lower():
            return conflict_response(
                "Resource",
                "A resource with this identifier already exists",
                request_id=getattr(request.state, "request_id", None)
            )
        elif "foreign key constraint" in error_detail.lower():
            return error_response(
                status_code=400,
                error_code="REFERENCE_ERROR",
                message="Invalid reference to related resource",
                detail=error_detail,
                request_id=getattr(request.state, "request_id", None)
            )
        else:
            logger.error(f"Database integrity error: {error_detail}")
            return conflict_response(
                "Operation",
                error_detail,
                request_id=getattr(request.state, "request_id", None)
            )
    
    @app.exception_handler(OperationalError)
    async def operational_error_handler(request: Request, exc: OperationalError):
        """Handle database operational errors."""
        error_detail = str(exc.orig) if hasattr(exc, "orig") else str(exc)
        logger.error(f"Database operational error: {error_detail}")
        
        if "database is locked" in error_detail.lower():
            return error_response(
                status_code=503,
                error_code="DATABASE_LOCKED",
                message="Database is temporarily locked",
                detail="Please retry your request",
                request_id=getattr(request.state, "request_id", None)
            )
        elif "connection refused" in error_detail.lower():
            return service_unavailable_response(
                request_id=getattr(request.state, "request_id", None)
            )
        else:
            return service_unavailable_response(
                request_id=getattr(request.state, "request_id", None)
            )
    
    @app.exception_handler(ProgrammingError)
    async def programming_error_handler(request: Request, exc: ProgrammingError):
        """Handle database programming errors (SQL syntax, etc)."""
        error_detail = str(exc.orig) if hasattr(exc, "orig") else str(exc)
        logger.error(f"Database programming error: {error_detail}")
        return internal_error_response(
            request_id=getattr(request.state, "request_id", None)
        )
    
    @app.exception_handler(RateLimitExceeded)
    async def rate_limit_handler(request: Request, exc: RateLimitExceeded):
        """Handle rate limiting exceeded."""
        return rate_limit_response(
            retry_after=60,
            request_id=getattr(request.state, "request_id", None)
        )
    
    @app.exception_handler(Exception)
    async def general_exception_handler(request: Request, exc: Exception):
        """Catch-all for unexpected exceptions."""
        error_id = getattr(request.state, "request_id", "unknown")
        logger.exception(f"Unhandled exception (ID: {error_id}): {str(exc)}")
        
        return error_response(
            status_code=500,
            error_code="INTERNAL_ERROR",
            message="An unexpected error occurred",
            detail="Please contact support with the request ID",
            request_id=error_id,
            error_id=error_id
        )
