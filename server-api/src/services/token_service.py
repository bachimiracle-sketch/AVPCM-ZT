"""
src/services/token_service.py

JWT token management with refresh token support, expiration, and revocation.
"""

import jwt
import os
import uuid
from datetime import datetime, timedelta
from typing import Dict, Optional
from sqlalchemy import text

# Token configuration
SECRET_KEY = os.getenv("JWT_SECRET_KEY", "change-me-in-production-use-strong-key")
ACCESS_TOKEN_TTL_MINUTES = int(os.getenv("ACCESS_TOKEN_TTL_MINUTES", "15"))
REFRESH_TOKEN_TTL_DAYS = int(os.getenv("REFRESH_TOKEN_TTL_DAYS", "30"))
ALGORITHM = "HS256"


class TokenGenerationError(Exception):
    """Raised when token generation fails."""
    pass


class TokenVerificationError(Exception):
    """Raised when token verification fails."""
    pass


def create_access_token(user_id: str, username: str, role: str, group_id: Optional[str] = None, tenant_id: Optional[str] = None) -> str:
    """
    Create a short-lived access token.
    
    Args:
        user_id: User ID
        username: Username
        role: User role (SUPER_ADMIN, NETWORK_ADMIN)
        group_id: Optional organization group ID
        tenant_id: Optional tenant ID (for multi-tenancy)
        
    Returns:
        JWT access token
    """
    try:
        now = datetime.utcnow()
        expires_at = now + timedelta(minutes=ACCESS_TOKEN_TTL_MINUTES)
        
        payload = {
            "user_id": user_id,
            "username": username,
            "role": role,
            "group_id": group_id,
            "tenant_id": tenant_id or "default",
            "token_type": "access",
            "iat": now,
            "exp": expires_at,
        }
        
        token = jwt.encode(payload, SECRET_KEY, algorithm=ALGORITHM)
        return token
    except Exception as e:
        raise TokenGenerationError(f"Failed to generate access token: {str(e)}")


def create_refresh_token(user_id: str) -> str:
    """
    Create a long-lived refresh token.
    
    Args:
        user_id: User ID
        
    Returns:
        JWT refresh token
    """
    try:
        now = datetime.utcnow()
        expires_at = now + timedelta(days=REFRESH_TOKEN_TTL_DAYS)
        
        payload = {
            "user_id": user_id,
            "token_type": "refresh",
            "jti": str(uuid.uuid4()),  # JWT ID for revocation tracking
            "iat": now,
            "exp": expires_at,
        }
        
        token = jwt.encode(payload, SECRET_KEY, algorithm=ALGORITHM)
        return token
    except Exception as e:
        raise TokenGenerationError(f"Failed to generate refresh token: {str(e)}")


def verify_token(token: str, token_type: str = "access") -> Dict:
    """
    Verify and decode a JWT token.
    
    Args:
        token: JWT token to verify
        token_type: Expected token type ("access" or "refresh")
        
    Returns:
        Decoded token payload
        
    Raises:
        TokenVerificationError: If token is invalid or expired
    """
    try:
        payload = jwt.decode(token, SECRET_KEY, algorithms=[ALGORITHM])
        
        # Verify token type matches expectation
        if payload.get("token_type") != token_type:
            raise TokenVerificationError(f"Expected {token_type} token, got {payload.get('token_type')}")
        
        return payload
    except jwt.ExpiredSignatureError:
        raise TokenVerificationError("Token has expired")
    except jwt.InvalidTokenError as e:
        raise TokenVerificationError(f"Invalid token: {str(e)}")
    except Exception as e:
        raise TokenVerificationError(f"Token verification failed: {str(e)}")


def revoke_refresh_token(db, jti: str, user_id: str) -> bool:
    """
    Revoke a refresh token by storing its JTI in revocation list.
    
    Args:
        db: Database session
        jti: JWT ID to revoke
        user_id: User ID for audit trail
        
    Returns:
        True if revoked successfully
    """
    try:
        db.execute(text("""
            INSERT INTO revoked_tokens (jti, user_id, revoked_at)
            VALUES (:jti, :uid, :now)
        """), {
            "jti": jti,
            "uid": user_id,
            "now": datetime.utcnow().isoformat(),
        })
        db.commit()
        return True
    except Exception as e:
        print(f"[token] Failed to revoke token: {str(e)}")
        return False


def is_token_revoked(db, jti: str) -> bool:
    """
    Check if a refresh token has been revoked.
    
    Args:
        db: Database session
        jti: JWT ID to check
        
    Returns:
        True if token is revoked, False otherwise
    """
    try:
        result = db.execute(text("""
            SELECT 1 FROM revoked_tokens WHERE jti = :jti
        """), {"jti": jti}).fetchone()
        return result is not None
    except Exception as e:
        print(f"[token] Failed to check revocation status: {str(e)}")
        return False


def create_device_token(device_id: str, ttl_days: int = 365) -> str:
    """
    Create a device authentication token for agent communication.
    
    Args:
        device_id: Device ID
        ttl_days: Time to live in days
        
    Returns:
        JWT device token
    """
    try:
        now = datetime.utcnow()
        expires_at = now + timedelta(days=ttl_days)
        
        payload = {
            "device_id": device_id,
            "token_type": "device",
            "iat": now,
            "exp": expires_at,
        }
        
        token = jwt.encode(payload, SECRET_KEY, algorithm=ALGORITHM)
        return token
    except Exception as e:
        raise TokenGenerationError(f"Failed to generate device token: {str(e)}")


def verify_device_token(token: str) -> Dict:
    """
    Verify a device authentication token.
    
    Args:
        token: JWT token to verify
        
    Returns:
        Decoded token payload
        
    Raises:
        TokenVerificationError: If token is invalid
    """
    try:
        payload = jwt.decode(token, SECRET_KEY, algorithms=[ALGORITHM])
        
        if payload.get("token_type") != "device":
            raise TokenVerificationError("Invalid device token")
        
        return payload
    except jwt.ExpiredSignatureError:
        raise TokenVerificationError("Device token has expired")
    except jwt.InvalidTokenError as e:
        raise TokenVerificationError(f"Invalid device token: {str(e)}")
