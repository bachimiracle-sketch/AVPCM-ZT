"""
src/services/password_service.py

Modern password hashing using Argon2id.
Handles password hashing, verification, and password policy enforcement.
"""

from argon2 import PasswordHasher
from argon2.exceptions import VerifyMismatchError, InvalidHash, VerificationError
import re
from typing import Tuple

# Initialize Argon2id hasher with recommended production settings
_hasher = PasswordHasher(
    time_cost=2,           # Number of iterations
    memory_cost=65536,     # Memory usage in KiB (~64MB)
    parallelism=4,         # Number of parallel threads
    hash_len=32,           # Hash length
    salt_len=16,           # Salt length
)


class PasswordValidationError(Exception):
    """Raised when password doesn't meet policy requirements."""
    pass


class PasswordHashingError(Exception):
    """Raised when password hashing fails."""
    pass


def hash_password(password: str) -> str:
    """
    Hash a password using Argon2id.
    
    Args:
        password: Plain text password
        
    Returns:
        Argon2id hash string
        
    Raises:
        PasswordHashingError: If hashing fails
    """
    try:
        return _hasher.hash(password)
    except Exception as e:
        raise PasswordHashingError(f"Failed to hash password: {str(e)}")


def verify_password(password: str, password_hash: str) -> bool:
    """
    Verify a password against its hash.
    
    Args:
        password: Plain text password
        password_hash: Argon2id hash to verify against
        
    Returns:
        True if password matches, False otherwise
    """
    try:
        _hasher.verify(password_hash, password)
        return True
    except (VerifyMismatchError, VerificationError, InvalidHash):
        return False


def validate_password_policy(password: str) -> Tuple[bool, str]:
    """
    Validate password against security policy.
    
    Requirements:
    - Minimum 12 characters
    - At least one uppercase letter
    - At least one lowercase letter
    - At least one digit
    - At least one special character (!@#$%^&*-)
    
    Args:
        password: Password to validate
        
    Returns:
        Tuple of (is_valid, error_message)
    """
    if len(password) < 12:
        return False, "Password must be at least 12 characters"
    
    if not re.search(r'[A-Z]', password):
        return False, "Password must contain at least one uppercase letter"
    
    if not re.search(r'[a-z]', password):
        return False, "Password must contain at least one lowercase letter"
    
    if not re.search(r'[0-9]', password):
        return False, "Password must contain at least one digit"
    
    if not re.search(r'[!@#$%^&*\-]', password):
        return False, "Password must contain at least one special character (!@#$%^&*-)"
    
    return True, ""


def enforce_password_policy(password: str) -> None:
    """
    Validate password against policy. Raises if invalid.
    
    Args:
        password: Password to validate
        
    Raises:
        PasswordValidationError: If password doesn't meet policy
    """
    is_valid, error_msg = validate_password_policy(password)
    if not is_valid:
        raise PasswordValidationError(error_msg)


def needs_rehash(password_hash: str) -> bool:
    """
    Check if a hash needs to be rehashed with current parameters.
    Useful for gradually upgrading old hashes.
    
    Args:
        password_hash: Hash to check
        
    Returns:
        True if hash should be regenerated
    """
    try:
        return _hasher.check_needs_rehash(password_hash)
    except Exception:
        return True
