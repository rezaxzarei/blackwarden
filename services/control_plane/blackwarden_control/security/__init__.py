"""Control Plane authentication, RBAC, and rate-limiting controls."""

from blackwarden_control.security.auth import (
    ROLE_PERMISSIONS,
    AuthenticationError,
    AuthorizationError,
    AuthPrincipal,
    PasswordHasher,
    PermissionCode,
    SignedTokenService,
    authorize,
)
from blackwarden_control.security.rate_limit import (
    RateLimitExceededError,
    SlidingWindowRateLimiter,
)

__all__ = [
    "ROLE_PERMISSIONS",
    "AuthPrincipal",
    "AuthenticationError",
    "AuthorizationError",
    "PasswordHasher",
    "PermissionCode",
    "RateLimitExceededError",
    "SignedTokenService",
    "SlidingWindowRateLimiter",
    "authorize",
]
