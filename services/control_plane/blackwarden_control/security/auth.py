"""Authentication, Argon2id/scrypt password hashing, HS256 JWTs, and strict RBAC guards."""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import secrets
import time
from dataclasses import dataclass
from enum import StrEnum
from typing import Any
from uuid import UUID


class AuthenticationError(PermissionError):
    """Raised on invalid credentials, expired/tampered JWT, or revoked token."""


class AuthorizationError(PermissionError):
    """Raised on missing RBAC permission or cross-tenant access violation."""


class PermissionCode(StrEnum):
    """Server-side RBAC capability codes enforced on every Control Plane operation."""

    SERVERS_READ = "servers:read"
    FINDINGS_READ = "findings:read"
    FINDINGS_TRIAGE = "findings:triage"
    BASELINES_WRITE = "baselines:write"
    ALLOWLIST_WRITE = "allowlist:write"
    COLLECTOR_REGISTER = "collector:register"
    SNAPSHOT_INGEST = "snapshot:ingest"
    ADVISORIES_WRITE = "advisories:write"
    AUDIT_READ = "audit:read"
    USERS_MANAGE = "users:manage"


ROLE_PERMISSIONS: dict[str, frozenset[PermissionCode]] = {
    "admin": frozenset(PermissionCode),
    "security_engineer": frozenset(
        {
            PermissionCode.SERVERS_READ,
            PermissionCode.FINDINGS_READ,
            PermissionCode.FINDINGS_TRIAGE,
            PermissionCode.BASELINES_WRITE,
            PermissionCode.ALLOWLIST_WRITE,
            PermissionCode.COLLECTOR_REGISTER,
            PermissionCode.SNAPSHOT_INGEST,
            PermissionCode.ADVISORIES_WRITE,
            PermissionCode.AUDIT_READ,
        }
    ),
    "auditor": frozenset(
        {
            PermissionCode.SERVERS_READ,
            PermissionCode.FINDINGS_READ,
            PermissionCode.AUDIT_READ,
        }
    ),
    "viewer": frozenset(
        {
            PermissionCode.SERVERS_READ,
            PermissionCode.FINDINGS_READ,
        }
    ),
}


@dataclass(frozen=True, slots=True)
class AuthPrincipal:
    """Verified caller identity extracted from a signed access token."""

    user_id: UUID
    organization_id: UUID
    email: str
    role: str
    permissions: frozenset[PermissionCode]
    token_jti: str


def authorize(
    principal: AuthPrincipal,
    required_permission: PermissionCode,
    *,
    target_organization_id: UUID | None = None,
) -> None:
    """Enforce default-deny RBAC permission and mandatory tenant isolation."""
    if target_organization_id is not None and principal.organization_id != target_organization_id:
        raise AuthorizationError("Cross-tenant access denied")
    if required_permission not in principal.permissions:
        raise AuthorizationError(
            f"Role '{principal.role}' lacks required permission '{required_permission.value}'"
        )


class PasswordHasher:
    """Uses Argon2id (`argon2-cffi`) when available, falling back to hardened `hashlib.scrypt`."""

    def __init__(self) -> None:
        self._argon2: Any = None
        try:
            from argon2 import PasswordHasher as Argon2Hasher

            self._argon2 = Argon2Hasher()
        except ImportError:
            self._argon2 = None

    def hash_password(self, plaintext: str) -> str:
        """Hash a password with Argon2id (or scrypt fallback). Rejects short passwords."""
        if len(plaintext) < 12:
            raise ValueError("Operator passwords must be at least 12 characters long")
        if self._argon2 is not None:
            return str(self._argon2.hash(plaintext))
        salt = secrets.token_bytes(16)
        derived = hashlib.scrypt(
            plaintext.encode("utf-8"),
            salt=salt,
            n=16384,
            r=8,
            p=1,
            dklen=32,
        )
        return (
            f"$scrypt$n=16384,r=8,p=1$"
            f"{base64.urlsafe_b64encode(salt).decode('ascii')}$"
            f"{base64.urlsafe_b64encode(derived).decode('ascii')}"
        )

    def verify_password(self, plaintext: str, stored_hash: str) -> bool:
        """Verify plaintext password against stored Argon2id or scrypt hash."""
        if stored_hash.startswith("$argon2"):
            if self._argon2 is None:
                return False
            try:
                return bool(self._argon2.verify(stored_hash, plaintext))
            except Exception:
                return False

        if stored_hash.startswith("$scrypt$"):
            parts = stored_hash.split("$")
            if len(parts) != 5:
                return False
            try:
                salt = base64.urlsafe_b64decode(parts[3].encode("ascii"))
                expected = base64.urlsafe_b64decode(parts[4].encode("ascii"))
                derived = hashlib.scrypt(
                    plaintext.encode("utf-8"),
                    salt=salt,
                    n=16384,
                    r=8,
                    p=1,
                    dklen=len(expected),
                )
                return hmac.compare_digest(derived, expected)
            except Exception:
                return False

        return False


def _b64url_encode(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


def _b64url_decode(segment: str) -> bytes:
    padding = "=" * (-len(segment) % 4)
    return base64.urlsafe_b64decode((segment + padding).encode("ascii"))


class SignedTokenService:
    """RFC 7519 HS256 JWT issuer & verifier with revocation support (stdlib crypto)."""

    def __init__(
        self,
        *,
        signing_secret: str,
        issuer: str = "blackwarden-control-plane",
        ttl_seconds: int = 900,
    ) -> None:
        if len(signing_secret) < 16:
            raise ValueError("JWT signing_secret must be at least 16 characters")
        self._secret = signing_secret.encode("utf-8")
        self._issuer = issuer
        self._ttl_seconds = ttl_seconds
        self._revoked_jtis: set[str] = set()

    def issue_access_token(
        self,
        *,
        user_id: UUID,
        organization_id: UUID,
        email: str,
        role: str,
    ) -> str:
        """Mint a short-lived signed HS256 access token."""
        now = int(time.time())
        header = {"alg": "HS256", "typ": "JWT"}
        payload = {
            "iss": self._issuer,
            "sub": str(user_id),
            "org": str(organization_id),
            "email": email,
            "role": role,
            "jti": secrets.token_hex(16),
            "iat": now,
            "exp": now + self._ttl_seconds,
        }
        h_seg = _b64url_encode(json.dumps(header, separators=(",", ":")).encode("utf-8"))
        p_seg = _b64url_encode(json.dumps(payload, separators=(",", ":")).encode("utf-8"))
        signing_input = f"{h_seg}.{p_seg}".encode("ascii")
        sig = hmac.new(self._secret, signing_input, hashlib.sha256).digest()
        return f"{h_seg}.{p_seg}.{_b64url_encode(sig)}"

    def revoke_token_jti(self, jti: str) -> None:
        """Revoke a token ID immediately (e.g., on logout)."""
        self._revoked_jtis.add(jti)

    def verify_access_token(self, token: str) -> AuthPrincipal:
        """Verify JWT structure, algorithm, signature, issuer, expiry, and revocation."""
        parts = token.strip().split(".")
        if len(parts) != 3:
            raise AuthenticationError("Malformed access token")

        h_seg, p_seg, sig_seg = parts
        try:
            header = json.loads(_b64url_decode(h_seg))
            payload = json.loads(_b64url_decode(p_seg))
            provided_sig = _b64url_decode(sig_seg)
        except Exception as exc:
            raise AuthenticationError("Invalid access token encoding") from exc

        if header.get("alg") != "HS256":
            raise AuthenticationError("Unsupported JWT signing algorithm")

        expected_sig = hmac.new(
            self._secret,
            f"{h_seg}.{p_seg}".encode("ascii"),
            hashlib.sha256,
        ).digest()
        if not hmac.compare_digest(provided_sig, expected_sig):
            raise AuthenticationError("Invalid access token signature")

        if payload.get("iss") != self._issuer:
            raise AuthenticationError("Invalid token issuer")

        exp = payload.get("exp")
        if not isinstance(exp, int) or int(time.time()) >= exp:
            raise AuthenticationError("Access token expired")

        jti = str(payload.get("jti") or "")
        if not jti or jti in self._revoked_jtis:
            raise AuthenticationError("Access token has been revoked")

        role = str(payload.get("role") or "")
        if role not in ROLE_PERMISSIONS:
            raise AuthenticationError(f"Unknown RBAC role: {role!r}")

        try:
            user_id = UUID(str(payload["sub"]))
            org_id = UUID(str(payload["org"]))
        except Exception as exc:
            raise AuthenticationError("Invalid token subject/organization UUID") from exc

        return AuthPrincipal(
            user_id=user_id,
            organization_id=org_id,
            email=str(payload.get("email") or ""),
            role=role,
            permissions=ROLE_PERMISSIONS[role],
            token_jti=jti,
        )
