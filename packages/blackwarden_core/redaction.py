"""Centralized secret redaction utilities for logs, snapshots, and evidence payloads.

Ensures credentials, auth tokens, PEM private keys, SNMP community strings, and
sensitive query parameters are never persisted or emitted in structured logs.
"""

from __future__ import annotations

import re
from collections.abc import Mapping
from typing import Any

REDACTED_PLACEHOLDER = "[REDACTED]"

_SENSITIVE_KEY_TOKENS: frozenset[str] = frozenset(
    {
        "password",
        "passwd",
        "pwd",
        "secret",
        "token",
        "x-auth-token",
        "x_auth_token",
        "authorization",
        "api_key",
        "apikey",
        "private_key",
        "privatekey",
        "client_secret",
        "session_key",
        "cookie",
        "set-cookie",
        "snmp_community",
        "community_string",
        "passphrase",
        "credential",
        "credentials",
        "rakp_hash",
        "bind_password",
    }
)

_PEM_PRIVATE_KEY_RE = re.compile(
    r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z0-9 ]*PRIVATE KEY-----",
    re.MULTILINE,
)
_BEARER_RE = re.compile(r"(?i)\b(Bearer|Basic)\s+[A-Za-z0-9\-._~+/]+=*")
_URL_CRED_RE = re.compile(r"(?i)(https?://)([^:@/\s]+):([^@/\s]+)@")
_QUERY_SECRET_RE = re.compile(r"(?i)([?&](?:token|api_key|apikey|password|secret|auth)=)([^&\s]+)")


def is_sensitive_key(key: str) -> bool:
    """Return True if a dictionary key name likely holds a secret value."""
    normalized = key.strip().lower()
    if normalized in _SENSITIVE_KEY_TOKENS:
        return True
    return any(
        needle in normalized
        for needle in (
            "password",
            "passwd",
            "secret",
            "private_key",
            "auth_token",
            "x-auth-token",
            "api_key",
            "passphrase",
            "community_string",
        )
    )


def redact_string(value: str) -> str:
    """Scrub embedded secrets (PEM keys, Bearer/Basic auth, URL creds, secret query params)."""
    redacted = _PEM_PRIVATE_KEY_RE.sub(REDACTED_PLACEHOLDER, value)
    redacted = _BEARER_RE.sub(rf"\1 {REDACTED_PLACEHOLDER}", redacted)
    redacted = _URL_CRED_RE.sub(rf"\1\2:{REDACTED_PLACEHOLDER}@", redacted)
    redacted = _QUERY_SECRET_RE.sub(rf"\1{REDACTED_PLACEHOLDER}", redacted)
    return redacted


def redact_mapping(data: Mapping[str, Any]) -> dict[str, Any]:
    """Recursively sanitize a mapping for safe logging or evidence storage."""
    sanitized: dict[str, Any] = {}
    for raw_key, raw_value in data.items():
        key = str(raw_key)
        if is_sensitive_key(key):
            sanitized[key] = REDACTED_PLACEHOLDER
        else:
            sanitized[key] = redact_value(raw_value)
    return sanitized


def redact_value(value: Any) -> Any:
    """Recursively redact secrets from arbitrary nested Python structures."""
    if isinstance(value, str):
        return redact_string(value)
    if isinstance(value, Mapping):
        return redact_mapping(value)
    if isinstance(value, list):
        return [redact_value(item) for item in value]
    if isinstance(value, tuple):
        return [redact_value(item) for item in value]
    return value
