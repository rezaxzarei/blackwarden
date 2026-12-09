"""Edge Collector configuration, target specifications, and local secret resolution.

Security invariant: Target BMC credentials are NEVER persisted in TargetSpec
serialization or sent to the Control Plane. They are resolved just-in-time inside
the isolated OOB enclave via a SecretProvider (env, file, or external Vault/KMS).
"""

from __future__ import annotations

import os
from dataclasses import dataclass
from pathlib import Path
from typing import Protocol
from uuid import UUID

from pydantic import BaseModel, ConfigDict, Field

from blackwarden_core.enums import AssetDomain, TlsPolicy, TransportProtocol, VendorType


@dataclass(frozen=True, slots=True)
class BmcCredential:
    """Ephemeral, in-memory read-only BMC credential (never serialized or logged)."""

    username: str
    password: str

    def __repr__(self) -> str:
        return f"BmcCredential(username={self.username!r}, password='[REDACTED]')"


class SecretProvider(Protocol):
    """Protocol for resolving collector-local read-only BMC credentials by reference."""

    def resolve(self, secret_ref: str) -> BmcCredential:
        """Resolve an opaque secret reference (e.g., `env://ILO_RO` or `vault://...`)."""


class EnvSecretProvider:
    """Resolves `env://<PREFIX>` references from `<PREFIX>_USER` and `<PREFIX>_PASS`."""

    def resolve(self, secret_ref: str) -> BmcCredential:
        if not secret_ref.startswith("env://"):
            raise ValueError(f"Unsupported secret reference scheme: {secret_ref}")
        prefix = secret_ref.removeprefix("env://").strip().upper()
        if not prefix or not all(ch.isalnum() or ch == "_" for ch in prefix):
            raise ValueError(f"Invalid env secret reference prefix: {secret_ref}")
        username = os.environ.get(f"{prefix}_USER")
        password = os.environ.get(f"{prefix}_PASS")
        if not username or not password:
            raise KeyError(
                f"Missing collector-local env vars '{prefix}_USER' and/or '{prefix}_PASS'"
            )
        return BmcCredential(username=username, password=password)


class StaticMapSecretProvider:
    """In-memory secret provider strictly for local Mock BMC Lab and automated tests."""

    def __init__(self, secrets: dict[str, BmcCredential]) -> None:
        self._secrets = dict(secrets)

    def resolve(self, secret_ref: str) -> BmcCredential:
        if secret_ref not in self._secrets:
            raise KeyError(f"Secret reference not found in local provider: {secret_ref}")
        return self._secrets[secret_ref]


class TargetSpec(BaseModel):
    """Non-secret connection specification for a single authorized BMC target."""

    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)

    management_address: str = Field(..., min_length=1, max_length=255)
    https_port: int = Field(default=443, ge=1, le=65535)
    http_port: int | None = Field(default=80, ge=1, le=65535)
    ssh_port: int | None = Field(default=22, ge=1, le=65535)
    ipmi_port: int | None = Field(default=623, ge=1, le=65535)
    enclave_name: str = Field(default="default-oob", min_length=1, max_length=128)
    asset_domain: AssetDomain = AssetDomain.COMPUTE_BMC
    transport_protocol: TransportProtocol = TransportProtocol.REDFISH
    vendor_hint: VendorType = VendorType.UNKNOWN
    tls_policy: TlsPolicy = TlsPolicy.STRICT_SYSTEM_CA
    pinned_cert_sha256: str | None = Field(default=None, min_length=64, max_length=64)
    secret_ref: str | None = Field(default=None, max_length=255)
    enable_ipmi_probe: bool = True
    enable_network_probe: bool = True
    is_synthetic_demo: bool = False


class CollectorConfig(BaseModel):
    """Runtime configuration for a stateless OOB Edge Collector."""

    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)

    organization_id: UUID
    collector_id: UUID
    enclave_name: str = Field(default="default-oob", min_length=1, max_length=128)
    allowlisted_cidrs: list[str] = Field(..., min_length=1)
    allow_loopback_for_lab: bool = False
    custom_ca_bundle_pem: str | None = None
    registry_dir: Path | None = None
    request_timeout_seconds: float = Field(default=8.0, gt=0.5, le=60.0)
    max_concurrent_targets: int = Field(default=4, ge=1, le=32)
    per_target_min_delay_seconds: float = Field(default=0.1, ge=0.0, le=10.0)
    circuit_breaker_failure_threshold: int = Field(default=3, ge=1, le=10)
    circuit_breaker_cooldown_seconds: float = Field(default=60.0, ge=1.0, le=3600.0)
