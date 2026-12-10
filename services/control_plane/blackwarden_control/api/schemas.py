"""Typed Pydantic v2 request/response DTOs for the Control Plane REST API."""

from __future__ import annotations

from datetime import datetime
from typing import Any
from uuid import UUID

from pydantic import BaseModel, ConfigDict, Field

from blackwarden_control.analytics.behavioral import AuthTelemetryEventContract
from blackwarden_control.engine.advisories import AdvisoryRecord
from blackwarden_core.enums import RemediationFormat


class ApiSchema(BaseModel):
    """Strict API boundary schema forbidding unexpected keys."""

    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)


class BootstrapRequest(ApiSchema):
    organization_name: str = Field(..., min_length=2, max_length=128)
    organization_slug: str = Field(..., min_length=2, max_length=64)
    admin_email: str = Field(..., min_length=3, max_length=255)
    admin_full_name: str = Field(..., min_length=2, max_length=128)
    admin_password: str = Field(..., min_length=12, max_length=256)


class BootstrapResponse(ApiSchema):
    organization_id: UUID
    admin_user_id: UUID
    access_token: str
    token_type: str = "bearer"  # noqa: S105


class LoginRequest(ApiSchema):
    organization_id: UUID | None = None
    email: str = Field(..., min_length=3, max_length=255)
    password: str = Field(..., min_length=1, max_length=256)


class TokenResponse(ApiSchema):
    access_token: str
    token_type: str = "bearer"  # noqa: S105


class UserCreateRequest(ApiSchema):
    email: str = Field(..., min_length=3, max_length=255)
    full_name: str = Field(..., min_length=2, max_length=128)
    role: str = Field(..., min_length=3, max_length=32)
    password: str = Field(..., min_length=12, max_length=256)


class UserUpdateRequest(ApiSchema):
    full_name: str | None = Field(default=None, min_length=2, max_length=128)
    role: str | None = Field(default=None, min_length=3, max_length=32)
    is_active: bool | None = None


class UserResponse(ApiSchema):
    id: UUID
    organization_id: UUID
    email: str
    full_name: str
    role: str
    is_active: bool
    created_at: datetime


class CurrentUserResponse(UserResponse):
    permissions: list[str]


class CollectorRegisterRequest(ApiSchema):
    name: str = Field(..., min_length=2, max_length=128)
    enclave_name: str = Field(..., min_length=2, max_length=128)
    signing_secret: str = Field(..., min_length=16, max_length=256)
    collector_id: UUID | None = None


class CollectorResponse(ApiSchema):
    id: UUID
    organization_id: UUID
    name: str
    enclave_name: str
    is_active: bool
    last_heartbeat_at: datetime | None


class BaselineCreateRequest(ApiSchema):
    name: str = Field(..., min_length=2, max_length=128)
    version: str = Field(..., min_length=1, max_length=32)
    vendor_scope: str | None = Field(default=None, max_length=32)
    expected_controls: dict[str, Any] = Field(..., min_length=1)


class BaselineResponse(ApiSchema):
    id: UUID
    name: str
    version: str
    vendor_scope: str | None
    expected_controls: dict[str, Any]
    is_active: bool


class AdvisorySyncRequest(ApiSchema):
    advisories: list[AdvisoryRecord] = Field(..., min_length=1)


class ServerSummaryResponse(ApiSchema):
    id: UUID
    management_address: str
    hostname: str | None
    enclave_name: str
    vendor: str
    asset_domain: str = "compute_bmc"
    device_role: str | None = None
    hardware_generation: str
    server_model: str | None
    firmware_version: str
    compatibility_tier: str
    latest_risk_score: float | None
    is_synthetic_demo: bool
    last_assessed_at: datetime | None


class RegistryProfileResponse(ApiSchema):
    profile_id: str
    manufacturer: str
    vendor: str
    asset_domain: str
    product_family: str
    hardware_generation: str
    default_compatibility_tier: str
    verification_status: str
    end_of_life: bool
    supported_protocols: list[str]
    available_security_features: list[str]
    advisory_sources: list[dict[str, Any]]


class IngestionSummaryResponse(ApiSchema):
    bundle_id: UUID
    organization_id: UUID
    collector_id: UUID
    devices_processed: int
    total_findings: int
    critical_findings: int
    drift_events_detected: int
    server_risk_scores: dict[str, float]


class AuditEventResponse(ApiSchema):
    id: UUID
    actor_type: str
    action: str
    resource_type: str
    resource_id: str | None
    details: dict[str, Any]
    prev_hash: str
    event_hash: str
    created_at: datetime


class AuthTelemetryIngestRequest(ApiSchema):
    events: list[AuthTelemetryEventContract] = Field(..., min_length=1)


class SyslogIngestRequest(ApiSchema):
    server_id: UUID
    lines: list[str] = Field(..., min_length=1)


class RemediationGenerateRequest(ApiSchema):
    server_id: UUID
    artifact_format: RemediationFormat = RemediationFormat.ANSIBLE_PLAYBOOK
