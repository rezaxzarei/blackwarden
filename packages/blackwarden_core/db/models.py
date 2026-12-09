"""SQLAlchemy 2.0 ORM models for Blackwarden Control Plane.

Security invariant: The Control Plane database intentionally contains ZERO columns
for target BMC passwords, SNMP community strings, or private keys. Target credentials
remain strictly inside the isolated OOB enclave (Vault / KMS / mTLS / collector-local).
"""

from __future__ import annotations

import hashlib
import json
from datetime import datetime
from typing import Any
from uuid import UUID

from sqlalchemy import (
    Boolean,
    CheckConstraint,
    DateTime,
    Float,
    ForeignKey,
    Index,
    Integer,
    String,
    Text,
    UniqueConstraint,
    Uuid,
)
from sqlalchemy.orm import Mapped, mapped_column, relationship

from blackwarden_core.db.base import (
    Base,
    JSONBType,
    TimestampMixin,
    UUIDPrimaryKeyMixin,
    utcnow,
)
from blackwarden_core.enums import (
    CompatibilityTier,
    DetectionMethod,
    FindingStatus,
    OutlierCategory,
    RemediationFormat,
    RemediationStatus,
    Severity,
    TlsPolicy,
    VendorType,
    VerificationStatus,
)

# ---------------------------------------------------------------------------
# 1. Multi-Tenancy, Identity & RBAC
# ---------------------------------------------------------------------------


class Organization(UUIDPrimaryKeyMixin, TimestampMixin, Base):
    """Tenant / enterprise security boundary."""

    __tablename__ = "organizations"

    name: Mapped[str] = mapped_column(String(128), nullable=False)
    slug: Mapped[str] = mapped_column(String(64), nullable=False, unique=True)
    is_active: Mapped[bool] = mapped_column(Boolean, default=True, nullable=False)
    demo_mode_enabled: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)

    users: Mapped[list[User]] = relationship(back_populates="organization", cascade="all, delete")
    roles: Mapped[list[Role]] = relationship(back_populates="organization", cascade="all, delete")
    collectors: Mapped[list[EdgeCollector]] = relationship(
        back_populates="organization", cascade="all, delete"
    )
    servers: Mapped[list[Server]] = relationship(
        back_populates="organization", cascade="all, delete"
    )


class Role(UUIDPrimaryKeyMixin, TimestampMixin, Base):
    """Tenant-scoped RBAC role (e.g., admin, security_engineer, auditor, viewer)."""

    __tablename__ = "roles"
    __table_args__ = (UniqueConstraint("organization_id", "name"),)

    organization_id: Mapped[UUID] = mapped_column(
        Uuid(as_uuid=True), ForeignKey("organizations.id", ondelete="CASCADE"), nullable=False
    )
    name: Mapped[str] = mapped_column(String(64), nullable=False)
    description: Mapped[str] = mapped_column(String(255), default="", nullable=False)
    is_system_role: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)

    organization: Mapped[Organization] = relationship(back_populates="roles")
    users: Mapped[list[User]] = relationship(back_populates="role")
    role_permissions: Mapped[list[RolePermission]] = relationship(
        back_populates="role", cascade="all, delete-orphan"
    )


class Permission(UUIDPrimaryKeyMixin, Base):
    """Global catalog of fine-grained authorization permissions."""

    __tablename__ = "permissions"

    code: Mapped[str] = mapped_column(String(64), nullable=False, unique=True)
    description: Mapped[str] = mapped_column(String(255), nullable=False)

    role_permissions: Mapped[list[RolePermission]] = relationship(
        back_populates="permission", cascade="all, delete-orphan"
    )


class RolePermission(Base):
    """Many-to-many join binding roles to permissions."""

    __tablename__ = "role_permissions"

    role_id: Mapped[UUID] = mapped_column(
        Uuid(as_uuid=True), ForeignKey("roles.id", ondelete="CASCADE"), primary_key=True
    )
    permission_id: Mapped[UUID] = mapped_column(
        Uuid(as_uuid=True), ForeignKey("permissions.id", ondelete="CASCADE"), primary_key=True
    )

    role: Mapped[Role] = relationship(back_populates="role_permissions")
    permission: Mapped[Permission] = relationship(back_populates="role_permissions")


class User(UUIDPrimaryKeyMixin, TimestampMixin, Base):
    """Platform operator account (Argon2id password hash or OIDC subject)."""

    __tablename__ = "users"
    __table_args__ = (UniqueConstraint("organization_id", "email"),)

    organization_id: Mapped[UUID] = mapped_column(
        Uuid(as_uuid=True), ForeignKey("organizations.id", ondelete="CASCADE"), nullable=False
    )
    role_id: Mapped[UUID] = mapped_column(
        Uuid(as_uuid=True), ForeignKey("roles.id", ondelete="RESTRICT"), nullable=False
    )
    email: Mapped[str] = mapped_column(String(255), nullable=False)
    full_name: Mapped[str] = mapped_column(String(128), nullable=False)
    password_hash: Mapped[str | None] = mapped_column(String(255), nullable=True)
    oidc_subject: Mapped[str | None] = mapped_column(String(255), nullable=True)
    mfa_enabled: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    is_active: Mapped[bool] = mapped_column(Boolean, default=True, nullable=False)
    last_login_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)

    organization: Mapped[Organization] = relationship(back_populates="users")
    role: Mapped[Role] = relationship(back_populates="users")


# ---------------------------------------------------------------------------
# 2. OOB Enclave Infrastructure, Trust Stores & SSRF Allowlists
# ---------------------------------------------------------------------------


class EdgeCollector(UUIDPrimaryKeyMixin, TimestampMixin, Base):
    """Registered stateless Edge Collector operating inside an isolated OOB enclave."""

    __tablename__ = "edge_collectors"
    __table_args__ = (UniqueConstraint("organization_id", "name"),)

    organization_id: Mapped[UUID] = mapped_column(
        Uuid(as_uuid=True), ForeignKey("organizations.id", ondelete="CASCADE"), nullable=False
    )
    name: Mapped[str] = mapped_column(String(128), nullable=False)
    enclave_name: Mapped[str] = mapped_column(String(128), nullable=False)
    auth_token_hash: Mapped[str] = mapped_column(String(128), nullable=False)
    signing_key_fingerprint: Mapped[str | None] = mapped_column(String(128), nullable=True)
    air_gapped_mode: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    is_active: Mapped[bool] = mapped_column(Boolean, default=True, nullable=False)
    collector_version: Mapped[str | None] = mapped_column(String(32), nullable=True)
    last_heartbeat_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True), nullable=True
    )

    organization: Mapped[Organization] = relationship(back_populates="collectors")
    servers: Mapped[list[Server]] = relationship(back_populates="collector")


class TrustedCA(UUIDPrimaryKeyMixin, TimestampMixin, Base):
    """Per-organization custom corporate PKI CA certificate (public cert only)."""

    __tablename__ = "trusted_cas"
    __table_args__ = (UniqueConstraint("organization_id", "fingerprint_sha256"),)

    organization_id: Mapped[UUID] = mapped_column(
        Uuid(as_uuid=True), ForeignKey("organizations.id", ondelete="CASCADE"), nullable=False
    )
    name: Mapped[str] = mapped_column(String(128), nullable=False)
    subject_cn: Mapped[str] = mapped_column(String(255), nullable=False)
    fingerprint_sha256: Mapped[str] = mapped_column(String(64), nullable=False)
    certificate_pem: Mapped[str] = mapped_column(Text, nullable=False)
    not_after: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    is_active: Mapped[bool] = mapped_column(Boolean, default=True, nullable=False)


class TargetAllowlist(UUIDPrimaryKeyMixin, TimestampMixin, Base):
    """Authorized OOB CIDR ranges or host patterns (SSRF & scope boundary guard)."""

    __tablename__ = "target_allowlists"
    __table_args__ = (Index("ix_target_allowlists_org_active", "organization_id", "is_active"),)

    organization_id: Mapped[UUID] = mapped_column(
        Uuid(as_uuid=True), ForeignKey("organizations.id", ondelete="CASCADE"), nullable=False
    )
    enclave_name: Mapped[str] = mapped_column(String(128), nullable=False)
    cidr_or_host: Mapped[str] = mapped_column(String(128), nullable=False)
    description: Mapped[str] = mapped_column(String(255), default="", nullable=False)
    is_active: Mapped[bool] = mapped_column(Boolean, default=True, nullable=False)
    approved_by_user_id: Mapped[UUID | None] = mapped_column(
        Uuid(as_uuid=True), ForeignKey("users.id", ondelete="SET NULL"), nullable=True
    )


# ---------------------------------------------------------------------------
# 3. Vendor Compatibility Registry & Server Inventory
# ---------------------------------------------------------------------------


class VendorProfile(UUIDPrimaryKeyMixin, TimestampMixin, Base):
    """Normalized vendor hardware generation record synchronized from YAML registry."""

    __tablename__ = "vendor_profiles"
    __table_args__ = (UniqueConstraint("vendor", "product_family", "hardware_generation"),)

    profile_id: Mapped[str] = mapped_column(String(128), nullable=False, unique=True)
    manufacturer: Mapped[str] = mapped_column(String(128), nullable=False)
    vendor: Mapped[str] = mapped_column(
        String(32), default=VendorType.GENERIC_REDFISH.value, nullable=False
    )
    product_family: Mapped[str] = mapped_column(String(128), nullable=False)
    hardware_generation: Mapped[str] = mapped_column(String(64), nullable=False)
    default_compatibility_tier: Mapped[str] = mapped_column(
        String(32), default=CompatibilityTier.EXPERIMENTAL.value, nullable=False
    )
    advisory_sources: Mapped[list[dict[str, Any]]] = mapped_column(
        JSONBType, default=list, nullable=False
    )

    firmware_releases: Mapped[list[FirmwareRelease]] = relationship(
        back_populates="vendor_profile", cascade="all, delete-orphan"
    )
    servers: Mapped[list[Server]] = relationship(back_populates="vendor_profile")


class FirmwareRelease(UUIDPrimaryKeyMixin, TimestampMixin, Base):
    """Known firmware version metadata and lifecycle tracking."""

    __tablename__ = "firmware_releases"
    __table_args__ = (UniqueConstraint("vendor_profile_id", "version"),)

    vendor_profile_id: Mapped[UUID] = mapped_column(
        Uuid(as_uuid=True), ForeignKey("vendor_profiles.id", ondelete="CASCADE"), nullable=False
    )
    version: Mapped[str] = mapped_column(String(64), nullable=False)
    release_date: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    end_of_life: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    end_of_life_date: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True), nullable=True
    )
    compatibility_tier: Mapped[str] = mapped_column(
        String(32), default=CompatibilityTier.EXPERIMENTAL.value, nullable=False
    )
    verification_status: Mapped[str] = mapped_column(
        String(32), default=VerificationStatus.DOCUMENTED_UNVERIFIED.value, nullable=False
    )
    supported_protocols: Mapped[list[str]] = mapped_column(JSONBType, default=list, nullable=False)
    available_security_features: Mapped[list[str]] = mapped_column(
        JSONBType, default=list, nullable=False
    )
    known_limitations: Mapped[list[str]] = mapped_column(JSONBType, default=list, nullable=False)

    vendor_profile: Mapped[VendorProfile] = relationship(back_populates="firmware_releases")
    servers: Mapped[list[Server]] = relationship(back_populates="firmware_release")


class Server(UUIDPrimaryKeyMixin, TimestampMixin, Base):
    """Managed BMC endpoint. Intentionally holds ZERO BMC credentials or private keys."""

    __tablename__ = "servers"
    __table_args__ = (
        UniqueConstraint("organization_id", "management_address"),
        Index("ix_servers_org_enclave_vendor", "organization_id", "enclave_name", "vendor"),
    )

    organization_id: Mapped[UUID] = mapped_column(
        Uuid(as_uuid=True), ForeignKey("organizations.id", ondelete="CASCADE"), nullable=False
    )
    collector_id: Mapped[UUID | None] = mapped_column(
        Uuid(as_uuid=True), ForeignKey("edge_collectors.id", ondelete="SET NULL"), nullable=True
    )
    vendor_profile_id: Mapped[UUID | None] = mapped_column(
        Uuid(as_uuid=True), ForeignKey("vendor_profiles.id", ondelete="SET NULL"), nullable=True
    )
    firmware_release_id: Mapped[UUID | None] = mapped_column(
        Uuid(as_uuid=True), ForeignKey("firmware_releases.id", ondelete="SET NULL"), nullable=True
    )

    hostname: Mapped[str | None] = mapped_column(String(255), nullable=True)
    management_address: Mapped[str] = mapped_column(String(255), nullable=False)
    enclave_name: Mapped[str] = mapped_column(String(128), default="default-oob", nullable=False)
    environment: Mapped[str] = mapped_column(String(64), default="production", nullable=False)
    peer_group_label: Mapped[str | None] = mapped_column(String(128), nullable=True)

    vendor: Mapped[str] = mapped_column(
        String(32), default=VendorType.UNKNOWN.value, nullable=False
    )
    hardware_generation: Mapped[str | None] = mapped_column(String(64), nullable=True)
    server_model: Mapped[str | None] = mapped_column(String(128), nullable=True)
    serial_number: Mapped[str | None] = mapped_column(String(128), nullable=True)
    firmware_version: Mapped[str | None] = mapped_column(String(64), nullable=True)
    compatibility_tier: Mapped[str] = mapped_column(
        String(32), default=CompatibilityTier.EXPERIMENTAL.value, nullable=False
    )

    # TLS & external secret pointer metadata (non-secret references only)
    tls_policy: Mapped[str] = mapped_column(
        String(32), default=TlsPolicy.STRICT_SYSTEM_CA.value, nullable=False
    )
    pinned_cert_sha256: Mapped[str | None] = mapped_column(String(64), nullable=True)
    external_secret_ref: Mapped[str | None] = mapped_column(String(255), nullable=True)

    latest_risk_score: Mapped[float | None] = mapped_column(Float, nullable=True)
    is_synthetic_demo: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    last_assessed_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True), nullable=True
    )

    organization: Mapped[Organization] = relationship(back_populates="servers")
    collector: Mapped[EdgeCollector | None] = relationship(back_populates="servers")
    vendor_profile: Mapped[VendorProfile | None] = relationship(back_populates="servers")
    firmware_release: Mapped[FirmwareRelease | None] = relationship(back_populates="servers")
    snapshots: Mapped[list[PostureSnapshot]] = relationship(
        back_populates="server", cascade="all, delete-orphan"
    )
    assessments: Mapped[list[Assessment]] = relationship(
        back_populates="server", cascade="all, delete-orphan"
    )
    findings: Mapped[list[Finding]] = relationship(
        back_populates="server", cascade="all, delete-orphan"
    )


# ---------------------------------------------------------------------------
# 4. Posture Snapshots, Assessments, Findings & Advisories
# ---------------------------------------------------------------------------


class PostureSnapshot(UUIDPrimaryKeyMixin, Base):
    """Immutable normalized CanonicalBmcPosture snapshot."""

    __tablename__ = "posture_snapshots"
    __table_args__ = (Index("ix_posture_snapshots_server_collected", "server_id", "collected_at"),)

    organization_id: Mapped[UUID] = mapped_column(
        Uuid(as_uuid=True), ForeignKey("organizations.id", ondelete="CASCADE"), nullable=False
    )
    server_id: Mapped[UUID] = mapped_column(
        Uuid(as_uuid=True), ForeignKey("servers.id", ondelete="CASCADE"), nullable=False
    )
    collector_id: Mapped[UUID | None] = mapped_column(
        Uuid(as_uuid=True), ForeignKey("edge_collectors.id", ondelete="SET NULL"), nullable=True
    )
    schema_version: Mapped[str] = mapped_column(String(32), nullable=False)
    payload_sha256: Mapped[str] = mapped_column(String(64), nullable=False)
    posture_payload: Mapped[dict[str, Any]] = mapped_column(JSONBType, nullable=False)
    collected_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    ingested_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=utcnow, nullable=False
    )

    server: Mapped[Server] = relationship(back_populates="snapshots")
    assessments: Mapped[list[Assessment]] = relationship(back_populates="snapshot")


class Advisory(UUIDPrimaryKeyMixin, TimestampMixin, Base):
    """Synced CVE / CISA KEV / Vendor CSAF security advisory catalog."""

    __tablename__ = "advisories"
    __table_args__ = (Index("ix_advisories_kev_severity", "in_cisa_kev", "severity"),)

    cve_id: Mapped[str] = mapped_column(String(32), nullable=False, unique=True)
    source: Mapped[str] = mapped_column(String(64), nullable=False)
    title: Mapped[str] = mapped_column(String(255), nullable=False)
    description: Mapped[str] = mapped_column(Text, nullable=False)
    severity: Mapped[str] = mapped_column(String(32), default=Severity.MEDIUM.value, nullable=False)
    cvss_v3_score: Mapped[float | None] = mapped_column(Float, nullable=True)
    in_cisa_kev: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    affected_cpes: Mapped[list[str]] = mapped_column(JSONBType, default=list, nullable=False)
    references: Mapped[list[str]] = mapped_column(JSONBType, default=list, nullable=False)
    published_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)


class Assessment(UUIDPrimaryKeyMixin, Base):
    """Evaluation run over a PostureSnapshot producing deterministic risk & findings."""

    __tablename__ = "assessments"
    __table_args__ = (
        CheckConstraint("overall_risk_score >= 0.0 AND overall_risk_score <= 100.0", name="risk"),
        Index("ix_assessments_org_server_started", "organization_id", "server_id", "started_at"),
    )

    organization_id: Mapped[UUID] = mapped_column(
        Uuid(as_uuid=True), ForeignKey("organizations.id", ondelete="CASCADE"), nullable=False
    )
    server_id: Mapped[UUID] = mapped_column(
        Uuid(as_uuid=True), ForeignKey("servers.id", ondelete="CASCADE"), nullable=False
    )
    snapshot_id: Mapped[UUID] = mapped_column(
        Uuid(as_uuid=True), ForeignKey("posture_snapshots.id", ondelete="CASCADE"), nullable=False
    )
    engine_version: Mapped[str] = mapped_column(String(32), nullable=False)
    overall_risk_score: Mapped[float] = mapped_column(Float, nullable=False)
    risk_breakdown: Mapped[dict[str, Any]] = mapped_column(JSONBType, nullable=False)
    checks_executed: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    findings_count: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    started_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=utcnow, nullable=False
    )
    completed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)

    server: Mapped[Server] = relationship(back_populates="assessments")
    snapshot: Mapped[PostureSnapshot] = relationship(back_populates="assessments")
    findings: Mapped[list[Finding]] = relationship(
        back_populates="assessment", cascade="all, delete-orphan"
    )


class Finding(UUIDPrimaryKeyMixin, TimestampMixin, Base):
    """Deterministic security finding (policy rule, CVE match, or passive probe)."""

    __tablename__ = "findings"
    __table_args__ = (
        CheckConstraint("confidence_score >= 0.0 AND confidence_score <= 1.0", name="confidence"),
        Index("ix_findings_org_severity_status", "organization_id", "severity", "status"),
        Index("ix_findings_server_rule", "server_id", "rule_id"),
    )

    organization_id: Mapped[UUID] = mapped_column(
        Uuid(as_uuid=True), ForeignKey("organizations.id", ondelete="CASCADE"), nullable=False
    )
    server_id: Mapped[UUID] = mapped_column(
        Uuid(as_uuid=True), ForeignKey("servers.id", ondelete="CASCADE"), nullable=False
    )
    assessment_id: Mapped[UUID] = mapped_column(
        Uuid(as_uuid=True), ForeignKey("assessments.id", ondelete="CASCADE"), nullable=False
    )
    advisory_id: Mapped[UUID | None] = mapped_column(
        Uuid(as_uuid=True), ForeignKey("advisories.id", ondelete="SET NULL"), nullable=True
    )

    rule_id: Mapped[str] = mapped_column(String(128), nullable=False)
    title: Mapped[str] = mapped_column(String(255), nullable=False)
    severity: Mapped[str] = mapped_column(String(32), nullable=False)
    status: Mapped[str] = mapped_column(
        String(32), default=FindingStatus.OPEN.value, nullable=False
    )
    detection_method: Mapped[str] = mapped_column(
        String(32), default=DetectionMethod.DETERMINISTIC_RULE.value, nullable=False
    )
    evidence: Mapped[dict[str, Any]] = mapped_column(JSONBType, default=dict, nullable=False)
    security_impact: Mapped[str] = mapped_column(Text, nullable=False)
    remediation_recommendation: Mapped[str] = mapped_column(Text, nullable=False)
    references: Mapped[list[str]] = mapped_column(JSONBType, default=list, nullable=False)
    compliance_mappings: Mapped[list[str]] = mapped_column(JSONBType, default=list, nullable=False)
    confidence_score: Mapped[float] = mapped_column(Float, nullable=False)
    first_seen_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=utcnow, nullable=False
    )
    last_seen_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=utcnow, nullable=False
    )

    server: Mapped[Server] = relationship(back_populates="findings")
    assessment: Mapped[Assessment] = relationship(back_populates="findings")


# ---------------------------------------------------------------------------
# 5. Baselines, Drift, Telemetry, ML Outliers, Remediation & Audit Trail
# ---------------------------------------------------------------------------


class ConfigurationBaseline(UUIDPrimaryKeyMixin, TimestampMixin, Base):
    """Approved canonical security baseline for deterministic drift detection."""

    __tablename__ = "configuration_baselines"
    __table_args__ = (UniqueConstraint("organization_id", "name", "version"),)

    organization_id: Mapped[UUID] = mapped_column(
        Uuid(as_uuid=True), ForeignKey("organizations.id", ondelete="CASCADE"), nullable=False
    )
    name: Mapped[str] = mapped_column(String(128), nullable=False)
    version: Mapped[str] = mapped_column(String(32), nullable=False)
    vendor_scope: Mapped[str | None] = mapped_column(String(32), nullable=True)
    environment_scope: Mapped[str | None] = mapped_column(String(64), nullable=True)
    expected_controls: Mapped[dict[str, Any]] = mapped_column(JSONBType, nullable=False)
    is_active: Mapped[bool] = mapped_column(Boolean, default=True, nullable=False)
    approved_by_user_id: Mapped[UUID | None] = mapped_column(
        Uuid(as_uuid=True), ForeignKey("users.id", ondelete="SET NULL"), nullable=True
    )


class DriftEvent(UUIDPrimaryKeyMixin, Base):
    """Deterministic configuration diff between baseline/prior state and current snapshot."""

    __tablename__ = "drift_events"
    __table_args__ = (
        Index("ix_drift_events_org_server_detected", "organization_id", "server_id", "detected_at"),
    )

    organization_id: Mapped[UUID] = mapped_column(
        Uuid(as_uuid=True), ForeignKey("organizations.id", ondelete="CASCADE"), nullable=False
    )
    server_id: Mapped[UUID] = mapped_column(
        Uuid(as_uuid=True), ForeignKey("servers.id", ondelete="CASCADE"), nullable=False
    )
    baseline_id: Mapped[UUID | None] = mapped_column(
        Uuid(as_uuid=True),
        ForeignKey("configuration_baselines.id", ondelete="SET NULL"),
        nullable=True,
    )
    previous_snapshot_id: Mapped[UUID | None] = mapped_column(
        Uuid(as_uuid=True), ForeignKey("posture_snapshots.id", ondelete="SET NULL"), nullable=True
    )
    current_snapshot_id: Mapped[UUID] = mapped_column(
        Uuid(as_uuid=True), ForeignKey("posture_snapshots.id", ondelete="CASCADE"), nullable=False
    )
    max_severity: Mapped[str] = mapped_column(String(32), nullable=False)
    diff_summary: Mapped[list[dict[str, Any]]] = mapped_column(JSONBType, nullable=False)
    detected_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=utcnow, nullable=False
    )


class AuthTelemetryEvent(UUIDPrimaryKeyMixin, Base):
    """Normalized Syslog / Redfish EventService / SEL authentication telemetry event."""

    __tablename__ = "auth_telemetry_events"
    __table_args__ = (
        Index(
            "ix_auth_telemetry_org_server_occurred",
            "organization_id",
            "server_id",
            "occurred_at",
        ),
    )

    organization_id: Mapped[UUID] = mapped_column(
        Uuid(as_uuid=True), ForeignKey("organizations.id", ondelete="CASCADE"), nullable=False
    )
    server_id: Mapped[UUID] = mapped_column(
        Uuid(as_uuid=True), ForeignKey("servers.id", ondelete="CASCADE"), nullable=False
    )
    source_protocol: Mapped[str] = mapped_column(String(32), nullable=False)
    event_type: Mapped[str] = mapped_column(String(64), nullable=False)
    username: Mapped[str | None] = mapped_column(String(128), nullable=True)
    source_ip: Mapped[str | None] = mapped_column(String(64), nullable=True)
    succeeded: Mapped[bool] = mapped_column(Boolean, nullable=False)
    raw_metadata: Mapped[dict[str, Any]] = mapped_column(JSONBType, default=dict, nullable=False)
    occurred_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    ingested_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=utcnow, nullable=False
    )


class MlOutlierReport(UUIDPrimaryKeyMixin, Base):
    """Unsupervised fleet peer-group & behavioral outlier report (NOT a confirmed finding)."""

    __tablename__ = "ml_outlier_reports"
    __table_args__ = (
        CheckConstraint("anomaly_score >= 0.0 AND anomaly_score <= 1.0", name="anomaly_score"),
        Index(
            "ix_ml_outliers_org_server_generated",
            "organization_id",
            "server_id",
            "generated_at",
        ),
    )

    organization_id: Mapped[UUID] = mapped_column(
        Uuid(as_uuid=True), ForeignKey("organizations.id", ondelete="CASCADE"), nullable=False
    )
    server_id: Mapped[UUID] = mapped_column(
        Uuid(as_uuid=True), ForeignKey("servers.id", ondelete="CASCADE"), nullable=False
    )
    category: Mapped[str] = mapped_column(
        String(64), default=OutlierCategory.PEER_GROUP_CONFIG_OUTLIER.value, nullable=False
    )
    model_name: Mapped[str] = mapped_column(String(128), nullable=False)
    model_version: Mapped[str] = mapped_column(String(64), nullable=False)
    peer_group_label: Mapped[str | None] = mapped_column(String(128), nullable=True)
    peer_group_size: Mapped[int | None] = mapped_column(Integer, nullable=True)
    anomaly_score: Mapped[float] = mapped_column(Float, nullable=False)
    is_outlier: Mapped[bool] = mapped_column(Boolean, nullable=False)
    feature_attributions: Mapped[list[dict[str, Any]]] = mapped_column(
        JSONBType, default=list, nullable=False
    )
    generated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=utcnow, nullable=False
    )


class RemediationPlan(UUIDPrimaryKeyMixin, TimestampMixin, Base):
    """Prioritized hardening plan & exportable Remediation-as-Code artifact."""

    __tablename__ = "remediation_plans"
    __table_args__ = (
        Index("ix_remediation_plans_org_server_status", "organization_id", "server_id", "status"),
    )

    organization_id: Mapped[UUID] = mapped_column(
        Uuid(as_uuid=True), ForeignKey("organizations.id", ondelete="CASCADE"), nullable=False
    )
    server_id: Mapped[UUID] = mapped_column(
        Uuid(as_uuid=True), ForeignKey("servers.id", ondelete="CASCADE"), nullable=False
    )
    title: Mapped[str] = mapped_column(String(255), nullable=False)
    priority: Mapped[str] = mapped_column(String(32), default=Severity.HIGH.value, nullable=False)
    status: Mapped[str] = mapped_column(
        String(32), default=RemediationStatus.DRAFT.value, nullable=False
    )
    artifact_format: Mapped[str] = mapped_column(
        String(32), default=RemediationFormat.ANSIBLE_PLAYBOOK.value, nullable=False
    )
    artifact_content: Mapped[str] = mapped_column(Text, nullable=False)
    rollback_guidance: Mapped[str] = mapped_column(Text, nullable=False)
    expected_security_impact: Mapped[str] = mapped_column(Text, nullable=False)
    target_finding_ids: Mapped[list[str]] = mapped_column(JSONBType, default=list, nullable=False)
    approved_by_user_id: Mapped[UUID | None] = mapped_column(
        Uuid(as_uuid=True), ForeignKey("users.id", ondelete="SET NULL"), nullable=True
    )


class AuditLog(UUIDPrimaryKeyMixin, Base):
    """Append-only, hash-chained audit trail for all privileged platform operations."""

    __tablename__ = "audit_logs"
    __table_args__ = (Index("ix_audit_logs_org_created", "organization_id", "created_at"),)

    organization_id: Mapped[UUID] = mapped_column(
        Uuid(as_uuid=True), ForeignKey("organizations.id", ondelete="CASCADE"), nullable=False
    )
    actor_user_id: Mapped[UUID | None] = mapped_column(
        Uuid(as_uuid=True), ForeignKey("users.id", ondelete="SET NULL"), nullable=True
    )
    actor_type: Mapped[str] = mapped_column(String(32), default="user", nullable=False)
    action: Mapped[str] = mapped_column(String(128), nullable=False)
    resource_type: Mapped[str] = mapped_column(String(64), nullable=False)
    resource_id: Mapped[str | None] = mapped_column(String(128), nullable=True)
    source_ip: Mapped[str | None] = mapped_column(String(64), nullable=True)
    details: Mapped[dict[str, Any]] = mapped_column(JSONBType, default=dict, nullable=False)
    prev_hash: Mapped[str] = mapped_column(String(64), nullable=False)
    event_hash: Mapped[str] = mapped_column(String(64), nullable=False)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=utcnow, nullable=False
    )

    @staticmethod
    def compute_event_hash(
        *,
        organization_id: UUID,
        actor_type: str,
        action: str,
        resource_type: str,
        resource_id: str | None,
        details: dict[str, Any],
        prev_hash: str,
        created_at: datetime,
    ) -> str:
        """Compute deterministic SHA-256 hash chain link for tamper-evident audit logging."""
        canonical = json.dumps(
            {
                "organization_id": str(organization_id),
                "actor_type": actor_type,
                "action": action,
                "resource_type": resource_type,
                "resource_id": resource_id,
                "details": details,
                "prev_hash": prev_hash,
                "created_at": created_at.isoformat(),
            },
            sort_keys=True,
            separators=(",", ":"),
        )
        return hashlib.sha256(canonical.encode("utf-8")).hexdigest()
