"""Tenant-isolated Control Plane state store with replay-nonce protection & audit hash-chaining."""

from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass, field
from datetime import UTC, datetime
from typing import Any
from uuid import UUID, uuid4

from blackwarden_core.findings import (
    ConfigurationDriftReport,
    DeterministicRiskBreakdown,
    MlOutlierReportContract,
    SecurityFindingContract,
)
from blackwarden_core.posture import CanonicalBmcPosture
from blackwarden_core.redaction import redact_mapping

GENESIS_HASH = "0" * 64


@dataclass
class OrganizationRecord:
    id: UUID
    name: str
    slug: str
    demo_mode_enabled: bool = False
    created_at: datetime = field(default_factory=lambda: datetime.now(UTC))


@dataclass
class UserRecord:
    id: UUID
    organization_id: UUID
    email: str
    full_name: str
    role: str
    password_hash: str
    is_active: bool = True
    created_at: datetime = field(default_factory=lambda: datetime.now(UTC))


@dataclass
class CollectorRecord:
    id: UUID
    organization_id: UUID
    name: str
    enclave_name: str
    signing_secret: str
    is_active: bool = True
    last_heartbeat_at: datetime | None = None


@dataclass
class ServerRecord:
    """Control Plane server inventory entry — strictly ZERO BMC credentials."""

    id: UUID
    organization_id: UUID
    collector_id: UUID | None
    management_address: str
    hostname: str | None
    enclave_name: str
    vendor: str
    hardware_generation: str
    server_model: str | None
    firmware_version: str
    compatibility_tier: str
    asset_domain: str = "compute_bmc"
    device_role: str | None = None
    latest_risk_score: float | None = None
    is_synthetic_demo: bool = False
    last_assessed_at: datetime | None = None


@dataclass
class SnapshotRecord:
    id: UUID
    organization_id: UUID
    server_id: UUID
    collector_id: UUID
    payload_sha256: str
    posture: CanonicalBmcPosture
    collected_at: datetime
    ingested_at: datetime = field(default_factory=lambda: datetime.now(UTC))


@dataclass
class AssessmentRecord:
    id: UUID
    organization_id: UUID
    server_id: UUID
    snapshot_id: UUID
    engine_version: str
    risk_breakdown: DeterministicRiskBreakdown
    checks_executed: int
    findings: list[SecurityFindingContract]
    completed_at: datetime = field(default_factory=lambda: datetime.now(UTC))


@dataclass
class BaselineRecord:
    id: UUID
    organization_id: UUID
    name: str
    version: str
    vendor_scope: str | None
    expected_controls: dict[str, Any]
    is_active: bool = True


@dataclass
class AuditEventRecord:
    id: UUID
    organization_id: UUID
    actor_user_id: UUID | None
    actor_type: str
    action: str
    resource_type: str
    resource_id: str | None
    details: dict[str, Any]
    prev_hash: str
    event_hash: str
    created_at: datetime


def compute_audit_hash(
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
    """Compute SHA-256 hash chain link matching `blackwarden_core.db.AuditLog.compute_event_hash`."""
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


class InMemoryControlPlaneStore:
    """Tenant-scoped in-memory repository mirroring the PostgreSQL schema semantics.

    Used for fast unit/integration tests and standalone local runs; backed by the
    same data model as the Phase 3 Alembic PostgreSQL schema.
    """

    def __init__(self) -> None:
        self.organizations: dict[UUID, OrganizationRecord] = {}
        self.users: dict[UUID, UserRecord] = {}
        self.collectors: dict[UUID, CollectorRecord] = {}
        self.servers: dict[UUID, ServerRecord] = {}
        self.snapshots: dict[UUID, list[SnapshotRecord]] = {}  # server_id -> ordered list
        self.assessments: dict[UUID, list[AssessmentRecord]] = {}  # server_id -> ordered list
        self.findings: dict[UUID, list[SecurityFindingContract]] = {}  # org_id -> latest findings
        self.baselines: dict[UUID, list[BaselineRecord]] = {}  # org_id -> baselines
        self.drift_events: dict[UUID, list[ConfigurationDriftReport]] = {}  # org_id -> drifts
        self.auth_telemetry: dict[UUID, list[Any]] = {}  # org_id -> AuthTelemetryEventContract
        self.ml_outliers: dict[UUID, list[MlOutlierReportContract]] = {}  # org_id -> outliers
        self.remediation_plans: dict[UUID, list[Any]] = {}  # org_id -> RemediationPlanContract
        self.audit_logs: dict[UUID, list[AuditEventRecord]] = {}  # org_id -> hash-chained logs
        self._seen_nonces: set[tuple[UUID, str]] = set()

    def record_nonce_once(self, collector_id: UUID, nonce: str) -> bool:
        """Return True if nonce is fresh and recorded; False if already seen (replay)."""
        key = (collector_id, nonce)
        if key in self._seen_nonces:
            return False
        self._seen_nonces.add(key)
        return True

    def find_user_by_email(self, organization_id: UUID, email: str) -> UserRecord | None:
        email_norm = email.strip().lower()
        for user in self.users.values():
            if user.organization_id == organization_id and user.email.lower() == email_norm:
                return user
        return None

    def upsert_server_from_posture(
        self,
        *,
        organization_id: UUID,
        collector_id: UUID,
        posture: CanonicalBmcPosture,
    ) -> ServerRecord:
        for srv in self.servers.values():
            if (
                srv.organization_id == organization_id
                and srv.management_address == posture.identity.management_address
            ):
                srv.collector_id = collector_id
                srv.hostname = posture.identity.hostname
                srv.enclave_name = posture.identity.enclave_name
                srv.vendor = posture.identity.vendor.value
                srv.asset_domain = posture.identity.asset_domain.value
                srv.device_role = posture.identity.device_role
                srv.hardware_generation = posture.identity.hardware_generation
                srv.server_model = posture.identity.server_model
                srv.firmware_version = posture.identity.firmware_version
                srv.compatibility_tier = posture.identity.compatibility_tier.value
                srv.is_synthetic_demo = posture.is_synthetic_demo
                return srv

        srv = ServerRecord(
            id=uuid4(),
            organization_id=organization_id,
            collector_id=collector_id,
            management_address=posture.identity.management_address,
            hostname=posture.identity.hostname,
            enclave_name=posture.identity.enclave_name,
            vendor=posture.identity.vendor.value,
            asset_domain=posture.identity.asset_domain.value,
            device_role=posture.identity.device_role,
            hardware_generation=posture.identity.hardware_generation,
            server_model=posture.identity.server_model,
            firmware_version=posture.identity.firmware_version,
            compatibility_tier=posture.identity.compatibility_tier.value,
            is_synthetic_demo=posture.is_synthetic_demo,
        )
        self.servers[srv.id] = srv
        return srv

    def append_audit(
        self,
        *,
        organization_id: UUID,
        actor_user_id: UUID | None,
        actor_type: str,
        action: str,
        resource_type: str,
        resource_id: str | None,
        details: dict[str, Any],
    ) -> AuditEventRecord:
        """Append a redacted, hash-chained audit record for the organization."""
        chain = self.audit_logs.setdefault(organization_id, [])
        prev_hash = chain[-1].event_hash if chain else GENESIS_HASH
        now = datetime.now(UTC)
        clean_details = redact_mapping(details)
        event_hash = compute_audit_hash(
            organization_id=organization_id,
            actor_type=actor_type,
            action=action,
            resource_type=resource_type,
            resource_id=resource_id,
            details=clean_details,
            prev_hash=prev_hash,
            created_at=now,
        )
        rec = AuditEventRecord(
            id=uuid4(),
            organization_id=organization_id,
            actor_user_id=actor_user_id,
            actor_type=actor_type,
            action=action,
            resource_type=resource_type,
            resource_id=resource_id,
            details=clean_details,
            prev_hash=prev_hash,
            event_hash=event_hash,
            created_at=now,
        )
        chain.append(rec)
        return rec

    def verify_audit_chain(self, organization_id: UUID) -> bool:
        """Verify cryptographic hash-chain integrity across all audit events for an org."""
        chain = self.audit_logs.get(organization_id, [])
        expected_prev = GENESIS_HASH
        for rec in chain:
            if rec.prev_hash != expected_prev:
                return False
            recomputed = compute_audit_hash(
                organization_id=rec.organization_id,
                actor_type=rec.actor_type,
                action=rec.action,
                resource_type=rec.resource_type,
                resource_id=rec.resource_id,
                details=rec.details,
                prev_hash=rec.prev_hash,
                created_at=rec.created_at,
            )
            if rec.event_hash != recomputed:
                return False
            expected_prev = rec.event_hash
        return True
