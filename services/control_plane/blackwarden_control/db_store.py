"""SQLAlchemy 2.0 relational persistence repository for Blackwarden Control Plane.

Maps Control Plane domain operations onto the canonical 21-table PostgreSQL schema
defined in `blackwarden_core.db.models`, enforcing:
- Strict `organization_id` tenant scoping on every query.
- Zero target BMC credential storage in the Control Plane database.
- Cryptographic SHA-256 hash chaining on `audit_logs`.
- Portable execution on PostgreSQL (async/sync) and SQLite (fast integration tests).
"""

from __future__ import annotations

import hashlib
from datetime import UTC, datetime
from typing import Any
from uuid import UUID

from sqlalchemy import Engine, select
from sqlalchemy.orm import Session, sessionmaker

from blackwarden_core.db import (
    Assessment,
    AuditLog,
    Base,
    EdgeCollector,
    Finding,
    Organization,
    PostureSnapshot,
    Role,
    Server,
    User,
)
from blackwarden_core.enums import Severity
from blackwarden_core.findings import DeterministicRiskBreakdown, SecurityFindingContract
from blackwarden_core.posture import CanonicalBmcPosture
from blackwarden_core.redaction import redact_mapping

GENESIS_HASH = "0" * 64


class SqlAlchemyControlPlaneRepository:
    """Relational persistence adapter over `blackwarden_core.db.models`."""

    def __init__(self, engine: Engine) -> None:
        self._engine = engine
        self._session_factory = sessionmaker(bind=engine, expire_on_commit=False)

    def create_schema(self) -> None:
        """Create all 21 tables (for local tests/dev; production uses Alembic migrations)."""
        Base.metadata.create_all(self._engine)

    def bootstrap_organization(
        self,
        *,
        name: str,
        slug: str,
        admin_email: str,
        admin_full_name: str,
        password_hash: str,
        demo_mode_enabled: bool = False,
    ) -> tuple[Organization, User]:
        """Create a tenant organization, system RBAC roles, admin user, and genesis audit event."""
        with self._session_factory() as session:
            org = Organization(
                name=name,
                slug=slug,
                demo_mode_enabled=demo_mode_enabled,
            )
            session.add(org)
            session.flush()

            admin_role = Role(
                organization_id=org.id,
                name="admin",
                description="Full tenant administrator",
                is_system_role=True,
            )
            for extra_role in ("security_engineer", "auditor", "viewer"):
                session.add(
                    Role(
                        organization_id=org.id,
                        name=extra_role,
                        description=f"System {extra_role} role",
                        is_system_role=True,
                    )
                )
            session.add(admin_role)
            session.flush()

            admin = User(
                organization_id=org.id,
                role_id=admin_role.id,
                email=admin_email.strip().lower(),
                full_name=admin_full_name,
                password_hash=password_hash,
            )
            session.add(admin)
            session.flush()

            self._append_audit_in_session(
                session,
                organization_id=org.id,
                actor_user_id=admin.id,
                actor_type="system",
                action="organization.bootstrap",
                resource_type="organization",
                resource_id=str(org.id),
                details={"slug": slug, "admin_email": admin.email},
            )
            session.commit()
            return org, admin

    def register_collector(
        self,
        *,
        organization_id: UUID,
        actor_user_id: UUID | None,
        name: str,
        enclave_name: str,
        signing_secret: str,
        air_gapped_mode: bool = False,
    ) -> EdgeCollector:
        """Persist a registered OOB Edge Collector (storing only SHA-256 hash of its token)."""
        token_hash = hashlib.sha256(signing_secret.encode("utf-8")).hexdigest()
        with self._session_factory() as session:
            collector = EdgeCollector(
                organization_id=organization_id,
                name=name,
                enclave_name=enclave_name,
                auth_token_hash=token_hash,
                air_gapped_mode=air_gapped_mode,
            )
            session.add(collector)
            session.flush()
            self._append_audit_in_session(
                session,
                organization_id=organization_id,
                actor_user_id=actor_user_id,
                actor_type="user" if actor_user_id else "system",
                action="collector.register",
                resource_type="edge_collector",
                resource_id=str(collector.id),
                details={"name": name, "enclave_name": enclave_name},
            )
            session.commit()
            return collector

    def persist_assessment_result(
        self,
        *,
        organization_id: UUID,
        collector_id: UUID | None,
        posture: CanonicalBmcPosture,
        engine_version: str,
        checks_executed: int,
        risk_breakdown: DeterministicRiskBreakdown,
        findings: list[SecurityFindingContract],
    ) -> tuple[Server, PostureSnapshot, Assessment]:
        """Atomically upsert Server, insert PostureSnapshot + Assessment + Findings, and audit."""
        with self._session_factory() as session:
            server = session.scalar(
                select(Server).where(
                    Server.organization_id == organization_id,
                    Server.management_address == posture.identity.management_address,
                )
            )
            now = datetime.now(UTC)
            if server is None:
                server = Server(
                    organization_id=organization_id,
                    collector_id=collector_id,
                    management_address=posture.identity.management_address,
                    hostname=posture.identity.hostname,
                    enclave_name=posture.identity.enclave_name,
                    vendor=posture.identity.vendor.value,
                    hardware_generation=posture.identity.hardware_generation,
                    server_model=posture.identity.server_model,
                    serial_number=posture.identity.serial_number,
                    firmware_version=posture.identity.firmware_version,
                    compatibility_tier=posture.identity.compatibility_tier.value,
                    tls_policy=posture.tls.tls_policy_used.value,
                    pinned_cert_sha256=posture.tls.leaf_fingerprint_sha256,
                    latest_risk_score=risk_breakdown.overall_score,
                    is_synthetic_demo=posture.is_synthetic_demo,
                    last_assessed_at=now,
                )
                session.add(server)
                session.flush()
            else:
                server.collector_id = collector_id
                server.hostname = posture.identity.hostname
                server.firmware_version = posture.identity.firmware_version
                server.compatibility_tier = posture.identity.compatibility_tier.value
                server.pinned_cert_sha256 = posture.tls.leaf_fingerprint_sha256
                server.latest_risk_score = risk_breakdown.overall_score
                server.last_assessed_at = now

            snapshot = PostureSnapshot(
                organization_id=organization_id,
                server_id=server.id,
                collector_id=collector_id,
                schema_version=posture.schema_version,
                payload_sha256=posture.canonical_digest_sha256(),
                posture_payload=posture.model_dump(mode="json"),
                collected_at=posture.collected_at,
            )
            session.add(snapshot)
            session.flush()

            assessment = Assessment(
                organization_id=organization_id,
                server_id=server.id,
                snapshot_id=snapshot.id,
                engine_version=engine_version,
                overall_risk_score=risk_breakdown.overall_score,
                risk_breakdown=risk_breakdown.model_dump(mode="json"),
                checks_executed=checks_executed,
                findings_count=len(findings),
                completed_at=now,
            )
            session.add(assessment)
            session.flush()

            for item in findings:
                session.add(
                    Finding(
                        organization_id=organization_id,
                        server_id=server.id,
                        assessment_id=assessment.id,
                        rule_id=item.rule_id,
                        title=item.title,
                        severity=item.severity.value,
                        status=item.status.value,
                        detection_method=item.detection_method.value,
                        evidence=item.evidence,
                        security_impact=item.security_impact,
                        remediation_recommendation=item.remediation_recommendation,
                        references=item.references,
                        compliance_mappings=item.compliance_mappings,
                        confidence_score=item.confidence_score,
                    )
                )

            self._append_audit_in_session(
                session,
                organization_id=organization_id,
                actor_user_id=None,
                actor_type="collector",
                action="assessment.persist",
                resource_type="server",
                resource_id=str(server.id),
                details={
                    "management_address": server.management_address,
                    "risk_score": risk_breakdown.overall_score,
                    "findings_count": len(findings),
                },
            )
            session.commit()
            return server, snapshot, assessment

    def list_servers(self, organization_id: UUID) -> list[Server]:
        """Return all servers strictly scoped to `organization_id`."""
        with self._session_factory() as session:
            rows = session.scalars(
                select(Server)
                .where(Server.organization_id == organization_id)
                .order_by(Server.management_address.asc())
            ).all()
            return list(rows)

    def list_findings(
        self,
        organization_id: UUID,
        *,
        severity: Severity | None = None,
    ) -> list[Finding]:
        """Return tenant-scoped deterministic findings."""
        with self._session_factory() as session:
            stmt = select(Finding).where(Finding.organization_id == organization_id)
            if severity is not None:
                stmt = stmt.where(Finding.severity == severity.value)
            return list(session.scalars(stmt).all())

    def verify_audit_chain(self, organization_id: UUID) -> bool:
        """Verify cryptographic SHA-256 hash chain across persisted `audit_logs`."""
        with self._session_factory() as session:
            logs = list(
                session.scalars(
                    select(AuditLog)
                    .where(AuditLog.organization_id == organization_id)
                    .order_by(AuditLog.created_at.asc())
                ).all()
            )
            expected_prev = GENESIS_HASH
            for row in logs:
                if row.prev_hash != expected_prev:
                    return False
                created_utc = (
                    row.created_at.replace(tzinfo=UTC)
                    if row.created_at.tzinfo is None
                    else row.created_at
                )
                recomputed = AuditLog.compute_event_hash(
                    organization_id=row.organization_id,
                    actor_type=row.actor_type,
                    action=row.action,
                    resource_type=row.resource_type,
                    resource_id=row.resource_id,
                    details=row.details,
                    prev_hash=row.prev_hash,
                    created_at=created_utc,
                )
                if row.event_hash != recomputed:
                    return False
                expected_prev = row.event_hash
            return True

    @staticmethod
    def _append_audit_in_session(
        session: Session,
        *,
        organization_id: UUID,
        actor_user_id: UUID | None,
        actor_type: str,
        action: str,
        resource_type: str,
        resource_id: str | None,
        details: dict[str, Any],
    ) -> AuditLog:
        last_row = session.scalar(
            select(AuditLog)
            .where(AuditLog.organization_id == organization_id)
            .order_by(AuditLog.created_at.desc())
            .limit(1)
        )
        prev_hash = last_row.event_hash if last_row is not None else GENESIS_HASH
        now = datetime.now(UTC)
        clean_details = redact_mapping(details)
        event_hash = AuditLog.compute_event_hash(
            organization_id=organization_id,
            actor_type=actor_type,
            action=action,
            resource_type=resource_type,
            resource_id=resource_id,
            details=clean_details,
            prev_hash=prev_hash,
            created_at=now,
        )
        row = AuditLog(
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
        session.add(row)
        return row
