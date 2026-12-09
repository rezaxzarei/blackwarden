"""Phase 1 tests for SQLAlchemy 2.0 ORM metadata, PostgreSQL DDL, and security invariants."""

from __future__ import annotations

from datetime import UTC, datetime

import pytest
from sqlalchemy import create_engine, event
from sqlalchemy.dialects import postgresql
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session
from sqlalchemy.schema import CreateTable

from blackwarden_core.db import (
    Assessment,
    AuditLog,
    Base,
    EdgeCollector,
    Finding,
    Organization,
    Permission,
    PostureSnapshot,
    Role,
    RolePermission,
    Server,
    TargetAllowlist,
    User,
)
from blackwarden_core.enums import DetectionMethod, Severity, TlsPolicy, VendorType

EXPECTED_TABLES: frozenset[str] = frozenset(
    {
        "organizations",
        "users",
        "roles",
        "permissions",
        "role_permissions",
        "edge_collectors",
        "trusted_cas",
        "target_allowlists",
        "vendor_profiles",
        "firmware_releases",
        "servers",
        "posture_snapshots",
        "assessments",
        "findings",
        "advisories",
        "configuration_baselines",
        "drift_events",
        "auth_telemetry_events",
        "ml_outlier_reports",
        "remediation_plans",
        "audit_logs",
    }
)


def test_all_expected_tables_registered() -> None:
    assert set(Base.metadata.tables.keys()) == EXPECTED_TABLES


def test_servers_table_contains_zero_bmc_credential_columns() -> None:
    """Tier-0 security invariant: Control Plane DB must never store BMC passwords/keys."""
    forbidden_tokens = ("password", "passwd", "secret_value", "private_key", "community", "token")
    server_cols = [col.name.lower() for col in Server.__table__.columns]
    for col_name in server_cols:
        for forbidden in forbidden_tokens:
            assert forbidden not in col_name, (
                f"Forbidden BMC secret column '{col_name}' found on servers table"
            )
    assert "external_secret_ref" in server_cols
    assert "pinned_cert_sha256" in server_cols


def test_postgresql_ddl_compiles_with_uuid_and_jsonb() -> None:
    pg_dialect = postgresql.dialect()
    compiled_ddl: dict[str, str] = {}
    for table_name, table in Base.metadata.tables.items():
        ddl = str(CreateTable(table).compile(dialect=pg_dialect))
        compiled_ddl[table_name] = ddl
        assert f"CREATE TABLE {table_name}" in ddl

    assert "JSONB" in compiled_ddl["posture_snapshots"]
    assert "UUID" in compiled_ddl["servers"]
    assert "TIMESTAMP WITH TIME ZONE" in compiled_ddl["audit_logs"]


def test_sqlite_round_trip_and_audit_hash_chain() -> None:
    engine = create_engine("sqlite:///:memory:")

    @event.listens_for(engine, "connect")
    def _enable_sqlite_fks(dbapi_conn: object, _record: object) -> None:
        cursor = dbapi_conn.cursor()  # type: ignore[attr-defined]
        cursor.execute("PRAGMA foreign_keys=ON")
        cursor.close()

    Base.metadata.create_all(engine)

    with Session(engine) as session:
        org = Organization(name="Acme Infrastructure", slug="acme-infra")
        role = Role(organization=org, name="admin", is_system_role=True)
        perm = Permission(code="allowlist:write", description="Manage OOB CIDR allowlists")
        role_perm = RolePermission(role=role, permission=perm)
        user = User(
            organization=org,
            role=role,
            email="secops@acme.example",
            full_name="SecOps Admin",
            password_hash="$argon2id$v=19$m=65536,t=3,p=4$placeholder",
        )
        collector = EdgeCollector(
            organization=org,
            name="oob-dc1-collector",
            enclave_name="dc1-oob",
            auth_token_hash="b" * 64,
        )
        allowlist = TargetAllowlist(
            organization_id=org.id,
            enclave_name="dc1-oob",
            cidr_or_host="10.200.10.0/24",
            description="DC1 OOB Management VLAN",
        )
        session.add_all([org, role, perm, role_perm, user, collector])
        session.flush()
        allowlist.organization_id = org.id
        allowlist.approved_by_user_id = user.id
        session.add(allowlist)

        server = Server(
            organization=org,
            collector=collector,
            management_address="10.200.10.15",
            enclave_name="dc1-oob",
            vendor=VendorType.HPE_ILO.value,
            hardware_generation="iLO 6",
            tls_policy=TlsPolicy.TOFU_LEAF_PINNED.value,
            pinned_cert_sha256="c" * 64,
            external_secret_ref="vault://oob-dc1/ilo-readonly",
            is_synthetic_demo=True,
        )
        session.add(server)
        session.flush()

        now = datetime.now(UTC)
        snapshot = PostureSnapshot(
            organization_id=org.id,
            server_id=server.id,
            collector_id=collector.id,
            schema_version="1.0.0",
            payload_sha256="d" * 64,
            posture_payload={"identity": {"management_address": "10.200.10.15"}},
            collected_at=now,
        )
        session.add(snapshot)
        session.flush()

        assessment = Assessment(
            organization_id=org.id,
            server_id=server.id,
            snapshot_id=snapshot.id,
            engine_version="0.1.0",
            overall_risk_score=42.5,
            risk_breakdown={"firmware_risk": 20.0},
            checks_executed=25,
            findings_count=1,
        )
        session.add(assessment)
        session.flush()

        finding = Finding(
            organization_id=org.id,
            server_id=server.id,
            assessment_id=assessment.id,
            rule_id="BMC-TLS-002",
            title="Self-Signed BMC Certificate Detected",
            severity=Severity.MEDIUM.value,
            detection_method=DetectionMethod.PASSIVE_PROBE.value,
            evidence={"is_self_signed": True},
            security_impact="Increases MitM risk without leaf pinning or corporate PKI.",
            remediation_recommendation="Enroll BMC into internal corporate PKI.",
            confidence_score=1.0,
        )
        session.add(finding)

        genesis_hash = "0" * 64
        details = {"cidr": "10.200.10.0/24"}
        event_hash = AuditLog.compute_event_hash(
            organization_id=org.id,
            actor_type="user",
            action="allowlist.create",
            resource_type="target_allowlist",
            resource_id=str(allowlist.id),
            details=details,
            prev_hash=genesis_hash,
            created_at=now,
        )
        audit = AuditLog(
            organization_id=org.id,
            actor_user_id=user.id,
            actor_type="user",
            action="allowlist.create",
            resource_type="target_allowlist",
            resource_id=str(allowlist.id),
            details=details,
            prev_hash=genesis_hash,
            event_hash=event_hash,
            created_at=now,
        )
        session.add(audit)
        session.commit()

        assert session.query(Server).count() == 1
        assert session.query(Finding).count() == 1
        stored_audit = session.query(AuditLog).one()
        assert stored_audit.event_hash == event_hash

        # Verify CHECK constraint rejects out-of-bounds risk score (> 100.0)
        bad_assessment = Assessment(
            organization_id=org.id,
            server_id=server.id,
            snapshot_id=snapshot.id,
            engine_version="0.1.0",
            overall_risk_score=150.0,
            risk_breakdown={},
        )
        session.add(bad_assessment)
        with pytest.raises(IntegrityError):
            session.flush()
        session.rollback()
