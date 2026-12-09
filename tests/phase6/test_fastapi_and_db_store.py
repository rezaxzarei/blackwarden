"""Live FastAPI ASGI integration tests & SQLAlchemy 2.0 relational persistence tests."""

from __future__ import annotations

from uuid import uuid4

from blackwarden_control import (
    ENGINE_VERSION,
    ControlPlaneService,
    ControlPlaneSettings,
    DeterministicRiskEngine,
    PasswordHasher,
    PolicyAssessmentEngine,
    SqlAlchemyControlPlaneRepository,
)
from blackwarden_control.api.app import create_app
from fastapi.testclient import TestClient
from sqlalchemy import create_engine, event

from blackwarden_core.db import AuditLog
from blackwarden_core.enums import HostInterfacePolicy, RemediationFormat, Severity, VendorType
from blackwarden_core.findings import SignedSnapshotBundle
from blackwarden_core.posture import (
    CanonicalBmcPosture,
    DeviceIdentity,
    HardwareSecurityPosture,
    IpmiPosture,
    NetworkServicesPosture,
)


def _sample_vulnerable_posture(addr: str = "10.200.50.10") -> CanonicalBmcPosture:
    return CanonicalBmcPosture(
        collector_id="coll-live-01",
        is_synthetic_demo=True,
        identity=DeviceIdentity(
            vendor=VendorType.SUPERMICRO_BMC,
            product_family="Supermicro BMC",
            hardware_generation="X12/X13",
            management_address=addr,
            enclave_name="dc1-oob",
            firmware_version="01.04.12",
        ),
        ipmi=IpmiPosture(ipmi_over_lan_enabled=True, cipher_suite_zero_enabled=True),
        network_services=NetworkServicesPosture(telnet_enabled=True),
        hardware_security=HardwareSecurityPosture(
            kcs_interface_policy=HostInterfacePolicy.UNRESTRICTED_OPEN
        ),
    )


def test_fastapi_asgi_full_lifecycle_security_headers_rbac_and_idor() -> None:
    settings = ControlPlaneSettings(
        environment="test",
        jwt_signing_secret="asgi-live-test-jwt-secret-at-least-32-chars",
        rate_limit_requests_per_minute=200,
    )
    service = ControlPlaneService(settings=settings)

    org_a, _ = service.bootstrap_organization(
        name="Org Alpha",
        slug="org-alpha",
        admin_email="admin@alpha.example",
        admin_full_name="Alpha Admin",
        admin_password="AlphaAdminPassword!2026",
    )
    org_b, _ = service.bootstrap_organization(
        name="Org Beta",
        slug="org-beta",
        admin_email="admin@beta.example",
        admin_full_name="Beta Admin",
        admin_password="BetaAdminPassword!2026",
    )

    app = create_app(service=service, settings=settings)
    client = TestClient(app)

    # 1. Health check & mandatory security headers
    health = client.get("/healthz")
    assert health.status_code == 200
    assert health.json()["status"] == "ok"
    assert health.headers["X-Content-Type-Options"] == "nosniff"
    assert health.headers["X-Frame-Options"] == "DENY"
    assert health.headers["Referrer-Policy"] == "no-referrer"
    assert health.headers["Cache-Control"] == "no-store"

    # 2. Unauthenticated protected route -> 401
    assert client.get("/api/v1/servers").status_code == 401

    # 3. Bad password -> 401; valid Argon2id login -> 200 Bearer JWT
    bad_login = client.post(
        "/api/v1/auth/login",
        json={
            "organization_id": str(org_a.id),
            "email": "admin@alpha.example",
            "password": "WrongPassword!2026",
        },
    )
    assert bad_login.status_code == 401

    login_a = client.post(
        "/api/v1/auth/login",
        json={
            "organization_id": str(org_a.id),
            "email": "admin@alpha.example",
            "password": "AlphaAdminPassword!2026",
        },
    )
    assert login_a.status_code == 200
    token_a = login_a.json()["access_token"]
    headers_a = {"Authorization": f"Bearer {token_a}"}

    # Verify Argon2id was actually used now that argon2-cffi is installed
    admin_record = service.store.find_user_by_email(org_a.id, "admin@alpha.example")
    assert admin_record is not None
    assert admin_record.password_hash.startswith("$argon2")

    # 4. Register collector via REST API
    coll_secret = "asgi-collector-signing-secret-2026"
    coll_resp = client.post(
        "/api/v1/collectors",
        headers=headers_a,
        json={
            "name": "oob-asgi-coll",
            "enclave_name": "dc1-oob",
            "signing_secret": coll_secret,
        },
    )
    assert coll_resp.status_code == 201
    collector_id = coll_resp.json()["id"]

    # 5. Ingest signed snapshot bundle + verify replay rejection (401)
    bundle = SignedSnapshotBundle.build_signed(
        organization_id=org_a.id,
        collector_id=uuid4()
        if not collector_id
        else service.store.collectors[next(iter(service.store.collectors))].id,
        enclave_name="dc1-oob",
        nonce="asgi1111222233334444555566667777",
        snapshots=[_sample_vulnerable_posture()],
        signing_secret=coll_secret,
    )
    ingest_resp = client.post("/api/v1/ingest/bundle", json=bundle.model_dump(mode="json"))
    assert ingest_resp.status_code == 202
    assert ingest_resp.json()["devices_processed"] == 1
    assert ingest_resp.json()["critical_findings"] >= 3

    replay_resp = client.post("/api/v1/ingest/bundle", json=bundle.model_dump(mode="json"))
    assert replay_resp.status_code == 401

    # 6. Verify Executive Overview, Inventory, Findings, Compliance, Remediation & Audit Logs
    overview = client.get("/api/v1/overview", headers=headers_a)
    assert overview.status_code == 200
    assert overview.json()["total_servers"] == 1
    assert overview.json()["audit_chain_valid"] is True

    servers = client.get("/api/v1/servers", headers=headers_a).json()
    assert len(servers) == 1
    server_id = servers[0]["id"]

    findings = client.get("/api/v1/findings?severity=critical", headers=headers_a).json()
    assert len(findings) >= 3

    compliance = client.get("/api/v1/compliance", headers=headers_a)
    assert compliance.status_code == 200
    assert len(compliance.json()) == 3

    rem = client.post(
        "/api/v1/remediation/generate",
        headers=headers_a,
        json={
            "server_id": server_id,
            "artifact_format": RemediationFormat.ANSIBLE_PLAYBOOK.value,
        },
    )
    assert rem.status_code == 201
    assert "validate_certs: true" in rem.json()["artifact_content"]

    audit = client.get("/api/v1/audit-logs", headers=headers_a)
    assert audit.status_code == 200
    assert len(audit.json()) >= 4

    # 7. RBAC 403 check: Viewer cannot read audit logs or generate remediation
    admin_principal = service.token_service.verify_access_token(token_a)
    service.create_user(
        admin_principal,
        email="viewer@alpha.example",
        full_name="Alpha Viewer",
        role="viewer",
        password="AlphaViewerPassword!2026",
    )
    viewer_tok = client.post(
        "/api/v1/auth/login",
        json={
            "organization_id": str(org_a.id),
            "email": "viewer@alpha.example",
            "password": "AlphaViewerPassword!2026",
        },
    ).json()["access_token"]
    viewer_headers = {"Authorization": f"Bearer {viewer_tok}"}
    assert client.get("/api/v1/servers", headers=viewer_headers).status_code == 200
    assert client.get("/api/v1/audit-logs", headers=viewer_headers).status_code == 403
    assert (
        client.post(
            "/api/v1/remediation/generate",
            headers=viewer_headers,
            json={"server_id": server_id},
        ).status_code
        == 403
    )

    # 8. Cross-tenant IDOR 403 check: Org B admin cannot read Org A's server UUID
    token_b = client.post(
        "/api/v1/auth/login",
        json={
            "organization_id": str(org_b.id),
            "email": "admin@beta.example",
            "password": "BetaAdminPassword!2026",
        },
    ).json()["access_token"]
    headers_b = {"Authorization": f"Bearer {token_b}"}
    assert client.get(f"/api/v1/servers/{server_id}", headers=headers_b).status_code == 403


def test_sqlalchemy_repository_persists_assessments_with_tenant_isolation_and_audit_chain() -> None:
    engine = create_engine("sqlite:///:memory:")

    @event.listens_for(engine, "connect")
    def _fk_pragma(dbapi_conn: object, _rec: object) -> None:
        cur = dbapi_conn.cursor()  # type: ignore[attr-defined]
        cur.execute("PRAGMA foreign_keys=ON")
        cur.close()

    repo = SqlAlchemyControlPlaneRepository(engine)
    repo.create_schema()

    hasher = PasswordHasher()
    org_a, admin_a = repo.bootstrap_organization(
        name="SQL Org A",
        slug="sql-org-a",
        admin_email="admin@sqla.example",
        admin_full_name="SQL Admin A",
        password_hash=hasher.hash_password("SqlAdminAPassword!2026"),
    )
    org_b, _ = repo.bootstrap_organization(
        name="SQL Org B",
        slug="sql-org-b",
        admin_email="admin@sqlb.example",
        admin_full_name="SQL Admin B",
        password_hash=hasher.hash_password("SqlAdminBPassword!2026"),
    )

    collector = repo.register_collector(
        organization_id=org_a.id,
        actor_user_id=admin_a.id,
        name="sql-oob-coll",
        enclave_name="dc1-oob",
        signing_secret="sql-collector-secret-2026-1234",
    )

    posture = _sample_vulnerable_posture("10.200.60.15")
    policy_engine = PolicyAssessmentEngine()
    findings = policy_engine.evaluate(posture=posture, device_id=uuid4())
    risk = DeterministicRiskEngine().score(findings)

    srv, snap, assessment = repo.persist_assessment_result(
        organization_id=org_a.id,
        collector_id=collector.id,
        posture=posture,
        engine_version=ENGINE_VERSION,
        checks_executed=policy_engine.rule_count,
        risk_breakdown=risk,
        findings=findings,
    )

    assert srv.management_address == "10.200.60.15"
    assert snap.payload_sha256 == posture.canonical_digest_sha256()
    assert assessment.overall_risk_score == risk.overall_score

    # Tenant isolation check
    assert len(repo.list_servers(org_a.id)) == 1
    assert repo.list_servers(org_b.id) == []
    assert len(repo.list_findings(org_a.id, severity=Severity.CRITICAL)) >= 3
    assert repo.list_findings(org_b.id) == []

    # Hash-chained audit log integrity + tamper detection
    assert repo.verify_audit_chain(org_a.id) is True
    with repo._session_factory() as session:
        first_log = session.query(AuditLog).filter_by(organization_id=org_a.id).first()
        assert first_log is not None
        first_log.action = "tampered.action"
        session.commit()
    assert repo.verify_audit_chain(org_a.id) is False


def test_fastapi_bootstrap_user_management_crud_and_logout_revocation() -> None:
    settings = ControlPlaneSettings(
        environment="test",
        jwt_signing_secret="user-mgmt-test-jwt-secret-at-least-32-chars",
        rate_limit_requests_per_minute=200,
    )
    app = create_app(settings=settings)
    client = TestClient(app)

    # 1. First-run bootstrap creates org + admin and returns Bearer JWT
    boot = client.post(
        "/api/v1/auth/bootstrap",
        json={
            "organization_name": "Production Infra",
            "organization_slug": "prod-infra",
            "admin_email": "admin@prod.example",
            "admin_full_name": "Primary Admin",
            "admin_password": "ProdAdminPassword!2026",
        },
    )
    assert boot.status_code == 201
    admin_id = boot.json()["admin_user_id"]
    admin_headers = {"Authorization": f"Bearer {boot.json()['access_token']}"}

    # Second bootstrap attempt blocked with 409 Conflict
    boot2 = client.post(
        "/api/v1/auth/bootstrap",
        json={
            "organization_name": "Rogue Org",
            "organization_slug": "rogue",
            "admin_email": "rogue@prod.example",
            "admin_full_name": "Rogue",
            "admin_password": "RoguePassword!2026",
        },
    )
    assert boot2.status_code == 409

    # 2. /auth/me returns authenticated admin profile + permissions
    me = client.get("/api/v1/auth/me", headers=admin_headers)
    assert me.status_code == 200
    assert me.json()["email"] == "admin@prod.example"
    assert "users:manage" in me.json()["permissions"]

    # 3. Create operator via Admin User Management API
    created = client.post(
        "/api/v1/users",
        headers=admin_headers,
        json={
            "email": "analyst@prod.example",
            "full_name": "SOC Analyst",
            "role": "viewer",
            "password": "SocAnalystPassword!2026",
        },
    )
    assert created.status_code == 201
    analyst_id = created.json()["id"]

    listed = client.get("/api/v1/users", headers=admin_headers)
    assert listed.status_code == 200
    assert len(listed.json()) == 2

    # 4. Non-admin (viewer) login by email only & denied /api/v1/users (403)
    analyst_login = client.post(
        "/api/v1/auth/login",
        json={"email": "analyst@prod.example", "password": "SocAnalystPassword!2026"},
    )
    assert analyst_login.status_code == 200
    analyst_headers = {"Authorization": f"Bearer {analyst_login.json()['access_token']}"}
    assert client.get("/api/v1/users", headers=analyst_headers).status_code == 403

    # 5. Admin promotes viewer -> security_engineer, then deactivates, then deletes
    promoted = client.patch(
        f"/api/v1/users/{analyst_id}",
        headers=admin_headers,
        json={"role": "security_engineer", "is_active": False},
    )
    assert promoted.status_code == 200
    assert promoted.json()["role"] == "security_engineer"
    assert promoted.json()["is_active"] is False

    # Admin self-lockout / self-deletion protection (400)
    assert (
        client.patch(
            f"/api/v1/users/{admin_id}",
            headers=admin_headers,
            json={"is_active": False},
        ).status_code
        == 400
    )
    assert client.delete(f"/api/v1/users/{admin_id}", headers=admin_headers).status_code == 400

    # Delete analyst cleanly
    assert client.delete(f"/api/v1/users/{analyst_id}", headers=admin_headers).status_code == 204
    assert len(client.get("/api/v1/users", headers=admin_headers).json()) == 1

    # 6. Logout revokes token immediately
    assert client.post("/api/v1/auth/logout", headers=admin_headers).status_code == 204
    assert client.get("/api/v1/auth/me", headers=admin_headers).status_code == 401
