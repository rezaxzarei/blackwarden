"""Phase 3 security regression tests: Auth, RBAC, tenant isolation, replay & audit chain."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta

import pytest
from blackwarden_control import (
    AuthenticationError,
    AuthorizationError,
    BundleVerificationError,
    ControlPlaneService,
    ControlPlaneSettings,
    PasswordHasher,
    RateLimitExceededError,
    SignedTokenService,
    SlidingWindowRateLimiter,
)

from blackwarden_core.enums import VendorType
from blackwarden_core.findings import SignedSnapshotBundle
from blackwarden_core.posture import CanonicalBmcPosture, DeviceIdentity


def _make_service() -> ControlPlaneService:
    settings = ControlPlaneSettings(
        environment="test",
        jwt_signing_secret="test-jwt-signing-secret-at-least-32-bytes",
        bundle_replay_window_seconds=300,
    )
    return ControlPlaneService(settings=settings)


def _dummy_posture(addr: str = "10.10.0.5") -> CanonicalBmcPosture:
    return CanonicalBmcPosture(
        collector_id="coll-test",
        identity=DeviceIdentity(
            vendor=VendorType.OPENBMC,
            product_family="OpenBMC",
            hardware_generation="OpenBMC",
            management_address=addr,
            firmware_version="2.15.0",
        ),
    )


def test_password_hashing_and_jwt_tamper_revocation() -> None:
    hasher = PasswordHasher()
    with pytest.raises(ValueError, match="at least 12"):
        hasher.hash_password("short")

    hashed = hasher.hash_password("StrongPassphrase!2026")
    assert "StrongPassphrase!2026" not in hashed
    assert hasher.verify_password("StrongPassphrase!2026", hashed) is True
    assert hasher.verify_password("WrongPassphrase!2026", hashed) is False

    svc = _make_service()
    org, admin = svc.bootstrap_organization(
        name="Alpha Org",
        slug="alpha",
        admin_email="admin@alpha.example",
        admin_full_name="Alpha Admin",
        admin_password="AlphaAdminPassword!123",
    )
    token = svc.login(
        organization_id=org.id,
        email="admin@alpha.example",
        password="AlphaAdminPassword!123",
    )
    principal = svc.token_service.verify_access_token(token)
    assert principal.user_id == admin.id
    assert principal.role == "admin"

    # Tampered signature rejected
    tampered = token[:-4] + ("AAAA" if not token.endswith("AAAA") else "BBBB")
    with pytest.raises(AuthenticationError):
        svc.token_service.verify_access_token(tampered)

    # Revoked token rejected
    svc.token_service.revoke_token_jti(principal.token_jti)
    with pytest.raises(AuthenticationError, match="revoked"):
        svc.token_service.verify_access_token(token)

    # Expired token rejected
    expired_svc = SignedTokenService(
        signing_secret="test-jwt-signing-secret-at-least-32-bytes",
        ttl_seconds=-1,
    )
    expired_tok = expired_svc.issue_access_token(
        user_id=admin.id,
        organization_id=org.id,
        email=admin.email,
        role="admin",
    )
    with pytest.raises(AuthenticationError, match="expired"):
        expired_svc.verify_access_token(expired_tok)


def test_rbac_enforcement_and_cross_tenant_idor_prevention() -> None:
    svc = _make_service()
    org_a, _ = svc.bootstrap_organization(
        name="Org A",
        slug="org-a",
        admin_email="admin@orga.example",
        admin_full_name="Org A Admin",
        admin_password="OrgAAdminPassword!123",
    )
    org_b, _ = svc.bootstrap_organization(
        name="Org B",
        slug="org-b",
        admin_email="admin@orgb.example",
        admin_full_name="Org B Admin",
        admin_password="OrgBAdminPassword!123",
    )

    admin_a = svc.token_service.verify_access_token(
        svc.login(
            organization_id=org_a.id,
            email="admin@orga.example",
            password="OrgAAdminPassword!123",
        )
    )
    admin_b = svc.token_service.verify_access_token(
        svc.login(
            organization_id=org_b.id,
            email="admin@orgb.example",
            password="OrgBAdminPassword!123",
        )
    )

    # Create viewer in Org A
    svc.create_user(
        admin_a,
        email="viewer@orga.example",
        full_name="Org A Viewer",
        role="viewer",
        password="ViewerPassword!1234",
    )
    viewer_a = svc.token_service.verify_access_token(
        svc.login(
            organization_id=org_a.id,
            email="viewer@orga.example",
            password="ViewerPassword!1234",
        )
    )

    # Viewer CANNOT register collector, create baseline, or view audit logs
    with pytest.raises(AuthorizationError):
        svc.register_collector(
            viewer_a,
            name="unauthorized",
            enclave_name="oob",
            signing_secret="secret-at-least-16-chars",
        )
    with pytest.raises(AuthorizationError):
        svc.list_audit_logs(viewer_a)

    # Admin A registers collector and ingests a server into Org A
    collector_a = svc.register_collector(
        admin_a,
        name="oob-a",
        enclave_name="dc-a",
        signing_secret="org-a-collector-signing-secret-1234",
    )
    bundle = SignedSnapshotBundle.build_signed(
        organization_id=org_a.id,
        collector_id=collector_a.id,
        enclave_name="dc-a",
        nonce="11112222333344445555666677778888",
        snapshots=[_dummy_posture("10.10.1.5")],
        signing_secret=collector_a.signing_secret,
    )
    svc.ingest_signed_bundle(bundle)
    org_a_servers = svc.list_servers(viewer_a)
    assert len(org_a_servers) == 1

    # Cross-tenant IDOR check: Admin B CANNOT fetch Org A's server by UUID
    with pytest.raises(AuthorizationError, match="Cross-tenant"):
        svc.get_server(admin_b, org_a_servers[0].id)
    assert svc.list_servers(admin_b) == []


def test_bundle_replay_tamper_and_audit_chain_tamper_detection() -> None:
    svc = _make_service()
    org, _ = svc.bootstrap_organization(
        name="Audit Org",
        slug="audit-org",
        admin_email="admin@audit.example",
        admin_full_name="Audit Admin",
        admin_password="AuditAdminPassword!123",
    )
    admin = svc.token_service.verify_access_token(
        svc.login(
            organization_id=org.id,
            email="admin@audit.example",
            password="AuditAdminPassword!123",
        )
    )
    collector = svc.register_collector(
        admin,
        name="coll-audit",
        enclave_name="oob-1",
        signing_secret="collector-signing-secret-987654321",
    )
    bundle = SignedSnapshotBundle.build_signed(
        organization_id=org.id,
        collector_id=collector.id,
        enclave_name="oob-1",
        nonce="aaaa1111bbbb2222cccc3333dddd4444",
        snapshots=[_dummy_posture("10.20.0.5")],
        signing_secret=collector.signing_secret,
    )

    # First ingestion succeeds
    summary = svc.ingest_signed_bundle(bundle)
    assert summary.devices_processed == 1

    # Replay of exact same bundle fails
    with pytest.raises(BundleVerificationError, match="Replay"):
        svc.ingest_signed_bundle(bundle)

    # Tampered payload fails
    tampered = bundle.model_copy(deep=True)
    tampered.nonce = "ffff9999eeee8888dddd7777cccc6666"
    with pytest.raises(BundleVerificationError, match="signature"):
        svc.ingest_signed_bundle(tampered)

    # Expired timestamp outside replay window fails
    stale = SignedSnapshotBundle.build_signed(
        organization_id=org.id,
        collector_id=collector.id,
        enclave_name="oob-1",
        nonce="99998888777766665555444433332222",
        snapshots=[_dummy_posture("10.20.0.6")],
        signing_secret=collector.signing_secret,
    )
    stale.created_at = datetime.now(UTC) - timedelta(hours=2)
    with pytest.raises(BundleVerificationError, match="replay window"):
        svc.ingest_signed_bundle(stale)

    # Audit hash chain is intact, and detects tampering immediately
    assert svc.store.verify_audit_chain(org.id) is True
    svc.store.audit_logs[org.id][0].action = "tampered.action"
    assert svc.store.verify_audit_chain(org.id) is False


def test_sliding_window_rate_limiter_enforces_quota() -> None:
    limiter = SlidingWindowRateLimiter(max_requests=3, window_seconds=60.0)
    assert limiter.check_and_record("ip:10.0.0.1") == 2
    assert limiter.check_and_record("ip:10.0.0.1") == 1
    assert limiter.check_and_record("ip:10.0.0.1") == 0
    with pytest.raises(RateLimitExceededError):
        limiter.check_and_record("ip:10.0.0.1")
