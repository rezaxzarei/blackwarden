"""Phase 2 tests for SSRF allowlisting, secret providers, Custom CA, and TOFU leaf pinning."""

from __future__ import annotations

import asyncio
import os
import ssl
from uuid import uuid4

import pytest
from blackwarden_collector.collector import EdgeCollector
from blackwarden_collector.config import (
    BmcCredential,
    CollectorConfig,
    EnvSecretProvider,
    StaticMapSecretProvider,
    TargetSpec,
)
from blackwarden_collector.mock_lab import (
    MockRedfishServer,
    generate_ephemeral_ca_and_leaf,
    generate_ephemeral_self_signed,
    hpe_ilo6_hardened_fixture,
)
from blackwarden_collector.security import TargetAllowlistGuard, TargetNotAuthorizedError
from blackwarden_collector.tls import CertificatePinMismatchError, EnterpriseTlsManager

from blackwarden_core.enums import TlsPolicy


def test_ssrf_guard_enforces_cidr_and_blocks_metadata_and_loopback() -> None:
    guard = TargetAllowlistGuard(["10.200.10.0/24"])

    assert guard.resolve_and_validate("10.200.10.15") == "10.200.10.15"

    with pytest.raises(TargetNotAuthorizedError):
        guard.resolve_and_validate("10.200.11.15")

    with pytest.raises(TargetNotAuthorizedError, match="SSRF-blocked"):
        guard.resolve_and_validate("169.254.169.254")

    with pytest.raises(TargetNotAuthorizedError, match="SSRF-blocked"):
        guard.resolve_and_validate("fd00:ec2::254")

    with pytest.raises(TargetNotAuthorizedError, match="Loopback"):
        guard.resolve_and_validate("127.0.0.1")

    with pytest.raises(TargetNotAuthorizedError):
        guard.resolve_and_validate("https://10.200.10.15/redfish/v1")

    # Even if metadata CIDR is mistakenly added to allowlist, mandatory block still wins
    misconfigured_guard = TargetAllowlistGuard(["169.254.0.0/16"])
    with pytest.raises(TargetNotAuthorizedError, match="SSRF-blocked"):
        misconfigured_guard.resolve_and_validate("169.254.169.254")


def test_credential_repr_redacts_password_and_env_provider_works(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    cred = BmcCredential(username="blackwarden-ro", password="super-secret-value")
    assert "super-secret-value" not in repr(cred)
    assert "[REDACTED]" in repr(cred)

    monkeypatch.setenv("OOB_ILO_RO_USER", "ro-user")
    monkeypatch.setenv("OOB_ILO_RO_PASS", "ro-pass-123")
    resolved = EnvSecretProvider().resolve("env://OOB_ILO_RO")
    assert resolved.username == "ro-user"
    assert resolved.password == "ro-pass-123"
    assert os.environ["OOB_ILO_RO_USER"] == "ro-user"


def test_custom_ca_and_tofu_leaf_pinning_against_real_tls_mock_bmc() -> None:
    async def _run() -> None:
        ca_bundle = generate_ephemeral_ca_and_leaf(common_name="127.0.0.1")
        self_signed = generate_ephemeral_self_signed(common_name="127.0.0.1")
        rogue_self_signed = generate_ephemeral_self_signed(common_name="127.0.0.1")
        fixture = hpe_ilo6_hardened_fixture()

        # 1. Verify Custom CA trusts CA-signed mock BMC & passive inspection works
        ca_srv = MockRedfishServer(
            fixture=fixture,
            cert_pem=ca_bundle.leaf_cert_pem,
            key_pem=ca_bundle.leaf_key_pem,
        )
        ca_port = await ca_srv.start()
        try:
            tls_mgr = EnterpriseTlsManager(custom_ca_bundle_pem=ca_bundle.ca_cert_pem)
            insp = await tls_mgr.inspect_endpoint(host_ip="127.0.0.1", port=ca_port)
            assert insp.leaf_fingerprint_sha256 == ca_bundle.leaf_fingerprint_sha256
            assert insp.is_self_signed is False
            assert insp.key_algorithm == "RSA"
            assert insp.key_size_bits == 2048
            assert any(v in insp.supported_tls_versions for v in ("TLSv1.2", "TLSv1.3"))
        finally:
            await ca_srv.stop()

        # 2. Verify TOFU leaf pinning succeeds on matching fingerprint, aborts on MitM mismatch
        ss_srv = MockRedfishServer(
            fixture=fixture,
            cert_pem=self_signed.leaf_cert_pem,
            key_pem=self_signed.leaf_key_pem,
        )
        ss_port = await ss_srv.start()
        try:
            config = CollectorConfig(
                organization_id=uuid4(),
                collector_id=uuid4(),
                enclave_name="tls-test",
                allowlisted_cidrs=["127.0.0.1/32"],
                allow_loopback_for_lab=True,
                custom_ca_bundle_pem=ca_bundle.ca_cert_pem,
            )
            secret_provider = StaticMapSecretProvider(
                {
                    "mock://ro": BmcCredential(
                        username=fixture.readonly_username,
                        password=fixture.readonly_password,
                    )
                }
            )
            collector = EdgeCollector(config, secret_provider=secret_provider)

            # Matching pin -> succeeds
            good_target = TargetSpec(
                management_address="127.0.0.1",
                https_port=ss_port,
                http_port=None,
                ssh_port=None,
                ipmi_port=None,
                tls_policy=TlsPolicy.TOFU_LEAF_PINNED,
                pinned_cert_sha256=self_signed.leaf_fingerprint_sha256,
                secret_ref="mock://ro",
            )
            posture = await collector.assess_target(good_target)
            assert posture.tls.pin_matched is True
            assert posture.tls.is_self_signed is True
            assert ss_srv.active_session_count == 0

            # Mismatched pin -> aborts BEFORE sending credentials (0 sessions opened)
            mitm_target = good_target.model_copy(
                update={"pinned_cert_sha256": rogue_self_signed.leaf_fingerprint_sha256}
            )
            with pytest.raises(CertificatePinMismatchError):
                await collector.assess_target(mitm_target)
            assert ss_srv.active_session_count == 0

            # Self-signed server rejected under CUSTOM_ORG_CA (untrusted issuer)
            untrusted_target = TargetSpec(
                management_address="127.0.0.1",
                https_port=ss_port,
                http_port=None,
                ssh_port=None,
                ipmi_port=None,
                tls_policy=TlsPolicy.CUSTOM_ORG_CA,
                secret_ref="mock://ro",
            )
            untrusted_posture = await collector.assess_target(untrusted_target)
            # httpx fails handshake -> Redfish warning recorded, zero session opened
            assert any("failed" in w.lower() for w in untrusted_posture.collection_warnings)
            assert ss_srv.active_session_count == 0
        finally:
            await ss_srv.stop()

        # 3. Verify TOFU policy refuses missing fingerprint
        with pytest.raises(ValueError, match="64-char SHA-256"):
            EnterpriseTlsManager().build_client_ssl_context(
                tls_policy=TlsPolicy.TOFU_LEAF_PINNED,
                pinned_cert_sha256=None,
            )

        # Ensure STRICT_SYSTEM_CA enforces minimum TLS 1.2
        strict_ctx = EnterpriseTlsManager().build_client_ssl_context(
            tls_policy=TlsPolicy.STRICT_SYSTEM_CA
        )
        assert strict_ctx.minimum_version == ssl.TLSVersion.TLSv1_2

    asyncio.run(_run())
