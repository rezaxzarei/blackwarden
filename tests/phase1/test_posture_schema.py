"""Phase 1 tests for CanonicalBmcPosture, redaction, findings, and signed bundles."""

from __future__ import annotations

from uuid import uuid4

import pytest
from pydantic import ValidationError

from blackwarden_core import (
    REDACTED_PLACEHOLDER,
    AuthenticationPosture,
    CanonicalBmcPosture,
    CompatibilityTier,
    DetectionMethod,
    DeviceIdentity,
    HardwareSecurityPosture,
    HostInterfacePolicy,
    IpmiPosture,
    LocalAccountSummary,
    MlOutlierReportContract,
    OutlierCategory,
    SecurityFindingContract,
    Severity,
    SignedSnapshotBundle,
    TlsCertificatePosture,
    TlsPolicy,
    TransportProtocol,
    VendorType,
    redact_string,
)


def _sample_posture(**overrides: object) -> CanonicalBmcPosture:
    identity = DeviceIdentity(
        vendor=VendorType.HPE_ILO,
        product_family="Integrated Lights-Out (iLO)",
        hardware_generation="iLO 6",
        server_model="ProLiant DL380 Gen11",
        management_address="10.200.10.15",
        enclave_name="dc1-oob-vlan40",
        firmware_version="1.55",
        redfish_version="1.15.0",
        compatibility_tier=CompatibilityTier.PARTIALLY_SUPPORTED,
    )
    return CanonicalBmcPosture(
        collector_id="collector-dc1-01",
        transports_used=[TransportProtocol.REDFISH, TransportProtocol.PASSIVE_TLS_PROBE],
        is_synthetic_demo=True,
        identity=identity,
        authentication=AuthenticationPosture(
            accounts=[
                LocalAccountSummary(
                    username="blackwarden-ro",
                    role_id="ReadOnly",
                    enabled=True,
                    has_admin_privileges=False,
                )
            ],
            mfa_supported=True,
            mfa_enforced=False,
            account_lockout_threshold=5,
            session_timeout_seconds=900,
        ),
        tls=TlsCertificatePosture(
            tls_policy_used=TlsPolicy.TOFU_LEAF_PINNED,
            leaf_fingerprint_sha256="a" * 64,
            pin_matched=True,
            is_self_signed=True,
            supported_tls_versions=["TLSv1.2", "TLSv1.3"],
            http_enabled=False,
        ),
        ipmi=IpmiPosture(
            ipmi_over_lan_enabled=False,
            cipher_suite_zero_enabled=False,
        ),
        hardware_security=HardwareSecurityPosture(
            kcs_interface_policy=HostInterfacePolicy.DISABLED,
            silicon_root_of_trust_enabled=True,
            signed_firmware_enforcement=True,
        ),
        **overrides,  # type: ignore[arg-type]
    )


def test_canonical_posture_digest_is_deterministic() -> None:
    snap = _sample_posture()
    d1 = snap.canonical_digest_sha256()
    d2 = snap.canonical_digest_sha256()
    assert len(d1) == 64
    assert d1 == d2


def test_posture_forbids_unknown_fields() -> None:
    with pytest.raises(ValidationError):
        DeviceIdentity(
            vendor=VendorType.DELL_IDRAC,
            product_family="iDRAC",
            hardware_generation="iDRAC 9",
            management_address="10.0.0.5",
            firmware_version="6.10.00.00",
            unexpected_field="smuggled",  # type: ignore[call-arg]
        )


@pytest.mark.parametrize(
    "bad_addr",
    [
        "https://10.0.0.5",
        "admin:secret@10.0.0.5",
        "10.0.0.5/redfish/v1",
        "bad host name",
    ],
)
def test_management_address_rejects_urls_and_embedded_creds(bad_addr: str) -> None:
    with pytest.raises(ValidationError):
        DeviceIdentity(
            vendor=VendorType.OPENBMC,
            product_family="OpenBMC",
            hardware_generation="OpenBMC",
            management_address=bad_addr,
            firmware_version="2.14.0",
        )


def test_oem_extensions_and_finding_evidence_redact_secrets() -> None:
    snap = _sample_posture(
        oem_extensions={
            "HpeSecurityState": "HighSecurity",
            "X-Auth-Token": "super-secret-redfish-session-token",
            "nested": {
                "bind_password": "ldap-password-123",
                "note": "Authorization: Bearer abcDEF123456==",
            },
        }
    )
    assert snap.oem_extensions["HpeSecurityState"] == "HighSecurity"
    assert snap.oem_extensions["X-Auth-Token"] == REDACTED_PLACEHOLDER
    assert snap.oem_extensions["nested"]["bind_password"] == REDACTED_PLACEHOLDER
    assert REDACTED_PLACEHOLDER in snap.oem_extensions["nested"]["note"]
    assert "abcDEF123456" not in snap.oem_extensions["nested"]["note"]

    finding = SecurityFindingContract(
        rule_id="BMC-IPMI-001",
        title="IPMI Cipher Suite 0 Enabled",
        severity=Severity.CRITICAL,
        affected_device_id=uuid4(),
        affected_address="10.200.10.15",
        detection_method=DetectionMethod.PASSIVE_PROBE,
        evidence={
            "cipher_suite_zero": True,
            "snmp_community": "private",
            "url": "https://admin:hunter2@10.200.10.15/redfish/v1?token=xyz999",
        },
        security_impact="Allows authentication bypass over RMCP+.",
        remediation_recommendation="Disable IPMI Cipher Suite 0 and restrict IPMI-over-LAN.",
        confidence_score=0.98,
    )
    assert finding.evidence["cipher_suite_zero"] is True
    assert finding.evidence["snmp_community"] == REDACTED_PLACEHOLDER
    assert "hunter2" not in finding.evidence["url"]
    assert "xyz999" not in finding.evidence["url"]


def test_redact_string_scrubs_pem_private_keys() -> None:
    raw = (
        "leaked:\n"
        "-----BEGIN RSA PRIVATE KEY-----\n"
        "MIIEowIBAAKCAQEAtestkeymaterial\n"
        "-----END RSA PRIVATE KEY-----\n"
        "end"
    )
    scrubbed = redact_string(raw)
    assert "testkeymaterial" not in scrubbed
    assert REDACTED_PLACEHOLDER in scrubbed


def test_signed_snapshot_bundle_integrity_and_tamper_detection() -> None:
    snap = _sample_posture()
    secret = "collector-hmac-signing-secret-for-tests"
    bundle = SignedSnapshotBundle.build_signed(
        organization_id=uuid4(),
        collector_id=uuid4(),
        enclave_name="dc1-oob-vlan40",
        nonce="0123456789abcdef0123456789abcdef",
        snapshots=[snap],
        signing_secret=secret,
    )
    assert bundle.verify_integrity(secret) is True
    assert bundle.verify_integrity("wrong-secret") is False

    tampered = bundle.model_copy(deep=True)
    tampered.snapshots[0].ipmi.cipher_suite_zero_enabled = True
    assert tampered.verify_integrity(secret) is False


def test_ml_outlier_report_explicitly_disclaims_not_confirmed_compromise() -> None:
    report = MlOutlierReportContract(
        device_id=uuid4(),
        category=OutlierCategory.PEER_GROUP_CONFIG_OUTLIER,
        model_name="peer_isolation_forest",
        model_version="0.1.0",
        peer_group_label="prod-dl380-gen11",
        peer_group_size=24,
        anomaly_score=0.87,
        is_outlier=True,
    )
    assert "NOT represent a confirmed compromise" in report.advisory_disclaimer
