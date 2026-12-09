"""Phase 3 tests for Policy-as-Code rules, deterministic risk, drift, and advisory sync."""

from __future__ import annotations

import json
from pathlib import Path
from uuid import uuid4

from blackwarden_control.engine import (
    AdvisoryCatalog,
    AdvisoryRecord,
    ConfigurationDriftEngine,
    DeterministicRiskEngine,
    PolicyAssessmentEngine,
)

from blackwarden_core.enums import (
    DetectionMethod,
    HostInterfacePolicy,
    Severity,
    VendorType,
)
from blackwarden_core.posture import (
    AuthenticationPosture,
    CanonicalBmcPosture,
    DeviceIdentity,
    DirectoryBindingPosture,
    HardwareSecurityPosture,
    IpmiPosture,
    LocalAccountSummary,
    NetworkServicesPosture,
    OperationalHygienePosture,
    RemoteAccessPosture,
    TlsCertificatePosture,
)


def _hardened_posture() -> CanonicalBmcPosture:
    return CanonicalBmcPosture(
        collector_id="coll-01",
        identity=DeviceIdentity(
            vendor=VendorType.HPE_ILO,
            product_family="iLO",
            hardware_generation="iLO 6",
            management_address="10.200.10.10",
            firmware_version="1.58",
        ),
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
            mfa_enforced=True,
            min_password_length=14,
            account_lockout_threshold=5,
            session_timeout_seconds=900,
            collector_account_has_admin_privilege=False,
            directory_binding=DirectoryBindingPosture(
                enabled=True,
                directory_type="ActiveDirectory",
                uses_ldaps_or_starttls=True,
                verifies_directory_cert=True,
            ),
        ),
        tls=TlsCertificatePosture(
            is_self_signed=False,
            days_until_expiry=180,
            key_algorithm="RSA",
            key_size_bits=2048,
            supported_tls_versions=["TLSv1.2", "TLSv1.3"],
            http_enabled=False,
            hsts_enabled=True,
        ),
        ipmi=IpmiPosture(ipmi_over_lan_enabled=False, cipher_suite_zero_enabled=False),
        network_services=NetworkServicesPosture(
            vlan_tagging_enabled=True,
            ip_firewall_acl_enabled=True,
        ),
        hardware_security=HardwareSecurityPosture(
            kcs_interface_policy=HostInterfacePolicy.DISABLED,
            usb_virtual_nic_policy=HostInterfacePolicy.DISABLED,
            redfish_host_interface_policy=HostInterfacePolicy.DISABLED,
            security_override_switch_active=False,
            silicon_root_of_trust_enabled=True,
            signed_firmware_enforcement=True,
            secure_boot_enabled=True,
        ),
        remote_access=RemoteAccessPosture(
            kvm_console_enabled=True,
            kvm_encryption_enforced=True,
            virtual_media_attached=False,
        ),
        operational_hygiene=OperationalHygienePosture(
            remote_syslog_enabled=True,
            remote_syslog_uses_tls=True,
            ntp_enabled=True,
            ntp_servers=["10.200.0.10"],
            firmware_lifecycle_eol=False,
        ),
    )


def _insecure_posture() -> CanonicalBmcPosture:
    return CanonicalBmcPosture(
        collector_id="coll-01",
        identity=DeviceIdentity(
            vendor=VendorType.SUPERMICRO_BMC,
            product_family="Supermicro BMC",
            hardware_generation="X12/X13",
            management_address="10.200.10.99",
            firmware_version="01.02.05",
        ),
        authentication=AuthenticationPosture(
            accounts=[
                LocalAccountSummary(
                    username="ADMIN",
                    role_id="Administrator",
                    enabled=True,
                    is_default_account=True,
                    has_admin_privileges=True,
                )
            ],
            mfa_supported=True,
            mfa_enforced=False,
            min_password_length=6,
            account_lockout_threshold=0,
            session_timeout_seconds=7200,
            collector_account_has_admin_privilege=True,
            directory_binding=DirectoryBindingPosture(
                enabled=True,
                directory_type="LDAP",
                uses_ldaps_or_starttls=False,
                verifies_directory_cert=False,
            ),
        ),
        tls=TlsCertificatePosture(
            is_self_signed=True,
            days_until_expiry=-5,
            key_algorithm="RSA",
            key_size_bits=1024,
            supported_tls_versions=["TLSv1.0", "TLSv1.2"],
            weak_ciphers_enabled=["TLS_RSA_WITH_3DES_EDE_CBC_SHA"],
            http_enabled=True,
            http_redirects_to_https=False,
            hsts_enabled=False,
        ),
        ipmi=IpmiPosture(
            ipmi_over_lan_enabled=True,
            ipmi_v15_enabled=True,
            cipher_suite_zero_enabled=True,
            anonymous_login_enabled=True,
        ),
        network_services=NetworkServicesPosture(
            snmp_enabled=True,
            snmp_v1_or_v2c_enabled=True,
            telnet_enabled=True,
            ssdp_upnp_enabled=True,
            ip_firewall_acl_enabled=False,
        ),
        hardware_security=HardwareSecurityPosture(
            kcs_interface_policy=HostInterfacePolicy.UNRESTRICTED_OPEN,
            security_override_switch_active=True,
            silicon_root_of_trust_enabled=False,
        ),
        remote_access=RemoteAccessPosture(
            kvm_console_enabled=True,
            kvm_encryption_enforced=False,
            virtual_media_attached=True,
        ),
        operational_hygiene=OperationalHygienePosture(
            remote_syslog_enabled=False,
            ntp_enabled=False,
            firmware_lifecycle_eol=True,
        ),
    )


def test_policy_engine_produces_zero_findings_on_hardened_and_flags_all_insecure_vectors() -> None:
    engine = PolicyAssessmentEngine()
    assert engine.rule_count >= 30

    dev_id = uuid4()
    clean_findings = engine.evaluate(posture=_hardened_posture(), device_id=dev_id)
    assert clean_findings == []

    bad_findings = engine.evaluate(posture=_insecure_posture(), device_id=dev_id)
    rule_ids = {f.rule_id for f in bad_findings}
    assert {
        "BMC-AUTH-001",
        "BMC-AUTH-002",
        "BMC-AUTH-003",
        "BMC-AUTH-004",
        "BMC-AUTH-005",
        "BMC-AUTH-006",
        "BMC-DIR-001",
        "BMC-DIR-002",
        "BMC-TLS-001",
        "BMC-TLS-002",
        "BMC-TLS-003",
        "BMC-TLS-004",
        "BMC-TLS-005",
        "BMC-TLS-006",
        "BMC-TLS-007",
        "BMC-IPMI-001",
        "BMC-IPMI-002",
        "BMC-IPMI-003",
        "BMC-IPMI-004",
        "BMC-NET-001",
        "BMC-NET-002",
        "BMC-NET-003",
        "BMC-NET-004",
        "BMC-HW-001",
        "BMC-HW-002",
        "BMC-HW-003",
        "BMC-REM-001",
        "BMC-REM-002",
        "BMC-OPS-001",
        "BMC-OPS-002",
        "BMC-FW-001",
    }.issubset(rule_ids)

    risk_engine = DeterministicRiskEngine()
    clean_risk = risk_engine.score(clean_findings)
    bad_risk = risk_engine.score(bad_findings)
    assert clean_risk.overall_score == 0.0
    assert bad_risk.overall_score == 82.5
    assert bad_risk.firmware_risk.score == 30.0
    assert bad_risk.ring_minus_3_risk.score == 100.0
    assert bad_risk.network_exposure_risk.score == 100.0
    assert len(bad_risk.authentication_risk.top_drivers) > 0


def test_deterministic_drift_engine_baseline_and_snapshot_diffs() -> None:
    drift_engine = ConfigurationDriftEngine()
    dev_id = uuid4()
    base = _hardened_posture()
    mutated = base.model_copy(deep=True)
    mutated.ipmi.cipher_suite_zero_enabled = True
    mutated.hardware_security.kcs_interface_policy = HostInterfacePolicy.UNRESTRICTED_OPEN

    snap_diff = drift_engine.compare_snapshots(
        device_id=dev_id,
        previous_snapshot_id=uuid4(),
        current_snapshot_id=uuid4(),
        previous_posture=base,
        current_posture=mutated,
    )
    paths = {c.field_path for c in snap_diff.changes}
    assert paths == {"ipmi.cipher_suite_zero_enabled", "hardware_security.kcs_interface_policy"}
    assert all(c.severity == Severity.CRITICAL for c in snap_diff.changes)

    baseline_diff = drift_engine.compare_against_baseline(
        device_id=dev_id,
        baseline_id=uuid4(),
        current_snapshot_id=uuid4(),
        expected_controls={
            "ipmi.cipher_suite_zero_enabled": False,
            "operational_hygiene.remote_syslog_enabled": True,
        },
        current_posture=mutated,
    )
    assert len(baseline_diff.changes) == 1
    assert baseline_diff.changes[0].field_path == "ipmi.cipher_suite_zero_enabled"


def test_advisory_catalog_offline_import_and_kev_matching(tmp_path: Path) -> None:
    bundle_file = tmp_path / "offline-advisories.json"
    synthetic_advisory = AdvisoryRecord(
        cve_id="CVE-2099-00001",
        source="synthetic_test_feed",
        vendor=VendorType.SUPERMICRO_BMC,
        hardware_generation="X12/X13",
        affected_firmware_range="<01.04.00",
        fixed_in_version="01.04.00",
        severity=Severity.HIGH,
        cvss_v3_score=9.1,
        in_cisa_kev=True,
        title="Synthetic Test BMC Firmware Vulnerability",
        description="Synthetic advisory used exclusively to validate range matching and KEV scoring.",
        references=["https://example.invalid/advisory"],
    )
    bundle_file.write_text(
        json.dumps([synthetic_advisory.model_dump(mode="json")]),
        encoding="utf-8",
    )

    catalog = AdvisoryCatalog()
    assert catalog.import_offline_bundle(bundle_file) == 1

    # Matches vulnerable 01.02.05 and escalates to CRITICAL due to in_cisa_kev=True
    matches = catalog.match_posture(posture=_insecure_posture(), device_id=uuid4())
    assert len(matches) == 1
    assert matches[0].detection_method == DetectionMethod.CVE_MATCH
    assert matches[0].severity == Severity.CRITICAL
    assert matches[0].in_cisa_kev is True

    # Does not match patched 01.04.12
    patched = _insecure_posture()
    patched.identity.firmware_version = "01.04.12"
    assert catalog.match_posture(posture=patched, device_id=uuid4()) == []
