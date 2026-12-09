"""Phase 4 tests for Compliance Center, Remediation-as-Code & ControlPlaneService integration."""

from __future__ import annotations

import json
from uuid import uuid4

import pytest
from blackwarden_control import (
    AuthorizationError,
    ComplianceCenterEngine,
    ControlPlaneService,
    ControlPlaneSettings,
    RemediationAsCodeGenerator,
)

from blackwarden_core.enums import (
    DetectionMethod,
    HostInterfacePolicy,
    OutlierCategory,
    RemediationFormat,
    Severity,
    VendorType,
)
from blackwarden_core.findings import SecurityFindingContract, SignedSnapshotBundle
from blackwarden_core.posture import (
    CanonicalBmcPosture,
    DeviceIdentity,
    HardwareSecurityPosture,
    IpmiPosture,
    NetworkServicesPosture,
    OperationalHygienePosture,
)


def _sample_findings(device_id: object) -> list[SecurityFindingContract]:
    assert isinstance(device_id, type(uuid4()))
    return [
        SecurityFindingContract(
            rule_id="BMC-IPMI-001",
            title="IPMI Cipher Suite 0 Enabled",
            severity=Severity.CRITICAL,
            affected_device_id=device_id,
            affected_address="10.200.10.22",
            detection_method=DetectionMethod.PASSIVE_PROBE,
            security_impact="Authentication bypass over RMCP+.",
            remediation_recommendation="Disable IPMI Cipher Suite 0 and IPMI-over-LAN.",
            confidence_score=0.99,
        ),
        SecurityFindingContract(
            rule_id="BMC-HW-001",
            title="Unrestricted Host-to-BMC Pivot Interface Enabled",
            severity=Severity.CRITICAL,
            affected_device_id=device_id,
            affected_address="10.200.10.22",
            detection_method=DetectionMethod.DETERMINISTIC_RULE,
            security_impact="Host OS root can pivot to Ring -3 BMC.",
            remediation_recommendation="Disable OS-to-BMC USB pass-through and restrict KCS.",
            confidence_score=0.98,
        ),
        SecurityFindingContract(
            rule_id="BMC-NET-001",
            title="Cleartext Telnet Management Service Enabled",
            severity=Severity.CRITICAL,
            affected_device_id=device_id,
            affected_address="10.200.10.22",
            detection_method=DetectionMethod.DETERMINISTIC_RULE,
            security_impact="Transmits credentials in cleartext.",
            remediation_recommendation="Disable Telnet immediately.",
            confidence_score=0.95,
        ),
    ]


def test_compliance_center_computes_accurate_framework_coverage() -> None:
    engine = ComplianceCenterEngine()

    # Zero findings -> 100% across all frameworks
    perfect = engine.evaluate_frameworks([])
    assert len(perfect) == 3
    assert all(fw.compliance_percent == 100.0 and fw.failed_controls == 0 for fw in perfect)

    # With Critical IPMI/HW/Telnet findings -> specific controls fail
    reports = {fw.framework_id: fw for fw in engine.evaluate_frameworks(_sample_findings(uuid4()))}
    nist = reports["NIST-800-53"]
    assert nist.compliance_percent < 100.0
    nist_by_id = {c.control_id: c for c in nist.controls}
    assert nist_by_id["NIST-800-53:IA-2"].passed is False
    assert nist_by_id["NIST-800-53:AC-3"].passed is False
    assert nist_by_id["NIST-800-53:CM-7"].passed is False
    assert nist_by_id["NIST-800-53:SC-17"].passed is True

    stig = reports["DISA-STIG-BMC"]
    stig_by_id = {c.control_id: c for c in stig.controls}
    assert stig_by_id["DISA-STIG:BMC-IPMI-001"].passed is False
    assert stig_by_id["DISA-STIG:BMC-HW-001"].passed is False


def test_remediation_as_code_generates_safe_ansible_cli_and_redfish_diff() -> None:
    gen = RemediationAsCodeGenerator()
    dev_id = uuid4()
    findings = _sample_findings(dev_id)

    # 1. Ansible Playbook
    ansible_plan = gen.generate_plan(
        server_id=dev_id,
        management_address="10.200.10.22",
        vendor=VendorType.DELL_IDRAC,
        findings=findings,
        artifact_format=RemediationFormat.ANSIBLE_PLAYBOOK,
    )
    assert ansible_plan.priority == Severity.CRITICAL
    assert "validate_certs: true" in ansible_plan.artifact_content
    assert "BMC_CHANGE_ADMIN_PASS" in ansible_plan.artifact_content
    assert "pre-change" in ansible_plan.artifact_content.lower()
    assert "racadm" in ansible_plan.rollback_guidance

    # 2. Dell Vendor CLI script
    cli_plan = gen.generate_plan(
        server_id=dev_id,
        management_address="10.200.10.22",
        vendor=VendorType.DELL_IDRAC,
        findings=findings,
        artifact_format=RemediationFormat.DELL_RACADM_SCRIPT,
    )
    assert 'DRY_RUN="${DRY_RUN:-1}"' in cli_plan.artifact_content
    assert "racadm" in cli_plan.artifact_content
    assert "OS-BMC.AdminState Disabled" in cli_plan.artifact_content

    # 3. Redfish PATCH JSON diff
    diff_plan = gen.generate_plan(
        server_id=dev_id,
        management_address="10.200.10.22",
        vendor=VendorType.SUPERMICRO_BMC,
        findings=findings,
        artifact_format=RemediationFormat.REDFISH_PATCH_DIFF,
    )
    parsed = json.loads(diff_plan.artifact_content)
    assert parsed["mode"] == "dry_run_preview_only"
    assert parsed["auto_reboot"] is False
    assert parsed["auto_firmware_flash"] is False
    assert len(parsed["redfish_patches"]) == 3


def test_control_plane_phase4_end_to_end_analytics_compliance_and_rbac() -> None:
    cp = ControlPlaneService(
        settings=ControlPlaneSettings(
            environment="test",
            jwt_signing_secret="phase4-control-plane-jwt-secret-32chars",
        )
    )
    org, _ = cp.bootstrap_organization(
        name="Phase4 Infra",
        slug="phase4-infra",
        admin_email="admin@phase4.example",
        admin_full_name="Phase4 Admin",
        admin_password="Phase4AdminPassword!2026",
    )
    admin = cp.token_service.verify_access_token(
        cp.login(
            organization_id=org.id,
            email="admin@phase4.example",
            password="Phase4AdminPassword!2026",
        )
    )
    cp.create_user(
        admin,
        email="viewer@phase4.example",
        full_name="Viewer",
        role="viewer",
        password="Phase4ViewerPassword!2026",
    )
    viewer = cp.token_service.verify_access_token(
        cp.login(
            organization_id=org.id,
            email="viewer@phase4.example",
            password="Phase4ViewerPassword!2026",
        )
    )
    collector_secret = "phase4-collector-signing-secret-999"
    collector = cp.register_collector(
        admin,
        name="dc1-coll",
        enclave_name="dc1-oob",
        signing_secret=collector_secret,
    )

    # Ingest 4 normal + 1 drifted HPE iLO 6 nodes
    snaps: list[CanonicalBmcPosture] = []
    for i in range(1, 6):
        is_rogue = i == 5
        snaps.append(
            CanonicalBmcPosture(
                collector_id=str(collector.id),
                identity=DeviceIdentity(
                    vendor=VendorType.HPE_ILO,
                    product_family="iLO",
                    hardware_generation="iLO 6",
                    management_address=f"10.200.30.{i}",
                    enclave_name="dc1-oob",
                    firmware_version="1.58",
                ),
                ipmi=IpmiPosture(
                    ipmi_over_lan_enabled=is_rogue,
                    cipher_suite_zero_enabled=is_rogue,
                ),
                network_services=NetworkServicesPosture(telnet_enabled=is_rogue),
                hardware_security=HardwareSecurityPosture(
                    kcs_interface_policy=(
                        HostInterfacePolicy.UNRESTRICTED_OPEN
                        if is_rogue
                        else HostInterfacePolicy.DISABLED
                    )
                ),
                operational_hygiene=OperationalHygienePosture(
                    remote_syslog_enabled=not is_rogue,
                    ntp_enabled=True,
                ),
            )
        )

    bundle = SignedSnapshotBundle.build_signed(
        organization_id=org.id,
        collector_id=collector.id,
        enclave_name="dc1-oob",
        nonce="phase4nonce1234567890abcdef12345",
        snapshots=snaps,
        signing_secret=collector_secret,
    )
    cp.ingest_signed_bundle(bundle)

    # 1. Peer-group outlier analysis detects the 5th node
    peer_reports = cp.run_peer_group_outlier_analysis(admin)
    assert len(peer_reports) == 5
    flagged = [r for r in peer_reports if r.is_outlier]
    assert len(flagged) == 1
    rogue_srv_id = flagged[0].device_id

    # 2. Ingest RFC 5424 syslog burst on rogue node & run behavioral auth analysis
    burst_lines = [
        f"<38>1 2026-12-09T03:00:{sec:02d}Z ilo-05 iLO - AUTH01 - Login failed for user=ADMIN from 10.200.99.9"
        for sec in range(15)
    ]
    ingested_count = cp.ingest_syslog_lines(admin, server_id=rogue_srv_id, lines=burst_lines)
    assert ingested_count == 15
    beh_reports = cp.run_behavioral_auth_analysis(admin)
    assert len(beh_reports) == 1
    assert beh_reports[0].is_outlier is True
    assert beh_reports[0].category == OutlierCategory.BEHAVIORAL_AUTH_OUTLIER

    # 3. Compliance Center reflects failing controls
    compliance = cp.get_compliance_report(viewer)
    assert len(compliance) == 3
    assert any(fw.failed_controls > 0 for fw in compliance)

    # 4. RBAC check: Viewer cannot generate remediation plans; Admin can
    with pytest.raises(AuthorizationError):
        cp.generate_remediation_plan(viewer, server_id=rogue_srv_id)

    plan = cp.generate_remediation_plan(
        admin,
        server_id=rogue_srv_id,
        artifact_format=RemediationFormat.HPE_ILOREST_SCRIPT,
    )
    assert "ilorest" in plan.artifact_content
    assert len(cp.list_remediation_plans(viewer)) == 1
    assert cp.store.verify_audit_chain(org.id) is True
