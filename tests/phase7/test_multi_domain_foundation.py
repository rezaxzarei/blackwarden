"""Phase A tests for the 20-vendor multi-domain foundation, registry, and policy packs."""

from __future__ import annotations

from pathlib import Path
from uuid import uuid4

from blackwarden_control.engine.policy import PolicyAssessmentEngine
from blackwarden_control.engine.risk import DeterministicRiskEngine

from blackwarden_core import (
    ApplianceSecurityPosture,
    AssetDomain,
    CanonicalHardwarePosture,
    CompatibilityRegistry,
    DeviceIdentity,
    NetworkControlPlanePosture,
    Severity,
    StorageSecurityPosture,
    TransportProtocol,
    VendorType,
)

REGISTRY_VENDORS_DIR = Path(__file__).resolve().parents[2] / "registry" / "vendors"

EXPECTED_20_MANUFACTURERS: set[str] = {
    "Dell Technologies",
    "Hewlett Packard Enterprise",
    "Cisco",
    "Lenovo",
    "Super Micro Computer, Inc.",
    "Arista Networks",
    "NVIDIA",
    "Juniper Networks",
    "Huawei",
    "IBM",
    "NetApp",
    "Pure Storage",
    "Fortinet",
    "Palo Alto Networks",
    "Broadcom",
    "Nokia",
    "Check Point",
    "Extreme Networks",
    "F5",
    "Seagate",
}


def test_registry_covers_all_20_enterprise_manufacturers_and_4_domains() -> None:
    registry = CompatibilityRegistry.from_directory(REGISTRY_VENDORS_DIR)
    manufacturers = set(registry.list_manufacturers())

    missing = EXPECTED_20_MANUFACTURERS - manufacturers
    assert not missing, f"Missing enterprise manufacturers from registry: {missing}"

    for domain in AssetDomain:
        domain_profiles = registry.list_by_domain(domain)
        assert len(domain_profiles) >= 5, f"Expected >=5 profiles in domain {domain}"


def test_registry_matches_representative_profiles_across_all_domains() -> None:
    registry = CompatibilityRegistry.from_directory(REGISTRY_VENDORS_DIR)

    # Compute / Ring -3
    bf = registry.match(
        vendor=VendorType.NVIDIA,
        hardware_generation="BlueField-2 / BlueField-3",
        firmware_version="24.01",
    )
    assert bf is not None
    assert bf[0].asset_domain == AssetDomain.COMPUTE_BMC
    assert TransportProtocol.REDFISH in bf[1].supported_protocols

    # Storage / SAN
    corvault = registry.match(
        vendor=VendorType.SEAGATE,
        hardware_generation="CORVAULT 4U106 / Exos X",
        firmware_version="2.10",
    )
    assert corvault is not None
    assert corvault[0].asset_domain == AssetDomain.STORAGE_SAN
    assert TransportProtocol.SWORDFISH in corvault[1].supported_protocols

    # Network Fabric
    srl = registry.match(
        vendor=VendorType.NOKIA,
        hardware_generation="SR Linux 23.x / 24.x",
        firmware_version="24.3.1",
    )
    assert srl is not None
    assert srl[0].asset_domain == AssetDomain.NETWORK_FABRIC
    assert TransportProtocol.GNMI_OPENCONFIG in srl[1].supported_protocols

    # Security Appliances & ADCs
    f5os = registry.match(
        vendor=VendorType.F5,
        hardware_generation="F5OS-A / F5OS-C 1.5+",
        firmware_version="1.7.0",
    )
    assert f5os is not None
    assert f5os[0].asset_domain == AssetDomain.SECURITY_ADC
    assert TransportProtocol.RESTCONF_YANG in f5os[1].supported_protocols


def test_policy_engine_has_47_rules_and_evaluates_all_3_new_domains() -> None:
    engine = PolicyAssessmentEngine()
    risk_engine = DeterministicRiskEngine()
    assert engine.rule_count == 47

    # 1. Storage & SAN snapshot (e.g., Pure / NetApp / Brocade)
    storage_posture = CanonicalHardwarePosture(
        collector_id="edge-san-01",
        transports_used=[TransportProtocol.VENDOR_REST_API],
        identity=DeviceIdentity(
            vendor=VendorType.PURE_STORAGE,
            asset_domain=AssetDomain.STORAGE_SAN,
            device_role="all_flash_array",
            product_family="Pure Storage FlashArray",
            hardware_generation="FlashArray //X & //C",
            management_address="10.210.10.11",
            firmware_version="6.5.2",
        ),
        storage_security=StorageSecurityPosture(
            immutable_snapshots_enabled=False,
            multi_admin_verification_enabled=False,
            data_at_rest_encryption_enabled=True,
            external_kmip_enabled=False,
            san_zoning_strict_enforced=False,
            fc_dh_chap_enabled=False,
            oob_sp_isolated=False,
            manufacturing_or_usb_port_disabled=False,
        ),
    )
    stor_findings = engine.evaluate(posture=storage_posture, device_id=uuid4())
    stor_ids = {f.rule_id for f in stor_findings}
    assert {"STOR-001", "STOR-002", "STOR-003", "STOR-004", "STOR-005"}.issubset(stor_ids)
    assert not any(r.startswith(("NET-", "SEC-")) for r in stor_ids)
    stor_risk = risk_engine.score(stor_findings)
    assert stor_risk.overall_score >= 30.0
    assert any(f.rule_id == "STOR-001" and f.severity == Severity.CRITICAL for f in stor_findings)

    # 2. Core Network Fabric snapshot (e.g., Nokia SR Linux / Arista EOS)
    net_posture = CanonicalHardwarePosture(
        collector_id="edge-net-01",
        transports_used=[TransportProtocol.GNMI_OPENCONFIG],
        identity=DeviceIdentity(
            vendor=VendorType.ARISTA,
            asset_domain=AssetDomain.NETWORK_FABRIC,
            device_role="spine_switch",
            product_family="Arista 7000-Series Switches (EOS)",
            hardware_generation="7050X / 7280R / 7800R",
            management_address="10.210.20.11",
            firmware_version="4.31.2F",
        ),
        network_control_plane=NetworkControlPlanePosture(
            copp_or_cpm_filter_enabled=False,
            dedicated_mgmt_vrf_enabled=False,
            routing_auth_bgp_enabled=False,
            routing_auth_igp_enabled=False,
            netconf_strict_ssh_or_nacm_enabled=False,
            gnmi_mtls_enforced=False,
            ntp_symmetric_auth_enabled=False,
            cdp_or_lldp_exposed_on_untrusted=True,
        ),
    )
    net_findings = engine.evaluate(posture=net_posture, device_id=uuid4())
    net_ids = {f.rule_id for f in net_findings}
    assert {"NET-001", "NET-002", "NET-003", "NET-004", "NET-005"}.issubset(net_ids)
    assert not any(r.startswith(("STOR-", "SEC-")) for r in net_ids)
    net_risk = risk_engine.score(net_findings)
    assert net_risk.overall_score >= 20.0
    assert net_risk.network_exposure_risk.score >= 80.0
    assert net_risk.cryptography_risk.score >= 50.0

    # 3. Security Appliance / ADC snapshot (e.g., F5 BIG-IP / FortiGate / PAN-OS)
    sec_posture = CanonicalHardwarePosture(
        collector_id="edge-sec-01",
        transports_used=[TransportProtocol.VENDOR_REST_API],
        identity=DeviceIdentity(
            vendor=VendorType.F5,
            asset_domain=AssetDomain.SECURITY_ADC,
            device_role="hardware_adc",
            product_family="F5 BIG-IP Hardware ADC (TMOS)",
            hardware_generation="BIG-IP iSeries / TMOS 17.x",
            management_address="10.210.30.11",
            firmware_version="17.1.1",
        ),
        appliance_security=ApplianceSecurityPosture(
            mgmt_isolated_from_dataplane=False,
            trusted_host_acls_configured=False,
            ha_sync_encrypted=False,
            fips_or_cc_mode_enabled=False,
            appliance_lockdown_mode_enabled=False,
            physical_lcd_or_usb_locked=False,
        ),
    )
    sec_findings = engine.evaluate(posture=sec_posture, device_id=uuid4())
    sec_ids = {f.rule_id for f in sec_findings}
    assert {"SEC-001", "SEC-002", "SEC-003", "SEC-004", "SEC-005"}.issubset(sec_ids)
    assert not any(r.startswith(("STOR-", "NET-")) for r in sec_ids)
    sec_risk = risk_engine.score(sec_findings)
    assert sec_risk.overall_score >= 20.0
    assert sec_risk.network_exposure_risk.score >= 45.0
    assert sec_risk.authentication_risk.score >= 25.0


def test_fastapi_registry_endpoint_returns_all_20_vendors_and_domain_filters() -> None:
    from blackwarden_control.api.app import create_app
    from fastapi.testclient import TestClient

    app = create_app()
    client = TestClient(app)

    boot = client.post(
        "/api/v1/auth/bootstrap",
        json={
            "organization_name": "Matrix Test Org",
            "organization_slug": "matrix-test",
            "admin_email": "admin@matrix.local",
            "admin_password": "StrongPassword123!",
            "admin_full_name": "Admin User",
        },
    )
    assert boot.status_code == 201
    token = boot.json()["access_token"]
    headers = {"Authorization": f"Bearer {token}"}

    all_resp = client.get("/api/v1/registry", headers=headers)
    assert all_resp.status_code == 200
    items = all_resp.json()
    manufacturers = {item["manufacturer"] for item in items}
    assert EXPECTED_20_MANUFACTURERS.issubset(manufacturers)

    sec_resp = client.get("/api/v1/registry?domain=security_adc", headers=headers)
    assert sec_resp.status_code == 200
    sec_items = sec_resp.json()
    assert len(sec_items) >= 5
    assert all(item["asset_domain"] == "security_adc" for item in sec_items)
