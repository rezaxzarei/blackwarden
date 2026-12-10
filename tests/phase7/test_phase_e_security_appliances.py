"""Phase E end-to-end tests: Security Appliances & Hardware ADCs across all 6 platforms."""

from __future__ import annotations

import asyncio
from pathlib import Path
from uuid import uuid4

from blackwarden_collector.collector import EdgeCollector
from blackwarden_collector.config import (
    BmcCredential,
    CollectorConfig,
    StaticMapSecretProvider,
    TargetSpec,
)
from blackwarden_collector.mock_lab import generate_ephemeral_ca_and_leaf
from blackwarden_collector.mock_lab.appliance_fixtures import (
    checkpoint_gaia_fixture,
    cisco_ftd_firewall_fixture,
    f5_bigip_tmos_fixture,
    fortinet_fortigate_fixture,
    juniper_srx_firewall_fixture,
    palo_alto_panos_fixture,
)
from blackwarden_collector.mock_lab.rest_server import MockRestServer
from blackwarden_control.engine.policy import PolicyAssessmentEngine
from blackwarden_control.hardening.remediation import RemediationAsCodeGenerator

from blackwarden_core import (
    AssetDomain,
    RemediationFormat,
    TlsPolicy,
    TransportProtocol,
    VendorType,
)

REGISTRY_VENDORS_DIR = Path(__file__).resolve().parents[2] / "registry" / "vendors"


def test_phase_e_all_six_security_appliances_and_adcs_end_to_end() -> None:
    async def _run() -> None:
        certs = generate_ephemeral_ca_and_leaf(common_name="127.0.0.1")

        specs = [
            (VendorType.FORTINET, fortinet_fortigate_fixture()),
            (VendorType.PALO_ALTO, palo_alto_panos_fixture()),
            (VendorType.CHECK_POINT, checkpoint_gaia_fixture()),
            (VendorType.F5, f5_bigip_tmos_fixture()),
            (VendorType.CISCO, cisco_ftd_firewall_fixture()),
            (VendorType.JUNIPER, juniper_srx_firewall_fixture()),
        ]
        servers: list[tuple[VendorType, MockRestServer]] = []
        targets: list[TargetSpec] = []
        secrets_map: dict[str, BmcCredential] = {}

        try:
            for idx, (vendor, fx) in enumerate(specs):
                srv = MockRestServer(
                    fixture=fx,
                    cert_pem=certs.leaf_cert_pem,
                    key_pem=certs.leaf_key_pem,
                )
                port = await srv.start()
                servers.append((vendor, srv))
                ref = f"mock://sec-{idx}"
                secrets_map[ref] = BmcCredential(username="bw-sec-ro", password="mock-api-key")
                targets.append(
                    TargetSpec(
                        management_address="127.0.0.1",
                        https_port=port,
                        http_port=None,
                        ssh_port=None,
                        ipmi_port=None,
                        enclave_name="dc1-dmz-oob",
                        asset_domain=AssetDomain.SECURITY_ADC,
                        transport_protocol=TransportProtocol.VENDOR_REST_API,
                        vendor_hint=vendor,
                        tls_policy=TlsPolicy.CUSTOM_ORG_CA,
                        secret_ref=ref,
                    )
                )

            config = CollectorConfig(
                organization_id=uuid4(),
                collector_id=uuid4(),
                enclave_name="dc1-dmz-oob",
                allowlisted_cidrs=["127.0.0.1/32"],
                allow_loopback_for_lab=True,
                custom_ca_bundle_pem=certs.ca_cert_pem,
                registry_dir=REGISTRY_VENDORS_DIR,
            )
            collector = EdgeCollector(
                config,
                secret_provider=StaticMapSecretProvider(secrets_map),
            )
            signing_secret = "phase-e-appliance-signing-secret"
            bundle = await collector.collect_signed_bundle(
                targets=targets, signing_secret=signing_secret
            )
            assert len(bundle.snapshots) == 6
            assert bundle.verify_integrity(signing_secret) is True

            by_srv = dict(servers)
            assert by_srv[VendorType.CHECK_POINT].logout_called is True
            assert by_srv[VendorType.F5].logout_called is True

            by_vendor = {snap.identity.vendor: snap for snap in bundle.snapshots}
            engine = PolicyAssessmentEngine()
            rac = RemediationAsCodeGenerator()

            # 1. Fortinet FortiGate
            fg = by_vendor[VendorType.FORTINET]
            fg_findings = engine.evaluate(posture=fg, device_id=uuid4())
            fg_rules = {f.rule_id for f in fg_findings}
            assert {"SEC-001", "SEC-002", "SEC-003", "SEC-004", "BMC-AUTH-002"}.issubset(fg_rules)
            fg_plan = rac.generate_plan(
                server_id=uuid4(),
                management_address=fg.identity.management_address,
                vendor=VendorType.FORTINET,
                findings=fg_findings,
                artifact_format=RemediationFormat.FORTIOS_CLI_SCRIPT,
            )
            assert "unset allowaccess" in fg_plan.artifact_content
            assert "trusthost1" in fg_plan.artifact_content

            # 2. Palo Alto PAN-OS
            pa = by_vendor[VendorType.PALO_ALTO]
            pa_findings = engine.evaluate(posture=pa, device_id=uuid4())
            pa_rules = {f.rule_id for f in pa_findings}
            assert {"SEC-001", "SEC-002", "SEC-003", "SEC-004", "BMC-TLS-006"}.issubset(pa_rules)
            pa_plan = rac.generate_plan(
                server_id=uuid4(),
                management_address=pa.identity.management_address,
                vendor=VendorType.PALO_ALTO,
                findings=pa_findings,
                artifact_format=RemediationFormat.PANOS_SET_COMMANDS,
            )
            assert "permitted-ip" in pa_plan.artifact_content
            assert "encryption enabled yes" in pa_plan.artifact_content

            # 3. Check Point Gaia OS
            cp = by_vendor[VendorType.CHECK_POINT]
            cp_findings = engine.evaluate(posture=cp, device_id=uuid4())
            cp_rules = {f.rule_id for f in cp_findings}
            assert {"SEC-001", "SEC-002", "SEC-003", "SEC-004"}.issubset(cp_rules)
            cp_plan = rac.generate_plan(
                server_id=uuid4(),
                management_address=cp.identity.management_address,
                vendor=VendorType.CHECK_POINT,
                findings=cp_findings,
                artifact_format=RemediationFormat.CHECKPOINT_CLISH_SCRIPT,
            )
            assert "add allowed-client" in cp_plan.artifact_content

            # 4. F5 BIG-IP TMOS (Self-IP port lockdown + httpd ACL + Appliance Mode + Secure LCD)
            f5 = by_vendor[VendorType.F5]
            f5_findings = engine.evaluate(posture=f5, device_id=uuid4())
            f5_rules = {f.rule_id for f in f5_findings}
            assert {"SEC-001", "SEC-002", "SEC-003", "SEC-004", "SEC-005"}.issubset(f5_rules)
            f5_plan = rac.generate_plan(
                server_id=uuid4(),
                management_address=f5.identity.management_address,
                vendor=VendorType.F5,
                findings=f5_findings,
                artifact_format=RemediationFormat.F5_TMSH_SCRIPT,
            )
            assert "tmsh modify net self all allow-service none" in f5_plan.artifact_content
            assert "lcd-mode" in f5_plan.artifact_content
            assert "tmsh load sys ucs" in f5_plan.rollback_guidance

            # 5. Cisco Secure Firewall FTD & Juniper SRX
            assert {"SEC-001", "SEC-002", "SEC-003", "SEC-004"}.issubset(
                {
                    f.rule_id
                    for f in engine.evaluate(posture=by_vendor[VendorType.CISCO], device_id=uuid4())
                }
            )
            assert {"SEC-001", "SEC-002", "SEC-003", "SEC-004"}.issubset(
                {
                    f.rule_id
                    for f in engine.evaluate(
                        posture=by_vendor[VendorType.JUNIPER], device_id=uuid4()
                    )
                }
            )
        finally:
            for _vendor, srv in servers:
                await srv.stop()

    asyncio.run(_run())
