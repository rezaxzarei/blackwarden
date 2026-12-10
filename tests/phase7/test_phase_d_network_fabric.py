"""Phase D end-to-end tests: Core Network Switching & Routing across all 9 fabric vendors."""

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
from blackwarden_collector.mock_lab.network_fixtures import (
    arista_eos_spine_fixture,
    cisco_iosxe_switch_fixture,
    dell_os10_switch_fixture,
    extreme_exos_switch_fixture,
    hpe_aruba_aoscx_fixture,
    huawei_cloudengine_vrp_fixture,
    juniper_junos_router_fixture,
    nokia_srlinux_leaf_fixture,
    nvidia_cumulus_nvue_fixture,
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


def test_phase_d_all_nine_network_fabric_vendors_end_to_end() -> None:
    async def _run() -> None:
        certs = generate_ephemeral_ca_and_leaf(common_name="127.0.0.1")

        specs = [
            (VendorType.CISCO, TransportProtocol.RESTCONF_YANG, cisco_iosxe_switch_fixture()),
            (VendorType.ARISTA, TransportProtocol.ARISTA_EAPI, arista_eos_spine_fixture()),
            (VendorType.JUNIPER, TransportProtocol.VENDOR_REST_API, juniper_junos_router_fixture()),
            (VendorType.NOKIA, TransportProtocol.VENDOR_REST_API, nokia_srlinux_leaf_fixture()),
            (
                VendorType.EXTREME_NETWORKS,
                TransportProtocol.RESTCONF_YANG,
                extreme_exos_switch_fixture(),
            ),
            (
                VendorType.HUAWEI,
                TransportProtocol.RESTCONF_YANG,
                huawei_cloudengine_vrp_fixture(),
            ),
            (VendorType.DELL_INFRA, TransportProtocol.RESTCONF_YANG, dell_os10_switch_fixture()),
            (VendorType.HPE_INFRA, TransportProtocol.RESTCONF_YANG, hpe_aruba_aoscx_fixture()),
            (VendorType.NVIDIA, TransportProtocol.VENDOR_REST_API, nvidia_cumulus_nvue_fixture()),
        ]
        servers: list[MockRestServer] = []
        targets: list[TargetSpec] = []
        secrets_map: dict[str, BmcCredential] = {}

        try:
            for idx, (vendor, proto, fx) in enumerate(specs):
                srv = MockRestServer(
                    fixture=fx,
                    cert_pem=certs.leaf_cert_pem,
                    key_pem=certs.leaf_key_pem,
                )
                port = await srv.start()
                servers.append(srv)
                ref = f"mock://net-{idx}"
                secrets_map[ref] = BmcCredential(username="bw-net-ro", password="mock-net-pass")
                targets.append(
                    TargetSpec(
                        management_address="127.0.0.1",
                        https_port=port,
                        http_port=None,
                        ssh_port=None,
                        ipmi_port=None,
                        enclave_name="dc1-fabric-oob",
                        asset_domain=AssetDomain.NETWORK_FABRIC,
                        transport_protocol=proto,
                        vendor_hint=vendor,
                        tls_policy=TlsPolicy.CUSTOM_ORG_CA,
                        secret_ref=ref,
                    )
                )

            config = CollectorConfig(
                organization_id=uuid4(),
                collector_id=uuid4(),
                enclave_name="dc1-fabric-oob",
                allowlisted_cidrs=["127.0.0.1/32"],
                allow_loopback_for_lab=True,
                custom_ca_bundle_pem=certs.ca_cert_pem,
                registry_dir=REGISTRY_VENDORS_DIR,
            )
            collector = EdgeCollector(
                config,
                secret_provider=StaticMapSecretProvider(secrets_map),
            )
            signing_secret = "phase-d-network-signing-secret"
            bundle = await collector.collect_signed_bundle(
                targets=targets, signing_secret=signing_secret
            )
            assert len(bundle.snapshots) == 9
            assert bundle.verify_integrity(signing_secret) is True

            by_vendor = {snap.identity.vendor: snap for snap in bundle.snapshots}
            engine = PolicyAssessmentEngine()
            rac = RemediationAsCodeGenerator()

            # 1. Cisco IOS-XE
            cisco = by_vendor[VendorType.CISCO]
            cisco_findings = engine.evaluate(posture=cisco, device_id=uuid4())
            cisco_rules = {f.rule_id for f in cisco_findings}
            assert {
                "NET-001",
                "NET-002",
                "NET-003",
                "NET-004",
                "NET-005",
                "BMC-NET-001",
                "BMC-NET-002",
            }.issubset(cisco_rules)
            cisco_plan = rac.generate_plan(
                server_id=uuid4(),
                management_address=cisco.identity.management_address,
                vendor=VendorType.CISCO,
                findings=cisco_findings,
                artifact_format=RemediationFormat.CISCO_CLI_DIFF,
            )
            assert "COPP-MGMT-HARDENED" in cisco_plan.artifact_content

            # 2. Arista EOS eAPI
            arista = by_vendor[VendorType.ARISTA]
            arista_findings = engine.evaluate(posture=arista, device_id=uuid4())
            arista_rules = {f.rule_id for f in arista_findings}
            assert {"NET-001", "NET-003", "NET-004", "NET-005"}.issubset(arista_rules)
            arista_plan = rac.generate_plan(
                server_id=uuid4(),
                management_address=arista.identity.management_address,
                vendor=VendorType.ARISTA,
                findings=arista_findings,
                artifact_format=RemediationFormat.ARISTA_EOS_CLI,
            )
            assert "GNMI-MTLS-PROFILE" in arista_plan.artifact_content

            # 3. Juniper Junos (lo0 filter + mgmt_junos + root SSH login)
            juniper = by_vendor[VendorType.JUNIPER]
            juniper_findings = engine.evaluate(posture=juniper, device_id=uuid4())
            juniper_rules = {f.rule_id for f in juniper_findings}
            assert {"NET-001", "NET-002", "NET-003", "BMC-AUTH-001"}.issubset(juniper_rules)
            juniper_plan = rac.generate_plan(
                server_id=uuid4(),
                management_address=juniper.identity.management_address,
                vendor=VendorType.JUNIPER,
                findings=juniper_findings,
                artifact_format=RemediationFormat.JUNOS_SET_COMMANDS,
            )
            assert "PROTECT-RE" in juniper_plan.artifact_content
            assert "root-login deny" in juniper_plan.artifact_content
            assert "rollback 1" in juniper_plan.rollback_guidance

            # 4. Nokia SR Linux (CPM filter + gNMI mTLS + default admin hygiene)
            nokia = by_vendor[VendorType.NOKIA]
            nokia_findings = engine.evaluate(posture=nokia, device_id=uuid4())
            nokia_rules = {f.rule_id for f in nokia_findings}
            assert {"NET-001", "NET-004", "BMC-AUTH-001"}.issubset(nokia_rules)
            nokia_plan = rac.generate_plan(
                server_id=uuid4(),
                management_address=nokia.identity.management_address,
                vendor=VendorType.NOKIA,
                findings=nokia_findings,
                artifact_format=RemediationFormat.NOKIA_MDCLI,
            )
            assert "cpm-filter" in nokia_plan.artifact_content
            assert "GRPC-MTLS" in nokia_plan.artifact_content

            # 5. Extreme, Huawei VRP, Dell OS10, HPE Aruba AOS-CX, NVIDIA Spectrum/Cumulus
            assert {"NET-001", "NET-002", "BMC-NET-001", "BMC-NET-002"}.issubset(
                {
                    f.rule_id
                    for f in engine.evaluate(
                        posture=by_vendor[VendorType.EXTREME_NETWORKS], device_id=uuid4()
                    )
                }
            )
            assert {"NET-001", "NET-003", "NET-004"}.issubset(
                {
                    f.rule_id
                    for f in engine.evaluate(
                        posture=by_vendor[VendorType.HUAWEI], device_id=uuid4()
                    )
                }
            )
            assert {"NET-001", "NET-003"}.issubset(
                {
                    f.rule_id
                    for f in engine.evaluate(
                        posture=by_vendor[VendorType.DELL_INFRA], device_id=uuid4()
                    )
                }
            )
            assert {"NET-001", "NET-002", "NET-005"}.issubset(
                {
                    f.rule_id
                    for f in engine.evaluate(
                        posture=by_vendor[VendorType.HPE_INFRA], device_id=uuid4()
                    )
                }
            )
            assert {"NET-002", "NET-004"}.issubset(
                {
                    f.rule_id
                    for f in engine.evaluate(
                        posture=by_vendor[VendorType.NVIDIA], device_id=uuid4()
                    )
                }
            )
        finally:
            for srv in servers:
                await srv.stop()

    asyncio.run(_run())
