"""Phase C end-to-end tests: Storage Arrays & Fibre Channel SAN Fabrics (8 vendor platforms)."""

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
from blackwarden_collector.mock_lab import MockRedfishServer, generate_ephemeral_ca_and_leaf
from blackwarden_collector.mock_lab.rest_server import MockRestServer
from blackwarden_collector.mock_lab.storage_fixtures import (
    brocade_fos_san_fixture,
    dell_powerstore_fixture,
    hpe_alletra_fixture,
    huawei_oceanstor_fixture,
    ibm_flashsystem_fixture,
    netapp_ontap_misconfigured_fixture,
    pure_flasharray_fixture,
    seagate_corvault_redfish_fixture,
)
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


def test_phase_c_all_eight_storage_and_san_vendors_end_to_end() -> None:
    async def _run() -> None:
        certs = generate_ephemeral_ca_and_leaf(common_name="127.0.0.1")

        rest_specs = [
            (VendorType.NETAPP, netapp_ontap_misconfigured_fixture()),
            (VendorType.PURE_STORAGE, pure_flasharray_fixture()),
            (VendorType.BROADCOM_BROCADE, brocade_fos_san_fixture()),
            (VendorType.IBM, ibm_flashsystem_fixture()),
            (VendorType.DELL_INFRA, dell_powerstore_fixture()),
            (VendorType.HPE_INFRA, hpe_alletra_fixture()),
            (VendorType.HUAWEI, huawei_oceanstor_fixture()),
        ]
        rest_servers: list[tuple[VendorType, MockRestServer]] = []
        targets: list[TargetSpec] = []
        secrets_map: dict[str, BmcCredential] = {}

        # Seagate Exos CORVAULT uses Redfish + SNIA Swordfish
        seagate_fx = seagate_corvault_redfish_fixture()
        seagate_srv = MockRedfishServer(
            fixture=seagate_fx,
            cert_pem=certs.leaf_cert_pem,
            key_pem=certs.leaf_key_pem,
        )

        try:
            for idx, (vendor, fx) in enumerate(rest_specs):
                srv = MockRestServer(
                    fixture=fx,
                    cert_pem=certs.leaf_cert_pem,
                    key_pem=certs.leaf_key_pem,
                )
                port = await srv.start()
                rest_servers.append((vendor, srv))
                ref = f"mock://storage-{idx}"
                secrets_map[ref] = BmcCredential(username="bw-ro", password="mock-ro-token")
                targets.append(
                    TargetSpec(
                        management_address="127.0.0.1",
                        https_port=port,
                        http_port=None,
                        ssh_port=None,
                        ipmi_port=None,
                        enclave_name="dc1-san-oob",
                        asset_domain=AssetDomain.STORAGE_SAN,
                        transport_protocol=TransportProtocol.VENDOR_REST_API,
                        vendor_hint=vendor,
                        tls_policy=TlsPolicy.CUSTOM_ORG_CA,
                        secret_ref=ref,
                    )
                )

            seagate_port = await seagate_srv.start()
            secrets_map["mock://seagate"] = BmcCredential(
                username=seagate_fx.readonly_username,
                password=seagate_fx.readonly_password,
            )
            targets.append(
                TargetSpec(
                    management_address="127.0.0.1",
                    https_port=seagate_port,
                    http_port=None,
                    ssh_port=None,
                    ipmi_port=None,
                    enclave_name="dc1-san-oob",
                    asset_domain=AssetDomain.STORAGE_SAN,
                    transport_protocol=TransportProtocol.REDFISH,
                    vendor_hint=VendorType.SEAGATE,
                    tls_policy=TlsPolicy.CUSTOM_ORG_CA,
                    secret_ref="mock://seagate",
                )
            )

            config = CollectorConfig(
                organization_id=uuid4(),
                collector_id=uuid4(),
                enclave_name="dc1-san-oob",
                allowlisted_cidrs=["127.0.0.1/32"],
                allow_loopback_for_lab=True,
                custom_ca_bundle_pem=certs.ca_cert_pem,
                registry_dir=REGISTRY_VENDORS_DIR,
            )
            collector = EdgeCollector(
                config,
                secret_provider=StaticMapSecretProvider(secrets_map),
            )
            signing_secret = "phase-c-storage-signing-secret"
            bundle = await collector.collect_signed_bundle(
                targets=targets, signing_secret=signing_secret
            )
            assert len(bundle.snapshots) == 8
            assert bundle.verify_integrity(signing_secret) is True

            # Verify session-based REST servers received guaranteed logout calls
            by_rest_vendor = dict(rest_servers)
            assert by_rest_vendor[VendorType.PURE_STORAGE].logout_called is True
            assert by_rest_vendor[VendorType.BROADCOM_BROCADE].logout_called is True
            assert by_rest_vendor[VendorType.IBM].logout_called is True

            by_vendor = {snap.identity.vendor: snap for snap in bundle.snapshots}
            engine = PolicyAssessmentEngine()
            rac = RemediationAsCodeGenerator()

            # 1. NetApp ONTAP
            ontap = by_vendor[VendorType.NETAPP]
            assert ontap.identity.asset_domain == AssetDomain.STORAGE_SAN
            ontap_findings = engine.evaluate(posture=ontap, device_id=uuid4())
            ontap_rules = {f.rule_id for f in ontap_findings}
            assert {"STOR-001", "STOR-002", "STOR-003", "STOR-005"}.issubset(ontap_rules)
            ontap_plan = rac.generate_plan(
                server_id=uuid4(),
                management_address=ontap.identity.management_address,
                vendor=VendorType.NETAPP,
                findings=ontap_findings,
                artifact_format=RemediationFormat.ONTAP_CLI_SCRIPT,
            )
            assert "multi-admin-verify" in ontap_plan.artifact_content

            # 2. Pure Storage FlashArray (SafeMode + Four-Eyes + KMIP)
            pure = by_vendor[VendorType.PURE_STORAGE]
            pure_findings = engine.evaluate(posture=pure, device_id=uuid4())
            pure_rules = {f.rule_id for f in pure_findings}
            assert {"STOR-001", "STOR-002", "STOR-003", "BMC-OPS-001"}.issubset(pure_rules)
            pure_plan = rac.generate_plan(
                server_id=uuid4(),
                management_address=pure.identity.management_address,
                vendor=VendorType.PURE_STORAGE,
                findings=pure_findings,
                artifact_format=RemediationFormat.PURE_CLI_SCRIPT,
            )
            assert "eradication-delay" in pure_plan.artifact_content

            # 3. Broadcom Brocade FOS SAN switch
            fos = by_vendor[VendorType.BROADCOM_BROCADE]
            fos_findings = engine.evaluate(posture=fos, device_id=uuid4())
            fos_rules = {f.rule_id for f in fos_findings}
            assert {"STOR-004", "BMC-NET-002", "BMC-NET-004"}.issubset(fos_rules)
            fos_plan = rac.generate_plan(
                server_id=uuid4(),
                management_address=fos.identity.management_address,
                vendor=VendorType.BROADCOM_BROCADE,
                findings=fos_findings,
                artifact_format=RemediationFormat.BROCADE_FOS_CLI,
            )
            assert "defzone --noaccess" in fos_plan.artifact_content
            assert "dhchap" in fos_plan.artifact_content

            # 4. Seagate Exos CORVAULT (Redfish + Swordfish)
            sgt = by_vendor[VendorType.SEAGATE]
            assert TransportProtocol.SWORDFISH in sgt.transports_used
            sgt_rules = {f.rule_id for f in engine.evaluate(posture=sgt, device_id=uuid4())}
            assert {"STOR-003", "STOR-005"}.issubset(sgt_rules)

            # 5. IBM FlashSystem, Dell PowerStore, HPE Alletra, Huawei OceanStor
            ibm_rules = {
                f.rule_id
                for f in engine.evaluate(posture=by_vendor[VendorType.IBM], device_id=uuid4())
            }
            assert "STOR-002" in ibm_rules
            assert "STOR-001" not in ibm_rules  # Safeguarded Copy is active

            assert "STOR-001" in {
                f.rule_id
                for f in engine.evaluate(
                    posture=by_vendor[VendorType.DELL_INFRA], device_id=uuid4()
                )
            }
            assert "STOR-001" in {
                f.rule_id
                for f in engine.evaluate(posture=by_vendor[VendorType.HPE_INFRA], device_id=uuid4())
            }
            huawei_rules = {
                f.rule_id
                for f in engine.evaluate(posture=by_vendor[VendorType.HUAWEI], device_id=uuid4())
            }
            assert {"STOR-001", "STOR-002"}.issubset(huawei_rules)
        finally:
            await seagate_srv.stop()
            for _vendor, srv in rest_servers:
                await srv.stop()

    asyncio.run(_run())
