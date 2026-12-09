"""Phase B end-to-end tests: Lenovo XCC, Cisco UCS CIMC, NVIDIA BlueField DPU, Huawei iBMC, IBM eBMC."""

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
from blackwarden_collector.mock_lab import (
    MockRedfishServer,
    generate_ephemeral_ca_and_leaf,
    get_phase_b_compute_fixtures,
)
from blackwarden_control.engine.policy import PolicyAssessmentEngine
from blackwarden_control.hardening.remediation import RemediationAsCodeGenerator

from blackwarden_core import (
    AssetDomain,
    HostInterfacePolicy,
    RemediationFormat,
    TlsPolicy,
    VendorType,
)

REGISTRY_VENDORS_DIR = Path(__file__).resolve().parents[2] / "registry" / "vendors"


def test_phase_b_five_compute_vendors_end_to_end_collection_policy_and_remediation() -> None:
    async def _run() -> None:
        certs = generate_ephemeral_ca_and_leaf(common_name="127.0.0.1")
        fixtures = get_phase_b_compute_fixtures()
        rf_servers: list[MockRedfishServer] = []
        targets: list[TargetSpec] = []
        secrets_map: dict[str, BmcCredential] = {}

        try:
            for idx, fixture in enumerate(fixtures):
                rf = MockRedfishServer(
                    fixture=fixture,
                    cert_pem=certs.leaf_cert_pem,
                    key_pem=certs.leaf_key_pem,
                )
                rf_port = await rf.start()
                rf_servers.append(rf)

                ref = f"mock://phase-b-{idx}"
                secrets_map[ref] = BmcCredential(
                    username=fixture.readonly_username,
                    password=fixture.readonly_password,
                )
                targets.append(
                    TargetSpec(
                        management_address="127.0.0.1",
                        https_port=rf_port,
                        http_port=None,
                        ssh_port=None,
                        ipmi_port=None,
                        enclave_name="dc1-compute-oob",
                        tls_policy=TlsPolicy.CUSTOM_ORG_CA,
                        secret_ref=ref,
                        is_synthetic_demo=False,
                    )
                )

            config = CollectorConfig(
                organization_id=uuid4(),
                collector_id=uuid4(),
                enclave_name="dc1-compute-oob",
                allowlisted_cidrs=["127.0.0.1/32"],
                allow_loopback_for_lab=True,
                custom_ca_bundle_pem=certs.ca_cert_pem,
                registry_dir=REGISTRY_VENDORS_DIR,
            )
            collector = EdgeCollector(
                config,
                secret_provider=StaticMapSecretProvider(secrets_map),
            )
            signing_secret = "phase-b-e2e-hmac-secret-key"
            bundle = await collector.collect_signed_bundle(
                targets=targets,
                signing_secret=signing_secret,
            )
            assert len(bundle.snapshots) == 5
            assert bundle.verify_integrity(signing_secret) is True

            by_vendor = {snap.identity.vendor: snap for snap in bundle.snapshots}
            assert set(by_vendor.keys()) == {
                VendorType.LENOVO,
                VendorType.CISCO,
                VendorType.NVIDIA,
                VendorType.HUAWEI,
                VendorType.IBM,
            }

            engine = PolicyAssessmentEngine()
            rac = RemediationAsCodeGenerator()

            # 1. Lenovo XCC2: detects open KCS + USB-over-Ethernet + IPMI + OneCLI remediation
            lenovo = by_vendor[VendorType.LENOVO]
            assert lenovo.identity.asset_domain == AssetDomain.COMPUTE_BMC
            assert lenovo.identity.hardware_generation == "XCC2 / XCC3"
            assert (
                lenovo.hardware_security.kcs_interface_policy
                == HostInterfacePolicy.UNRESTRICTED_OPEN
            )
            assert (
                lenovo.hardware_security.usb_virtual_nic_policy
                == HostInterfacePolicy.UNRESTRICTED_OPEN
            )
            assert lenovo.oem_extensions["lenovo_sed_encryption_enabled"] is True
            lenovo_findings = engine.evaluate(posture=lenovo, device_id=uuid4())
            lenovo_rules = {f.rule_id for f in lenovo_findings}
            assert {"BMC-HW-001", "BMC-IPMI-004", "BMC-TLS-006"}.issubset(lenovo_rules)
            lenovo_plan = rac.generate_plan(
                server_id=uuid4(),
                management_address=lenovo.identity.management_address,
                vendor=VendorType.LENOVO,
                findings=lenovo_findings,
                artifact_format=RemediationFormat.LENOVO_ONECLI_SCRIPT,
            )
            assert "OneCli config set IMM.LanOverUsb Disabled" in lenovo_plan.artifact_content
            assert "OneCli config restore" in lenovo_plan.rollback_guidance

            # 2. NVIDIA BlueField-3 DPU: detects Zero-Trust Restricted Mode disabled + Host Restriction off
            nv = by_vendor[VendorType.NVIDIA]
            assert nv.identity.device_role == "dpu_bmc"
            assert nv.identity.hardware_generation == "BlueField-2 / BlueField-3"
            assert nv.hardware_security.system_lockdown_mode_enabled is False
            assert (
                nv.hardware_security.kcs_interface_policy == HostInterfacePolicy.UNRESTRICTED_OPEN
            )
            assert (
                nv.hardware_security.redfish_host_interface_policy
                == HostInterfacePolicy.UNRESTRICTED_OPEN
            )
            nv_findings = engine.evaluate(posture=nv, device_id=uuid4())
            nv_rules = {f.rule_id for f in nv_findings}
            assert {"BMC-HW-001", "BMC-HW-003"}.issubset(nv_rules)
            nv_plan = rac.generate_plan(
                server_id=uuid4(),
                management_address=nv.identity.management_address,
                vendor=VendorType.NVIDIA,
                findings=nv_findings,
                artifact_format=RemediationFormat.NVIDIA_NVUE_CLI,
            )
            assert "ZeroTrustRestrictedMode" in nv_plan.artifact_content

            # 3. Cisco UCS CIMC: detects KVM encryption disabled + IP blocking off + IPMI on
            cisco = by_vendor[VendorType.CISCO]
            assert cisco.hardware_security.silicon_root_of_trust_enabled is True
            assert cisco.remote_access.kvm_encryption_enforced is False
            cisco_rules = {f.rule_id for f in engine.evaluate(posture=cisco, device_id=uuid4())}
            assert {"BMC-REM-001", "BMC-IPMI-004", "BMC-NET-004"}.issubset(cisco_rules)

            # 4. Huawei iBMC V3: detects plaintext syslog + IPMI + IP ACL off
            huawei = by_vendor[VendorType.HUAWEI]
            assert huawei.operational_hygiene.remote_syslog_uses_tls is False
            huawei_rules = {f.rule_id for f in engine.evaluate(posture=huawei, device_id=uuid4())}
            assert {"BMC-OPS-001", "BMC-IPMI-004", "BMC-NET-004"}.issubset(huawei_rules)

            # 5. IBM Power10 eBMC: hardened NIST SP 800-131A + IPMI disabled
            ibm = by_vendor[VendorType.IBM]
            assert ibm.oem_extensions["ibm_nist_800_131a_mode"] is True
            assert ibm.ipmi.ipmi_over_lan_enabled is False
            ibm_rules = {f.rule_id for f in engine.evaluate(posture=ibm, device_id=uuid4())}
            assert "BMC-IPMI-004" not in ibm_rules
            assert "BMC-HW-001" not in ibm_rules
        finally:
            for rf in rf_servers:
                await rf.stop()

    asyncio.run(_run())
