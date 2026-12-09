"""Phase 2 end-to-end integration test across all 4 Mock BMC vendors and air-gapped export."""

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
    MockIpmiServer,
    MockRedfishServer,
    generate_ephemeral_ca_and_leaf,
    get_mock_device_fixtures,
)

from blackwarden_core.enums import CompatibilityTier, HostInterfacePolicy, TlsPolicy, VendorType
from blackwarden_core.findings import SignedSnapshotBundle

REGISTRY_VENDORS_DIR = Path(__file__).resolve().parents[2] / "registry" / "vendors"


def test_full_edge_collector_sweep_across_four_vendors_and_air_gap_export(
    tmp_path: Path,
) -> None:
    async def _run() -> None:
        certs = generate_ephemeral_ca_and_leaf(common_name="127.0.0.1")
        fixtures = get_mock_device_fixtures()
        rf_servers: list[MockRedfishServer] = []
        ipmi_servers: list[MockIpmiServer] = []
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

                ipmi = MockIpmiServer(
                    cipher_suite_zero_enabled=fixture.ipmi_cipher_zero_enabled,
                    anonymous_login_enabled=fixture.ipmi_anonymous_login_enabled,
                )
                ipmi_port = await ipmi.start()
                ipmi_servers.append(ipmi)

                ref = f"mock://target-{idx}"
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
                        ipmi_port=ipmi_port,
                        enclave_name="dc-mock-oob",
                        tls_policy=TlsPolicy.CUSTOM_ORG_CA,
                        secret_ref=ref,
                        is_synthetic_demo=True,
                    )
                )

            config = CollectorConfig(
                organization_id=uuid4(),
                collector_id=uuid4(),
                enclave_name="dc-mock-oob",
                allowlisted_cidrs=["127.0.0.1/32"],
                allow_loopback_for_lab=True,
                custom_ca_bundle_pem=certs.ca_cert_pem,
                registry_dir=REGISTRY_VENDORS_DIR,
            )
            collector = EdgeCollector(
                config,
                secret_provider=StaticMapSecretProvider(secrets_map),
            )
            signing_secret = "phase2-e2e-signing-secret"
            bundle = await collector.collect_signed_bundle(
                targets=targets,
                signing_secret=signing_secret,
            )

            assert len(bundle.snapshots) == 4
            assert bundle.verify_integrity(signing_secret) is True

            by_vendor = {snap.identity.vendor: snap for snap in bundle.snapshots}

            # 1. HPE iLO 6 hardened
            hpe = by_vendor[VendorType.HPE_ILO]
            assert hpe.identity.hardware_generation == "iLO 6"
            assert hpe.identity.compatibility_tier == CompatibilityTier.PARTIALLY_SUPPORTED
            assert hpe.hardware_security.silicon_root_of_trust_enabled is True
            assert hpe.hardware_security.kcs_interface_policy == (
                HostInterfacePolicy.RESTRICTED_AUTHENTICATED
            )
            assert hpe.authentication.mfa_enforced is True
            assert hpe.authentication.collector_account_has_admin_privilege is False
            assert hpe.tls.hsts_enabled is True
            assert hpe.ipmi.cipher_suite_zero_enabled is False

            # 2. Dell iDRAC 9 misconfigured
            dell = by_vendor[VendorType.DELL_IDRAC]
            assert dell.identity.hardware_generation == "iDRAC 9"
            assert dell.hardware_security.system_lockdown_mode_enabled is False
            assert dell.hardware_security.usb_virtual_nic_policy == (
                HostInterfacePolicy.UNRESTRICTED_OPEN
            )
            assert dell.authentication.directory_binding.uses_ldaps_or_starttls is False
            assert dell.remote_access.virtual_media_attached is True
            assert dell.network_services.snmp_v1_or_v2c_enabled is True

            # 3. Supermicro X13 with IPMI Cipher Suite 0 & unrestricted KCS
            sm = by_vendor[VendorType.SUPERMICRO_BMC]
            assert sm.identity.hardware_generation == "X12/X13"
            assert sm.hardware_security.kcs_interface_policy == (
                HostInterfacePolicy.UNRESTRICTED_OPEN
            )
            assert sm.ipmi.cipher_suite_zero_enabled is True
            assert sm.ipmi.anonymous_login_enabled is True
            assert sm.network_services.telnet_enabled is True

            # 4. OpenBMC
            obmc = by_vendor[VendorType.OPENBMC]
            assert obmc.identity.hardware_generation == "OpenBMC"
            assert obmc.identity.compatibility_tier == CompatibilityTier.EXPERIMENTAL
            assert obmc.oem_extensions.get("openbmc_mtls_enabled") is True

            # Verify zero leaked sessions & zero writes across every Mock BMC
            for srv in rf_servers:
                assert srv.active_session_count == 0
                assert srv.write_attempts_blocked == 0

            # Air-gapped bundle export & round-trip verification (zero leaked passwords!)
            export_file = tmp_path / "oob-snapshot-bundle.json"
            EdgeCollector.export_air_gapped_bundle(bundle, export_file)
            raw_text = export_file.read_text(encoding="utf-8")
            assert "mock-readonly-pass-only" not in raw_text
            assert signing_secret not in raw_text

            reloaded = SignedSnapshotBundle.model_validate_json(raw_text)
            assert reloaded.verify_integrity(signing_secret) is True
        finally:
            for srv in rf_servers:
                await srv.stop()
            for ipmi_srv in ipmi_servers:
                ipmi_srv.stop()

    asyncio.run(_run())
