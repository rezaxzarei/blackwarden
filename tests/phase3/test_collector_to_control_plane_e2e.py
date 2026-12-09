"""End-to-end Phase 2 -> Phase 3 pipeline test: Mock BMC Lab -> Edge Collector -> Control Plane."""

from __future__ import annotations

import asyncio
from pathlib import Path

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
from blackwarden_control import ControlPlaneService, ControlPlaneSettings

from blackwarden_core.enums import Severity, TlsPolicy, VendorType

REGISTRY_VENDORS_DIR = Path(__file__).resolve().parents[2] / "registry" / "vendors"


def test_mock_bmc_lab_to_control_plane_assessment_and_overview() -> None:
    async def _run() -> None:
        # 1. Bootstrap Control Plane org, admin, collector, and approved security baseline
        cp = ControlPlaneService(
            settings=ControlPlaneSettings(
                environment="test",
                jwt_signing_secret="e2e-jwt-signing-secret-32-characters",
            )
        )
        org, _ = cp.bootstrap_organization(
            name="Enterprise Infrastructure",
            slug="ent-infra",
            admin_email="secops@ent.example",
            admin_full_name="Lead Architect",
            admin_password="EnterpriseSecOps!2026",
            demo_mode_enabled=True,
        )
        admin = cp.token_service.verify_access_token(
            cp.login(
                organization_id=org.id,
                email="secops@ent.example",
                password="EnterpriseSecOps!2026",
            )
        )
        collector_secret = "oob-enclave-hmac-signing-secret-2026"
        collector_rec = cp.register_collector(
            admin,
            name="dc1-oob-collector",
            enclave_name="dc1-oob",
            signing_secret=collector_secret,
        )
        cp.create_baseline(
            admin,
            name="Enterprise OOB Hardening Baseline",
            version="1.0",
            expected_controls={
                "ipmi.cipher_suite_zero_enabled": False,
                "network_services.telnet_enabled": False,
                "operational_hygiene.remote_syslog_enabled": True,
            },
        )

        # 2. Spin up all 4 vendor Mock BMCs (HPE iLO 6, Dell iDRAC 9, Supermicro X13, OpenBMC)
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

                ref = f"mock://node-{idx}"
                secrets_map[ref] = BmcCredential(
                    username=fixture.readonly_username,
                    password=fixture.readonly_password,
                )
                # Use distinct loopback IPs in 127.0.0.1 with unique hostnames via targets
                # Each fixture is collected separately so each gets a distinct server record.
                targets.append(
                    TargetSpec(
                        management_address="127.0.0.1",
                        https_port=rf_port,
                        http_port=None,
                        ssh_port=None,
                        ipmi_port=ipmi_port,
                        enclave_name="dc1-oob",
                        tls_policy=TlsPolicy.CUSTOM_ORG_CA,
                        secret_ref=ref,
                        is_synthetic_demo=True,
                    )
                )

            collector_cfg = CollectorConfig(
                organization_id=org.id,
                collector_id=collector_rec.id,
                enclave_name="dc1-oob",
                allowlisted_cidrs=["127.0.0.1/32"],
                allow_loopback_for_lab=True,
                custom_ca_bundle_pem=certs.ca_cert_pem,
                registry_dir=REGISTRY_VENDORS_DIR,
            )
            collector = EdgeCollector(
                collector_cfg,
                secret_provider=StaticMapSecretProvider(secrets_map),
            )
            raw_bundle = await collector.collect_signed_bundle(
                targets=targets,
                signing_secret=collector_secret,
            )

            # Give each synthetic mock snapshot a unique RFC 5737 / OOB address before re-signing
            for idx, snap in enumerate(raw_bundle.snapshots, start=10):
                snap.identity.management_address = f"10.200.10.{idx}"
            from blackwarden_core.findings import SignedSnapshotBundle

            signed_bundle = SignedSnapshotBundle.build_signed(
                organization_id=org.id,
                collector_id=collector_rec.id,
                enclave_name="dc1-oob",
                nonce="e2e00001111222233334444555566667",
                snapshots=raw_bundle.snapshots,
                signing_secret=collector_secret,
            )

            # 3. Ingest into Control Plane and verify findings, risk scores, drift & overview
            summary = cp.ingest_signed_bundle(signed_bundle)
            assert summary.devices_processed == 4
            assert summary.critical_findings >= 4
            assert summary.drift_events_detected >= 2

            servers = {s.vendor: s for s in cp.list_servers(admin)}
            assert len(servers) == 4

            hpe_score = servers[VendorType.HPE_ILO.value].latest_risk_score
            dell_score = servers[VendorType.DELL_IDRAC.value].latest_risk_score
            sm_score = servers[VendorType.SUPERMICRO_BMC.value].latest_risk_score
            assert hpe_score is not None and dell_score is not None and sm_score is not None
            assert hpe_score < 20.0
            assert dell_score > hpe_score
            assert sm_score > hpe_score

            crit_rules = {f.rule_id for f in cp.list_findings(admin, severity=Severity.CRITICAL)}
            assert {"BMC-IPMI-001", "BMC-HW-001", "BMC-DIR-001", "BMC-NET-001"}.issubset(crit_rules)

            overview = cp.get_executive_overview(admin)
            assert overview["total_servers"] == 4
            assert overview["critical_findings"] >= 4
            assert overview["audit_chain_valid"] is True
        finally:
            for rf in rf_servers:
                await rf.stop()
            for ipmi in ipmi_servers:
                ipmi.stop()

    asyncio.run(_run())
