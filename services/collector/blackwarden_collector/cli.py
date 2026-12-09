"""Runnable CLI for the Edge Collector & local Mock BMC Lab demonstration."""

from __future__ import annotations

import argparse
import asyncio
import json
import secrets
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
from blackwarden_core.enums import TlsPolicy


async def _run_mock_lab_demo(output_path: Path | None) -> int:
    """Spin up local ephemeral HTTPS Redfish + UDP IPMI mock BMCs and collect a signed bundle."""
    cert_bundle = generate_ephemeral_ca_and_leaf(common_name="127.0.0.1")
    fixtures = get_mock_device_fixtures()
    servers: list[MockRedfishServer] = []
    ipmi_servers: list[MockIpmiServer] = []
    targets: list[TargetSpec] = []
    secrets_map: dict[str, BmcCredential] = {}

    try:
        for idx, fixture in enumerate(fixtures):
            rf_server = MockRedfishServer(
                fixture=fixture,
                cert_pem=cert_bundle.leaf_cert_pem,
                key_pem=cert_bundle.leaf_key_pem,
            )
            rf_port = await rf_server.start()
            servers.append(rf_server)

            ipmi_srv = MockIpmiServer(
                cipher_suite_zero_enabled=fixture.ipmi_cipher_zero_enabled,
                anonymous_login_enabled=fixture.ipmi_anonymous_login_enabled,
            )
            ipmi_port = await ipmi_srv.start()
            ipmi_servers.append(ipmi_srv)

            ref = f"mock://device-{idx}"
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
                    enclave_name="mock-lab-oob",
                    tls_policy=TlsPolicy.CUSTOM_ORG_CA,
                    secret_ref=ref,
                    is_synthetic_demo=True,
                )
            )

        registry_dir = Path(__file__).resolve().parents[3] / "registry" / "vendors"
        config = CollectorConfig(
            organization_id=uuid4(),
            collector_id=uuid4(),
            enclave_name="mock-lab-oob",
            allowlisted_cidrs=["127.0.0.1/32"],
            allow_loopback_for_lab=True,
            custom_ca_bundle_pem=cert_bundle.ca_cert_pem,
            registry_dir=registry_dir if registry_dir.is_dir() else None,
        )
        collector = EdgeCollector(
            config,
            secret_provider=StaticMapSecretProvider(secrets_map),
        )
        signing_secret = secrets.token_hex(32)
        bundle = await collector.collect_signed_bundle(
            targets=targets,
            signing_secret=signing_secret,
        )

        # Verify zero leaked sessions on every mock BMC
        leaked = sum(srv.active_session_count for srv in servers)
        summary = {
            "mode": "synthetic_mock_bmc_lab",
            "devices_collected": len(bundle.snapshots),
            "signature_verified": bundle.verify_integrity(signing_secret),
            "active_sessions_remaining_on_mock_bmcs": leaked,
            "devices": [
                {
                    "vendor": s.identity.vendor.value,
                    "generation": s.identity.hardware_generation,
                    "firmware": s.identity.firmware_version,
                    "compatibility_tier": s.identity.compatibility_tier.value,
                    "ipmi_cipher_zero": s.ipmi.cipher_suite_zero_enabled,
                    "silicon_rot": s.hardware_security.silicon_root_of_trust_enabled,
                    "lockdown_mode": s.hardware_security.system_lockdown_mode_enabled,
                }
                for s in bundle.snapshots
            ],
        }
        if output_path is not None:
            EdgeCollector.export_air_gapped_bundle(bundle, output_path)
            summary["exported_bundle_path"] = str(output_path)

        print(json.dumps(summary, indent=2))
        return 0
    finally:
        for srv in servers:
            await srv.stop()
        for ipmi_srv in ipmi_servers:
            ipmi_srv.stop()


def main() -> int:
    parser = argparse.ArgumentParser(
        prog="blackwarden-collector",
        description="Blackwarden stateless OOB Edge Collector",
    )
    parser.add_argument(
        "--demo-mock-lab",
        action="store_true",
        help="Run a self-contained local Mock BMC Lab sweep (HPE/Dell/Supermicro/OpenBMC).",
    )
    parser.add_argument(
        "--out",
        type=Path,
        default=None,
        help="Optional output path to write the signed air-gapped JSON snapshot bundle.",
    )
    args = parser.parse_args()
    if args.demo_mock_lab:
        return asyncio.run(_run_mock_lab_demo(args.out))
    parser.print_help()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
