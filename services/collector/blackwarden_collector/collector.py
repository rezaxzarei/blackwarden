"""Stateless OOB Edge Collector orchestrator and air-gapped signed bundle exporter."""

from __future__ import annotations

import asyncio
import secrets
from pathlib import Path

from blackwarden_collector.config import (
    BmcCredential,
    CollectorConfig,
    EnvSecretProvider,
    SecretProvider,
    TargetSpec,
)
from blackwarden_collector.profiles import resolve_oem_profile
from blackwarden_collector.profiles.appliances import resolve_appliance_rest_normalizer
from blackwarden_collector.profiles.network import resolve_network_rest_normalizer
from blackwarden_collector.profiles.storage import (
    BaseVendorRestNormalizer,
    resolve_storage_rest_normalizer,
)
from blackwarden_collector.scheduler import SessionSafeScheduler
from blackwarden_collector.security import TargetAllowlistGuard
from blackwarden_collector.tls import EnterpriseTlsManager, PassiveTlsInspection
from blackwarden_collector.transports import (
    HttpExposureResult,
    IpmiProbeResult,
    IpmiProbeTransport,
    PassiveNetworkProbe,
    RawRedfishCollection,
    RawRestCollection,
    RedfishTransport,
    SshBannerResult,
    VendorRestTransport,
)
from blackwarden_core.enums import AssetDomain, TlsPolicy, TransportProtocol
from blackwarden_core.findings import SignedSnapshotBundle
from blackwarden_core.posture import CanonicalBmcPosture
from blackwarden_core.registry import CompatibilityRegistry


class EdgeCollector:
    """Runs read-only, session-safe OOB posture assessments across authorized targets."""

    def __init__(
        self,
        config: CollectorConfig,
        *,
        secret_provider: SecretProvider | None = None,
        registry: CompatibilityRegistry | None = None,
    ) -> None:
        self._config = config
        self._secret_provider: SecretProvider = secret_provider or EnvSecretProvider()
        self._guard = TargetAllowlistGuard(
            config.allowlisted_cidrs,
            allow_loopback_for_lab=config.allow_loopback_for_lab,
        )
        self._tls_manager = EnterpriseTlsManager(custom_ca_bundle_pem=config.custom_ca_bundle_pem)
        self._scheduler = SessionSafeScheduler(
            max_concurrent_targets=config.max_concurrent_targets,
            per_target_min_delay_seconds=config.per_target_min_delay_seconds,
            failure_threshold=config.circuit_breaker_failure_threshold,
            cooldown_seconds=config.circuit_breaker_cooldown_seconds,
        )
        self._redfish = RedfishTransport(timeout_seconds=config.request_timeout_seconds)
        self._vendor_rest = VendorRestTransport(timeout_seconds=config.request_timeout_seconds)
        self._ipmi = IpmiProbeTransport(timeout_seconds=min(config.request_timeout_seconds, 2.5))
        self._net_probe = PassiveNetworkProbe(
            timeout_seconds=min(config.request_timeout_seconds, 3.0)
        )
        if registry is not None:
            self._registry: CompatibilityRegistry | None = registry
        elif config.registry_dir is not None:
            self._registry = CompatibilityRegistry.from_directory(config.registry_dir)
        else:
            self._registry = None

    async def assess_target(self, target: TargetSpec) -> CanonicalBmcPosture:
        """Assess one authorized BMC target under SSRF, TLS/pin, and session-safety guards."""
        validated_ip = self._guard.resolve_and_validate(target.management_address)
        target_key = f"{validated_ip}:{target.https_port}"
        return await self._scheduler.run_for_target(
            target_key,
            lambda: self._assess_validated_target(target=target, validated_ip=validated_ip),
        )

    async def _assess_validated_target(
        self,
        *,
        target: TargetSpec,
        validated_ip: str,
    ) -> CanonicalBmcPosture:
        # 1. Passive TLS inspection (credential-free)
        tls_inspection: PassiveTlsInspection | None = None
        pin_matched: bool | None = None
        try:
            tls_inspection = await self._tls_manager.inspect_endpoint(
                host_ip=validated_ip,
                port=target.https_port,
                server_hostname=target.management_address,
                timeout=self._config.request_timeout_seconds,
            )
        except OSError:
            tls_inspection = None

        # 2. Enforce TOFU leaf pin BEFORE sending any BMC credentials
        if target.tls_policy == TlsPolicy.TOFU_LEAF_PINNED:
            if tls_inspection is None or target.pinned_cert_sha256 is None:
                raise ValueError(
                    "TOFU_LEAF_PINNED requires a reachable TLS endpoint and pinned_cert_sha256"
                )
            pin_matched = self._tls_manager.verify_tofu_pin(
                observed_fingerprint_sha256=tls_inspection.leaf_fingerprint_sha256,
                expected_pinned_sha256=target.pinned_cert_sha256,
            )

        # 3. Resolve collector-local read-only credential JIT (never persisted)
        credential: BmcCredential | None = None
        if target.secret_ref:
            credential = self._secret_provider.resolve(target.secret_ref)

        # 4. Dispatch to either Vendor REST/RESTCONF/eAPI or DMTF Redfish/Swordfish
        use_vendor_rest = target.transport_protocol in (
            TransportProtocol.VENDOR_REST_API,
            TransportProtocol.RESTCONF_YANG,
            TransportProtocol.ARISTA_EAPI,
        )

        http_result: HttpExposureResult | None = None
        ssh_result: SshBannerResult | None = None
        if target.enable_network_probe:
            if target.http_port is not None:
                http_result = await self._net_probe.probe_http_redirect(
                    host_ip=validated_ip, http_port=target.http_port
                )
            if target.ssh_port is not None:
                ssh_result = await self._net_probe.probe_ssh_banner(
                    host_ip=validated_ip, ssh_port=target.ssh_port
                )

        if use_vendor_rest:
            rest_normalizer: BaseVendorRestNormalizer | None = None
            if target.asset_domain == AssetDomain.STORAGE_SAN:
                rest_normalizer = resolve_storage_rest_normalizer(target.vendor_hint)
            elif target.asset_domain == AssetDomain.NETWORK_FABRIC:
                rest_normalizer = resolve_network_rest_normalizer(target.vendor_hint)
            elif target.asset_domain == AssetDomain.SECURITY_ADC:
                rest_normalizer = resolve_appliance_rest_normalizer(target.vendor_hint)
            if rest_normalizer is None:
                raise ValueError(
                    f"No REST normalizer registered for domain={target.asset_domain.value}, "
                    f"vendor={target.vendor_hint.value}"
                )
            rest_raw = RawRestCollection()
            if tls_inspection is not None:
                ssl_ctx = self._tls_manager.build_client_ssl_context(
                    tls_policy=target.tls_policy,
                    pinned_cert_sha256=target.pinned_cert_sha256,
                )
                rest_raw = await self._vendor_rest.collect(
                    host_ip=validated_ip,
                    port=target.https_port,
                    ssl_context=ssl_ctx,
                    endpoints=rest_normalizer.endpoint_specs(),
                    auth=rest_normalizer.auth_spec(),
                    credential=credential,
                    server_hostname=target.management_address,
                    extra_headers=rest_normalizer.extra_headers(),
                )
            posture = rest_normalizer.normalize(
                collector_id=str(self._config.collector_id),
                target=target,
                raw=rest_raw,
                tls_inspection=tls_inspection,
                pin_matched=pin_matched,
                http_result=http_result,
                ssh_result=ssh_result,
            )
        else:
            redfish_raw: RawRedfishCollection | None = None
            if tls_inspection is not None:
                ssl_ctx = self._tls_manager.build_client_ssl_context(
                    tls_policy=target.tls_policy,
                    pinned_cert_sha256=target.pinned_cert_sha256,
                )
                redfish_raw = await self._redfish.collect(
                    host_ip=validated_ip,
                    port=target.https_port,
                    ssl_context=ssl_ctx,
                    credential=credential,
                    server_hostname=target.management_address,
                )

            ipmi_result: IpmiProbeResult | None = None
            if target.enable_ipmi_probe and target.ipmi_port is not None:
                ipmi_result = await self._ipmi.probe(host_ip=validated_ip, port=target.ipmi_port)

            profile = resolve_oem_profile(raw=redfish_raw, vendor_hint=target.vendor_hint)
            posture = profile.normalize(
                collector_id=str(self._config.collector_id),
                target=target,
                redfish=redfish_raw,
                tls_inspection=tls_inspection,
                pin_matched=pin_matched,
                ipmi_result=ipmi_result,
                http_result=http_result,
                ssh_result=ssh_result,
            )

        # 7. Enrich compatibility tier & EOL metadata from Git-managed YAML registry
        if self._registry is not None:
            matched = self._registry.match(
                vendor=posture.identity.vendor,
                hardware_generation=posture.identity.hardware_generation,
                firmware_version=posture.identity.firmware_version,
            )
            if matched is not None:
                _vendor_prof, branch = matched
                posture.identity.compatibility_tier = branch.compatibility_tier
                posture.operational_hygiene.firmware_lifecycle_eol = branch.end_of_life

        return posture

    async def collect_signed_bundle(
        self,
        *,
        targets: list[TargetSpec],
        signing_secret: str,
    ) -> SignedSnapshotBundle:
        """Assess a batch of authorized targets and return a signed telemetry envelope."""
        snapshots = list(await asyncio.gather(*(self.assess_target(target) for target in targets)))
        return SignedSnapshotBundle.build_signed(
            organization_id=self._config.organization_id,
            collector_id=self._config.collector_id,
            enclave_name=self._config.enclave_name,
            nonce=secrets.token_hex(16),
            snapshots=snapshots,
            signing_secret=signing_secret,
        )

    @staticmethod
    def export_air_gapped_bundle(bundle: SignedSnapshotBundle, output_path: Path) -> Path:
        """Write a signed snapshot bundle to disk for offline air-gapped transfer."""
        output_path.parent.mkdir(parents=True, exist_ok=True)
        output_path.write_text(bundle.model_dump_json(indent=2), encoding="utf-8")
        return output_path
