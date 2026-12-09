"""Storage & Fibre Channel SAN read-only REST normalizers (Domain B).

Covers:
- NetApp ONTAP (AFF/FAS/ASA + SP/BMC)
- Pure Storage Purity//FA & Purity//FB (SafeMode / Four-Eyes)
- Broadcom Brocade Fabric OS (FOS REST / SAN Zoning / DH-CHAP / IP Filter)
- IBM FlashSystem (Storage Virtualize Safeguarded Copy)
- Dell PowerStore (Secure Snapshots / KMIP)
- HPE Alletra (Virtual Lock / KMIP)
- Huawei OceanStor (HyperLock WORM)
"""

from __future__ import annotations

from typing import Any

from blackwarden_collector.config import TargetSpec
from blackwarden_collector.tls import EnterpriseTlsManager, PassiveTlsInspection
from blackwarden_collector.transports.network_probe import HttpExposureResult, SshBannerResult
from blackwarden_collector.transports.vendor_rest import (
    RawRestCollection,
    RestAuthSpec,
    RestEndpointSpec,
)
from blackwarden_core.enums import (
    AssetDomain,
    CompatibilityTier,
    TransportProtocol,
    VendorType,
)
from blackwarden_core.posture import (
    AuthenticationPosture,
    CanonicalHardwarePosture,
    DeviceIdentity,
    NetworkServicesPosture,
    OperationalHygienePosture,
    SshPosture,
    StorageSecurityPosture,
    TlsCertificatePosture,
)


class BaseVendorRestNormalizer:
    """Base class for read-only REST/RESTCONF/eAPI device normalizers."""

    vendor: VendorType = VendorType.UNKNOWN
    asset_domain: AssetDomain = AssetDomain.STORAGE_SAN
    device_role: str = "storage_array"
    default_product_family: str = "Enterprise Hardware"
    default_generation: str = "Generic"
    transport_protocol: TransportProtocol = TransportProtocol.VENDOR_REST_API

    def auth_spec(self) -> RestAuthSpec:
        """Return vendor-specific read-only REST auth specification."""
        return RestAuthSpec(mode="basic")

    def extra_headers(self) -> dict[str, str]:
        """Optional vendor-specific static headers (e.g., YANG Accept media type)."""
        return {}

    def endpoint_specs(self) -> list[RestEndpointSpec]:
        """Return the ordered list of read-only endpoints to query."""
        return []

    def _build_base_posture(
        self,
        *,
        collector_id: str,
        target: TargetSpec,
        raw: RawRestCollection,
        tls_inspection: PassiveTlsInspection | None,
        pin_matched: bool | None,
        http_result: HttpExposureResult | None,
        ssh_result: SshBannerResult | None,
        hostname: str | None,
        firmware_version: str,
        hardware_generation: str | None = None,
        product_family: str | None = None,
        server_model: str | None = None,
        serial_number: str | None = None,
    ) -> CanonicalHardwarePosture:
        transports: list[TransportProtocol] = [self.transport_protocol]
        if tls_inspection is not None:
            transports.append(TransportProtocol.PASSIVE_TLS_PROBE)
        if ssh_result is not None and ssh_result.ssh_enabled:
            transports.append(TransportProtocol.PASSIVE_SSH_PROBE)
        if http_result is not None:
            transports.append(TransportProtocol.PASSIVE_NETWORK_PROBE)

        http_enabled = http_result.http_enabled if http_result is not None else False
        if tls_inspection is not None:
            tls_posture = EnterpriseTlsManager.to_posture(
                tls_inspection,
                tls_policy=target.tls_policy,
                pin_matched=pin_matched,
                http_enabled=http_enabled,
                http_redirects_to_https=(
                    http_result.redirects_to_https if http_result is not None else None
                ),
                hsts_enabled=raw.hsts_header_present,
            )
        else:
            tls_posture = TlsCertificatePosture(
                tls_policy_used=target.tls_policy,
                pin_matched=pin_matched,
                http_enabled=http_enabled,
                hsts_enabled=raw.hsts_header_present,
            )

        ssh_posture = SshPosture(
            enabled=bool(ssh_result and ssh_result.ssh_enabled),
            port=target.ssh_port if (ssh_result and ssh_result.ssh_enabled) else None,
            server_banner=ssh_result.banner if ssh_result else None,
        )

        return CanonicalHardwarePosture(
            collector_id=collector_id,
            transports_used=transports,
            is_synthetic_demo=target.is_synthetic_demo,
            identity=DeviceIdentity(
                vendor=self.vendor,
                asset_domain=self.asset_domain,
                device_role=self.device_role,
                product_family=product_family or self.default_product_family,
                hardware_generation=hardware_generation or self.default_generation,
                server_model=server_model,
                serial_number=serial_number,
                hostname=hostname,
                management_address=target.management_address,
                enclave_name=target.enclave_name,
                firmware_version=firmware_version or "unknown",
                compatibility_tier=CompatibilityTier.EXPERIMENTAL,
            ),
            authentication=AuthenticationPosture(),
            tls=tls_posture,
            ssh=ssh_posture,
            network_services=NetworkServicesPosture(),
            operational_hygiene=OperationalHygienePosture(),
            collection_warnings=list(raw.warnings),
        )

    def normalize(
        self,
        *,
        collector_id: str,
        target: TargetSpec,
        raw: RawRestCollection,
        tls_inspection: PassiveTlsInspection | None,
        pin_matched: bool | None,
        http_result: HttpExposureResult | None,
        ssh_result: SshBannerResult | None,
    ) -> CanonicalHardwarePosture:
        """Convert vendor REST payloads into CanonicalHardwarePosture."""
        return self._build_base_posture(
            collector_id=collector_id,
            target=target,
            raw=raw,
            tls_inspection=tls_inspection,
            pin_matched=pin_matched,
            http_result=http_result,
            ssh_result=ssh_result,
            hostname=target.management_address,
            firmware_version="unknown",
        )


class NetAppOntapNormalizer(BaseVendorRestNormalizer):
    """Read-only NetApp ONTAP REST API normalizer (MAV, SnapLock, FIPS, KMIP, SP/BMC)."""

    vendor = VendorType.NETAPP
    asset_domain = AssetDomain.STORAGE_SAN
    device_role = "all_flash_array"
    default_product_family = "NetApp AFF / FAS / ASA (ONTAP)"
    default_generation = "ONTAP 9.12+"

    def endpoint_specs(self) -> list[RestEndpointSpec]:
        return [
            RestEndpointSpec("cluster", "/api/cluster"),
            RestEndpointSpec("security", "/api/security"),
            RestEndpointSpec("mav", "/api/security/multi-admin-verify"),
            RestEndpointSpec("kmip", "/api/security/key-managers/external"),
            RestEndpointSpec("audit_dest", "/api/security/audit/destinations"),
            RestEndpointSpec("ntp", "/api/cluster/ntp/servers"),
            RestEndpointSpec("nodes", "/api/cluster/nodes"),
        ]

    def normalize(
        self,
        *,
        collector_id: str,
        target: TargetSpec,
        raw: RawRestCollection,
        tls_inspection: PassiveTlsInspection | None,
        pin_matched: bool | None,
        http_result: HttpExposureResult | None,
        ssh_result: SshBannerResult | None,
    ) -> CanonicalHardwarePosture:
        cluster = _dict(raw.endpoints.get("cluster"))
        sec = _dict(raw.endpoints.get("security"))
        mav = _dict(raw.endpoints.get("mav"))
        kmip = _dict(raw.endpoints.get("kmip"))
        audit = _dict(raw.endpoints.get("audit_dest"))
        ntp = _dict(raw.endpoints.get("ntp"))
        nodes = _dict(raw.endpoints.get("nodes"))

        ver_obj = _dict(cluster.get("version"))
        fw = _str(ver_obj.get("full")) or _str(cluster.get("version")) or "9.14.1"

        posture = self._build_base_posture(
            collector_id=collector_id,
            target=target,
            raw=raw,
            tls_inspection=tls_inspection,
            pin_matched=pin_matched,
            http_result=http_result,
            ssh_result=ssh_result,
            hostname=_str(cluster.get("name")),
            firmware_version=fw,
            server_model=_str(cluster.get("model")) or "NetApp AFF",
        )

        kmip_records = kmip.get("records")
        has_kmip = isinstance(kmip_records, list) and len(kmip_records) > 0
        audit_records = audit.get("records")
        has_syslog = isinstance(audit_records, list) and len(audit_records) > 0
        syslog_tls = (
            any(
                isinstance(r, dict) and str(r.get("transport", "")).lower() == "tls"
                for r in audit_records
            )
            if isinstance(audit_records, list) and audit_records
            else None
        )
        ntp_records = ntp.get("records")
        ntp_servers = (
            [str(r.get("server")) for r in ntp_records if isinstance(r, dict) and r.get("server")]
            if isinstance(ntp_records, list)
            else []
        )

        node_records = nodes.get("records")
        sp_isolated: bool | None = None
        if isinstance(node_records, list) and node_records:
            first_node = node_records[0]
            if isinstance(first_node, dict):
                sp = _dict(first_node.get("service_processor"))
                if isinstance(sp.get("isolated_oob_vlan"), bool):
                    sp_isolated = sp["isolated_oob_vlan"]

        posture.storage_security = StorageSecurityPosture(
            immutable_snapshots_enabled=_opt_bool(sec.get("snaplock_enabled")),
            multi_admin_verification_enabled=_opt_bool(mav.get("enabled")),
            data_at_rest_encryption_enabled=_opt_bool(sec.get("encryption_at_rest_enabled")),
            external_kmip_enabled=has_kmip,
            oob_sp_isolated=sp_isolated,
        )
        posture.operational_hygiene.remote_syslog_enabled = has_syslog
        posture.operational_hygiene.remote_syslog_uses_tls = syslog_tls
        posture.operational_hygiene.ntp_enabled = len(ntp_servers) > 0
        posture.operational_hygiene.ntp_servers = ntp_servers
        if isinstance(sec.get("fips_enabled"), bool):
            posture.oem_extensions["netapp_fips_enabled"] = sec["fips_enabled"]
        return posture


class PureStoragePurityNormalizer(BaseVendorRestNormalizer):
    """Read-only Pure Storage Purity//FA & Purity//FB REST API v2 normalizer."""

    vendor = VendorType.PURE_STORAGE
    asset_domain = AssetDomain.STORAGE_SAN
    device_role = "all_flash_array"
    default_product_family = "Pure Storage FlashArray (Purity//FA)"
    default_generation = "FlashArray //X & //C"

    def auth_spec(self) -> RestAuthSpec:
        return RestAuthSpec(
            mode="session_post",
            login_path="/api/2.26/login",
            logout_path="/api/2.26/logout",
            auth_header_name="x-auth-token",
            response_header_name="x-auth-token",
            login_body_style="api_token",
        )

    def endpoint_specs(self) -> list[RestEndpointSpec]:
        return [
            RestEndpointSpec("arrays", "/api/2.26/arrays"),
            RestEndpointSpec("admin_settings", "/api/2.26/admins/settings"),
            RestEndpointSpec("kmip", "/api/2.26/kmip"),
            RestEndpointSpec("syslog", "/api/2.26/syslog-servers"),
        ]

    def normalize(
        self,
        *,
        collector_id: str,
        target: TargetSpec,
        raw: RawRestCollection,
        tls_inspection: PassiveTlsInspection | None,
        pin_matched: bool | None,
        http_result: HttpExposureResult | None,
        ssh_result: SshBannerResult | None,
    ) -> CanonicalHardwarePosture:
        arrays_doc = _dict(raw.endpoints.get("arrays"))
        items = arrays_doc.get("items")
        array = items[0] if isinstance(items, list) and items and isinstance(items[0], dict) else {}

        admin_doc = _dict(raw.endpoints.get("admin_settings"))
        admin_items = admin_doc.get("items")
        admin_cfg = (
            admin_items[0]
            if isinstance(admin_items, list) and admin_items and isinstance(admin_items[0], dict)
            else {}
        )

        kmip_doc = _dict(raw.endpoints.get("kmip"))
        kmip_items = kmip_doc.get("items")
        has_kmip = isinstance(kmip_items, list) and len(kmip_items) > 0

        syslog_doc = _dict(raw.endpoints.get("syslog"))
        syslog_items = syslog_doc.get("items")
        has_syslog = isinstance(syslog_items, list) and len(syslog_items) > 0
        syslog_tls = (
            any(
                isinstance(s, dict) and str(s.get("uri", "")).lower().startswith("tls://")
                for s in syslog_items
            )
            if isinstance(syslog_items, list) and syslog_items
            else None
        )

        posture = self._build_base_posture(
            collector_id=collector_id,
            target=target,
            raw=raw,
            tls_inspection=tls_inspection,
            pin_matched=pin_matched,
            http_result=http_result,
            ssh_result=ssh_result,
            hostname=_str(array.get("name")),
            firmware_version=_str(array.get("version")) or "6.5.2",
            server_model=_str(array.get("model")) or "FlashArray//X",
        )

        eradication = _dict(array.get("eradication_config"))
        safemode_enabled = _opt_bool(array.get("safemode_enabled"))
        if safemode_enabled is None and "eradication_delay" in eradication:
            delay = eradication.get("eradication_delay")
            safemode_enabled = isinstance(delay, int) and delay >= 86400000

        posture.storage_security = StorageSecurityPosture(
            immutable_snapshots_enabled=safemode_enabled,
            multi_admin_verification_enabled=_opt_bool(array.get("four_eyes_approval_enabled")),
            data_at_rest_encryption_enabled=True,  # Purity hardware encryption is always-on
            external_kmip_enabled=has_kmip,
        )
        posture.authentication.account_lockout_threshold = _opt_int(
            admin_cfg.get("max_login_attempts")
        )
        posture.authentication.min_password_length = _opt_int(admin_cfg.get("min_password_length"))
        ntp_servers = array.get("ntp_servers")
        if isinstance(ntp_servers, list):
            posture.operational_hygiene.ntp_servers = [str(s) for s in ntp_servers if s]
            posture.operational_hygiene.ntp_enabled = (
                len(posture.operational_hygiene.ntp_servers) > 0
            )
        posture.operational_hygiene.remote_syslog_enabled = has_syslog
        posture.operational_hygiene.remote_syslog_uses_tls = syslog_tls
        posture.oem_extensions["pure_safemode_enabled"] = safemode_enabled
        return posture


class BrocadeFosNormalizer(BaseVendorRestNormalizer):
    """Read-only Broadcom Brocade Fabric OS (FOS REST API) SAN switch normalizer."""

    vendor = VendorType.BROADCOM_BROCADE
    asset_domain = AssetDomain.STORAGE_SAN
    device_role = "fc_san_switch"
    default_product_family = "Brocade Fibre Channel SAN Switches (Fabric OS)"
    default_generation = "Gen 6 / Gen 7 (G620 / G720 / X7)"

    def auth_spec(self) -> RestAuthSpec:
        return RestAuthSpec(
            mode="session_post",
            login_path="/rest/login",
            logout_path="/rest/logout",
            auth_header_name="Authorization",
            response_header_name="Authorization",
            login_body_style="empty_basic",
        )

    def endpoint_specs(self) -> list[RestEndpointSpec]:
        return [
            RestEndpointSpec(
                "switch", "/rest/running/brocade-fibrechannel-switch/fibrechannel-switch"
            ),
            RestEndpointSpec("zoning", "/rest/running/brocade-zone/effective-configuration"),
            RestEndpointSpec("auth_spec", "/rest/running/brocade-security/auth-spec"),
            RestEndpointSpec("ipfilter", "/rest/running/brocade-security/ipfilter-policy"),
            RestEndpointSpec("snmp", "/rest/running/brocade-snmp/system"),
            RestEndpointSpec("syslog", "/rest/running/brocade-logging/syslog-server"),
        ]

    def normalize(
        self,
        *,
        collector_id: str,
        target: TargetSpec,
        raw: RawRestCollection,
        tls_inspection: PassiveTlsInspection | None,
        pin_matched: bool | None,
        http_result: HttpExposureResult | None,
        ssh_result: SshBannerResult | None,
    ) -> CanonicalHardwarePosture:
        sw_wrap = _dict(raw.endpoints.get("switch"))
        sw_resp = _dict(sw_wrap.get("Response"))
        sw_list = sw_resp.get("fibrechannel-switch")
        sw = (
            sw_list[0]
            if isinstance(sw_list, list) and sw_list and isinstance(sw_list[0], dict)
            else sw_wrap
        )

        zone_cfg = _dict(_dict(raw.endpoints.get("zoning")).get("Response"))
        if not zone_cfg:
            zone_cfg = _dict(raw.endpoints.get("zoning"))
        auth_cfg = _dict(_dict(raw.endpoints.get("auth_spec")).get("Response"))
        if not auth_cfg:
            auth_cfg = _dict(raw.endpoints.get("auth_spec"))
        ipf_cfg = _dict(raw.endpoints.get("ipfilter"))
        snmp_cfg = _dict(raw.endpoints.get("snmp"))
        syslog_cfg = _dict(raw.endpoints.get("syslog"))

        posture = self._build_base_posture(
            collector_id=collector_id,
            target=target,
            raw=raw,
            tls_inspection=tls_inspection,
            pin_matched=pin_matched,
            http_result=http_result,
            ssh_result=ssh_result,
            hostname=_str(sw.get("user-friendly-name")) or _str(sw.get("name")),
            firmware_version=_str(sw.get("firmware-version")) or "9.2.1",
            server_model=_str(sw.get("model")) or "Brocade G720",
        )

        default_zone_mode = str(zone_cfg.get("default-zone-access", "")).lower()
        strict_zoning: bool | None = None
        if default_zone_mode:
            strict_zoning = default_zone_mode in ("no-access", "noaccess", "0")

        dhchap_enabled = _opt_bool(auth_cfg.get("dh-chap-enabled"))
        if dhchap_enabled is None and isinstance(auth_cfg.get("authentication-mode"), str):
            dhchap_enabled = auth_cfg["authentication-mode"].lower() in ("active", "on")

        posture.storage_security = StorageSecurityPosture(
            san_zoning_strict_enforced=strict_zoning,
            fc_dh_chap_enabled=dhchap_enabled,
        )
        posture.network_services.ip_firewall_acl_enabled = _opt_bool(
            ipf_cfg.get("active_ipv4_policy_enabled")
        )
        posture.network_services.snmp_enabled = bool(snmp_cfg.get("snmp_enabled", False))
        posture.network_services.snmp_v1_or_v2c_enabled = bool(
            snmp_cfg.get("snmpv1_enabled", False) or snmp_cfg.get("snmpv2c_enabled", False)
        )
        posture.operational_hygiene.remote_syslog_enabled = bool(syslog_cfg.get("servers"))
        posture.operational_hygiene.remote_syslog_uses_tls = _opt_bool(
            syslog_cfg.get("secure_mode_enabled")
        )
        return posture


class IbmFlashSystemNormalizer(BaseVendorRestNormalizer):
    """Read-only IBM FlashSystem (Storage Virtualize REST API) normalizer."""

    vendor = VendorType.IBM
    asset_domain = AssetDomain.STORAGE_SAN
    device_role = "all_flash_array"
    default_product_family = "IBM FlashSystem (Storage Virtualize)"
    default_generation = "FlashSystem 5200 / 7300 / 9500"

    def auth_spec(self) -> RestAuthSpec:
        return RestAuthSpec(
            mode="session_post",
            login_path="/rest/v1/auth",
            logout_path="/rest/v1/logout",
            auth_header_name="X-Auth-Token",
            response_json_field="token",
            login_body_style="empty_basic",
        )

    def endpoint_specs(self) -> list[RestEndpointSpec]:
        return [
            RestEndpointSpec("system", "/rest/v1/lssystem"),
            RestEndpointSpec("security", "/rest/v1/lssecurity"),
            RestEndpointSpec("safeguarded", "/rest/v1/lssafeguardedpolicy"),
        ]

    def normalize(
        self,
        *,
        collector_id: str,
        target: TargetSpec,
        raw: RawRestCollection,
        tls_inspection: PassiveTlsInspection | None,
        pin_matched: bool | None,
        http_result: HttpExposureResult | None,
        ssh_result: SshBannerResult | None,
    ) -> CanonicalHardwarePosture:
        sys_doc = _dict(raw.endpoints.get("system"))
        sec_doc = _dict(raw.endpoints.get("security"))
        sg_doc = _dict(raw.endpoints.get("safeguarded"))

        posture = self._build_base_posture(
            collector_id=collector_id,
            target=target,
            raw=raw,
            tls_inspection=tls_inspection,
            pin_matched=pin_matched,
            http_result=http_result,
            ssh_result=ssh_result,
            hostname=_str(sys_doc.get("name")),
            firmware_version=_str(sys_doc.get("code_level")) or "8.6.2",
            server_model=_str(sys_doc.get("product_name")) or "IBM FlashSystem 7300",
        )
        posture.storage_security = StorageSecurityPosture(
            immutable_snapshots_enabled=_opt_bool(sg_doc.get("safeguarded_copy_active")),
            multi_admin_verification_enabled=_opt_bool(sec_doc.get("dual_custody_enabled")),
            data_at_rest_encryption_enabled=_opt_bool(sec_doc.get("encryption_enabled")),
            external_kmip_enabled=_opt_bool(sec_doc.get("kmip_configured")),
        )
        return posture


class DellPowerStoreNormalizer(BaseVendorRestNormalizer):
    """Read-only Dell PowerStore REST API normalizer."""

    vendor = VendorType.DELL_INFRA
    asset_domain = AssetDomain.STORAGE_SAN
    device_role = "all_flash_array"
    default_product_family = "Dell PowerStore All-Flash Storage"
    default_generation = "PowerStoreOS 3.x / 4.x"

    def endpoint_specs(self) -> list[RestEndpointSpec]:
        return [
            RestEndpointSpec("cluster", "/api/rest/cluster"),
            RestEndpointSpec("security", "/api/rest/security_config"),
        ]

    def normalize(
        self,
        *,
        collector_id: str,
        target: TargetSpec,
        raw: RawRestCollection,
        tls_inspection: PassiveTlsInspection | None,
        pin_matched: bool | None,
        http_result: HttpExposureResult | None,
        ssh_result: SshBannerResult | None,
    ) -> CanonicalHardwarePosture:
        cl = _first_item(raw.endpoints.get("cluster"))
        sec = _first_item(raw.endpoints.get("security"))
        posture = self._build_base_posture(
            collector_id=collector_id,
            target=target,
            raw=raw,
            tls_inspection=tls_inspection,
            pin_matched=pin_matched,
            http_result=http_result,
            ssh_result=ssh_result,
            hostname=_str(cl.get("name")),
            firmware_version=_str(cl.get("software_version")) or "3.6.0",
            server_model=_str(cl.get("model")) or "PowerStore 5000T",
        )
        posture.storage_security = StorageSecurityPosture(
            immutable_snapshots_enabled=_opt_bool(sec.get("secure_snapshots_enabled")),
            data_at_rest_encryption_enabled=_opt_bool(sec.get("is_encryption_enabled")),
            external_kmip_enabled=_opt_bool(sec.get("external_kmip_enabled")),
        )
        return posture


class HpeAlletraNormalizer(BaseVendorRestNormalizer):
    """Read-only HPE Alletra / Primera REST API normalizer."""

    vendor = VendorType.HPE_INFRA
    asset_domain = AssetDomain.STORAGE_SAN
    device_role = "all_flash_array"
    default_product_family = "HPE Alletra / Primera Storage"
    default_generation = "Alletra 6000 / 9000 / MP"

    def endpoint_specs(self) -> list[RestEndpointSpec]:
        return [
            RestEndpointSpec("system", "/api/v1/system"),
            RestEndpointSpec("security", "/api/v1/security"),
        ]

    def normalize(
        self,
        *,
        collector_id: str,
        target: TargetSpec,
        raw: RawRestCollection,
        tls_inspection: PassiveTlsInspection | None,
        pin_matched: bool | None,
        http_result: HttpExposureResult | None,
        ssh_result: SshBannerResult | None,
    ) -> CanonicalHardwarePosture:
        sys_doc = _dict(raw.endpoints.get("system"))
        sec_doc = _dict(raw.endpoints.get("security"))
        posture = self._build_base_posture(
            collector_id=collector_id,
            target=target,
            raw=raw,
            tls_inspection=tls_inspection,
            pin_matched=pin_matched,
            http_result=http_result,
            ssh_result=ssh_result,
            hostname=_str(sys_doc.get("name")),
            firmware_version=_str(sys_doc.get("systemVersion")) or "9.5.0",
            server_model=_str(sys_doc.get("model")) or "HPE Alletra 9000",
        )
        posture.storage_security = StorageSecurityPosture(
            immutable_snapshots_enabled=_opt_bool(sec_doc.get("virtual_lock_enabled")),
            data_at_rest_encryption_enabled=_opt_bool(sec_doc.get("fips_encryption_enabled")),
            external_kmip_enabled=_opt_bool(sec_doc.get("external_kmip_enabled")),
        )
        return posture


class HuaweiOceanStorNormalizer(BaseVendorRestNormalizer):
    """Read-only Huawei OceanStor Dorado REST API normalizer."""

    vendor = VendorType.HUAWEI
    asset_domain = AssetDomain.STORAGE_SAN
    device_role = "all_flash_array"
    default_product_family = "Huawei OceanStor Dorado"
    default_generation = "OceanStor Dorado V6"

    def endpoint_specs(self) -> list[RestEndpointSpec]:
        return [
            RestEndpointSpec("system", "/deviceManager/rest/system"),
            RestEndpointSpec("security", "/deviceManager/rest/security_policy"),
        ]

    def normalize(
        self,
        *,
        collector_id: str,
        target: TargetSpec,
        raw: RawRestCollection,
        tls_inspection: PassiveTlsInspection | None,
        pin_matched: bool | None,
        http_result: HttpExposureResult | None,
        ssh_result: SshBannerResult | None,
    ) -> CanonicalHardwarePosture:
        sys_doc = _dict(_dict(raw.endpoints.get("system")).get("data")) or _dict(
            raw.endpoints.get("system")
        )
        sec_doc = _dict(_dict(raw.endpoints.get("security")).get("data")) or _dict(
            raw.endpoints.get("security")
        )
        posture = self._build_base_posture(
            collector_id=collector_id,
            target=target,
            raw=raw,
            tls_inspection=tls_inspection,
            pin_matched=pin_matched,
            http_result=http_result,
            ssh_result=ssh_result,
            hostname=_str(sys_doc.get("NAME")),
            firmware_version=_str(sys_doc.get("PRODUCTVERSION")) or "6.1.7",
            server_model=_str(sys_doc.get("PRODUCTMODE")) or "OceanStor Dorado 5000 V6",
        )
        posture.storage_security = StorageSecurityPosture(
            immutable_snapshots_enabled=_opt_bool(sec_doc.get("hyperlock_worm_enabled")),
            multi_admin_verification_enabled=_opt_bool(sec_doc.get("multi_admin_approval_enabled")),
            data_at_rest_encryption_enabled=_opt_bool(sec_doc.get("data_at_rest_encryption")),
        )
        return posture


def resolve_storage_rest_normalizer(vendor: VendorType) -> BaseVendorRestNormalizer | None:
    """Resolve the Storage/SAN REST normalizer for a given vendor."""
    mapping: dict[VendorType, type[BaseVendorRestNormalizer]] = {
        VendorType.NETAPP: NetAppOntapNormalizer,
        VendorType.PURE_STORAGE: PureStoragePurityNormalizer,
        VendorType.BROADCOM_BROCADE: BrocadeFosNormalizer,
        VendorType.IBM: IbmFlashSystemNormalizer,
        VendorType.DELL_INFRA: DellPowerStoreNormalizer,
        VendorType.HPE_INFRA: HpeAlletraNormalizer,
        VendorType.HUAWEI: HuaweiOceanStorNormalizer,
    }
    cls = mapping.get(vendor)
    return cls() if cls is not None else None


def _dict(val: Any) -> dict[str, Any]:
    return val if isinstance(val, dict) else {}


def _first_item(val: Any) -> dict[str, Any]:
    if isinstance(val, list) and val and isinstance(val[0], dict):
        return val[0]
    if isinstance(val, dict):
        return val
    return {}


def _str(val: Any) -> str | None:
    if isinstance(val, str) and val.strip():
        return val.strip()
    return None


def _opt_bool(val: Any) -> bool | None:
    return val if isinstance(val, bool) else None


def _opt_int(val: Any) -> int | None:
    return val if isinstance(val, int) and not isinstance(val, bool) else None
