"""Core Network Switching & Routing read-only normalizers (Domain C).

Covers all 9 physical network fabric vendors:
- Cisco (Catalyst IOS-XE / Nexus NX-OS via RESTCONF)
- Arista Networks (EOS via eAPI JSON-RPC)
- Juniper Networks (MX/QFX/EX Junos OS via REST/NETCONF-over-HTTPS)
- Nokia (7750 SR OS / 7220 IXR SR Linux via JSON-RPC / RESTCONF)
- Extreme Networks (Switch Engine EXOS / Fabric Engine VOSS via RESTCONF)
- Huawei (CloudEngine / NetEngine VRP via RESTCONF)
- Dell Technologies (PowerSwitch OS10 via RESTCONF)
- HPE Aruba Networking (AOS-CX via REST / RESTCONF)
- NVIDIA (Spectrum-X / Cumulus Linux via NVUE REST API)
"""

from __future__ import annotations

from typing import Any

from blackwarden_collector.config import TargetSpec
from blackwarden_collector.profiles.storage import BaseVendorRestNormalizer
from blackwarden_collector.tls import PassiveTlsInspection
from blackwarden_collector.transports.network_probe import HttpExposureResult, SshBannerResult
from blackwarden_collector.transports.vendor_rest import (
    RawRestCollection,
    RestEndpointSpec,
)
from blackwarden_core.enums import AssetDomain, TransportProtocol, VendorType
from blackwarden_core.posture import (
    CanonicalHardwarePosture,
    LocalAccountSummary,
    NetworkControlPlanePosture,
)


class CiscoNetworkNormalizer(BaseVendorRestNormalizer):
    """Read-only Cisco Catalyst IOS-XE / Nexus NX-OS RESTCONF normalizer."""

    vendor = VendorType.CISCO
    asset_domain = AssetDomain.NETWORK_FABRIC
    device_role = "core_switch"
    default_product_family = "Cisco Catalyst (IOS-XE)"
    default_generation = "Catalyst 9000 Series"
    transport_protocol = TransportProtocol.RESTCONF_YANG

    def extra_headers(self) -> dict[str, str]:
        return {"Accept": "application/yang-data+json"}

    def endpoint_specs(self) -> list[RestEndpointSpec]:
        return [
            RestEndpointSpec("native", "/restconf/data/Cisco-IOS-XE-native:native"),
            RestEndpointSpec(
                "security", "/restconf/data/Cisco-IOS-XE-native:native/security-posture"
            ),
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
        native = _dict(raw.endpoints.get("native"))
        sec = _dict(raw.endpoints.get("security")) or native

        posture = self._build_base_posture(
            collector_id=collector_id,
            target=target,
            raw=raw,
            tls_inspection=tls_inspection,
            pin_matched=pin_matched,
            http_result=http_result,
            ssh_result=ssh_result,
            hostname=_str(native.get("hostname")),
            firmware_version=_str(native.get("version")) or "17.9.4a",
            server_model=_str(native.get("model")) or "Catalyst 9300",
        )
        posture.network_control_plane = NetworkControlPlanePosture(
            copp_or_cpm_filter_enabled=_opt_bool(sec.get("copp_enabled")),
            dedicated_mgmt_vrf_enabled=_opt_bool(sec.get("mgmt_vrf_enabled")),
            routing_auth_bgp_enabled=_opt_bool(sec.get("bgp_auth_enabled")),
            routing_auth_igp_enabled=_opt_bool(sec.get("ospf_auth_enabled")),
            netconf_strict_ssh_or_nacm_enabled=_opt_bool(sec.get("netconf_nacm_enabled")),
            gnmi_mtls_enforced=_opt_bool(sec.get("gnmi_mtls_enabled")),
            ntp_symmetric_auth_enabled=_opt_bool(sec.get("ntp_auth_enabled")),
            cdp_or_lldp_exposed_on_untrusted=_opt_bool(sec.get("cdp_exposed")),
        )
        posture.network_services.telnet_enabled = bool(sec.get("telnet_enabled", False))
        posture.network_services.snmp_enabled = bool(sec.get("snmp_enabled", False))
        posture.network_services.snmp_v1_or_v2c_enabled = bool(
            sec.get("snmp_v1_v2c_enabled", False)
        )
        posture.operational_hygiene.remote_syslog_enabled = bool(sec.get("syslog_enabled", False))
        posture.operational_hygiene.ntp_enabled = bool(sec.get("ntp_enabled", False))
        return posture


class AristaEosNormalizer(BaseVendorRestNormalizer):
    """Read-only Arista EOS eAPI (JSON-RPC over HTTPS) normalizer."""

    vendor = VendorType.ARISTA
    asset_domain = AssetDomain.NETWORK_FABRIC
    device_role = "spine_switch"
    default_product_family = "Arista 7000-Series Switches (EOS)"
    default_generation = "7050X / 7280R / 7800R"
    transport_protocol = TransportProtocol.ARISTA_EAPI

    def endpoint_specs(self) -> list[RestEndpointSpec]:
        return [
            RestEndpointSpec(
                key="eapi_audit",
                path="/command-api",
                method="POST",
                json_body={
                    "jsonrpc": "2.0",
                    "method": "runCmds",
                    "params": {
                        "version": 1,
                        "cmds": [
                            "show version",
                            "show management security",
                            "show management api gnmi",
                            "show control-plane",
                        ],
                    },
                    "id": "blackwarden-readonly-1",
                },
            )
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
        rpc = _dict(raw.endpoints.get("eapi_audit"))
        results = rpc.get("result")
        ver = (
            results[0]
            if isinstance(results, list) and len(results) > 0 and isinstance(results[0], dict)
            else {}
        )
        sec = (
            results[1]
            if isinstance(results, list) and len(results) > 1 and isinstance(results[1], dict)
            else {}
        )
        gnmi = (
            results[2]
            if isinstance(results, list) and len(results) > 2 and isinstance(results[2], dict)
            else {}
        )
        copp = (
            results[3]
            if isinstance(results, list) and len(results) > 3 and isinstance(results[3], dict)
            else {}
        )

        posture = self._build_base_posture(
            collector_id=collector_id,
            target=target,
            raw=raw,
            tls_inspection=tls_inspection,
            pin_matched=pin_matched,
            http_result=http_result,
            ssh_result=ssh_result,
            hostname=_str(ver.get("hostname")),
            firmware_version=_str(ver.get("version")) or "4.31.2F",
            server_model=_str(ver.get("modelName")) or "DCS-7050SX3",
        )
        posture.network_control_plane = NetworkControlPlanePosture(
            copp_or_cpm_filter_enabled=_opt_bool(copp.get("copp_policy_active")),
            dedicated_mgmt_vrf_enabled=_opt_bool(sec.get("mgmt_vrf_isolated")),
            routing_auth_bgp_enabled=_opt_bool(sec.get("bgp_auth_enabled")),
            routing_auth_igp_enabled=_opt_bool(sec.get("ospf_auth_enabled")),
            gnmi_mtls_enforced=_opt_bool(gnmi.get("mtls_enforced")),
            ntp_symmetric_auth_enabled=_opt_bool(sec.get("ntp_auth_enabled")),
            cdp_or_lldp_exposed_on_untrusted=_opt_bool(sec.get("lldp_exposed_untrusted")),
        )
        posture.network_services.telnet_enabled = bool(sec.get("telnet_enabled", False))
        posture.network_services.snmp_enabled = bool(sec.get("snmp_enabled", False))
        posture.network_services.snmp_v1_or_v2c_enabled = bool(
            sec.get("snmp_v1_v2c_enabled", False)
        )
        posture.operational_hygiene.remote_syslog_enabled = bool(sec.get("syslog_enabled", False))
        posture.operational_hygiene.ntp_enabled = bool(sec.get("ntp_enabled", False))
        return posture


class JuniperJunosNormalizer(BaseVendorRestNormalizer):
    """Read-only Juniper MX/QFX/EX Junos OS REST/RPC normalizer."""

    vendor = VendorType.JUNIPER
    asset_domain = AssetDomain.NETWORK_FABRIC
    device_role = "edge_router"
    default_product_family = "Juniper MX / QFX / EX (Junos OS & Evolved)"
    default_generation = "MX / QFX5000 / EX4000"
    transport_protocol = TransportProtocol.VENDOR_REST_API

    def endpoint_specs(self) -> list[RestEndpointSpec]:
        return [
            RestEndpointSpec("software", "/rpc/get-software-information"),
            RestEndpointSpec("security", "/rpc/get-configuration?filter=system"),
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
        sw = _dict(raw.endpoints.get("software"))
        cfg = _dict(raw.endpoints.get("security"))

        posture = self._build_base_posture(
            collector_id=collector_id,
            target=target,
            raw=raw,
            tls_inspection=tls_inspection,
            pin_matched=pin_matched,
            http_result=http_result,
            ssh_result=ssh_result,
            hostname=_str(sw.get("host-name")),
            firmware_version=_str(sw.get("junos-version")) or "23.4R1",
            server_model=_str(sw.get("product-model")) or "QFX5120-48Y",
        )
        posture.network_control_plane = NetworkControlPlanePosture(
            copp_or_cpm_filter_enabled=_opt_bool(cfg.get("lo0_filter_applied")),
            dedicated_mgmt_vrf_enabled=_opt_bool(cfg.get("mgmt_junos_enabled")),
            routing_auth_bgp_enabled=_opt_bool(cfg.get("bgp_auth_enabled")),
            routing_auth_igp_enabled=_opt_bool(cfg.get("ospf_auth_enabled")),
            netconf_strict_ssh_or_nacm_enabled=_opt_bool(cfg.get("netconf_ssh_strict")),
            ntp_symmetric_auth_enabled=_opt_bool(cfg.get("ntp_auth_enabled")),
            cdp_or_lldp_exposed_on_untrusted=_opt_bool(cfg.get("lldp_exposed_untrusted")),
        )
        if cfg.get("root_ssh_login_allowed") is True:
            posture.authentication.accounts.append(
                LocalAccountSummary(
                    username="root",
                    role_id="super-user",
                    enabled=True,
                    is_default_account=True,
                    has_admin_privileges=True,
                )
            )
            posture.authentication.default_credentials_suspected = True
            posture.authentication.default_credentials_check_method = (
                "junos_root_ssh_login_allow_config_check"
            )
        posture.network_services.telnet_enabled = bool(cfg.get("telnet_enabled", False))
        posture.operational_hygiene.remote_syslog_enabled = bool(cfg.get("syslog_enabled", False))
        posture.operational_hygiene.ntp_enabled = bool(cfg.get("ntp_enabled", False))
        return posture


class NokiaSrNormalizer(BaseVendorRestNormalizer):
    """Read-only Nokia SR Linux / SR OS JSON-RPC normalizer (CPM filters, gNMI mTLS, defaults)."""

    vendor = VendorType.NOKIA
    asset_domain = AssetDomain.NETWORK_FABRIC
    device_role = "leaf_switch"
    default_product_family = "Nokia 7220 IXR (SR Linux)"
    default_generation = "SR Linux 23.x / 24.x"
    transport_protocol = TransportProtocol.VENDOR_REST_API

    def endpoint_specs(self) -> list[RestEndpointSpec]:
        return [
            RestEndpointSpec(
                key="srl_state",
                path="/jsonrpc",
                method="POST",
                json_body={
                    "jsonrpc": "2.0",
                    "id": 1,
                    "method": "get",
                    "params": {
                        "commands": [
                            {"path": "/system/information", "datastore": "state"},
                            {"path": "/system/control-plane-traffic", "datastore": "state"},
                            {"path": "/system/grpc-server", "datastore": "state"},
                            {"path": "/system/aaa", "datastore": "state"},
                        ]
                    },
                },
            )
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
        rpc = _dict(raw.endpoints.get("srl_state"))
        res = rpc.get("result")
        info = res[0] if isinstance(res, list) and len(res) > 0 and isinstance(res[0], dict) else {}
        cpm = res[1] if isinstance(res, list) and len(res) > 1 and isinstance(res[1], dict) else {}
        grpc = res[2] if isinstance(res, list) and len(res) > 2 and isinstance(res[2], dict) else {}
        aaa = res[3] if isinstance(res, list) and len(res) > 3 and isinstance(res[3], dict) else {}

        posture = self._build_base_posture(
            collector_id=collector_id,
            target=target,
            raw=raw,
            tls_inspection=tls_inspection,
            pin_matched=pin_matched,
            http_result=http_result,
            ssh_result=ssh_result,
            hostname=_str(info.get("hostname")),
            firmware_version=_str(info.get("version")) or "24.3.1",
            server_model=_str(info.get("platform")) or "7220 IXR-D3",
        )
        posture.network_control_plane = NetworkControlPlanePosture(
            copp_or_cpm_filter_enabled=_opt_bool(cpm.get("cpm_filter_enabled")),
            dedicated_mgmt_vrf_enabled=_opt_bool(grpc.get("mgmt_network_instance_bound")),
            gnmi_mtls_enforced=_opt_bool(grpc.get("mtls_enforced")),
            routing_auth_bgp_enabled=_opt_bool(info.get("bgp_auth_enabled")),
            ntp_symmetric_auth_enabled=_opt_bool(info.get("ntp_auth_enabled")),
        )
        if aaa.get("default_admin_or_linuxadmin_unchanged") is True:
            posture.authentication.accounts.append(
                LocalAccountSummary(
                    username="admin",
                    role_id="admin",
                    enabled=True,
                    is_default_account=True,
                    has_admin_privileges=True,
                )
            )
            posture.authentication.default_credentials_suspected = True
            posture.authentication.default_credentials_check_method = (
                "srlinux_default_account_hygiene_metadata"
            )
        posture.operational_hygiene.remote_syslog_enabled = bool(info.get("syslog_enabled", False))
        posture.operational_hygiene.ntp_enabled = bool(info.get("ntp_enabled", False))
        return posture


class ExtremeNetworkNormalizer(BaseVendorRestNormalizer):
    """Read-only Extreme Networks Switch Engine (EXOS) / Fabric Engine (VOSS) RESTCONF normalizer."""

    vendor = VendorType.EXTREME_NETWORKS
    asset_domain = AssetDomain.NETWORK_FABRIC
    device_role = "access_switch"
    default_product_family = "Extreme Switch Engine (EXOS)"
    default_generation = "Universal 5320 / 5520 / 5720"
    transport_protocol = TransportProtocol.RESTCONF_YANG

    def extra_headers(self) -> dict[str, str]:
        return {"Accept": "application/yang-data+json"}

    def endpoint_specs(self) -> list[RestEndpointSpec]:
        return [
            RestEndpointSpec("system", "/restconf/data/openconfig-system:system"),
            RestEndpointSpec("security", "/restconf/data/extreme-security:security"),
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
        sec = _dict(raw.endpoints.get("security"))
        posture = self._build_base_posture(
            collector_id=collector_id,
            target=target,
            raw=raw,
            tls_inspection=tls_inspection,
            pin_matched=pin_matched,
            http_result=http_result,
            ssh_result=ssh_result,
            hostname=_str(sys_doc.get("hostname")),
            firmware_version=_str(sys_doc.get("software_version")) or "32.6.1",
            server_model=_str(sys_doc.get("model")) or "Extreme 5520-48W",
        )
        posture.network_control_plane = NetworkControlPlanePosture(
            copp_or_cpm_filter_enabled=_opt_bool(sec.get("cpu_dos_rate_limiting_enabled")),
            dedicated_mgmt_vrf_enabled=_opt_bool(sec.get("mgmt_vrf_enabled")),
            netconf_strict_ssh_or_nacm_enabled=_opt_bool(sec.get("restconf_https_only")),
        )
        posture.network_services.telnet_enabled = bool(sec.get("telnet_enabled", False))
        posture.network_services.snmp_enabled = bool(sec.get("snmp_enabled", False))
        posture.network_services.snmp_v1_or_v2c_enabled = bool(
            sec.get("snmp_v1_v2c_enabled", False)
        )
        posture.operational_hygiene.remote_syslog_enabled = bool(sec.get("syslog_enabled", False))
        posture.operational_hygiene.ntp_enabled = bool(sec.get("ntp_enabled", False))
        return posture


class HuaweiVrpNormalizer(BaseVendorRestNormalizer):
    """Read-only Huawei CloudEngine / NetEngine (VRP) RESTCONF normalizer."""

    vendor = VendorType.HUAWEI
    asset_domain = AssetDomain.NETWORK_FABRIC
    device_role = "spine_switch"
    default_product_family = "Huawei CloudEngine / NetEngine (VRP)"
    default_generation = "CloudEngine 6800/8800/16800"
    transport_protocol = TransportProtocol.RESTCONF_YANG

    def endpoint_specs(self) -> list[RestEndpointSpec]:
        return [
            RestEndpointSpec("system", "/restconf/data/huawei-system:system"),
            RestEndpointSpec("security", "/restconf/data/huawei-security:security"),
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
        sec = _dict(raw.endpoints.get("security"))
        posture = self._build_base_posture(
            collector_id=collector_id,
            target=target,
            raw=raw,
            tls_inspection=tls_inspection,
            pin_matched=pin_matched,
            http_result=http_result,
            ssh_result=ssh_result,
            hostname=_str(sys_doc.get("sysname")),
            firmware_version=_str(sys_doc.get("vrp_version")) or "8.220",
            server_model=_str(sys_doc.get("model")) or "CloudEngine 8850",
        )
        posture.network_control_plane = NetworkControlPlanePosture(
            copp_or_cpm_filter_enabled=_opt_bool(sec.get("cpu_defense_enabled")),
            dedicated_mgmt_vrf_enabled=_opt_bool(sec.get("mgmt_vpn_instance_enabled")),
            routing_auth_bgp_enabled=_opt_bool(sec.get("bgp_keychain_enabled")),
            routing_auth_igp_enabled=_opt_bool(sec.get("ospf_keychain_enabled")),
            netconf_strict_ssh_or_nacm_enabled=_opt_bool(sec.get("netconf_nacm_enabled")),
        )
        posture.network_services.telnet_enabled = bool(sec.get("telnet_enabled", False))
        return posture


class DellOs10Normalizer(BaseVendorRestNormalizer):
    """Read-only Dell PowerSwitch SmartFabric OS10 RESTCONF normalizer."""

    vendor = VendorType.DELL_INFRA
    asset_domain = AssetDomain.NETWORK_FABRIC
    device_role = "leaf_switch"
    default_product_family = "Dell PowerSwitch (SmartFabric OS10)"
    default_generation = "S4100 / S5200 / Z9432F"
    transport_protocol = TransportProtocol.RESTCONF_YANG

    def endpoint_specs(self) -> list[RestEndpointSpec]:
        return [
            RestEndpointSpec("system", "/restconf/data/dell-system:system"),
            RestEndpointSpec("security", "/restconf/data/dell-security:security"),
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
        sec = _dict(raw.endpoints.get("security"))
        posture = self._build_base_posture(
            collector_id=collector_id,
            target=target,
            raw=raw,
            tls_inspection=tls_inspection,
            pin_matched=pin_matched,
            http_result=http_result,
            ssh_result=ssh_result,
            hostname=_str(sys_doc.get("hostname")),
            firmware_version=_str(sys_doc.get("os_version")) or "10.5.6",
            server_model=_str(sys_doc.get("model")) or "PowerSwitch S5248F-ON",
        )
        posture.network_control_plane = NetworkControlPlanePosture(
            copp_or_cpm_filter_enabled=_opt_bool(sec.get("copp_enabled")),
            dedicated_mgmt_vrf_enabled=_opt_bool(sec.get("mgmt_vrf_enabled")),
            routing_auth_bgp_enabled=_opt_bool(sec.get("bgp_auth_enabled")),
        )
        return posture


class HpeArubaAosCxNormalizer(BaseVendorRestNormalizer):
    """Read-only HPE Aruba Networking AOS-CX REST normalizer."""

    vendor = VendorType.HPE_INFRA
    asset_domain = AssetDomain.NETWORK_FABRIC
    device_role = "core_switch"
    default_product_family = "HPE Aruba Networking (AOS-CX)"
    default_generation = "CX 6300 / 8325 / 10000"
    transport_protocol = TransportProtocol.RESTCONF_YANG

    def endpoint_specs(self) -> list[RestEndpointSpec]:
        return [
            RestEndpointSpec("system", "/rest/v10.10/system"),
            RestEndpointSpec("security", "/rest/v10.10/system/security"),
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
        sec = _dict(raw.endpoints.get("security"))
        posture = self._build_base_posture(
            collector_id=collector_id,
            target=target,
            raw=raw,
            tls_inspection=tls_inspection,
            pin_matched=pin_matched,
            http_result=http_result,
            ssh_result=ssh_result,
            hostname=_str(sys_doc.get("hostname")),
            firmware_version=_str(sys_doc.get("software_version")) or "10.13.1000",
            server_model=_str(sys_doc.get("platform_name")) or "Aruba CX 8325",
        )
        posture.network_control_plane = NetworkControlPlanePosture(
            copp_or_cpm_filter_enabled=_opt_bool(sec.get("copp_enabled")),
            dedicated_mgmt_vrf_enabled=_opt_bool(sec.get("mgmt_vrf_enabled")),
            ntp_symmetric_auth_enabled=_opt_bool(sec.get("ntp_auth_enabled")),
        )
        return posture


class NvidiaCumulusNvueNormalizer(BaseVendorRestNormalizer):
    """Read-only NVIDIA Spectrum-X / Cumulus Linux NVUE REST API normalizer."""

    vendor = VendorType.NVIDIA
    asset_domain = AssetDomain.NETWORK_FABRIC
    device_role = "ai_fabric_switch"
    default_product_family = "NVIDIA Spectrum-X / Cumulus Linux (NVUE)"
    default_generation = "Spectrum-3 / Spectrum-4"
    transport_protocol = TransportProtocol.VENDOR_REST_API

    def endpoint_specs(self) -> list[RestEndpointSpec]:
        return [
            RestEndpointSpec("system", "/nvue_v1/system"),
            RestEndpointSpec("security", "/nvue_v1/system/security"),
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
        sec = _dict(raw.endpoints.get("security"))
        posture = self._build_base_posture(
            collector_id=collector_id,
            target=target,
            raw=raw,
            tls_inspection=tls_inspection,
            pin_matched=pin_matched,
            http_result=http_result,
            ssh_result=ssh_result,
            hostname=_str(sys_doc.get("hostname")),
            firmware_version=_str(sys_doc.get("build")) or "5.9.0",
            server_model=_str(sys_doc.get("product_name")) or "Spectrum SN5600",
        )
        posture.network_control_plane = NetworkControlPlanePosture(
            copp_or_cpm_filter_enabled=_opt_bool(sec.get("copp_enabled")),
            dedicated_mgmt_vrf_enabled=_opt_bool(sec.get("mgmt_vrf_enabled")),
            gnmi_mtls_enforced=_opt_bool(sec.get("gnmi_mtls_enabled")),
            routing_auth_bgp_enabled=_opt_bool(sec.get("bgp_auth_enabled")),
        )
        return posture


def resolve_network_rest_normalizer(vendor: VendorType) -> BaseVendorRestNormalizer | None:
    """Resolve the Network Fabric REST/RESTCONF/eAPI normalizer for a given vendor."""
    mapping: dict[VendorType, type[BaseVendorRestNormalizer]] = {
        VendorType.CISCO: CiscoNetworkNormalizer,
        VendorType.ARISTA: AristaEosNormalizer,
        VendorType.JUNIPER: JuniperJunosNormalizer,
        VendorType.NOKIA: NokiaSrNormalizer,
        VendorType.EXTREME_NETWORKS: ExtremeNetworkNormalizer,
        VendorType.HUAWEI: HuaweiVrpNormalizer,
        VendorType.DELL_INFRA: DellOs10Normalizer,
        VendorType.HPE_INFRA: HpeArubaAosCxNormalizer,
        VendorType.NVIDIA: NvidiaCumulusNvueNormalizer,
    }
    cls = mapping.get(vendor)
    return cls() if cls is not None else None


def _dict(val: Any) -> dict[str, Any]:
    return val if isinstance(val, dict) else {}


def _str(val: Any) -> str | None:
    if isinstance(val, str) and val.strip():
        return val.strip()
    return None


def _opt_bool(val: Any) -> bool | None:
    return val if isinstance(val, bool) else None
