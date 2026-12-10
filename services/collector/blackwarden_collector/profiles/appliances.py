"""Security Appliances & Hardware ADC read-only normalizers (Domain D).

Covers all 6 physical firewall & ADC platforms:
- Fortinet FortiGate (FortiOS REST API)
- Palo Alto Networks PA-Series (PAN-OS REST API)
- Check Point Quantum Security Gateways (Gaia OS REST API)
- F5 BIG-IP (TMOS iControl REST) & rSeries/VELOS (F5OS RESTCONF)
- Cisco Secure Firewall (FTD REST API)
- Juniper SRX Services Gateways (REST/RPC)
"""

from __future__ import annotations

from typing import Any

from blackwarden_collector.config import TargetSpec
from blackwarden_collector.profiles.storage import BaseVendorRestNormalizer
from blackwarden_collector.tls import PassiveTlsInspection
from blackwarden_collector.transports.network_probe import HttpExposureResult, SshBannerResult
from blackwarden_collector.transports.vendor_rest import (
    RawRestCollection,
    RestAuthSpec,
    RestEndpointSpec,
)
from blackwarden_core.enums import AssetDomain, TransportProtocol, VendorType
from blackwarden_core.posture import (
    ApplianceSecurityPosture,
    CanonicalHardwarePosture,
)


class FortinetFortiOsNormalizer(BaseVendorRestNormalizer):
    """Read-only Fortinet FortiGate FortiOS REST API normalizer."""

    vendor = VendorType.FORTINET
    asset_domain = AssetDomain.SECURITY_ADC
    device_role = "ngfw"
    default_product_family = "FortiGate NGFW (FortiOS)"
    default_generation = "FortiGate F / G Series"
    transport_protocol = TransportProtocol.VENDOR_REST_API

    def auth_spec(self) -> RestAuthSpec:
        return RestAuthSpec(
            mode="bearer_header",
            auth_header_name="Authorization",
            header_prefix="Bearer ",
        )

    def endpoint_specs(self) -> list[RestEndpointSpec]:
        return [
            RestEndpointSpec("status", "/api/v2/monitor/system/status"),
            RestEndpointSpec("global", "/api/v2/cmdb/system/global"),
            RestEndpointSpec("admins", "/api/v2/cmdb/system/admin"),
            RestEndpointSpec("interfaces", "/api/v2/cmdb/system/interface"),
            RestEndpointSpec("ha", "/api/v2/cmdb/system/ha"),
            RestEndpointSpec("syslog", "/api/v2/cmdb/log.syslogd/setting"),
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
        status = _dict(_dict(raw.endpoints.get("status")).get("results")) or _dict(
            raw.endpoints.get("status")
        )
        glob = _dict(_dict(raw.endpoints.get("global")).get("results")) or _dict(
            raw.endpoints.get("global")
        )
        admins = _list(_dict(raw.endpoints.get("admins")).get("results"))
        ifaces = _list(_dict(raw.endpoints.get("interfaces")).get("results"))
        ha = _dict(_dict(raw.endpoints.get("ha")).get("results")) or _dict(raw.endpoints.get("ha"))
        syslog = _dict(_dict(raw.endpoints.get("syslog")).get("results")) or _dict(
            raw.endpoints.get("syslog")
        )

        posture = self._build_base_posture(
            collector_id=collector_id,
            target=target,
            raw=raw,
            tls_inspection=tls_inspection,
            pin_matched=pin_matched,
            http_result=http_result,
            ssh_result=ssh_result,
            hostname=_str(status.get("hostname")) or _str(glob.get("hostname")),
            firmware_version=_str(status.get("version")) or "7.4.5",
            server_model=_str(status.get("model")) or "FortiGate-200F",
        )

        # WAN / untrusted interfaces must never expose HTTP/HTTPS/SSH/Telnet/FMG allowaccess
        wan_exposed = False
        for nic in ifaces:
            role = str(nic.get("role", "")).lower()
            allow = str(nic.get("allowaccess", "")).lower()
            if role == "wan" and any(
                proto in allow for proto in ("http", "https", "ssh", "telnet", "fgfm")
            ):
                wan_exposed = True
                break

        trusted_hosts_ok = (
            all(
                bool(a.get("trusthost1")) and str(a.get("trusthost1")) != "0.0.0.0 0.0.0.0"
                for a in admins
            )
            if admins
            else None
        )
        ha_encrypted = (
            str(ha.get("encryption", "")).lower() == "enable"
            if isinstance(ha.get("encryption"), str)
            else _opt_bool(ha.get("encryption"))
        )
        fips_enabled = (
            str(glob.get("strong-crypto", "")).lower() == "enable"
            and str(glob.get("fips-cc", "enable")).lower() == "enable"
            if "strong-crypto" in glob or "fips-cc" in glob
            else None
        )

        posture.appliance_security = ApplianceSecurityPosture(
            mgmt_isolated_from_dataplane=not wan_exposed if ifaces else None,
            trusted_host_acls_configured=trusted_hosts_ok,
            ha_sync_encrypted=ha_encrypted,
            fips_or_cc_mode_enabled=fips_enabled,
        )
        posture.authentication.mfa_supported = True
        posture.authentication.mfa_enforced = (
            all(str(a.get("two-factor", "disable")).lower() != "disable" for a in admins)
            if admins
            else False
        )
        posture.operational_hygiene.remote_syslog_enabled = (
            str(syslog.get("status", "")).lower() == "enable"
        )
        posture.operational_hygiene.remote_syslog_uses_tls = (
            str(syslog.get("enc-algorithm", "")).lower() in ("high", "high-medium")
            if "enc-algorithm" in syslog
            else None
        )
        posture.operational_hygiene.ntp_enabled = True
        return posture


class PaloAltoPanOsNormalizer(BaseVendorRestNormalizer):
    """Read-only Palo Alto Networks PA-Series PAN-OS REST API normalizer."""

    vendor = VendorType.PALO_ALTO
    asset_domain = AssetDomain.SECURITY_ADC
    device_role = "ngfw"
    default_product_family = "PA-Series Hardware NGFW (PAN-OS)"
    default_generation = "PA-400 / PA-1400 / PA-3400 / PA-5400"
    transport_protocol = TransportProtocol.VENDOR_REST_API

    def auth_spec(self) -> RestAuthSpec:
        return RestAuthSpec(
            mode="api_key_header",
            auth_header_name="X-PAN-KEY",
        )

    def endpoint_specs(self) -> list[RestEndpointSpec]:
        return [
            RestEndpointSpec("device", "/restapi/v10.2/Device/System"),
            RestEndpointSpec("mgmt", "/restapi/v10.2/Device/ManagementSecurity"),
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
        dev = _dict(raw.endpoints.get("device"))
        mgmt = _dict(raw.endpoints.get("mgmt"))

        posture = self._build_base_posture(
            collector_id=collector_id,
            target=target,
            raw=raw,
            tls_inspection=tls_inspection,
            pin_matched=pin_matched,
            http_result=http_result,
            ssh_result=ssh_result,
            hostname=_str(dev.get("hostname")),
            firmware_version=_str(dev.get("sw-version")) or "11.1.4",
            server_model=_str(dev.get("model")) or "PA-3420",
        )

        permitted_ips = mgmt.get("permitted-ip")
        has_permitted_ips = isinstance(permitted_ips, list) and len(permitted_ips) > 0

        posture.appliance_security = ApplianceSecurityPosture(
            mgmt_isolated_from_dataplane=_opt_bool(mgmt.get("dataplane_mgmt_disabled")),
            trusted_host_acls_configured=has_permitted_ips,
            ha_sync_encrypted=_opt_bool(mgmt.get("ha_encrypted")),
            fips_or_cc_mode_enabled=_opt_bool(mgmt.get("fips_cc_mode")),
        )
        posture.network_services.telnet_enabled = bool(mgmt.get("telnet_enabled", False))
        posture.tls.http_enabled = _opt_bool(mgmt.get("http_enabled"))
        posture.authentication.mfa_supported = True
        posture.authentication.mfa_enforced = bool(mgmt.get("admin_mfa_enforced", False))
        posture.operational_hygiene.remote_syslog_enabled = bool(mgmt.get("syslog_enabled", False))
        posture.operational_hygiene.remote_syslog_uses_tls = _opt_bool(mgmt.get("syslog_tls"))
        posture.operational_hygiene.ntp_enabled = bool(mgmt.get("ntp_enabled", False))
        return posture


class CheckPointGaiaNormalizer(BaseVendorRestNormalizer):
    """Read-only Check Point Quantum Gateway Gaia OS REST API normalizer."""

    vendor = VendorType.CHECK_POINT
    asset_domain = AssetDomain.SECURITY_ADC
    device_role = "ngfw"
    default_product_family = "Quantum Security Gateways (Gaia OS)"
    default_generation = "Quantum R81.20 / R82"
    transport_protocol = TransportProtocol.VENDOR_REST_API

    def auth_spec(self) -> RestAuthSpec:
        return RestAuthSpec(
            mode="session_post",
            login_path="/gaia_api/login",
            logout_path="/gaia_api/logout",
            auth_header_name="X-chkp-sid",
            response_json_field="sid",
            login_body_style="username_password",
        )

    def endpoint_specs(self) -> list[RestEndpointSpec]:
        return [
            RestEndpointSpec("version", "/gaia_api/show-version", method="POST", json_body={}),
            RestEndpointSpec(
                "security", "/gaia_api/show-security-posture", method="POST", json_body={}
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
        ver = _dict(raw.endpoints.get("version"))
        sec = _dict(raw.endpoints.get("security"))

        posture = self._build_base_posture(
            collector_id=collector_id,
            target=target,
            raw=raw,
            tls_inspection=tls_inspection,
            pin_matched=pin_matched,
            http_result=http_result,
            ssh_result=ssh_result,
            hostname=_str(ver.get("hostname")),
            firmware_version=_str(ver.get("os-version")) or "R81.20",
            server_model=_str(ver.get("product-model")) or "Quantum 6900",
        )
        posture.appliance_security = ApplianceSecurityPosture(
            mgmt_isolated_from_dataplane=_opt_bool(sec.get("external_portal_disabled")),
            trusted_host_acls_configured=_opt_bool(sec.get("trusted_clients_configured")),
            ha_sync_encrypted=_opt_bool(sec.get("clusterxl_sync_encrypted")),
            fips_or_cc_mode_enabled=_opt_bool(sec.get("fips_mode")),
        )
        posture.operational_hygiene.remote_syslog_enabled = bool(sec.get("syslog_enabled", False))
        posture.operational_hygiene.ntp_enabled = bool(sec.get("ntp_enabled", False))
        return posture


class F5BigIpAndF5OsNormalizer(BaseVendorRestNormalizer):
    """Read-only F5 BIG-IP TMOS (iControl REST) & rSeries/VELOS (F5OS RESTCONF) normalizer."""

    vendor = VendorType.F5
    asset_domain = AssetDomain.SECURITY_ADC
    device_role = "hardware_adc"
    default_product_family = "F5 BIG-IP Hardware ADC (TMOS)"
    default_generation = "BIG-IP iSeries / TMOS 17.x"
    transport_protocol = TransportProtocol.VENDOR_REST_API

    def auth_spec(self) -> RestAuthSpec:
        return RestAuthSpec(
            mode="session_post",
            login_path="/mgmt/shared/authn/login",
            logout_path="/mgmt/shared/authz/tokens/logout",
            auth_header_name="X-F5-Auth-Token",
            response_json_field="token",
            login_body_style="username_password",
        )

    def endpoint_specs(self) -> list[RestEndpointSpec]:
        return [
            RestEndpointSpec("version", "/mgmt/tm/sys/version"),
            RestEndpointSpec("self_ips", "/mgmt/tm/net/self"),
            RestEndpointSpec("httpd", "/mgmt/tm/sys/httpd"),
            RestEndpointSpec("platform", "/mgmt/tm/sys/security-posture"),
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
        ver = _dict(raw.endpoints.get("version"))
        self_ips = _list(_dict(raw.endpoints.get("self_ips")).get("items"))
        httpd = _dict(raw.endpoints.get("httpd"))
        plat = _dict(raw.endpoints.get("platform"))

        is_f5os = bool(plat.get("is_f5os"))
        posture = self._build_base_posture(
            collector_id=collector_id,
            target=target,
            raw=raw,
            tls_inspection=tls_inspection,
            pin_matched=pin_matched,
            http_result=http_result,
            ssh_result=ssh_result,
            hostname=_str(ver.get("hostname")),
            firmware_version=_str(ver.get("version")) or "17.1.1",
            hardware_generation="F5OS-A / F5OS-C 1.5+" if is_f5os else self.default_generation,
            product_family=(
                "F5 rSeries / VELOS Hardware Platform (F5OS)"
                if is_f5os
                else self.default_product_family
            ),
            server_model=_str(ver.get("platform")) or "BIG-IP i5800",
        )

        # Every Self-IP should use Port Lockdown "none" (never expose TMUI/iControl REST on data plane!)
        self_ip_exposed = any(
            str(ip.get("allowService", "none")).lower() not in ("none", "") for ip in self_ips
        )
        httpd_allow = httpd.get("allow")
        has_httpd_acl = (
            isinstance(httpd_allow, list)
            and len(httpd_allow) > 0
            and "all" not in [str(x).lower() for x in httpd_allow]
        )

        posture.appliance_security = ApplianceSecurityPosture(
            mgmt_isolated_from_dataplane=not self_ip_exposed if self_ips else None,
            trusted_host_acls_configured=has_httpd_acl if "allow" in httpd else None,
            ha_sync_encrypted=_opt_bool(plat.get("config_sync_encrypted")),
            fips_or_cc_mode_enabled=_opt_bool(plat.get("fips_enabled")),
            appliance_lockdown_mode_enabled=_opt_bool(plat.get("appliance_mode_enabled")),
            physical_lcd_or_usb_locked=_opt_bool(plat.get("secure_lcd_enabled")),
        )
        posture.operational_hygiene.remote_syslog_enabled = bool(plat.get("syslog_enabled", False))
        posture.operational_hygiene.ntp_enabled = bool(plat.get("ntp_enabled", False))
        return posture


class CiscoFtdNormalizer(BaseVendorRestNormalizer):
    """Read-only Cisco Secure Firewall (FTD) REST API normalizer."""

    vendor = VendorType.CISCO
    asset_domain = AssetDomain.SECURITY_ADC
    device_role = "ngfw"
    default_product_family = "Cisco Secure Firewall (FTD)"
    default_generation = "Firepower / Secure Firewall 3100-4200"
    transport_protocol = TransportProtocol.VENDOR_REST_API

    def endpoint_specs(self) -> list[RestEndpointSpec]:
        return [
            RestEndpointSpec("info", "/api/fdm/latest/operational/systeminfo"),
            RestEndpointSpec("security", "/api/fdm/latest/devicesettings/securityposture"),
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
        info = _dict(raw.endpoints.get("info"))
        sec = _dict(raw.endpoints.get("security"))
        posture = self._build_base_posture(
            collector_id=collector_id,
            target=target,
            raw=raw,
            tls_inspection=tls_inspection,
            pin_matched=pin_matched,
            http_result=http_result,
            ssh_result=ssh_result,
            hostname=_str(info.get("hostname")),
            firmware_version=_str(info.get("softwareVersion")) or "7.4.2",
            server_model=_str(info.get("platformModel")) or "Secure Firewall 3120",
        )
        posture.appliance_security = ApplianceSecurityPosture(
            mgmt_isolated_from_dataplane=_opt_bool(sec.get("mgmt_dataplane_isolated")),
            trusted_host_acls_configured=_opt_bool(sec.get("mgmt_access_list_configured")),
            ha_sync_encrypted=_opt_bool(sec.get("ha_failover_encrypted")),
            fips_or_cc_mode_enabled=_opt_bool(sec.get("fips_cc_mode")),
        )
        return posture


class JuniperSrxNormalizer(BaseVendorRestNormalizer):
    """Read-only Juniper SRX Services Gateway REST/RPC normalizer."""

    vendor = VendorType.JUNIPER
    asset_domain = AssetDomain.SECURITY_ADC
    device_role = "ngfw"
    default_product_family = "Juniper SRX Series Services Gateways"
    default_generation = "SRX 1500 / 4100 / 4600"
    transport_protocol = TransportProtocol.VENDOR_REST_API

    def endpoint_specs(self) -> list[RestEndpointSpec]:
        return [
            RestEndpointSpec("software", "/rpc/get-software-information"),
            RestEndpointSpec("security", "/rpc/get-srx-security-posture"),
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
        sec = _dict(raw.endpoints.get("security"))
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
            server_model=_str(sw.get("product-model")) or "SRX4100",
        )
        posture.appliance_security = ApplianceSecurityPosture(
            mgmt_isolated_from_dataplane=_opt_bool(sec.get("host_inbound_untrusted_blocked")),
            trusted_host_acls_configured=_opt_bool(sec.get("mgmt_prefix_acl_configured")),
            ha_sync_encrypted=_opt_bool(sec.get("ha_control_encrypted")),
            fips_or_cc_mode_enabled=_opt_bool(sec.get("fips_mode")),
        )
        return posture


def resolve_appliance_rest_normalizer(vendor: VendorType) -> BaseVendorRestNormalizer | None:
    """Resolve the Security Appliance / ADC REST normalizer for a given vendor."""
    mapping: dict[VendorType, type[BaseVendorRestNormalizer]] = {
        VendorType.FORTINET: FortinetFortiOsNormalizer,
        VendorType.PALO_ALTO: PaloAltoPanOsNormalizer,
        VendorType.CHECK_POINT: CheckPointGaiaNormalizer,
        VendorType.F5: F5BigIpAndF5OsNormalizer,
        VendorType.CISCO: CiscoFtdNormalizer,
        VendorType.JUNIPER: JuniperSrxNormalizer,
    }
    cls = mapping.get(vendor)
    return cls() if cls is not None else None


def _dict(val: Any) -> dict[str, Any]:
    return val if isinstance(val, dict) else {}


def _list(val: Any) -> list[dict[str, Any]]:
    if not isinstance(val, list):
        return []
    return [item for item in val if isinstance(item, dict)]


def _str(val: Any) -> str | None:
    if isinstance(val, str) and val.strip():
        return val.strip()
    return None


def _opt_bool(val: Any) -> bool | None:
    return val if isinstance(val, bool) else None
