"""Base DMTF Redfish normalizer converting raw telemetry into CanonicalBmcPosture."""

from __future__ import annotations

from typing import Any

from blackwarden_collector.config import TargetSpec
from blackwarden_collector.tls import EnterpriseTlsManager, PassiveTlsInspection
from blackwarden_collector.transports.ipmi import IpmiProbeResult, IpmiProbeTransport
from blackwarden_collector.transports.network_probe import HttpExposureResult, SshBannerResult
from blackwarden_collector.transports.redfish import RawRedfishCollection
from blackwarden_core.enums import (
    CompatibilityTier,
    HostInterfacePolicy,
    TransportProtocol,
    VendorType,
)
from blackwarden_core.posture import (
    AuthenticationPosture,
    CanonicalBmcPosture,
    DeviceIdentity,
    DirectoryBindingPosture,
    HardwareSecurityPosture,
    IpmiPosture,
    LocalAccountSummary,
    NetworkServicesPosture,
    OperationalHygienePosture,
    RemoteAccessPosture,
    SshPosture,
    TlsCertificatePosture,
)

DEFAULT_ADMIN_USERNAMES: frozenset[str] = frozenset(
    {"admin", "administrator", "root", "user", "calvin"}
)


class BaseOemProfile:
    """Normalizes standard DMTF Redfish + probe results into CanonicalBmcPosture.

    Vendor-specific subclasses override `apply_oem_overrides()` to enrich hardware
    Root of Trust, host-to-BMC pivot controls, and vendor-specific security flags
    without duplicating standard Redfish parsing.
    """

    vendor: VendorType = VendorType.GENERIC_REDFISH
    default_product_family: str = "Generic Redfish BMC"

    def detect_generation(self, raw: RawRedfishCollection) -> str:
        """Infer hardware generation label from Manager/ServiceRoot metadata."""
        model = raw.manager.get("Model") or raw.manager.get("Name")
        return str(model) if isinstance(model, str) and model.strip() else "Generic Redfish"

    def normalize(
        self,
        *,
        collector_id: str,
        target: TargetSpec,
        redfish: RawRedfishCollection | None,
        tls_inspection: PassiveTlsInspection | None,
        pin_matched: bool | None,
        ipmi_result: IpmiProbeResult | None,
        http_result: HttpExposureResult | None,
        ssh_result: SshBannerResult | None,
    ) -> CanonicalBmcPosture:
        """Compile all collected transport telemetry into a single CanonicalBmcPosture."""
        transports: list[TransportProtocol] = []
        warnings: list[str] = []

        if redfish is not None:
            warnings.extend(redfish.warnings)
            if redfish.service_root:
                transports.append(TransportProtocol.REDFISH)
        if tls_inspection is not None:
            transports.append(TransportProtocol.PASSIVE_TLS_PROBE)
        if ipmi_result is not None and ipmi_result.responded:
            transports.append(
                TransportProtocol.IPMI_V20_RMCP_PLUS
                if ipmi_result.ipmi_v20_supported
                else TransportProtocol.IPMI_V15_RMCP
            )
        if ssh_result is not None and ssh_result.ssh_enabled:
            transports.append(TransportProtocol.PASSIVE_SSH_PROBE)
        if http_result is not None:
            transports.append(TransportProtocol.PASSIVE_NETWORK_PROBE)

        rf = redfish or RawRedfishCollection()
        mgr = rf.manager
        sys_obj = rf.system
        net = rf.network_protocol
        acct_svc = rf.account_service

        # 1. Identity
        identity = DeviceIdentity(
            vendor=self.vendor,
            product_family=self.default_product_family,
            hardware_generation=self.detect_generation(rf),
            server_model=_opt_str(sys_obj.get("Model")),
            serial_number=_opt_str(sys_obj.get("SerialNumber")),
            hostname=_opt_str(net.get("HostName")) or _opt_str(mgr.get("HostName")),
            management_address=target.management_address,
            enclave_name=target.enclave_name,
            firmware_version=_opt_str(mgr.get("FirmwareVersion")) or "unknown",
            redfish_version=_opt_str(rf.service_root.get("RedfishVersion")),
            compatibility_tier=CompatibilityTier.EXPERIMENTAL,
        )

        # 2. Authentication & Accounts
        accounts: list[LocalAccountSummary] = []
        collector_has_admin = False
        default_acct_enabled = False
        for acct in rf.accounts:
            username = _opt_str(acct.get("UserName")) or _opt_str(acct.get("Id")) or "unknown"
            role_id = _opt_str(acct.get("RoleId")) or "Unknown"
            enabled = bool(acct.get("Enabled", True))
            locked = bool(acct.get("Locked", False))
            is_admin = role_id.lower() in ("administrator", "admin", "priv-admin")
            is_default = username.lower() in DEFAULT_ADMIN_USERNAMES
            if is_default and enabled:
                default_acct_enabled = True
            if (
                rf.authenticated_username
                and username.lower() == rf.authenticated_username.lower()
                and is_admin
            ):
                collector_has_admin = True
            accounts.append(
                LocalAccountSummary(
                    username=username,
                    role_id=role_id,
                    enabled=enabled,
                    locked=locked,
                    is_default_account=is_default,
                    has_admin_privileges=is_admin,
                    password_change_required=_opt_bool(acct.get("PasswordChangeRequired")),
                )
            )

        raw_ldap = acct_svc.get("LDAP")
        ldap: dict[str, Any] = raw_ldap if isinstance(raw_ldap, dict) else {}
        raw_ad = acct_svc.get("ActiveDirectory")
        ad: dict[str, Any] = raw_ad if isinstance(raw_ad, dict) else {}
        dir_enabled = bool(ldap.get("ServiceEnabled") or ad.get("ServiceEnabled"))
        dir_type = (
            "ActiveDirectory"
            if ad.get("ServiceEnabled")
            else ("LDAP" if ldap.get("ServiceEnabled") else None)
        )
        dir_addrs = _extract_str_list(
            (ad if ad.get("ServiceEnabled") else ldap).get("ServiceAddresses")
        )
        uses_ldaps: bool | None = None
        if dir_enabled and dir_addrs:
            uses_ldaps = all(addr.lower().startswith("ldaps://") for addr in dir_addrs)

        authentication = AuthenticationPosture(
            accounts=accounts,
            default_credentials_suspected=default_acct_enabled,
            default_credentials_check_method=(
                "redfish_default_username_presence_no_bruteforce" if accounts else None
            ),
            mfa_supported=bool(acct_svc.get("MultiFactorAuth")),
            mfa_enforced=_extract_mfa_enforced(acct_svc),
            min_password_length=_opt_int(acct_svc.get("MinPasswordLength")),
            account_lockout_threshold=_opt_int(acct_svc.get("AccountLockoutThreshold")),
            account_lockout_duration_seconds=_opt_int(acct_svc.get("AccountLockoutDuration")),
            session_timeout_seconds=_opt_int(rf.session_service.get("SessionTimeout")),
            collector_account_has_admin_privilege=collector_has_admin,
            directory_binding=DirectoryBindingPosture(
                enabled=dir_enabled,
                directory_type=dir_type,
                uses_ldaps_or_starttls=uses_ldaps,
                local_fallback_admin_enabled=_opt_bool(
                    acct_svc.get("LocalAccountAuth") == "Enabled"
                    if isinstance(acct_svc.get("LocalAccountAuth"), str)
                    else None
                ),
            ),
        )

        # 3. TLS & HTTP
        http_enabled = (
            http_result.http_enabled
            if http_result is not None
            else _nested_bool(net, "HTTP", "ProtocolEnabled")
        )
        if tls_inspection is not None:
            tls_posture = EnterpriseTlsManager.to_posture(
                tls_inspection,
                tls_policy=target.tls_policy,
                pin_matched=pin_matched,
                http_enabled=http_enabled,
                http_redirects_to_https=(
                    http_result.redirects_to_https if http_result is not None else None
                ),
                hsts_enabled=rf.hsts_header_present if rf.service_root else None,
            )
        else:
            tls_posture = TlsCertificatePosture(
                tls_policy_used=target.tls_policy,
                pin_matched=pin_matched,
                http_enabled=http_enabled,
                http_redirects_to_https=(
                    http_result.redirects_to_https if http_result is not None else None
                ),
                hsts_enabled=rf.hsts_header_present if rf.service_root else None,
            )

        # 4. SSH
        ssh_enabled = bool(
            (ssh_result and ssh_result.ssh_enabled) or _nested_bool(net, "SSH", "ProtocolEnabled")
        )
        ssh_posture = SshPosture(
            enabled=ssh_enabled,
            port=_nested_int(net, "SSH", "Port") or (target.ssh_port if ssh_enabled else None),
            server_banner=ssh_result.banner if ssh_result else None,
        )

        # 5. IPMI
        if ipmi_result is not None:
            ipmi_posture = IpmiProbeTransport.to_posture(ipmi_result)
        else:
            ipmi_posture = IpmiPosture(
                ipmi_over_lan_enabled=bool(_nested_bool(net, "IPMI", "ProtocolEnabled"))
            )
        if _nested_bool(net, "IPMI", "ProtocolEnabled") is True:
            ipmi_posture.ipmi_over_lan_enabled = True

        # 6. Network & Discovery Services
        raw_snmp = net.get("SNMP")
        snmp_block: dict[str, Any] = raw_snmp if isinstance(raw_snmp, dict) else {}
        snmp_enabled = bool(snmp_block.get("ProtocolEnabled", False))
        snmp_v1_v2c = bool(snmp_block.get("EnableSNMPv1") or snmp_block.get("EnableSNMPv2c"))
        vlan_enabled: bool | None = None
        vlan_id: int | None = None
        for eth in rf.ethernet_interfaces:
            vlan = eth.get("VLAN")
            if isinstance(vlan, dict) and "VLANEnable" in vlan:
                vlan_enabled = bool(vlan.get("VLANEnable"))
                vlan_id = _opt_int(vlan.get("VLANId"))
                break

        network_services = NetworkServicesPosture(
            snmp_enabled=snmp_enabled,
            snmp_v1_or_v2c_enabled=snmp_v1_v2c,
            snmp_v3_auth_priv_enforced=(
                bool(snmp_block.get("EnableSNMPv3")) and not snmp_v1_v2c if snmp_enabled else None
            ),
            telnet_enabled=bool(_nested_bool(net, "Telnet", "ProtocolEnabled")),
            ssdp_upnp_enabled=bool(_nested_bool(net, "SSDP", "ProtocolEnabled")),
            mdns_enabled=bool(_nested_bool(net, "mDNS", "ProtocolEnabled")),
            slp_enabled=bool(_nested_bool(net, "SLP", "ProtocolEnabled")),
            vlan_tagging_enabled=vlan_enabled,
            vlan_id=vlan_id,
        )

        # 7. Ring -3 / Hardware Security
        hi_policy = HostInterfacePolicy.UNKNOWN
        if rf.host_interfaces:
            any_enabled = any(bool(hi.get("InterfaceEnabled", False)) for hi in rf.host_interfaces)
            if not any_enabled:
                hi_policy = HostInterfacePolicy.DISABLED
            else:
                auth_modes = [
                    str(m).lower()
                    for hi in rf.host_interfaces
                    for m in (
                        hi.get("AuthenticationModes", [])
                        if isinstance(hi.get("AuthenticationModes"), list)
                        else []
                    )
                ]
                hi_policy = (
                    HostInterfacePolicy.UNRESTRICTED_OPEN
                    if "authnone" in auth_modes
                    else HostInterfacePolicy.RESTRICTED_AUTHENTICATED
                )

        hardware_security = HardwareSecurityPosture(
            redfish_host_interface_policy=hi_policy,
            secure_boot_enabled=_opt_bool(rf.secure_boot.get("SecureBootEnable")),
            tpm_present_and_enabled=_extract_tpm_enabled(sys_obj),
        )

        # 8. Remote Access (KVM & Virtual Media)
        kvm_enabled = bool(
            _nested_bool(net, "KVMIP", "ProtocolEnabled")
            or _nested_bool(mgr, "GraphicalConsole", "ServiceEnabled")
        )
        vmedia_enabled = bool(
            _nested_bool(net, "VirtualMedia", "ProtocolEnabled") or bool(rf.virtual_media)
        )
        vmedia_attached = any(bool(vm.get("Inserted")) for vm in rf.virtual_media)
        remote_access = RemoteAccessPosture(
            kvm_console_enabled=kvm_enabled,
            virtual_media_enabled=vmedia_enabled,
            virtual_media_attached=vmedia_attached,
            serial_over_lan_enabled=bool(_nested_bool(mgr, "SerialConsole", "ServiceEnabled")),
        )

        # 9. Operational Hygiene (Syslog, Audit Logs, NTP)
        raw_ntp = net.get("NTP")
        ntp_block: dict[str, Any] = raw_ntp if isinstance(raw_ntp, dict) else {}
        ntp_servers = _extract_str_list(ntp_block.get("NTPServers"))
        audit_logging_enabled = (
            any(bool(ls.get("ServiceEnabled", True)) for ls in rf.log_services)
            if rf.log_services
            else None
        )
        operational_hygiene = OperationalHygienePosture(
            remote_syslog_enabled=bool(_nested_bool(net, "Syslog", "ProtocolEnabled")),
            audit_logging_enabled=audit_logging_enabled,
            ntp_enabled=bool(ntp_block.get("ProtocolEnabled", False)) or bool(ntp_servers),
            ntp_servers=ntp_servers,
        )

        posture = CanonicalBmcPosture(
            collector_id=collector_id,
            transports_used=transports,
            is_synthetic_demo=target.is_synthetic_demo,
            identity=identity,
            authentication=authentication,
            tls=tls_posture,
            ssh=ssh_posture,
            ipmi=ipmi_posture,
            network_services=network_services,
            hardware_security=hardware_security,
            remote_access=remote_access,
            operational_hygiene=operational_hygiene,
            oem_extensions=rf.oem_security,
            collection_warnings=warnings,
        )

        self.apply_oem_overrides(posture=posture, raw=rf)
        return posture

    def apply_oem_overrides(
        self,
        *,
        posture: CanonicalBmcPosture,
        raw: RawRedfishCollection,
    ) -> None:
        """Hook for vendor subclasses to enrich posture with OEM-specific telemetry."""


def _opt_str(value: Any) -> str | None:
    if isinstance(value, str) and value.strip():
        return value.strip()
    return None


def _opt_bool(value: Any) -> bool | None:
    if isinstance(value, bool):
        return value
    return None


def _opt_int(value: Any) -> int | None:
    if isinstance(value, int) and not isinstance(value, bool):
        return value
    return None


def _nested_bool(mapping: dict[str, Any], key1: str, key2: str) -> bool | None:
    sub = mapping.get(key1)
    if isinstance(sub, dict):
        return _opt_bool(sub.get(key2))
    return None


def _nested_int(mapping: dict[str, Any], key1: str, key2: str) -> int | None:
    sub = mapping.get(key1)
    if isinstance(sub, dict):
        return _opt_int(sub.get(key2))
    return None


def _extract_str_list(value: Any) -> list[str]:
    if not isinstance(value, list):
        return []
    return [str(v).strip() for v in value if isinstance(v, str) and v.strip()]


def _extract_mfa_enforced(acct_svc: dict[str, Any]) -> bool:
    mfa = acct_svc.get("MultiFactorAuth")
    if not isinstance(mfa, dict):
        return False
    for section in mfa.values():
        if isinstance(section, dict) and section.get("Enabled") is True:
            return True
    return False


def _extract_tpm_enabled(sys_obj: dict[str, Any]) -> bool | None:
    modules = sys_obj.get("TrustedModules")
    if not isinstance(modules, list) or not modules:
        return None
    for mod in modules:
        if isinstance(mod, dict):
            status = mod.get("Status")
            if isinstance(status, dict) and status.get("State") == "Enabled":
                return True
    return False
