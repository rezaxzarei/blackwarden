"""Vendor-specific OEM Redfish normalizers across all 8 Compute & Ring -3 vendors.

Covers: HPE iLO, Dell iDRAC, Supermicro BMC, Lenovo XCC, Cisco UCS CIMC,
NVIDIA DGX / BlueField DPU, Huawei iBMC, IBM Power eBMC, and OpenBMC.
"""

from __future__ import annotations

from typing import Any

from blackwarden_collector.profiles.base import BaseOemProfile
from blackwarden_collector.transports.redfish import RawRedfishCollection
from blackwarden_core.enums import AssetDomain, HostInterfacePolicy, TransportProtocol, VendorType
from blackwarden_core.posture import CanonicalBmcPosture, StorageSecurityPosture


class HpeIloProfile(BaseOemProfile):
    """Normalizes HPE iLO 4/5/6 `Oem.Hpe` extensions into CanonicalBmcPosture."""

    vendor = VendorType.HPE_ILO
    default_product_family = "Integrated Lights-Out (iLO)"

    def detect_generation(self, raw: RawRedfishCollection) -> str:
        model = str(raw.manager.get("Model") or "").lower()
        oem = _get_dict(raw.manager.get("Oem"), "Hpe")
        if "ilo 6" in model or "ilo6" in model:
            return "iLO 6"
        if "ilo 5" in model or "ilo5" in model:
            return "iLO 5"
        if "ilo 4" in model or "ilo4" in model:
            return "iLO 4"
        gen_str = str(oem.get("iLOGeneration") or "")
        return gen_str or "iLO 5"

    def apply_oem_overrides(
        self,
        *,
        posture: CanonicalBmcPosture,
        raw: RawRedfishCollection,
    ) -> None:
        mgr_oem = _get_dict(raw.manager.get("Oem"), "Hpe")
        sec_svc = raw.oem_security.get("Hpe.SecurityService", {})
        if not isinstance(sec_svc, dict):
            sec_svc = {}

        if isinstance(sec_svc.get("SiliconRootOfTrustEnabled"), bool):
            posture.hardware_security.silicon_root_of_trust_enabled = sec_svc[
                "SiliconRootOfTrustEnabled"
            ]
        if isinstance(sec_svc.get("SignedFirmwareEnforcement"), bool):
            posture.hardware_security.signed_firmware_enforcement = sec_svc[
                "SignedFirmwareEnforcement"
            ]
        if isinstance(sec_svc.get("SecurityOverrideSwitchState"), str):
            posture.hardware_security.security_override_switch_active = (
                sec_svc["SecurityOverrideSwitchState"].lower() == "engaged"
            )
        if isinstance(sec_svc.get("RequireHostAuthentication"), bool):
            posture.hardware_security.kcs_interface_policy = (
                HostInterfacePolicy.RESTRICTED_AUTHENTICATED
                if sec_svc["RequireHostAuthentication"]
                else HostInterfacePolicy.UNRESTRICTED_OPEN
            )
        if isinstance(sec_svc.get("VirtualNICEnabled"), bool):
            posture.hardware_security.usb_virtual_nic_policy = (
                HostInterfacePolicy.RESTRICTED_AUTHENTICATED
                if sec_svc["VirtualNICEnabled"]
                else HostInterfacePolicy.DISABLED
            )
        if isinstance(sec_svc.get("RemoteSyslogEnabled"), bool):
            posture.operational_hygiene.remote_syslog_enabled = sec_svc["RemoteSyslogEnabled"]
        if isinstance(sec_svc.get("RemoteSyslogTLS"), bool):
            posture.operational_hygiene.remote_syslog_uses_tls = sec_svc["RemoteSyslogTLS"]
        if isinstance(mgr_oem.get("SecurityState"), str):
            posture.oem_extensions["hpe_security_state"] = mgr_oem["SecurityState"]


class DellIdracProfile(BaseOemProfile):
    """Normalizes Dell iDRAC 8/9 `Oem.Dell` attributes into CanonicalBmcPosture."""

    vendor = VendorType.DELL_IDRAC
    default_product_family = "Integrated Dell Remote Access Controller (iDRAC)"

    def detect_generation(self, raw: RawRedfishCollection) -> str:
        model = str(raw.manager.get("Model") or "").lower()
        if "idrac 9" in model or "idrac9" in model or "14g" in model or "15g" in model:
            return "iDRAC 9"
        if "idrac 8" in model or "idrac8" in model or "13g" in model:
            return "iDRAC 8"
        if "idrac 7" in model or "idrac7" in model or "12g" in model:
            return "iDRAC 7"
        return "iDRAC 9"

    def apply_oem_overrides(
        self,
        *,
        posture: CanonicalBmcPosture,
        raw: RawRedfishCollection,
    ) -> None:
        dell_attrs_doc = raw.oem_security.get("Dell.DellAttributes", {})
        attrs = (
            dell_attrs_doc.get("Attributes", {})
            if isinstance(dell_attrs_doc, dict)
            and isinstance(dell_attrs_doc.get("Attributes"), dict)
            else {}
        )

        lockdown = attrs.get("Lockdown.1.SystemLockdown")
        if isinstance(lockdown, str):
            posture.hardware_security.system_lockdown_mode_enabled = lockdown.lower() == "enabled"

        usb_nic = attrs.get("OS-BMC.1.AdminState")
        if isinstance(usb_nic, str):
            posture.hardware_security.usb_virtual_nic_policy = (
                HostInterfacePolicy.DISABLED
                if usb_nic.lower() == "disabled"
                else HostInterfacePolicy.UNRESTRICTED_OPEN
            )

        signed_fw = attrs.get("Security.1.SignedFirmwareUpdate")
        if isinstance(signed_fw, str):
            posture.hardware_security.signed_firmware_enforcement = signed_fw.lower() == "enabled"

        syslog = attrs.get("SysLog.1.SysLogEnable")
        if isinstance(syslog, str):
            posture.operational_hygiene.remote_syslog_enabled = syslog.lower() == "enabled"

        ip_block = attrs.get("IPBlocking.1.RangeEnable")
        if isinstance(ip_block, str):
            posture.network_services.ip_firewall_acl_enabled = ip_block.lower() == "enabled"

        kvm_enc = attrs.get("VirtualConsole.1.EncryptEnable")
        if isinstance(kvm_enc, str):
            posture.remote_access.kvm_encryption_enforced = kvm_enc.lower() == "enabled"


class SupermicroProfile(BaseOemProfile):
    """Normalizes Supermicro X11/X12/X13 `Oem.Supermicro` extensions."""

    vendor = VendorType.SUPERMICRO_BMC
    default_product_family = "Supermicro BMC (ASPEED AST2600 / Redfish)"

    def detect_generation(self, raw: RawRedfishCollection) -> str:
        model = str(raw.manager.get("Model") or raw.system.get("Model") or "").upper()
        if any(tag in model for tag in ("X13", "X12", "H13", "H12", "AST2600")):
            return "X12/X13"
        if any(tag in model for tag in ("X11", "X10", "AST2500", "AST2400")):
            return "X10/X11"
        return "X12/X13"

    def apply_oem_overrides(
        self,
        *,
        posture: CanonicalBmcPosture,
        raw: RawRedfishCollection,
    ) -> None:
        mgr_oem = _get_dict(raw.manager.get("Oem"), "Supermicro")
        ip_acl = raw.oem_security.get("Supermicro.IPAccessControl", {})
        syslog = raw.oem_security.get("Supermicro.Syslog", {})

        if isinstance(mgr_oem.get("HardwareRootOfTrust"), bool):
            posture.hardware_security.silicon_root_of_trust_enabled = mgr_oem["HardwareRootOfTrust"]
        if isinstance(mgr_oem.get("SignedFirmwareEnforcement"), bool):
            posture.hardware_security.signed_firmware_enforcement = mgr_oem[
                "SignedFirmwareEnforcement"
            ]
        kcs_mode = mgr_oem.get("KCSAccessControl")
        if isinstance(kcs_mode, str):
            posture.hardware_security.kcs_interface_policy = _parse_kcs_policy(kcs_mode)
        if isinstance(ip_acl, dict) and isinstance(ip_acl.get("ServiceEnabled"), bool):
            posture.network_services.ip_firewall_acl_enabled = ip_acl["ServiceEnabled"]
        if isinstance(syslog, dict) and isinstance(syslog.get("EnableSyslog"), bool):
            posture.operational_hygiene.remote_syslog_enabled = syslog["EnableSyslog"]


class LenovoXccProfile(BaseOemProfile):
    """Normalizes Lenovo ThinkSystem XClarity Controller (XCC/XCC2/XCC3) Redfish OEM telemetry."""

    vendor = VendorType.LENOVO
    default_product_family = "ThinkSystem XClarity Controller (XCC)"

    def detect_generation(self, raw: RawRedfishCollection) -> str:
        model = str(raw.manager.get("Model") or "").upper()
        if "IMM2" in model:
            return "IMM2"
        return "XCC2 / XCC3"

    def apply_oem_overrides(
        self,
        *,
        posture: CanonicalBmcPosture,
        raw: RawRedfishCollection,
    ) -> None:
        posture.identity.asset_domain = AssetDomain.COMPUTE_BMC
        posture.identity.device_role = "bmc"
        sec = _merged_oem_section(raw, "Lenovo", "Lenovo.LenovoSecurity")

        if isinstance(sec.get("SignedFirmwareEnforcement"), bool):
            posture.hardware_security.signed_firmware_enforcement = sec["SignedFirmwareEnforcement"]
        if isinstance(sec.get("HardwareRootOfTrust"), bool):
            posture.hardware_security.silicon_root_of_trust_enabled = sec["HardwareRootOfTrust"]
        if isinstance(sec.get("KCSPolicy"), str):
            posture.hardware_security.kcs_interface_policy = _parse_kcs_policy(sec["KCSPolicy"])
        if isinstance(sec.get("USBOverEthernetEnabled"), bool):
            posture.hardware_security.usb_virtual_nic_policy = (
                HostInterfacePolicy.UNRESTRICTED_OPEN
                if sec["USBOverEthernetEnabled"]
                else HostInterfacePolicy.DISABLED
            )
        if isinstance(sec.get("ExtendedAuditLogging"), bool):
            posture.operational_hygiene.audit_logging_enabled = sec["ExtendedAuditLogging"]
        if isinstance(sec.get("ChassisIntrusionEnabled"), bool):
            posture.oem_extensions["lenovo_chassis_intrusion_enabled"] = sec[
                "ChassisIntrusionEnabled"
            ]
        if isinstance(sec.get("SEDEncryptionEnabled"), bool):
            posture.oem_extensions["lenovo_sed_encryption_enabled"] = sec["SEDEncryptionEnabled"]


class CiscoCimcProfile(BaseOemProfile):
    """Normalizes Cisco UCS C-Series CIMC Redfish OEM telemetry."""

    vendor = VendorType.CISCO
    default_product_family = "Cisco UCS C-Series (CIMC)"

    def detect_generation(self, raw: RawRedfishCollection) -> str:
        return "UCS M6/M7"

    def apply_oem_overrides(
        self,
        *,
        posture: CanonicalBmcPosture,
        raw: RawRedfishCollection,
    ) -> None:
        posture.identity.asset_domain = AssetDomain.COMPUTE_BMC
        posture.identity.device_role = "bmc"
        sec = _merged_oem_section(raw, "Cisco", "Cisco.CiscoSecurity")

        if isinstance(sec.get("TrustAnchorModuleVerified"), bool):
            posture.hardware_security.silicon_root_of_trust_enabled = sec[
                "TrustAnchorModuleVerified"
            ]
        if isinstance(sec.get("SignedFirmwareEnforcement"), bool):
            posture.hardware_security.signed_firmware_enforcement = sec["SignedFirmwareEnforcement"]
        if isinstance(sec.get("IPBlockingEnabled"), bool):
            posture.network_services.ip_firewall_acl_enabled = sec["IPBlockingEnabled"]
        if isinstance(sec.get("KVMEncryptionEnabled"), bool):
            posture.remote_access.kvm_encryption_enforced = sec["KVMEncryptionEnabled"]
        if isinstance(sec.get("HostKCSAccess"), str):
            posture.hardware_security.kcs_interface_policy = _parse_kcs_policy(sec["HostKCSAccess"])


class NvidiaBmcDpuProfile(BaseOemProfile):
    """Normalizes NVIDIA DGX Baseboard BMC and BlueField-2/3 DPU-BMC Redfish OEM telemetry."""

    vendor = VendorType.NVIDIA
    default_product_family = "NVIDIA DGX / BlueField DPU (BMC)"

    def detect_generation(self, raw: RawRedfishCollection) -> str:
        model = f"{raw.manager.get('Model', '')} {raw.system.get('Model', '')}".lower()
        if "bluefield" in model or "dpu" in model:
            return "BlueField-2 / BlueField-3"
        return "DGX H100 / H200 / B200"

    def apply_oem_overrides(
        self,
        *,
        posture: CanonicalBmcPosture,
        raw: RawRedfishCollection,
    ) -> None:
        posture.identity.asset_domain = AssetDomain.COMPUTE_BMC
        is_dpu = "bluefield" in posture.identity.hardware_generation.lower()
        posture.identity.device_role = "dpu_bmc" if is_dpu else "ai_server_bmc"
        if is_dpu:
            posture.identity.product_family = "NVIDIA BlueField DPU (DPU-BMC & DOCA)"
        else:
            posture.identity.product_family = "NVIDIA DGX AI Systems (Baseboard BMC)"

        sec = _merged_oem_section(raw, "Nvidia", "Nvidia.BlueFieldSecurity")
        sec_alt = raw.oem_security.get("Nvidia.NvidiaSecurity", {})
        if isinstance(sec_alt, dict):
            sec.update(sec_alt)

        if isinstance(sec.get("HardwareRootOfTrustEnabled"), bool):
            posture.hardware_security.silicon_root_of_trust_enabled = sec[
                "HardwareRootOfTrustEnabled"
            ]
        if isinstance(sec.get("SignedFirmwareEnforcement"), bool):
            posture.hardware_security.signed_firmware_enforcement = sec["SignedFirmwareEnforcement"]
        if isinstance(sec.get("ZeroTrustRestrictedMode"), bool):
            zt = sec["ZeroTrustRestrictedMode"]
            posture.hardware_security.system_lockdown_mode_enabled = zt
            posture.oem_extensions["nvidia_bluefield_zero_trust_mode"] = zt
            # When BlueField Zero-Trust Restricted Mode is off, the host OS can pivot into DPU Arm cores.
            if is_dpu:
                posture.hardware_security.kcs_interface_policy = (
                    HostInterfacePolicy.DISABLED if zt else HostInterfacePolicy.UNRESTRICTED_OPEN
                )
        if isinstance(sec.get("NicHostRestrictionEnabled"), bool):
            posture.hardware_security.redfish_host_interface_policy = (
                HostInterfacePolicy.DISABLED
                if sec["NicHostRestrictionEnabled"]
                else HostInterfacePolicy.UNRESTRICTED_OPEN
            )
            posture.oem_extensions["nvidia_nic_host_restriction"] = sec["NicHostRestrictionEnabled"]
        if isinstance(sec.get("SignedKernelModulesEnforced"), bool):
            posture.oem_extensions["nvidia_signed_dpu_modules"] = sec["SignedKernelModulesEnforced"]
            if sec["SignedKernelModulesEnforced"] is False:
                posture.hardware_security.signed_firmware_enforcement = False


class HuaweiIbmcProfile(BaseOemProfile):
    """Normalizes Huawei FusionServer iBMC V2/V3 Redfish OEM telemetry."""

    vendor = VendorType.HUAWEI
    default_product_family = "Huawei FusionServer (iBMC)"

    def detect_generation(self, raw: RawRedfishCollection) -> str:
        return "iBMC V2 / V3"

    def apply_oem_overrides(
        self,
        *,
        posture: CanonicalBmcPosture,
        raw: RawRedfishCollection,
    ) -> None:
        posture.identity.asset_domain = AssetDomain.COMPUTE_BMC
        posture.identity.device_role = "bmc"
        sec = _merged_oem_section(raw, "Huawei", "Huawei.HuaweiSecurity")

        if isinstance(sec.get("HardwareRootOfTrust"), bool):
            posture.hardware_security.silicon_root_of_trust_enabled = sec["HardwareRootOfTrust"]
        if isinstance(sec.get("SignedFirmwareEnforcement"), bool):
            posture.hardware_security.signed_firmware_enforcement = sec["SignedFirmwareEnforcement"]
        if isinstance(sec.get("IPAccessControlEnabled"), bool):
            posture.network_services.ip_firewall_acl_enabled = sec["IPAccessControlEnabled"]
        if isinstance(sec.get("KCSAccessControl"), str):
            posture.hardware_security.kcs_interface_policy = _parse_kcs_policy(
                sec["KCSAccessControl"]
            )
        if isinstance(sec.get("SyslogTLS"), bool):
            posture.operational_hygiene.remote_syslog_uses_tls = sec["SyslogTLS"]


class IbmEbmcProfile(BaseOemProfile):
    """Normalizes IBM Power10/Power11 eBMC (OpenBMC-based Redfish) OEM telemetry."""

    vendor = VendorType.IBM
    default_product_family = "IBM Power Systems (eBMC / OpenBMC)"

    def detect_generation(self, raw: RawRedfishCollection) -> str:
        return "Power10 / Power11 eBMC"

    def apply_oem_overrides(
        self,
        *,
        posture: CanonicalBmcPosture,
        raw: RawRedfishCollection,
    ) -> None:
        posture.identity.asset_domain = AssetDomain.COMPUTE_BMC
        posture.identity.device_role = "bmc"
        sec = _merged_oem_section(raw, "IBM", "IBM.IbmSecurity")

        if isinstance(sec.get("HardwareRootOfTrust"), bool):
            posture.hardware_security.silicon_root_of_trust_enabled = sec["HardwareRootOfTrust"]
        if isinstance(sec.get("SignedFirmwareEnforcement"), bool):
            posture.hardware_security.signed_firmware_enforcement = sec["SignedFirmwareEnforcement"]
        if isinstance(sec.get("Nist800131aMode"), bool):
            posture.oem_extensions["ibm_nist_800_131a_mode"] = sec["Nist800131aMode"]
        if isinstance(sec.get("IpmiPolicyDisabled"), bool):
            posture.ipmi.ipmi_over_lan_enabled = not sec["IpmiPolicyDisabled"]


class SeagateCorvaultProfile(BaseOemProfile):
    """Normalizes Seagate Exos CORVAULT / Exos X Redfish & SNIA Swordfish telemetry."""

    vendor = VendorType.SEAGATE
    default_product_family = "Seagate Exos CORVAULT / Exos X"

    def detect_generation(self, raw: RawRedfishCollection) -> str:
        return "CORVAULT 4U106 / Exos X"

    def apply_oem_overrides(
        self,
        *,
        posture: CanonicalBmcPosture,
        raw: RawRedfishCollection,
    ) -> None:
        posture.identity.asset_domain = AssetDomain.STORAGE_SAN
        posture.identity.device_role = "storage_enclosure"
        if TransportProtocol.SWORDFISH not in posture.transports_used:
            posture.transports_used.append(TransportProtocol.SWORDFISH)
        sec = _merged_oem_section(raw, "Seagate", "Seagate.SeagateSecurity")

        mfg_disabled = sec.get("ManufacturingPortDisabled")
        usb_disabled = sec.get("USBServicePortDisabled")
        ports_locked: bool | None = None
        if isinstance(mfg_disabled, bool) or isinstance(usb_disabled, bool):
            ports_locked = bool(mfg_disabled is not False and usb_disabled is not False)

        posture.storage_security = StorageSecurityPosture(
            data_at_rest_encryption_enabled=(
                sec["SEDEncryptionEnabled"]
                if isinstance(sec.get("SEDEncryptionEnabled"), bool)
                else None
            ),
            external_kmip_enabled=(
                sec["ExternalKMIPEnabled"]
                if isinstance(sec.get("ExternalKMIPEnabled"), bool)
                else None
            ),
            oob_sp_isolated=(
                sec["OobManagementIsolated"]
                if isinstance(sec.get("OobManagementIsolated"), bool)
                else None
            ),
            manufacturing_or_usb_port_disabled=ports_locked,
        )


class OpenBmcProfile(BaseOemProfile):
    """Normalizes OpenBMC (`bmcweb`) Redfish telemetry."""

    vendor = VendorType.OPENBMC
    default_product_family = "OpenBMC (bmcweb Redfish)"

    def detect_generation(self, raw: RawRedfishCollection) -> str:
        return "OpenBMC"

    def apply_oem_overrides(
        self,
        *,
        posture: CanonicalBmcPosture,
        raw: RawRedfishCollection,
    ) -> None:
        acct_oem = _get_dict(raw.account_service.get("Oem"), "OpenBMC")
        auth_methods = acct_oem.get("AuthMethods")
        if isinstance(auth_methods, dict) and isinstance(auth_methods.get("TLS"), bool):
            posture.oem_extensions["openbmc_mtls_enabled"] = auth_methods["TLS"]


class GenericRedfishProfile(BaseOemProfile):
    """Fallback profile for standard DMTF Redfish controllers without OEM parsers."""

    vendor = VendorType.GENERIC_REDFISH
    default_product_family = "Generic Redfish BMC"


def resolve_oem_profile(
    *,
    raw: RawRedfishCollection | None,
    vendor_hint: VendorType = VendorType.UNKNOWN,
) -> BaseOemProfile:
    """Detect vendor from Redfish ServiceRoot/Manager OEM keys or fall back to hint."""
    detected = _detect_vendor_from_redfish(raw) if raw else VendorType.UNKNOWN
    effective = detected if detected != VendorType.UNKNOWN else vendor_hint

    profile_map: dict[VendorType, type[BaseOemProfile]] = {
        VendorType.HPE_ILO: HpeIloProfile,
        VendorType.DELL_IDRAC: DellIdracProfile,
        VendorType.SUPERMICRO_BMC: SupermicroProfile,
        VendorType.LENOVO: LenovoXccProfile,
        VendorType.CISCO: CiscoCimcProfile,
        VendorType.NVIDIA: NvidiaBmcDpuProfile,
        VendorType.HUAWEI: HuaweiIbmcProfile,
        VendorType.IBM: IbmEbmcProfile,
        VendorType.SEAGATE: SeagateCorvaultProfile,
        VendorType.OPENBMC: OpenBmcProfile,
    }
    cls = profile_map.get(effective, GenericRedfishProfile)
    return cls()


def _detect_vendor_from_redfish(raw: RawRedfishCollection) -> VendorType:
    raw_root_oem = raw.service_root.get("Oem")
    root_oem: dict[str, Any] = raw_root_oem if isinstance(raw_root_oem, dict) else {}
    raw_mgr_oem = raw.manager.get("Oem")
    mgr_oem: dict[str, Any] = raw_mgr_oem if isinstance(raw_mgr_oem, dict) else {}
    oem_keys = {k.lower() for k in (*root_oem.keys(), *mgr_oem.keys())}
    model_text = (
        f"{raw.service_root.get('Vendor', '')} "
        f"{raw.manager.get('Model', '')} "
        f"{raw.manager.get('Manufacturer', '')} "
        f"{raw.system.get('Manufacturer', '')} "
        f"{raw.system.get('Model', '')}"
    ).lower()

    if "hpe" in oem_keys or "ilo" in model_text or "hewlett" in model_text:
        return VendorType.HPE_ILO
    if "dell" in oem_keys or "idrac" in model_text or "dell" in model_text:
        return VendorType.DELL_IDRAC
    if "supermicro" in oem_keys or "supermicro" in model_text:
        return VendorType.SUPERMICRO_BMC
    if "lenovo" in oem_keys or "lenovo" in model_text or "xcc" in model_text:
        return VendorType.LENOVO
    if "cisco" in oem_keys or "cisco" in model_text or "cimc" in model_text:
        return VendorType.CISCO
    if "nvidia" in oem_keys or "nvidia" in model_text or "bluefield" in model_text:
        return VendorType.NVIDIA
    if "huawei" in oem_keys or "huawei" in model_text or "ibmc" in model_text:
        return VendorType.HUAWEI
    if "ibm" in oem_keys or "ibm" in model_text or "ebmc" in model_text:
        return VendorType.IBM
    if "seagate" in oem_keys or "seagate" in model_text or "corvault" in model_text:
        return VendorType.SEAGATE
    if "openbmc" in oem_keys or "openbmc" in model_text:
        return VendorType.OPENBMC
    return VendorType.UNKNOWN


def _parse_kcs_policy(raw_mode: str) -> HostInterfacePolicy:
    mapping = {
        "allowall": HostInterfacePolicy.UNRESTRICTED_OPEN,
        "open": HostInterfacePolicy.UNRESTRICTED_OPEN,
        "unrestricted": HostInterfacePolicy.UNRESTRICTED_OPEN,
        "restricted": HostInterfacePolicy.RESTRICTED_AUTHENTICATED,
        "authenticated": HostInterfacePolicy.RESTRICTED_AUTHENTICATED,
        "readonly": HostInterfacePolicy.READ_ONLY,
        "denyall": HostInterfacePolicy.DISABLED,
        "disabled": HostInterfacePolicy.DISABLED,
    }
    return mapping.get(raw_mode.strip().lower(), HostInterfacePolicy.UNKNOWN)


def _merged_oem_section(
    raw: RawRedfishCollection, vendor_key: str, linked_key: str
) -> dict[str, Any]:
    merged: dict[str, Any] = {}
    mgr_oem = _get_dict(raw.manager.get("Oem"), vendor_key)
    merged.update(mgr_oem)
    linked = raw.oem_security.get(linked_key)
    if isinstance(linked, dict):
        merged.update(linked)
    return merged


def _get_dict(parent: Any, key: str) -> dict[str, Any]:
    if isinstance(parent, dict):
        val = parent.get(key)
        if isinstance(val, dict):
            return val
    return {}
