"""Vendor-specific OEM Redfish normalizers (HPE iLO, Dell iDRAC, Supermicro, OpenBMC)."""

from __future__ import annotations

from typing import Any

from blackwarden_collector.profiles.base import BaseOemProfile
from blackwarden_collector.transports.redfish import RawRedfishCollection
from blackwarden_core.enums import HostInterfacePolicy, VendorType
from blackwarden_core.posture import CanonicalBmcPosture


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
            mapping = {
                "allowall": HostInterfacePolicy.UNRESTRICTED_OPEN,
                "restricted": HostInterfacePolicy.RESTRICTED_AUTHENTICATED,
                "denyall": HostInterfacePolicy.DISABLED,
            }
            posture.hardware_security.kcs_interface_policy = mapping.get(
                kcs_mode.lower(), HostInterfacePolicy.UNKNOWN
            )
        if isinstance(ip_acl, dict) and isinstance(ip_acl.get("ServiceEnabled"), bool):
            posture.network_services.ip_firewall_acl_enabled = ip_acl["ServiceEnabled"]
        if isinstance(syslog, dict) and isinstance(syslog.get("EnableSyslog"), bool):
            posture.operational_hygiene.remote_syslog_enabled = syslog["EnableSyslog"]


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

    if effective == VendorType.HPE_ILO:
        return HpeIloProfile()
    if effective == VendorType.DELL_IDRAC:
        return DellIdracProfile()
    if effective == VendorType.SUPERMICRO_BMC:
        return SupermicroProfile()
    if effective == VendorType.OPENBMC:
        return OpenBmcProfile()
    return GenericRedfishProfile()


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
        f"{raw.system.get('Manufacturer', '')}"
    ).lower()

    if "hpe" in oem_keys or "ilo" in model_text or "hewlett" in model_text:
        return VendorType.HPE_ILO
    if "dell" in oem_keys or "idrac" in model_text or "dell" in model_text:
        return VendorType.DELL_IDRAC
    if "supermicro" in oem_keys or "supermicro" in model_text:
        return VendorType.SUPERMICRO_BMC
    if "openbmc" in oem_keys or "openbmc" in model_text:
        return VendorType.OPENBMC
    return VendorType.UNKNOWN


def _get_dict(parent: Any, key: str) -> dict[str, Any]:
    if isinstance(parent, dict):
        val = parent.get(key)
        if isinstance(val, dict):
            return val
    return {}
