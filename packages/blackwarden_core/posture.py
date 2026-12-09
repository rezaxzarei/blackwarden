"""Canonical Hardware Security Posture Schema (Pydantic v2).

Every transport driver and vendor profile across all 4 physical infrastructure
domains (Compute/BMC, Storage/SAN, Network Fabric, Security Appliances/ADCs)
normalizes collected telemetry into `CanonicalBmcPosture` (aliased as
`CanonicalHardwarePosture`). Policy rules, baseline drift diffing, deterministic
risk scoring, and peer-group outlier detection all operate exclusively on this
contract.
"""

from __future__ import annotations

import hashlib
import json
from datetime import UTC, datetime
from ipaddress import ip_address
from typing import Any

from pydantic import BaseModel, ConfigDict, Field, field_validator

from blackwarden_core.enums import (
    AssetDomain,
    CompatibilityTier,
    HostInterfacePolicy,
    TlsPolicy,
    TransportProtocol,
    VendorType,
)
from blackwarden_core.redaction import redact_mapping

CANONICAL_SCHEMA_VERSION = "2.0.0"


class StrictModel(BaseModel):
    """Base model forbidding unexpected fields to prevent schema drift and smuggling."""

    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)


class DeviceIdentity(StrictModel):
    """Normalized identity and hardware/firmware metadata of a physical device."""

    vendor: VendorType
    asset_domain: AssetDomain = AssetDomain.COMPUTE_BMC
    device_role: str | None = Field(default=None, max_length=64)
    product_family: str = Field(..., min_length=1, max_length=128)
    hardware_generation: str = Field(..., min_length=1, max_length=64)
    server_model: str | None = Field(default=None, max_length=128)
    serial_number: str | None = Field(default=None, max_length=128)
    hostname: str | None = Field(default=None, max_length=255)
    management_address: str = Field(..., min_length=1, max_length=255)
    enclave_name: str = Field(default="default-oob", min_length=1, max_length=128)
    firmware_version: str = Field(..., min_length=1, max_length=64)
    firmware_release_date: str | None = Field(default=None, max_length=32)
    redfish_version: str | None = Field(default=None, max_length=32)
    compatibility_tier: CompatibilityTier = CompatibilityTier.EXPERIMENTAL

    @field_validator("management_address")
    @classmethod
    def validate_management_address(cls, value: str) -> str:
        """Accept valid IPv4/IPv6 or RFC-style hostname; reject URLs or embedded credentials."""
        if "://" in value or "@" in value or "/" in value or " " in value:
            raise ValueError("management_address must be a bare IP or hostname without scheme/path")
        try:
            ip_address(value)
            return value
        except ValueError:
            if not all(ch.isalnum() or ch in ".-_" for ch in value):
                raise ValueError(
                    "management_address contains invalid hostname characters"
                ) from None
            return value.lower()


class LocalAccountSummary(StrictModel):
    """Sanitized metadata for a local device account (never contains secrets/hashes)."""

    username: str = Field(..., min_length=1, max_length=128)
    role_id: str = Field(..., min_length=1, max_length=64)
    enabled: bool
    locked: bool = False
    is_default_account: bool = False
    has_admin_privileges: bool = False
    last_login_at: datetime | None = None
    password_change_required: bool | None = None


class DirectoryBindingPosture(StrictModel):
    """External directory / AAA (LDAP/AD/TACACS+/RADIUS/OIDC) integration posture."""

    enabled: bool = False
    directory_type: str | None = Field(default=None, max_length=64)
    uses_ldaps_or_starttls: bool | None = None
    verifies_directory_cert: bool | None = None
    has_wildcard_admin_group: bool | None = None
    local_fallback_admin_enabled: bool | None = None


class AuthenticationPosture(StrictModel):
    """Authentication, MFA, lockout, session, and account hygiene settings."""

    accounts: list[LocalAccountSummary] = Field(default_factory=list)
    default_credentials_suspected: bool = False
    default_credentials_check_method: str | None = Field(default=None, max_length=128)
    mfa_supported: bool = False
    mfa_enforced: bool = False
    min_password_length: int | None = Field(default=None, ge=0, le=256)
    account_lockout_threshold: int | None = Field(default=None, ge=0, le=1000)
    account_lockout_duration_seconds: int | None = Field(default=None, ge=0)
    session_timeout_seconds: int | None = Field(default=None, ge=0)
    collector_account_has_admin_privilege: bool = False
    directory_binding: DirectoryBindingPosture = Field(default_factory=DirectoryBindingPosture)


class TlsCertificatePosture(StrictModel):
    """TLS handshake, cipher suite, and X.509 certificate posture."""

    tls_policy_used: TlsPolicy = TlsPolicy.STRICT_SYSTEM_CA
    leaf_fingerprint_sha256: str | None = Field(default=None, max_length=95)
    pin_matched: bool | None = None
    is_self_signed: bool | None = None
    issuer_cn: str | None = Field(default=None, max_length=255)
    subject_cn: str | None = Field(default=None, max_length=255)
    not_after: datetime | None = None
    days_until_expiry: int | None = None
    key_algorithm: str | None = Field(default=None, max_length=32)
    key_size_bits: int | None = Field(default=None, ge=0, le=16384)
    supported_tls_versions: list[str] = Field(default_factory=list)
    weak_ciphers_enabled: list[str] = Field(default_factory=list)
    http_enabled: bool | None = None
    http_redirects_to_https: bool | None = None
    hsts_enabled: bool | None = None


class SshPosture(StrictModel):
    """Management SSH service posture."""

    enabled: bool = False
    port: int | None = Field(default=None, ge=1, le=65535)
    server_banner: str | None = Field(default=None, max_length=255)
    password_auth_enabled: bool | None = None
    weak_kex_algorithms: list[str] = Field(default_factory=list)
    weak_ciphers: list[str] = Field(default_factory=list)
    weak_macs: list[str] = Field(default_factory=list)


class IpmiPosture(StrictModel):
    """IPMI-over-LAN and RMCP/RMCP+ security posture (Compute/BMC domain)."""

    ipmi_over_lan_enabled: bool = False
    ipmi_v15_enabled: bool | None = None
    cipher_suite_zero_enabled: bool | None = None
    rakp_hash_disclosure_vulnerable: bool | None = None
    anonymous_login_enabled: bool | None = None
    minimum_privilege_level: str | None = Field(default=None, max_length=64)


class NetworkServicesPosture(StrictModel):
    """Exposed management, discovery, and segmentation posture."""

    snmp_enabled: bool = False
    snmp_v1_or_v2c_enabled: bool = False
    snmp_v3_auth_priv_enforced: bool | None = None
    telnet_enabled: bool = False
    ssdp_upnp_enabled: bool = False
    mdns_enabled: bool = False
    slp_enabled: bool = False
    exposed_tcp_ports: list[int] = Field(default_factory=list)
    exposed_udp_ports: list[int] = Field(default_factory=list)
    dedicated_oob_nic_in_use: bool | None = None
    vlan_tagging_enabled: bool | None = None
    vlan_id: int | None = Field(default=None, ge=1, le=4094)
    ip_firewall_acl_enabled: bool | None = None


class HardwareSecurityPosture(StrictModel):
    """Ring -3 host-to-BMC/DPU pivot controls and Hardware Root of Trust posture."""

    kcs_interface_policy: HostInterfacePolicy = HostInterfacePolicy.UNKNOWN
    usb_virtual_nic_policy: HostInterfacePolicy = HostInterfacePolicy.UNKNOWN
    redfish_host_interface_policy: HostInterfacePolicy = HostInterfacePolicy.UNKNOWN
    security_override_switch_active: bool | None = None
    silicon_root_of_trust_enabled: bool | None = None
    system_lockdown_mode_enabled: bool | None = None
    signed_firmware_enforcement: bool | None = None
    secure_boot_enabled: bool | None = None
    tpm_present_and_enabled: bool | None = None
    firmware_recovery_available: bool | None = None


class StorageSecurityPosture(StrictModel):
    """Enterprise storage array & Fibre Channel SAN security posture (Domain B)."""

    immutable_snapshots_enabled: bool | None = None
    multi_admin_verification_enabled: bool | None = None
    data_at_rest_encryption_enabled: bool | None = None
    external_kmip_enabled: bool | None = None
    san_zoning_strict_enforced: bool | None = None
    fc_dh_chap_enabled: bool | None = None
    oob_sp_isolated: bool | None = None
    manufacturing_or_usb_port_disabled: bool | None = None


class NetworkControlPlanePosture(StrictModel):
    """Core switch/router control plane & YANG/gNMI security posture (Domain C)."""

    copp_or_cpm_filter_enabled: bool | None = None
    dedicated_mgmt_vrf_enabled: bool | None = None
    routing_auth_bgp_enabled: bool | None = None
    routing_auth_igp_enabled: bool | None = None
    netconf_strict_ssh_or_nacm_enabled: bool | None = None
    gnmi_mtls_enforced: bool | None = None
    ntp_symmetric_auth_enabled: bool | None = None
    cdp_or_lldp_exposed_on_untrusted: bool | None = None


class ApplianceSecurityPosture(StrictModel):
    """Next-gen firewall & hardware ADC control-plane posture (Domain D)."""

    mgmt_isolated_from_dataplane: bool | None = None
    trusted_host_acls_configured: bool | None = None
    ha_sync_encrypted: bool | None = None
    fips_or_cc_mode_enabled: bool | None = None
    appliance_lockdown_mode_enabled: bool | None = None
    physical_lcd_or_usb_locked: bool | None = None


class RemoteAccessPosture(StrictModel):
    """Remote console (KVM/HTML5/SOL) and virtual media exposure."""

    kvm_console_enabled: bool = False
    kvm_encryption_enforced: bool | None = None
    kvm_requires_local_approval: bool | None = None
    virtual_media_enabled: bool = False
    virtual_media_attached: bool = False
    virtual_media_encryption_enforced: bool | None = None
    serial_over_lan_enabled: bool = False


class OperationalHygienePosture(StrictModel):
    """Audit logging, NTP time sync, and configuration backup posture."""

    remote_syslog_enabled: bool = False
    remote_syslog_uses_tls: bool | None = None
    audit_logging_enabled: bool | None = None
    ntp_enabled: bool = False
    ntp_servers: list[str] = Field(default_factory=list)
    clock_skew_seconds: int | None = None
    config_backup_encryption_enabled: bool | None = None
    firmware_lifecycle_eol: bool | None = None


class CanonicalBmcPosture(StrictModel):
    """Normalized, vendor-agnostic security posture snapshot of a physical device."""

    schema_version: str = Field(default=CANONICAL_SCHEMA_VERSION)
    collected_at: datetime = Field(default_factory=lambda: datetime.now(UTC))
    collector_id: str = Field(..., min_length=1, max_length=128)
    transports_used: list[TransportProtocol] = Field(default_factory=list)
    is_synthetic_demo: bool = False

    identity: DeviceIdentity
    authentication: AuthenticationPosture = Field(default_factory=AuthenticationPosture)
    tls: TlsCertificatePosture = Field(default_factory=TlsCertificatePosture)
    ssh: SshPosture = Field(default_factory=SshPosture)
    ipmi: IpmiPosture = Field(default_factory=IpmiPosture)
    network_services: NetworkServicesPosture = Field(default_factory=NetworkServicesPosture)
    hardware_security: HardwareSecurityPosture = Field(default_factory=HardwareSecurityPosture)
    remote_access: RemoteAccessPosture = Field(default_factory=RemoteAccessPosture)
    operational_hygiene: OperationalHygienePosture = Field(
        default_factory=OperationalHygienePosture
    )

    # Optional multi-domain posture blocks (populated for Storage/SAN, Network, and Security/ADC)
    storage_security: StorageSecurityPosture | None = None
    network_control_plane: NetworkControlPlanePosture | None = None
    appliance_security: ApplianceSecurityPosture | None = None

    oem_extensions: dict[str, Any] = Field(default_factory=dict)
    collection_warnings: list[str] = Field(default_factory=list)

    @field_validator("oem_extensions", mode="before")
    @classmethod
    def redact_oem_extensions(cls, value: Any) -> dict[str, Any]:
        """Automatically scrub any accidental sensitive fields inside vendor OEM extensions."""
        if value is None:
            return {}
        if not isinstance(value, dict):
            raise ValueError("oem_extensions must be a dictionary")
        return redact_mapping(value)

    def canonical_digest_sha256(self) -> str:
        """Compute deterministic SHA-256 digest of the normalized posture payload."""
        canonical_json = json.dumps(
            self.model_dump(mode="json"),
            sort_keys=True,
            separators=(",", ":"),
        )
        return hashlib.sha256(canonical_json.encode("utf-8")).hexdigest()


# Semantic v2 alias representing all 4 physical infrastructure domains.
CanonicalHardwarePosture = CanonicalBmcPosture
