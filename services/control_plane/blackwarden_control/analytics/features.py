"""Deterministic numeric feature extraction from CanonicalBmcPosture for peer-group ML.

Every feature has a human-readable description and canonical interpretation so
peer-group outlier explanations remain transparent to SOC analysts.
"""

from __future__ import annotations

from dataclasses import dataclass

import numpy as np

from blackwarden_core.enums import HostInterfacePolicy
from blackwarden_core.posture import CanonicalBmcPosture


@dataclass(frozen=True, slots=True)
class FeatureSpec:
    """Metadata describing one numeric posture feature."""

    name: str
    description: str
    is_binary: bool = True


POSTURE_FEATURE_SPECS: tuple[FeatureSpec, ...] = (
    FeatureSpec("enabled_account_count", "Number of enabled local BMC accounts", is_binary=False),
    FeatureSpec(
        "admin_account_count", "Number of enabled administrative local accounts", is_binary=False
    ),
    FeatureSpec("default_account_enabled", "Default vendor account enabled (1=yes, 0=no)"),
    FeatureSpec("mfa_enforced", "MFA enforced for logins (1=yes, 0=no)"),
    FeatureSpec("lockout_disabled", "Account lockout threshold disabled (1=disabled, 0=set)"),
    FeatureSpec("session_timeout_minutes", "Session timeout in minutes", is_binary=False),
    FeatureSpec("plaintext_ldap", "Directory binding uses plaintext LDAP (1=yes, 0=no)"),
    FeatureSpec("self_signed_cert", "BMC TLS certificate is self-signed (1=yes, 0=no)"),
    FeatureSpec("http_exposed_no_redirect", "Plaintext HTTP exposed without HTTPS redirect"),
    FeatureSpec("weak_tls_or_legacy_version", "Deprecated TLS version or weak cipher enabled"),
    FeatureSpec("ssh_enabled", "SSH service enabled on BMC"),
    FeatureSpec("ipmi_over_lan_enabled", "IPMI-over-LAN enabled"),
    FeatureSpec("ipmi_cipher_suite_zero", "IPMI Cipher Suite 0 enabled"),
    FeatureSpec("ipmi_anonymous_login", "IPMI anonymous/null login enabled"),
    FeatureSpec("telnet_enabled", "Cleartext Telnet service enabled"),
    FeatureSpec("snmp_v1_v2c_enabled", "Insecure SNMP v1/v2c enabled"),
    FeatureSpec(
        "discovery_protocols_count",
        "Count of enabled discovery protocols (SSDP/mDNS/SLP)",
        is_binary=False,
    ),
    FeatureSpec(
        "host_interface_unrestricted",
        "Any host-to-BMC pivot interface unrestricted (KCS/USB/Redfish HI)",
    ),
    FeatureSpec(
        "hardware_rot_or_lockdown_off", "Hardware Root of Trust / Signed FW / Lockdown disabled"
    ),
    FeatureSpec("virtual_media_attached", "Virtual media ISO actively attached"),
    FeatureSpec("remote_syslog_disabled", "Remote syslog audit forwarding disabled"),
    FeatureSpec("ntp_disabled", "NTP time synchronization disabled"),
)

FEATURE_NAMES: tuple[str, ...] = tuple(spec.name for spec in POSTURE_FEATURE_SPECS)


def extract_posture_features(posture: CanonicalBmcPosture) -> np.ndarray:
    """Convert a single `CanonicalBmcPosture` into a fixed-length float64 vector."""
    enabled_accts = [a for a in posture.authentication.accounts if a.enabled]
    admin_accts = [a for a in enabled_accts if a.has_admin_privileges]
    default_enabled = any(a.is_default_account for a in enabled_accts) or (
        posture.authentication.default_credentials_suspected
    )
    lockout = posture.authentication.account_lockout_threshold
    lockout_disabled = 1.0 if (lockout is not None and lockout == 0) else 0.0
    timeout_min = (
        float(posture.authentication.session_timeout_seconds) / 60.0
        if posture.authentication.session_timeout_seconds is not None
        else 15.0
    )
    dir_bind = posture.authentication.directory_binding
    plaintext_ldap = 1.0 if (dir_bind.enabled and dir_bind.uses_ldaps_or_starttls is False) else 0.0

    legacy_tls = any(
        v.upper() in ("SSLV3", "TLSV1", "TLSV1.0", "TLSV1.1")
        for v in posture.tls.supported_tls_versions
    )
    weak_tls = 1.0 if (legacy_tls or bool(posture.tls.weak_ciphers_enabled)) else 0.0
    http_no_redir = (
        1.0
        if (posture.tls.http_enabled is True and posture.tls.http_redirects_to_https is not True)
        else 0.0
    )

    discovery_cnt = float(
        int(posture.network_services.ssdp_upnp_enabled)
        + int(posture.network_services.mdns_enabled)
        + int(posture.network_services.slp_enabled)
    )
    hw = posture.hardware_security
    hi_open = (
        1.0
        if HostInterfacePolicy.UNRESTRICTED_OPEN
        in (
            hw.kcs_interface_policy,
            hw.usb_virtual_nic_policy,
            hw.redfish_host_interface_policy,
        )
        else 0.0
    )
    rot_off = (
        1.0
        if False
        in (
            hw.silicon_root_of_trust_enabled,
            hw.signed_firmware_enforcement,
            hw.system_lockdown_mode_enabled,
        )
        else 0.0
    )

    values = [
        float(len(enabled_accts)),
        float(len(admin_accts)),
        1.0 if default_enabled else 0.0,
        1.0 if posture.authentication.mfa_enforced else 0.0,
        lockout_disabled,
        timeout_min,
        plaintext_ldap,
        1.0 if posture.tls.is_self_signed is True else 0.0,
        http_no_redir,
        weak_tls,
        1.0 if posture.ssh.enabled else 0.0,
        1.0 if posture.ipmi.ipmi_over_lan_enabled else 0.0,
        1.0 if posture.ipmi.cipher_suite_zero_enabled is True else 0.0,
        1.0 if posture.ipmi.anonymous_login_enabled is True else 0.0,
        1.0 if posture.network_services.telnet_enabled else 0.0,
        1.0 if posture.network_services.snmp_v1_or_v2c_enabled else 0.0,
        discovery_cnt,
        hi_open,
        rot_off,
        1.0 if posture.remote_access.virtual_media_attached else 0.0,
        0.0 if posture.operational_hygiene.remote_syslog_enabled else 1.0,
        0.0 if posture.operational_hygiene.ntp_enabled else 1.0,
    ]
    return np.asarray(values, dtype=np.float64)
