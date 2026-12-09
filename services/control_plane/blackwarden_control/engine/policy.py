"""Policy-as-Code Security Assessment Engine (32 modular deterministic rules).

Every rule operates exclusively on the normalized `CanonicalBmcPosture` schema,
eliminating per-vendor rule duplication while producing evidence-backed, compliance-
mapped `SecurityFindingContract` records.
"""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass
from typing import Any
from uuid import UUID

from blackwarden_core.enums import DetectionMethod, HostInterfacePolicy, Severity
from blackwarden_core.findings import SecurityFindingContract
from blackwarden_core.posture import CanonicalBmcPosture

ENGINE_VERSION = "0.3.0"

RuleEvaluator = Callable[[CanonicalBmcPosture, UUID], SecurityFindingContract | None]


@dataclass(frozen=True, slots=True)
class PolicyRule:
    """Metadata + evaluator function for one deterministic BMC security check."""

    rule_id: str
    category: str
    title: str
    evaluate: RuleEvaluator


def _finding(
    *,
    posture: CanonicalBmcPosture,
    device_id: UUID,
    rule_id: str,
    title: str,
    severity: Severity,
    detection_method: DetectionMethod,
    evidence: dict[str, Any],
    impact: str,
    remediation: str,
    compliance: list[str],
    references: list[str] | None = None,
    confidence: float = 0.95,
) -> SecurityFindingContract:
    return SecurityFindingContract(
        rule_id=rule_id,
        title=title,
        severity=severity,
        affected_device_id=device_id,
        affected_address=posture.identity.management_address,
        detection_method=detection_method,
        evidence=evidence,
        security_impact=impact,
        remediation_recommendation=remediation,
        compliance_mappings=compliance,
        references=references or [],
        confidence_score=confidence,
    )


# ---------------------------------------------------------------------------
# Authentication, Identity & Directory Binding Rules
# ---------------------------------------------------------------------------


def _check_default_admin_accounts(
    p: CanonicalBmcPosture, device_id: UUID
) -> SecurityFindingContract | None:
    defaults = [a.username for a in p.authentication.accounts if a.is_default_account and a.enabled]
    if not defaults and not p.authentication.default_credentials_suspected:
        return None
    return _finding(
        posture=p,
        device_id=device_id,
        rule_id="BMC-AUTH-001",
        title="Default Administrative Account Enabled",
        severity=Severity.HIGH,
        detection_method=DetectionMethod.DETERMINISTIC_RULE,
        evidence={
            "enabled_default_accounts": defaults,
            "check_method": p.authentication.default_credentials_check_method,
        },
        impact=(
            "Enabled factory default accounts (root, ADMIN, Administrator) are primary targets "
            "for credential stuffing and ransomware OOB lateral movement."
        ),
        remediation=(
            "Create named break-glass administrative accounts with unique vaulted credentials "
            "and disable or rename default vendor accounts."
        ),
        compliance=["NIST-800-53:IA-5", "CIS-Controls:5.2", "DISA-STIG:BMC-AUTH-001"],
    )


def _check_mfa_enforcement(
    p: CanonicalBmcPosture, device_id: UUID
) -> SecurityFindingContract | None:
    if p.authentication.mfa_supported and not p.authentication.mfa_enforced:
        return _finding(
            posture=p,
            device_id=device_id,
            rule_id="BMC-AUTH-002",
            title="Multi-Factor Authentication Supported But Not Enforced",
            severity=Severity.HIGH,
            detection_method=DetectionMethod.DETERMINISTIC_RULE,
            evidence={"mfa_supported": True, "mfa_enforced": False},
            impact="Single-factor OOB logins allow compromised credentials to take full hardware control.",
            remediation="Enforce smart-card/PIV, client-certificate mTLS, or FIDO/TOTP MFA for BMC logins.",
            compliance=["NIST-800-53:IA-2(1)", "CIS-Controls:6.5"],
        )
    return None


def _check_min_password_length(
    p: CanonicalBmcPosture, device_id: UUID
) -> SecurityFindingContract | None:
    min_len = p.authentication.min_password_length
    if min_len is not None and min_len < 12:
        return _finding(
            posture=p,
            device_id=device_id,
            rule_id="BMC-AUTH-003",
            title="Weak Minimum Password Length Policy",
            severity=Severity.MEDIUM,
            detection_method=DetectionMethod.DETERMINISTIC_RULE,
            evidence={"min_password_length": min_len, "recommended_minimum": 12},
            impact="Short local BMC passwords weaken resistance against offline and online guessing.",
            remediation="Configure MinPasswordLength to at least 12-16 characters across all BMCs.",
            compliance=["NIST-800-53:IA-5(1)", "CIS-Controls:5.2"],
        )
    return None


def _check_account_lockout(
    p: CanonicalBmcPosture, device_id: UUID
) -> SecurityFindingContract | None:
    threshold = p.authentication.account_lockout_threshold
    if threshold is not None and (threshold == 0 or threshold > 10):
        return _finding(
            posture=p,
            device_id=device_id,
            rule_id="BMC-AUTH-004",
            title="Account Lockout Disabled or Threshold Excessive",
            severity=Severity.MEDIUM,
            detection_method=DetectionMethod.DETERMINISTIC_RULE,
            evidence={"account_lockout_threshold": threshold},
            impact="Absent or overly permissive lockout allows unlimited password guessing on the OOB plane.",
            remediation="Set AccountLockoutThreshold to 3-5 failed attempts with at least a 300s lockout window.",
            compliance=["NIST-800-53:AC-7", "DISA-STIG:BMC-AUTH-004"],
        )
    return None


def _check_session_timeout(
    p: CanonicalBmcPosture, device_id: UUID
) -> SecurityFindingContract | None:
    timeout = p.authentication.session_timeout_seconds
    if timeout is not None and (timeout == 0 or timeout > 1800):
        return _finding(
            posture=p,
            device_id=device_id,
            rule_id="BMC-AUTH-005",
            title="Idle Session Timeout Excessive or Disabled",
            severity=Severity.LOW,
            detection_method=DetectionMethod.DETERMINISTIC_RULE,
            evidence={"session_timeout_seconds": timeout, "recommended_max_seconds": 1800},
            impact="Long-lived idle BMC sessions increase exposure to session hijacking and session exhaustion.",
            remediation="Configure Redfish/Web SessionTimeout to 900-1800 seconds (15-30 minutes).",
            compliance=["NIST-800-53:AC-12"],
        )
    return None


def _check_collector_least_privilege(
    p: CanonicalBmcPosture, device_id: UUID
) -> SecurityFindingContract | None:
    if p.authentication.collector_account_has_admin_privilege:
        return _finding(
            posture=p,
            device_id=device_id,
            rule_id="BMC-AUTH-006",
            title="Assessment Service Account Holds Administrative Privileges",
            severity=Severity.HIGH,
            detection_method=DetectionMethod.DETERMINISTIC_RULE,
            evidence={"collector_account_has_admin_privilege": True},
            impact=(
                "Running read-only security assessments with an Administrator BMC credential "
                "unnecessarily expands the blast radius if an Edge Collector is compromised."
            ),
            remediation=(
                "Provision a dedicated least-privilege ReadOnly Redfish / USER IPMI service "
                "account for Blackwarden Edge Collectors."
            ),
            compliance=["NIST-800-53:AC-6", "CIS-Controls:5.4"],
            confidence=1.0,
        )
    return None


def _check_plaintext_directory_binding(
    p: CanonicalBmcPosture, device_id: UUID
) -> SecurityFindingContract | None:
    db = p.authentication.directory_binding
    if db.enabled and db.uses_ldaps_or_starttls is False:
        return _finding(
            posture=p,
            device_id=device_id,
            rule_id="BMC-DIR-001",
            title="Plaintext LDAP Directory Binding Configured",
            severity=Severity.CRITICAL,
            detection_method=DetectionMethod.DETERMINISTIC_RULE,
            evidence={"directory_type": db.directory_type, "uses_ldaps_or_starttls": False},
            impact="Directory bind passwords and administrator credentials traverse the OOB network in cleartext.",
            remediation="Switch directory addresses to LDAPS (port 636) or StartTLS with CA verification.",
            compliance=["NIST-800-53:SC-8", "CIS-Controls:3.10"],
        )
    return None


def _check_directory_cert_verification(
    p: CanonicalBmcPosture, device_id: UUID
) -> SecurityFindingContract | None:
    db = p.authentication.directory_binding
    if db.enabled and db.verifies_directory_cert is False:
        return _finding(
            posture=p,
            device_id=device_id,
            rule_id="BMC-DIR-002",
            title="Directory TLS Certificate Verification Disabled",
            severity=Severity.HIGH,
            detection_method=DetectionMethod.DETERMINISTIC_RULE,
            evidence={"directory_type": db.directory_type, "verifies_directory_cert": False},
            impact="Enables on-path MitM interception of LDAPS authentication traffic.",
            remediation="Upload corporate AD/LDAP CA root to the BMC and enable strict certificate validation.",
            compliance=["NIST-800-53:SC-8(1)"],
        )
    return None


# ---------------------------------------------------------------------------
# Cryptography, TLS & HTTP Rules
# ---------------------------------------------------------------------------


def _check_deprecated_tls(
    p: CanonicalBmcPosture, device_id: UUID
) -> SecurityFindingContract | None:
    legacy = [
        v
        for v in p.tls.supported_tls_versions
        if v.upper() in ("SSLV3", "TLSV1", "TLSV1.0", "TLSV1.1")
    ]
    if not legacy:
        return None
    return _finding(
        posture=p,
        device_id=device_id,
        rule_id="BMC-TLS-001",
        title="Deprecated TLS/SSL Protocol Versions Enabled",
        severity=Severity.HIGH,
        detection_method=DetectionMethod.PASSIVE_PROBE,
        evidence={"deprecated_versions": legacy, "supported": p.tls.supported_tls_versions},
        impact="Legacy TLS 1.0/1.1 protocols expose management sessions to protocol downgrade attacks.",
        remediation="Disable SSLv3, TLS 1.0, and TLS 1.1; enforce TLS 1.2+ (prefer TLS 1.3).",
        compliance=["NIST-800-53:SC-8(1)", "PCI-DSS:4.2.1"],
    )


def _check_weak_tls_ciphers(
    p: CanonicalBmcPosture, device_id: UUID
) -> SecurityFindingContract | None:
    if not p.tls.weak_ciphers_enabled:
        return None
    return _finding(
        posture=p,
        device_id=device_id,
        rule_id="BMC-TLS-002",
        title="Weak TLS Cipher Suites Enabled",
        severity=Severity.HIGH,
        detection_method=DetectionMethod.PASSIVE_PROBE,
        evidence={"weak_ciphers_enabled": p.tls.weak_ciphers_enabled},
        impact="Weak ciphers (RC4, 3DES, NULL, CBC-SHA) undermine confidentiality of OOB traffic.",
        remediation="Restrict BMC TLS cipher suites to AEAD suites (AES-GCM, ChaCha20-Poly1305) with PFS.",
        compliance=["NIST-800-53:SC-13"],
    )


def _check_self_signed_cert(
    p: CanonicalBmcPosture, device_id: UUID
) -> SecurityFindingContract | None:
    if p.tls.is_self_signed is True:
        return _finding(
            posture=p,
            device_id=device_id,
            rule_id="BMC-TLS-003",
            title="Self-Signed BMC X.509 Certificate In Use",
            severity=Severity.MEDIUM,
            detection_method=DetectionMethod.PASSIVE_PROBE,
            evidence={
                "is_self_signed": True,
                "issuer_cn": p.tls.issuer_cn,
                "leaf_fingerprint_sha256": p.tls.leaf_fingerprint_sha256,
            },
            impact="Factory self-signed certificates invite click-through habits and MitM spoofing on OOB networks.",
            remediation="Issue certificates from internal corporate PKI (or pin verified leaf fingerprints via TOFU).",
            compliance=["NIST-800-53:SC-17"],
        )
    return None


def _check_cert_expiry(p: CanonicalBmcPosture, device_id: UUID) -> SecurityFindingContract | None:
    days = p.tls.days_until_expiry
    if days is None or days > 30:
        return None
    expired = days < 0
    return _finding(
        posture=p,
        device_id=device_id,
        rule_id="BMC-TLS-004",
        title="BMC TLS Certificate Expired" if expired else "BMC TLS Certificate Expiring Soon",
        severity=Severity.CRITICAL if expired else Severity.HIGH,
        detection_method=DetectionMethod.PASSIVE_PROBE,
        evidence={"days_until_expiry": days, "not_after": str(p.tls.not_after)},
        impact="Expired certificates break strict TLS verification and automation workflows.",
        remediation="Renew and install a valid corporate PKI certificate before expiration.",
        compliance=["NIST-800-53:SC-17"],
    )


def _check_cert_key_size(p: CanonicalBmcPosture, device_id: UUID) -> SecurityFindingContract | None:
    algo = (p.tls.key_algorithm or "").upper()
    bits = p.tls.key_size_bits
    if algo == "RSA" and bits is not None and bits < 2048:
        return _finding(
            posture=p,
            device_id=device_id,
            rule_id="BMC-TLS-005",
            title="Weak RSA Certificate Key Size (< 2048 Bits)",
            severity=Severity.HIGH,
            detection_method=DetectionMethod.PASSIVE_PROBE,
            evidence={"key_algorithm": p.tls.key_algorithm, "key_size_bits": bits},
            impact="RSA keys shorter than 2048 bits are cryptographically weak.",
            remediation="Re-key the BMC with RSA >= 2048-bit (or ECDSA P-256/P-384).",
            compliance=["NIST-800-53:SC-12"],
        )
    return None


def _check_http_exposure(p: CanonicalBmcPosture, device_id: UUID) -> SecurityFindingContract | None:
    if p.tls.http_enabled is True and p.tls.http_redirects_to_https is not True:
        return _finding(
            posture=p,
            device_id=device_id,
            rule_id="BMC-TLS-006",
            title="Plaintext HTTP Management Interface Exposed Without HTTPS Redirect",
            severity=Severity.HIGH,
            detection_method=DetectionMethod.PASSIVE_PROBE,
            evidence={
                "http_enabled": True,
                "http_redirects_to_https": p.tls.http_redirects_to_https,
            },
            impact="Unencrypted HTTP permits credential theft and session hijacking on the management subnet.",
            remediation="Disable plaintext HTTP (port 80) or enforce unconditional 301 redirect to HTTPS.",
            compliance=["NIST-800-53:SC-8", "CIS-Controls:3.10"],
        )
    return None


def _check_hsts(p: CanonicalBmcPosture, device_id: UUID) -> SecurityFindingContract | None:
    if p.tls.hsts_enabled is False:
        return _finding(
            posture=p,
            device_id=device_id,
            rule_id="BMC-TLS-007",
            title="HTTP Strict Transport Security (HSTS) Header Missing",
            severity=Severity.LOW,
            detection_method=DetectionMethod.PASSIVE_PROBE,
            evidence={"hsts_enabled": False},
            impact="Browsers are not instructed to refuse HTTP downgrade attempts to the BMC web UI.",
            remediation="Enable Strict-Transport-Security headers where supported by BMC firmware.",
            compliance=["OWASP-ASVS:9.2.1"],
        )
    return None


# ---------------------------------------------------------------------------
# SSH, IPMI & Legacy Network Protocol Rules
# ---------------------------------------------------------------------------


def _check_ssh_weak_crypto(
    p: CanonicalBmcPosture, device_id: UUID
) -> SecurityFindingContract | None:
    if not p.ssh.enabled:
        return None
    has_weak = bool(p.ssh.weak_kex_algorithms or p.ssh.weak_ciphers or p.ssh.weak_macs)
    legacy_banner = bool(p.ssh.server_banner and p.ssh.server_banner.startswith("SSH-1."))
    if not has_weak and not legacy_banner:
        return None
    return _finding(
        posture=p,
        device_id=device_id,
        rule_id="BMC-SSH-001",
        title="Weak SSH Protocol or Cryptographic Algorithms Exposed",
        severity=Severity.HIGH if legacy_banner else Severity.MEDIUM,
        detection_method=DetectionMethod.PASSIVE_PROBE,
        evidence={
            "server_banner": p.ssh.server_banner,
            "weak_kex": p.ssh.weak_kex_algorithms,
            "weak_ciphers": p.ssh.weak_ciphers,
            "weak_macs": p.ssh.weak_macs,
        },
        impact="Legacy SSH algorithms or SSHv1 weaken confidentiality of CLI management sessions.",
        remediation="Disable SSH if unused, or restrict to SSHv2 with modern KEX/AEAD ciphers.",
        compliance=["NIST-800-53:SC-13"],
    )


def _check_ipmi_cipher_zero(
    p: CanonicalBmcPosture, device_id: UUID
) -> SecurityFindingContract | None:
    if p.ipmi.cipher_suite_zero_enabled is True:
        return _finding(
            posture=p,
            device_id=device_id,
            rule_id="BMC-IPMI-001",
            title="IPMI Cipher Suite 0 Enabled (Authentication Bypass)",
            severity=Severity.CRITICAL,
            detection_method=DetectionMethod.PASSIVE_PROBE,
            evidence={
                "ipmi_over_lan_enabled": p.ipmi.ipmi_over_lan_enabled,
                "cipher_suite_zero_enabled": True,
            },
            impact=(
                "IPMI Cipher Suite 0 permits unauthenticated administrative access over RMCP+ "
                "(UDP 623) using any valid username without a password."
            ),
            remediation=(
                "Immediately disable IPMI Cipher Suite 0 (restrict to Cipher Suite 17 / HMAC-SHA256) "
                "and disable IPMI-over-LAN wherever Redfish can be used instead."
            ),
            compliance=["NIST-800-53:IA-2", "DISA-STIG:BMC-IPMI-001"],
            references=["https://nvd.nist.gov/vuln/detail/CVE-2013-4786"],
            confidence=0.99,
        )
    return None


def _check_ipmi_anonymous_login(
    p: CanonicalBmcPosture, device_id: UUID
) -> SecurityFindingContract | None:
    if p.ipmi.anonymous_login_enabled is True:
        return _finding(
            posture=p,
            device_id=device_id,
            rule_id="BMC-IPMI-002",
            title="IPMI Anonymous / Null-User Authentication Enabled",
            severity=Severity.CRITICAL,
            detection_method=DetectionMethod.PASSIVE_PROBE,
            evidence={"anonymous_login_enabled": True},
            impact="Allows unauthenticated interaction with IPMI over LAN.",
            remediation="Disable anonymous and null-user IPMI accounts on all LAN channels.",
            compliance=["NIST-800-53:IA-2"],
        )
    return None


def _check_ipmi_v15(p: CanonicalBmcPosture, device_id: UUID) -> SecurityFindingContract | None:
    if p.ipmi.ipmi_over_lan_enabled and p.ipmi.ipmi_v15_enabled is True:
        return _finding(
            posture=p,
            device_id=device_id,
            rule_id="BMC-IPMI-003",
            title="Legacy IPMI v1.5 Protocol Enabled Over LAN",
            severity=Severity.HIGH,
            detection_method=DetectionMethod.PASSIVE_PROBE,
            evidence={"ipmi_v15_enabled": True},
            impact="IPMI v1.5 lacks encryption and relies on weak authentication schemes (MD2/MD5/plaintext).",
            remediation="Disable IPMI v1.5; enforce IPMI v2.0 RMCP+ with Cipher Suite 17 or disable IPMI-over-LAN.",
            compliance=["NIST-800-53:SC-8"],
        )
    return None


def _check_ipmi_over_lan_exposure(
    p: CanonicalBmcPosture, device_id: UUID
) -> SecurityFindingContract | None:
    if p.ipmi.ipmi_over_lan_enabled:
        return _finding(
            posture=p,
            device_id=device_id,
            rule_id="BMC-IPMI-004",
            title="IPMI-over-LAN Management Interface Enabled",
            severity=Severity.MEDIUM,
            detection_method=DetectionMethod.DETERMINISTIC_RULE,
            evidence={
                "ipmi_over_lan_enabled": True,
                "rakp_hash_disclosure_vulnerable": p.ipmi.rakp_hash_disclosure_vulnerable,
            },
            impact="IPMI-over-LAN (UDP 623) exposes legacy RMCP+ RAKP design weaknesses (CVE-2013-4786).",
            remediation="Disable IPMI-over-LAN and standardize OOB management on authenticated Redfish over TLS.",
            compliance=["CIS-Controls:4.8", "NIST-800-53:CM-7"],
        )
    return None


def _check_telnet_enabled(
    p: CanonicalBmcPosture, device_id: UUID
) -> SecurityFindingContract | None:
    if p.network_services.telnet_enabled:
        return _finding(
            posture=p,
            device_id=device_id,
            rule_id="BMC-NET-001",
            title="Cleartext Telnet Management Service Enabled",
            severity=Severity.CRITICAL,
            detection_method=DetectionMethod.DETERMINISTIC_RULE,
            evidence={"telnet_enabled": True},
            impact="Transmits BMC credentials and console sessions in cleartext.",
            remediation="Disable Telnet immediately and use HTTPS/Redfish or hardened SSHv2.",
            compliance=["NIST-800-53:CM-7", "PCI-DSS:2.2.7"],
        )
    return None


def _check_snmp_v1_v2c(p: CanonicalBmcPosture, device_id: UUID) -> SecurityFindingContract | None:
    if p.network_services.snmp_enabled and p.network_services.snmp_v1_or_v2c_enabled:
        return _finding(
            posture=p,
            device_id=device_id,
            rule_id="BMC-NET-002",
            title="Insecure SNMP v1/v2c Protocol Enabled",
            severity=Severity.HIGH,
            detection_method=DetectionMethod.DETERMINISTIC_RULE,
            evidence={"snmp_enabled": True, "snmp_v1_or_v2c_enabled": True},
            impact="SNMP v1/v2c uses unencrypted community strings susceptible to sniffing and spoofing.",
            remediation="Disable SNMP v1/v2c; use SNMPv3 AuthPriv (SHA-256 + AES) or Redfish EventService.",
            compliance=["NIST-800-53:SC-8", "CIS-Controls:4.8"],
        )
    return None


def _check_discovery_protocols(
    p: CanonicalBmcPosture, device_id: UUID
) -> SecurityFindingContract | None:
    exposed = [
        name
        for name, enabled in (
            ("SSDP/UPnP", p.network_services.ssdp_upnp_enabled),
            ("mDNS", p.network_services.mdns_enabled),
            ("SLP", p.network_services.slp_enabled),
        )
        if enabled
    ]
    if not exposed:
        return None
    return _finding(
        posture=p,
        device_id=device_id,
        rule_id="BMC-NET-003",
        title="Unnecessary Network Discovery Protocols Enabled",
        severity=Severity.MEDIUM,
        detection_method=DetectionMethod.DETERMINISTIC_RULE,
        evidence={"exposed_discovery_protocols": exposed},
        impact="Broadcast discovery services leak BMC inventory and have a history of parser RCE CVEs (e.g., OpenSLP).",
        remediation="Disable SSDP/UPnP, mDNS, and SLP on all BMC interfaces.",
        compliance=["NIST-800-53:CM-7", "CIS-Controls:4.8"],
    )


def _check_network_segmentation(
    p: CanonicalBmcPosture, device_id: UUID
) -> SecurityFindingContract | None:
    if (
        p.network_services.ip_firewall_acl_enabled is False
        or p.network_services.vlan_tagging_enabled is False
    ):
        return _finding(
            posture=p,
            device_id=device_id,
            rule_id="BMC-NET-004",
            title="BMC Network Segmentation / IP ACL Controls Not Enabled",
            severity=Severity.LOW,
            detection_method=DetectionMethod.DETERMINISTIC_RULE,
            evidence={
                "vlan_tagging_enabled": p.network_services.vlan_tagging_enabled,
                "ip_firewall_acl_enabled": p.network_services.ip_firewall_acl_enabled,
            },
            impact="Missing host-level IP ACLs or OOB VLAN segmentation broadens lateral movement reach.",
            remediation="Isolate BMCs on a dedicated OOB VLAN and enable BMC IP allowlist firewalling.",
            compliance=["NIST-800-53:SC-7"],
        )
    return None


# ---------------------------------------------------------------------------
# Ring -3 Host-to-BMC Pivot & Hardware Root of Trust Rules
# ---------------------------------------------------------------------------


def _check_host_to_bmc_pivot(
    p: CanonicalBmcPosture, device_id: UUID
) -> SecurityFindingContract | None:
    hw = p.hardware_security
    open_paths = [
        name
        for name, policy in (
            ("KCS", hw.kcs_interface_policy),
            ("USB_Virtual_NIC", hw.usb_virtual_nic_policy),
            ("Redfish_Host_Interface", hw.redfish_host_interface_policy),
        )
        if policy == HostInterfacePolicy.UNRESTRICTED_OPEN
    ]
    if not open_paths:
        return None
    return _finding(
        posture=p,
        device_id=device_id,
        rule_id="BMC-HW-001",
        title="Unrestricted Host-to-BMC Pivot Interface Enabled",
        severity=Severity.CRITICAL,
        detection_method=DetectionMethod.DETERMINISTIC_RULE,
        evidence={"unrestricted_host_interfaces": open_paths},
        impact=(
            "An attacker with root access on the host OS can pivot into Ring -3 via unauthenticated "
            "KCS, OS-to-BMC USB pass-through, or Redfish Host Interface to create backdoor BMC "
            "accounts or flash persistent malicious firmware."
        ),
        remediation=(
            "Disable OS-to-BMC USB pass-through and restrict KCS/Redfish Host Interface to "
            "authenticated or DenyAll mode after provisioning."
        ),
        compliance=["NIST-800-53:AC-3", "NIST-800-193:Resiliency"],
        confidence=0.98,
    )


def _check_security_override_switch(
    p: CanonicalBmcPosture, device_id: UUID
) -> SecurityFindingContract | None:
    if p.hardware_security.security_override_switch_active is True:
        return _finding(
            posture=p,
            device_id=device_id,
            rule_id="BMC-HW-002",
            title="Hardware Security Override Switch Engaged",
            severity=Severity.CRITICAL,
            detection_method=DetectionMethod.DETERMINISTIC_RULE,
            evidence={"security_override_switch_active": True},
            impact="Physical maintenance override disables BMC login/security protections.",
            remediation="Verify physical chassis security and disengage the system maintenance switch.",
            compliance=["NIST-800-53:PE-3"],
        )
    return None


def _check_hardware_root_of_trust(
    p: CanonicalBmcPosture, device_id: UUID
) -> SecurityFindingContract | None:
    hw = p.hardware_security
    disabled_controls = [
        name
        for name, val in (
            ("silicon_root_of_trust", hw.silicon_root_of_trust_enabled),
            ("signed_firmware_enforcement", hw.signed_firmware_enforcement),
            ("system_lockdown_mode", hw.system_lockdown_mode_enabled),
            ("secure_boot", hw.secure_boot_enabled),
        )
        if val is False
    ]
    if not disabled_controls:
        return None
    return _finding(
        posture=p,
        device_id=device_id,
        rule_id="BMC-HW-003",
        title="Hardware Firmware Integrity / Lockdown Controls Disabled",
        severity=Severity.HIGH,
        detection_method=DetectionMethod.DETERMINISTIC_RULE,
        evidence={"disabled_integrity_controls": disabled_controls},
        impact="Disabled firmware signing, Root of Trust, Secure Boot, or Lockdown Mode weakens Ring -3 tamper resistance.",
        remediation="Enable Silicon Root of Trust, Signed Firmware Enforcement, Secure Boot, and System Lockdown Mode.",
        compliance=["NIST-800-193", "NIST-800-53:SI-7"],
    )


# ---------------------------------------------------------------------------
# Remote Console, Virtual Media, Operational Hygiene & Firmware EOL Rules
# ---------------------------------------------------------------------------


def _check_kvm_encryption(
    p: CanonicalBmcPosture, device_id: UUID
) -> SecurityFindingContract | None:
    if p.remote_access.kvm_console_enabled and p.remote_access.kvm_encryption_enforced is False:
        return _finding(
            posture=p,
            device_id=device_id,
            rule_id="BMC-REM-001",
            title="Remote KVM Console Encryption Disabled",
            severity=Severity.HIGH,
            detection_method=DetectionMethod.DETERMINISTIC_RULE,
            evidence={"kvm_console_enabled": True, "kvm_encryption_enforced": False},
            impact="Unencrypted KVM video/keyboard streams leak host OS credentials during console use.",
            remediation="Enforce TLS encryption for all remote KVM/HTML5 console sessions.",
            compliance=["NIST-800-53:SC-8"],
        )
    return None


def _check_virtual_media_attached(
    p: CanonicalBmcPosture, device_id: UUID
) -> SecurityFindingContract | None:
    if p.remote_access.virtual_media_attached:
        return _finding(
            posture=p,
            device_id=device_id,
            rule_id="BMC-REM-002",
            title="Virtual Media ISO/Image Actively Attached to Server",
            severity=Severity.MEDIUM,
            detection_method=DetectionMethod.DETERMINISTIC_RULE,
            evidence={
                "virtual_media_enabled": p.remote_access.virtual_media_enabled,
                "virtual_media_attached": True,
            },
            impact="Leftover mounted ISO images can cause unauthorized OS boot or expose installation secrets.",
            remediation="Eject virtual media immediately after maintenance and disable VirtualMedia when unused.",
            compliance=["NIST-800-53:CM-7"],
        )
    return None


def _check_remote_syslog(p: CanonicalBmcPosture, device_id: UUID) -> SecurityFindingContract | None:
    ops = p.operational_hygiene
    if not ops.remote_syslog_enabled:
        return _finding(
            posture=p,
            device_id=device_id,
            rule_id="BMC-OPS-001",
            title="Remote Syslog Audit Forwarding Disabled",
            severity=Severity.MEDIUM,
            detection_method=DetectionMethod.DETERMINISTIC_RULE,
            evidence={"remote_syslog_enabled": False},
            impact="Local-only BMC logs can be wiped by an attacker and hinder behavioral auth detection.",
            remediation="Configure authenticated TLS remote syslog forwarding to your SIEM or Edge Collector.",
            compliance=["NIST-800-53:AU-4", "CIS-Controls:8.9"],
        )
    if ops.remote_syslog_uses_tls is False:
        return _finding(
            posture=p,
            device_id=device_id,
            rule_id="BMC-OPS-001",
            title="Remote Syslog Forwarding Uses Unencrypted Transport",
            severity=Severity.LOW,
            detection_method=DetectionMethod.DETERMINISTIC_RULE,
            evidence={"remote_syslog_enabled": True, "remote_syslog_uses_tls": False},
            impact="Plaintext syslog exposes audit logs to eavesdropping or spoofing on the OOB network.",
            remediation="Enable RFC 5425 TLS syslog transport where supported by BMC firmware.",
            compliance=["NIST-800-53:AU-9"],
        )
    return None


def _check_ntp_sync(p: CanonicalBmcPosture, device_id: UUID) -> SecurityFindingContract | None:
    if not p.operational_hygiene.ntp_enabled:
        return _finding(
            posture=p,
            device_id=device_id,
            rule_id="BMC-OPS-002",
            title="NTP Time Synchronization Disabled",
            severity=Severity.LOW,
            detection_method=DetectionMethod.DETERMINISTIC_RULE,
            evidence={"ntp_enabled": False, "ntp_servers": p.operational_hygiene.ntp_servers},
            impact="Clock drift breaks X.509 certificate validation, Kerberos/LDAP auth, and forensic correlation.",
            remediation="Configure redundant internal NTP servers on the OOB network.",
            compliance=["NIST-800-53:AU-8", "CIS-Controls:8.4"],
        )
    return None


def _check_firmware_eol(p: CanonicalBmcPosture, device_id: UUID) -> SecurityFindingContract | None:
    if p.operational_hygiene.firmware_lifecycle_eol is True:
        return _finding(
            posture=p,
            device_id=device_id,
            rule_id="BMC-FW-001",
            title="End-of-Life (EOL) BMC Firmware / Hardware Generation",
            severity=Severity.HIGH,
            detection_method=DetectionMethod.DETERMINISTIC_RULE,
            evidence={
                "vendor": p.identity.vendor.value,
                "generation": p.identity.hardware_generation,
                "firmware_version": p.identity.firmware_version,
                "firmware_lifecycle_eol": True,
            },
            impact="EOL management controllers no longer receive security patches for disclosed CVEs.",
            remediation="Plan hardware refresh or enforce strict compensating OOB jump-host/firewall isolation.",
            compliance=["NIST-800-53:SA-22", "CIS-Controls:2.2"],
        )
    return None


# ---------------------------------------------------------------------------
# Storage & SAN Domain Rules (Domain B: NetApp, Pure, Brocade, Seagate, IBM, Dell, HPE, Huawei)
# ---------------------------------------------------------------------------


def _check_storage_immutable_snapshots(
    p: CanonicalBmcPosture, device_id: UUID
) -> SecurityFindingContract | None:
    st = p.storage_security
    if st is not None and st.immutable_snapshots_enabled is False:
        return _finding(
            posture=p,
            device_id=device_id,
            rule_id="STOR-001",
            title="Anti-Ransomware Immutable Snapshots Disabled",
            severity=Severity.CRITICAL,
            detection_method=DetectionMethod.DETERMINISTIC_RULE,
            evidence={"immutable_snapshots_enabled": False},
            impact=(
                "Without WORM/immutable snapshot protection (e.g., Pure SafeMode, NetApp SnapLock, "
                "IBM Safeguarded Copy), compromised storage credentials can permanently eradicate backups."
            ),
            remediation="Enable immutable snapshots with locked retention policies on all critical storage volumes.",
            compliance=["NIST-800-53:CP-9", "NIST-800-53:SI-7", "CIS-Controls:11.4"],
        )
    return None


def _check_storage_multi_admin_verification(
    p: CanonicalBmcPosture, device_id: UUID
) -> SecurityFindingContract | None:
    st = p.storage_security
    if st is not None and st.multi_admin_verification_enabled is False:
        return _finding(
            posture=p,
            device_id=device_id,
            rule_id="STOR-002",
            title="Storage Multi-Admin Verification (Four-Eyes) Disabled",
            severity=Severity.HIGH,
            detection_method=DetectionMethod.DETERMINISTIC_RULE,
            evidence={"multi_admin_verification_enabled": False},
            impact="A single compromised or rogue storage admin can destroy volumes, snapshots, or encryption keys.",
            remediation="Enable Multi-Admin Verification (MAV) / Four-Eyes approval for destructive storage operations.",
            compliance=["NIST-800-53:AC-5", "CIS-Controls:6.8"],
        )
    return None


def _check_storage_encryption_kmip(
    p: CanonicalBmcPosture, device_id: UUID
) -> SecurityFindingContract | None:
    st = p.storage_security
    if st is None:
        return None
    if st.data_at_rest_encryption_enabled is False or st.external_kmip_enabled is False:
        return _finding(
            posture=p,
            device_id=device_id,
            rule_id="STOR-003",
            title="Storage Data-at-Rest Encryption or External KMIP Not Enforced",
            severity=Severity.HIGH,
            detection_method=DetectionMethod.DETERMINISTIC_RULE,
            evidence={
                "data_at_rest_encryption_enabled": st.data_at_rest_encryption_enabled,
                "external_kmip_enabled": st.external_kmip_enabled,
            },
            impact="Unencrypted drives or onboard-only keys risk data exposure during RMA or physical theft.",
            remediation="Enforce FIPS-validated SED/AES-256 data-at-rest encryption backed by an external KMIP key manager.",
            compliance=["NIST-800-53:SC-28", "PCI-DSS:3.5"],
        )
    return None


def _check_san_zoning_dhchap(
    p: CanonicalBmcPosture, device_id: UUID
) -> SecurityFindingContract | None:
    st = p.storage_security
    if st is None:
        return None
    if st.san_zoning_strict_enforced is False or st.fc_dh_chap_enabled is False:
        return _finding(
            posture=p,
            device_id=device_id,
            rule_id="STOR-004",
            title="Fibre Channel SAN Strict Zoning or DH-CHAP Authentication Disabled",
            severity=Severity.HIGH,
            detection_method=DetectionMethod.DETERMINISTIC_RULE,
            evidence={
                "san_zoning_strict_enforced": st.san_zoning_strict_enforced,
                "fc_dh_chap_enabled": st.fc_dh_chap_enabled,
            },
            impact="Permissive default SAN zoning or unauthenticated FC links allow unauthorized WWN spoofing and LUN access.",
            remediation="Enforce single-initiator strict WWN zoning, default-zone no-access, and FC DH-CHAP authentication.",
            compliance=["NIST-800-53:AC-3", "NIST-800-53:IA-3"],
        )
    return None


def _check_storage_sp_and_physical_ports(
    p: CanonicalBmcPosture, device_id: UUID
) -> SecurityFindingContract | None:
    st = p.storage_security
    if st is None:
        return None
    if st.oob_sp_isolated is False or st.manufacturing_or_usb_port_disabled is False:
        return _finding(
            posture=p,
            device_id=device_id,
            rule_id="STOR-005",
            title="Storage Service Processor Not Isolated or Service USB Port Exposed",
            severity=Severity.HIGH,
            detection_method=DetectionMethod.DETERMINISTIC_RULE,
            evidence={
                "oob_sp_isolated": st.oob_sp_isolated,
                "manufacturing_or_usb_port_disabled": st.manufacturing_or_usb_port_disabled,
            },
            impact="Exposed storage SP/BMC interfaces or manufacturing/USB ports enable out-of-band controller takeover.",
            remediation="Isolate storage SP/BMC ports onto a firewalled OOB VLAN and disable manufacturing/USB service ports.",
            compliance=["NIST-800-53:SC-7", "NIST-800-53:PE-3"],
        )
    return None


# ---------------------------------------------------------------------------
# Core Network Switching & Routing Rules (Domain C: Cisco, Arista, Juniper, Nokia, Huawei, Extreme)
# ---------------------------------------------------------------------------


def _check_network_copp_cpm_filter(
    p: CanonicalBmcPosture, device_id: UUID
) -> SecurityFindingContract | None:
    net = p.network_control_plane
    if net is not None and net.copp_or_cpm_filter_enabled is False:
        return _finding(
            posture=p,
            device_id=device_id,
            rule_id="NET-001",
            title="Control Plane Policing (CoPP / CPM / lo0 Filter) Disabled",
            severity=Severity.CRITICAL,
            detection_method=DetectionMethod.DETERMINISTIC_RULE,
            evidence={"copp_or_cpm_filter_enabled": False},
            impact="Unprotected switch/router CPUs are vulnerable to control-plane DoS and unauthorized management probing.",
            remediation="Apply strict CoPP, CPM filters (Nokia), or loopback lo0 input filters (Juniper) allowing only trusted management subnets.",
            compliance=["NIST-800-53:SC-5", "CIS-Controls:12.2", "DISA-STIG:NET-001"],
        )
    return None


def _check_network_mgmt_vrf(
    p: CanonicalBmcPosture, device_id: UUID
) -> SecurityFindingContract | None:
    net = p.network_control_plane
    if net is not None and net.dedicated_mgmt_vrf_enabled is False:
        return _finding(
            posture=p,
            device_id=device_id,
            rule_id="NET-002",
            title="Network Device Management Plane Not Isolated in Dedicated VRF",
            severity=Severity.HIGH,
            detection_method=DetectionMethod.DETERMINISTIC_RULE,
            evidence={"dedicated_mgmt_vrf_enabled": False},
            impact="Sharing the global/data routing table with SSH/NETCONF/gNMI exposes control plane APIs to tenant traffic.",
            remediation="Bind management interfaces and SSH/NETCONF/gNMI daemons exclusively to a dedicated management VRF.",
            compliance=["NIST-800-53:SC-7", "CIS-Controls:12.2"],
        )
    return None


def _check_network_routing_auth(
    p: CanonicalBmcPosture, device_id: UUID
) -> SecurityFindingContract | None:
    net = p.network_control_plane
    if net is None:
        return None
    if net.routing_auth_bgp_enabled is False or net.routing_auth_igp_enabled is False:
        return _finding(
            posture=p,
            device_id=device_id,
            rule_id="NET-003",
            title="Routing Protocol Cryptographic Authentication Missing (BGP/IGP)",
            severity=Severity.HIGH,
            detection_method=DetectionMethod.DETERMINISTIC_RULE,
            evidence={
                "routing_auth_bgp_enabled": net.routing_auth_bgp_enabled,
                "routing_auth_igp_enabled": net.routing_auth_igp_enabled,
            },
            impact="Unauthenticated BGP/OSPF/IS-IS sessions allow route hijacking and blackholing on the physical fabric.",
            remediation="Enable TCP-AO/keychain authentication on BGP peers (with GTSM) and cryptographic keychains on OSPF/IS-IS.",
            compliance=["NIST-800-53:SC-8", "DISA-STIG:NET-RTR-003"],
        )
    return None


def _check_network_gnmi_netconf_security(
    p: CanonicalBmcPosture, device_id: UUID
) -> SecurityFindingContract | None:
    net = p.network_control_plane
    if net is None:
        return None
    if net.gnmi_mtls_enforced is False or net.netconf_strict_ssh_or_nacm_enabled is False:
        return _finding(
            posture=p,
            device_id=device_id,
            rule_id="NET-004",
            title="Model-Driven Management (gNMI mTLS / NETCONF NACM) Not Hardened",
            severity=Severity.HIGH,
            detection_method=DetectionMethod.DETERMINISTIC_RULE,
            evidence={
                "gnmi_mtls_enforced": net.gnmi_mtls_enforced,
                "netconf_strict_ssh_or_nacm_enabled": net.netconf_strict_ssh_or_nacm_enabled,
            },
            impact="Unencrypted gNMI or unrestricted NETCONF write privileges enable silent configuration tampering.",
            remediation="Enforce mutual TLS (mTLS) profiles on gNMI and least-privilege YANG NACM / SSHv2 strict ciphers on NETCONF.",
            compliance=["NIST-800-53:AC-3", "NIST-800-53:SC-8"],
        )
    return None


def _check_network_ntp_auth_and_discovery(
    p: CanonicalBmcPosture, device_id: UUID
) -> SecurityFindingContract | None:
    net = p.network_control_plane
    if net is None:
        return None
    if net.ntp_symmetric_auth_enabled is False or net.cdp_or_lldp_exposed_on_untrusted is True:
        return _finding(
            posture=p,
            device_id=device_id,
            rule_id="NET-005",
            title="Unauthenticated NTP or Exposed Layer-2 Discovery (CDP/LLDP)",
            severity=Severity.MEDIUM,
            detection_method=DetectionMethod.DETERMINISTIC_RULE,
            evidence={
                "ntp_symmetric_auth_enabled": net.ntp_symmetric_auth_enabled,
                "cdp_or_lldp_exposed_on_untrusted": net.cdp_or_lldp_exposed_on_untrusted,
            },
            impact="Spoofed NTP shifts audit timelines and exposed CDP/LLDP leaks hardware model, OS version, and management IPs.",
            remediation="Enable NTP symmetric cryptographic authentication and disable CDP/LLDP on untrusted edge ports.",
            compliance=["NIST-800-53:AU-8", "CIS-Controls:4.8"],
        )
    return None


# ---------------------------------------------------------------------------
# Security Appliances & Hardware ADC Rules (Domain D: Fortinet, Palo Alto, Check Point, F5)
# ---------------------------------------------------------------------------


def _check_appliance_mgmt_dataplane_isolation(
    p: CanonicalBmcPosture, device_id: UUID
) -> SecurityFindingContract | None:
    app = p.appliance_security
    if app is not None and app.mgmt_isolated_from_dataplane is False:
        return _finding(
            posture=p,
            device_id=device_id,
            rule_id="SEC-001",
            title="Appliance Management Plane Exposed on Data-Plane / External Interface",
            severity=Severity.CRITICAL,
            detection_method=DetectionMethod.DETERMINISTIC_RULE,
            evidence={"mgmt_isolated_from_dataplane": False},
            impact=(
                "Exposing TMUI/iControl REST on Self-IPs, FortiOS allowaccess on WAN, or Gaia Portal on external "
                "interfaces is the #1 root cause of critical NGFW/ADC zero-day compromises."
            ),
            remediation="Enforce Self-IP Port Lockdown (Allow None), disable WAN allowaccess, and bind management strictly to OOB interfaces.",
            compliance=["NIST-800-53:SC-7", "CIS-Controls:12.2", "DISA-STIG:NDM-001"],
        )
    return None


def _check_appliance_trusted_hosts(
    p: CanonicalBmcPosture, device_id: UUID
) -> SecurityFindingContract | None:
    app = p.appliance_security
    if app is not None and app.trusted_host_acls_configured is False:
        return _finding(
            posture=p,
            device_id=device_id,
            rule_id="SEC-002",
            title="Management Trusted Host / Permitted IP Allowlist Not Configured",
            severity=Severity.HIGH,
            detection_method=DetectionMethod.DETERMINISTIC_RULE,
            evidence={"trusted_host_acls_configured": False},
            impact="Any host on adjacent subnets can target admin portals and REST APIs for credential stuffing or exploit delivery.",
            remediation="Configure explicit Trusted Hosts (FortiOS), Permitted IPs (PAN-OS), Trusted Clients (Gaia), or iControl REST ACLs.",
            compliance=["NIST-800-53:AC-17", "CIS-Controls:4.4"],
        )
    return None


def _check_appliance_ha_encryption(
    p: CanonicalBmcPosture, device_id: UUID
) -> SecurityFindingContract | None:
    app = p.appliance_security
    if app is not None and app.ha_sync_encrypted is False:
        return _finding(
            posture=p,
            device_id=device_id,
            rule_id="SEC-003",
            title="High-Availability (HA) Control / Config Sync Link Unencrypted",
            severity=Severity.HIGH,
            detection_method=DetectionMethod.DETERMINISTIC_RULE,
            evidence={"ha_sync_encrypted": False},
            impact="Unencrypted HA heartbeat/sync traffic leaks session tables, VPN keys, and firewall policies.",
            remediation="Enable AES/TLS encryption and authentication on all HA control, config-sync, and state-sync links.",
            compliance=["NIST-800-53:SC-8"],
        )
    return None


def _check_appliance_fips_and_lockdown(
    p: CanonicalBmcPosture, device_id: UUID
) -> SecurityFindingContract | None:
    app = p.appliance_security
    if app is None:
        return None
    if app.fips_or_cc_mode_enabled is False or app.appliance_lockdown_mode_enabled is False:
        return _finding(
            posture=p,
            device_id=device_id,
            rule_id="SEC-004",
            title="Appliance FIPS/CC Crypto Mode or Lockdown Mode Disabled",
            severity=Severity.MEDIUM,
            detection_method=DetectionMethod.DETERMINISTIC_RULE,
            evidence={
                "fips_or_cc_mode_enabled": app.fips_or_cc_mode_enabled,
                "appliance_lockdown_mode_enabled": app.appliance_lockdown_mode_enabled,
            },
            impact="Unrestricted root shell access (non-Appliance Mode) or non-FIPS crypto weakens high-assurance compliance.",
            remediation="Enable FIPS-CC / strong-crypto mode and Appliance Mode (F5) / Zero-Trust Restricted Mode where supported.",
            compliance=["NIST-800-53:SC-13", "DISA-STIG:NDM-004"],
        )
    return None


def _check_appliance_physical_lcd_usb(
    p: CanonicalBmcPosture, device_id: UUID
) -> SecurityFindingContract | None:
    app = p.appliance_security
    if app is not None and app.physical_lcd_or_usb_locked is False:
        return _finding(
            posture=p,
            device_id=device_id,
            rule_id="SEC-005",
            title="Physical Front-Panel LCD or Local USB Service Port Unlocked",
            severity=Severity.MEDIUM,
            detection_method=DetectionMethod.DETERMINISTIC_RULE,
            evidence={"physical_lcd_or_usb_locked": False},
            impact="Unlocked front-panel LCD menus (e.g., F5 rSeries) or USB ports allow physical walk-up tampering in shared colocation racks.",
            remediation="Enable Secure LCD mode via F5OS RESTCONF and lock/disable unused local USB/console interfaces.",
            compliance=["NIST-800-53:PE-3"],
        )
    return None


DEFAULT_POLICY_RULES: tuple[PolicyRule, ...] = (
    PolicyRule(
        "BMC-AUTH-001",
        "authentication",
        "Default Admin Account Enabled",
        _check_default_admin_accounts,
    ),
    PolicyRule("BMC-AUTH-002", "authentication", "MFA Not Enforced", _check_mfa_enforcement),
    PolicyRule(
        "BMC-AUTH-003", "authentication", "Weak Min Password Length", _check_min_password_length
    ),
    PolicyRule(
        "BMC-AUTH-004", "authentication", "Account Lockout Weak/Disabled", _check_account_lockout
    ),
    PolicyRule(
        "BMC-AUTH-005", "authentication", "Excessive Session Timeout", _check_session_timeout
    ),
    PolicyRule(
        "BMC-AUTH-006",
        "authentication",
        "Collector Has Admin Privilege",
        _check_collector_least_privilege,
    ),
    PolicyRule(
        "BMC-DIR-001",
        "authentication",
        "Plaintext LDAP Binding",
        _check_plaintext_directory_binding,
    ),
    PolicyRule(
        "BMC-DIR-002",
        "authentication",
        "Directory Cert Verify Disabled",
        _check_directory_cert_verification,
    ),
    PolicyRule("BMC-TLS-001", "cryptography", "Deprecated TLS Versions", _check_deprecated_tls),
    PolicyRule("BMC-TLS-002", "cryptography", "Weak TLS Ciphers", _check_weak_tls_ciphers),
    PolicyRule("BMC-TLS-003", "cryptography", "Self-Signed Certificate", _check_self_signed_cert),
    PolicyRule("BMC-TLS-004", "cryptography", "Certificate Expired/Expiring", _check_cert_expiry),
    PolicyRule("BMC-TLS-005", "cryptography", "Weak RSA Key Size", _check_cert_key_size),
    PolicyRule("BMC-TLS-006", "cryptography", "Plaintext HTTP Exposed", _check_http_exposure),
    PolicyRule("BMC-TLS-007", "cryptography", "Missing HSTS Header", _check_hsts),
    PolicyRule("BMC-SSH-001", "cryptography", "Weak SSH Crypto/Banner", _check_ssh_weak_crypto),
    PolicyRule(
        "BMC-IPMI-001", "network_exposure", "IPMI Cipher Suite 0 Enabled", _check_ipmi_cipher_zero
    ),
    PolicyRule(
        "BMC-IPMI-002",
        "network_exposure",
        "IPMI Anonymous Login Enabled",
        _check_ipmi_anonymous_login,
    ),
    PolicyRule("BMC-IPMI-003", "network_exposure", "Legacy IPMI v1.5 Enabled", _check_ipmi_v15),
    PolicyRule(
        "BMC-IPMI-004", "network_exposure", "IPMI-over-LAN Exposed", _check_ipmi_over_lan_exposure
    ),
    PolicyRule("BMC-NET-001", "network_exposure", "Telnet Enabled", _check_telnet_enabled),
    PolicyRule("BMC-NET-002", "network_exposure", "SNMP v1/v2c Enabled", _check_snmp_v1_v2c),
    PolicyRule(
        "BMC-NET-003", "network_exposure", "Discovery Protocols Exposed", _check_discovery_protocols
    ),
    PolicyRule(
        "BMC-NET-004",
        "network_exposure",
        "Missing OOB Segmentation/ACL",
        _check_network_segmentation,
    ),
    PolicyRule(
        "BMC-HW-001", "ring_minus_3", "Unrestricted Host-to-BMC Pivot", _check_host_to_bmc_pivot
    ),
    PolicyRule(
        "BMC-HW-002",
        "ring_minus_3",
        "Security Override Switch Active",
        _check_security_override_switch,
    ),
    PolicyRule(
        "BMC-HW-003",
        "ring_minus_3",
        "Hardware Integrity/Lockdown Off",
        _check_hardware_root_of_trust,
    ),
    PolicyRule("BMC-REM-001", "network_exposure", "Unencrypted KVM Console", _check_kvm_encryption),
    PolicyRule(
        "BMC-REM-002", "ring_minus_3", "Virtual Media Attached", _check_virtual_media_attached
    ),
    PolicyRule(
        "BMC-OPS-001", "authentication", "Remote Syslog Missing/Plaintext", _check_remote_syslog
    ),
    PolicyRule("BMC-OPS-002", "firmware", "NTP Sync Disabled", _check_ntp_sync),
    PolicyRule("BMC-FW-001", "firmware", "End-of-Life Firmware/Hardware", _check_firmware_eol),
    # Domain B: Storage & SAN (5 rules)
    PolicyRule(
        "STOR-001",
        "ring_minus_3",
        "Immutable Snapshots Disabled",
        _check_storage_immutable_snapshots,
    ),
    PolicyRule(
        "STOR-002",
        "authentication",
        "Multi-Admin Verification Disabled",
        _check_storage_multi_admin_verification,
    ),
    PolicyRule(
        "STOR-003",
        "cryptography",
        "Storage Encryption/KMIP Missing",
        _check_storage_encryption_kmip,
    ),
    PolicyRule(
        "STOR-004", "network_exposure", "FC SAN Zoning/DH-CHAP Weak", _check_san_zoning_dhchap
    ),
    PolicyRule(
        "STOR-005",
        "ring_minus_3",
        "Storage SP/Physical Port Exposed",
        _check_storage_sp_and_physical_ports,
    ),
    # Domain C: Core Network Switching & Routing (5 rules)
    PolicyRule(
        "NET-001", "network_exposure", "CoPP/CPM Filter Disabled", _check_network_copp_cpm_filter
    ),
    PolicyRule(
        "NET-002", "network_exposure", "Dedicated Mgmt VRF Missing", _check_network_mgmt_vrf
    ),
    PolicyRule("NET-003", "cryptography", "Routing Auth Missing", _check_network_routing_auth),
    PolicyRule(
        "NET-004",
        "cryptography",
        "gNMI mTLS / NETCONF NACM Weak",
        _check_network_gnmi_netconf_security,
    ),
    PolicyRule(
        "NET-005",
        "network_exposure",
        "NTP Auth Off or CDP/LLDP Exposed",
        _check_network_ntp_auth_and_discovery,
    ),
    # Domain D: Security Appliances & Hardware ADCs (5 rules)
    PolicyRule(
        "SEC-001",
        "network_exposure",
        "Mgmt Plane Exposed on Data Plane",
        _check_appliance_mgmt_dataplane_isolation,
    ),
    PolicyRule(
        "SEC-002",
        "authentication",
        "Trusted Host ACLs Missing",
        _check_appliance_trusted_hosts,
    ),
    PolicyRule(
        "SEC-003", "cryptography", "HA Sync Link Unencrypted", _check_appliance_ha_encryption
    ),
    PolicyRule(
        "SEC-004", "ring_minus_3", "FIPS/Appliance Lockdown Off", _check_appliance_fips_and_lockdown
    ),
    PolicyRule(
        "SEC-005", "ring_minus_3", "Physical LCD/USB Unlocked", _check_appliance_physical_lcd_usb
    ),
)


class PolicyAssessmentEngine:
    """Evaluates a `CanonicalBmcPosture` against all registered deterministic policy rules."""

    def __init__(self, rules: tuple[PolicyRule, ...] = DEFAULT_POLICY_RULES) -> None:
        self._rules = rules

    @property
    def rule_count(self) -> int:
        return len(self._rules)

    def evaluate(
        self,
        *,
        posture: CanonicalBmcPosture,
        device_id: UUID,
    ) -> list[SecurityFindingContract]:
        """Run every registered policy rule and return deterministic security findings."""
        findings: list[SecurityFindingContract] = []
        for rule in self._rules:
            result = rule.evaluate(posture, device_id)
            if result is not None:
                findings.append(result)
        return findings
