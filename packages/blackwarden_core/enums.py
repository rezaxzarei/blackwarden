"""Core enumerations shared across Blackwarden components."""

from __future__ import annotations

from enum import StrEnum


class VendorType(StrEnum):
    """Supported BMC / server management controller vendors."""

    HPE_ILO = "hpe_ilo"
    DELL_IDRAC = "dell_idrac"
    SUPERMICRO_BMC = "supermicro_bmc"
    OPENBMC = "openbmc"
    GENERIC_REDFISH = "generic_redfish"
    LEGACY_IPMI = "legacy_ipmi"
    UNKNOWN = "unknown"


class CompatibilityTier(StrEnum):
    """Honest classification of hardware/firmware assessment compatibility."""

    FULLY_TESTED = "fully_tested"
    PARTIALLY_SUPPORTED = "partially_supported"
    EXPERIMENTAL = "experimental"
    UNSUPPORTED = "unsupported"
    END_OF_LIFE = "end_of_life"


class VerificationStatus(StrEnum):
    """How a registry profile's capabilities have been verified."""

    HARDWARE_VERIFIED = "hardware_verified"
    MOCK_VERIFIED = "mock_verified"
    DOCUMENTED_UNVERIFIED = "documented_unverified"


class TransportProtocol(StrEnum):
    """Supported read-only assessment transports."""

    REDFISH = "redfish"
    IPMI_V20_RMCP_PLUS = "ipmi_v20_rmcp_plus"
    IPMI_V15_RMCP = "ipmi_v15_rmcp"
    HPE_RIBCL = "hpe_ribcl"
    DELL_WSMAN = "dell_wsman"
    PASSIVE_TLS_PROBE = "passive_tls_probe"
    PASSIVE_SSH_PROBE = "passive_ssh_probe"
    PASSIVE_NETWORK_PROBE = "passive_network_probe"


class TlsPolicy(StrEnum):
    """Auditable TLS verification policies for Edge Collector -> BMC traffic.

    Note: Global insecure TLS disabling is intentionally absent.
    """

    STRICT_SYSTEM_CA = "strict_system_ca"
    CUSTOM_ORG_CA = "custom_org_ca"
    TOFU_LEAF_PINNED = "tofu_leaf_pinned"


class Severity(StrEnum):
    """Standardized finding severity levels."""

    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    INFORMATIONAL = "informational"


class DetectionMethod(StrEnum):
    """Distinguishes deterministic checks from CVE matches and passive probes."""

    DETERMINISTIC_RULE = "deterministic_rule"
    CVE_MATCH = "cve_match"
    PASSIVE_PROBE = "passive_probe"
    BASELINE_DRIFT = "baseline_drift"


class FindingStatus(StrEnum):
    """Lifecycle states for security findings."""

    OPEN = "open"
    ACKNOWLEDGED = "acknowledged"
    ACCEPTED_RISK = "accepted_risk"
    RESOLVED = "resolved"
    FALSE_POSITIVE = "false_positive"


class RemediationFormat(StrEnum):
    """Supported Remediation-as-Code export formats."""

    ANSIBLE_PLAYBOOK = "ansible_playbook"
    REDFISH_PATCH_DIFF = "redfish_patch_diff"
    HPE_ILOREST_SCRIPT = "hpe_ilorest_script"
    DELL_RACADM_SCRIPT = "dell_racadm_script"
    SUPERMICRO_SUM_SCRIPT = "supermicro_sum_script"
    MANUAL_RUNBOOK = "manual_runbook"


class RemediationStatus(StrEnum):
    """Governance lifecycle for hardening plans."""

    DRAFT = "draft"
    EXPORTED = "exported"
    PENDING_APPROVAL = "pending_approval"
    APPROVED = "approved"
    APPLIED_EXTERNALLY = "applied_externally"
    VERIFIED = "verified"
    ROLLED_BACK = "rolled_back"


class HostInterfacePolicy(StrEnum):
    """Access posture for host-to-BMC pivot interfaces (KCS / USB NIC / Redfish HI)."""

    DISABLED = "disabled"
    RESTRICTED_AUTHENTICATED = "restricted_authenticated"
    READ_ONLY = "read_only"
    UNRESTRICTED_OPEN = "unrestricted_open"
    UNKNOWN = "unknown"


class OutlierCategory(StrEnum):
    """Categories of statistical/ML outlier reports (distinct from confirmed findings)."""

    PEER_GROUP_CONFIG_OUTLIER = "peer_group_config_outlier"
    BEHAVIORAL_AUTH_OUTLIER = "behavioral_auth_outlier"
