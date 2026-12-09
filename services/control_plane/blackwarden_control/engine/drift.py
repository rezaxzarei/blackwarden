"""Deterministic Configuration Baseline & Snapshot-to-Snapshot Drift Engine.

Compares canonical posture controls directly—no black-box ML needed for config diffs.
"""

from __future__ import annotations

from typing import Any
from uuid import UUID

from blackwarden_core.enums import Severity
from blackwarden_core.findings import ConfigurationDriftReport, DriftFieldChange
from blackwarden_core.posture import CanonicalBmcPosture

# Security-critical canonical fields monitored automatically during snapshot-to-snapshot diffs.
TRACKED_SECURITY_PATHS: dict[str, tuple[Severity, str]] = {
    "ipmi.cipher_suite_zero_enabled": (
        Severity.CRITICAL,
        "IPMI Cipher Suite 0 state changed",
    ),
    "ipmi.anonymous_login_enabled": (
        Severity.CRITICAL,
        "IPMI anonymous login state changed",
    ),
    "ipmi.ipmi_over_lan_enabled": (
        Severity.HIGH,
        "IPMI-over-LAN exposure changed",
    ),
    "network_services.telnet_enabled": (
        Severity.CRITICAL,
        "Cleartext Telnet service state changed",
    ),
    "network_services.snmp_v1_or_v2c_enabled": (
        Severity.HIGH,
        "SNMP v1/v2c exposure changed",
    ),
    "hardware_security.kcs_interface_policy": (
        Severity.CRITICAL,
        "Host-to-BMC KCS access policy changed",
    ),
    "hardware_security.usb_virtual_nic_policy": (
        Severity.CRITICAL,
        "OS-to-BMC USB virtual NIC policy changed",
    ),
    "hardware_security.silicon_root_of_trust_enabled": (
        Severity.CRITICAL,
        "Silicon Root of Trust status changed",
    ),
    "hardware_security.system_lockdown_mode_enabled": (
        Severity.HIGH,
        "System Lockdown Mode status changed",
    ),
    "hardware_security.signed_firmware_enforcement": (
        Severity.HIGH,
        "Signed firmware enforcement status changed",
    ),
    "authentication.mfa_enforced": (
        Severity.HIGH,
        "MFA enforcement posture changed",
    ),
    "authentication.directory_binding.uses_ldaps_or_starttls": (
        Severity.CRITICAL,
        "Directory transport security (LDAPS/StartTLS) changed",
    ),
    "authentication.account_lockout_threshold": (
        Severity.MEDIUM,
        "Account lockout threshold changed",
    ),
    "tls.http_enabled": (
        Severity.HIGH,
        "Plaintext HTTP exposure changed",
    ),
    "tls.leaf_fingerprint_sha256": (
        Severity.HIGH,
        "BMC TLS leaf certificate rotated unexpectedly",
    ),
    "remote_access.virtual_media_attached": (
        Severity.MEDIUM,
        "Virtual media attachment state changed",
    ),
    "operational_hygiene.remote_syslog_enabled": (
        Severity.MEDIUM,
        "Remote syslog audit forwarding changed",
    ),
    "identity.firmware_version": (
        Severity.MEDIUM,
        "BMC firmware version changed",
    ),
}


def resolve_dotted_path(payload: dict[str, Any], dotted_path: str) -> Any:
    """Safely traverse a dotted key path (e.g. 'ipmi.cipher_suite_zero_enabled')."""
    current: Any = payload
    for part in dotted_path.split("."):
        if isinstance(current, dict) and part in current:
            current = current[part]
        else:
            return None
    return current


class ConfigurationDriftEngine:
    """Computes deterministic configuration drift against approved baselines or prior scans."""

    def compare_against_baseline(
        self,
        *,
        device_id: UUID,
        baseline_id: UUID,
        current_snapshot_id: UUID,
        expected_controls: dict[str, Any],
        current_posture: CanonicalBmcPosture,
    ) -> ConfigurationDriftReport:
        """Compare a device snapshot against an approved organizational baseline map."""
        current_dict = current_posture.model_dump(mode="json")
        changes: list[DriftFieldChange] = []
        for field_path, expected_val in sorted(expected_controls.items()):
            observed_val = resolve_dotted_path(current_dict, field_path)
            if observed_val != expected_val:
                severity, default_rationale = TRACKED_SECURITY_PATHS.get(
                    field_path,
                    (Severity.MEDIUM, f"Control '{field_path}' deviates from approved baseline"),
                )
                changes.append(
                    DriftFieldChange(
                        field_path=field_path,
                        expected_value=expected_val,
                        observed_value=observed_val,
                        severity=severity,
                        rationale=f"{default_rationale} (baseline={expected_val!r}, observed={observed_val!r})",
                    )
                )
        return ConfigurationDriftReport(
            device_id=device_id,
            baseline_id=baseline_id,
            current_snapshot_id=current_snapshot_id,
            changes=changes,
        )

    def compare_snapshots(
        self,
        *,
        device_id: UUID,
        previous_snapshot_id: UUID,
        current_snapshot_id: UUID,
        previous_posture: CanonicalBmcPosture,
        current_posture: CanonicalBmcPosture,
    ) -> ConfigurationDriftReport:
        """Detect unexpected security-relevant changes between consecutive device snapshots."""
        prev_dict = previous_posture.model_dump(mode="json")
        curr_dict = current_posture.model_dump(mode="json")
        changes: list[DriftFieldChange] = []
        for field_path, (severity, rationale) in sorted(TRACKED_SECURITY_PATHS.items()):
            prev_val = resolve_dotted_path(prev_dict, field_path)
            curr_val = resolve_dotted_path(curr_dict, field_path)
            if prev_val != curr_val:
                changes.append(
                    DriftFieldChange(
                        field_path=field_path,
                        expected_value=prev_val,
                        observed_value=curr_val,
                        severity=severity,
                        rationale=f"{rationale}: {prev_val!r} -> {curr_val!r}",
                    )
                )
        return ConfigurationDriftReport(
            device_id=device_id,
            previous_snapshot_id=previous_snapshot_id,
            current_snapshot_id=current_snapshot_id,
            changes=changes,
        )
