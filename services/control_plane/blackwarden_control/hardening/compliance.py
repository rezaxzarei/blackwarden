"""Compliance Center mapping deterministic BMC findings to NIST 800-53, CIS v8 & DISA STIG."""

from __future__ import annotations

from pydantic import BaseModel, ConfigDict, Field

from blackwarden_core.enums import FindingStatus, Severity
from blackwarden_core.findings import SecurityFindingContract


class ControlEvaluation(BaseModel):
    """Pass/fail status of a single compliance control across the assessed fleet."""

    model_config = ConfigDict(extra="forbid")

    control_id: str
    title: str
    passed: bool
    failing_finding_count: int
    affected_device_count: int
    highest_severity: Severity | None = None
    mapped_rules: list[str] = Field(default_factory=list)


class FrameworkComplianceReport(BaseModel):
    """Aggregate compliance coverage for one security framework."""

    model_config = ConfigDict(extra="forbid")

    framework_id: str
    framework_name: str
    total_controls: int
    passed_controls: int
    failed_controls: int
    compliance_percent: float
    controls: list[ControlEvaluation]


_FRAMEWORK_CATALOG: dict[str, tuple[str, list[tuple[str, str, tuple[str, ...]]]]] = {
    "NIST-800-53": (
        "NIST SP 800-53 Rev. 5 (OOB Management Subset)",
        [
            (
                "NIST-800-53:IA-2",
                "Identification & Authentication (MFA / IPMI Auth)",
                ("BMC-AUTH-002", "BMC-IPMI-001", "BMC-IPMI-002"),
            ),
            (
                "NIST-800-53:IA-5",
                "Authenticator Management (Default Creds & Password Policy)",
                ("BMC-AUTH-001", "BMC-AUTH-003"),
            ),
            (
                "NIST-800-53:AC-3",
                "Access Enforcement (Host-to-BMC Pivot Isolation)",
                ("BMC-HW-001",),
            ),
            (
                "NIST-800-53:AC-6",
                "Least Privilege (Read-Only Collector Hygiene)",
                ("BMC-AUTH-006",),
            ),
            ("NIST-800-53:AC-7", "Unsuccessful Logon Attempts (Lockout Policy)", ("BMC-AUTH-004",)),
            ("NIST-800-53:AC-12", "Session Termination (Idle Timeout)", ("BMC-AUTH-005",)),
            (
                "NIST-800-53:CM-7",
                "Least Functionality (Disable Telnet, IPMI-LAN, Discovery, vMedia)",
                ("BMC-IPMI-004", "BMC-NET-001", "BMC-NET-003", "BMC-REM-002"),
            ),
            ("NIST-800-53:SC-7", "Boundary Protection (OOB VLAN & IP ACL)", ("BMC-NET-004",)),
            (
                "NIST-800-53:SC-8",
                "Transmission Confidentiality (LDAPS, HTTPS, KVM TLS, SNMPv3)",
                (
                    "BMC-DIR-001",
                    "BMC-DIR-002",
                    "BMC-TLS-001",
                    "BMC-TLS-006",
                    "BMC-IPMI-003",
                    "BMC-NET-002",
                    "BMC-REM-001",
                ),
            ),
            (
                "NIST-800-53:SC-13",
                "Cryptographic Protection (TLS/SSH Ciphers & Key Sizes)",
                ("BMC-TLS-002", "BMC-TLS-005", "BMC-SSH-001"),
            ),
            (
                "NIST-800-53:SC-17",
                "PKI Certificates (CA-Issued & Non-Expired)",
                ("BMC-TLS-003", "BMC-TLS-004"),
            ),
            ("NIST-800-53:SI-2", "Flaw Remediation (Patched CVEs / KEV)", ("BMC-CVE-",)),
            (
                "NIST-800-53:SI-7",
                "Firmware & Software Integrity (RoT / Signed FW / Lockdown)",
                ("BMC-HW-003",),
            ),
            (
                "NIST-800-53:SA-22",
                "Unsupported System Components (Non-EOL Firmware)",
                ("BMC-FW-001",),
            ),
            (
                "NIST-800-53:AU-4",
                "Audit Log Forwarding & Time Sync",
                ("BMC-OPS-001", "BMC-OPS-002"),
            ),
        ],
    ),
    "CIS-Controls-v8": (
        "CIS Critical Security Controls v8 (BMC Hardening Profile)",
        [
            (
                "CIS-Controls:2.2",
                "Ensure Authorized Software Is Currently Supported",
                ("BMC-FW-001",),
            ),
            (
                "CIS-Controls:3.10",
                "Encrypt Sensitive Data in Transit",
                ("BMC-DIR-001", "BMC-TLS-001", "BMC-TLS-006", "BMC-NET-001", "BMC-REM-001"),
            ),
            (
                "CIS-Controls:4.8",
                "Uninstall or Disable Unnecessary Services",
                ("BMC-IPMI-004", "BMC-NET-002", "BMC-NET-003", "BMC-REM-002"),
            ),
            (
                "CIS-Controls:5.2",
                "Use Unique Passwords & Disable Default Accounts",
                ("BMC-AUTH-001", "BMC-AUTH-003"),
            ),
            (
                "CIS-Controls:5.4",
                "Restrict Administrator Privileges to Dedicated Accounts",
                ("BMC-AUTH-006",),
            ),
            ("CIS-Controls:6.5", "Require MFA for Administrative Access", ("BMC-AUTH-002",)),
            (
                "CIS-Controls:7.4",
                "Perform Automated Firmware/Application Patch Management",
                ("BMC-CVE-",),
            ),
            ("CIS-Controls:8.4", "Standardize Time Synchronization (NTP)", ("BMC-OPS-002",)),
            ("CIS-Controls:8.9", "Centralize Audit Logs (Remote Syslog)", ("BMC-OPS-001",)),
        ],
    ),
    "DISA-STIG-BMC": (
        "DISA STIG Out-of-Band Management Controller Profile",
        [
            (
                "DISA-STIG:BMC-AUTH-001",
                "Disable Factory Default Administrative Accounts",
                ("BMC-AUTH-001",),
            ),
            ("DISA-STIG:BMC-AUTH-004", "Enforce Account Lockout Policy", ("BMC-AUTH-004",)),
            (
                "DISA-STIG:BMC-IPMI-001",
                "Prohibit IPMI Cipher Suite 0 & Anonymous Access",
                ("BMC-IPMI-001", "BMC-IPMI-002", "BMC-IPMI-003"),
            ),
            (
                "DISA-STIG:BMC-CRYPTO-001",
                "Enforce Modern TLS & PKI Certificates",
                ("BMC-TLS-001", "BMC-TLS-002", "BMC-TLS-003", "BMC-TLS-004"),
            ),
            (
                "DISA-STIG:BMC-HW-001",
                "Protect Hardware Root of Trust & Host-to-BMC Interfaces",
                ("BMC-HW-001", "BMC-HW-002", "BMC-HW-003"),
            ),
        ],
    ),
}

_SEV_RANK: dict[Severity, int] = {
    Severity.CRITICAL: 5,
    Severity.HIGH: 4,
    Severity.MEDIUM: 3,
    Severity.LOW: 2,
    Severity.INFORMATIONAL: 1,
}


class ComplianceCenterEngine:
    """Evaluates deterministic fleet findings against NIST 800-53, CIS v8, and DISA STIG."""

    def evaluate_frameworks(
        self, findings: list[SecurityFindingContract]
    ) -> list[FrameworkComplianceReport]:
        """Compute control pass/fail breakdown across all supported frameworks."""
        active_findings = [
            f
            for f in findings
            if f.status not in (FindingStatus.RESOLVED, FindingStatus.FALSE_POSITIVE)
        ]
        reports: list[FrameworkComplianceReport] = []

        for fw_id, (fw_name, control_defs) in _FRAMEWORK_CATALOG.items():
            evaluations: list[ControlEvaluation] = []
            for control_id, title, rule_prefixes in control_defs:
                matched = [
                    f
                    for f in active_findings
                    if any(
                        f.rule_id == pref or (pref.endswith("-") and f.rule_id.startswith(pref))
                        for pref in rule_prefixes
                    )
                ]
                affected_devices = {f.affected_device_id for f in matched}
                highest: Severity | None = None
                if matched:
                    highest = max((f.severity for f in matched), key=lambda s: _SEV_RANK[s])

                evaluations.append(
                    ControlEvaluation(
                        control_id=control_id,
                        title=title,
                        passed=len(matched) == 0,
                        failing_finding_count=len(matched),
                        affected_device_count=len(affected_devices),
                        highest_severity=highest,
                        mapped_rules=list(rule_prefixes),
                    )
                )

            total = len(evaluations)
            passed = sum(1 for c in evaluations if c.passed)
            failed = total - passed
            pct = round((passed / total) * 100.0, 2) if total else 100.0
            reports.append(
                FrameworkComplianceReport(
                    framework_id=fw_id,
                    framework_name=fw_name,
                    total_controls=total,
                    passed_controls=passed,
                    failed_controls=failed,
                    compliance_percent=pct,
                    controls=evaluations,
                )
            )

        return reports
