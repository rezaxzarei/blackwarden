/**
 * Clearly labeled SYNTHETIC DEMONSTRATION DATASET matching the Phase 2 Mock BMC Lab.
 * Contains zero real server addresses, credentials, certificates, or fabricated CVEs.
 */

import type {
  AuditEvent,
  CollectorStatus,
  ConfigurationDriftReport,
  ExecutiveOverview,
  FrameworkComplianceReport,
  MlOutlierReport,
  RemediationPlan,
  RiskTrendPoint,
  SecurityFinding,
  ServerSummary,
} from "@/lib/types";

export const DEMO_SERVERS: ServerSummary[] = [
  {
    id: "11111111-1111-4111-8111-000000000001",
    management_address: "10.200.10.11",
    hostname: "ilo-prod-01.oob.demo",
    enclave_name: "dc1-oob-vlan40",
    vendor: "hpe_ilo",
    hardware_generation: "iLO 6",
    server_model: "ProLiant DL380 Gen11",
    firmware_version: "1.58",
    compatibility_tier: "partially_supported",
    latest_risk_score: 8.5,
    is_synthetic_demo: true,
    last_assessed_at: "2026-12-09T09:15:00Z",
    tls_policy: "custom_org_ca",
    pinned_cert_sha256: "a4f9c2e81b6d74029e5310f4c82d6b1a9f70e3c4d2b1a8e7f6c5d4e3b2a19081",
    firmware_eol: false,
    posture_highlights: {
      mfa_enforced: true,
      ipmi_cipher_zero: false,
      kcs_policy: "restricted_authenticated",
      silicon_rot_enabled: true,
      system_lockdown_enabled: null,
      remote_syslog_enabled: true,
      tls_versions: ["TLSv1.2", "TLSv1.3"],
      cert_days_remaining: 245,
      cert_self_signed: false,
      oem_details: {
        "HPE Security State": "HighSecurity",
        "Silicon Root of Trust": true,
        "Signed Firmware Enforcement": true,
        "Security Override Switch": "Disengaged",
      },
    },
  },
  {
    id: "11111111-1111-4111-8111-000000000002",
    management_address: "10.200.10.17",
    hostname: "idrac-app-07.oob.demo",
    enclave_name: "dc1-oob-vlan40",
    vendor: "dell_idrac",
    hardware_generation: "iDRAC 9",
    server_model: "PowerEdge R750",
    firmware_version: "6.10.30.00",
    compatibility_tier: "partially_supported",
    latest_risk_score: 74.0,
    is_synthetic_demo: true,
    last_assessed_at: "2026-12-09T09:15:12Z",
    tls_policy: "tofu_leaf_pinned",
    pinned_cert_sha256: "b7e20d49c1a638f52e4109d8c7b6a5f4e3d2c1b0a9f8e7d6c5b4a39281706f5e",
    firmware_eol: false,
    posture_highlights: {
      mfa_enforced: false,
      ipmi_cipher_zero: false,
      kcs_policy: "unrestricted_open",
      silicon_rot_enabled: null,
      system_lockdown_enabled: false,
      remote_syslog_enabled: false,
      tls_versions: ["TLSv1.2"],
      cert_days_remaining: 18,
      cert_self_signed: true,
      oem_details: {
        "System Lockdown Mode": false,
        "OS-to-iDRAC USB Pass-Through": "Enabled (Unrestricted)",
        "Signed Firmware Update": true,
        "IP Blocking ACL": false,
      },
    },
  },
  {
    id: "11111111-1111-4111-8111-000000000003",
    management_address: "10.200.10.22",
    hostname: "bmc-gpu-12.oob.demo",
    enclave_name: "dc1-gpu-oob",
    vendor: "supermicro_bmc",
    hardware_generation: "X12/X13",
    server_model: "SYS-421GE-TNRT (X13)",
    firmware_version: "01.04.12",
    compatibility_tier: "partially_supported",
    latest_risk_score: 88.5,
    is_synthetic_demo: true,
    last_assessed_at: "2026-12-09T09:15:24Z",
    tls_policy: "tofu_leaf_pinned",
    pinned_cert_sha256: "c9d8e7f6a5b4c3d2e1f0a9b8c7d6e5f4a3b2c1d0e9f8a7b6c5d4e3f2a1b0c9d8",
    firmware_eol: false,
    posture_highlights: {
      mfa_enforced: false,
      ipmi_cipher_zero: true,
      kcs_policy: "unrestricted_open",
      silicon_rot_enabled: true,
      system_lockdown_enabled: null,
      remote_syslog_enabled: false,
      tls_versions: ["TLSv1.2"],
      cert_days_remaining: 112,
      cert_self_signed: true,
      oem_details: {
        "Hardware Root of Trust (NIST 800-193)": true,
        "KCS Access Control": "AllowAll",
        "IP Access Control List": false,
        "Telnet Service": true,
      },
    },
  },
  {
    id: "11111111-1111-4111-8111-000000000004",
    management_address: "10.200.10.31",
    hostname: "ilo-legacy-04.oob.demo",
    enclave_name: "dc2-legacy-oob",
    vendor: "hpe_ilo",
    hardware_generation: "iLO 4",
    server_model: "ProLiant DL360 Gen9",
    firmware_version: "2.82",
    compatibility_tier: "end_of_life",
    latest_risk_score: 69.0,
    is_synthetic_demo: true,
    last_assessed_at: "2026-12-09T09:14:40Z",
    tls_policy: "tofu_leaf_pinned",
    pinned_cert_sha256: "d1c2b3a4f5e6d7c8b9a0f1e2d3c4b5a6f7e8d9c0b1a2f3e4d5c6b7a8f9e0d1c2",
    firmware_eol: true,
    posture_highlights: {
      mfa_enforced: false,
      ipmi_cipher_zero: false,
      kcs_policy: "unknown",
      silicon_rot_enabled: false,
      system_lockdown_enabled: null,
      remote_syslog_enabled: false,
      tls_versions: ["TLSv1.0", "TLSv1.2"],
      cert_days_remaining: -12,
      cert_self_signed: true,
      oem_details: {
        "Generation Status": "End of Life (Gen9)",
        "Silicon Root of Trust": false,
        "Legacy Protocol Fallback": "RIBCL + Passive Probe",
      },
    },
  },
  {
    id: "11111111-1111-4111-8111-000000000005",
    management_address: "10.200.10.44",
    hostname: "openbmc-rack3-04.oob.demo",
    enclave_name: "dc1-oob-vlan40",
    vendor: "openbmc",
    hardware_generation: "OpenBMC",
    server_model: "Yosemite V3",
    firmware_version: "2.15.0",
    compatibility_tier: "experimental",
    latest_risk_score: 14.0,
    is_synthetic_demo: true,
    last_assessed_at: "2026-12-09T09:15:30Z",
    tls_policy: "custom_org_ca",
    pinned_cert_sha256: "e5f6a7b8c9d0e1f2a3b4c5d6e7f8a9b0c1d2e3f4a5b6c7d8e9f0a1b2c3d4e5f6",
    firmware_eol: false,
    posture_highlights: {
      mfa_enforced: true,
      ipmi_cipher_zero: false,
      kcs_policy: "disabled",
      silicon_rot_enabled: null,
      system_lockdown_enabled: null,
      remote_syslog_enabled: true,
      tls_versions: ["TLSv1.2", "TLSv1.3"],
      cert_days_remaining: 310,
      cert_self_signed: false,
      oem_details: {
        "OpenBMC mTLS Client Auth": true,
        "Redfish EventService": true,
      },
    },
  },
];

export const DEMO_FINDINGS: SecurityFinding[] = [
  {
    finding_id: "22222222-2222-4222-8222-000000000001",
    rule_id: "BMC-IPMI-001",
    title: "IPMI Cipher Suite 0 Enabled (Authentication Bypass)",
    severity: "critical",
    status: "open",
    affected_device_id: "11111111-1111-4111-8111-000000000003",
    affected_address: "10.200.10.22",
    detection_method: "passive_probe",
    evidence: { ipmi_over_lan_enabled: true, cipher_suite_zero_enabled: true },
    security_impact:
      "IPMI Cipher Suite 0 permits unauthenticated administrative access over RMCP+ (UDP 623) using any valid username without a password.",
    remediation_recommendation:
      "Disable IPMI Cipher Suite 0 (restrict to Cipher Suite 17 / HMAC-SHA256) and disable IPMI-over-LAN in favor of TLS Redfish.",
    references: ["https://nvd.nist.gov/vuln/detail/CVE-2013-4786"],
    compliance_mappings: ["NIST-800-53:IA-2", "DISA-STIG:BMC-IPMI-001"],
    cve_id: "CVE-2013-4786",
    in_cisa_kev: false,
    confidence_score: 0.99,
    detected_at: "2026-12-09T09:15:24Z",
  },
  {
    finding_id: "22222222-2222-4222-8222-000000000002",
    rule_id: "BMC-HW-001",
    title: "Unrestricted Host-to-BMC Pivot Interface Enabled",
    severity: "critical",
    status: "open",
    affected_device_id: "11111111-1111-4111-8111-000000000003",
    affected_address: "10.200.10.22",
    detection_method: "deterministic_rule",
    evidence: { unrestricted_host_interfaces: ["KCS"] },
    security_impact:
      "An attacker with host OS root privileges can pivot into Ring -3 via unauthenticated KCS to create backdoor BMC accounts or flash persistent firmware.",
    remediation_recommendation:
      "Set Supermicro KCSAccessControl to Restricted or DenyAll after initial OS provisioning.",
    references: [],
    compliance_mappings: ["NIST-800-53:AC-3", "NIST-800-193:Resiliency"],
    cve_id: null,
    in_cisa_kev: false,
    confidence_score: 0.98,
    detected_at: "2026-12-09T09:15:24Z",
  },
  {
    finding_id: "22222222-2222-4222-8222-000000000003",
    rule_id: "BMC-DIR-001",
    title: "Plaintext LDAP Directory Binding Configured",
    severity: "critical",
    status: "open",
    affected_device_id: "11111111-1111-4111-8111-000000000002",
    affected_address: "10.200.10.17",
    detection_method: "deterministic_rule",
    evidence: { directory_type: "LDAP", uses_ldaps_or_starttls: false },
    security_impact:
      "Directory bind credentials and admin logins traverse the OOB VLAN in cleartext.",
    remediation_recommendation:
      "Switch LDAP endpoints to LDAPS (port 636) with corporate CA certificate validation.",
    references: [],
    compliance_mappings: ["NIST-800-53:SC-8", "CIS-Controls:3.10"],
    cve_id: null,
    in_cisa_kev: false,
    confidence_score: 0.95,
    detected_at: "2026-12-09T09:15:12Z",
  },
  {
    finding_id: "22222222-2222-4222-8222-000000000004",
    rule_id: "BMC-NET-001",
    title: "Cleartext Telnet Management Service Enabled",
    severity: "critical",
    status: "open",
    affected_device_id: "11111111-1111-4111-8111-000000000003",
    affected_address: "10.200.10.22",
    detection_method: "deterministic_rule",
    evidence: { telnet_enabled: true },
    security_impact: "Transmits BMC credentials and console sessions in cleartext.",
    remediation_recommendation: "Disable Telnet immediately and restrict CLI access to SSHv2/Redfish.",
    references: [],
    compliance_mappings: ["NIST-800-53:CM-7", "PCI-DSS:2.2.7"],
    cve_id: null,
    in_cisa_kev: false,
    confidence_score: 0.95,
    detected_at: "2026-12-09T09:15:24Z",
  },
  {
    finding_id: "22222222-2222-4222-8222-000000000005",
    rule_id: "BMC-TLS-004",
    title: "BMC TLS Certificate Expired",
    severity: "critical",
    status: "open",
    affected_device_id: "11111111-1111-4111-8111-000000000004",
    affected_address: "10.200.10.31",
    detection_method: "passive_probe",
    evidence: { days_until_expiry: -12, is_self_signed: true },
    security_impact: "Expired certificates break strict TLS verification and automation workflows.",
    remediation_recommendation: "Issue and enroll a valid corporate PKI certificate.",
    references: [],
    compliance_mappings: ["NIST-800-53:SC-17"],
    cve_id: null,
    in_cisa_kev: false,
    confidence_score: 1.0,
    detected_at: "2026-12-09T09:14:40Z",
  },
  {
    finding_id: "22222222-2222-4222-8222-000000000006",
    rule_id: "BMC-HW-003",
    title: "Hardware Firmware Integrity / Lockdown Controls Disabled",
    severity: "high",
    status: "open",
    affected_device_id: "11111111-1111-4111-8111-000000000002",
    affected_address: "10.200.10.17",
    detection_method: "deterministic_rule",
    evidence: { disabled_integrity_controls: ["system_lockdown_mode", "secure_boot"] },
    security_impact: "Disabled System Lockdown Mode and Secure Boot weaken Ring -3 tamper resistance.",
    remediation_recommendation: "Enable Dell System Lockdown Mode and UEFI Secure Boot.",
    references: [],
    compliance_mappings: ["NIST-800-193", "NIST-800-53:SI-7"],
    cve_id: null,
    in_cisa_kev: false,
    confidence_score: 0.95,
    detected_at: "2026-12-09T09:15:12Z",
  },
  {
    finding_id: "22222222-2222-4222-8222-000000000007",
    rule_id: "BMC-FW-001",
    title: "End-of-Life (EOL) BMC Firmware / Hardware Generation",
    severity: "high",
    status: "open",
    affected_device_id: "11111111-1111-4111-8111-000000000004",
    affected_address: "10.200.10.31",
    detection_method: "deterministic_rule",
    evidence: { vendor: "hpe_ilo", generation: "iLO 4", firmware_lifecycle_eol: true },
    security_impact: "EOL management controllers no longer receive security patches for disclosed CVEs.",
    remediation_recommendation: "Schedule hardware refresh and enforce strict OOB jump-host isolation.",
    references: [],
    compliance_mappings: ["NIST-800-53:SA-22", "CIS-Controls:2.2"],
    cve_id: null,
    in_cisa_kev: false,
    confidence_score: 0.95,
    detected_at: "2026-12-09T09:14:40Z",
  },
  {
    finding_id: "22222222-2222-4222-8222-000000000008",
    rule_id: "BMC-REM-002",
    title: "Virtual Media ISO/Image Actively Attached to Server",
    severity: "medium",
    status: "open",
    affected_device_id: "11111111-1111-4111-8111-000000000002",
    affected_address: "10.200.10.17",
    detection_method: "deterministic_rule",
    evidence: { virtual_media_enabled: true, virtual_media_attached: true },
    security_impact: "Leftover mounted ISO images can cause unauthorized OS boot.",
    remediation_recommendation: "Eject virtual media immediately after maintenance windows.",
    references: [],
    compliance_mappings: ["NIST-800-53:CM-7"],
    cve_id: null,
    in_cisa_kev: false,
    confidence_score: 0.95,
    detected_at: "2026-12-09T09:15:12Z",
  },
];

export const DEMO_OVERVIEW: ExecutiveOverview = {
  total_servers: DEMO_SERVERS.length,
  high_risk_devices: DEMO_SERVERS.filter((s) => (s.latest_risk_score ?? 0) >= 50).length,
  critical_findings: DEMO_FINDINGS.filter((f) => f.severity === "critical").length,
  high_findings: DEMO_FINDINGS.filter((f) => f.severity === "high").length,
  kev_findings: 0,
  average_risk_score: 50.8,
  security_posture_score: 49.2,
  vendor_distribution: {
    hpe_ilo: 2,
    dell_idrac: 1,
    supermicro_bmc: 1,
    openbmc: 1,
  },
  audit_chain_valid: true,
  is_synthetic_demo: true,
};

export const DEMO_RISK_TREND: RiskTrendPoint[] = [
  { date: "Nov 15", posture_score: 41.0, critical_findings: 8, high_findings: 6 },
  { date: "Nov 22", posture_score: 44.5, critical_findings: 7, high_findings: 5 },
  { date: "Nov 29", posture_score: 46.8, critical_findings: 6, high_findings: 4 },
  { date: "Dec 04", posture_score: 48.1, critical_findings: 5, high_findings: 3 },
  { date: "Dec 09", posture_score: 49.2, critical_findings: 5, high_findings: 2 },
];

export const DEMO_DRIFT_REPORTS: ConfigurationDriftReport[] = [
  {
    drift_id: "33333333-3333-4333-8333-000000000001",
    device_id: "11111111-1111-4111-8111-000000000003",
    device_label: "bmc-gpu-12.oob.demo (10.200.10.22)",
    baseline_id: "bbbbbbbb-bbbb-4bbb-8bbb-000000000001",
    previous_snapshot_id: null,
    current_snapshot_id: "cccccccc-cccc-4ccc-8ccc-000000000003",
    detected_at: "2026-12-09T09:15:24Z",
    changes: [
      {
        field_path: "ipmi.cipher_suite_zero_enabled",
        expected_value: false,
        observed_value: true,
        severity: "critical",
        rationale: "IPMI Cipher Suite 0 state deviates from Enterprise OOB Hardening Baseline v1.0",
      },
      {
        field_path: "network_services.telnet_enabled",
        expected_value: false,
        observed_value: true,
        severity: "critical",
        rationale: "Cleartext Telnet service enabled outside approved baseline",
      },
      {
        field_path: "hardware_security.kcs_interface_policy",
        expected_value: "disabled",
        observed_value: "unrestricted_open",
        severity: "critical",
        rationale: "Host-to-BMC KCS interface set to AllowAll",
      },
    ],
  },
  {
    drift_id: "33333333-3333-4333-8333-000000000002",
    device_id: "11111111-1111-4111-8111-000000000002",
    device_label: "idrac-app-07.oob.demo (10.200.10.17)",
    baseline_id: "bbbbbbbb-bbbb-4bbb-8bbb-000000000001",
    previous_snapshot_id: null,
    current_snapshot_id: "cccccccc-cccc-4ccc-8ccc-000000000002",
    detected_at: "2026-12-09T09:15:12Z",
    changes: [
      {
        field_path: "operational_hygiene.remote_syslog_enabled",
        expected_value: true,
        observed_value: false,
        severity: "medium",
        rationale: "Remote syslog forwarding disabled compared to approved baseline",
      },
      {
        field_path: "hardware_security.system_lockdown_mode_enabled",
        expected_value: true,
        observed_value: false,
        severity: "high",
        rationale: "Dell System Lockdown Mode disabled",
      },
    ],
  },
];

export const DEMO_ML_OUTLIERS: MlOutlierReport[] = [
  {
    report_id: "44444444-4444-4444-8444-000000000001",
    device_id: "11111111-1111-4111-8111-000000000003",
    device_label: "bmc-gpu-12.oob.demo (10.200.10.22)",
    category: "peer_group_config_outlier",
    model_name: "peer_group_iforest_lof_ensemble",
    model_version: "0.4.0",
    peer_group_label: "supermicro_bmc:X12/X13:dc1-gpu-oob",
    peer_group_size: 11,
    anomaly_score: 0.94,
    is_outlier: true,
    advisory_disclaimer:
      "Statistical outlier relative to peer group or historical telemetry; requires analyst triage and does NOT represent a confirmed compromise.",
    generated_at: "2026-12-09T09:16:00Z",
    feature_attributions: [
      {
        feature_name: "ipmi_cipher_suite_zero",
        device_value: true,
        peer_group_baseline: false,
        contribution_score: 0.91,
        explanation:
          "IPMI Cipher Suite 0 enabled: device=True while 10/11 peers in group have False.",
      },
      {
        feature_name: "telnet_enabled",
        device_value: true,
        peer_group_baseline: false,
        contribution_score: 0.91,
        explanation:
          "Cleartext Telnet service enabled: device=True while 10/11 peers in group have False.",
      },
      {
        feature_name: "host_interface_unrestricted",
        device_value: true,
        peer_group_baseline: false,
        contribution_score: 0.91,
        explanation:
          "Host-to-BMC pivot interface unrestricted: device=True while 10/11 peers have False.",
      },
    ],
  },
  {
    report_id: "44444444-4444-4444-8444-000000000002",
    device_id: "11111111-1111-4111-8111-000000000002",
    device_label: "idrac-app-07.oob.demo (10.200.10.17)",
    category: "behavioral_auth_outlier",
    model_name: "behavioral_auth_telemetry_detector",
    model_version: "0.4.0",
    peer_group_label: "fleet_auth_telemetry",
    peer_group_size: 5,
    anomaly_score: 0.85,
    is_outlier: true,
    advisory_disclaimer:
      "Statistical outlier relative to peer group or historical telemetry; requires analyst triage and does NOT represent a confirmed compromise.",
    generated_at: "2026-12-09T09:16:05Z",
    feature_attributions: [
      {
        feature_name: "failed_logins",
        device_value: 18,
        peer_group_baseline: 1,
        contribution_score: 0.85,
        explanation:
          "Authentication failure burst: 18 failed logins (ratio 90%) across 3 source IPs during 02:00 UTC.",
      },
      {
        feature_name: "sensitive_admin_actions",
        device_value: 2,
        peer_group_baseline: 0,
        contribution_score: 0.78,
        explanation:
          "2 high-impact admin actions (virtual_media_mounted, user_created) occurred off-hours.",
      },
    ],
  },
];

export const DEMO_COMPLIANCE: FrameworkComplianceReport[] = [
  {
    framework_id: "NIST-800-53",
    framework_name: "NIST SP 800-53 Rev. 5 (OOB Management Subset)",
    total_controls: 15,
    passed_controls: 8,
    failed_controls: 7,
    compliance_percent: 53.33,
    controls: [
      {
        control_id: "NIST-800-53:IA-2",
        title: "Identification & Authentication (MFA / IPMI Auth)",
        passed: false,
        failing_finding_count: 1,
        affected_device_count: 1,
        highest_severity: "critical",
        mapped_rules: ["BMC-AUTH-002", "BMC-IPMI-001", "BMC-IPMI-002"],
      },
      {
        control_id: "NIST-800-53:AC-3",
        title: "Access Enforcement (Host-to-BMC Pivot Isolation)",
        passed: false,
        failing_finding_count: 1,
        affected_device_count: 1,
        highest_severity: "critical",
        mapped_rules: ["BMC-HW-001"],
      },
      {
        control_id: "NIST-800-53:SC-8",
        title: "Transmission Confidentiality (LDAPS, HTTPS, KVM TLS)",
        passed: false,
        failing_finding_count: 1,
        affected_device_count: 1,
        highest_severity: "critical",
        mapped_rules: ["BMC-DIR-001", "BMC-TLS-001", "BMC-TLS-006"],
      },
      {
        control_id: "NIST-800-53:AC-6",
        title: "Least Privilege (Read-Only Collector Hygiene)",
        passed: true,
        failing_finding_count: 0,
        affected_device_count: 0,
        highest_severity: null,
        mapped_rules: ["BMC-AUTH-006"],
      },
    ],
  },
  {
    framework_id: "CIS-Controls-v8",
    framework_name: "CIS Critical Security Controls v8 (BMC Hardening Profile)",
    total_controls: 9,
    passed_controls: 6,
    failed_controls: 3,
    compliance_percent: 66.67,
    controls: [
      {
        control_id: "CIS-Controls:2.2",
        title: "Ensure Authorized Software Is Currently Supported",
        passed: false,
        failing_finding_count: 1,
        affected_device_count: 1,
        highest_severity: "high",
        mapped_rules: ["BMC-FW-001"],
      },
      {
        control_id: "CIS-Controls:3.10",
        title: "Encrypt Sensitive Data in Transit",
        passed: false,
        failing_finding_count: 2,
        affected_device_count: 2,
        highest_severity: "critical",
        mapped_rules: ["BMC-DIR-001", "BMC-NET-001"],
      },
      {
        control_id: "CIS-Controls:5.4",
        title: "Restrict Administrator Privileges to Dedicated Accounts",
        passed: true,
        failing_finding_count: 0,
        affected_device_count: 0,
        highest_severity: null,
        mapped_rules: ["BMC-AUTH-006"],
      },
    ],
  },
  {
    framework_id: "DISA-STIG-BMC",
    framework_name: "DISA STIG Out-of-Band Management Controller Profile",
    total_controls: 5,
    passed_controls: 2,
    failed_controls: 3,
    compliance_percent: 40.0,
    controls: [
      {
        control_id: "DISA-STIG:BMC-IPMI-001",
        title: "Prohibit IPMI Cipher Suite 0 & Anonymous Access",
        passed: false,
        failing_finding_count: 1,
        affected_device_count: 1,
        highest_severity: "critical",
        mapped_rules: ["BMC-IPMI-001", "BMC-IPMI-002"],
      },
      {
        control_id: "DISA-STIG:BMC-HW-001",
        title: "Protect Hardware Root of Trust & Host-to-BMC Interfaces",
        passed: false,
        failing_finding_count: 2,
        affected_device_count: 2,
        highest_severity: "critical",
        mapped_rules: ["BMC-HW-001", "BMC-HW-003"],
      },
    ],
  },
];

export const DEMO_REMEDIATION_PLANS: RemediationPlan[] = [
  {
    plan_id: "55555555-5555-4555-8555-000000000001",
    server_id: "11111111-1111-4111-8111-000000000003",
    management_address: "10.200.10.22",
    vendor: "supermicro_bmc",
    title: "Hardening Plan for 10.200.10.22 (supermicro_bmc) — 3 Critical finding(s)",
    priority: "critical",
    status: "draft",
    artifact_format: "ansible_playbook",
    expected_security_impact:
      "Eliminates IPMI Cipher Suite 0 authentication bypass (CVE-2013-4786), closes unauthenticated Ring -3 KCS pivot, and disables cleartext Telnet.",
    rollback_guidance:
      "1. Verify OOB HTTPS/Redfish access immediately after applying changes.\n2. Restore backup if needed: sum -i 10.200.10.22 -c ChangeBmcCfg --file backup_10.200.10.22.xml\n3. Re-run Edge Collector to clear drift.",
    target_finding_ids: [
      "22222222-2222-4222-8222-000000000001",
      "22222222-2222-4222-8222-000000000002",
      "22222222-2222-4222-8222-000000000004",
    ],
    target_rule_ids: ["BMC-IPMI-001", "BMC-HW-001", "BMC-NET-001"],
    generated_at: "2026-12-09T09:18:00Z",
    artifact_content: `---
# Blackwarden — Remediation-as-Code Ansible Playbook (supermicro_bmc)
# Target OOB Controller: 10.200.10.22 (SYNTHETIC DEMO)
# SAFETY: Run with --check --diff first. Zero hardcoded credentials.
- name: Harden Out-of-Band BMC Configuration (Pre-Backup + Redfish Safe Patches)
  hosts: localhost
  gather_facts: false
  vars:
    bmc_baseuri: "10.200.10.22"
    bmc_admin_user: "{{ lookup('env', 'BMC_CHANGE_ADMIN_USER') }}"
    bmc_admin_password: "{{ lookup('env', 'BMC_CHANGE_ADMIN_PASS') }}"
  tasks:
    - name: 0. Capture pre-change Redfish snapshot for rollback
      ansible.builtin.uri:
        url: "https://{{ bmc_baseuri }}/redfish/v1/Managers/1/NetworkProtocol"
        method: GET
        user: "{{ bmc_admin_user }}"
        password: "{{ bmc_admin_password }}"
        force_basic_auth: true
        validate_certs: true
      register: pre_change_network_protocol

    - name: "1. [CRITICAL] Remediate BMC-IPMI-001 — Disable IPMI Cipher Suite 0 / IPMI-LAN"
      ansible.builtin.uri:
        url: "https://{{ bmc_baseuri }}/redfish/v1/Managers/1/NetworkProtocol"
        method: PATCH
        user: "{{ bmc_admin_user }}"
        password: "{{ bmc_admin_password }}"
        force_basic_auth: true
        validate_certs: true
        body_format: json
        body: '{"IPMI": {"ProtocolEnabled": false}}'
        status_code: [200, 202, 204]

    - name: "2. [CRITICAL] Remediate BMC-NET-001 — Disable Cleartext Telnet"
      ansible.builtin.uri:
        url: "https://{{ bmc_baseuri }}/redfish/v1/Managers/1/NetworkProtocol"
        method: PATCH
        user: "{{ bmc_admin_user }}"
        password: "{{ bmc_admin_password }}"
        force_basic_auth: true
        validate_certs: true
        body_format: json
        body: '{"Telnet": {"ProtocolEnabled": false}}'
        status_code: [200, 202, 204]`,
  },
  {
    plan_id: "55555555-5555-4555-8555-000000000002",
    server_id: "11111111-1111-4111-8111-000000000002",
    management_address: "10.200.10.17",
    vendor: "dell_idrac",
    title: "Hardening Plan for 10.200.10.17 (dell_idrac) — RACADM Dry-Run Script",
    priority: "critical",
    status: "draft",
    artifact_format: "dell_racadm_script",
    expected_security_impact:
      "Enables Dell System Lockdown Mode, disables OS-to-iDRAC USB pass-through, and migrates LDAP to verified LDAPS.",
    rollback_guidance:
      "1. Verify HTTPS/Redfish login to 10.200.10.17.\n2. Rollback via: racadm -r 10.200.10.17 set -f backup_10.200.10.17.xml -t xml",
    target_finding_ids: [
      "22222222-2222-4222-8222-000000000003",
      "22222222-2222-4222-8222-000000000006",
    ],
    target_rule_ids: ["BMC-DIR-001", "BMC-HW-003"],
    generated_at: "2026-12-09T09:18:30Z",
    artifact_content: `#!/usr/bin/env bash
set -euo pipefail
# Blackwarden — Vendor CLI Hardening Script (racadm)
# Target: 10.200.10.17 | Vendor: dell_idrac (SYNTHETIC DEMO)
DRY_RUN="\${DRY_RUN:-1}"
BMC_HOST="10.200.10.17"
: "\${BMC_CHANGE_ADMIN_USER:?Set BMC_CHANGE_ADMIN_USER from Vault}"
: "\${BMC_CHANGE_ADMIN_PASS:?Set BMC_CHANGE_ADMIN_PASS from Vault}"
run_cmd() { if [ "$DRY_RUN" = "1" ]; then echo "[DRY-RUN] $*"; else "$@"; fi; }

# 1. Mandatory pre-change backup
run_cmd racadm -r "\${BMC_HOST}" -u "\${BMC_CHANGE_ADMIN_USER}" -p "\${BMC_CHANGE_ADMIN_PASS}" get -f "backup_\${BMC_HOST}.xml" -t xml

# 2. Prioritized hardening actions (no auto-reboot, no auto-firmware-flash)
run_cmd racadm -r "\${BMC_HOST}" -u "\${BMC_CHANGE_ADMIN_USER}" -p "\${BMC_CHANGE_ADMIN_PASS}" set iDRAC.OS-BMC.AdminState Disabled
run_cmd racadm -r "\${BMC_HOST}" -u "\${BMC_CHANGE_ADMIN_USER}" -p "\${BMC_CHANGE_ADMIN_PASS}" set System.Lockdown.SystemLockdown Enabled`,
  },
];

export const DEMO_COLLECTORS: CollectorStatus[] = [
  {
    id: "77777777-7777-4777-8777-000000000001",
    name: "dc1-oob-collector-01",
    enclave_name: "dc1-oob-vlan40",
    air_gapped_mode: false,
    is_active: true,
    collector_version: "0.2.0",
    last_heartbeat_at: "2026-12-09T09:15:35Z",
    targets_assigned: 3,
  },
  {
    id: "77777777-7777-4777-8777-000000000002",
    name: "dc1-gpu-airgap-collector",
    enclave_name: "dc1-gpu-oob",
    air_gapped_mode: true,
    is_active: true,
    collector_version: "0.2.0",
    last_heartbeat_at: "2026-12-09T09:15:28Z",
    targets_assigned: 1,
  },
  {
    id: "77777777-7777-4777-8777-000000000003",
    name: "dc2-legacy-collector",
    enclave_name: "dc2-legacy-oob",
    air_gapped_mode: false,
    is_active: true,
    collector_version: "0.2.0",
    last_heartbeat_at: "2026-12-09T09:14:45Z",
    targets_assigned: 1,
  },
];

export const DEMO_AUDIT_LOGS: AuditEvent[] = [
  {
    id: "66666666-6666-4666-8666-000000000001",
    actor_type: "system",
    action: "organization.bootstrap",
    resource_type: "organization",
    resource_id: "ent-infra-demo",
    details: { slug: "ent-infra-demo", demo_mode: true },
    prev_hash: "0000000000000000000000000000000000000000000000000000000000000000",
    event_hash: "a1b2c3d4e5f60718293a4b5c6d7e8f90a1b2c3d4e5f60718293a4b5c6d7e8f90",
    created_at: "2026-12-09T09:00:00Z",
  },
  {
    id: "66666666-6666-4666-8666-000000000002",
    actor_type: "collector",
    action: "snapshot_bundle.ingest",
    resource_type: "signed_snapshot_bundle",
    resource_id: "bundle-dc1-20261209",
    details: { devices_processed: 5, critical_findings: 5, drift_events: 2 },
    prev_hash: "a1b2c3d4e5f60718293a4b5c6d7e8f90a1b2c3d4e5f60718293a4b5c6d7e8f90",
    event_hash: "f9e8d7c6b5a493827160f9e8d7c6b5a493827160f9e8d7c6b5a493827160abcd",
    created_at: "2026-12-09T09:15:40Z",
  },
  {
    id: "66666666-6666-4666-8666-000000000003",
    actor_type: "user",
    action: "remediation.generate",
    resource_type: "remediation_plan",
    resource_id: "55555555-5555-4555-8555-000000000001",
    details: { artifact_format: "ansible_playbook", target: "10.200.10.22" },
    prev_hash: "f9e8d7c6b5a493827160f9e8d7c6b5a493827160f9e8d7c6b5a493827160abcd",
    event_hash: "11223344556677889900aabbccddeeff11223344556677889900aabbccddeeff",
    created_at: "2026-12-09T09:18:00Z",
  },
];
