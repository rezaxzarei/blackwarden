/**
 * Strict TypeScript contracts mirroring `blackwarden_core` and Control Plane v1 REST APIs.
 */

export type AssetDomain =
  | "compute_bmc"
  | "storage_san"
  | "network_fabric"
  | "security_adc";

export type VendorType =
  | "hpe_ilo"
  | "dell_idrac"
  | "supermicro_bmc"
  | "openbmc"
  | "generic_redfish"
  | "legacy_ipmi"
  | "dell_infra"
  | "hpe_infra"
  | "cisco"
  | "lenovo"
  | "arista"
  | "nvidia"
  | "juniper"
  | "huawei"
  | "ibm"
  | "netapp"
  | "pure_storage"
  | "fortinet"
  | "palo_alto"
  | "broadcom_brocade"
  | "nokia"
  | "check_point"
  | "extreme_networks"
  | "f5"
  | "seagate"
  | "unknown";

export type CompatibilityTier =
  | "fully_tested"
  | "partially_supported"
  | "experimental"
  | "unsupported"
  | "end_of_life";

export type Severity = "critical" | "high" | "medium" | "low" | "informational";

export type DetectionMethod =
  | "deterministic_rule"
  | "cve_match"
  | "passive_probe"
  | "baseline_drift";

export type FindingStatus =
  | "open"
  | "acknowledged"
  | "accepted_risk"
  | "resolved"
  | "false_positive";

export type OutlierCategory =
  | "peer_group_config_outlier"
  | "behavioral_auth_outlier";

export type RemediationFormat =
  | "ansible_playbook"
  | "redfish_patch_diff"
  | "hpe_ilorest_script"
  | "dell_racadm_script"
  | "supermicro_sum_script"
  | "lenovo_onecli_script"
  | "nvidia_nvue_cli"
  | "ibm_hmc_cli"
  | "ontap_cli_script"
  | "pure_cli_script"
  | "brocade_fos_cli"
  | "seagate_cli_script"
  | "cisco_cli_diff"
  | "arista_eos_cli"
  | "junos_set_commands"
  | "nokia_mdcli"
  | "huawei_vrp_cli"
  | "extreme_cli_script"
  | "fortios_cli_script"
  | "panos_set_commands"
  | "checkpoint_clish_script"
  | "f5_tmsh_script"
  | "manual_runbook";

export type TlsPolicy =
  | "strict_system_ca"
  | "custom_org_ca"
  | "tofu_leaf_pinned";

export type RbacRole = "admin" | "security_engineer" | "auditor" | "viewer";

export interface UserAccount {
  id: string;
  organization_id: string;
  email: string;
  full_name: string;
  role: RbacRole;
  is_active: boolean;
  created_at: string;
}

export interface CurrentUser extends UserAccount {
  permissions: string[];
}

export interface BootstrapPayload {
  organization_name: string;
  organization_slug: string;
  admin_email: string;
  admin_full_name: string;
  admin_password: string;
}

export interface BootstrapResponse {
  organization_id: string;
  admin_user_id: string;
  access_token: string;
  token_type: string;
}

export interface LoginPayload {
  organization_id?: string;
  email: string;
  password: string;
}

export interface CreateUserPayload {
  email: string;
  full_name: string;
  role: RbacRole;
  password: string;
}

export interface UpdateUserPayload {
  full_name?: string;
  role?: RbacRole;
  is_active?: boolean;
}

export interface ExecutiveOverview {
  total_servers: number;
  high_risk_devices: number;
  critical_findings: number;
  high_findings: number;
  kev_findings: number;
  average_risk_score: number;
  security_posture_score: number;
  vendor_distribution: Record<string, number>;
  audit_chain_valid: boolean;
}

export interface ServerPostureHighlights {
  mfa_enforced: boolean;
  ipmi_cipher_zero: boolean;
  kcs_policy: string;
  silicon_rot_enabled: boolean | null;
  system_lockdown_enabled: boolean | null;
  remote_syslog_enabled: boolean;
  tls_versions: string[];
  cert_days_remaining: number | null;
  cert_self_signed: boolean;
  oem_details: Record<string, string | boolean>;
}

export interface ServerSummary {
  id: string;
  management_address: string;
  hostname: string | null;
  enclave_name: string;
  vendor: VendorType;
  asset_domain?: AssetDomain;
  device_role?: string | null;
  hardware_generation: string;
  server_model: string | null;
  firmware_version: string;
  compatibility_tier: CompatibilityTier;
  latest_risk_score: number | null;
  last_assessed_at: string | null;
  tls_policy?: TlsPolicy;
  pinned_cert_sha256?: string | null;
  firmware_eol?: boolean;
  posture_highlights?: ServerPostureHighlights;
}

export interface RegistryAdvisorySource {
  name: string;
  feed_type: string;
  reference_url: string;
  cpe_prefix?: string | null;
}

export interface RegistryProfile {
  profile_id: string;
  manufacturer: string;
  vendor: VendorType;
  asset_domain: AssetDomain;
  product_family: string;
  hardware_generation: string;
  default_compatibility_tier: CompatibilityTier;
  verification_status: string;
  end_of_life: boolean;
  supported_protocols: string[];
  available_security_features: string[];
  advisory_sources: RegistryAdvisorySource[];
}

export interface SecurityFinding {
  finding_id: string;
  rule_id: string;
  title: string;
  severity: Severity;
  status: FindingStatus;
  affected_device_id: string;
  affected_address: string;
  detection_method: DetectionMethod;
  evidence: Record<string, unknown>;
  security_impact: string;
  remediation_recommendation: string;
  references: string[];
  compliance_mappings: string[];
  cve_id: string | null;
  in_cisa_kev: boolean;
  confidence_score: number;
  detected_at: string;
}

export interface DriftFieldChange {
  field_path: string;
  expected_value: unknown;
  observed_value: unknown;
  severity: Severity;
  rationale: string;
}

export interface ConfigurationDriftReport {
  drift_id: string;
  device_id: string;
  device_label?: string;
  baseline_id: string | null;
  previous_snapshot_id: string | null;
  current_snapshot_id: string;
  changes: DriftFieldChange[];
  detected_at: string;
}

export interface OutlierFeatureAttribution {
  feature_name: string;
  device_value: unknown;
  peer_group_baseline: unknown;
  contribution_score: number;
  explanation: string;
}

export interface MlOutlierReport {
  report_id: string;
  device_id: string;
  device_label?: string;
  category: OutlierCategory;
  model_name: string;
  model_version: string;
  peer_group_label: string | null;
  peer_group_size: number | null;
  anomaly_score: number;
  is_outlier: boolean;
  advisory_disclaimer: string;
  feature_attributions: OutlierFeatureAttribution[];
  generated_at: string;
}

export interface ControlEvaluation {
  control_id: string;
  title: string;
  passed: boolean;
  failing_finding_count: number;
  affected_device_count: number;
  highest_severity: Severity | null;
  mapped_rules: string[];
}

export interface FrameworkComplianceReport {
  framework_id: string;
  framework_name: string;
  total_controls: number;
  passed_controls: number;
  failed_controls: number;
  compliance_percent: number;
  controls: ControlEvaluation[];
}

export interface RemediationPlan {
  plan_id: string;
  server_id: string;
  management_address: string;
  vendor: VendorType;
  title: string;
  priority: Severity;
  status: string;
  artifact_format: RemediationFormat;
  artifact_content: string;
  rollback_guidance: string;
  expected_security_impact: string;
  target_finding_ids: string[];
  target_rule_ids: string[];
  generated_at: string;
}

export interface AuditEvent {
  id: string;
  actor_type: string;
  action: string;
  resource_type: string;
  resource_id: string | null;
  details: Record<string, unknown>;
  prev_hash: string;
  event_hash: string;
  created_at: string;
}

export interface CollectorStatus {
  id: string;
  organization_id: string;
  name: string;
  enclave_name: string;
  is_active: boolean;
  last_heartbeat_at: string | null;
}
