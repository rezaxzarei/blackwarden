"""Remediation-as-Code Generator (Ansible, Vendor CLI Scripts & Redfish PATCH Diffs).

Safety invariants:
- Strictly read-only / code-generation mode. Never connects to or mutates BMCs.
- Never embeds credentials in generated artifacts (always parameterized via env/Vault).
- Never generates automatic server reboots, credential resets, or firmware flashes.
- Always includes pre-change backup instructions, dry-run mode, expected security impact,
  and explicit rollback guidance.
"""

from __future__ import annotations

import json
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Any
from uuid import UUID, uuid4

from pydantic import BaseModel, ConfigDict, Field

from blackwarden_core.enums import RemediationFormat, RemediationStatus, Severity, VendorType
from blackwarden_core.findings import SecurityFindingContract


@dataclass(frozen=True, slots=True)
class HardeningGovernancePolicy:
    """Explicit safety contract gating any future direct-apply capability."""

    read_only_mode_enforced: bool = True
    requires_explicit_authorization: bool = True
    requires_admin_approval: bool = True
    requires_pre_change_backup: bool = True
    requires_dry_run_preview: bool = True
    requires_audit_log: bool = True
    auto_reboot_forbidden: bool = True
    auto_firmware_flash_forbidden: bool = True


DEFAULT_HARDENING_GOVERNANCE = HardeningGovernancePolicy()


class RemediationPlanContract(BaseModel):
    """Reviewable hardening plan and exported Remediation-as-Code artifact."""

    model_config = ConfigDict(extra="forbid")

    plan_id: UUID = Field(default_factory=uuid4)
    server_id: UUID
    management_address: str
    vendor: VendorType
    title: str
    priority: Severity
    status: RemediationStatus = RemediationStatus.DRAFT
    artifact_format: RemediationFormat
    artifact_content: str
    rollback_guidance: str
    expected_security_impact: str
    target_finding_ids: list[UUID]
    target_rule_ids: list[str]
    generated_at: datetime = Field(default_factory=lambda: datetime.now(UTC))


_SEVERITY_ORDER: dict[Severity, int] = {
    Severity.CRITICAL: 5,
    Severity.HIGH: 4,
    Severity.MEDIUM: 3,
    Severity.LOW: 2,
    Severity.INFORMATIONAL: 1,
}

# Mapping of canonical rule IDs -> safe Redfish PATCH previews + rollback values
_REDFISH_PATCH_CATALOG: dict[str, dict[str, Any]] = {
    "BMC-IPMI-001": {
        "uri": "/redfish/v1/Managers/1/NetworkProtocol",
        "patch": {"IPMI": {"ProtocolEnabled": False}},
        "rollback": {"IPMI": {"ProtocolEnabled": True}},
        "impact": "Eliminates IPMI Cipher Suite 0 authentication bypass (CVE-2013-4786).",
    },
    "BMC-IPMI-004": {
        "uri": "/redfish/v1/Managers/1/NetworkProtocol",
        "patch": {"IPMI": {"ProtocolEnabled": False}},
        "rollback": {"IPMI": {"ProtocolEnabled": True}},
        "impact": "Closes UDP 623 IPMI-over-LAN attack surface in favor of TLS Redfish.",
    },
    "BMC-NET-001": {
        "uri": "/redfish/v1/Managers/1/NetworkProtocol",
        "patch": {"Telnet": {"ProtocolEnabled": False}},
        "rollback": {"Telnet": {"ProtocolEnabled": True}},
        "impact": "Eliminates cleartext Telnet credential exposure.",
    },
    "BMC-NET-002": {
        "uri": "/redfish/v1/Managers/1/NetworkProtocol",
        "patch": {"SNMP": {"EnableSNMPv1": False, "EnableSNMPv2c": False}},
        "rollback": {"SNMP": {"EnableSNMPv2c": True}},
        "impact": "Removes unencrypted SNMP v1/v2c community-string exposure.",
    },
    "BMC-NET-003": {
        "uri": "/redfish/v1/Managers/1/NetworkProtocol",
        "patch": {
            "SSDP": {"ProtocolEnabled": False},
            "mDNS": {"ProtocolEnabled": False},
            "SLP": {"ProtocolEnabled": False},
        },
        "rollback": {"SSDP": {"ProtocolEnabled": True}},
        "impact": "Disables broadcast discovery protocols and mitigates parser RCE surfaces.",
    },
    "BMC-TLS-006": {
        "uri": "/redfish/v1/Managers/1/NetworkProtocol",
        "patch": {"HTTP": {"ProtocolEnabled": False}},
        "rollback": {"HTTP": {"ProtocolEnabled": True}},
        "impact": "Prevents plaintext HTTP management access.",
    },
    "BMC-AUTH-003": {
        "uri": "/redfish/v1/AccountService",
        "patch": {"MinPasswordLength": 14},
        "rollback": {"MinPasswordLength": 8},
        "impact": "Enforces stronger local BMC password complexity.",
    },
    "BMC-AUTH-004": {
        "uri": "/redfish/v1/AccountService",
        "patch": {"AccountLockoutThreshold": 5, "AccountLockoutDuration": 300},
        "rollback": {"AccountLockoutThreshold": 0},
        "impact": "Mitigates online password guessing against the BMC interface.",
    },
    "BMC-AUTH-005": {
        "uri": "/redfish/v1/SessionService",
        "patch": {"SessionTimeout": 900},
        "rollback": {"SessionTimeout": 1800},
        "impact": "Reduces idle session hijack and session-table exhaustion risk.",
    },
    "BMC-HW-001": {
        "uri": "/redfish/v1/Managers/1/HostInterfaces/1",
        "patch": {"InterfaceEnabled": False},
        "rollback": {"InterfaceEnabled": True},
        "impact": "Closes unauthenticated Ring -3 OS-to-BMC pivot vector.",
    },
    "BMC-OPS-002": {
        "uri": "/redfish/v1/Managers/1/NetworkProtocol",
        "patch": {"NTP": {"ProtocolEnabled": True, "NTPServers": ["{{ oob_ntp_primary }}"]}},
        "rollback": {"NTP": {"ProtocolEnabled": False}},
        "impact": "Restores synchronized timestamps for PKI certs and forensic audit logs.",
    },
}


class RemediationAsCodeGenerator:
    """Generates prioritized, dry-run-ready hardening artifacts from deterministic findings."""

    def generate_plan(
        self,
        *,
        server_id: UUID,
        management_address: str,
        vendor: VendorType,
        findings: list[SecurityFindingContract],
        artifact_format: RemediationFormat = RemediationFormat.ANSIBLE_PLAYBOOK,
    ) -> RemediationPlanContract:
        """Build a prioritized remediation plan + code artifact with rollback guidance."""
        prioritized = sorted(
            findings,
            key=lambda f: (f.in_cisa_kev, _SEVERITY_ORDER[f.severity], f.rule_id),
            reverse=True,
        )
        top_priority = prioritized[0].severity if prioritized else Severity.INFORMATIONAL
        rule_ids = list(dict.fromkeys(f.rule_id for f in prioritized))
        finding_ids = [f.finding_id for f in prioritized]

        if artifact_format == RemediationFormat.ANSIBLE_PLAYBOOK:
            content = self._render_ansible(management_address, vendor, prioritized)
        elif artifact_format == RemediationFormat.REDFISH_PATCH_DIFF:
            content = self._render_redfish_diff(management_address, vendor, prioritized)
        else:
            content = self._render_vendor_cli(management_address, vendor, prioritized)

        impacts = [
            _REDFISH_PATCH_CATALOG[r]["impact"] for r in rule_ids if r in _REDFISH_PATCH_CATALOG
        ]
        if any(f.in_cisa_kev for f in prioritized):
            impacts.insert(
                0,
                "Addresses CISA Known Exploited Vulnerability (KEV) exposure via planned maintenance.",
            )
        expected_impact = (
            " ".join(impacts[:5])
            if impacts
            else "Hardens BMC authentication, transport security, and OOB attack surface."
        )

        rollback = self._render_rollback_guidance(management_address, vendor, rule_ids)

        return RemediationPlanContract(
            server_id=server_id,
            management_address=management_address,
            vendor=vendor,
            title=f"Hardening Plan for {management_address} ({vendor.value}) — {len(prioritized)} finding(s)",
            priority=top_priority,
            status=RemediationStatus.DRAFT,
            artifact_format=artifact_format,
            artifact_content=content,
            rollback_guidance=rollback,
            expected_security_impact=expected_impact,
            target_finding_ids=finding_ids,
            target_rule_ids=rule_ids,
        )

    def _render_ansible(
        self,
        management_address: str,
        vendor: VendorType,
        findings: list[SecurityFindingContract],
    ) -> str:
        lines = [
            "---",
            f"# Blackwarden — Remediation-as-Code Ansible Playbook ({vendor.value})",
            f"# Target OOB Controller: {management_address}",
            "# SAFETY: Run with --check --diff first. Never commit vault/admin credentials.",
            "# NOTE: Does NOT reboot servers, flash firmware, or reset credentials automatically.",
            "- name: Harden Out-of-Band BMC Configuration (Pre-Backup + Redfish Safe Patches)",
            "  hosts: localhost",
            "  gather_facts: false",
            "  vars:",
            f'    bmc_baseuri: "{management_address}"',
            "    bmc_admin_user: \"{{ lookup('env', 'BMC_CHANGE_ADMIN_USER') }}\"",
            "    bmc_admin_password: \"{{ lookup('env', 'BMC_CHANGE_ADMIN_PASS') }}\"",
            "    oob_ntp_primary: \"{{ lookup('env', 'OOB_NTP_PRIMARY') | default('10.200.0.10', true) }}\"",
            '    backup_dir: "./bmc_pre_change_backups"',
            "  tasks:",
            "    - name: 0. Capture pre-change Redfish configuration snapshot for rollback",
            "      ansible.builtin.uri:",
            '        url: "https://{{ bmc_baseuri }}/redfish/v1/Managers/1/NetworkProtocol"',
            "        method: GET",
            '        user: "{{ bmc_admin_user }}"',
            '        password: "{{ bmc_admin_password }}"',
            "        force_basic_auth: true",
            "        validate_certs: true",
            "      register: pre_change_network_protocol",
            "",
        ]
        step = 1
        seen_rules: set[str] = set()
        for f in findings:
            if f.rule_id in seen_rules:
                continue
            seen_rules.add(f.rule_id)
            spec = _REDFISH_PATCH_CATALOG.get(f.rule_id)
            if spec is None:
                lines.extend(
                    [
                        f"    # [{f.severity.value.upper()}] {f.rule_id}: {f.title}",
                        f"    # Manual/Maintenance Action Required: {f.remediation_recommendation}",
                        "",
                    ]
                )
                continue
            patch_json = json.dumps(spec["patch"])
            lines.extend(
                [
                    f'    - name: "{step}. [{f.severity.value.upper()}] Remediate {f.rule_id} — {f.title}"',
                    "      ansible.builtin.uri:",
                    f'        url: "https://{{{{ bmc_baseuri }}}}{spec["uri"]}"',
                    "        method: PATCH",
                    '        user: "{{ bmc_admin_user }}"',
                    '        password: "{{ bmc_admin_password }}"',
                    "        force_basic_auth: true",
                    "        validate_certs: true",
                    "        body_format: json",
                    f"        body: '{patch_json}'",
                    "        status_code: [200, 202, 204]",
                    "",
                ]
            )
            step += 1
        return "\n".join(lines)

    def _render_redfish_diff(
        self,
        management_address: str,
        vendor: VendorType,
        findings: list[SecurityFindingContract],
    ) -> str:
        patches: list[dict[str, Any]] = []
        manual_items: list[dict[str, str]] = []
        seen: set[str] = set()
        for f in findings:
            if f.rule_id in seen:
                continue
            seen.add(f.rule_id)
            spec = _REDFISH_PATCH_CATALOG.get(f.rule_id)
            if spec:
                patches.append(
                    {
                        "rule_id": f.rule_id,
                        "severity": f.severity.value,
                        "method": "PATCH",
                        "uri": spec["uri"],
                        "proposed_body": spec["patch"],
                        "rollback_body": spec["rollback"],
                        "expected_impact": spec["impact"],
                    }
                )
            else:
                manual_items.append(
                    {
                        "rule_id": f.rule_id,
                        "severity": f.severity.value,
                        "action": f.remediation_recommendation,
                    }
                )
        doc = {
            "target": management_address,
            "vendor": vendor.value,
            "mode": "dry_run_preview_only",
            "auto_reboot": False,
            "auto_firmware_flash": False,
            "redfish_patches": patches,
            "manual_change_window_items": manual_items,
        }
        return json.dumps(doc, indent=2)

    def _render_vendor_cli(
        self,
        management_address: str,
        vendor: VendorType,
        findings: list[SecurityFindingContract],
    ) -> str:
        tool_name = {
            VendorType.HPE_ILO: "ilorest",
            VendorType.DELL_IDRAC: "racadm",
            VendorType.SUPERMICRO_BMC: "sum",
            VendorType.LENOVO: "OneCli",
            VendorType.CISCO: "redfishtool (UCS CIMC)",
            VendorType.NVIDIA: "redfishtool / nv (NVIDIA DGX/BlueField)",
            VendorType.HUAWEI: "redfishtool / ipmcset (Huawei iBMC/OceanStor)",
            VendorType.IBM: "chhmc / svctask (IBM Power/FlashSystem)",
            VendorType.NETAPP: "ONTAP CLI (ssh)",
            VendorType.PURE_STORAGE: "Pure CLI (purearray/pureadmin)",
            VendorType.BROADCOM_BROCADE: "Brocade FOS CLI",
            VendorType.SEAGATE: "CORVAULT CLI / Redfish",
            VendorType.DELL_INFRA: "Dell PowerStore / OS10 CLI",
            VendorType.HPE_INFRA: "HPE Alletra / Aruba AOS-CX CLI",
            VendorType.ARISTA: "Arista EOS CLI",
            VendorType.JUNIPER: "Juniper Junos CLI",
            VendorType.NOKIA: "Nokia MD-CLI / SR Linux CLI",
            VendorType.EXTREME_NETWORKS: "Extreme Switch/Fabric Engine CLI",
            VendorType.FORTINET: "FortiOS CLI",
            VendorType.PALO_ALTO: "PAN-OS CLI",
            VendorType.CHECK_POINT: "Check Point Gaia clish",
            VendorType.F5: "F5 tmsh / F5OS RESTCONF",
        }.get(vendor, "redfishtool")

        lines = [
            "#!/usr/bin/env bash",
            "set -euo pipefail",
            f"# Blackwarden — Vendor CLI Hardening Script ({tool_name})",
            f"# Target: {management_address} | Vendor: {vendor.value}",
            "# Safety: Defaults to DRY_RUN=1. Export DRY_RUN=0 only inside an approved change window.",
            'DRY_RUN="${DRY_RUN:-1}"',
            f'BMC_HOST="{management_address}"',
            ': "${BMC_CHANGE_ADMIN_USER:?Set BMC_CHANGE_ADMIN_USER from Vault/secrets manager}"',
            ': "${BMC_CHANGE_ADMIN_PASS:?Set BMC_CHANGE_ADMIN_PASS from Vault/secrets manager}"',
            'run_cmd() { if [ "$DRY_RUN" = "1" ]; then echo "[DRY-RUN] $*"; else "$@"; fi; }',
            "",
            "# 1. Mandatory pre-change backup",
        ]

        if vendor == VendorType.HPE_ILO:
            lines.append(
                'run_cmd ilorest save --url "https://${BMC_HOST}" -u "${BMC_CHANGE_ADMIN_USER}" -p "${BMC_CHANGE_ADMIN_PASS}" -f "backup_${BMC_HOST}.json"'
            )
        elif vendor == VendorType.DELL_IDRAC:
            lines.append(
                'run_cmd racadm -r "${BMC_HOST}" -u "${BMC_CHANGE_ADMIN_USER}" -p "${BMC_CHANGE_ADMIN_PASS}" get -f "backup_${BMC_HOST}.xml" -t xml'
            )
        elif vendor == VendorType.SUPERMICRO_BMC:
            lines.append(
                'run_cmd sum -i "${BMC_HOST}" -u "${BMC_CHANGE_ADMIN_USER}" -p "${BMC_CHANGE_ADMIN_PASS}" -c GetBmcCfg --file "backup_${BMC_HOST}.xml"'
            )
        elif vendor == VendorType.LENOVO:
            lines.append(
                'run_cmd OneCli config save --redfish --bmc "${BMC_CHANGE_ADMIN_USER}:${BMC_CHANGE_ADMIN_PASS}@${BMC_HOST}" --file "backup_${BMC_HOST}.txt"'
            )
        elif vendor == VendorType.NETAPP:
            lines.append(
                'run_cmd ssh "${BMC_CHANGE_ADMIN_USER}@${BMC_HOST}" "system configuration backup create -node local -backup-name pre_hardening_backup"'
            )
        elif vendor == VendorType.PURE_STORAGE:
            lines.append(
                'run_cmd ssh "${BMC_CHANGE_ADMIN_USER}@${BMC_HOST}" "pureconfig list > backup_${BMC_HOST}.txt"'
            )
        elif vendor == VendorType.BROADCOM_BROCADE:
            lines.append(
                'run_cmd ssh "${BMC_CHANGE_ADMIN_USER}@${BMC_HOST}" "configupload -all -p scp"'
            )
        elif vendor == VendorType.IBM:
            lines.append(
                'run_cmd redfishtool -r "${BMC_HOST}" -u "${BMC_CHANGE_ADMIN_USER}" -p "${BMC_CHANGE_ADMIN_PASS}" raw GET /redfish/v1/Managers/bmc/NetworkProtocol > "backup_${BMC_HOST}.json"'
            )
        else:
            lines.append(
                'run_cmd redfishtool -r "${BMC_HOST}" -u "${BMC_CHANGE_ADMIN_USER}" -p "${BMC_CHANGE_ADMIN_PASS}" raw GET /redfish/v1/Managers/1/NetworkProtocol > "backup_${BMC_HOST}.json"'
            )

        lines.append("")
        lines.append("# 2. Prioritized hardening actions (no auto-reboot, no auto-firmware-flash)")
        seen: set[str] = set()
        for f in findings:
            if f.rule_id in seen:
                continue
            seen.add(f.rule_id)
            lines.append(f"# [{f.severity.value.upper()}] {f.rule_id}: {f.title}")
            if vendor == VendorType.DELL_IDRAC and f.rule_id == "BMC-HW-001":
                lines.append(
                    'run_cmd racadm -r "${BMC_HOST}" -u "${BMC_CHANGE_ADMIN_USER}" -p "${BMC_CHANGE_ADMIN_PASS}" set iDRAC.OS-BMC.AdminState Disabled'
                )
            elif vendor == VendorType.DELL_IDRAC and f.rule_id == "BMC-HW-003":
                lines.append(
                    'run_cmd racadm -r "${BMC_HOST}" -u "${BMC_CHANGE_ADMIN_USER}" -p "${BMC_CHANGE_ADMIN_PASS}" set System.Lockdown.SystemLockdown Enabled'
                )
            elif vendor == VendorType.HPE_ILO and f.rule_id in ("BMC-IPMI-001", "BMC-IPMI-004"):
                lines.append(
                    "run_cmd ilorest set IPMI/ProtocolEnabled=false --selector ManagerNetworkProtocol --commit"
                )
            elif vendor == VendorType.SUPERMICRO_BMC and f.rule_id == "BMC-IPMI-001":
                lines.append(
                    "# Disable Cipher Suite 0 in Supermicro BMC XML config or Redfish NetworkProtocol before applying via sum -c ChangeBmcCfg"
                )
            elif vendor == VendorType.LENOVO and f.rule_id in ("BMC-IPMI-001", "BMC-IPMI-004"):
                lines.append(
                    'run_cmd OneCli config set IMM.IPMI_Over_LAN Disabled --redfish --bmc "${BMC_CHANGE_ADMIN_USER}:${BMC_CHANGE_ADMIN_PASS}@${BMC_HOST}"'
                )
            elif vendor == VendorType.LENOVO and f.rule_id == "BMC-HW-001":
                lines.append(
                    'run_cmd OneCli config set IMM.LanOverUsb Disabled --redfish --bmc "${BMC_CHANGE_ADMIN_USER}:${BMC_CHANGE_ADMIN_PASS}@${BMC_HOST}"'
                )
            elif vendor == VendorType.NVIDIA and f.rule_id in ("BMC-HW-001", "BMC-HW-003"):
                lines.append(
                    'run_cmd redfishtool -r "${BMC_HOST}" -u "${BMC_CHANGE_ADMIN_USER}" -p "${BMC_CHANGE_ADMIN_PASS}" raw PATCH /redfish/v1/Managers/Bluefield_BMC/Oem/Nvidia/BlueFieldSecurity --data \'{"ZeroTrustRestrictedMode": true, "NicHostRestrictionEnabled": true}\''
                )
            elif vendor == VendorType.CISCO and f.rule_id in ("BMC-IPMI-001", "BMC-IPMI-004"):
                lines.append(
                    'run_cmd redfishtool -r "${BMC_HOST}" -u "${BMC_CHANGE_ADMIN_USER}" -p "${BMC_CHANGE_ADMIN_PASS}" raw PATCH /redfish/v1/Managers/CIMC/NetworkProtocol --data \'{"IPMI": {"ProtocolEnabled": false}}\''
                )
            elif vendor == VendorType.HUAWEI and f.rule_id in ("BMC-IPMI-001", "BMC-IPMI-004"):
                lines.append(
                    'run_cmd redfishtool -r "${BMC_HOST}" -u "${BMC_CHANGE_ADMIN_USER}" -p "${BMC_CHANGE_ADMIN_PASS}" raw PATCH /redfish/v1/Managers/1/NetworkProtocol --data \'{"IPMI": {"ProtocolEnabled": false}}\''
                )
            elif vendor == VendorType.IBM and f.rule_id in ("BMC-TLS-001", "BMC-TLS-002"):
                lines.append(
                    "# On paired Power HMC, enforce NIST SP 800-131A strict TLS mode:\n"
                    'run_cmd ssh "${BMC_CHANGE_ADMIN_USER}@${BMC_HOST}" chhmc -c security -s modify --mode nist_sp800_131a'
                )
            elif vendor == VendorType.IBM and f.rule_id in ("BMC-IPMI-001", "BMC-IPMI-004"):
                lines.append(
                    'run_cmd redfishtool -r "${BMC_HOST}" -u "${BMC_CHANGE_ADMIN_USER}" -p "${BMC_CHANGE_ADMIN_PASS}" raw PATCH /redfish/v1/Managers/bmc/NetworkProtocol --data \'{"IPMI": {"ProtocolEnabled": false}}\''
                )
            elif vendor == VendorType.NETAPP and f.rule_id == "STOR-001":
                lines.append(
                    'run_cmd ssh "${BMC_CHANGE_ADMIN_USER}@${BMC_HOST}" "volume snapshot-locking modify -vserver * -volume * -enabled true"'
                )
            elif vendor == VendorType.NETAPP and f.rule_id == "STOR-002":
                lines.append(
                    'run_cmd ssh "${BMC_CHANGE_ADMIN_USER}@${BMC_HOST}" "security multi-admin-verify modify -enabled true -required-approvers 2"'
                )
            elif vendor == VendorType.PURE_STORAGE and f.rule_id == "STOR-001":
                lines.append(
                    "# Open Pure Support / Multi-Party ticket to enable SafeMode eradication lock (minimum 7d-30d retention):\n"
                    'run_cmd ssh "${BMC_CHANGE_ADMIN_USER}@${BMC_HOST}" "purearray setattr --eradication-delay 14d"'
                )
            elif vendor == VendorType.BROADCOM_BROCADE and f.rule_id == "STOR-004":
                lines.append(
                    'run_cmd ssh "${BMC_CHANGE_ADMIN_USER}@${BMC_HOST}" "defzone --noaccess && cfgsave"'
                )
                lines.append(
                    'run_cmd ssh "${BMC_CHANGE_ADMIN_USER}@${BMC_HOST}" "secauthsecret --set && authutil --set -a dhchap"'
                )
            elif vendor == VendorType.BROADCOM_BROCADE and f.rule_id == "BMC-NET-002":
                lines.append(
                    'run_cmd ssh "${BMC_CHANGE_ADMIN_USER}@${BMC_HOST}" "snmpconfig --set snmpv3"'
                )
            elif vendor == VendorType.SEAGATE and f.rule_id == "STOR-005":
                lines.append(
                    'run_cmd ssh "${BMC_CHANGE_ADMIN_USER}@${BMC_HOST}" "set protocols debug disabled"'
                )
            elif vendor == VendorType.CISCO and f.rule_id == "NET-001":
                lines.append(
                    "# Apply Control Plane Policing (CoPP) policy-map on Cisco IOS-XE / NX-OS:\n"
                    'run_cmd ssh "${BMC_CHANGE_ADMIN_USER}@${BMC_HOST}" "configure terminal; control-plane; service-policy input COPP-MGMT-HARDENED; end"'
                )
            elif vendor == VendorType.ARISTA and f.rule_id == "NET-004":
                lines.append(
                    'run_cmd ssh "${BMC_CHANGE_ADMIN_USER}@${BMC_HOST}" "configure; management api gnmi; transport grpc MGMT-GNMI; ssl profile GNMI-MTLS-PROFILE; end"'
                )
            elif vendor == VendorType.JUNIPER and f.rule_id == "NET-001":
                lines.append(
                    'run_cmd ssh "${BMC_CHANGE_ADMIN_USER}@${BMC_HOST}" "configure; set interfaces lo0 unit 0 family inet filter input PROTECT-RE; commit check"'
                )
            elif vendor == VendorType.JUNIPER and f.rule_id == "BMC-AUTH-001":
                lines.append(
                    'run_cmd ssh "${BMC_CHANGE_ADMIN_USER}@${BMC_HOST}" "configure; set system services ssh root-login deny; commit check"'
                )
            elif vendor == VendorType.NOKIA and f.rule_id == "NET-001":
                lines.append(
                    'run_cmd ssh "${BMC_CHANGE_ADMIN_USER}@${BMC_HOST}" "enter candidate; set / system control-plane-traffic cpm-filter ipv4-filter default-action drop; commit stay"'
                )
            elif vendor == VendorType.NOKIA and f.rule_id == "NET-004":
                lines.append(
                    'run_cmd ssh "${BMC_CHANGE_ADMIN_USER}@${BMC_HOST}" "enter candidate; set / system grpc-server mgmt tls-profile GRPC-MTLS; commit stay"'
                )
            elif vendor == VendorType.EXTREME_NETWORKS and f.rule_id == "NET-001":
                lines.append(
                    'run_cmd ssh "${BMC_CHANGE_ADMIN_USER}@${BMC_HOST}" "configure dos-protect enable"'
                )
            elif vendor == VendorType.NVIDIA and f.rule_id == "NET-002":
                lines.append(
                    'run_cmd ssh "${BMC_CHANGE_ADMIN_USER}@${BMC_HOST}" "nv set vrf mgmt && nv config diff"'
                )
            elif vendor == VendorType.FORTINET and f.rule_id == "SEC-001":
                lines.append(
                    'run_cmd ssh "${BMC_CHANGE_ADMIN_USER}@${BMC_HOST}" "config system interface; edit wan1; unset allowaccess; next; end"'
                )
            elif vendor == VendorType.FORTINET and f.rule_id == "SEC-002":
                lines.append(
                    'run_cmd ssh "${BMC_CHANGE_ADMIN_USER}@${BMC_HOST}" "config system admin; edit admin; set trusthost1 10.200.0.0 255.255.255.0; next; end"'
                )
            elif vendor == VendorType.PALO_ALTO and f.rule_id == "SEC-002":
                lines.append(
                    'run_cmd ssh "${BMC_CHANGE_ADMIN_USER}@${BMC_HOST}" "configure; set deviceconfig system permitted-ip 10.200.0.0/24; commit validate"'
                )
            elif vendor == VendorType.PALO_ALTO and f.rule_id == "SEC-003":
                lines.append(
                    'run_cmd ssh "${BMC_CHANGE_ADMIN_USER}@${BMC_HOST}" "configure; set deviceconfig high-availability interface ha1 encryption enabled yes; commit validate"'
                )
            elif vendor == VendorType.CHECK_POINT and f.rule_id == "SEC-002":
                lines.append(
                    "run_cmd ssh \"${BMC_CHANGE_ADMIN_USER}@${BMC_HOST}\" \"clish -c 'add allowed-client host ipv4-address 10.200.0.10' -c 'save config'\""
                )
            elif vendor == VendorType.F5 and f.rule_id == "SEC-001":
                lines.append(
                    'run_cmd ssh "${BMC_CHANGE_ADMIN_USER}@${BMC_HOST}" "tmsh modify net self all allow-service none && tmsh save sys config"'
                )
            elif vendor == VendorType.F5 and f.rule_id == "SEC-005":
                lines.append(
                    "# Enable F5OS Secure LCD front-panel mode via RESTCONF:\n"
                    'run_cmd redfishtool -r "${BMC_HOST}" -u "${BMC_CHANGE_ADMIN_USER}" -p "${BMC_CHANGE_ADMIN_PASS}" raw PATCH /restconf/data/openconfig-platform:components/component=platform/f5-platform:config --data \'{"lcd-mode": "secure"}\''
                )
            else:
                lines.append(f"# Review & apply via {tool_name}: {f.remediation_recommendation}")
        return "\n".join(lines) + "\n"

    @staticmethod
    def _render_rollback_guidance(
        management_address: str,
        vendor: VendorType,
        rule_ids: list[str],
    ) -> str:
        restore_cmd = {
            VendorType.HPE_ILO: f"ilorest load -f backup_{management_address}.json --url https://{management_address}",
            VendorType.DELL_IDRAC: f"racadm -r {management_address} set -f backup_{management_address}.xml -t xml",
            VendorType.SUPERMICRO_BMC: f"sum -i {management_address} -c ChangeBmcCfg --file backup_{management_address}.xml",
            VendorType.LENOVO: f"OneCli config restore --redfish --file backup_{management_address}.txt --bmc <USER>:<PASS>@{management_address}",
            VendorType.NETAPP: f"ssh <ADMIN>@{management_address} 'system configuration recovery cluster -backup pre_hardening_backup'",
            VendorType.PURE_STORAGE: f"Review backup_{management_address}.txt and adjust non-locked settings via purearray/pureadmin CLI.",
            VendorType.BROADCOM_BROCADE: f"ssh <ADMIN>@{management_address} 'configdownload -all -p scp'",
            VendorType.JUNIPER: f"ssh <ADMIN>@{management_address} 'configure; rollback 1; commit'",
            VendorType.ARISTA: f"ssh <ADMIN>@{management_address} 'configure replace flash:pre_hardening.cfg'",
            VendorType.NOKIA: f"ssh <ADMIN>@{management_address} 'enter candidate; load factory/checkpoint pre_hardening.json; commit now'",
            VendorType.F5: f"ssh <ADMIN>@{management_address} 'tmsh load sys ucs pre_hardening.ucs no-license'",
            VendorType.PALO_ALTO: f"ssh <ADMIN>@{management_address} 'configure; load config from pre_hardening.xml; commit'",
            VendorType.FORTINET: f"Restore pre-change FortiOS backup file via execute restore config on {management_address}.",
            VendorType.CHECK_POINT: f"Revert Gaia snapshot via clish 'set snapshot revert pre_hardening' on {management_address}.",
            VendorType.IBM: f"Restore pre-change Redfish JSON snapshot or revert HMC mode via chhmc on {management_address}.",
        }.get(
            vendor,
            f"Apply inverse Redfish PATCH payloads from the pre-change JSON snapshot for {management_address}.",
        )
        return (
            f"1. Verify OOB management connectivity over HTTPS/Redfish immediately after applying changes ({len(rule_ids)} rule(s)).\n"
            f"2. If management access or monitoring integration regresses, restore the pre-change backup using:\n"
            f"   {restore_cmd}\n"
            "3. Re-run Blackwarden Edge Collector to verify configuration state and clear drift alerts."
        )
