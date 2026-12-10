import type {
  AssetDomain,
  CompatibilityTier,
  SecurityFinding,
  Severity,
  VendorType,
} from "@/lib/types";

export function cn(...classes: Array<string | false | null | undefined>): string {
  return classes.filter(Boolean).join(" ");
}

export const DOMAIN_LABELS: Record<AssetDomain, string> = {
  compute_bmc: "Compute / Ring -3",
  storage_san: "Storage & SAN",
  network_fabric: "Network Fabric",
  security_adc: "Firewalls & ADCs",
};

export const VENDOR_LABELS: Record<VendorType, string> = {
  hpe_ilo: "HPE iLO",
  dell_idrac: "Dell iDRAC",
  supermicro_bmc: "Supermicro BMC",
  openbmc: "OpenBMC",
  generic_redfish: "Generic Redfish",
  legacy_ipmi: "Legacy IPMI",
  dell_infra: "Dell Technologies",
  hpe_infra: "HPE Infrastructure",
  cisco: "Cisco",
  lenovo: "Lenovo",
  arista: "Arista Networks",
  nvidia: "NVIDIA",
  juniper: "Juniper Networks",
  huawei: "Huawei",
  ibm: "IBM",
  netapp: "NetApp",
  pure_storage: "Pure Storage",
  fortinet: "Fortinet",
  palo_alto: "Palo Alto Networks",
  broadcom_brocade: "Broadcom / Brocade",
  nokia: "Nokia",
  check_point: "Check Point",
  extreme_networks: "Extreme Networks",
  f5: "F5",
  seagate: "Seagate",
  unknown: "Unknown",
};

export const COMPATIBILITY_LABELS: Record<CompatibilityTier, string> = {
  fully_tested: "Fully Tested",
  partially_supported: "Partially Supported",
  experimental: "Experimental",
  unsupported: "Unsupported",
  end_of_life: "End of Life",
};

export function severityWeight(sev: Severity): number {
  switch (sev) {
    case "critical":
      return 5;
    case "high":
      return 4;
    case "medium":
      return 3;
    case "low":
      return 2;
    default:
      return 1;
  }
}

export function formatRelativeDate(iso: string | null): string {
  if (!iso) return "Never";
  const d = new Date(iso);
  if (Number.isNaN(d.getTime())) return iso;
  return d.toISOString().replace("T", " ").slice(0, 16) + " UTC";
}

/**
 * Convert deterministic findings into CSV for executive/SOC export.
 * Escapes formula-injection prefixes (=, +, -, @) per OWASP CSV export guidance.
 */
export function findingsToCsv(findings: SecurityFinding[]): string {
  const escapeCell = (raw: string): string => {
    const safe = /^[=+\-@]/.test(raw) ? `'${raw}` : raw;
    return `"${safe.replaceAll('"', '""')}"`;
  };
  const header = [
    "finding_id",
    "rule_id",
    "severity",
    "status",
    "affected_address",
    "detection_method",
    "cve_id",
    "in_cisa_kev",
    "title",
    "compliance_mappings",
  ].join(",");

  const rows = findings.map((f) =>
    [
      f.finding_id,
      f.rule_id,
      f.severity,
      f.status,
      f.affected_address,
      f.detection_method,
      f.cve_id ?? "",
      String(f.in_cisa_kev),
      f.title,
      f.compliance_mappings.join("; "),
    ]
      .map(escapeCell)
      .join(",")
  );
  return [header, ...rows].join("\n");
}

/**
 * Convert deterministic findings into SARIF 2.1.0 JSON for GitHub Security / SIEM ingestion.
 */
export function findingsToSarif(findings: SecurityFinding[]): string {
  const toSarifLevel = (sev: Severity): "error" | "warning" | "note" => {
    if (sev === "critical" || sev === "high") return "error";
    if (sev === "medium") return "warning";
    return "note";
  };

  const sarif = {
    $schema: "https://json.schemastore.org/sarif-2.1.0.json",
    version: "2.1.0",
    runs: [
      {
        tool: {
          driver: {
            name: "Blackwarden",
            version: "0.5.0",
            informationUri: "https://github.com/rezool/blackwarden",
          },
        },
        results: findings.map((f) => ({
          ruleId: f.rule_id,
          level: toSarifLevel(f.severity),
          message: {
            text: `${f.title} (${f.affected_address}): ${f.security_impact}`,
          },
          locations: [
            {
              logicalLocations: [
                {
                  name: f.affected_address,
                  kind: "bmc-controller",
                },
              ],
            },
          ],
          properties: {
            severity: f.severity,
            detection_method: f.detection_method,
            in_cisa_kev: f.in_cisa_kev,
            compliance_mappings: f.compliance_mappings,
          },
        })),
      },
    ],
  };
  return JSON.stringify(sarif, null, 2);
}

export function triggerTextDownload(filename: string, content: string, mimeType: string): void {
  const blob = new Blob([content], { type: mimeType });
  const url = URL.createObjectURL(blob);
  const anchor = document.createElement("a");
  anchor.href = url;
  anchor.download = filename;
  anchor.click();
  URL.revokeObjectURL(url);
}
