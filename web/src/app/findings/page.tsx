"use client";

import React, { useMemo, useState } from "react";
import Link from "next/link";
import { useQuery } from "@tanstack/react-query";
import { useAppPreferences } from "@/components/providers";
import { Card, CardBody, CardHeader } from "@/components/ui/card";
import { CompatibilityBadge, SeverityBadge, SignalTypeBadge } from "@/components/ui/badge";
import { createBlackwardenClient } from "@/lib/api-client";
import { severityWeight, VENDOR_LABELS } from "@/lib/utils";

export default function FindingsAndFirmwarePage() {
  const { demoMode } = useAppPreferences();
  const client = createBlackwardenClient(demoMode);
  const [tab, setTab] = useState<"findings" | "firmware">("findings");
  const [severityFilter, setSeverityFilter] = useState<string>("all");

  const { data: findings = [] } = useQuery({
    queryKey: ["findings", demoMode],
    queryFn: () => client.listFindings(),
  });
  const { data: servers = [] } = useQuery({
    queryKey: ["servers", demoMode],
    queryFn: () => client.listServers(),
  });

  const sortedFindings = useMemo(() => {
    return findings
      .filter((f) => severityFilter === "all" || f.severity === severityFilter)
      .sort((a, b) => severityWeight(b.severity) - severityWeight(a.severity));
  }, [findings, severityFilter]);

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-end justify-between gap-4">
        <div>
          <h1 className="text-2xl font-bold tracking-tight">
            Findings &amp; Vulnerability Intelligence
          </h1>
          <p className="mt-1 text-sm text-muted">
            Deduplicated deterministic security findings, CISA KEV / CVE matching, and firmware
            lifecycle status.
          </p>
        </div>

        <div className="inline-flex rounded-lg border border-border bg-surface p-1 text-xs">
          <button
            type="button"
            onClick={() => setTab("findings")}
            className={`rounded-md px-3 py-1.5 font-medium ${
              tab === "findings" ? "bg-sky-500/15 text-sky-500" : "text-muted hover:text-foreground"
            }`}
          >
            Security Findings ({findings.length})
          </button>
          <button
            type="button"
            onClick={() => setTab("firmware")}
            className={`rounded-md px-3 py-1.5 font-medium ${
              tab === "firmware" ? "bg-sky-500/15 text-sky-500" : "text-muted hover:text-foreground"
            }`}
          >
            Firmware &amp; EOL Matrix ({servers.length})
          </button>
        </div>
      </div>

      {tab === "findings" ? (
        <Card>
          <CardHeader
            title="Active Security Findings"
            subtitle="All evidence payloads are automatically scrubbed of credentials and session tokens"
            action={
              <select
                value={severityFilter}
                onChange={(e) => setSeverityFilter(e.target.value)}
                aria-label="Filter findings by severity"
                className="rounded-lg border border-border bg-surface-elevated px-2.5 py-1.5 text-xs"
              >
                <option value="all">All Severities</option>
                <option value="critical">Critical</option>
                <option value="high">High</option>
                <option value="medium">Medium</option>
                <option value="low">Low</option>
              </select>
            }
          />
          <CardBody className="divide-y divide-border p-0">
            {sortedFindings.map((f) => (
              <div key={f.finding_id} className="space-y-2 px-5 py-4">
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <div className="flex flex-wrap items-center gap-2">
                    <SeverityBadge severity={f.severity} />
                    <span className="font-mono text-xs font-semibold">{f.rule_id}</span>
                    <SignalTypeBadge kind="deterministic" />
                    {f.cve_id && (
                      <span className="rounded bg-rose-500/15 px-2 py-0.5 font-mono text-[11px] font-semibold text-rose-500">
                        {f.cve_id}
                      </span>
                    )}
                    {f.in_cisa_kev && (
                      <span className="rounded bg-red-600 px-2 py-0.5 text-[11px] font-bold text-white">
                        CISA KEV
                      </span>
                    )}
                  </div>
                  <Link
                    href={`/inventory/${f.affected_device_id}`}
                    className="font-mono text-xs text-sky-500 hover:underline"
                  >
                    {f.affected_address} &rarr;
                  </Link>
                </div>
                <div className="text-sm font-semibold text-foreground">{f.title}</div>
                <p className="text-xs text-muted">{f.security_impact}</p>
                <div className="flex flex-wrap items-center gap-2 pt-1 text-[11px] text-muted">
                  <span>Method: {f.detection_method}</span>
                  <span>·</span>
                  <span>Confidence: {(f.confidence_score * 100).toFixed(0)}%</span>
                  {f.compliance_mappings.map((c) => (
                    <span key={c} className="rounded border border-border bg-surface-elevated px-1.5 py-0.5 font-mono">
                      {c}
                    </span>
                  ))}
                </div>
              </div>
            ))}
          </CardBody>
        </Card>
      ) : (
        <Card>
          <CardHeader
            title="Firmware Intelligence & Hardware Lifecycle Matrix"
            subtitle="Honest compatibility classification decoupled from dynamic NVD/CISA KEV advisory feeds"
          />
          <div className="overflow-x-auto">
            <table className="w-full text-left text-xs">
              <thead className="border-b border-border bg-surface-elevated/60 text-[11px] uppercase tracking-wider text-muted">
                <tr>
                  <th className="px-5 py-3">Controller</th>
                  <th className="px-4 py-3">Vendor / Generation</th>
                  <th className="px-4 py-3">Firmware Version</th>
                  <th className="px-4 py-3">Lifecycle</th>
                  <th className="px-4 py-3">Compatibility Tier</th>
                  <th className="px-5 py-3">TLS Protocols</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-border">
                {servers.map((s) => (
                  <tr key={s.id} className="hover:bg-surface-elevated/40">
                    <td className="px-5 py-3.5 font-mono">{s.management_address}</td>
                    <td className="px-4 py-3.5">
                      {VENDOR_LABELS[s.vendor]} ({s.hardware_generation})
                    </td>
                    <td className="px-4 py-3.5 font-mono">{s.firmware_version}</td>
                    <td className="px-4 py-3.5">
                      {s.firmware_eol ? (
                        <span className="rounded bg-rose-500/15 px-2 py-0.5 font-semibold text-rose-500">
                          End of Life
                        </span>
                      ) : (
                        <span className="rounded bg-emerald-500/15 px-2 py-0.5 font-semibold text-emerald-600 dark:text-emerald-400">
                          Supported
                        </span>
                      )}
                    </td>
                    <td className="px-4 py-3.5">
                      <CompatibilityBadge tier={s.compatibility_tier} />
                    </td>
                    <td className="px-5 py-3.5 font-mono text-muted">
                      {s.posture_highlights.tls_versions.join(", ")}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </Card>
      )}
    </div>
  );
}
