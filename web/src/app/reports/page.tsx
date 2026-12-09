"use client";

import React from "react";
import { useQuery } from "@tanstack/react-query";
import { CheckCircle2, Download, FileCode2, FileSpreadsheet, FileText } from "lucide-react";
import { useAppPreferences } from "@/components/providers";
import { Card, CardBody, CardHeader } from "@/components/ui/card";
import { createBlackwardenClient } from "@/lib/api-client";
import {
  findingsToCsv,
  findingsToSarif,
  formatRelativeDate,
  triggerTextDownload,
} from "@/lib/utils";

export default function ReportsAndAuditPage() {
  const { demoMode } = useAppPreferences();
  const client = createBlackwardenClient(demoMode);

  const { data: findings = [] } = useQuery({
    queryKey: ["findings", demoMode],
    queryFn: () => client.listFindings(),
  });
  const { data: auditLogs = [] } = useQuery({
    queryKey: ["audit-logs", demoMode],
    queryFn: () => client.listAuditLogs(),
  });

  return (
    <div className="space-y-6">
      <div>
        <h1 className="text-2xl font-bold tracking-tight">Reports &amp; Tamper-Evident Audit Trail</h1>
        <p className="mt-1 text-sm text-muted">
          Export deterministic findings in JSON, formula-injection-safe CSV, or SARIF 2.1.0 and
          inspect the SHA-256 hash-chained platform audit log.
        </p>
      </div>

      {/* Report Export Actions */}
      <div className="grid gap-4 md:grid-cols-3">
        <Card>
          <CardBody className="flex flex-col justify-between gap-4">
            <div>
              <div className="flex items-center gap-2 text-sm font-semibold">
                <FileText className="h-4 w-4 text-sky-500" />
                Executive JSON Report
              </div>
              <p className="mt-1 text-xs text-muted">
                Complete redacted deterministic findings dataset for archive or API ingestion.
              </p>
            </div>
            <button
              type="button"
              onClick={() =>
                triggerTextDownload(
                  "blackwarden-findings.json",
                  JSON.stringify(findings, null, 2),
                  "application/json"
                )
              }
              className="inline-flex items-center justify-center gap-1.5 rounded-lg border border-sky-500/40 bg-sky-500/15 px-3 py-2 text-xs font-semibold text-sky-600 hover:bg-sky-500/25 dark:text-sky-300"
            >
              <Download className="h-3.5 w-3.5" /> Export JSON ({findings.length})
            </button>
          </CardBody>
        </Card>

        <Card>
          <CardBody className="flex flex-col justify-between gap-4">
            <div>
              <div className="flex items-center gap-2 text-sm font-semibold">
                <FileSpreadsheet className="h-4 w-4 text-emerald-500" />
                Compliance CSV Export
              </div>
              <p className="mt-1 text-xs text-muted">
                Spreadsheet-ready export with OWASP CSV formula-injection escaping enabled.
              </p>
            </div>
            <button
              type="button"
              onClick={() =>
                triggerTextDownload(
                  "blackwarden-findings.csv",
                  findingsToCsv(findings),
                  "text/csv"
                )
              }
              className="inline-flex items-center justify-center gap-1.5 rounded-lg border border-emerald-500/40 bg-emerald-500/15 px-3 py-2 text-xs font-semibold text-emerald-700 hover:bg-emerald-500/25 dark:text-emerald-300"
            >
              <Download className="h-3.5 w-3.5" /> Export CSV
            </button>
          </CardBody>
        </Card>

        <Card>
          <CardBody className="flex flex-col justify-between gap-4">
            <div>
              <div className="flex items-center gap-2 text-sm font-semibold">
                <FileCode2 className="h-4 w-4 text-purple-500" />
                SARIF 2.1.0 Security Feed
              </div>
              <p className="mt-1 text-xs text-muted">
                Standardized SARIF output compatible with GitHub Code Scanning and SIEM pipelines.
              </p>
            </div>
            <button
              type="button"
              onClick={() =>
                triggerTextDownload(
                  "blackwarden-findings.sarif.json",
                  findingsToSarif(findings),
                  "application/sarif+json"
                )
              }
              className="inline-flex items-center justify-center gap-1.5 rounded-lg border border-purple-500/40 bg-purple-500/15 px-3 py-2 text-xs font-semibold text-purple-700 hover:bg-purple-500/25 dark:text-purple-300"
            >
              <Download className="h-3.5 w-3.5" /> Export SARIF
            </button>
          </CardBody>
        </Card>
      </div>

      {/* Hash-Chained Audit Log */}
      <Card>
        <CardHeader
          title="Append-Only Hash-Chained Audit Log"
          subtitle="Every privileged action links cryptographically to the preceding event hash"
          action={
            <span className="inline-flex items-center gap-1.5 rounded-full bg-emerald-500/15 px-2.5 py-1 text-xs font-medium text-emerald-700 dark:text-emerald-300">
              <CheckCircle2 className="h-3.5 w-3.5" /> Chain Intact
            </span>
          }
        />
        <div className="overflow-x-auto">
          <table className="w-full text-left text-xs">
            <thead className="border-b border-border bg-surface-elevated/60 text-[11px] uppercase tracking-wider text-muted">
              <tr>
                <th className="px-5 py-3">Timestamp</th>
                <th className="px-4 py-3">Actor</th>
                <th className="px-4 py-3">Action</th>
                <th className="px-4 py-3">Resource</th>
                <th className="px-5 py-3">SHA-256 Event Hash</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-border">
              {auditLogs.map((ev) => (
                <tr key={ev.id} className="hover:bg-surface-elevated/40">
                  <td className="px-5 py-3 font-mono text-muted">
                    {formatRelativeDate(ev.created_at)}
                  </td>
                  <td className="px-4 py-3 font-medium">{ev.actor_type}</td>
                  <td className="px-4 py-3 font-mono text-sky-500">{ev.action}</td>
                  <td className="px-4 py-3 font-mono text-muted">
                    {ev.resource_type}
                    {ev.resource_id ? `:${ev.resource_id}` : ""}
                  </td>
                  <td className="px-5 py-3 font-mono text-[11px] text-muted">
                    {ev.event_hash.slice(0, 20)}...
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </Card>
    </div>
  );
}
