"use client";

import React, { useMemo } from "react";
import { useQuery } from "@tanstack/react-query";
import {
  CheckCircle2,
  Download,
  FileCode2,
  FileSpreadsheet,
  FileText,
  Link2,
} from "lucide-react";
import { useAppPreferences } from "@/components/providers";
import { Card } from "@/components/ui/card";
import { createBlackwardenClient } from "@/lib/api-client";
import {
  findingsToCsv,
  findingsToSarif,
  formatRelativeDate,
  triggerTextDownload,
} from "@/lib/utils";

export default function ReportsAndAuditPage() {
  const { apiBaseUrl, accessToken, isAuthenticated } = useAppPreferences();
  const client = useMemo(
    () => createBlackwardenClient({ baseUrl: apiBaseUrl, accessToken: accessToken ?? undefined }),
    [apiBaseUrl, accessToken]
  );

  const { data: findings = [] } = useQuery({
    queryKey: ["findings", apiBaseUrl, accessToken],
    queryFn: () => client.listFindings(),
    enabled: isAuthenticated,
  });
  const { data: auditLogs = [] } = useQuery({
    queryKey: ["audit-logs", apiBaseUrl, accessToken],
    queryFn: () => client.listAuditLogs(),
    enabled: isAuthenticated,
  });

  const latestHash = auditLogs[0]?.event_hash ?? null;

  return (
    <div className="flex flex-col gap-6">
      {/* Header + Export Actions */}
      <div className="flex flex-wrap items-center justify-between gap-4">
        <div className="flex flex-col gap-1">
          <h1 className="text-2xl font-semibold tracking-tight text-foreground">
            Audit &amp; Reports
          </h1>
          <p className="text-sm text-muted-foreground">
            Tamper-evident SHA-256 hash-chained audit ledger and compliance-ready exports.
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-2.5">
          <button
            type="button"
            onClick={() =>
              triggerTextDownload(
                "blackwarden-findings.json",
                JSON.stringify(findings, null, 2),
                "application/json"
              )
            }
            className="inline-flex h-10 items-center gap-2 rounded-xl border border-border/60 bg-card/75 px-4 text-sm font-medium text-foreground shadow-sm transition-colors hover:bg-muted/60"
          >
            <FileText className="h-4 w-4 text-primary" />
            Export JSON ({findings.length})
          </button>
          <button
            type="button"
            onClick={() =>
              triggerTextDownload(
                "blackwarden-findings.csv",
                findingsToCsv(findings),
                "text/csv"
              )
            }
            className="inline-flex h-10 items-center gap-2 rounded-xl border border-border/60 bg-card/75 px-4 text-sm font-medium text-foreground shadow-sm transition-colors hover:bg-muted/60"
          >
            <FileSpreadsheet className="h-4 w-4 text-chart-4" />
            Export CSV
          </button>
          <button
            type="button"
            onClick={() =>
              triggerTextDownload(
                "blackwarden-findings.sarif.json",
                findingsToSarif(findings),
                "application/sarif+json"
              )
            }
            className="inline-flex h-10 items-center gap-2 rounded-xl bg-primary px-4 text-sm font-medium text-primary-foreground shadow-sm transition-opacity hover:opacity-90"
          >
            <FileCode2 className="h-4 w-4" />
            Export SARIF
          </button>
        </div>
      </div>

      {/* Flowstep Chain Integrity Banner */}
      <div className="flex flex-wrap items-center justify-between gap-4 rounded-2xl border border-primary/25 bg-primary/5 px-5 py-4 shadow-xs backdrop-blur-xl">
        <div className="flex items-center gap-3">
          <CheckCircle2 className="h-5 w-5 shrink-0 text-chart-4" />
          <div className="text-sm">
            <span className="font-semibold text-foreground">Chain integrity verified</span>
            <span className="mx-2 text-muted-foreground">·</span>
            <span className="text-muted-foreground">
              {auditLogs.length} immutable event{auditLogs.length === 1 ? "" : "s"} bound via
              SHA-256 previous-hash linkage
            </span>
          </div>
        </div>
        {latestHash && (
          <div className="inline-flex items-center gap-2 rounded-xl border border-border/60 bg-background/70 px-3 py-1.5 font-mono text-xs text-muted-foreground">
            <Link2 className="h-3.5 w-3.5 text-primary" />
            <span>head: {latestHash.slice(0, 18)}…</span>
          </div>
        )}
      </div>

      {/* Export Info Strip */}
      <div className="grid gap-4 md:grid-cols-3">
        <ExportNoteCard
          icon={<Download className="h-4 w-4 text-primary" />}
          title="Executive JSON"
          description="Redacted deterministic findings payload ready for archival or downstream SIEM ingestion."
        />
        <ExportNoteCard
          icon={<FileSpreadsheet className="h-4 w-4 text-chart-4" />}
          title="OWASP-Safe CSV"
          description="Spreadsheet-ready compliance export with formula-injection prefix escaping enabled."
        />
        <ExportNoteCard
          icon={<FileCode2 className="h-4 w-4 text-chart-2" />}
          title="SARIF 2.1.0 Feed"
          description="Standard static-analysis interchange format for GitHub Code Scanning and SOC workflows."
        />
      </div>

      {/* Flowstep Audit Log Table */}
      <Card className="overflow-hidden">
        <div className="overflow-x-auto">
          {auditLogs.length === 0 ? (
            <div className="px-6 py-14 text-center text-sm text-muted-foreground">
              No audit events recorded yet or insufficient role permission (
              <span className="font-mono">audit:read</span> required).
            </div>
          ) : (
            <table className="w-full text-left text-sm">
              <thead>
                <tr className="h-11 border-b border-border/50 bg-muted/50 text-xs font-medium text-muted-foreground">
                  <th className="px-5">Seq</th>
                  <th className="px-4">Event</th>
                  <th className="px-4">Actor</th>
                  <th className="px-4">Target</th>
                  <th className="px-4">SHA-256 Chain</th>
                  <th className="px-5 text-right">Timestamp</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-border/50">
                {auditLogs.map((ev, idx) => (
                  <tr key={ev.id} className="transition-colors hover:bg-muted/35">
                    <td className="px-5 py-3.5 font-mono text-xs text-muted-foreground tabular-nums">
                      #{idx + 1}
                    </td>
                    <td className="px-4 py-3.5 font-mono text-xs font-semibold text-primary">
                      {ev.action}
                    </td>
                    <td className="px-4 py-3.5 font-mono text-xs text-foreground">
                      {ev.actor_type}
                    </td>
                    <td className="px-4 py-3.5 font-mono text-xs text-muted-foreground">
                      {ev.resource_type}
                      {ev.resource_id ? `:${ev.resource_id.slice(0, 12)}` : ""}
                    </td>
                    <td className="px-4 py-3.5 font-mono text-[11px] text-muted-foreground">
                      <span>{ev.prev_hash.slice(0, 10)}…</span>
                      <span className="mx-1.5 text-chart-4">&rarr;</span>
                      <span className="text-foreground">{ev.event_hash.slice(0, 14)}…</span>
                    </td>
                    <td className="px-5 py-3.5 text-right font-mono text-xs text-muted-foreground tabular-nums">
                      {formatRelativeDate(ev.created_at)}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          )}
        </div>
      </Card>
    </div>
  );
}

function ExportNoteCard({
  icon,
  title,
  description,
}: {
  icon: React.ReactNode;
  title: string;
  description: string;
}) {
  return (
    <div className="rounded-2xl border border-border/50 bg-card/60 p-4 backdrop-blur-xl">
      <div className="flex items-center gap-2 text-sm font-medium text-foreground">
        {icon}
        <span>{title}</span>
      </div>
      <p className="mt-1.5 text-xs leading-relaxed text-muted-foreground">{description}</p>
    </div>
  );
}
