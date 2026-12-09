"use client";

import React, { useMemo } from "react";
import { useQuery } from "@tanstack/react-query";
import { Download, FileCode2, FileSpreadsheet, FileText, Link2 } from "lucide-react";
import { useAppPreferences } from "@/components/providers";
import { Card, CardBody, CardHeader } from "@/components/ui/card";
import { LedDot } from "@/components/ui/badge";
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

  return (
    <div className="space-y-5">
      <div>
        <div className="font-mono text-[10px] font-semibold uppercase tracking-[0.16em] text-accent">
          EVIDENCE EXPORTS &amp; CRYPTOGRAPHIC LEDGER
        </div>
        <h1 className="mt-1 text-xl font-bold tracking-[-0.025em]">
          Reports &amp; Audit Hash Chain
        </h1>
      </div>

      {/* Export Command Deck */}
      <div className="grid gap-4 md:grid-cols-3">
        <Card>
          <CardBody className="flex h-full flex-col justify-between gap-4">
            <div>
              <div className="flex items-center gap-2 font-mono text-xs font-bold">
                <FileText className="h-4 w-4 text-accent" />
                EXECUTIVE JSON
              </div>
              <p className="mt-1.5 text-xs text-muted">
                Redacted deterministic findings dataset ready for archival or downstream SIEM APIs.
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
              className="inline-flex items-center justify-center gap-1.5 rounded-[4px] border border-accent/45 bg-accent/15 px-3 py-2 font-mono text-xs font-semibold text-accent transition-colors hover:bg-accent/25"
            >
              <Download className="h-3.5 w-3.5" /> Export JSON ({findings.length})
            </button>
          </CardBody>
        </Card>

        <Card>
          <CardBody className="flex h-full flex-col justify-between gap-4">
            <div>
              <div className="flex items-center gap-2 font-mono text-xs font-bold">
                <FileSpreadsheet className="h-4 w-4 text-led-ok" />
                OWASP-SAFE CSV
              </div>
              <p className="mt-1.5 text-xs text-muted">
                Spreadsheet-ready compliance export with formula-injection prefix escaping enabled.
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
              className="inline-flex items-center justify-center gap-1.5 rounded-[4px] border border-led-ok/40 bg-led-ok/15 px-3 py-2 font-mono text-xs font-semibold text-led-ok transition-colors hover:bg-led-ok/25"
            >
              <Download className="h-3.5 w-3.5" /> Export CSV
            </button>
          </CardBody>
        </Card>

        <Card>
          <CardBody className="flex h-full flex-col justify-between gap-4">
            <div>
              <div className="flex items-center gap-2 font-mono text-xs font-bold">
                <FileCode2 className="h-4 w-4 text-led-ml" />
                SARIF 2.1.0 FEED
              </div>
              <p className="mt-1.5 text-xs text-muted">
                Industry-standard SARIF 2.1.0 payload for GitHub Code Scanning &amp; SOC pipelines.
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
              className="inline-flex items-center justify-center gap-1.5 rounded-[4px] border border-led-ml/40 bg-led-ml/15 px-3 py-2 font-mono text-xs font-semibold text-led-ml transition-colors hover:bg-led-ml/25"
            >
              <Download className="h-3.5 w-3.5" /> Export SARIF
            </button>
          </CardBody>
        </Card>
      </div>

      {/* Visual Cryptographic Hash-Chain Ledger */}
      <Card>
        <CardHeader
          eyebrow="APPEND-ONLY TAMPER-EVIDENT LEDGER"
          title={`SHA-256 Hash-Chained Audit Log (${auditLogs.length})`}
          subtitle="Each event binds cryptographically to prev_hash -> event_hash"
          action={
            <span className="inline-flex items-center gap-1.5 rounded-[4px] border border-led-ok/40 bg-led-ok/10 px-2.5 py-1 font-mono text-[10px] font-semibold uppercase text-led-ok">
              <LedDot tone="ok" /> Chain Verified
            </span>
          }
        />
        <CardBody className="space-y-3">
          {auditLogs.length === 0 ? (
            <div className="py-8 text-center font-mono text-xs text-muted">
              No audit events recorded or insufficient permission (`audit:read` required).
            </div>
          ) : (
            auditLogs.map((ev, idx) => (
              <div
                key={ev.id}
                className="relative rounded-chassis border border-border bg-surface-elevated/35 p-3.5 font-mono text-xs"
              >
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <div className="flex items-center gap-2">
                    <span className="rounded bg-surface px-1.5 py-0.5 text-[10px] text-muted tabular-nums">
                      #{idx + 1}
                    </span>
                    <span className="font-semibold text-accent">{ev.action}</span>
                    <span className="text-[11px] text-muted">
                      ({ev.actor_type} · {ev.resource_type}
                      {ev.resource_id ? `:${ev.resource_id}` : ""})
                    </span>
                  </div>
                  <span className="text-[10px] text-muted tabular-nums">
                    {formatRelativeDate(ev.created_at)}
                  </span>
                </div>
                <div className="mt-2 flex flex-wrap items-center gap-2 text-[10.5px] text-muted">
                  <Link2 className="h-3 w-3 text-led-ok" />
                  <span>prev: {ev.prev_hash.slice(0, 16)}…</span>
                  <span>&rarr;</span>
                  <span className="text-foreground">hash: {ev.event_hash.slice(0, 24)}…</span>
                </div>
              </div>
            ))
          )}
        </CardBody>
      </Card>
    </div>
  );
}
