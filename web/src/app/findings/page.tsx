"use client";

import React, { useMemo, useState } from "react";
import Link from "next/link";
import { useQuery } from "@tanstack/react-query";
import { ArrowUpRight, Download, Search, ShieldCheck } from "lucide-react";
import { useAppPreferences } from "@/components/providers";
import { Card, CardBody, CardHeader } from "@/components/ui/card";
import { CompatibilityBadge, SeverityBadge, SignalTypeBadge } from "@/components/ui/badge";
import { createBlackwardenClient } from "@/lib/api-client";
import { severityWeight, triggerTextDownload, VENDOR_LABELS } from "@/lib/utils";

const SEVERITY_OPTIONS = ["all", "critical", "high", "medium", "low"] as const;

export default function FindingsAndFirmwarePage() {
  const { apiBaseUrl, accessToken, isAuthenticated } = useAppPreferences();
  const client = useMemo(
    () => createBlackwardenClient({ baseUrl: apiBaseUrl, accessToken: accessToken ?? undefined }),
    [apiBaseUrl, accessToken]
  );
  const [tab, setTab] = useState<"findings" | "firmware">("findings");
  const [severityFilter, setSeverityFilter] = useState<string>("all");
  const [searchQuery, setSearchQuery] = useState("");
  const [selectedId, setSelectedId] = useState<string | null>(null);

  const { data: findings = [] } = useQuery({
    queryKey: ["findings", apiBaseUrl, accessToken],
    queryFn: () => client.listFindings(),
    enabled: isAuthenticated,
  });
  const { data: servers = [] } = useQuery({
    queryKey: ["servers", apiBaseUrl, accessToken],
    queryFn: () => client.listServers(),
    enabled: isAuthenticated,
  });

  const sortedFindings = useMemo(() => {
    const q = searchQuery.trim().toLowerCase();
    return findings
      .filter((f) => {
        if (severityFilter !== "all" && f.severity !== severityFilter) return false;
        if (!q) return true;
        return (
          f.rule_id.toLowerCase().includes(q) ||
          f.title.toLowerCase().includes(q) ||
          f.affected_address.toLowerCase().includes(q) ||
          (f.cve_id ?? "").toLowerCase().includes(q)
        );
      })
      .sort((a, b) => severityWeight(b.severity) - severityWeight(a.severity));
  }, [findings, severityFilter, searchQuery]);

  const activeFinding =
    sortedFindings.find((f) => f.finding_id === selectedId) ?? sortedFindings[0] ?? null;

  const handleExportCsv = () => {
    const header = "rule_id,severity,asset,title,cve_id,confidence";
    const rows = sortedFindings.map((f) =>
      [
        f.rule_id,
        f.severity,
        f.affected_address,
        `"${f.title.replaceAll('"', '""')}"`,
        f.cve_id ?? "",
        (f.confidence_score * 100).toFixed(0),
      ].join(",")
    );
    triggerTextDownload(
      "blackwarden-findings.csv",
      [header, ...rows].join("\n"),
      "text/csv"
    );
  };

  return (
    <div className="flex flex-col gap-6">
      {/* Header */}
      <div className="flex flex-wrap items-center justify-between gap-4">
        <div className="flex flex-col gap-1">
          <h1 className="text-2xl font-semibold tracking-tight text-foreground">Findings</h1>
          <p className="text-sm text-muted-foreground">
            Deterministic policy detections, CVE advisories, and hardware firmware lifecycle.
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-3">
          <div className="flex items-center gap-1 rounded-xl border border-border/60 bg-muted/60 p-1">
            <button
              type="button"
              onClick={() => setTab("findings")}
              className={`rounded-lg px-3 py-1.5 text-xs font-medium transition-colors ${
                tab === "findings"
                  ? "bg-card text-foreground shadow-sm"
                  : "text-muted-foreground hover:text-foreground"
              }`}
            >
              Findings ({findings.length})
            </button>
            <button
              type="button"
              onClick={() => setTab("firmware")}
              className={`rounded-lg px-3 py-1.5 text-xs font-medium transition-colors ${
                tab === "firmware"
                  ? "bg-card text-foreground shadow-sm"
                  : "text-muted-foreground hover:text-foreground"
              }`}
            >
              Firmware &amp; EOL ({servers.length})
            </button>
          </div>

          <button
            type="button"
            onClick={handleExportCsv}
            disabled={sortedFindings.length === 0}
            className="inline-flex h-10 items-center gap-2 rounded-xl border border-border/60 bg-card/75 px-4 text-sm font-medium text-foreground shadow-sm transition-colors hover:bg-muted/60 disabled:opacity-50"
          >
            <Download className="h-4 w-4 text-muted-foreground" />
            Export CSV
          </button>
        </div>
      </div>

      {/* Deterministic Integrity Notice */}
      <div className="flex items-center gap-3 rounded-2xl border border-primary/25 bg-accent/25 px-5 py-3.5 text-sm shadow-xs backdrop-blur-xl">
        <ShieldCheck className="h-4 w-4 shrink-0 text-primary" />
        <p className="text-foreground">
          <strong className="font-semibold">Deterministic findings</strong> — Every detection below
          is verified by read-only policy checks against canonical device telemetry and strictly
          separated from statistical ML signals.
        </p>
      </div>

      {tab === "findings" ? (
        <>
          {/* Filter Bar */}
          <div className="flex flex-wrap items-center justify-between gap-3 rounded-2xl border border-border/50 bg-card/80 p-4 shadow-sm backdrop-blur-xl">
            <div className="flex flex-wrap items-center gap-1 rounded-xl border border-border/60 bg-muted/60 p-1">
              {SEVERITY_OPTIONS.map((sev) => (
                <button
                  key={sev}
                  type="button"
                  onClick={() => setSeverityFilter(sev)}
                  className={`rounded-lg px-3 py-1.5 text-xs font-medium capitalize transition-colors ${
                    severityFilter === sev
                      ? "bg-card text-foreground shadow-sm"
                      : "text-muted-foreground hover:text-foreground"
                  }`}
                >
                  {sev}
                </button>
              ))}
            </div>

            <div className="relative w-full sm:w-72">
              <Search className="pointer-events-none absolute left-3.5 top-3 h-4 w-4 text-muted-foreground" />
              <input
                type="search"
                value={searchQuery}
                onChange={(e) => setSearchQuery(e.target.value)}
                placeholder="Filter rule ID, CVE, or IP..."
                aria-label="Filter findings"
                className="h-10 w-full rounded-xl border border-border/50 bg-background/70 pl-10 pr-3.5 text-sm text-foreground placeholder:text-muted-foreground focus:border-primary focus:outline-none"
              />
            </div>
          </div>

          <div className="grid items-start gap-6 lg:grid-cols-12">
            {/* Master Findings List */}
            <Card className="overflow-hidden lg:col-span-5">
              <CardHeader title={`Active queue (${sortedFindings.length})`} />
              <div className="max-h-[640px] divide-y divide-border/50 overflow-y-auto">
                {sortedFindings.length === 0 ? (
                  <div className="px-6 py-12 text-center text-sm text-muted-foreground">
                    No deterministic findings match the current filter.
                  </div>
                ) : (
                  sortedFindings.map((f) => {
                    const isSelected = activeFinding?.finding_id === f.finding_id;
                    const isCrit = f.severity === "critical";
                    return (
                      <button
                        key={f.finding_id}
                        type="button"
                        onClick={() => setSelectedId(f.finding_id)}
                        className={`relative block w-full border-l-2 px-5 py-4 text-left transition-colors ${
                          isSelected
                            ? "border-l-primary bg-primary/10"
                            : isCrit
                              ? "border-l-transparent bg-destructive/5 hover:bg-destructive/10"
                              : "border-l-transparent hover:bg-muted/40"
                        }`}
                      >
                        <div className="flex items-center justify-between gap-2">
                          <div className="flex items-center gap-2">
                            <SeverityBadge severity={f.severity} />
                            <span className="font-mono text-xs font-medium text-muted-foreground">
                              {f.rule_id}
                            </span>
                          </div>
                          <span className="font-mono text-xs text-muted-foreground tabular-nums">
                            {f.affected_address}
                          </span>
                        </div>
                        <div className="mt-2 text-sm font-medium text-foreground">{f.title}</div>
                      </button>
                    );
                  })
                )}
              </div>
            </Card>

            {/* Detail Inspector */}
            <Card className="lg:col-span-7">
              {activeFinding ? (
                <>
                  <CardHeader
                    eyebrow={`${activeFinding.rule_id} · ${activeFinding.detection_method.toUpperCase()}`}
                    title={activeFinding.title}
                    action={
                      <Link
                        href={`/inventory/${activeFinding.affected_device_id}`}
                        className="inline-flex items-center gap-1.5 rounded-xl border border-primary/35 bg-primary/10 px-3 py-1.5 font-mono text-xs font-medium text-primary transition-colors hover:bg-primary/20"
                      >
                        {activeFinding.affected_address}
                        <ArrowUpRight className="h-3.5 w-3.5" />
                      </Link>
                    }
                  />
                  <CardBody className="space-y-5">
                    <div className="flex flex-wrap items-center gap-2.5">
                      <SeverityBadge severity={activeFinding.severity} />
                      <SignalTypeBadge kind="deterministic" />
                      {activeFinding.cve_id && (
                        <span className="rounded-lg border border-destructive/35 bg-destructive/10 px-2.5 py-0.5 font-mono text-xs font-semibold text-destructive">
                          {activeFinding.cve_id}
                        </span>
                      )}
                      <span className="font-mono text-xs text-muted-foreground tabular-nums">
                        Confidence: {(activeFinding.confidence_score * 100).toFixed(0)}%
                      </span>
                    </div>

                    <div className="space-y-1.5">
                      <h3 className="text-sm font-semibold text-foreground">What we found</h3>
                      <p className="text-sm leading-relaxed text-muted-foreground">
                        {activeFinding.security_impact}
                      </p>
                    </div>

                    <div className="rounded-2xl border border-chart-4/30 bg-chart-4/10 p-4">
                      <div className="text-xs font-semibold uppercase tracking-wider text-chart-4">
                        Recommended remediation
                      </div>
                      <p className="mt-1.5 text-sm leading-relaxed text-foreground">
                        {activeFinding.remediation_recommendation}
                      </p>
                    </div>

                    <div className="space-y-2">
                      <h3 className="text-sm font-semibold text-foreground">
                        Redacted telemetry evidence
                      </h3>
                      <pre className="overflow-x-auto rounded-2xl border border-border/60 bg-[oklch(0.14_0.015_275)] p-4 font-mono text-xs leading-relaxed text-[oklch(0.92_0.01_280)]">
                        {JSON.stringify(activeFinding.evidence, null, 2)}
                      </pre>
                    </div>

                    {activeFinding.compliance_mappings.length > 0 && (
                      <div className="space-y-2">
                        <h3 className="text-sm font-semibold text-foreground">
                          Compliance control mappings
                        </h3>
                        <div className="flex flex-wrap gap-2">
                          {activeFinding.compliance_mappings.map((c) => (
                            <span
                              key={c}
                              className="rounded-lg border border-border/60 bg-muted/60 px-2.5 py-1 font-mono text-xs text-foreground"
                            >
                              {c}
                            </span>
                          ))}
                        </div>
                      </div>
                    )}
                  </CardBody>
                </>
              ) : (
                <CardBody className="py-12 text-center text-sm text-muted-foreground">
                  Select a finding from the queue to inspect redacted telemetry evidence and
                  remediation guidance.
                </CardBody>
              )}
            </Card>
          </div>
        </>
      ) : (
        <Card className="overflow-hidden">
          <CardHeader
            title="Firmware intelligence & hardware EOL matrix"
            subtitle="Lifecycle status decoupled from dynamic NVD/CISA KEV feeds"
          />
          <div className="overflow-x-auto">
            {servers.length === 0 ? (
              <div className="px-6 py-12 text-center text-sm text-muted-foreground">
                No hardware assets registered yet.
              </div>
            ) : (
              <table className="w-full text-left text-sm">
                <thead>
                  <tr className="h-11 border-b border-border/50 bg-muted/50 text-xs font-medium text-muted-foreground">
                    <th className="px-5">Asset IP</th>
                    <th className="px-4">Vendor / Generation</th>
                    <th className="px-4">Firmware</th>
                    <th className="px-4">Lifecycle</th>
                    <th className="px-4">Compatibility</th>
                    <th className="px-5">TLS Versions</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-border/50">
                  {servers.map((s) => (
                    <tr key={s.id} className="transition-colors hover:bg-muted/35">
                      <td className="px-5 py-3.5 font-mono text-xs tabular-nums">
                        {s.management_address}
                      </td>
                      <td className="px-4 py-3.5">
                        {VENDOR_LABELS[s.vendor]} ({s.hardware_generation})
                      </td>
                      <td className="px-4 py-3.5 font-mono text-xs tabular-nums">
                        {s.firmware_version}
                      </td>
                      <td className="px-4 py-3.5 font-mono text-[10px]">
                        {s.firmware_eol ? (
                          <span className="rounded-lg bg-destructive/15 px-2 py-0.5 font-semibold text-destructive">
                            END OF LIFE
                          </span>
                        ) : (
                          <span className="rounded-lg bg-chart-4/15 px-2 py-0.5 font-semibold text-chart-4">
                            SUPPORTED
                          </span>
                        )}
                      </td>
                      <td className="px-4 py-3.5">
                        <CompatibilityBadge tier={s.compatibility_tier} />
                      </td>
                      <td className="px-5 py-3.5 font-mono text-xs text-muted-foreground">
                        {s.posture_highlights?.tls_versions?.length
                          ? s.posture_highlights.tls_versions.join(", ")
                          : "—"}
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            )}
          </div>
        </Card>
      )}
    </div>
  );
}
