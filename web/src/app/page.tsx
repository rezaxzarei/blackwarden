"use client";

import React, { useMemo, useState } from "react";
import Link from "next/link";
import { useQuery } from "@tanstack/react-query";
import {
  Bar,
  BarChart,
  CartesianGrid,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from "recharts";
import {
  AlertTriangle,
  ArrowUpRight,
  Cpu,
  Download,
  Server,
  Sparkles,
} from "lucide-react";
import { useAppPreferences } from "@/components/providers";
import { BladeInspectorDrawer } from "@/components/blade-drawer";
import { Card, CardBody, CardHeader } from "@/components/ui/card";
import { LedDot, SeverityBadge, SignalTypeBadge } from "@/components/ui/badge";
import { createBlackwardenClient } from "@/lib/api-client";
import { DOMAIN_LABELS, VENDOR_LABELS } from "@/lib/utils";
import type { AssetDomain, ServerSummary, VendorType } from "@/lib/types";

function inferBladeHeight(server: ServerSummary): string {
  const model = (server.server_model ?? "").toLowerCase();
  if (model.includes("421") || model.includes("gpu") || model.includes("dgx")) return "4U";
  if (model.includes("380") || model.includes("r750") || model.includes("storage")) return "2U";
  return "1U";
}

export default function ExecutiveOverviewPage() {
  const { apiBaseUrl, accessToken, isAuthenticated } = useAppPreferences();
  const client = useMemo(
    () => createBlackwardenClient({ baseUrl: apiBaseUrl, accessToken: accessToken ?? undefined }),
    [apiBaseUrl, accessToken]
  );
  const [selectedBlade, setSelectedBlade] = useState<ServerSummary | null>(null);
  const [domainFilter, setDomainFilter] = useState<AssetDomain | "all">("all");

  const { data: overview } = useQuery({
    queryKey: ["overview", apiBaseUrl, accessToken],
    queryFn: () => client.getOverview(),
    enabled: isAuthenticated,
  });
  const { data: servers = [] } = useQuery({
    queryKey: ["servers", apiBaseUrl, accessToken],
    queryFn: () => client.listServers(),
    enabled: isAuthenticated,
  });
  const { data: findings = [] } = useQuery({
    queryKey: ["findings", apiBaseUrl, accessToken],
    queryFn: () => client.listFindings(),
    enabled: isAuthenticated,
  });
  const { data: outliers = [] } = useQuery({
    queryKey: ["outliers", apiBaseUrl, accessToken],
    queryFn: () => client.listMlOutliers(),
    enabled: isAuthenticated,
  });
  const { data: collectors = [] } = useQuery({
    queryKey: ["collectors", apiBaseUrl, accessToken],
    queryFn: () => client.listCollectors(),
    enabled: isAuthenticated,
  });

  const enclaves = useMemo(() => {
    const map = new Map<string, ServerSummary[]>();
    for (const srv of servers) {
      const dom = srv.asset_domain ?? "compute_bmc";
      if (domainFilter !== "all" && dom !== domainFilter) continue;
      const list = map.get(srv.enclave_name) ?? [];
      list.push(srv);
      map.set(srv.enclave_name, list);
    }
    return Array.from(map.entries());
  }, [servers, domainFilter]);

  const riskAxes = useMemo(() => {
    const countByPrefix = (prefixes: string[]) =>
      findings.filter((f) => prefixes.some((p) => f.rule_id.startsWith(p))).length;
    const scale = (n: number, weight: number) => Math.min(100, n * weight);
    return [
      {
        label: "Ring -3 Pivots & Silicon RoT",
        score: scale(countByPrefix(["BMC-HW-", "BMC-REM-"]), 28),
        color: "bg-destructive",
      },
      {
        label: "Network, IPMI & Storage Exposure",
        score: scale(countByPrefix(["BMC-IPMI-", "BMC-NET-", "NET-", "STO-"]), 30),
        color: "bg-primary",
      },
      {
        label: "Auth, MFA & Directory Binding",
        score: scale(countByPrefix(["BMC-AUTH-", "BMC-DIR-", "SEC-"]), 32),
        color: "bg-chart-3",
      },
      {
        label: "TLS & Cryptographic Posture",
        score: scale(countByPrefix(["BMC-TLS-", "BMC-SSH-"]), 32),
        color: "bg-chart-2",
      },
      {
        label: "Firmware Lifecycle & Known CVEs",
        score: scale(countByPrefix(["BMC-FW-", "BMC-CVE-"]), 30),
        color: "bg-chart-5",
      },
    ];
  }, [findings]);

  const vendorChartData = Object.entries(overview?.vendor_distribution ?? {}).map(
    ([vendor, count]) => ({
      vendor: VENDOR_LABELS[vendor as VendorType] ?? vendor,
      count,
    })
  );

  const severityChartData = useMemo(() => {
    const counts = { Critical: 0, High: 0, Medium: 0, Low: 0 };
    for (const f of findings) {
      if (f.severity === "critical") counts.Critical += 1;
      else if (f.severity === "high") counts.High += 1;
      else if (f.severity === "medium") counts.Medium += 1;
      else if (f.severity === "low") counts.Low += 1;
    }
    return Object.entries(counts).map(([severity, count]) => ({ severity, count }));
  }, [findings]);

  const criticalFindings = findings.filter((f) => f.severity === "critical").slice(0, 6);
  const flaggedOutliers = outliers.filter((o) => o.is_outlier);
  const postureScore = overview?.security_posture_score ?? 100;
  const onlineCollectors = collectors.filter((c) => c.is_active).length;

  return (
    <div className="flex flex-col gap-6">
      {/* Page Title Header */}
      <div className="flex flex-wrap items-center justify-between gap-4">
        <div className="flex flex-col gap-1">
          <h1 className="text-2xl font-semibold tracking-tight text-foreground">Overview</h1>
          <p className="text-sm text-muted-foreground">
            Read-only security posture across Compute BMCs, Storage &amp; SAN, Network Fabric, and
            Firewalls.
          </p>
        </div>
        <Link
          href="/reports"
          className="inline-flex h-10 items-center gap-2 rounded-xl border border-border/60 bg-card/75 px-4 text-sm font-medium text-foreground shadow-sm transition-colors hover:bg-muted/60"
        >
          <Download className="h-4 w-4 text-muted-foreground" />
          Export report
        </Link>
      </div>

      {/* Attention Alert Strip (shown only when real critical findings or outliers exist) */}
      {((overview?.critical_findings ?? 0) > 0 || flaggedOutliers.length > 0) && (
        <div className="flex flex-wrap items-center justify-between gap-4 rounded-2xl border border-primary/30 bg-primary/10 px-5 py-4 shadow-sm backdrop-blur-xl">
          <div className="flex items-center gap-3 text-sm">
            <AlertTriangle className="h-5 w-5 shrink-0 text-primary" />
            <span className="text-foreground">
              <strong className="font-semibold">Attention required:</strong>{" "}
              {overview?.critical_findings ?? 0} verified critical finding(s) and{" "}
              {flaggedOutliers.length} statistical triage signal(s) detected across managed
              infrastructure.
            </span>
          </div>
          <Link
            href="/findings"
            className="text-sm font-medium text-primary underline-offset-4 hover:underline"
          >
            View findings &rarr;
          </Link>
        </div>
      )}

      {/* Flowstep 4-Column Divided KPI Strip */}
      <div className="grid grid-cols-2 divide-y divide-border/50 rounded-2xl border border-border/50 bg-card/70 shadow-sm backdrop-blur-xl lg:grid-cols-4 lg:divide-x lg:divide-y-0">
        <KpiSegment
          label="Managed assets"
          value={String(overview?.total_servers ?? servers.length)}
          sub={`${enclaves.length} active enclave(s)`}
        />
        <KpiSegment
          label="Open findings"
          value={String(findings.length)}
          sub={`${overview?.critical_findings ?? 0} critical · ${overview?.high_findings ?? 0} high`}
          highlight={(overview?.critical_findings ?? 0) > 0}
        />
        <KpiSegment
          label="Collectors online"
          value={String(onlineCollectors)}
          sub={`${collectors.length} registered edge agent(s)`}
        />
        <KpiSegment
          label="Posture score"
          value={`${Math.round(postureScore)} / 100`}
          sub={`${overview?.kev_findings ?? 0} CISA KEV advisories`}
        />
      </div>

      {/* Flowstep 5-Column Split: Security Posture (3) + Statistical Triage Signals (2) */}
      <div className="grid gap-6 lg:grid-cols-5">
        <Card className="lg:col-span-3">
          <CardHeader
            title="Security posture"
            subtitle="Deterministic weighted score strictly separated from ML outliers"
            action={
              <Link
                href="/matrix"
                className="inline-flex items-center gap-1 text-xs font-medium text-primary hover:underline"
              >
                20-Vendor Matrix <ArrowUpRight className="h-3.5 w-3.5" />
              </Link>
            }
          />
          <CardBody className="space-y-6">
            <div className="space-y-3">
              <div className="flex flex-wrap items-baseline justify-between gap-2">
                <div className="flex items-baseline gap-2 font-mono tabular-nums">
                  <span className="text-4xl font-semibold tracking-tight text-foreground">
                    {postureScore.toFixed(1)}
                  </span>
                  <span className="text-sm text-muted-foreground">/ 100</span>
                </div>
                <span className="text-xs text-muted-foreground">
                  {overview?.high_risk_devices ?? 0} of {overview?.total_servers ?? 0} assets above
                  risk threshold (&ge; 50)
                </span>
              </div>
              <div className="h-1.5 w-full overflow-hidden rounded-full bg-muted">
                <div
                  className="h-full rounded-full bg-primary transition-all duration-300"
                  style={{ width: `${Math.min(100, Math.max(0, postureScore))}%` }}
                />
              </div>
            </div>

            {/* 5-Axis Attack Surface Breakdown */}
            <div className="space-y-3 border-t border-border/50 pt-5">
              <div className="text-xs font-medium text-muted-foreground">
                Attack surface breakdown
              </div>
              {riskAxes.map((axis) => (
                <div key={axis.label} className="space-y-1.5">
                  <div className="flex items-center justify-between text-xs">
                    <span className="text-foreground/90">{axis.label}</span>
                    <span className="font-mono text-muted-foreground tabular-nums">
                      {axis.score} / 100
                    </span>
                  </div>
                  <div className="h-1.5 w-full overflow-hidden rounded-full bg-muted">
                    <div
                      className={`h-full rounded-full ${axis.color} transition-all duration-200`}
                      style={{ width: `${axis.score}%` }}
                    />
                  </div>
                </div>
              ))}
            </div>
          </CardBody>
        </Card>

        <Card className="flex flex-col lg:col-span-2">
          <CardHeader
            title="Triage signals"
            subtitle="Unsupervised peer-group divergence (non-confirmed)"
            action={<SignalTypeBadge kind="statistical_ml" />}
          />
          <div className="flex-1 divide-y divide-border/50">
            {flaggedOutliers.length === 0 ? (
              <div className="flex h-full flex-col items-center justify-center px-6 py-12 text-center">
                <Sparkles className="h-6 w-6 text-chart-2/70" />
                <p className="mt-3 text-sm font-medium text-foreground">
                  No statistical outliers flagged
                </p>
                <p className="mt-1 text-xs text-muted-foreground">
                  Peer-group Isolation Forest and LOF signals appear here when a device deviates
                  from its hardware cohort.
                </p>
              </div>
            ) : (
              flaggedOutliers.slice(0, 4).map((report) => (
                <div key={report.report_id} className="space-y-2 px-5 py-4">
                  <div className="flex items-center justify-between gap-2">
                    <div className="flex items-center gap-2 font-mono text-xs font-semibold text-foreground">
                      <Cpu className="h-3.5 w-3.5 text-chart-2" />
                      <span className="truncate">{report.device_label ?? report.device_id}</span>
                    </div>
                    <span className="font-mono text-xs font-semibold text-chart-2 tabular-nums">
                      {(report.anomaly_score * 100).toFixed(0)}%
                    </span>
                  </div>
                  <ul className="space-y-1 text-xs text-muted-foreground">
                    {report.feature_attributions.slice(0, 2).map((attr) => (
                      <li key={attr.feature_name} className="leading-relaxed">
                        &bull; {attr.explanation}
                      </li>
                    ))}
                  </ul>
                </div>
              ))
            )}
          </div>
          <div className="border-t border-border/50 px-5 py-3">
            <Link
              href="/anomalies"
              className="text-xs font-medium text-primary hover:underline"
            >
              Open drift &amp; triage queue &rarr;
            </Link>
          </div>
        </Card>
      </div>

      {/* Multi-Domain Physical Rack Elevation */}
      <Card className="overflow-hidden">
        <CardHeader
          title={`Infrastructure Enclaves (${enclaves.length} enclave${enclaves.length === 1 ? "" : "s"} · ${servers.length} asset${servers.length === 1 ? "" : "s"})`}
          subtitle="Click any hardware asset to open the live telemetry drawer"
          action={
            <div className="flex flex-wrap items-center gap-1 rounded-xl border border-border/60 bg-muted/60 p-1">
              {(
                [
                  ["all", "All"],
                  ["compute_bmc", "Compute"],
                  ["storage_san", "Storage & SAN"],
                  ["network_fabric", "Network"],
                  ["security_adc", "Firewalls & ADCs"],
                ] as const
              ).map(([id, label]) => (
                <button
                  key={id}
                  type="button"
                  onClick={() => setDomainFilter(id)}
                  className={`rounded-lg px-2.5 py-1 text-xs font-medium transition-colors ${
                    domainFilter === id
                      ? "bg-card text-foreground shadow-sm"
                      : "text-muted-foreground hover:text-foreground"
                  }`}
                >
                  {label}
                </button>
              ))}
            </div>
          }
        />

        <div className="rack-grid-bg space-y-4 p-5">
          {enclaves.length === 0 ? (
            <div className="flex flex-col items-center justify-center rounded-2xl border border-dashed border-border bg-card/85 px-6 py-14 text-center">
              <div className="flex h-12 w-12 items-center justify-center rounded-2xl bg-primary/10 text-primary">
                <Server className="h-6 w-6" />
              </div>
              <h3 className="mt-4 text-base font-semibold text-foreground">
                No physical assets registered yet
              </h3>
              <p className="mt-1.5 max-w-md text-sm text-muted-foreground">
                Register an Edge Collector or import a signed air-gapped snapshot bundle to begin
                read-only posture assessment across all 20 supported enterprise hardware vendors.
              </p>
              <div className="mt-5 flex flex-wrap items-center justify-center gap-3">
                <Link
                  href="/inventory"
                  className="inline-flex h-10 items-center gap-2 rounded-xl bg-primary px-4 text-sm font-medium text-primary-foreground shadow-sm transition-opacity hover:opacity-90"
                >
                  Open Assets <ArrowUpRight className="h-4 w-4" />
                </Link>
                <Link
                  href="/matrix"
                  className="inline-flex h-10 items-center gap-2 rounded-xl border border-border/60 bg-background/70 px-4 text-sm font-medium text-foreground transition-colors hover:bg-muted/60"
                >
                  Explore 20-Vendor Matrix
                </Link>
              </div>
            </div>
          ) : (
            enclaves.map(([enclaveName, blades]) => (
              <div
                key={enclaveName}
                className="overflow-hidden rounded-2xl border border-border/60 bg-card/90 shadow-xs"
              >
                <div className="flex items-center justify-between border-b border-border/50 bg-muted/40 px-4 py-2.5 text-xs">
                  <div className="flex items-center gap-2">
                    <LedDot tone="ok" />
                    <span className="font-mono font-semibold uppercase tracking-wider text-foreground">
                      {enclaveName}
                    </span>
                  </div>
                  <span className="font-mono text-muted-foreground tabular-nums">
                    {blades.length} asset(s)
                  </span>
                </div>

                <div className="divide-y divide-border/50">
                  {blades.map((blade) => {
                    const risk = blade.latest_risk_score ?? 0;
                    const hl = blade.posture_highlights;
                    const isCritical = risk >= 65 || Boolean(hl?.ipmi_cipher_zero);
                    const isWarn = risk >= 35 && !isCritical;
                    return (
                      <button
                        key={blade.id}
                        type="button"
                        onClick={() => setSelectedBlade(blade)}
                        className="group flex w-full flex-wrap items-center justify-between gap-3 px-4 py-3 text-left transition-colors hover:bg-muted/40"
                      >
                        <div className="flex min-w-0 items-center gap-3">
                          <LedDot
                            tone={isCritical ? "critical" : isWarn ? "high" : "ok"}
                            pulse={isCritical}
                          />
                          <span className="w-8 shrink-0 rounded-lg border border-border/60 bg-muted/60 py-0.5 text-center font-mono text-[10px] font-semibold text-muted-foreground">
                            {inferBladeHeight(blade)}
                          </span>
                          <div className="min-w-0">
                            <div className="flex items-center gap-2">
                              <span className="truncate font-mono text-sm font-medium text-foreground group-hover:text-primary">
                                {blade.hostname ?? blade.management_address}
                              </span>
                              <span className="hidden font-mono text-xs text-muted-foreground tabular-nums sm:inline">
                                {blade.management_address}
                              </span>
                            </div>
                            <div className="mt-0.5 text-xs text-muted-foreground">
                              {DOMAIN_LABELS[blade.asset_domain ?? "compute_bmc"]} ·{" "}
                              {VENDOR_LABELS[blade.vendor]} {blade.hardware_generation} · FW{" "}
                              <span className="font-mono">{blade.firmware_version}</span>
                              {blade.firmware_eol && (
                                <span className="ml-1.5 font-mono font-semibold text-destructive">
                                  [EOL]
                                </span>
                              )}
                            </div>
                          </div>
                        </div>

                        <div className="flex items-center gap-4">
                          {hl && (
                            <div className="hidden items-center gap-1.5 font-mono text-[10px] md:flex">
                              <HardwareChip
                                label="C0"
                                bad={hl.ipmi_cipher_zero}
                                title="IPMI Cipher Suite 0"
                              />
                              <HardwareChip
                                label="KCS"
                                bad={hl.kcs_policy === "unrestricted_open"}
                                title="Host-to-BMC KCS"
                              />
                              <HardwareChip
                                label="RoT"
                                bad={hl.silicon_rot_enabled === false}
                                ok={hl.silicon_rot_enabled === true}
                                title="Hardware Root of Trust"
                              />
                              <HardwareChip
                                label="TLS"
                                bad={hl.cert_self_signed || (hl.cert_days_remaining ?? 99) < 0}
                                ok={!hl.cert_self_signed}
                                title="TLS PKI Certificate"
                              />
                            </div>
                          )}
                          <div className="flex w-24 items-center justify-end gap-2.5">
                            <div className="h-1.5 w-12 overflow-hidden rounded-full bg-muted">
                              <div
                                className={
                                  isCritical
                                    ? "h-full rounded-full bg-destructive"
                                    : isWarn
                                      ? "h-full rounded-full bg-chart-3"
                                      : "h-full rounded-full bg-chart-4"
                                }
                                style={{ width: `${Math.min(100, risk)}%` }}
                              />
                            </div>
                            <span
                              className={`w-8 text-right font-mono text-xs font-semibold tabular-nums ${
                                isCritical
                                  ? "text-destructive"
                                  : isWarn
                                    ? "text-chart-3"
                                    : "text-chart-4"
                              }`}
                            >
                              {risk.toFixed(0)}
                            </span>
                          </div>
                        </div>
                      </button>
                    );
                  })}
                </div>
              </div>
            ))
          )}
        </div>
      </Card>

      {/* Telemetry Charts Row */}
      <div className="grid gap-6 lg:grid-cols-2">
        <Card>
          <CardHeader
            title="Findings by severity"
            subtitle="Deterministic policy evaluations across ingested snapshots"
          />
          <CardBody className="h-60">
            {findings.length === 0 ? (
              <div className="flex h-full items-center justify-center text-xs text-muted-foreground">
                No deterministic findings ingested yet.
              </div>
            ) : (
              <ResponsiveContainer width="100%" height="100%">
                <BarChart
                  data={severityChartData}
                  margin={{ top: 8, right: 12, left: -16, bottom: 0 }}
                >
                  <CartesianGrid strokeDasharray="3 3" stroke="oklch(0.5 0.01 275 / 15%)" />
                  <XAxis
                    dataKey="severity"
                    tick={{ fontSize: 11, fontFamily: "var(--font-jetbrains-mono)" }}
                    stroke="oklch(0.68 0.015 280)"
                  />
                  <YAxis
                    allowDecimals={false}
                    tick={{ fontSize: 11, fontFamily: "var(--font-jetbrains-mono)" }}
                    stroke="oklch(0.68 0.015 280)"
                  />
                  <Tooltip
                    contentStyle={{
                      backgroundColor: "oklch(0.205 0.018 275)",
                      borderColor: "oklch(0.35 0.018 275)",
                      borderRadius: 12,
                      fontSize: 12,
                    }}
                  />
                  <Bar
                    dataKey="count"
                    name="Findings"
                    fill="oklch(0.72 0.13 8)"
                    radius={[6, 6, 0, 0]}
                  />
                </BarChart>
              </ResponsiveContainer>
            )}
          </CardBody>
        </Card>

        <Card>
          <CardHeader
            title="Hardware vendor mix"
            subtitle="Normalized DMTF Redfish, REST, NETCONF & IPMI profiles"
          />
          <CardBody className="h-60">
            {vendorChartData.length === 0 ? (
              <div className="flex h-full items-center justify-center text-xs text-muted-foreground">
                No hardware assets registered yet.
              </div>
            ) : (
              <ResponsiveContainer width="100%" height="100%">
                <BarChart data={vendorChartData} layout="vertical" margin={{ left: 10, right: 12 }}>
                  <CartesianGrid strokeDasharray="3 3" stroke="oklch(0.5 0.01 275 / 15%)" />
                  <XAxis
                    type="number"
                    allowDecimals={false}
                    tick={{ fontSize: 11, fontFamily: "var(--font-jetbrains-mono)" }}
                    stroke="oklch(0.68 0.015 280)"
                  />
                  <YAxis
                    type="category"
                    dataKey="vendor"
                    width={110}
                    tick={{ fontSize: 11, fontFamily: "var(--font-jetbrains-mono)" }}
                    stroke="oklch(0.68 0.015 280)"
                  />
                  <Tooltip
                    contentStyle={{
                      backgroundColor: "oklch(0.205 0.018 275)",
                      borderColor: "oklch(0.35 0.018 275)",
                      borderRadius: 12,
                      fontSize: 12,
                    }}
                  />
                  <Bar
                    dataKey="count"
                    name="Assets"
                    fill="oklch(0.73 0.13 245)"
                    radius={[0, 6, 6, 0]}
                  />
                </BarChart>
              </ResponsiveContainer>
            )}
          </CardBody>
        </Card>
      </div>

      {/* Priority Critical Findings */}
      <Card>
        <CardHeader
          title="Priority critical findings"
          subtitle="Verified exposures requiring immediate review or Remediation-as-Code export"
          action={
            <Link href="/findings" className="text-xs font-medium text-primary hover:underline">
              Open findings inspector &rarr;
            </Link>
          }
        />
        <div className="divide-y divide-border/50">
          {criticalFindings.length === 0 ? (
            <div className="px-6 py-10 text-center text-xs text-muted-foreground">
              No critical findings currently open.
            </div>
          ) : (
            criticalFindings.map((finding) => {
              const targetSrv = servers.find((s) => s.id === finding.affected_device_id);
              return (
                <div
                  key={finding.finding_id}
                  className="flex flex-wrap items-center justify-between gap-4 bg-destructive/5 px-5 py-4 transition-colors hover:bg-destructive/10"
                >
                  <div className="min-w-0 space-y-1">
                    <div className="flex flex-wrap items-center gap-2">
                      <SeverityBadge severity={finding.severity} />
                      <span className="font-mono text-xs font-semibold text-muted-foreground">
                        {finding.rule_id}
                      </span>
                      <SignalTypeBadge kind="deterministic" />
                    </div>
                    <div className="text-sm font-medium text-foreground">{finding.title}</div>
                    <div className="font-mono text-xs text-muted-foreground tabular-nums">
                      Asset: {finding.affected_address}
                    </div>
                  </div>
                  <button
                    type="button"
                    onClick={() => targetSrv && setSelectedBlade(targetSrv)}
                    className="shrink-0 rounded-xl border border-border/60 bg-background/70 px-3.5 py-2 text-xs font-medium text-foreground shadow-xs transition-colors hover:border-primary/40 hover:text-primary"
                  >
                    Inspect asset
                  </button>
                </div>
              );
            })
          )}
        </div>
      </Card>

      <BladeInspectorDrawer
        server={selectedBlade}
        findings={findings}
        onClose={() => setSelectedBlade(null)}
      />
    </div>
  );
}

function KpiSegment({
  label,
  value,
  sub,
  highlight = false,
}: {
  label: string;
  value: string;
  sub: string;
  highlight?: boolean;
}) {
  return (
    <div className="flex flex-col gap-1 px-5 py-4">
      <span className="text-xs text-muted-foreground">{label}</span>
      <span
        className={`font-mono text-2xl font-semibold tracking-tight tabular-nums ${
          highlight ? "text-primary" : "text-foreground"
        }`}
      >
        {value}
      </span>
      <span className="text-xs text-muted-foreground">{sub}</span>
    </div>
  );
}

function HardwareChip({
  label,
  bad,
  ok,
  title,
}: {
  label: string;
  bad?: boolean;
  ok?: boolean;
  title: string;
}) {
  return (
    <span
      title={title}
      className={`rounded-md border px-1.5 py-0.5 font-semibold ${
        bad
          ? "border-destructive/40 bg-destructive/10 text-destructive"
          : ok
            ? "border-chart-4/35 bg-chart-4/10 text-chart-4"
            : "border-border/60 bg-muted/60 text-muted-foreground"
      }`}
    >
      {label}
    </span>
  );
}
