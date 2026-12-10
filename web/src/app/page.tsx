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
import { ArrowUpRight, Cpu, Radio, Server, Sparkles } from "lucide-react";
import { useAppPreferences } from "@/components/providers";
import { BladeInspectorDrawer } from "@/components/blade-drawer";
import { Card, CardBody, CardHeader } from "@/components/ui/card";
import { LedDot, SeverityBadge, SignalTypeBadge } from "@/components/ui/badge";
import { createBlackwardenClient } from "@/lib/api-client";
import { DOMAIN_LABELS, VENDOR_LABELS } from "@/lib/utils";
import type { AssetDomain, ServerSummary, VendorType } from "@/lib/types";

function inferBladeHeight(server: ServerSummary): string {
  const model = (server.server_model ?? "").toLowerCase();
  if (model.includes("421") || model.includes("gpu")) return "4U";
  if (model.includes("380") || model.includes("r750")) return "2U";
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
        label: "Ring -3 Pivots & RoT",
        score: scale(countByPrefix(["BMC-HW-", "BMC-REM-"]), 28),
        color: "bg-led-critical",
      },
      {
        label: "Network & IPMI Exposure",
        score: scale(countByPrefix(["BMC-IPMI-", "BMC-NET-"]), 32),
        color: "bg-led-high",
      },
      {
        label: "Auth & Directory Binding",
        score: scale(countByPrefix(["BMC-AUTH-", "BMC-DIR-"]), 36),
        color: "bg-accent",
      },
      {
        label: "TLS & Cryptography",
        score: scale(countByPrefix(["BMC-TLS-", "BMC-SSH-"]), 34),
        color: "bg-accent",
      },
      {
        label: "Firmware Lifecycle / EOL",
        score: scale(countByPrefix(["BMC-FW-", "BMC-CVE-"]), 30),
        color: "bg-led-high",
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

  const criticalFindings = findings.filter((f) => f.severity === "critical").slice(0, 5);
  const flaggedOutliers = outliers.filter((o) => o.is_outlier);
  const postureScore = overview?.security_posture_score ?? 100;

  return (
    <div className="space-y-5">
      {/* Page Title Bar */}
      <div className="flex flex-wrap items-end justify-between gap-3">
        <div>
          <div className="font-mono text-[10px] font-semibold uppercase tracking-[0.16em] text-accent">
            RING -3 OUT-OF-BAND COMMAND
          </div>
          <h1 className="mt-1 text-xl font-bold tracking-[-0.025em] text-foreground">
            Bare-Metal Fleet Posture
          </h1>
        </div>
        <div className="flex flex-wrap items-center gap-2 font-mono text-[11px] tabular-nums">
          <span className="inline-flex items-center gap-1.5 rounded-[4px] border border-border bg-surface px-2.5 py-1 text-muted">
            <Radio className="h-3.5 w-3.5 text-led-ok" />
            {collectors.filter((c) => c.is_active).length} OOB Collector(s) Online
          </span>
          <span className="inline-flex items-center gap-1.5 rounded-[4px] border border-led-critical/35 bg-led-critical/10 px-2.5 py-1 font-semibold text-led-critical">
            <LedDot tone="critical" pulse={(overview?.critical_findings ?? 0) > 0} />
            {overview?.critical_findings ?? 0} Critical Faults
          </span>
          <span className="inline-flex items-center gap-1.5 rounded-[4px] border border-led-ml/35 bg-led-ml/10 px-2.5 py-1 font-semibold text-led-ml">
            <LedDot tone="ml" />
            {flaggedOutliers.length} ML Outliers
          </span>
        </div>
      </div>

      {/* HERO: Interactive Bare-Metal Rack Elevation + 5-Axis Posture Instrument */}
      <div className="grid gap-4 xl:grid-cols-12">
        <Card className="overflow-hidden xl:col-span-7">
          <CardHeader
            eyebrow="PHYSICAL RACK ELEVATION · CLICK ANY BLADE TO INSPECT"
            title={`Isolated OOB Enclaves (${enclaves.length} enclaves · ${servers.length} controllers)`}
            action={
              <Link
                href="/inventory"
                className="inline-flex items-center gap-1 font-mono text-[11px] font-medium text-accent hover:underline"
              >
                Full Inventory <ArrowUpRight className="h-3 w-3" />
              </Link>
            }
          />
          <div className="flex flex-wrap gap-1.5 border-b border-border bg-surface-elevated/30 px-4 py-2">
            {(
              [
                ["all", "All Hardware"],
                ["compute_bmc", "Compute / Ring -3"],
                ["storage_san", "Storage & SAN"],
                ["network_fabric", "Network Fabric"],
                ["security_adc", "Firewalls & ADCs"],
              ] as const
            ).map(([id, label]) => (
              <button
                key={id}
                type="button"
                onClick={() => setDomainFilter(id)}
                className={`rounded-[3px] border px-2 py-0.5 font-mono text-[10px] font-medium transition-colors ${
                  domainFilter === id
                    ? "border-accent bg-accent/15 text-accent"
                    : "border-border bg-surface text-muted hover:text-foreground"
                }`}
              >
                {label}
              </button>
            ))}
          </div>
          <div className="rack-grid-bg space-y-4 p-4">
            {enclaves.length === 0 ? (
              <div className="flex flex-col items-center justify-center rounded-[5px] border border-dashed border-border-strong bg-surface/90 px-6 py-12 text-center">
                <Server className="h-8 w-8 text-accent/70" />
                <h3 className="mt-3 font-mono text-sm font-semibold text-foreground">
                  No Physical Devices Registered
                </h3>
                <p className="mt-1.5 max-w-md text-xs text-muted">
                  Provision an Edge Collector or import a signed air-gapped snapshot bundle from
                  Fleet Inventory to harden Compute BMCs, Storage Arrays, Core Switches, and
                  Firewalls across all 20 supported vendors.
                </p>
                <div className="mt-4 flex flex-wrap items-center justify-center gap-2">
                  <Link
                    href="/inventory"
                    className="inline-flex items-center gap-1.5 rounded-[4px] bg-accent px-3.5 py-2 font-mono text-xs font-bold uppercase tracking-[0.06em] text-black hover:opacity-90"
                  >
                    Open Fleet Inventory <ArrowUpRight className="h-3.5 w-3.5" />
                  </Link>
                  <Link
                    href="/matrix"
                    className="inline-flex items-center gap-1.5 rounded-[4px] border border-border bg-surface-elevated px-3.5 py-2 font-mono text-xs font-semibold text-foreground hover:border-border-strong"
                  >
                    View 20-Vendor Matrix
                  </Link>
                </div>
              </div>
            ) : (
              enclaves.map(([enclaveName, blades]) => {
                return (
                  <div
                    key={enclaveName}
                    className="overflow-hidden rounded-[5px] border border-border-strong/70 bg-surface/95"
                  >
                    <div className="flex items-center justify-between border-b border-border bg-surface-elevated/80 px-3 py-1.5 font-mono text-[10px]">
                      <div className="flex items-center gap-2">
                        <LedDot tone="ok" />
                        <span className="font-semibold uppercase tracking-[0.12em] text-foreground">
                          {enclaveName}
                        </span>
                      </div>
                      <span className="text-muted tabular-nums">{blades.length} blade(s)</span>
                    </div>

                    <div className="divide-y divide-border/80">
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
                            className="group flex w-full flex-wrap items-center justify-between gap-3 px-3 py-2.5 text-left transition-colors duration-150 hover:bg-surface-elevated/80"
                          >
                            <div className="flex min-w-0 items-center gap-2.5">
                              <LedDot
                                tone={isCritical ? "critical" : isWarn ? "accent" : "ok"}
                                pulse={isCritical}
                              />
                              <span className="w-7 shrink-0 rounded-[3px] border border-border bg-canvas py-0.5 text-center font-mono text-[10px] font-semibold text-muted">
                                {inferBladeHeight(blade)}
                              </span>
                              <div className="min-w-0">
                                <div className="flex items-center gap-2">
                                  <span className="truncate font-mono text-xs font-semibold text-foreground group-hover:text-accent">
                                    {blade.hostname ?? blade.management_address}
                                  </span>
                                  <span className="hidden font-mono text-[10px] text-muted tabular-nums sm:inline">
                                    {blade.management_address}
                                  </span>
                                </div>
                                <div className="mt-0.5 font-mono text-[10px] text-muted">
                                  {DOMAIN_LABELS[blade.asset_domain ?? "compute_bmc"]} ·{" "}
                                  {VENDOR_LABELS[blade.vendor]} {blade.hardware_generation} · FW{" "}
                                  {blade.firmware_version}
                                  {blade.firmware_eol && (
                                    <span className="ml-1.5 text-led-critical">[EOL]</span>
                                  )}
                                </div>
                              </div>
                            </div>

                            <div className="flex items-center gap-3">
                              {hl && (
                                <div className="hidden items-center gap-1.5 font-mono text-[9.5px] md:flex">
                                  <HardwareChip
                                    label="C0"
                                    bad={hl.ipmi_cipher_zero}
                                    title="IPMI Cipher Suite 0"
                                  />
                                  <HardwareChip
                                    label="KCS"
                                    bad={hl.kcs_policy === "unrestricted_open"}
                                    title="Host-to-BMC KCS Interface"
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
                              <div className="flex w-20 items-center justify-end gap-2">
                                <div className="h-1.5 w-10 overflow-hidden rounded-full bg-border">
                                  <div
                                    className={
                                      isCritical
                                        ? "h-full bg-led-critical"
                                        : isWarn
                                          ? "h-full bg-accent"
                                          : "h-full bg-led-ok"
                                    }
                                    style={{ width: `${Math.min(100, risk)}%` }}
                                  />
                                </div>
                                <span
                                  className={`w-8 text-right font-mono text-xs font-bold tabular-nums ${
                                    isCritical
                                      ? "text-led-critical"
                                      : isWarn
                                        ? "text-accent"
                                        : "text-led-ok"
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
                );
              })
            )}
          </div>
        </Card>

        {/* Right Hero: Deterministic Posture Instrument */}
        <Card className="flex flex-col justify-between xl:col-span-5">
          <CardHeader
            eyebrow="DETERMINISTIC SCORING ENGINE"
            title="Fleet Security Posture Instrument"
            subtitle="Transparent weighted score strictly separated from ML outliers"
          />
          <CardBody className="flex flex-1 flex-col justify-between space-y-5">
            <div className="flex items-center justify-between gap-4 rounded-chassis border border-border bg-surface-elevated/40 p-4">
              <div>
                <div className="font-mono text-[10px] uppercase tracking-[0.14em] text-muted">
                  COMPOSITE POSTURE SCORE
                </div>
                <div className="mt-1 flex items-baseline gap-1.5 font-mono tabular-nums">
                  <span className="text-4xl font-bold tracking-tight text-foreground">
                    {postureScore.toFixed(1)}
                  </span>
                  <span className="text-sm text-muted">/ 100</span>
                </div>
                <div className="mt-1.5 font-mono text-[11px] text-muted">
                  {overview?.high_risk_devices ?? 0} of {overview?.total_servers ?? 0} controllers
                  above risk threshold (&ge; 50)
                </div>
              </div>

              <svg viewBox="0 0 88 88" className="h-20 w-20 shrink-0" aria-hidden="true">
                <circle
                  cx="44"
                  cy="44"
                  r="36"
                  fill="none"
                  stroke="rgb(var(--border))"
                  strokeWidth="7"
                />
                <circle
                  cx="44"
                  cy="44"
                  r="36"
                  fill="none"
                  stroke="rgb(var(--accent))"
                  strokeWidth="7"
                  strokeLinecap="butt"
                  strokeDasharray={`${(postureScore / 100) * 226.2} 226.2`}
                  transform="rotate(-90 44 44)"
                />
                <text
                  x="44"
                  y="48"
                  textAnchor="middle"
                  className="fill-foreground font-mono text-[13px] font-bold"
                >
                  {Math.round(postureScore)}%
                </text>
              </svg>
            </div>

            {/* 5-Axis Risk Telemetry */}
            <div className="space-y-3">
              <div className="font-mono text-[10px] font-semibold uppercase tracking-[0.14em] text-muted">
                5-Axis Attack Surface Breakdown
              </div>
              {riskAxes.map((axis) => (
                <div key={axis.label} className="space-y-1">
                  <div className="flex items-center justify-between text-xs">
                    <span className="text-foreground/90">{axis.label}</span>
                    <span className="font-mono text-[11px] font-semibold text-muted tabular-nums">
                      {axis.score} / 100
                    </span>
                  </div>
                  <div className="h-1.5 w-full overflow-hidden rounded-[2px] bg-border">
                    <div
                      className={`h-full ${axis.color} transition-all duration-200`}
                      style={{ width: `${axis.score}%` }}
                    />
                  </div>
                </div>
              ))}
            </div>

            <div className="grid grid-cols-3 divide-x divide-border rounded-chassis border border-border bg-surface-elevated/30 py-2.5 text-center font-mono tabular-nums">
              <div>
                <div className="text-base font-bold text-led-critical">
                  {overview?.critical_findings ?? 0}
                </div>
                <div className="text-[9.5px] uppercase tracking-[0.1em] text-muted">Critical</div>
              </div>
              <div>
                <div className="text-base font-bold text-led-high">
                  {overview?.high_findings ?? 0}
                </div>
                <div className="text-[9.5px] uppercase tracking-[0.1em] text-muted">High</div>
              </div>
              <div>
                <div className="text-base font-bold text-accent">
                  {overview?.kev_findings ?? 0}
                </div>
                <div className="text-[9.5px] uppercase tracking-[0.1em] text-muted">CISA KEV</div>
              </div>
            </div>
          </CardBody>
        </Card>
      </div>

      {/* Telemetry Charts Row */}
      <div className="grid gap-4 lg:grid-cols-12">
        <Card className="lg:col-span-6">
          <CardHeader
            eyebrow="SEVERITY DISTRIBUTION"
            title="Active Deterministic Findings by Severity"
            subtitle="Live breakdown across all ingested BMC snapshots"
          />
          <CardBody className="h-60">
            {findings.length === 0 ? (
              <div className="flex h-full items-center justify-center font-mono text-xs text-muted">
                No findings ingested yet.
              </div>
            ) : (
              <ResponsiveContainer width="100%" height="100%">
                <BarChart data={severityChartData} margin={{ top: 8, right: 12, left: -16, bottom: 0 }}>
                  <CartesianGrid strokeDasharray="2 4" stroke="rgba(135,144,162,0.18)" />
                  <XAxis
                    dataKey="severity"
                    tick={{ fontSize: 11, fontFamily: "var(--font-jetbrains-mono)" }}
                    stroke="#8790A2"
                  />
                  <YAxis
                    allowDecimals={false}
                    tick={{ fontSize: 11, fontFamily: "var(--font-jetbrains-mono)" }}
                    stroke="#8790A2"
                  />
                  <Tooltip
                    contentStyle={{
                      backgroundColor: "#101216",
                      borderColor: "#222631",
                      borderRadius: 6,
                      fontSize: 11,
                      fontFamily: "var(--font-jetbrains-mono)",
                    }}
                  />
                  <Bar dataKey="count" name="Findings" fill="#E5A93B" radius={[3, 3, 0, 0]} />
                </BarChart>
              </ResponsiveContainer>
            )}
          </CardBody>
        </Card>

        <Card className="lg:col-span-6">
          <CardHeader
            eyebrow="HARDWARE MIX"
            title="Controller Vendor Distribution"
            subtitle="Normalized DMTF Redfish & OEM profiles"
          />
          <CardBody className="h-60">
            {vendorChartData.length === 0 ? (
              <div className="flex h-full items-center justify-center font-mono text-xs text-muted">
                No controllers registered yet.
              </div>
            ) : (
              <ResponsiveContainer width="100%" height="100%">
                <BarChart data={vendorChartData} layout="vertical" margin={{ left: 10, right: 12 }}>
                  <CartesianGrid strokeDasharray="2 4" stroke="rgba(135,144,162,0.18)" />
                  <XAxis
                    type="number"
                    allowDecimals={false}
                    tick={{ fontSize: 11, fontFamily: "var(--font-jetbrains-mono)" }}
                    stroke="#8790A2"
                  />
                  <YAxis
                    type="category"
                    dataKey="vendor"
                    width={106}
                    tick={{ fontSize: 11, fontFamily: "var(--font-jetbrains-mono)" }}
                    stroke="#8790A2"
                  />
                  <Tooltip
                    contentStyle={{
                      backgroundColor: "#101216",
                      borderColor: "#222631",
                      borderRadius: 6,
                      fontSize: 11,
                      fontFamily: "var(--font-jetbrains-mono)",
                    }}
                  />
                  <Bar dataKey="count" name="Controllers" fill="#E5A93B" radius={[0, 3, 3, 0]} />
                </BarChart>
              </ResponsiveContainer>
            )}
          </CardBody>
        </Card>
      </div>

      {/* Deterministic Findings vs. Statistical ML Outliers */}
      <div className="grid gap-4 lg:grid-cols-2">
        <Card>
          <CardHeader
            eyebrow="DETERMINISTIC ENGINE"
            title="Priority Critical Findings"
            action={
              <Link href="/findings" className="font-mono text-[11px] text-accent hover:underline">
                Open Inspector &rarr;
              </Link>
            }
          />
          <div className="divide-y divide-border">
            {criticalFindings.length === 0 ? (
              <div className="px-4 py-8 text-center font-mono text-xs text-muted">
                No critical findings currently open.
              </div>
            ) : (
              criticalFindings.map((finding) => {
                const targetSrv = servers.find((s) => s.id === finding.affected_device_id);
                return (
                  <div
                    key={finding.finding_id}
                    className="flex items-start justify-between gap-3 px-4 py-3 transition-colors hover:bg-surface-elevated/40"
                  >
                    <div className="min-w-0">
                      <div className="flex flex-wrap items-center gap-2">
                        <SeverityBadge severity={finding.severity} />
                        <span className="font-mono text-[11px] font-semibold text-muted">
                          {finding.rule_id}
                        </span>
                        <SignalTypeBadge kind="deterministic" />
                      </div>
                      <div className="mt-1 text-xs font-semibold text-foreground">
                        {finding.title}
                      </div>
                      <div className="mt-0.5 font-mono text-[11px] text-muted tabular-nums">
                        Target: {finding.affected_address}
                      </div>
                    </div>
                    <button
                      type="button"
                      onClick={() => targetSrv && setSelectedBlade(targetSrv)}
                      className="shrink-0 rounded-[4px] border border-border bg-surface-elevated/60 px-2.5 py-1 font-mono text-[11px] text-foreground transition-colors hover:border-accent/50 hover:text-accent"
                    >
                      Inspect
                    </button>
                  </div>
                );
              })
            )}
          </div>
        </Card>

        <Card>
          <CardHeader
            eyebrow="UNSUPERVISED ANALYTICS · NON-CONFIRMED SIGNALS"
            title="Explainable ML Outliers"
            action={
              <Link href="/anomalies" className="font-mono text-[11px] text-led-ml hover:underline">
                Triage Queue &rarr;
              </Link>
            }
          />
          <div className="divide-y divide-border">
            {flaggedOutliers.length === 0 ? (
              <div className="px-4 py-8 text-center font-mono text-xs text-muted">
                No statistical peer-group outliers flagged.
              </div>
            ) : (
              flaggedOutliers.map((report) => (
                <div key={report.report_id} className="space-y-2 px-4 py-3.5">
                  <div className="flex flex-wrap items-center justify-between gap-2">
                    <SignalTypeBadge kind="statistical_ml" />
                    <span className="font-mono text-xs font-bold text-led-ml tabular-nums">
                      {(report.anomaly_score * 100).toFixed(0)}% Divergence
                    </span>
                  </div>
                  <div className="flex items-center gap-2 font-mono text-xs font-semibold text-foreground">
                    <Cpu className="h-3.5 w-3.5 text-led-ml" />
                    <span>{report.device_label ?? report.device_id}</span>
                  </div>
                  <ul className="space-y-1 text-xs text-muted">
                    {report.feature_attributions.slice(0, 2).map((attr) => (
                      <li key={attr.feature_name} className="flex items-start gap-1.5">
                        <Sparkles className="mt-0.5 h-3 w-3 shrink-0 text-led-ml" />
                        <span>{attr.explanation}</span>
                      </li>
                    ))}
                  </ul>
                </div>
              ))
            )}
          </div>
        </Card>
      </div>

      <BladeInspectorDrawer
        server={selectedBlade}
        findings={findings}
        onClose={() => setSelectedBlade(null)}
      />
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
      className={`rounded-[3px] border px-1.5 py-0.5 font-semibold ${
        bad
          ? "border-led-critical/45 bg-led-critical/15 text-led-critical"
          : ok
            ? "border-led-ok/35 bg-led-ok/10 text-led-ok"
            : "border-border bg-surface-elevated text-muted"
      }`}
    >
      {label}
    </span>
  );
}
