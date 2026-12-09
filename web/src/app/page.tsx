"use client";

import React from "react";
import Link from "next/link";
import { useQuery } from "@tanstack/react-query";
import {
  Area,
  AreaChart,
  Bar,
  BarChart,
  CartesianGrid,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from "recharts";
import { AlertTriangle, CheckCircle2, Cpu, ShieldAlert, ShieldCheck, Sparkles } from "lucide-react";
import { useAppPreferences } from "@/components/providers";
import { Card, CardBody, CardHeader } from "@/components/ui/card";
import { SeverityBadge, SignalTypeBadge } from "@/components/ui/badge";
import { createBlackwardenClient } from "@/lib/api-client";
import { VENDOR_LABELS } from "@/lib/utils";
import type { VendorType } from "@/lib/types";

export default function ExecutiveOverviewPage() {
  const { demoMode } = useAppPreferences();
  const client = createBlackwardenClient(demoMode);

  const { data: overview } = useQuery({
    queryKey: ["overview", demoMode],
    queryFn: () => client.getOverview(),
  });
  const { data: trend = [] } = useQuery({
    queryKey: ["risk-trend", demoMode],
    queryFn: () => client.getRiskTrend(),
  });
  const { data: findings = [] } = useQuery({
    queryKey: ["findings", demoMode],
    queryFn: () => client.listFindings(),
  });
  const { data: outliers = [] } = useQuery({
    queryKey: ["outliers", demoMode],
    queryFn: () => client.listMlOutliers(),
  });
  const { data: collectors = [] } = useQuery({
    queryKey: ["collectors", demoMode],
    queryFn: () => client.listCollectors(),
  });

  const vendorChartData = Object.entries(overview?.vendor_distribution ?? {}).map(
    ([vendor, count]) => ({
      vendor: VENDOR_LABELS[vendor as VendorType] ?? vendor,
      count,
    })
  );

  const criticalFindings = findings.filter((f) => f.severity === "critical").slice(0, 5);
  const flaggedOutliers = outliers.filter((o) => o.is_outlier);

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-end justify-between gap-4">
        <div>
          <h1 className="text-2xl font-bold tracking-tight">Executive Security Overview</h1>
          <p className="mt-1 text-sm text-muted">
            Unified out-of-band BMC security posture across HPE iLO, Dell iDRAC, Supermicro, and
            OpenBMC enclaves.
          </p>
        </div>
        <div className="flex items-center gap-2 text-xs">
          <span className="inline-flex items-center gap-1.5 rounded-full border border-emerald-500/30 bg-emerald-500/10 px-3 py-1 font-medium text-emerald-700 dark:text-emerald-300">
            <CheckCircle2 className="h-3.5 w-3.5" />
            Audit Hash Chain: {overview?.audit_chain_valid ? "Verified" : "Check Required"}
          </span>
        </div>
      </div>

      {/* KPI Row */}
      <div className="grid gap-4 sm:grid-cols-2 xl:grid-cols-4">
        <Card className="soc-gradient-card">
          <CardBody>
            <div className="flex items-center justify-between text-xs font-medium text-muted">
              <span>Security Posture Score</span>
              <ShieldCheck className="h-4 w-4 text-sky-500" />
            </div>
            <div className="mt-2 flex items-baseline gap-2">
              <span className="text-3xl font-bold tracking-tight">
                {overview?.security_posture_score.toFixed(1) ?? "--"}
              </span>
              <span className="text-xs text-muted">/ 100</span>
            </div>
            <p className="mt-2 text-xs text-muted">
              Deterministic weighted score (0–100, higher is safer)
            </p>
          </CardBody>
        </Card>

        <Card className="soc-gradient-card">
          <CardBody>
            <div className="flex items-center justify-between text-xs font-medium text-muted">
              <span>Critical Security Findings</span>
              <ShieldAlert className="h-4 w-4 text-red-500" />
            </div>
            <div className="mt-2 text-3xl font-bold tracking-tight text-red-600 dark:text-red-400">
              {overview?.critical_findings ?? 0}
            </div>
            <p className="mt-2 text-xs text-muted">
              {overview?.high_findings ?? 0} High · {overview?.kev_findings ?? 0} CISA KEV matched
            </p>
          </CardBody>
        </Card>

        <Card className="soc-gradient-card">
          <CardBody>
            <div className="flex items-center justify-between text-xs font-medium text-muted">
              <span>High-Risk BMCs (&ge; 50)</span>
              <AlertTriangle className="h-4 w-4 text-amber-500" />
            </div>
            <div className="mt-2 flex items-baseline gap-2">
              <span className="text-3xl font-bold tracking-tight">
                {overview?.high_risk_devices ?? 0}
              </span>
              <span className="text-xs text-muted">of {overview?.total_servers ?? 0} servers</span>
            </div>
            <p className="mt-2 text-xs text-muted">
              {collectors.filter((c) => c.is_active).length} active OOB Edge Collectors
            </p>
          </CardBody>
        </Card>

        <Card className="soc-gradient-card">
          <CardBody>
            <div className="flex items-center justify-between text-xs font-medium text-muted">
              <span>Statistical ML Outliers</span>
              <Sparkles className="h-4 w-4 text-purple-500" />
            </div>
            <div className="mt-2 text-3xl font-bold tracking-tight text-purple-600 dark:text-purple-400">
              {flaggedOutliers.length}
            </div>
            <p className="mt-2 text-xs text-muted">
              Peer-group &amp; behavioral signals (analyst triage)
            </p>
          </CardBody>
        </Card>
      </div>

      {/* Charts Row */}
      <div className="grid gap-6 lg:grid-cols-3">
        <Card className="lg:col-span-2">
          <CardHeader
            title="Historical Security Posture & Finding Trend"
            subtitle="Deterministic posture score vs. open Critical/High findings over time"
          />
          <CardBody className="h-72">
            <ResponsiveContainer width="100%" height="100%">
              <AreaChart data={trend}>
                <defs>
                  <linearGradient id="postureGrad" x1="0" y1="0" x2="0" y2="1">
                    <stop offset="5%" stopColor="#0ea5e9" stopOpacity={0.35} />
                    <stop offset="95%" stopColor="#0ea5e9" stopOpacity={0} />
                  </linearGradient>
                </defs>
                <CartesianGrid strokeDasharray="3 3" stroke="rgba(148,163,184,0.18)" />
                <XAxis dataKey="date" tick={{ fontSize: 12 }} stroke="#94a3b8" />
                <YAxis tick={{ fontSize: 12 }} stroke="#94a3b8" domain={[0, 100]} />
                <Tooltip
                  contentStyle={{
                    backgroundColor: "#0f172a",
                    borderColor: "#334155",
                    borderRadius: 8,
                    fontSize: 12,
                  }}
                />
                <Area
                  type="monotone"
                  dataKey="posture_score"
                  name="Posture Score"
                  stroke="#0ea5e9"
                  strokeWidth={2}
                  fill="url(#postureGrad)"
                />
              </AreaChart>
            </ResponsiveContainer>
          </CardBody>
        </Card>

        <Card>
          <CardHeader
            title="Fleet Vendor Distribution"
            subtitle="Registered BMCs by normalized vendor profile"
          />
          <CardBody className="h-72">
            <ResponsiveContainer width="100%" height="100%">
              <BarChart data={vendorChartData} layout="vertical" margin={{ left: 12 }}>
                <CartesianGrid strokeDasharray="3 3" stroke="rgba(148,163,184,0.18)" />
                <XAxis type="number" allowDecimals={false} tick={{ fontSize: 12 }} stroke="#94a3b8" />
                <YAxis type="category" dataKey="vendor" width={105} tick={{ fontSize: 11 }} stroke="#94a3b8" />
                <Tooltip
                  contentStyle={{
                    backgroundColor: "#0f172a",
                    borderColor: "#334155",
                    borderRadius: 8,
                    fontSize: 12,
                  }}
                />
                <Bar dataKey="count" name="Servers" fill="#38bdf8" radius={[0, 6, 6, 0]} />
              </BarChart>
            </ResponsiveContainer>
          </CardBody>
        </Card>
      </div>

      {/* Priority Findings & ML Outliers Split */}
      <div className="grid gap-6 lg:grid-cols-2">
        <Card>
          <CardHeader
            title="Priority Critical Findings"
            subtitle="Deterministic rule & passive probe detections"
            action={
              <Link href="/findings" className="text-xs font-medium text-sky-500 hover:underline">
                View all &rarr;
              </Link>
            }
          />
          <CardBody className="divide-y divide-border p-0">
            {criticalFindings.map((finding) => (
              <div key={finding.finding_id} className="flex items-start justify-between gap-4 px-5 py-3.5">
                <div className="min-w-0">
                  <div className="flex flex-wrap items-center gap-2">
                    <SeverityBadge severity={finding.severity} />
                    <span className="font-mono text-xs text-muted">{finding.rule_id}</span>
                    <SignalTypeBadge kind="deterministic" />
                  </div>
                  <p className="mt-1.5 text-sm font-medium text-foreground">{finding.title}</p>
                  <p className="mt-0.5 font-mono text-xs text-muted">
                    Target: {finding.affected_address}
                  </p>
                </div>
                <Link
                  href={`/inventory/${finding.affected_device_id}`}
                  className="shrink-0 rounded-md border border-border px-2.5 py-1 text-xs font-medium hover:bg-surface-elevated"
                >
                  Inspect
                </Link>
              </div>
            ))}
          </CardBody>
        </Card>

        <Card>
          <CardHeader
            title="Explainable ML Outlier Highlights"
            subtitle="Statistical peer-group & behavioral deviations — NOT confirmed compromises"
            action={
              <Link href="/anomalies" className="text-xs font-medium text-sky-500 hover:underline">
                Triage all &rarr;
              </Link>
            }
          />
          <CardBody className="divide-y divide-border p-0">
            {flaggedOutliers.map((report) => (
              <div key={report.report_id} className="space-y-2 px-5 py-4">
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <SignalTypeBadge kind="statistical_ml" />
                  <span className="font-mono text-xs font-semibold text-purple-600 dark:text-purple-400">
                    Score {(report.anomaly_score * 100).toFixed(0)}%
                  </span>
                </div>
                <div className="flex items-center gap-2 text-sm font-medium">
                  <Cpu className="h-4 w-4 text-muted" />
                  <span>{report.device_label ?? report.device_id}</span>
                </div>
                <ul className="space-y-1 text-xs text-muted">
                  {report.feature_attributions.slice(0, 2).map((attr) => (
                    <li key={attr.feature_name}>&bull; {attr.explanation}</li>
                  ))}
                </ul>
              </div>
            ))}
          </CardBody>
        </Card>
      </div>
    </div>
  );
}
