"use client";

import React from "react";
import { useQuery } from "@tanstack/react-query";
import { AlertCircle, GitCompare, Sparkles } from "lucide-react";
import { useAppPreferences } from "@/components/providers";
import { Card, CardBody, CardHeader } from "@/components/ui/card";
import { SeverityBadge, SignalTypeBadge } from "@/components/ui/badge";
import { createBlackwardenClient } from "@/lib/api-client";
import { formatRelativeDate } from "@/lib/utils";

export default function DriftAndAnomaliesPage() {
  const { demoMode } = useAppPreferences();
  const client = createBlackwardenClient(demoMode);

  const { data: drifts = [] } = useQuery({
    queryKey: ["drift", demoMode],
    queryFn: () => client.listDriftReports(),
  });
  const { data: outliers = [] } = useQuery({
    queryKey: ["outliers", demoMode],
    queryFn: () => client.listMlOutliers(),
  });

  return (
    <div className="space-y-6">
      <div>
        <h1 className="text-2xl font-bold tracking-tight">Drift &amp; Peer-Group Anomalies</h1>
        <p className="mt-1 text-sm text-muted">
          Deterministic baseline configuration diffs strictly separated from explainable unsupervised
          ML peer-group and behavioral auth outliers.
        </p>
      </div>

      {/* Deterministic Configuration Drift */}
      <Card>
        <CardHeader
          title={`Deterministic Configuration Drift (${drifts.length} device(s))`}
          subtitle="Exact field-by-field diff against approved organizational security baselines"
          action={<GitCompare className="h-4 w-4 text-sky-500" />}
        />
        <CardBody className="space-y-5">
          {drifts.map((drift) => (
            <div key={drift.drift_id} className="rounded-lg border border-border bg-surface-elevated/40 p-4">
              <div className="flex flex-wrap items-center justify-between gap-2 pb-3">
                <div className="flex items-center gap-2">
                  <SignalTypeBadge kind="deterministic" />
                  <span className="font-mono text-sm font-semibold">
                    {drift.device_label ?? drift.device_id}
                  </span>
                </div>
                <span className="text-xs text-muted">
                  Detected {formatRelativeDate(drift.detected_at)}
                </span>
              </div>
              <div className="overflow-x-auto">
                <table className="w-full text-left text-xs">
                  <thead className="border-b border-border text-[11px] uppercase text-muted">
                    <tr>
                      <th className="py-2 pr-3">Control Path</th>
                      <th className="py-2 pr-3">Expected Baseline</th>
                      <th className="py-2 pr-3">Observed Value</th>
                      <th className="py-2 pr-3">Severity</th>
                      <th className="py-2">Rationale</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-border/60">
                    {drift.changes.map((c) => (
                      <tr key={c.field_path}>
                        <td className="py-2.5 pr-3 font-mono font-medium">{c.field_path}</td>
                        <td className="py-2.5 pr-3 font-mono text-emerald-600 dark:text-emerald-400">
                          {JSON.stringify(c.expected_value)}
                        </td>
                        <td className="py-2.5 pr-3 font-mono text-red-600 dark:text-red-400">
                          {JSON.stringify(c.observed_value)}
                        </td>
                        <td className="py-2.5 pr-3">
                          <SeverityBadge severity={c.severity} />
                        </td>
                        <td className="py-2.5 text-muted">{c.rationale}</td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            </div>
          ))}
        </CardBody>
      </Card>

      {/* Explainable ML Outliers */}
      <Card>
        <CardHeader
          title={`Explainable ML Outliers (${outliers.length})`}
          subtitle="IsolationForest + LOF peer-group divergence & RFC 5424 syslog behavioral bursts"
          action={<Sparkles className="h-4 w-4 text-purple-500" />}
        />
        <CardBody className="space-y-4">
          <div className="flex items-start gap-2.5 rounded-lg border border-purple-500/30 bg-purple-500/10 p-3.5 text-xs text-purple-900 dark:text-purple-200">
            <AlertCircle className="mt-0.5 h-4 w-4 shrink-0 text-purple-500" />
            <span>
              <strong>Analyst Integrity Notice:</strong> Statistical anomaly scores indicate
              deviation from peer hardware groups or historical authentication telemetry. They are
              triage signals and <strong>never represent confirmed compromises</strong>.
            </span>
          </div>

          <div className="grid gap-4 lg:grid-cols-2">
            {outliers.map((report) => (
              <div
                key={report.report_id}
                className="flex flex-col justify-between rounded-xl border border-border bg-surface-elevated/40 p-4"
              >
                <div className="space-y-3">
                  <div className="flex flex-wrap items-center justify-between gap-2">
                    <SignalTypeBadge kind="statistical_ml" />
                    <span className="font-mono text-sm font-bold text-purple-600 dark:text-purple-400">
                      {(report.anomaly_score * 100).toFixed(0)}% Outlier Score
                    </span>
                  </div>
                  <div>
                    <div className="font-mono text-sm font-semibold">
                      {report.device_label ?? report.device_id}
                    </div>
                    <div className="mt-0.5 text-xs text-muted">
                      Model: <span className="font-mono">{report.model_name}</span> (v
                      {report.model_version}) · Cohort: {report.peer_group_label} (n=
                      {report.peer_group_size})
                    </div>
                  </div>
                  <div className="space-y-2 pt-1">
                    <div className="text-[11px] font-semibold uppercase tracking-wider text-muted">
                      Contributing Security Indicators
                    </div>
                    {report.feature_attributions.map((attr) => (
                      <div key={attr.feature_name} className="space-y-1 text-xs">
                        <div className="flex items-center justify-between font-mono text-[11px]">
                          <span>{attr.feature_name}</span>
                          <span className="text-purple-500">
                            weight {(attr.contribution_score * 100).toFixed(0)}%
                          </span>
                        </div>
                        <div className="h-1.5 w-full overflow-hidden rounded-full bg-border">
                          <div
                            className="h-full rounded-full bg-purple-500"
                            style={{ width: `${Math.min(100, attr.contribution_score * 100)}%` }}
                          />
                        </div>
                        <p className="text-muted">{attr.explanation}</p>
                      </div>
                    ))}
                  </div>
                </div>
              </div>
            ))}
          </div>
        </CardBody>
      </Card>
    </div>
  );
}
