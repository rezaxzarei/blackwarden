"use client";

import React, { useMemo } from "react";
import { useQuery } from "@tanstack/react-query";
import { AlertCircle, GitCompare, Sparkles } from "lucide-react";
import { useAppPreferences } from "@/components/providers";
import { Card, CardBody, CardHeader } from "@/components/ui/card";
import { SeverityBadge, SignalTypeBadge } from "@/components/ui/badge";
import { createBlackwardenClient } from "@/lib/api-client";
import { formatRelativeDate } from "@/lib/utils";

export default function DriftAndAnomaliesPage() {
  const { apiBaseUrl, accessToken, isAuthenticated } = useAppPreferences();
  const client = useMemo(
    () => createBlackwardenClient({ baseUrl: apiBaseUrl, accessToken: accessToken ?? undefined }),
    [apiBaseUrl, accessToken]
  );

  const { data: drifts = [] } = useQuery({
    queryKey: ["drift", apiBaseUrl, accessToken],
    queryFn: () => client.listDriftReports(),
    enabled: isAuthenticated,
  });
  const { data: outliers = [] } = useQuery({
    queryKey: ["outliers", apiBaseUrl, accessToken],
    queryFn: () => client.listMlOutliers(),
    enabled: isAuthenticated,
  });

  return (
    <div className="flex flex-col gap-6">
      <div className="flex flex-col gap-1">
        <h1 className="text-2xl font-semibold tracking-tight text-foreground">
          Drift &amp; Anomalies
        </h1>
        <p className="text-sm text-muted-foreground">
          Baseline configuration diffs paired with explainable peer-group statistical triage.
        </p>
      </div>

      {/* Deterministic Baseline Configuration Drift */}
      <Card>
        <CardHeader
          title={`Configuration drift (${drifts.length} asset${drifts.length === 1 ? "" : "s"})`}
          subtitle="Exact canonical field changes against approved security baselines"
          action={<GitCompare className="h-4 w-4 text-primary" />}
        />
        <CardBody className="space-y-4">
          {drifts.length === 0 ? (
            <div className="py-10 text-center text-sm text-muted-foreground">
              No configuration drift detected against approved baselines.
            </div>
          ) : (
            drifts.map((drift) => (
              <div
                key={drift.drift_id}
                className="overflow-hidden rounded-2xl border border-border/60 bg-[oklch(0.14_0.015_275)] text-[oklch(0.92_0.01_280)]"
              >
                <div className="flex flex-wrap items-center justify-between gap-2 border-b border-white/10 bg-white/[0.03] px-4 py-3">
                  <div className="flex items-center gap-2.5">
                    <SignalTypeBadge kind="deterministic" />
                    <span className="font-mono text-xs font-semibold">
                      {drift.device_label ?? drift.device_id}
                    </span>
                  </div>
                  <span className="font-mono text-xs text-white/50 tabular-nums">
                    {formatRelativeDate(drift.detected_at)}
                  </span>
                </div>

                <div className="divide-y divide-white/[0.06] font-mono text-xs">
                  {drift.changes.map((c) => (
                    <div key={c.field_path} className="space-y-2 p-4">
                      <div className="flex flex-wrap items-center justify-between gap-2">
                        <span className="font-semibold text-primary">{c.field_path}</span>
                        <SeverityBadge severity={c.severity} />
                      </div>
                      <div className="rounded-lg bg-chart-4/15 px-3 py-1.5 text-chart-4">
                        - expected: {JSON.stringify(c.expected_value)}
                      </div>
                      <div className="rounded-lg bg-destructive/15 px-3 py-1.5 text-destructive">
                        + observed: {JSON.stringify(c.observed_value)}
                      </div>
                      <div className="pt-0.5 font-sans text-xs text-white/65">{c.rationale}</div>
                    </div>
                  ))}
                </div>
              </div>
            ))
          )}
        </CardBody>
      </Card>

      {/* Explainable ML Triage Outliers */}
      <Card>
        <CardHeader
          title={`Statistical peer-group outliers (${outliers.length})`}
          subtitle="Unsupervised Isolation Forest + Local Outlier Factor & syslog behavior analysis"
          action={<Sparkles className="h-4 w-4 text-chart-2" />}
        />
        <CardBody className="space-y-4">
          {outliers.length === 0 ? (
            <div className="py-10 text-center text-sm text-muted-foreground">
              No statistical peer-group outliers recorded yet. Ingest snapshots across a peer group
              of 3+ homogeneous devices to compute Isolation Forest + LOF divergence.
            </div>
          ) : (
            <div className="grid gap-4 lg:grid-cols-2">
              {outliers.map((report) => (
                <div
                  key={report.report_id}
                  className="flex flex-col justify-between rounded-2xl border border-border/60 bg-background/50 p-5"
                >
                  <div className="space-y-4">
                    <div className="flex flex-wrap items-center justify-between gap-2">
                      <SignalTypeBadge kind="statistical_ml" />
                      <span className="font-mono text-sm font-semibold text-chart-2 tabular-nums">
                        {(report.anomaly_score * 100).toFixed(0)}% Divergence
                      </span>
                    </div>
                    <div>
                      <div className="font-mono text-sm font-semibold text-foreground">
                        {report.device_label ?? report.device_id}
                      </div>
                      <div className="mt-1 font-mono text-xs text-muted-foreground">
                        {report.model_name} (v{report.model_version}) · Cohort:{" "}
                        {report.peer_group_label} (n={report.peer_group_size})
                      </div>
                    </div>
                    <div className="space-y-3 border-t border-border/50 pt-3">
                      <div className="text-xs font-medium text-muted-foreground">
                        Feature contributions
                      </div>
                      {report.feature_attributions.map((attr) => (
                        <div key={attr.feature_name} className="space-y-1.5 text-xs">
                          <div className="flex items-center justify-between font-mono">
                            <span className="text-foreground">{attr.feature_name}</span>
                            <span className="text-chart-2 tabular-nums">
                              {(attr.contribution_score * 100).toFixed(0)}%
                            </span>
                          </div>
                          <div className="h-1.5 w-full overflow-hidden rounded-full bg-muted">
                            <div
                              className="h-full rounded-full bg-chart-2"
                              style={{ width: `${Math.min(100, attr.contribution_score * 100)}%` }}
                            />
                          </div>
                          <p className="text-muted-foreground">{attr.explanation}</p>
                        </div>
                      ))}
                    </div>
                  </div>
                </div>
              ))}
            </div>
          )}
        </CardBody>
      </Card>

      {/* Analyst Triage Boundary Footer Strip */}
      <div className="flex items-start gap-3 rounded-xl border border-border/50 bg-muted/45 px-4 py-3 text-sm text-muted-foreground backdrop-blur-lg">
        <AlertCircle className="mt-0.5 h-4 w-4 shrink-0 text-chart-2" />
        <span>
          <strong className="font-medium text-foreground">Analyst triage boundary:</strong>{" "}
          Statistical outlier scores measure divergence from homogeneous hardware peer groups or
          historical auth telemetry. They are triage indicators and never represent confirmed
          compromises.
        </span>
      </div>
    </div>
  );
}
