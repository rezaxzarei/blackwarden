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
    <div className="space-y-5">
      <div>
        <div className="font-mono text-[10px] font-semibold uppercase tracking-[0.16em] text-accent">
          CONFIGURATION INTEGRITY &amp; STATISTICAL ANALYTICS
        </div>
        <h1 className="mt-1 text-xl font-bold tracking-[-0.025em]">
          Drift &amp; Peer-Group Anomalies
        </h1>
      </div>

      {/* Git-Style Deterministic Configuration Drift */}
      <Card>
        <CardHeader
          eyebrow="DETERMINISTIC BASELINE DIFF"
          title={`Configuration Drift (${drifts.length} controller(s))`}
          subtitle="Exact canonical field changes against approved security baselines"
          action={<GitCompare className="h-4 w-4 text-accent" />}
        />
        <CardBody className="space-y-4">
          {drifts.length === 0 ? (
            <div className="py-8 text-center font-mono text-xs text-muted">
              No configuration drift detected against approved baselines.
            </div>
          ) : (
            drifts.map((drift) => (
              <div
                key={drift.drift_id}
                className="overflow-hidden rounded-chassis border border-border bg-[#0B0D11] text-[#E5E9F0]"
              >
                <div className="flex flex-wrap items-center justify-between gap-2 border-b border-[#222631] bg-[#12151C] px-4 py-2.5">
                  <div className="flex items-center gap-2">
                    <SignalTypeBadge kind="deterministic" />
                    <span className="font-mono text-xs font-semibold">
                      {drift.device_label ?? drift.device_id}
                    </span>
                  </div>
                  <span className="font-mono text-[10px] text-[#8790A2] tabular-nums">
                    {formatRelativeDate(drift.detected_at)}
                  </span>
                </div>

                <div className="divide-y divide-[#1D212C] font-mono text-[11.5px]">
                  {drift.changes.map((c) => (
                    <div key={c.field_path} className="space-y-1 p-3.5">
                      <div className="flex flex-wrap items-center justify-between gap-2">
                        <span className="font-semibold text-accent">{c.field_path}</span>
                        <SeverityBadge severity={c.severity} />
                      </div>
                      <div className="rounded bg-led-ok/10 px-2.5 py-1 text-led-ok">
                        - expected: {JSON.stringify(c.expected_value)}
                      </div>
                      <div className="rounded bg-led-critical/10 px-2.5 py-1 text-led-critical">
                        + observed: {JSON.stringify(c.observed_value)}
                      </div>
                      <div className="pt-0.5 font-sans text-[11px] text-[#9BA4B5]">
                        {c.rationale}
                      </div>
                    </div>
                  ))}
                </div>
              </div>
            ))
          )}
        </CardBody>
      </Card>

      {/* Explainable ML Outliers */}
      <Card>
        <CardHeader
          eyebrow="UNSUPERVISED ISOLATION FOREST + LOF &amp; SYSLOG BEHAVIOR"
          title={`Explainable ML Outliers (${outliers.length})`}
          action={<Sparkles className="h-4 w-4 text-led-ml" />}
        />
        <CardBody className="space-y-4">
          <div className="flex items-start gap-2.5 rounded-chassis border border-led-ml/35 bg-led-ml/10 p-3 text-xs text-foreground">
            <AlertCircle className="mt-0.5 h-4 w-4 shrink-0 text-led-ml" />
            <span>
              <strong>Analyst Triage Boundary:</strong> Statistical outlier scores measure
              divergence from homogeneous hardware peer groups or historical auth telemetry. They
              are triage signals and <strong>never represent confirmed compromises</strong>.
            </span>
          </div>

          {outliers.length === 0 ? (
            <div className="py-8 text-center font-mono text-xs text-muted">
              No statistical peer-group outliers recorded yet. Ingest snapshots across a peer group
              of 3+ homogeneous controllers to compute Isolation Forest + LOF divergence.
            </div>
          ) : (
            <div className="grid gap-4 lg:grid-cols-2">
              {outliers.map((report) => (
                <div
                  key={report.report_id}
                  className="flex flex-col justify-between rounded-chassis border border-border bg-surface-elevated/35 p-4"
                >
                  <div className="space-y-3">
                    <div className="flex flex-wrap items-center justify-between gap-2">
                      <SignalTypeBadge kind="statistical_ml" />
                      <span className="font-mono text-sm font-bold text-led-ml tabular-nums">
                        {(report.anomaly_score * 100).toFixed(0)}% Score
                      </span>
                    </div>
                    <div>
                      <div className="font-mono text-sm font-semibold">
                        {report.device_label ?? report.device_id}
                      </div>
                      <div className="mt-0.5 font-mono text-[10.5px] text-muted">
                        {report.model_name} (v{report.model_version}) · Cohort:{" "}
                        {report.peer_group_label} (n={report.peer_group_size})
                      </div>
                    </div>
                    <div className="space-y-2.5 pt-1">
                      <div className="font-mono text-[10px] font-semibold uppercase tracking-[0.14em] text-muted">
                        Feature Contributions
                      </div>
                      {report.feature_attributions.map((attr) => (
                        <div key={attr.feature_name} className="space-y-1 text-xs">
                          <div className="flex items-center justify-between font-mono text-[11px]">
                            <span>{attr.feature_name}</span>
                            <span className="text-led-ml tabular-nums">
                              {(attr.contribution_score * 100).toFixed(0)}%
                            </span>
                          </div>
                          <div className="h-1.5 w-full overflow-hidden rounded-[2px] bg-border">
                            <div
                              className="h-full bg-led-ml"
                              style={{ width: `${Math.min(100, attr.contribution_score * 100)}%` }}
                            />
                          </div>
                          <p className="text-[11px] text-muted">{attr.explanation}</p>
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
    </div>
  );
}
