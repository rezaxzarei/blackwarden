"use client";

import React, { useMemo, useState } from "react";
import Link from "next/link";
import { useQuery } from "@tanstack/react-query";
import { ArrowUpRight } from "lucide-react";
import { useAppPreferences } from "@/components/providers";
import { Card, CardBody, CardHeader } from "@/components/ui/card";
import { CompatibilityBadge, SeverityBadge, SignalTypeBadge } from "@/components/ui/badge";
import { createBlackwardenClient } from "@/lib/api-client";
import { severityWeight, VENDOR_LABELS } from "@/lib/utils";

export default function FindingsAndFirmwarePage() {
  const { apiBaseUrl, accessToken, isAuthenticated } = useAppPreferences();
  const client = useMemo(
    () => createBlackwardenClient({ baseUrl: apiBaseUrl, accessToken: accessToken ?? undefined }),
    [apiBaseUrl, accessToken]
  );
  const [tab, setTab] = useState<"findings" | "firmware">("findings");
  const [severityFilter, setSeverityFilter] = useState<string>("all");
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
    return findings
      .filter((f) => severityFilter === "all" || f.severity === severityFilter)
      .sort((a, b) => severityWeight(b.severity) - severityWeight(a.severity));
  }, [findings, severityFilter]);

  const activeFinding =
    sortedFindings.find((f) => f.finding_id === selectedId) ?? sortedFindings[0] ?? null;

  return (
    <div className="space-y-5">
      <div className="flex flex-wrap items-end justify-between gap-4">
        <div>
          <div className="font-mono text-[10px] font-semibold uppercase tracking-[0.16em] text-accent">
            POLICY-AS-CODE &amp; VULNERABILITY INTELLIGENCE
          </div>
          <h1 className="mt-1 text-xl font-bold tracking-[-0.025em]">
            Findings &amp; Firmware Lifecycle
          </h1>
        </div>

        <div className="inline-flex rounded-[4px] border border-border bg-surface p-0.5 font-mono text-xs">
          <button
            type="button"
            onClick={() => setTab("findings")}
            className={`rounded-[3px] px-3 py-1.5 font-medium transition-colors ${
              tab === "findings"
                ? "bg-accent/15 text-accent"
                : "text-muted hover:text-foreground"
            }`}
          >
            Findings ({findings.length})
          </button>
          <button
            type="button"
            onClick={() => setTab("firmware")}
            className={`rounded-[3px] px-3 py-1.5 font-medium transition-colors ${
              tab === "firmware"
                ? "bg-accent/15 text-accent"
                : "text-muted hover:text-foreground"
            }`}
          >
            Firmware &amp; EOL ({servers.length})
          </button>
        </div>
      </div>

      {tab === "findings" ? (
        <div className="grid gap-4 lg:grid-cols-12">
          {/* Master List */}
          <Card className="overflow-hidden lg:col-span-5">
            <CardHeader
              eyebrow="DETERMINISTIC DETECTIONS"
              title={`Active Queue (${sortedFindings.length})`}
              action={
                <select
                  value={severityFilter}
                  onChange={(e) => setSeverityFilter(e.target.value)}
                  aria-label="Filter findings by severity"
                  className="rounded-[4px] border border-border bg-surface-elevated px-2 py-1 font-mono text-[11px]"
                >
                  <option value="all">All Severities</option>
                  <option value="critical">Critical</option>
                  <option value="high">High</option>
                  <option value="medium">Medium</option>
                  <option value="low">Low</option>
                </select>
              }
            />
            <div className="max-h-[600px] divide-y divide-border overflow-y-auto">
              {sortedFindings.length === 0 ? (
                <div className="px-4 py-10 text-center font-mono text-xs text-muted">
                  No deterministic findings recorded.
                </div>
              ) : (
                sortedFindings.map((f) => {
                  const isSelected = activeFinding?.finding_id === f.finding_id;
                  return (
                    <button
                      key={f.finding_id}
                      type="button"
                      onClick={() => setSelectedId(f.finding_id)}
                      className={`relative block w-full px-4 py-3 text-left transition-colors ${
                        isSelected ? "bg-surface-elevated" : "hover:bg-surface-elevated/50"
                      }`}
                    >
                      {isSelected && (
                        <span className="absolute inset-y-0 left-0 w-[3px] bg-accent" />
                      )}
                      <div className="flex items-center justify-between gap-2">
                        <div className="flex items-center gap-2">
                          <SeverityBadge severity={f.severity} />
                          <span className="font-mono text-[11px] font-semibold text-muted">
                            {f.rule_id}
                          </span>
                        </div>
                        <span className="font-mono text-[10px] text-muted tabular-nums">
                          {f.affected_address}
                        </span>
                      </div>
                      <div className="mt-1.5 text-xs font-semibold text-foreground">{f.title}</div>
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
                      className="inline-flex items-center gap-1 rounded-[4px] border border-accent/40 bg-accent/15 px-2.5 py-1 font-mono text-[11px] font-semibold text-accent hover:bg-accent/25"
                    >
                      {activeFinding.affected_address}
                      <ArrowUpRight className="h-3 w-3" />
                    </Link>
                  }
                />
                <CardBody className="space-y-4 text-xs">
                  <div className="flex flex-wrap items-center gap-2">
                    <SeverityBadge severity={activeFinding.severity} />
                    <SignalTypeBadge kind="deterministic" />
                    {activeFinding.cve_id && (
                      <span className="rounded-[4px] border border-led-critical/35 bg-led-critical/10 px-2 py-0.5 font-mono text-[10px] font-bold text-led-critical">
                        {activeFinding.cve_id}
                      </span>
                    )}
                    <span className="font-mono text-[11px] text-muted tabular-nums">
                      Confidence: {(activeFinding.confidence_score * 100).toFixed(0)}%
                    </span>
                  </div>

                  <div>
                    <div className="font-mono text-[10px] font-semibold uppercase tracking-[0.14em] text-muted">
                      Security Impact
                    </div>
                    <p className="mt-1 leading-relaxed text-foreground/90">
                      {activeFinding.security_impact}
                    </p>
                  </div>

                  <div className="rounded-chassis border border-led-ok/30 bg-led-ok/5 p-3.5">
                    <div className="font-mono text-[10px] font-semibold uppercase tracking-[0.14em] text-led-ok">
                      Remediation Recommendation
                    </div>
                    <p className="mt-1 leading-relaxed text-foreground">
                      {activeFinding.remediation_recommendation}
                    </p>
                  </div>

                  <div>
                    <div className="font-mono text-[10px] font-semibold uppercase tracking-[0.14em] text-muted">
                      Redacted Telemetry Evidence
                    </div>
                    <pre className="mt-1.5 overflow-x-auto rounded-chassis border border-border bg-[#0B0D11] p-3 font-mono text-[11px] text-[#DCE2EC]">
                      {JSON.stringify(activeFinding.evidence, null, 2)}
                    </pre>
                  </div>

                  {activeFinding.compliance_mappings.length > 0 && (
                    <div>
                      <div className="font-mono text-[10px] font-semibold uppercase tracking-[0.14em] text-muted">
                        Compliance Control Mappings
                      </div>
                      <div className="mt-1.5 flex flex-wrap gap-1.5">
                        {activeFinding.compliance_mappings.map((c) => (
                          <span
                            key={c}
                            className="rounded-[4px] border border-border bg-surface-elevated px-2 py-0.5 font-mono text-[10px]"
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
              <CardBody className="font-mono text-xs text-muted">
                No findings match the active severity filter.
              </CardBody>
            )}
          </Card>
        </div>
      ) : (
        <Card>
          <CardHeader
            eyebrow="REGISTRY & LIFECYCLE"
            title="Firmware Intelligence & Hardware EOL Matrix"
            subtitle="Honest capability tiers decoupled from dynamic NVD/CISA KEV feeds"
          />
          <div className="overflow-x-auto">
            {servers.length === 0 ? (
              <div className="px-4 py-10 text-center font-mono text-xs text-muted">
                No controllers registered yet.
              </div>
            ) : (
              <table className="w-full text-left text-xs">
                <thead className="border-b border-border bg-surface-elevated/80 font-mono text-[10px] uppercase tracking-[0.1em] text-muted">
                  <tr>
                    <th className="px-4 py-2.5">Controller</th>
                    <th className="px-3 py-2.5">Vendor / Gen</th>
                    <th className="px-3 py-2.5">Firmware</th>
                    <th className="px-3 py-2.5">Lifecycle</th>
                    <th className="px-3 py-2.5">Compatibility</th>
                    <th className="px-4 py-2.5">TLS Versions</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-border/80">
                  {servers.map((s) => (
                    <tr key={s.id} className="hover:bg-surface-elevated/40">
                      <td className="px-4 py-2.5 font-mono tabular-nums">
                        {s.management_address}
                      </td>
                      <td className="px-3 py-2.5">
                        {VENDOR_LABELS[s.vendor]} ({s.hardware_generation})
                      </td>
                      <td className="px-3 py-2.5 font-mono tabular-nums">{s.firmware_version}</td>
                      <td className="px-3 py-2.5 font-mono text-[10px]">
                        {s.firmware_eol ? (
                          <span className="rounded bg-led-critical/15 px-1.5 py-0.5 font-bold text-led-critical">
                            END OF LIFE
                          </span>
                        ) : (
                          <span className="rounded bg-led-ok/15 px-1.5 py-0.5 font-semibold text-led-ok">
                            SUPPORTED
                          </span>
                        )}
                      </td>
                      <td className="px-3 py-2.5">
                        <CompatibilityBadge tier={s.compatibility_tier} />
                      </td>
                      <td className="px-4 py-2.5 font-mono text-muted">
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
