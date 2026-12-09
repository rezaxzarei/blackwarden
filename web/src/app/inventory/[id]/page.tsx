"use client";

import React, { useMemo, useState } from "react";
import Link from "next/link";
import { useParams } from "next/navigation";
import { useQuery } from "@tanstack/react-query";
import { ArrowLeft, Cpu, Lock, ShieldAlert } from "lucide-react";
import { useAppPreferences } from "@/components/providers";
import { Card, CardBody, CardHeader } from "@/components/ui/card";
import { CompatibilityBadge, LedDot, SeverityBadge, SignalTypeBadge } from "@/components/ui/badge";
import { CodeViewer } from "@/components/ui/code-viewer";
import { createBlackwardenClient } from "@/lib/api-client";
import { formatRelativeDate, VENDOR_LABELS } from "@/lib/utils";

export default function DeviceSecurityProfilePage() {
  const params = useParams<{ id: string }>();
  const { apiBaseUrl, accessToken, isAuthenticated } = useAppPreferences();
  const client = useMemo(
    () => createBlackwardenClient({ baseUrl: apiBaseUrl, accessToken: accessToken ?? undefined }),
    [apiBaseUrl, accessToken]
  );
  const [activeTab, setActiveTab] = useState<"findings" | "outliers" | "remediation">("findings");

  const { data: server } = useQuery({
    queryKey: ["server", params.id, apiBaseUrl, accessToken],
    queryFn: () => client.getServer(params.id),
    enabled: isAuthenticated,
  });
  const { data: allFindings = [] } = useQuery({
    queryKey: ["findings", apiBaseUrl, accessToken],
    queryFn: () => client.listFindings(),
    enabled: isAuthenticated,
  });
  const { data: allOutliers = [] } = useQuery({
    queryKey: ["outliers", apiBaseUrl, accessToken],
    queryFn: () => client.listMlOutliers(),
    enabled: isAuthenticated,
  });
  const { data: allPlans = [] } = useQuery({
    queryKey: ["remediation-plans", apiBaseUrl, accessToken],
    queryFn: () => client.listRemediationPlans(),
    enabled: isAuthenticated,
  });

  if (!server) {
    return (
      <div className="space-y-4">
        <Link
          href="/inventory"
          className="inline-flex items-center gap-1.5 font-mono text-xs text-accent"
        >
          <ArrowLeft className="h-3.5 w-3.5" /> Back to Fleet Inventory
        </Link>
        <Card>
          <CardBody className="font-mono text-xs text-muted">
            Hardware controller profile not found.
          </CardBody>
        </Card>
      </div>
    );
  }

  const deviceFindings = allFindings.filter((f) => f.affected_device_id === server.id);
  const deviceOutliers = allOutliers.filter((o) => o.device_id === server.id);
  const devicePlan = allPlans.find((p) => p.server_id === server.id);
  const risk = server.latest_risk_score ?? 0;
  const hl = server.posture_highlights;

  return (
    <div className="space-y-5">
      <Link
        href="/inventory"
        className="inline-flex items-center gap-1.5 font-mono text-[11px] text-muted hover:text-accent"
      >
        <ArrowLeft className="h-3.5 w-3.5" /> Fleet Inventory
      </Link>

      {/* Hardware Bezel Header */}
      <div className="chassis-panel rack-grid-bg flex flex-wrap items-center justify-between gap-4 p-5">
        <div>
          <div className="flex flex-wrap items-center gap-2 font-mono text-[10px] uppercase tracking-[0.14em] text-muted">
            <LedDot
              tone={risk >= 65 ? "critical" : risk >= 35 ? "accent" : "ok"}
              pulse={risk >= 65}
            />
            <span>{server.enclave_name}</span>
            <span>·</span>
            <span>{VENDOR_LABELS[server.vendor]}</span>
            <span>·</span>
            <span>{server.hardware_generation}</span>
          </div>
          <div className="mt-1.5 flex flex-wrap items-center gap-2.5">
            <h1 className="font-mono text-xl font-bold tracking-tight">
              {server.hostname ?? server.management_address}
            </h1>
            <CompatibilityBadge tier={server.compatibility_tier} />
          </div>
          <p className="mt-1 font-mono text-xs text-muted tabular-nums">
            {server.management_address} · {server.server_model ?? "Bare-Metal Host"} · FW{" "}
            {server.firmware_version} · Assessed {formatRelativeDate(server.last_assessed_at)}
          </p>
        </div>

        <div className="rounded-chassis border border-border bg-surface px-4 py-2.5 text-right font-mono tabular-nums">
          <div className="text-[10px] uppercase tracking-[0.14em] text-muted">
            Deterministic Risk
          </div>
          <div
            className={`mt-0.5 text-2xl font-bold ${
              risk >= 65 ? "text-led-critical" : risk >= 35 ? "text-accent" : "text-led-ok"
            }`}
          >
            {risk.toFixed(1)} <span className="text-xs font-normal text-muted">/ 100</span>
          </div>
        </div>
      </div>

      {/* 3-Column Hardware Blueprint */}
      <div className="grid gap-4 lg:grid-cols-3">
        <Card>
          <CardHeader eyebrow="NORMALIZED SCHEMA" title="Canonical Security Controls" />
          <CardBody className="space-y-2.5 text-xs">
            <Row
              label="MFA Enforced"
              value={hl ? (hl.mfa_enforced ? "Enabled" : "Disabled") : "Pending"}
              warn={hl ? !hl.mfa_enforced : false}
            />
            <Row
              label="IPMI Cipher Suite 0"
              value={hl ? (hl.ipmi_cipher_zero ? "ENABLED (CRITICAL)" : "Disabled") : "Pending"}
              warn={Boolean(hl?.ipmi_cipher_zero)}
            />
            <Row
              label="Host-to-BMC (KCS)"
              value={hl?.kcs_policy ?? "Pending"}
              warn={hl?.kcs_policy === "unrestricted_open"}
            />
            <Row
              label="Remote Syslog"
              value={hl ? (hl.remote_syslog_enabled ? "Enabled" : "Disabled") : "Pending"}
              warn={hl ? !hl.remote_syslog_enabled : false}
            />
            <Row
              label="Firmware Lifecycle"
              value={server.firmware_eol ? "End of Life" : "Supported"}
              warn={Boolean(server.firmware_eol)}
            />
          </CardBody>
        </Card>

        <Card>
          <CardHeader
            eyebrow="SILICON & OEM PROFILE"
            title={`${VENDOR_LABELS[server.vendor]} Telemetry`}
            action={<Cpu className="h-4 w-4 text-accent" />}
          />
          <CardBody className="space-y-2.5 text-xs">
            {hl && Object.keys(hl.oem_details).length > 0 ? (
              Object.entries(hl.oem_details).map(([k, v]) => (
                <Row
                  key={k}
                  label={k}
                  value={typeof v === "boolean" ? (v ? "Enabled" : "Disabled") : String(v)}
                  warn={
                    v === false ||
                    String(v).toLowerCase().includes("allowall") ||
                    String(v).toLowerCase().includes("unrestricted")
                  }
                />
              ))
            ) : (
              <Row label="OEM Telemetry" value="Awaiting collector snapshot" />
            )}
          </CardBody>
        </Card>

        <Card>
          <CardHeader
            eyebrow="TRUST & CRYPTOGRAPHY"
            title="TLS & Leaf Certificate Pin"
            action={<Lock className="h-4 w-4 text-led-ok" />}
          />
          <CardBody className="space-y-2.5 text-xs">
            <Row
              label="TLS Policy"
              value={(server.tls_policy ?? "verify_strict").replaceAll("_", " ")}
            />
            <Row
              label="Protocols"
              value={hl?.tls_versions?.length ? hl.tls_versions.join(", ") : "Pending"}
            />
            <Row
              label="Issuer"
              value={
                hl
                  ? hl.cert_self_signed
                    ? "Self-Signed Factory"
                    : "Corporate PKI CA"
                  : "Pending"
              }
              warn={Boolean(hl?.cert_self_signed)}
            />
            <Row
              label="Expiry"
              value={
                hl && hl.cert_days_remaining !== null
                  ? `${hl.cert_days_remaining} days`
                  : "Pending"
              }
              warn={(hl?.cert_days_remaining ?? 999) <= 30}
            />
            {server.pinned_cert_sha256 && (
              <div className="pt-1">
                <div className="font-mono text-[10px] uppercase tracking-[0.1em] text-muted">
                  SHA-256 Leaf Pin
                </div>
                <div className="mt-1 break-all rounded-[4px] border border-border bg-surface-elevated/60 p-2 font-mono text-[10px]">
                  {server.pinned_cert_sha256}
                </div>
              </div>
            )}
          </CardBody>
        </Card>
      </div>

      {/* Tabbed Device Workbench */}
      <Card>
        <div className="flex flex-wrap items-center justify-between gap-2 border-b border-border px-4 py-2.5">
          <div className="flex items-center gap-1 font-mono text-xs">
            {(
              [
                ["findings", `Findings (${deviceFindings.length})`],
                ["outliers", `ML Outliers (${deviceOutliers.length})`],
                ["remediation", "Remediation-as-Code"],
              ] as const
            ).map(([key, label]) => (
              <button
                key={key}
                type="button"
                onClick={() => setActiveTab(key)}
                className={`rounded-[4px] px-3 py-1.5 font-medium transition-colors ${
                  activeTab === key
                    ? "bg-accent/15 text-accent"
                    : "text-muted hover:bg-surface-elevated hover:text-foreground"
                }`}
              >
                {label}
              </button>
            ))}
          </div>
          <ShieldAlert className="h-4 w-4 text-muted" />
        </div>

        <CardBody>
          {activeTab === "findings" && (
            <div className="divide-y divide-border">
              {deviceFindings.length === 0 ? (
                <p className="py-4 font-mono text-xs text-led-ok">
                  Zero active deterministic findings on this controller.
                </p>
              ) : (
                deviceFindings.map((f) => (
                  <div key={f.finding_id} className="space-y-1.5 py-3.5 first:pt-0 last:pb-0">
                    <div className="flex flex-wrap items-center gap-2">
                      <SeverityBadge severity={f.severity} />
                      <span className="font-mono text-xs font-semibold text-muted">
                        {f.rule_id}
                      </span>
                      <SignalTypeBadge kind="deterministic" />
                    </div>
                    <div className="text-sm font-semibold">{f.title}</div>
                    <p className="text-xs text-muted">{f.security_impact}</p>
                    <p className="text-xs text-led-ok">
                      <strong>Remediation:</strong> {f.remediation_recommendation}
                    </p>
                  </div>
                ))
              )}
            </div>
          )}

          {activeTab === "outliers" && (
            <div className="space-y-3">
              {deviceOutliers.length === 0 ? (
                <p className="py-4 font-mono text-xs text-muted">
                  No statistical peer-group or behavioral ML outliers recorded for this controller.
                </p>
              ) : (
                deviceOutliers.map((o) => (
                  <div
                    key={o.report_id}
                    className="rounded-chassis border border-led-ml/35 bg-led-ml/5 p-4 text-xs"
                  >
                    <div className="flex flex-wrap items-center justify-between gap-2">
                      <SignalTypeBadge kind="statistical_ml" />
                      <span className="font-mono font-bold text-led-ml tabular-nums">
                        {(o.anomaly_score * 100).toFixed(0)}% Divergence
                      </span>
                    </div>
                    <p className="mt-2 text-muted">{o.advisory_disclaimer}</p>
                    <ul className="mt-2 space-y-1">
                      {o.feature_attributions.map((a) => (
                        <li key={a.feature_name}>&bull; {a.explanation}</li>
                      ))}
                    </ul>
                  </div>
                ))
              )}
            </div>
          )}

          {activeTab === "remediation" && (
            <div>
              {devicePlan ? (
                <CodeViewer
                  title={`${devicePlan.title} [${devicePlan.artifact_format}]`}
                  filename={`remediate_${server.management_address}.${
                    devicePlan.artifact_format === "ansible_playbook" ? "yml" : "sh"
                  }`}
                  content={devicePlan.artifact_content}
                />
              ) : (
                <p className="py-4 font-mono text-xs text-muted">
                  No open remediation plan generated for this controller yet. Visit{" "}
                  <Link href="/hardening" className="text-accent underline">
                    Hardening &amp; Compliance
                  </Link>{" "}
                  for fleet-wide plans.
                </p>
              )}
            </div>
          )}
        </CardBody>
      </Card>
    </div>
  );
}

function Row({ label, value, warn = false }: { label: string; value: string; warn?: boolean }) {
  return (
    <div className="flex items-center justify-between gap-3 border-b border-border/60 pb-2 last:border-b-0 last:pb-0">
      <span className="text-muted">{label}</span>
      <span
        className={`font-mono font-medium tabular-nums ${
          warn ? "text-led-critical" : "text-foreground"
        }`}
      >
        {value}
      </span>
    </div>
  );
}
