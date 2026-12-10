"use client";

import React, { useMemo, useState } from "react";
import Link from "next/link";
import { useParams } from "next/navigation";
import { useQuery } from "@tanstack/react-query";
import { ArrowLeft, Cpu, Lock, ShieldCheck } from "lucide-react";
import { useAppPreferences } from "@/components/providers";
import { Card, CardBody, CardHeader } from "@/components/ui/card";
import { CompatibilityBadge, LedDot, SeverityBadge, SignalTypeBadge } from "@/components/ui/badge";
import { CodeViewer } from "@/components/ui/code-viewer";
import { createBlackwardenClient } from "@/lib/api-client";
import { DOMAIN_LABELS, formatRelativeDate, VENDOR_LABELS } from "@/lib/utils";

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
          className="inline-flex items-center gap-2 text-sm font-medium text-primary hover:underline"
        >
          <ArrowLeft className="h-4 w-4" /> Back to Assets
        </Link>
        <Card>
          <CardBody className="text-sm text-muted-foreground">
            Hardware asset profile not found.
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
    <div className="flex flex-col gap-6">
      <div className="flex items-center gap-2 text-sm text-muted-foreground">
        <Link href="/inventory" className="inline-flex items-center gap-1.5 hover:text-foreground">
          <ArrowLeft className="h-4 w-4" /> Assets
        </Link>
        <span>/</span>
        <span className="font-mono text-foreground">
          {server.hostname ?? server.management_address}
        </span>
      </div>

      {/* Hero Card */}
      <div className="flex flex-wrap items-center justify-between gap-4 rounded-2xl border border-border/60 bg-card/75 p-6 shadow-sm backdrop-blur-xl">
        <div className="space-y-1.5">
          <div className="flex flex-wrap items-center gap-2.5">
            <LedDot
              tone={risk >= 65 ? "critical" : risk >= 35 ? "high" : "ok"}
              pulse={risk >= 65}
            />
            <h1 className="font-mono text-2xl font-semibold tracking-tight text-foreground">
              {server.hostname ?? server.management_address}
            </h1>
            <CompatibilityBadge tier={server.compatibility_tier} />
          </div>
          <p className="text-sm text-muted-foreground">
            {VENDOR_LABELS[server.vendor]} {server.hardware_generation} ·{" "}
            {server.server_model ?? "Physical Infrastructure Controller"}
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-3">
          <Link
            href="/hardening"
            className="inline-flex h-10 items-center gap-2 rounded-xl border border-border/60 bg-background/70 px-4 text-sm font-medium text-foreground transition-colors hover:bg-muted/60"
          >
            <ShieldCheck className="h-4 w-4 text-primary" />
            Hardening policies
          </Link>
        </div>
      </div>

      {/* 5-Column Metadata Strip */}
      <div className="grid grid-cols-2 divide-y divide-border/50 rounded-2xl border border-border/60 bg-card/70 shadow-sm backdrop-blur-xl lg:grid-cols-5 lg:divide-x lg:divide-y-0">
        <MetaCell label="Management IP" value={server.management_address} mono />
        <MetaCell label="Domain" value={DOMAIN_LABELS[server.asset_domain ?? "compute_bmc"]} />
        <MetaCell
          label="Firmware"
          value={server.firmware_eol ? `${server.firmware_version} (EOL)` : server.firmware_version}
          mono
          warn={Boolean(server.firmware_eol)}
        />
        <MetaCell label="Enclave" value={server.enclave_name} mono />
        <MetaCell label="Last assessed" value={formatRelativeDate(server.last_assessed_at)} />
      </div>

      {/* Main 3-Column Split */}
      <div className="grid items-start gap-6 lg:grid-cols-3">
        {/* Left 2 Columns: Tabbed Findings / ML / Remediation */}
        <Card className="lg:col-span-2">
          <div className="flex flex-wrap items-center justify-between gap-3 border-b border-border/50 px-5 py-4">
            <div className="flex items-center gap-1 rounded-xl border border-border/60 bg-muted/60 p-1">
              {(
                [
                  ["findings", `Findings (${deviceFindings.length})`],
                  ["outliers", `Triage signals (${deviceOutliers.length})`],
                  ["remediation", "Remediation-as-Code"],
                ] as const
              ).map(([key, label]) => (
                <button
                  key={key}
                  type="button"
                  onClick={() => setActiveTab(key)}
                  className={`rounded-lg px-3 py-1.5 text-xs font-medium transition-colors ${
                    activeTab === key
                      ? "bg-card text-foreground shadow-sm"
                      : "text-muted-foreground hover:text-foreground"
                  }`}
                >
                  {label}
                </button>
              ))}
            </div>
          </div>

          <CardBody>
            {activeTab === "findings" && (
              <div className="divide-y divide-border/50">
                {deviceFindings.length === 0 ? (
                  <p className="py-6 text-center text-sm text-chart-4">
                    Zero active deterministic findings on this asset.
                  </p>
                ) : (
                  deviceFindings.map((f) => (
                    <div key={f.finding_id} className="space-y-2 py-4 first:pt-0 last:pb-0">
                      <div className="flex flex-wrap items-center gap-2">
                        <SeverityBadge severity={f.severity} />
                        <span className="font-mono text-xs font-semibold text-muted-foreground">
                          {f.rule_id}
                        </span>
                        <SignalTypeBadge kind="deterministic" />
                      </div>
                      <div className="text-sm font-semibold text-foreground">{f.title}</div>
                      <p className="text-xs leading-relaxed text-muted-foreground">
                        {f.security_impact}
                      </p>
                      <p className="text-xs leading-relaxed text-chart-4">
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
                  <p className="py-6 text-center text-sm text-muted-foreground">
                    No statistical peer-group or behavioral ML outliers recorded for this asset.
                  </p>
                ) : (
                  deviceOutliers.map((o) => (
                    <div
                      key={o.report_id}
                      className="rounded-2xl border border-chart-2/35 bg-chart-2/5 p-4 text-xs"
                    >
                      <div className="flex flex-wrap items-center justify-between gap-2">
                        <SignalTypeBadge kind="statistical_ml" />
                        <span className="font-mono font-semibold text-chart-2 tabular-nums">
                          {(o.anomaly_score * 100).toFixed(0)}% Divergence
                        </span>
                      </div>
                      <p className="mt-2.5 text-muted-foreground">{o.advisory_disclaimer}</p>
                      <ul className="mt-2.5 space-y-1 text-foreground">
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
                  <p className="py-6 text-center text-sm text-muted-foreground">
                    No open remediation plan generated for this asset yet. Visit{" "}
                    <Link href="/hardening" className="text-primary underline">
                      Policies &amp; Hardening
                    </Link>{" "}
                    for fleet-wide plans.
                  </p>
                )}
              </div>
            )}
          </CardBody>
        </Card>

        {/* Right Aside */}
        <aside className="flex flex-col gap-5">
          <Card>
            <CardHeader title="Risk posture" />
            <CardBody className="space-y-4">
              <div className="flex items-baseline justify-between font-mono tabular-nums">
                <span
                  className={`text-3xl font-semibold ${
                    risk >= 65 ? "text-destructive" : risk >= 35 ? "text-chart-3" : "text-chart-4"
                  }`}
                >
                  {risk.toFixed(1)}
                </span>
                <span className="text-xs text-muted-foreground">/ 100 deterministic risk</span>
              </div>
              <div className="h-1.5 w-full overflow-hidden rounded-full bg-muted">
                <div
                  className={`h-full rounded-full ${
                    risk >= 65 ? "bg-destructive" : risk >= 35 ? "bg-chart-3" : "bg-chart-4"
                  }`}
                  style={{ width: `${Math.min(100, risk)}%` }}
                />
              </div>
            </CardBody>
          </Card>

          <Card>
            <CardHeader
              title="Security controls"
              action={<Cpu className="h-4 w-4 text-primary" />}
            />
            <CardBody className="space-y-2.5 text-xs">
              <Row
                label="MFA Enforced"
                value={hl ? (hl.mfa_enforced ? "Enabled" : "Disabled") : "Pending"}
                warn={hl ? !hl.mfa_enforced : false}
              />
              <Row
                label="IPMI Cipher Suite 0"
                value={hl ? (hl.ipmi_cipher_zero ? "ENABLED" : "Disabled") : "Pending"}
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
              {hl &&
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
                ))}
            </CardBody>
          </Card>

          <Card>
            <CardHeader
              title="TLS & trust pin"
              action={<Lock className="h-4 w-4 text-chart-4" />}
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
                <div className="pt-2">
                  <div className="text-[11px] text-muted-foreground">SHA-256 Leaf Pin</div>
                  <div className="mt-1 break-all rounded-xl border border-border/60 bg-muted/50 p-2.5 font-mono text-[10px] text-foreground/85">
                    {server.pinned_cert_sha256}
                  </div>
                </div>
              )}
            </CardBody>
          </Card>
        </aside>
      </div>
    </div>
  );
}

function MetaCell({
  label,
  value,
  mono = false,
  warn = false,
}: {
  label: string;
  value: string;
  mono?: boolean;
  warn?: boolean;
}) {
  return (
    <div className="flex flex-col gap-1 px-5 py-3.5">
      <span className="text-xs text-muted-foreground">{label}</span>
      <span
        className={`truncate text-sm font-medium ${mono ? "font-mono" : ""} ${
          warn ? "text-destructive" : "text-foreground"
        }`}
      >
        {value}
      </span>
    </div>
  );
}

function Row({ label, value, warn = false }: { label: string; value: string; warn?: boolean }) {
  return (
    <div className="flex items-center justify-between gap-3 border-b border-border/50 pb-2 last:border-b-0 last:pb-0">
      <span className="text-muted-foreground">{label}</span>
      <span
        className={`font-mono font-medium tabular-nums ${
          warn ? "text-destructive" : "text-foreground"
        }`}
      >
        {value}
      </span>
    </div>
  );
}
