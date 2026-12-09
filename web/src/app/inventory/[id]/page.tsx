"use client";

import React from "react";
import Link from "next/link";
import { useParams } from "next/navigation";
import { useQuery } from "@tanstack/react-query";
import { ArrowLeft, Cpu, Lock, ShieldAlert } from "lucide-react";
import { useAppPreferences } from "@/components/providers";
import { Card, CardBody, CardHeader } from "@/components/ui/card";
import { CompatibilityBadge, SeverityBadge, SignalTypeBadge } from "@/components/ui/badge";
import { createBlackwardenClient } from "@/lib/api-client";
import { formatRelativeDate, VENDOR_LABELS } from "@/lib/utils";

export default function DeviceSecurityProfilePage() {
  const params = useParams<{ id: string }>();
  const { demoMode } = useAppPreferences();
  const client = createBlackwardenClient(demoMode);

  const { data: server } = useQuery({
    queryKey: ["server", params.id, demoMode],
    queryFn: () => client.getServer(params.id),
  });
  const { data: allFindings = [] } = useQuery({
    queryKey: ["findings", demoMode],
    queryFn: () => client.listFindings(),
  });
  const { data: allOutliers = [] } = useQuery({
    queryKey: ["outliers", demoMode],
    queryFn: () => client.listMlOutliers(),
  });

  if (!server) {
    return (
      <div className="space-y-4">
        <Link href="/inventory" className="inline-flex items-center gap-1.5 text-xs text-sky-500">
          <ArrowLeft className="h-3.5 w-3.5" /> Back to Fleet Inventory
        </Link>
        <Card>
          <CardBody>Device profile not found.</CardBody>
        </Card>
      </div>
    );
  }

  const deviceFindings = allFindings.filter((f) => f.affected_device_id === server.id);
  const deviceOutliers = allOutliers.filter((o) => o.device_id === server.id);

  return (
    <div className="space-y-6">
      <Link href="/inventory" className="inline-flex items-center gap-1.5 text-xs text-sky-500 hover:underline">
        <ArrowLeft className="h-3.5 w-3.5" /> Back to Fleet Inventory
      </Link>

      <div className="flex flex-wrap items-start justify-between gap-4">
        <div>
          <div className="flex flex-wrap items-center gap-2.5">
            <h1 className="text-2xl font-bold tracking-tight">
              {server.hostname ?? server.management_address}
            </h1>
            <CompatibilityBadge tier={server.compatibility_tier} />
          </div>
          <p className="mt-1 font-mono text-xs text-muted">
            {server.management_address} · {VENDOR_LABELS[server.vendor]} {server.hardware_generation} ·{" "}
            {server.server_model ?? "Unknown Model"} · FW {server.firmware_version} · Enclave{" "}
            {server.enclave_name}
          </p>
        </div>

        <div className="rounded-xl border border-border bg-surface px-4 py-2.5 text-right">
          <div className="text-[11px] uppercase tracking-wider text-muted">Deterministic Risk</div>
          <div
            className={
              (server.latest_risk_score ?? 0) >= 50
                ? "font-mono text-2xl font-bold text-red-500"
                : "font-mono text-2xl font-bold text-emerald-500"
            }
          >
            {server.latest_risk_score?.toFixed(1) ?? "--"} / 100
          </div>
        </div>
      </div>

      {/* Canonical Controls + Dynamic OEM Telemetry + TLS Pin */}
      <div className="grid gap-6 lg:grid-cols-3">
        <Card>
          <CardHeader title="Canonical Security Controls" subtitle="Normalized across all vendors" />
          <CardBody className="space-y-2.5 text-xs">
            <Row label="MFA Enforced" value={server.posture_highlights.mfa_enforced ? "Enabled" : "Disabled"} warn={!server.posture_highlights.mfa_enforced} />
            <Row label="IPMI Cipher Suite 0" value={server.posture_highlights.ipmi_cipher_zero ? "ENABLED (CRITICAL)" : "Disabled"} warn={server.posture_highlights.ipmi_cipher_zero} />
            <Row label="Host-to-BMC (KCS)" value={server.posture_highlights.kcs_policy} warn={server.posture_highlights.kcs_policy === "unrestricted_open"} />
            <Row label="Remote Syslog" value={server.posture_highlights.remote_syslog_enabled ? "Enabled" : "Disabled"} warn={!server.posture_highlights.remote_syslog_enabled} />
            <Row label="Last Assessed" value={formatRelativeDate(server.last_assessed_at)} />
          </CardBody>
        </Card>

        <Card>
          <CardHeader
            title={`Dynamic OEM Telemetry (${VENDOR_LABELS[server.vendor]})`}
            subtitle="Schema-driven hardware security properties"
            action={<Cpu className="h-4 w-4 text-sky-500" />}
          />
          <CardBody className="space-y-2.5 text-xs">
            {Object.entries(server.posture_highlights.oem_details).map(([k, v]) => (
              <Row
                key={k}
                label={k}
                value={typeof v === "boolean" ? (v ? "Enabled" : "Disabled") : String(v)}
                warn={v === false || String(v).toLowerCase().includes("allowall") || String(v).toLowerCase().includes("unrestricted")}
              />
            ))}
          </CardBody>
        </Card>

        <Card>
          <CardHeader
            title="TLS & Certificate Pinning"
            subtitle="Custom CA / TOFU leaf verification"
            action={<Lock className="h-4 w-4 text-emerald-500" />}
          />
          <CardBody className="space-y-2.5 text-xs">
            <Row label="TLS Policy" value={server.tls_policy.replaceAll("_", " ")} />
            <Row label="Protocols" value={server.posture_highlights.tls_versions.join(", ")} />
            <Row
              label="Certificate Issuer"
              value={server.posture_highlights.cert_self_signed ? "Self-Signed Factory" : "Corporate PKI CA"}
              warn={server.posture_highlights.cert_self_signed}
            />
            <Row
              label="Days Until Expiry"
              value={
                server.posture_highlights.cert_days_remaining !== null
                  ? `${server.posture_highlights.cert_days_remaining} days`
                  : "Unknown"
              }
              warn={(server.posture_highlights.cert_days_remaining ?? 999) <= 30}
            />
            {server.pinned_cert_sha256 && (
              <div className="pt-1">
                <div className="text-[11px] text-muted">Leaf SHA-256 Pin</div>
                <div className="mt-1 break-all rounded bg-surface-elevated p-2 font-mono text-[10px]">
                  {server.pinned_cert_sha256}
                </div>
              </div>
            )}
          </CardBody>
        </Card>
      </div>

      {/* Findings for this device */}
      <Card>
        <CardHeader
          title={`Active Deterministic Findings (${deviceFindings.length})`}
          subtitle="Verified policy rules, passive probes, and advisory matches"
          action={<ShieldAlert className="h-4 w-4 text-red-500" />}
        />
        <CardBody className="divide-y divide-border p-0">
          {deviceFindings.length === 0 ? (
            <div className="px-5 py-6 text-xs text-muted">
              No active security findings detected for this controller.
            </div>
          ) : (
            deviceFindings.map((f) => (
              <div key={f.finding_id} className="space-y-1.5 px-5 py-4">
                <div className="flex flex-wrap items-center gap-2">
                  <SeverityBadge severity={f.severity} />
                  <span className="font-mono text-xs text-muted">{f.rule_id}</span>
                  <SignalTypeBadge kind="deterministic" />
                </div>
                <div className="text-sm font-semibold">{f.title}</div>
                <p className="text-xs text-muted">{f.security_impact}</p>
                <p className="text-xs text-emerald-700 dark:text-emerald-400">
                  <strong>Remediation:</strong> {f.remediation_recommendation}
                </p>
              </div>
            ))
          )}
        </CardBody>
      </Card>

      {/* Peer-Group / Behavioral ML Signals */}
      {deviceOutliers.length > 0 && (
        <Card>
          <CardHeader
            title="Explainable ML Outliers for This Device"
            subtitle="Separated from deterministic findings — requires analyst triage"
          />
          <CardBody className="space-y-4">
            {deviceOutliers.map((o) => (
              <div key={o.report_id} className="rounded-lg border border-purple-500/30 bg-purple-500/5 p-4">
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <SignalTypeBadge kind="statistical_ml" />
                  <span className="font-mono text-xs font-bold text-purple-500">
                    Anomaly Score: {(o.anomaly_score * 100).toFixed(0)}%
                  </span>
                </div>
                <p className="mt-2 text-xs text-muted">{o.advisory_disclaimer}</p>
                <ul className="mt-2 space-y-1 text-xs">
                  {o.feature_attributions.map((a) => (
                    <li key={a.feature_name}>&bull; {a.explanation}</li>
                  ))}
                </ul>
              </div>
            ))}
          </CardBody>
        </Card>
      )}
    </div>
  );
}

function Row({ label, value, warn = false }: { label: string; value: string; warn?: boolean }) {
  return (
    <div className="flex items-center justify-between gap-3 border-b border-border/50 pb-2 last:border-b-0 last:pb-0">
      <span className="text-muted">{label}</span>
      <span
        className={
          warn ? "font-mono font-semibold text-red-600 dark:text-red-400" : "font-mono text-foreground"
        }
      >
        {value}
      </span>
    </div>
  );
}
