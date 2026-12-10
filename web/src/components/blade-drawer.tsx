"use client";

import React, { useEffect } from "react";
import Link from "next/link";
import { ArrowUpRight, Cpu, Lock, ShieldAlert, Wrench, X } from "lucide-react";
import { CompatibilityBadge, LedDot, SeverityBadge } from "@/components/ui/badge";
import { DOMAIN_LABELS, VENDOR_LABELS } from "@/lib/utils";
import type { SecurityFinding, ServerSummary } from "@/lib/types";

export function BladeInspectorDrawer({
  server,
  findings,
  onClose,
}: {
  server: ServerSummary | null;
  findings: SecurityFinding[];
  onClose: () => void;
}) {
  useEffect(() => {
    if (!server) return;
    const onKey = (e: KeyboardEvent) => {
      if (e.key === "Escape") onClose();
    };
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, [server, onClose]);

  if (!server) return null;

  const deviceFindings = findings.filter((f) => f.affected_device_id === server.id);
  const risk = server.latest_risk_score ?? 0;
  const highlights = server.posture_highlights;

  return (
    <div
      className="fixed inset-0 z-50 flex justify-end bg-black/60 backdrop-blur-xs"
      role="dialog"
      aria-modal="true"
      aria-label={`Hardware inspector for ${server.hostname ?? server.management_address}`}
      onClick={onClose}
    >
      <div
        className="flex h-full w-full max-w-md flex-col border-l border-border/60 bg-card/95 shadow-2xl backdrop-blur-xl"
        onClick={(e) => e.stopPropagation()}
      >
        {/* Header */}
        <div className="flex items-start justify-between gap-3 border-b border-border/60 bg-muted/30 px-6 py-5">
          <div className="min-w-0">
            <div className="flex items-center gap-2 font-mono text-[10px] uppercase tracking-wider text-muted-foreground">
              <LedDot tone={risk >= 50 ? "critical" : "ok"} pulse={risk >= 50} />
              <span>{server.enclave_name}</span>
              <span>·</span>
              <span>{DOMAIN_LABELS[server.asset_domain ?? "compute_bmc"]}</span>
            </div>
            <h2 className="mt-1.5 truncate text-lg font-semibold tracking-tight text-foreground">
              {server.hostname ?? server.management_address}
            </h2>
            <div className="mt-1.5 flex flex-wrap items-center gap-2 font-mono text-xs text-muted-foreground tabular-nums">
              <span>{server.management_address}</span>
              <span>·</span>
              <span>{VENDOR_LABELS[server.vendor]}</span>
              <CompatibilityBadge tier={server.compatibility_tier} />
            </div>
          </div>
          <button
            type="button"
            onClick={onClose}
            aria-label="Close hardware inspector"
            className="rounded-xl border border-border/60 p-2 text-muted-foreground transition-colors hover:bg-muted/50 hover:text-foreground"
          >
            <X className="h-4 w-4" />
          </button>
        </div>

        {/* Content */}
        <div className="flex-1 space-y-5 overflow-y-auto p-6 text-xs">
          {/* Risk Bar */}
          <div className="rounded-2xl border border-border/60 bg-muted/35 p-4">
            <div className="flex items-baseline justify-between">
              <span className="text-xs font-medium text-muted-foreground">
                Deterministic Risk Score
              </span>
              <span
                className={`font-mono text-2xl font-semibold tabular-nums ${
                  risk >= 60 ? "text-destructive" : risk >= 30 ? "text-chart-3" : "text-chart-4"
                }`}
              >
                {risk.toFixed(1)}{" "}
                <span className="text-xs font-normal text-muted-foreground">/ 100</span>
              </span>
            </div>
            <div className="mt-3 h-1.5 w-full overflow-hidden rounded-full bg-muted">
              <div
                className={`h-full rounded-full transition-all duration-200 ${
                  risk >= 60 ? "bg-destructive" : risk >= 30 ? "bg-chart-3" : "bg-chart-4"
                }`}
                style={{ width: `${Math.min(100, risk)}%` }}
              />
            </div>
          </div>

          {/* Hardware Telemetry */}
          <div>
            <div className="mb-2.5 flex items-center gap-2 text-xs font-semibold text-foreground">
              <Cpu className="h-4 w-4 text-primary" />
              Hardware &amp; Control Plane Telemetry
            </div>
            <div className="divide-y divide-border/50 overflow-hidden rounded-2xl border border-border/60 bg-background/40">
              <SpecRow label="Hardware Generation" value={server.hardware_generation} />
              <SpecRow label="Model" value={server.server_model ?? "Not reported"} />
              <SpecRow label="Firmware Version" value={server.firmware_version} />
              {highlights ? (
                <>
                  <SpecRow
                    label="IPMI Cipher Suite 0"
                    value={highlights.ipmi_cipher_zero ? "ENABLED (FAULT)" : "Disabled"}
                    bad={highlights.ipmi_cipher_zero}
                  />
                  <SpecRow
                    label="Host-to-BMC (KCS)"
                    value={highlights.kcs_policy}
                    bad={highlights.kcs_policy === "unrestricted_open"}
                  />
                  <SpecRow
                    label="MFA Enforcement"
                    value={highlights.mfa_enforced ? "Enforced" : "Not Enforced"}
                    bad={!highlights.mfa_enforced}
                  />
                  {Object.entries(highlights.oem_details).map(([k, v]) => (
                    <SpecRow
                      key={k}
                      label={k}
                      value={typeof v === "boolean" ? (v ? "Enabled" : "Disabled") : String(v)}
                      bad={
                        v === false ||
                        String(v).toLowerCase().includes("allowall") ||
                        String(v).toLowerCase().includes("unrestricted")
                      }
                    />
                  ))}
                </>
              ) : (
                <SpecRow label="Extended Snapshot" value="Awaiting collector telemetry" />
              )}
            </div>
          </div>

          {/* TLS Policy */}
          <div>
            <div className="mb-2.5 flex items-center gap-2 text-xs font-semibold text-foreground">
              <Lock className="h-4 w-4 text-chart-4" />
              TLS Policy &amp; Trust Pin
            </div>
            <div className="rounded-2xl border border-border/60 bg-background/40 p-4 font-mono text-xs">
              <div className="flex justify-between">
                <span className="text-muted-foreground">Policy</span>
                <span>{server.tls_policy ?? "verify_strict"}</span>
              </div>
              <div className="mt-1.5 flex justify-between">
                <span className="text-muted-foreground">Protocols</span>
                <span>
                  {highlights?.tls_versions?.length
                    ? highlights.tls_versions.join(", ")
                    : "Pending probe"}
                </span>
              </div>
              {server.pinned_cert_sha256 && (
                <div className="mt-2.5 border-t border-border/50 pt-2.5">
                  <div className="text-[10px] text-muted-foreground">SHA-256 Leaf Pin</div>
                  <div className="mt-1 break-all text-[11px] text-foreground/85">
                    {server.pinned_cert_sha256}
                  </div>
                </div>
              )}
            </div>
          </div>

          {/* Findings */}
          <div>
            <div className="mb-2.5 flex items-center gap-2 text-xs font-semibold text-foreground">
              <ShieldAlert className="h-4 w-4 text-destructive" />
              Active Findings ({deviceFindings.length})
            </div>
            {deviceFindings.length === 0 ? (
              <div className="rounded-2xl border border-chart-4/30 bg-chart-4/10 p-3.5 text-chart-4">
                Zero active deterministic findings on this device.
              </div>
            ) : (
              <div className="space-y-2.5">
                {deviceFindings.map((f) => (
                  <div
                    key={f.finding_id}
                    className="rounded-xl border border-border/60 bg-background/40 p-3.5"
                  >
                    <div className="flex items-center gap-2">
                      <SeverityBadge severity={f.severity} />
                      <span className="font-mono text-[11px] text-muted-foreground">
                        {f.rule_id}
                      </span>
                    </div>
                    <p className="mt-1.5 font-medium text-foreground">{f.title}</p>
                  </div>
                ))}
              </div>
            )}
          </div>
        </div>

        {/* Footer Actions */}
        <div className="flex items-center gap-3 border-t border-border/60 bg-muted/25 px-6 py-4">
          <Link
            href={`/inventory/${server.id}`}
            onClick={onClose}
            className="inline-flex flex-1 items-center justify-center gap-1.5 rounded-xl bg-primary px-4 py-2.5 text-xs font-semibold text-primary-foreground shadow-sm transition-opacity hover:opacity-90"
          >
            Full Asset Profile
            <ArrowUpRight className="h-3.5 w-3.5" />
          </Link>
          <Link
            href="/hardening"
            onClick={onClose}
            className="inline-flex items-center justify-center gap-1.5 rounded-xl border border-border/60 bg-background/70 px-4 py-2.5 text-xs font-medium text-foreground transition-colors hover:bg-muted/60"
          >
            <Wrench className="h-3.5 w-3.5" />
            Harden
          </Link>
        </div>
      </div>
    </div>
  );
}

function SpecRow({ label, value, bad = false }: { label: string; value: string; bad?: boolean }) {
  return (
    <div className="flex items-center justify-between gap-2 px-4 py-2.5">
      <span className="text-muted-foreground">{label}</span>
      <span className={`font-mono font-medium ${bad ? "text-destructive" : "text-foreground"}`}>
        {value}
      </span>
    </div>
  );
}
