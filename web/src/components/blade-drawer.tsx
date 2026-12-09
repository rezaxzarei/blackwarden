"use client";

import React, { useEffect } from "react";
import Link from "next/link";
import { ArrowUpRight, Cpu, Lock, ShieldAlert, Wrench, X } from "lucide-react";
import { CompatibilityBadge, LedDot, SeverityBadge } from "@/components/ui/badge";
import { VENDOR_LABELS } from "@/lib/utils";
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
      className="fixed inset-0 z-50 flex justify-end bg-black/60 backdrop-blur-[2px]"
      role="dialog"
      aria-modal="true"
      aria-label={`Hardware inspector for ${server.hostname ?? server.management_address}`}
      onClick={onClose}
    >
      <div
        className="flex h-full w-full max-w-md flex-col border-l border-border bg-surface shadow-2xl"
        onClick={(e) => e.stopPropagation()}
      >
        {/* Hardware Bezel Drawer Header */}
        <div className="flex items-start justify-between gap-3 border-b border-border bg-surface-elevated/60 px-5 py-4">
          <div className="min-w-0">
            <div className="flex items-center gap-2 font-mono text-[10px] uppercase tracking-[0.14em] text-muted">
              <LedDot tone={risk >= 50 ? "critical" : "ok"} pulse={risk >= 50} />
              <span>{server.enclave_name}</span>
              <span>·</span>
              <span>{VENDOR_LABELS[server.vendor]}</span>
            </div>
            <h2 className="mt-1 truncate font-mono text-base font-bold text-foreground">
              {server.hostname ?? server.management_address}
            </h2>
            <div className="mt-1 flex flex-wrap items-center gap-2 font-mono text-[11px] text-muted tabular-nums">
              <span>{server.management_address}</span>
              <span>·</span>
              <span>FW {server.firmware_version}</span>
              <CompatibilityBadge tier={server.compatibility_tier} />
            </div>
          </div>
          <button
            type="button"
            onClick={onClose}
            aria-label="Close hardware inspector"
            className="rounded-[4px] border border-border p-1.5 text-muted hover:border-border-strong hover:text-foreground"
          >
            <X className="h-4 w-4" />
          </button>
        </div>

        {/* Drawer Content */}
        <div className="flex-1 space-y-5 overflow-y-auto p-5 text-xs">
          {/* Risk Bar */}
          <div className="rounded-chassis border border-border bg-surface-elevated/40 p-3.5">
            <div className="flex items-baseline justify-between">
              <span className="font-mono text-[10px] uppercase tracking-[0.12em] text-muted">
                Deterministic Risk Score
              </span>
              <span
                className={`font-mono text-xl font-bold tabular-nums ${
                  risk >= 60 ? "text-led-critical" : risk >= 30 ? "text-accent" : "text-led-ok"
                }`}
              >
                {risk.toFixed(1)} <span className="text-xs font-normal text-muted">/ 100</span>
              </span>
            </div>
            <div className="mt-2 h-1.5 w-full overflow-hidden rounded-full bg-border">
              <div
                className={`h-full transition-all duration-200 ${
                  risk >= 60 ? "bg-led-critical" : risk >= 30 ? "bg-accent" : "bg-led-ok"
                }`}
                style={{ width: `${Math.min(100, risk)}%` }}
              />
            </div>
          </div>

          {/* Ring -3 & OEM Hardware Telemetry */}
          <div>
            <div className="mb-2 flex items-center gap-1.5 font-mono text-[10px] font-semibold uppercase tracking-[0.14em] text-muted">
              <Cpu className="h-3.5 w-3.5 text-accent" />
              Ring -3 &amp; OEM Silicon Telemetry
            </div>
            <div className="divide-y divide-border rounded-chassis border border-border">
              <SpecRow label="Hardware Generation" value={server.hardware_generation} />
              <SpecRow label="Server Model" value={server.server_model ?? "Not reported"} />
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
                <SpecRow label="Extended OEM Snapshot" value="Awaiting collector snapshot" />
              )}
            </div>
          </div>

          {/* TLS Trust Pin */}
          <div>
            <div className="mb-2 flex items-center gap-1.5 font-mono text-[10px] font-semibold uppercase tracking-[0.14em] text-muted">
              <Lock className="h-3.5 w-3.5 text-led-ok" />
              TLS Policy &amp; Leaf Pin
            </div>
            <div className="rounded-chassis border border-border bg-surface-elevated/30 p-3 font-mono text-[11px]">
              <div className="flex justify-between">
                <span className="text-muted">Policy</span>
                <span>{server.tls_policy ?? "verify_strict"}</span>
              </div>
              <div className="mt-1 flex justify-between">
                <span className="text-muted">Protocols</span>
                <span>
                  {highlights?.tls_versions?.length
                    ? highlights.tls_versions.join(", ")
                    : "Pending probe"}
                </span>
              </div>
              {server.pinned_cert_sha256 && (
                <div className="mt-2 border-t border-border pt-2">
                  <div className="text-[10px] text-muted">SHA-256 Leaf Pin</div>
                  <div className="mt-0.5 break-all text-[10px] text-foreground/85">
                    {server.pinned_cert_sha256}
                  </div>
                </div>
              )}
            </div>
          </div>

          {/* Active Findings */}
          <div>
            <div className="mb-2 flex items-center gap-1.5 font-mono text-[10px] font-semibold uppercase tracking-[0.14em] text-muted">
              <ShieldAlert className="h-3.5 w-3.5 text-led-critical" />
              Active Findings ({deviceFindings.length})
            </div>
            {deviceFindings.length === 0 ? (
              <div className="rounded-chassis border border-led-ok/30 bg-led-ok/5 p-3 text-led-ok">
                Zero active deterministic findings on this controller.
              </div>
            ) : (
              <div className="space-y-2">
                {deviceFindings.map((f) => (
                  <div key={f.finding_id} className="rounded-chassis border border-border p-3">
                    <div className="flex items-center gap-2">
                      <SeverityBadge severity={f.severity} />
                      <span className="font-mono text-[11px] text-muted">{f.rule_id}</span>
                    </div>
                    <p className="mt-1.5 font-medium text-foreground">{f.title}</p>
                  </div>
                ))}
              </div>
            )}
          </div>
        </div>

        {/* Footer Actions */}
        <div className="flex items-center gap-2 border-t border-border bg-surface-elevated/40 px-5 py-3.5">
          <Link
            href={`/inventory/${server.id}`}
            onClick={onClose}
            className="inline-flex flex-1 items-center justify-center gap-1.5 rounded-[4px] border border-accent/50 bg-accent/15 px-3 py-2 font-mono text-xs font-semibold text-accent transition-colors hover:bg-accent/25"
          >
            Full Hardware Profile
            <ArrowUpRight className="h-3.5 w-3.5" />
          </Link>
          <Link
            href="/hardening"
            onClick={onClose}
            className="inline-flex items-center justify-center gap-1.5 rounded-[4px] border border-border bg-surface px-3 py-2 font-mono text-xs font-medium text-foreground hover:border-border-strong"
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
    <div className="flex items-center justify-between gap-2 px-3 py-2">
      <span className="text-muted">{label}</span>
      <span className={`font-mono font-medium ${bad ? "text-led-critical" : "text-foreground"}`}>
        {value}
      </span>
    </div>
  );
}
