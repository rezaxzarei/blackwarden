"use client";

import React, { useState } from "react";
import Link from "next/link";
import { useRouter } from "next/navigation";
import { ExternalLink, Globe, Lock, LogOut, Shield, Users } from "lucide-react";
import { useAppPreferences } from "@/components/providers";
import { Card, CardBody, CardHeader } from "@/components/ui/card";
import { LedDot } from "@/components/ui/badge";

const SECURITY_GUARDRAILS = [
  {
    title: "Read-Only Assessment Mode",
    detail:
      "Collectors never mutate BMC state, reboot hosts, flash firmware, or spray credentials.",
  },
  {
    title: "Zero BMC Credentials in Control Plane",
    detail:
      "Hardware credentials remain inside isolated OOB Edge Collectors; only HMAC-signed posture snapshots leave the enclave.",
  },
  {
    title: "SSRF & Metadata Boundary",
    detail:
      "Cloud metadata endpoints (169.254.169.254, fd00:ec2::254), loopback, and non-allowlisted CIDRs are rejected at the collector layer.",
  },
  {
    title: "Strict TLS & Leaf Certificate Pinning",
    detail:
      "Certificate verification is enabled by default with optional corporate CA bundle or SHA-256 leaf pinning.",
  },
];

const RBAC_ROLES = [
  {
    role: "admin",
    scope:
      "Full tenant control: operator provisioning, collector registration, bundle ingestion, remediation plans, and audit logs.",
  },
  {
    role: "security_engineer",
    scope:
      "Collector operations, baseline management, finding triage, Remediation-as-Code generation, and audit read.",
  },
  {
    role: "auditor",
    scope:
      "Read-only access to fleet inventory, deterministic findings, compliance reports, and hash-chained audit logs.",
  },
  {
    role: "viewer",
    scope: "Read-only access to fleet inventory and findings without mutating or audit privileges.",
  },
];

export default function SystemSettingsPage() {
  const router = useRouter();
  const { apiBaseUrl, setApiBaseUrl, currentUser, signOut } = useAppPreferences();
  const [endpointDraft, setEndpointDraft] = useState(apiBaseUrl);
  const [savedMsg, setSavedMsg] = useState<string | null>(null);

  function handleSaveEndpoint(e: React.FormEvent) {
    e.preventDefault();
    setApiBaseUrl(endpointDraft);
    setSavedMsg("Control Plane API endpoint updated for this session.");
  }

  async function handleSignOut() {
    await signOut();
    router.replace("/login");
  }

  return (
    <div className="space-y-5">
      <div>
        <div className="font-mono text-[10px] font-semibold uppercase tracking-[0.16em] text-accent">
          CONTROL PLANE GOVERNANCE &amp; TRUST BOUNDARIES
        </div>
        <h1 className="mt-1 text-xl font-bold tracking-[-0.025em]">System Settings</h1>
      </div>

      <div className="grid gap-4 lg:grid-cols-2">
        {/* Session & Endpoint Configuration */}
        <Card>
          <CardHeader
            eyebrow="OPERATOR SESSION &amp; API ENDPOINT"
            title="Active Control Plane Connection"
            subtitle="Authenticated HS256 JWT session bound to your organization tenant"
            action={<Shield className="h-4 w-4 text-accent" />}
          />
          <CardBody className="space-y-4 text-xs">
            {currentUser && (
              <div className="space-y-2 rounded-chassis border border-border bg-surface-elevated/40 p-3.5 font-mono text-[11px]">
                <div className="flex items-center justify-between">
                  <span className="text-muted">Operator</span>
                  <span className="font-semibold text-foreground">{currentUser.full_name}</span>
                </div>
                <div className="flex items-center justify-between">
                  <span className="text-muted">Email</span>
                  <span className="text-foreground">{currentUser.email}</span>
                </div>
                <div className="flex items-center justify-between">
                  <span className="text-muted">Role</span>
                  <span className="uppercase text-accent">{currentUser.role}</span>
                </div>
                <div className="flex items-center justify-between">
                  <span className="text-muted">Organization ID</span>
                  <span className="text-[10px] text-muted">{currentUser.organization_id}</span>
                </div>
              </div>
            )}

            <form onSubmit={handleSaveEndpoint} className="space-y-2.5">
              <label
                htmlFor="settings-api-url"
                className="block font-mono text-[10px] font-semibold uppercase tracking-[0.1em] text-muted"
              >
                Control Plane API Endpoint
              </label>
              <div className="flex gap-2">
                <input
                  id="settings-api-url"
                  type="url"
                  required
                  value={endpointDraft}
                  onChange={(e) => {
                    setEndpointDraft(e.target.value);
                    setSavedMsg(null);
                  }}
                  className="flex-1 rounded-[4px] border border-border bg-surface-elevated px-3 py-1.5 font-mono text-xs text-foreground"
                />
                <button
                  type="submit"
                  className="rounded-[4px] border border-accent/50 bg-accent/15 px-3 py-1.5 font-mono text-[11px] font-semibold text-accent hover:bg-accent/25"
                >
                  Save
                </button>
              </div>
              {savedMsg && <p className="font-mono text-[11px] text-led-ok">{savedMsg}</p>}
            </form>

            <div className="flex flex-wrap items-center gap-2 border-t border-border pt-3">
              {currentUser?.role === "admin" && (
                <Link
                  href="/users"
                  className="inline-flex items-center gap-1.5 rounded-[4px] border border-border bg-surface-elevated px-3 py-1.5 font-mono text-[11px] font-semibold text-foreground hover:border-border-strong"
                >
                  <Users className="h-3.5 w-3.5 text-accent" />
                  Manage Users &amp; Roles
                </Link>
              )}
              <button
                type="button"
                onClick={handleSignOut}
                className="inline-flex items-center gap-1.5 rounded-[4px] border border-led-critical/40 bg-led-critical/10 px-3 py-1.5 font-mono text-[11px] font-semibold text-led-critical hover:bg-led-critical/20"
              >
                <LogOut className="h-3.5 w-3.5" />
                Sign Out &amp; Revoke Token
              </button>
            </div>
          </CardBody>
        </Card>

        {/* RBAC Role Matrix */}
        <Card>
          <CardHeader
            eyebrow="SERVER-SIDE ACCESS CONTROL"
            title="RBAC Role Matrix"
            subtitle="Default-deny permission dependencies enforced on every API route"
            action={<Users className="h-4 w-4 text-accent" />}
          />
          <div className="divide-y divide-border text-xs">
            {RBAC_ROLES.map((item) => (
              <div key={item.role} className="px-4 py-3">
                <div className="font-mono font-semibold text-accent">{item.role}</div>
                <p className="mt-0.5 text-muted">{item.scope}</p>
              </div>
            ))}
          </div>
        </Card>
      </div>

      <div className="grid gap-4 lg:grid-cols-2">
        {/* Architecture Safety Guardrails */}
        <Card>
          <CardHeader
            eyebrow="SECURITY INVARIANTS"
            title="Enforced Platform Guardrails"
            subtitle="Non-bypassable defensive controls built into Collector and Control Plane"
            action={<Lock className="h-4 w-4 text-led-ok" />}
          />
          <div className="divide-y divide-border text-xs">
            {SECURITY_GUARDRAILS.map((item) => (
              <div key={item.title} className="flex items-start justify-between gap-3 px-4 py-3">
                <div>
                  <div className="font-mono font-semibold text-foreground">{item.title}</div>
                  <p className="mt-0.5 text-muted">{item.detail}</p>
                </div>
                <span className="inline-flex shrink-0 items-center gap-1.5 rounded-[4px] border border-led-ok/35 bg-led-ok/10 px-2 py-0.5 font-mono text-[10px] font-medium text-led-ok">
                  <LedDot tone="ok" /> Active
                </span>
              </div>
            ))}
          </div>
        </Card>

        {/* Project & Maintainer Info */}
        <Card>
          <CardHeader
            eyebrow="OPEN-SOURCE PROJECT"
            title="Blackwarden Maintainer & Channels"
            subtitle="Authorized defensive OOB security platform"
            action={<Globe className="h-4 w-4 text-accent" />}
          />
          <CardBody className="space-y-3 text-xs">
            <p className="leading-relaxed text-muted">
              Blackwarden is maintained as an open-source out-of-band server management security
              platform by <span className="font-semibold text-foreground">Reza Zarei</span>. Report
              security issues responsibly via GitHub Security Advisories or reach out directly:
            </p>
            <div className="grid gap-2 font-mono text-[11px]">
              <a
                href="https://github.com/rezool/blackwarden"
                target="_blank"
                rel="noreferrer"
                className="flex items-center justify-between rounded-[4px] border border-border bg-surface-elevated/40 px-3 py-2 text-foreground transition-colors hover:border-accent/50 hover:text-accent"
              >
                <span>GitHub · rezool/blackwarden</span>
                <ExternalLink className="h-3.5 w-3.5" />
              </a>
              <a
                href="https://www.linkedin.com/in/rezaxzarei"
                target="_blank"
                rel="noreferrer"
                className="flex items-center justify-between rounded-[4px] border border-border bg-surface-elevated/40 px-3 py-2 text-foreground transition-colors hover:border-accent/50 hover:text-accent"
              >
                <span>LinkedIn · linkedin.com/in/rezaxzarei</span>
                <ExternalLink className="h-3.5 w-3.5" />
              </a>
              <a
                href="https://t.me/rezaxzarei"
                target="_blank"
                rel="noreferrer"
                className="flex items-center justify-between rounded-[4px] border border-border bg-surface-elevated/40 px-3 py-2 text-foreground transition-colors hover:border-accent/50 hover:text-accent"
              >
                <span>Telegram · @rezaxzarei</span>
                <ExternalLink className="h-3.5 w-3.5" />
              </a>
            </div>
          </CardBody>
        </Card>
      </div>
    </div>
  );
}
