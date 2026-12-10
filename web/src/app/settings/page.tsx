"use client";

import React, { useState } from "react";
import Link from "next/link";
import { useRouter } from "next/navigation";
import { ExternalLink, Globe, Lock, LogOut, Shield, Users } from "lucide-react";
import { useAppPreferences } from "@/components/providers";
import { LedDot } from "@/components/ui/badge";

const SECURITY_GUARDRAILS = [
  {
    title: "Read-Only Assessment Mode",
    detail:
      "Collectors never mutate hardware state, reboot hosts, flash firmware, or spray credentials.",
  },
  {
    title: "Zero Device Credentials in Control Plane",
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

type SettingsSection = "session" | "guardrails" | "rbac" | "maintainer";

export default function SystemSettingsPage() {
  const router = useRouter();
  const { apiBaseUrl, setApiBaseUrl, currentUser, signOut } = useAppPreferences();
  const [activeSection, setActiveSection] = useState<SettingsSection>("session");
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

  const navItems: Array<{ id: SettingsSection; label: string; icon: React.ReactNode }> = [
    { id: "session", label: "Session & API", icon: <Shield className="h-4 w-4" /> },
    { id: "guardrails", label: "Security Guardrails", icon: <Lock className="h-4 w-4" /> },
    { id: "rbac", label: "RBAC Matrix", icon: <Users className="h-4 w-4" /> },
    { id: "maintainer", label: "Project & Maintainer", icon: <Globe className="h-4 w-4" /> },
  ];

  return (
    <div className="flex flex-col gap-6">
      <div className="flex flex-col gap-1">
        <h1 className="text-2xl font-semibold tracking-tight text-foreground">Settings</h1>
        <p className="text-sm text-muted-foreground">
          Control Plane connection, enforced security invariants, RBAC matrix, and maintainer info.
        </p>
      </div>

      {/* Flowstep 2-Column Settings Architecture */}
      <div className="flex flex-col items-start gap-6 md:flex-row">
        {/* Left Sub-Navigation */}
        <nav
          aria-label="Settings sections"
          className="flex w-full shrink-0 gap-1 overflow-x-auto rounded-2xl border border-border/50 bg-card/60 p-2 shadow-sm backdrop-blur-xl md:w-56 md:flex-col"
        >
          {navItems.map((item) => (
            <button
              key={item.id}
              type="button"
              onClick={() => setActiveSection(item.id)}
              className={`flex shrink-0 items-center gap-2.5 rounded-xl px-3.5 py-2.5 text-left text-sm transition-colors ${
                activeSection === item.id
                  ? "bg-primary/10 font-medium text-primary"
                  : "text-muted-foreground hover:bg-muted/50 hover:text-foreground"
              }`}
            >
              {item.icon}
              <span>{item.label}</span>
            </button>
          ))}
        </nav>

        {/* Right Content Card */}
        <div className="w-full flex-1 rounded-2xl border border-border/60 bg-card/70 p-6 shadow-sm backdrop-blur-xl">
          {activeSection === "session" && (
            <div className="space-y-6">
              <div>
                <h2 className="text-lg font-semibold text-foreground">Session &amp; API</h2>
                <p className="mt-1 text-sm text-muted-foreground">
                  Authenticated HS256 JWT session bound to your organization tenant.
                </p>
              </div>

              {currentUser && (
                <div className="divide-y divide-border/50 overflow-hidden rounded-2xl border border-border/60 bg-background/50 text-sm">
                  <InfoRow label="Operator" value={currentUser.full_name} />
                  <InfoRow label="Email" value={currentUser.email} mono />
                  <InfoRow label="Role" value={currentUser.role.toUpperCase()} mono accent />
                  <InfoRow label="Organization ID" value={currentUser.organization_id} mono />
                </div>
              )}

              <form onSubmit={handleSaveEndpoint} className="space-y-2.5">
                <label
                  htmlFor="settings-api-url"
                  className="block text-xs font-medium text-muted-foreground"
                >
                  Control Plane API endpoint
                </label>
                <div className="flex flex-wrap gap-3">
                  <input
                    id="settings-api-url"
                    type="url"
                    required
                    value={endpointDraft}
                    onChange={(e) => {
                      setEndpointDraft(e.target.value);
                      setSavedMsg(null);
                    }}
                    className="h-10 min-w-[240px] flex-1 rounded-xl border border-border/60 bg-background/70 px-3.5 font-mono text-sm text-foreground focus:border-primary focus:outline-none"
                  />
                  <button
                    type="submit"
                    className="h-10 rounded-xl bg-primary px-5 text-sm font-medium text-primary-foreground shadow-sm transition-opacity hover:opacity-90"
                  >
                    Save
                  </button>
                </div>
                {savedMsg && <p className="text-xs text-chart-4">{savedMsg}</p>}
              </form>

              <div className="flex flex-wrap items-center gap-3 border-t border-border/50 pt-5">
                {currentUser?.role === "admin" && (
                  <Link
                    href="/users"
                    className="inline-flex h-10 items-center gap-2 rounded-xl border border-border/60 bg-background/70 px-4 text-sm font-medium text-foreground transition-colors hover:bg-muted/60"
                  >
                    <Users className="h-4 w-4 text-primary" />
                    Manage team &amp; roles
                  </Link>
                )}
                <button
                  type="button"
                  onClick={handleSignOut}
                  className="inline-flex h-10 items-center gap-2 rounded-xl border border-destructive/35 bg-destructive/10 px-4 text-sm font-medium text-destructive transition-colors hover:bg-destructive/20"
                >
                  <LogOut className="h-4 w-4" />
                  Sign out &amp; revoke token
                </button>
              </div>
            </div>
          )}

          {activeSection === "guardrails" && (
            <div className="space-y-6">
              <div>
                <h2 className="text-lg font-semibold text-foreground">
                  Enforced security guardrails
                </h2>
                <p className="mt-1 text-sm text-muted-foreground">
                  Non-bypassable defensive invariants built into the Edge Collector and Control
                  Plane.
                </p>
              </div>
              <div className="divide-y divide-border/50 overflow-hidden rounded-2xl border border-border/60 bg-background/40">
                {SECURITY_GUARDRAILS.map((item) => (
                  <div
                    key={item.title}
                    className="flex items-start justify-between gap-4 px-5 py-4"
                  >
                    <div>
                      <div className="text-sm font-medium text-foreground">{item.title}</div>
                      <p className="mt-1 text-xs leading-relaxed text-muted-foreground">
                        {item.detail}
                      </p>
                    </div>
                    <span className="inline-flex shrink-0 items-center gap-1.5 rounded-lg border border-chart-4/35 bg-chart-4/10 px-2.5 py-1 font-mono text-[10px] font-medium text-chart-4">
                      <LedDot tone="ok" /> Active
                    </span>
                  </div>
                ))}
              </div>
            </div>
          )}

          {activeSection === "rbac" && (
            <div className="space-y-6">
              <div>
                <h2 className="text-lg font-semibold text-foreground">RBAC role matrix</h2>
                <p className="mt-1 text-sm text-muted-foreground">
                  Default-deny permission dependencies enforced server-side on every FastAPI route.
                </p>
              </div>
              <div className="divide-y divide-border/50 overflow-hidden rounded-2xl border border-border/60 bg-background/40">
                {RBAC_ROLES.map((item) => (
                  <div key={item.role} className="px-5 py-4">
                    <div className="font-mono text-sm font-semibold text-primary">{item.role}</div>
                    <p className="mt-1 text-xs leading-relaxed text-muted-foreground">
                      {item.scope}
                    </p>
                  </div>
                ))}
              </div>
            </div>
          )}

          {activeSection === "maintainer" && (
            <div className="space-y-6">
              <div>
                <h2 className="text-lg font-semibold text-foreground">
                  Blackwarden Maintainer &amp; Channels
                </h2>
                <p className="mt-1 text-sm text-muted-foreground">
                  Open-source physical infrastructure security platform maintained by{" "}
                  <strong className="font-medium text-foreground">Reza Zarei</strong>.
                </p>
              </div>

              <div className="grid gap-3">
                <a
                  href="https://github.com/rezool/blackwarden"
                  target="_blank"
                  rel="noreferrer"
                  className="flex items-center justify-between rounded-xl border border-border/60 bg-background/50 px-4 py-3 text-sm text-foreground transition-colors hover:border-primary/40 hover:text-primary"
                >
                  <span className="font-mono text-xs">GitHub · github.com/rezool/blackwarden</span>
                  <ExternalLink className="h-4 w-4" />
                </a>
                <a
                  href="https://www.linkedin.com/in/rezaxzarei"
                  target="_blank"
                  rel="noreferrer"
                  className="flex items-center justify-between rounded-xl border border-border/60 bg-background/50 px-4 py-3 text-sm text-foreground transition-colors hover:border-primary/40 hover:text-primary"
                >
                  <span className="font-mono text-xs">LinkedIn · linkedin.com/in/rezaxzarei</span>
                  <ExternalLink className="h-4 w-4" />
                </a>
                <a
                  href="https://t.me/rezaxzarei"
                  target="_blank"
                  rel="noreferrer"
                  className="flex items-center justify-between rounded-xl border border-border/60 bg-background/50 px-4 py-3 text-sm text-foreground transition-colors hover:border-primary/40 hover:text-primary"
                >
                  <span className="font-mono text-xs">Telegram · @rezaxzarei</span>
                  <ExternalLink className="h-4 w-4" />
                </a>
              </div>
            </div>
          )}
        </div>
      </div>
    </div>
  );
}

function InfoRow({
  label,
  value,
  mono = false,
  accent = false,
}: {
  label: string;
  value: string;
  mono?: boolean;
  accent?: boolean;
}) {
  return (
    <div className="flex items-center justify-between gap-4 px-5 py-3">
      <span className="text-muted-foreground">{label}</span>
      <span
        className={`${mono ? "font-mono text-xs" : "font-medium"} ${
          accent ? "text-primary" : "text-foreground"
        }`}
      >
        {value}
      </span>
    </div>
  );
}
