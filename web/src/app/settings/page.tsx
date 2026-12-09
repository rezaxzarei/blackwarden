"use client";

import React, { useState } from "react";
import { KeyRound, Lock, Shield, Users } from "lucide-react";
import { useAppPreferences } from "@/components/providers";
import { Card, CardBody, CardHeader } from "@/components/ui/card";
import { LedDot } from "@/components/ui/badge";
import { createBlackwardenClient } from "@/lib/api-client";

const RBAC_ROLES = [
  {
    role: "admin",
    scope: "Full tenant control: users, collector registration, CIDR allowlists, baselines, remediation, audit logs",
  },
  {
    role: "security_engineer",
    scope: "Collectors, baselines, advisory sync, finding triage, Remediation-as-Code generation, audit read",
  },
  {
    role: "auditor",
    scope: "Read-only access to fleet inventory, deterministic findings, compliance reports, and hash-chained audit logs",
  },
  {
    role: "viewer",
    scope: "Read-only access to fleet inventory and findings (no audit log or mutating privileges)",
  },
];

const ALLOWLIST_CIDRS = [
  { enclave: "dc1-oob-vlan40", cidr: "10.200.10.0/24", status: "SSRF Protected" },
  { enclave: "dc1-gpu-oob", cidr: "10.200.20.0/24", status: "Air-Gapped" },
  { enclave: "dc2-legacy-oob", cidr: "10.200.30.0/24", status: "Read-Only Probe" },
];

export default function AdminSettingsPage() {
  const {
    demoMode,
    setDemoMode,
    apiBaseUrl,
    setApiBaseUrl,
    accessToken,
    setAccessToken,
  } = useAppPreferences();
  const [orgId, setOrgId] = useState("");
  const [email, setEmail] = useState("");
  const [password, setPassword] = useState("");
  const [authMessage, setAuthMessage] = useState<string | null>(null);

  const handleLiveLogin = async (e: React.FormEvent) => {
    e.preventDefault();
    setAuthMessage(null);
    try {
      const client = createBlackwardenClient(false, { baseUrl: apiBaseUrl });
      const res = await client.login({ organization_id: orgId, email, password });
      setAccessToken(res.access_token);
      setDemoMode(false);
      setPassword("");
      setAuthMessage("Authenticated with Control Plane API. Live API mode is now active.");
    } catch (err) {
      setAuthMessage(
        err instanceof Error ? `Login failed: ${err.message}` : "Authentication failed."
      );
    }
  };

  return (
    <div className="space-y-5">
      <div>
        <div className="font-mono text-[10px] font-semibold uppercase tracking-[0.16em] text-accent">
          CONTROL PLANE GOVERNANCE &amp; TRUST BOUNDARIES
        </div>
        <h1 className="mt-1 text-xl font-bold tracking-[-0.025em]">
          Administration &amp; Live API Settings
        </h1>
      </div>

      <div className="grid gap-4 lg:grid-cols-2">
        <Card>
          <CardHeader
            eyebrow="DATA SOURCE &amp; JWT AUTH"
            title="Live Control Plane Connection"
            subtitle="Switch between Synthetic Demo Mode and an authenticated FastAPI Control Plane"
            action={<Shield className="h-4 w-4 text-accent" />}
          />
          <CardBody className="space-y-4 text-xs">
            <div className="flex items-center justify-between rounded-chassis border border-border bg-surface-elevated/40 p-3.5">
              <div>
                <div className="font-semibold text-foreground">Synthetic Demo Mode</div>
                <p className="mt-0.5 text-muted">
                  Uses local simulated HPE / Dell / Supermicro / OpenBMC telemetry.
                </p>
              </div>
              <button
                type="button"
                role="switch"
                aria-checked={demoMode}
                onClick={() => setDemoMode(!demoMode)}
                className={`rounded-[4px] border px-3 py-1.5 font-mono text-[11px] font-semibold uppercase transition-colors ${
                  demoMode
                    ? "border-accent/45 bg-accent/15 text-accent"
                    : "border-led-ok/45 bg-led-ok/15 text-led-ok"
                }`}
              >
                {demoMode ? "Demo Active" : "Live API"}
              </button>
            </div>

            <form
              onSubmit={handleLiveLogin}
              className="space-y-2.5 rounded-chassis border border-border bg-surface-elevated/40 p-3.5"
            >
              <div className="flex items-center justify-between">
                <span className="font-mono text-[11px] font-semibold uppercase tracking-[0.08em] text-foreground">
                  Authenticate via HS256 JWT
                </span>
                {accessToken && (
                  <button
                    type="button"
                    onClick={() => {
                      setAccessToken(null);
                      setDemoMode(true);
                      setAuthMessage("Signed out; returned to Synthetic Demo Mode.");
                    }}
                    className="font-mono text-[11px] font-medium text-led-critical hover:underline"
                  >
                    Sign Out
                  </button>
                )}
              </div>
              <input
                type="url"
                value={apiBaseUrl}
                onChange={(e) => setApiBaseUrl(e.target.value)}
                placeholder="Control Plane URL (http://127.0.0.1:8000)"
                aria-label="Control Plane API URL"
                className="w-full rounded-[4px] border border-border bg-surface px-2.5 py-1.5 font-mono text-xs"
              />
              <input
                type="text"
                value={orgId}
                onChange={(e) => setOrgId(e.target.value)}
                placeholder="Organization UUID"
                aria-label="Organization UUID"
                required
                className="w-full rounded-[4px] border border-border bg-surface px-2.5 py-1.5 font-mono text-xs"
              />
              <div className="grid gap-2 sm:grid-cols-2">
                <input
                  type="email"
                  value={email}
                  onChange={(e) => setEmail(e.target.value)}
                  placeholder="operator@corp.example"
                  aria-label="Operator Email"
                  required
                  className="rounded-[4px] border border-border bg-surface px-2.5 py-1.5 text-xs"
                />
                <input
                  type="password"
                  value={password}
                  onChange={(e) => setPassword(e.target.value)}
                  placeholder="Password"
                  aria-label="Operator Password"
                  required
                  className="rounded-[4px] border border-border bg-surface px-2.5 py-1.5 text-xs"
                />
              </div>
              <button
                type="submit"
                className="rounded-[4px] border border-accent/50 bg-accent/15 px-3 py-1.5 font-mono text-[11px] font-semibold text-accent transition-colors hover:bg-accent/25"
              >
                Authenticate &amp; Enable Live API
              </button>
              {authMessage && <p className="font-mono text-[11px] text-muted">{authMessage}</p>}
            </form>
          </CardBody>
        </Card>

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
        <Card>
          <CardHeader
            eyebrow="SSRF BOUNDARY"
            title="Authorized OOB Target CIDR Allowlists"
            subtitle="Cloud metadata (169.254.0.0/16, fd00:ec2::254) and link-local ranges are always blocked"
            action={<Lock className="h-4 w-4 text-led-ok" />}
          />
          <div className="divide-y divide-border text-xs">
            {ALLOWLIST_CIDRS.map((entry) => (
              <div key={entry.cidr} className="flex items-center justify-between px-4 py-3">
                <div>
                  <div className="font-mono font-semibold tabular-nums">{entry.cidr}</div>
                  <div className="font-mono text-[10px] text-muted">Enclave: {entry.enclave}</div>
                </div>
                <span className="inline-flex items-center gap-1.5 rounded-[4px] border border-led-ok/35 bg-led-ok/10 px-2 py-0.5 font-mono text-[10px] font-medium text-led-ok">
                  <LedDot tone="ok" /> {entry.status}
                </span>
              </div>
            ))}
          </div>
        </Card>

        <Card>
          <CardHeader
            eyebrow="CORPORATE PKI"
            title="Custom CA Trust Store"
            subtitle="Public root/intermediate certificates distributed to OOB Edge Collectors"
            action={<KeyRound className="h-4 w-4 text-accent" />}
          />
          <CardBody className="space-y-3 text-xs">
            <div className="rounded-chassis border border-border bg-surface-elevated/40 p-3.5">
              <div className="font-mono font-semibold text-foreground">
                Corp-OOB-Root-CA-2026 (Demo)
              </div>
              <div className="mt-1 font-mono text-[10.5px] text-muted tabular-nums">
                SHA-256: 8f3e92a1c4b7...e9012d4a · Valid through 2031-12-31
              </div>
              <p className="mt-1.5 text-muted">
                Public certificate only. Private CA signing keys are never uploaded to Blackwarden.
              </p>
            </div>
          </CardBody>
        </Card>
      </div>
    </div>
  );
}
