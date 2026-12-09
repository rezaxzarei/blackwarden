"use client";

import React, { useState } from "react";
import { KeyRound, Lock, Shield, Users } from "lucide-react";
import { useAppPreferences } from "@/components/providers";
import { Card, CardBody, CardHeader } from "@/components/ui/card";
import { createBlackwardenClient } from "@/lib/api-client";

const RBAC_ROLES = [
  {
    role: "admin",
    scope: "Full tenant control: user management, collector registration, CIDR allowlists, baselines, remediation, audit logs",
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
  { enclave: "dc1-oob-vlan40", cidr: "10.200.10.0/24", status: "Active (SSRF Protected)" },
  { enclave: "dc1-gpu-oob", cidr: "10.200.20.0/24", status: "Active (Air-Gapped)" },
  { enclave: "dc2-legacy-oob", cidr: "10.200.30.0/24", status: "Active (Read-Only Probe)" },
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
    <div className="space-y-6">
      <div>
        <h1 className="text-2xl font-bold tracking-tight">Administration &amp; Security Settings</h1>
        <p className="mt-1 text-sm text-muted">
          Data source mode, Live Control Plane JWT authentication, RBAC boundaries, Custom Corporate
          PKI CA Trust Store, and OOB SSRF CIDR allowlists.
        </p>
      </div>

      {/* Demo Mode & Live Auth */}
      <div className="grid gap-6 lg:grid-cols-2">
        <Card>
          <CardHeader
            title="Data Source & Live Control Plane Login"
            subtitle="Switch between built-in synthetic fleet data and a live FastAPI Control Plane"
            action={<Shield className="h-4 w-4 text-sky-500" />}
          />
          <CardBody className="space-y-4 text-xs">
            <div className="flex items-center justify-between rounded-lg border border-border bg-surface-elevated/40 p-3.5">
              <div>
                <div className="font-semibold text-foreground">Synthetic Demo Mode</div>
                <p className="mt-0.5 text-muted">
                  Uses local mock HPE/Dell/Supermicro/OpenBMC dataset when enabled.
                </p>
              </div>
              <button
                type="button"
                role="switch"
                aria-checked={demoMode}
                onClick={() => setDemoMode(!demoMode)}
                className={`rounded-full px-3.5 py-1.5 font-semibold transition-colors ${
                  demoMode
                    ? "bg-amber-500/20 text-amber-700 dark:text-amber-300"
                    : "bg-emerald-500/20 text-emerald-700 dark:text-emerald-300"
                }`}
              >
                {demoMode ? "Demo Active" : "Live API"}
              </button>
            </div>

            <form
              onSubmit={handleLiveLogin}
              className="space-y-2.5 rounded-lg border border-border bg-surface-elevated/40 p-3.5"
            >
              <div className="flex items-center justify-between">
                <span className="font-semibold text-foreground">
                  Connect Live Control Plane (JWT)
                </span>
                {accessToken && (
                  <button
                    type="button"
                    onClick={() => {
                      setAccessToken(null);
                      setDemoMode(true);
                      setAuthMessage("Signed out; returned to Synthetic Demo Mode.");
                    }}
                    className="text-[11px] font-medium text-rose-500 hover:underline"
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
                className="w-full rounded-md border border-border bg-surface px-2.5 py-1.5 font-mono text-xs"
              />
              <input
                type="text"
                value={orgId}
                onChange={(e) => setOrgId(e.target.value)}
                placeholder="Organization UUID"
                aria-label="Organization UUID"
                required
                className="w-full rounded-md border border-border bg-surface px-2.5 py-1.5 font-mono text-xs"
              />
              <div className="grid gap-2 sm:grid-cols-2">
                <input
                  type="email"
                  value={email}
                  onChange={(e) => setEmail(e.target.value)}
                  placeholder="operator@corp.example"
                  aria-label="Operator Email"
                  required
                  className="rounded-md border border-border bg-surface px-2.5 py-1.5 text-xs"
                />
                <input
                  type="password"
                  value={password}
                  onChange={(e) => setPassword(e.target.value)}
                  placeholder="Password"
                  aria-label="Operator Password"
                  required
                  className="rounded-md border border-border bg-surface px-2.5 py-1.5 text-xs"
                />
              </div>
              <button
                type="submit"
                className="rounded-md border border-sky-500/40 bg-sky-500/15 px-3 py-1.5 font-semibold text-sky-600 hover:bg-sky-500/25 dark:text-sky-300"
              >
                Authenticate &amp; Enable Live API
              </button>
              {authMessage && <p className="text-[11px] text-muted">{authMessage}</p>}
            </form>

            <div className="rounded-lg border border-border bg-surface-elevated/40 p-3.5">
              <div className="font-semibold text-foreground">Hardening Safety Guardrails</div>
              <ul className="mt-1.5 space-y-1 text-muted">
                <li>&bull; Read-only default enforced across all Edge Collectors</li>
                <li>&bull; Zero BMC passwords or private keys stored in Control Plane DB</li>
                <li>&bull; Automatic server reboot &amp; firmware flashing permanently disabled</li>
                <li>&bull; Global TLS verification disabling forbidden (Custom CA or TOFU pin only)</li>
              </ul>
            </div>
          </CardBody>
        </Card>

        <Card>
          <CardHeader
            title="RBAC Role Matrix (Server-Side Enforced)"
            subtitle="Default-deny permission dependencies enforced on every Control Plane route"
            action={<Users className="h-4 w-4 text-sky-500" />}
          />
          <CardBody className="divide-y divide-border p-0 text-xs">
            {RBAC_ROLES.map((item) => (
              <div key={item.role} className="px-5 py-3">
                <div className="font-mono font-semibold text-sky-500">{item.role}</div>
                <p className="mt-0.5 text-muted">{item.scope}</p>
              </div>
            ))}
          </CardBody>
        </Card>
      </div>

      {/* Target Allowlists & Custom CA Store */}
      <div className="grid gap-6 lg:grid-cols-2">
        <Card>
          <CardHeader
            title="Authorized OOB Target CIDR Allowlists (SSRF Guard)"
            subtitle="Cloud metadata (169.254.0.0/16, fd00:ec2::254) and link-local ranges are always blocked"
            action={<Lock className="h-4 w-4 text-emerald-500" />}
          />
          <CardBody className="divide-y divide-border p-0 text-xs">
            {ALLOWLIST_CIDRS.map((entry) => (
              <div key={entry.cidr} className="flex items-center justify-between px-5 py-3.5">
                <div>
                  <div className="font-mono font-semibold">{entry.cidr}</div>
                  <div className="text-muted">Enclave: {entry.enclave}</div>
                </div>
                <span className="rounded-full bg-emerald-500/15 px-2.5 py-0.5 text-[11px] font-medium text-emerald-700 dark:text-emerald-300">
                  {entry.status}
                </span>
              </div>
            ))}
          </CardBody>
        </Card>

        <Card>
          <CardHeader
            title="Custom Corporate PKI CA Trust Store"
            subtitle="Public root/intermediate certificates distributed to OOB Edge Collectors"
            action={<KeyRound className="h-4 w-4 text-amber-500" />}
          />
          <CardBody className="space-y-3 text-xs">
            <div className="rounded-lg border border-border bg-surface-elevated/40 p-3.5">
              <div className="font-semibold text-foreground">Corp-OOB-Root-CA-2026 (Demo)</div>
              <div className="mt-1 font-mono text-[11px] text-muted">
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
