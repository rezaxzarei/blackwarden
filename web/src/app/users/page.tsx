"use client";

import React, { useMemo, useState } from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import {
  AlertCircle,
  CheckCircle2,
  Eye,
  EyeOff,
  Lock,
  Shield,
  Trash2,
  UserPlus,
  Users,
} from "lucide-react";
import { useAppPreferences } from "@/components/providers";
import { ApiError, createBlackwardenClient } from "@/lib/api-client";
import { LedDot } from "@/components/ui/badge";
import { Card, CardBody, CardHeader } from "@/components/ui/card";
import type { RbacRole, UserAccount } from "@/lib/types";

const ROLE_OPTIONS: { value: RbacRole; label: string; summary: string }[] = [
  {
    value: "admin",
    label: "Admin",
    summary:
      "Full RBAC user provisioning, collector registration, bundle ingestion, and remediation approvals.",
  },
  {
    value: "security_engineer",
    label: "Security Engineer",
    summary:
      "Fleet posture triage, signed bundle upload, drift/ML review, and Remediation-as-Code planning.",
  },
  {
    value: "auditor",
    label: "Auditor",
    summary:
      "Read-only fleet posture, compliance mapping, SHA-256 audit chain verification, and SARIF/CSV exports.",
  },
  {
    value: "viewer",
    label: "Viewer",
    summary: "Read-only access to Executive Command, Fleet Inventory, and Findings dashboards.",
  },
];

export default function UsersPage() {
  const queryClient = useQueryClient();
  const { apiBaseUrl, accessToken, currentUser, isAuthenticated } = useAppPreferences();

  const client = useMemo(
    () => createBlackwardenClient({ baseUrl: apiBaseUrl, accessToken: accessToken ?? undefined }),
    [apiBaseUrl, accessToken]
  );

  const isAdmin = currentUser?.role === "admin";

  const {
    data: users = [],
    isLoading,
    error: queryError,
  } = useQuery({
    queryKey: ["users", apiBaseUrl, accessToken],
    queryFn: () => client.listUsers(),
    enabled: isAuthenticated && isAdmin,
  });

  const [fullName, setFullName] = useState("");
  const [email, setEmail] = useState("");
  const [role, setRole] = useState<RbacRole>("security_engineer");
  const [password, setPassword] = useState("");
  const [showPassword, setShowPassword] = useState(false);

  const [banner, setBanner] = useState<{ kind: "ok" | "err"; text: string } | null>(null);
  const [confirmDeleteId, setConfirmDeleteId] = useState<string | null>(null);

  const createMutation = useMutation({
    mutationFn: () =>
      client.createUser({
        full_name: fullName.trim(),
        email: email.trim(),
        role,
        password,
      }),
    onSuccess: (created) => {
      queryClient.invalidateQueries({ queryKey: ["users"] });
      setFullName("");
      setEmail("");
      setPassword("");
      setRole("security_engineer");
      setBanner({
        kind: "ok",
        text: `Provisioned operator ${created.email} with role ${created.role}.`,
      });
    },
    onError: (err) => {
      setBanner({
        kind: "err",
        text: err instanceof ApiError ? err.message : "Failed to provision user.",
      });
    },
  });

  const updateMutation = useMutation({
    mutationFn: ({
      userId,
      payload,
    }: {
      userId: string;
      payload: { role?: RbacRole; is_active?: boolean };
    }) => client.updateUser(userId, payload),
    onSuccess: (updated) => {
      queryClient.invalidateQueries({ queryKey: ["users"] });
      setBanner({
        kind: "ok",
        text: `Updated ${updated.email} (${updated.role} · ${updated.is_active ? "Active" : "Suspended"}).`,
      });
    },
    onError: (err) => {
      setBanner({
        kind: "err",
        text: err instanceof ApiError ? err.message : "Failed to update user.",
      });
    },
  });

  const deleteMutation = useMutation({
    mutationFn: (userId: string) => client.deleteUser(userId),
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ["users"] });
      setConfirmDeleteId(null);
      setBanner({
        kind: "ok",
        text: "Operator account permanently removed and logged to audit chain.",
      });
    },
    onError: (err) => {
      setBanner({
        kind: "err",
        text: err instanceof ApiError ? err.message : "Failed to delete user.",
      });
    },
  });

  function handleCreate(e: React.FormEvent) {
    e.preventDefault();
    setBanner(null);
    if (password.length < 12) {
      setBanner({ kind: "err", text: "Password must be at least 12 characters." });
      return;
    }
    createMutation.mutate();
  }

  if (!isAdmin) {
    return (
      <div className="space-y-5">
        <div>
          <div className="font-mono text-[10px] font-semibold uppercase tracking-[0.16em] text-accent">
            GOVERNANCE · ROLE-BASED ACCESS CONTROL
          </div>
          <h1 className="mt-1 text-xl font-bold tracking-[-0.025em]">User Management</h1>
        </div>
        <Card className="border-accent/40">
          <CardBody className="flex items-start gap-3">
            <Lock className="mt-0.5 h-5 w-5 shrink-0 text-accent" />
            <div>
              <h2 className="font-mono text-sm font-semibold text-foreground">
                Administrator Privilege Required
              </h2>
              <p className="mt-1 text-xs text-muted">
                Your active account (
                <span className="font-mono text-foreground">{currentUser?.email}</span>) holds the{" "}
                <span className="font-mono uppercase text-accent">{currentUser?.role}</span> role.
                Managing organization operators requires the{" "}
                <span className="font-mono">users:manage</span> permission assigned to{" "}
                <span className="font-mono">admin</span> accounts.
              </p>
            </div>
          </CardBody>
        </Card>
      </div>
    );
  }

  const activeCount = users.filter((u) => u.is_active).length;
  const adminCount = users.filter((u) => u.role === "admin").length;
  const suspendedCount = users.length - activeCount;

  return (
    <div className="space-y-5">
      <div className="flex flex-wrap items-end justify-between gap-3">
        <div>
          <div className="font-mono text-[10px] font-semibold uppercase tracking-[0.16em] text-accent">
            GOVERNANCE · IDENTITY &amp; RBAC
          </div>
          <h1 className="mt-1 text-xl font-bold tracking-[-0.025em]">User Management</h1>
        </div>
        <div className="inline-flex items-center gap-2 rounded-[4px] border border-border bg-surface px-2.5 py-1 font-mono text-[11px] text-muted">
          <LedDot tone="ok" />
          <span>Tenant-Scoped · Argon2id · Audit Logged</span>
        </div>
      </div>

      {/* KPI Strip */}
      <div className="grid grid-cols-2 gap-4 lg:grid-cols-4">
        <MetricBox label="Total Operators" value={String(users.length)} />
        <MetricBox label="Active Accounts" value={String(activeCount)} tone="ok" />
        <MetricBox label="Administrators" value={String(adminCount)} tone="accent" />
        <MetricBox
          label="Suspended"
          value={String(suspendedCount)}
          tone={suspendedCount > 0 ? "critical" : "default"}
        />
      </div>

      {banner && (
        <div
          role="status"
          className={`flex items-center gap-2.5 rounded-chassis border px-4 py-3 text-xs ${
            banner.kind === "ok"
              ? "border-led-ok/40 bg-led-ok/10 text-led-ok"
              : "border-led-critical/40 bg-led-critical/10 text-led-critical"
          }`}
        >
          {banner.kind === "ok" ? (
            <CheckCircle2 className="h-4 w-4 shrink-0" />
          ) : (
            <AlertCircle className="h-4 w-4 shrink-0" />
          )}
          <span>{banner.text}</span>
        </div>
      )}

      <div className="grid grid-cols-1 gap-4 xl:grid-cols-12">
        {/* Provision New Operator */}
        <Card className="xl:col-span-4">
          <CardHeader
            eyebrow="PROVISIONING"
            title="Add Organization Operator"
            subtitle="Argon2id hashing with mandatory 12+ character passphrase"
            action={<UserPlus className="h-4 w-4 text-accent" />}
          />
          <CardBody>
            <form onSubmit={handleCreate} className="space-y-3.5 text-xs">
              <div>
                <label
                  htmlFor="new-user-name"
                  className="block font-mono text-[10px] uppercase tracking-[0.1em] text-muted"
                >
                  Full Name
                </label>
                <input
                  id="new-user-name"
                  type="text"
                  required
                  value={fullName}
                  onChange={(e) => setFullName(e.target.value)}
                  placeholder="Alex Morgan"
                  className="mt-1 w-full rounded-[4px] border border-border bg-surface-elevated px-3 py-2 font-mono text-xs text-foreground focus:border-accent focus:outline-none"
                />
              </div>

              <div>
                <label
                  htmlFor="new-user-email"
                  className="block font-mono text-[10px] uppercase tracking-[0.1em] text-muted"
                >
                  Email Address
                </label>
                <input
                  id="new-user-email"
                  type="email"
                  required
                  value={email}
                  onChange={(e) => setEmail(e.target.value)}
                  placeholder="operator@organization.com"
                  className="mt-1 w-full rounded-[4px] border border-border bg-surface-elevated px-3 py-2 font-mono text-xs text-foreground focus:border-accent focus:outline-none"
                />
              </div>

              <div>
                <label
                  htmlFor="new-user-role"
                  className="block font-mono text-[10px] uppercase tracking-[0.1em] text-muted"
                >
                  RBAC Role
                </label>
                <select
                  id="new-user-role"
                  value={role}
                  onChange={(e) => setRole(e.target.value as RbacRole)}
                  className="mt-1 w-full rounded-[4px] border border-border bg-surface-elevated px-3 py-2 font-mono text-xs text-foreground focus:border-accent focus:outline-none"
                >
                  {ROLE_OPTIONS.map((opt) => (
                    <option key={opt.value} value={opt.value}>
                      {opt.label} ({opt.value})
                    </option>
                  ))}
                </select>
              </div>

              <div>
                <label
                  htmlFor="new-user-password"
                  className="block font-mono text-[10px] uppercase tracking-[0.1em] text-muted"
                >
                  Initial Password (min 12 chars)
                </label>
                <div className="relative mt-1">
                  <input
                    id="new-user-password"
                    type={showPassword ? "text" : "password"}
                    required
                    minLength={12}
                    value={password}
                    onChange={(e) => setPassword(e.target.value)}
                    placeholder="Minimum 12 characters"
                    className="w-full rounded-[4px] border border-border bg-surface-elevated px-3 py-2 pr-9 font-mono text-xs text-foreground focus:border-accent focus:outline-none"
                  />
                  <button
                    type="button"
                    onClick={() => setShowPassword((v) => !v)}
                    aria-label={showPassword ? "Hide password" : "Show password"}
                    className="absolute right-2.5 top-1/2 -translate-y-1/2 text-muted hover:text-foreground"
                  >
                    {showPassword ? (
                      <EyeOff className="h-3.5 w-3.5" />
                    ) : (
                      <Eye className="h-3.5 w-3.5" />
                    )}
                  </button>
                </div>
              </div>

              <button
                type="submit"
                disabled={createMutation.isPending}
                className="inline-flex w-full items-center justify-center gap-2 rounded-[4px] bg-accent px-4 py-2 font-mono text-xs font-bold uppercase tracking-[0.06em] text-black transition-opacity hover:opacity-90 disabled:opacity-50"
              >
                <UserPlus className="h-3.5 w-3.5" />
                <span>{createMutation.isPending ? "Provisioning..." : "Create Operator"}</span>
              </button>
            </form>
          </CardBody>
        </Card>

        {/* Directory Table */}
        <Card className="xl:col-span-8">
          <CardHeader
            eyebrow="IDENTITY DIRECTORY"
            title={`Organization Operators (${users.length})`}
            subtitle="Self-demotion and self-deletion are blocked server-side"
            action={<Users className="h-4 w-4 text-accent" />}
          />
          {queryError ? (
            <CardBody>
              <div className="rounded-[4px] border border-led-critical/40 bg-led-critical/10 p-4 text-xs text-led-critical">
                {queryError instanceof ApiError
                  ? queryError.message
                  : "Failed to load user directory."}
              </div>
            </CardBody>
          ) : isLoading ? (
            <CardBody className="py-10 text-center font-mono text-xs text-muted">
              Loading operators...
            </CardBody>
          ) : (
            <div className="overflow-x-auto">
              <table className="w-full text-left text-xs">
                <thead className="border-b border-border bg-surface-elevated/80 font-mono text-[10px] uppercase tracking-[0.1em] text-muted">
                  <tr>
                    <th className="px-4 py-2.5">Operator</th>
                    <th className="px-3 py-2.5">Role</th>
                    <th className="px-3 py-2.5">Status</th>
                    <th className="px-3 py-2.5">Created</th>
                    <th className="px-4 py-2.5 text-right">Actions</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-border/80">
                  {users.map((u: UserAccount) => {
                    const isSelf = u.id === currentUser?.id;
                    return (
                      <tr key={u.id} className="hover:bg-surface-elevated/40">
                        <td className="px-4 py-3">
                          <div className="flex items-center gap-2 font-medium text-foreground">
                            <span>{u.full_name}</span>
                            {isSelf && (
                              <span className="rounded bg-accent/15 px-1.5 py-0.5 font-mono text-[9px] font-semibold uppercase text-accent">
                                You
                              </span>
                            )}
                          </div>
                          <div className="font-mono text-[11px] text-muted">{u.email}</div>
                        </td>
                        <td className="px-3 py-3">
                          <select
                            aria-label={`Role for ${u.email}`}
                            disabled={isSelf || updateMutation.isPending}
                            value={u.role}
                            onChange={(e) =>
                              updateMutation.mutate({
                                userId: u.id,
                                payload: { role: e.target.value as RbacRole },
                              })
                            }
                            className="rounded-[4px] border border-border bg-surface-elevated px-2 py-1 font-mono text-[11px] text-foreground disabled:cursor-not-allowed disabled:opacity-60"
                          >
                            {ROLE_OPTIONS.map((opt) => (
                              <option key={opt.value} value={opt.value}>
                                {opt.label}
                              </option>
                            ))}
                          </select>
                        </td>
                        <td className="px-3 py-3">
                          <button
                            type="button"
                            disabled={isSelf || updateMutation.isPending}
                            onClick={() =>
                              updateMutation.mutate({
                                userId: u.id,
                                payload: { is_active: !u.is_active },
                              })
                            }
                            className={`inline-flex items-center gap-1.5 rounded-[4px] border px-2 py-1 font-mono text-[10px] font-semibold uppercase tracking-[0.06em] transition-colors disabled:cursor-not-allowed disabled:opacity-60 ${
                              u.is_active
                                ? "border-led-ok/40 bg-led-ok/10 text-led-ok hover:bg-led-ok/20"
                                : "border-led-critical/40 bg-led-critical/10 text-led-critical hover:bg-led-critical/20"
                            }`}
                          >
                            <LedDot tone={u.is_active ? "ok" : "critical"} />
                            <span>{u.is_active ? "Active" : "Suspended"}</span>
                          </button>
                        </td>
                        <td className="px-3 py-3 font-mono text-[11px] text-muted tabular-nums">
                          {new Date(u.created_at).toLocaleDateString()}
                        </td>
                        <td className="px-4 py-3 text-right">
                          {isSelf ? (
                            <span className="font-mono text-[10px] text-muted">Protected</span>
                          ) : confirmDeleteId === u.id ? (
                            <div className="inline-flex items-center gap-1.5">
                              <button
                                type="button"
                                disabled={deleteMutation.isPending}
                                onClick={() => deleteMutation.mutate(u.id)}
                                className="rounded-[4px] border border-led-critical bg-led-critical/15 px-2 py-1 font-mono text-[10px] font-semibold text-led-critical hover:bg-led-critical/25"
                              >
                                Confirm
                              </button>
                              <button
                                type="button"
                                onClick={() => setConfirmDeleteId(null)}
                                className="rounded-[4px] border border-border px-2 py-1 font-mono text-[10px] text-muted hover:text-foreground"
                              >
                                Cancel
                              </button>
                            </div>
                          ) : (
                            <button
                              type="button"
                              onClick={() => setConfirmDeleteId(u.id)}
                              aria-label={`Delete ${u.email}`}
                              className="inline-flex items-center gap-1 rounded-[4px] border border-border px-2 py-1 font-mono text-[10px] text-muted transition-colors hover:border-led-critical/50 hover:text-led-critical"
                            >
                              <Trash2 className="h-3 w-3" />
                              <span>Remove</span>
                            </button>
                          )}
                        </td>
                      </tr>
                    );
                  })}
                </tbody>
              </table>
            </div>
          )}
        </Card>
      </div>

      {/* RBAC Matrix */}
      <Card>
        <CardHeader
          eyebrow="POLICY REFERENCE"
          title="RBAC Role Permission Matrix"
          subtitle="Default-deny dependencies enforced on every FastAPI route"
          action={<Shield className="h-4 w-4 text-accent" />}
        />
        <CardBody>
          <div className="grid grid-cols-1 gap-3 md:grid-cols-2 lg:grid-cols-4">
            {ROLE_OPTIONS.map((opt) => (
              <div
                key={opt.value}
                className="rounded-chassis border border-border bg-surface-elevated/35 p-3.5 text-xs"
              >
                <div className="font-mono text-xs font-bold uppercase tracking-[0.06em] text-accent">
                  {opt.label}
                </div>
                <p className="mt-1.5 leading-relaxed text-muted">{opt.summary}</p>
              </div>
            ))}
          </div>
        </CardBody>
      </Card>
    </div>
  );
}

function MetricBox({
  label,
  value,
  tone = "default",
}: {
  label: string;
  value: string;
  tone?: "default" | "ok" | "accent" | "critical";
}) {
  const color =
    tone === "ok"
      ? "text-led-ok"
      : tone === "accent"
        ? "text-accent"
        : tone === "critical"
          ? "text-led-critical"
          : "text-foreground";
  return (
    <Card>
      <CardBody>
        <div className="font-mono text-[10px] uppercase tracking-[0.12em] text-muted">{label}</div>
        <div className={`mt-1.5 font-mono text-2xl font-bold tabular-nums ${color}`}>{value}</div>
      </CardBody>
    </Card>
  );
}
