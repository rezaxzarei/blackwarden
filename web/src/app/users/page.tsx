"use client";

import React, { useMemo, useState } from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import {
  AlertCircle,
  CheckCircle2,
  Eye,
  EyeOff,
  Lock,
  Search,
  Shield,
  Trash2,
  UserPlus,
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
    summary: "Read-only access to Overview, Assets, and Findings dashboards.",
  },
];

function initialsOf(name: string, email: string): string {
  const src = name.trim() || email.split("@")[0] || "OP";
  const parts = src.split(/\s+/).filter(Boolean);
  const first = parts[0];
  const last = parts[parts.length - 1];
  if (parts.length >= 2 && first && last) {
    return `${first.charAt(0)}${last.charAt(0)}`.toUpperCase();
  }
  return src.slice(0, 2).toUpperCase();
}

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

  const [activeTab, setActiveTab] = useState<"members" | "roles">("members");
  const [search, setSearch] = useState("");
  const [roleFilter, setRoleFilter] = useState<string>("all");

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
        text: err instanceof ApiError ? err.message : "Failed to provision operator.",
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
        text: err instanceof ApiError ? err.message : "Failed to update operator.",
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
        text: err instanceof ApiError ? err.message : "Failed to remove operator.",
      });
    },
  });

  const filteredUsers = useMemo(() => {
    const q = search.trim().toLowerCase();
    return users.filter((u) => {
      if (roleFilter !== "all" && u.role !== roleFilter) return false;
      if (!q) return true;
      return (
        u.full_name.toLowerCase().includes(q) ||
        u.email.toLowerCase().includes(q) ||
        u.role.toLowerCase().includes(q)
      );
    });
  }, [users, search, roleFilter]);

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
      <div className="flex flex-col gap-6">
        <div className="flex flex-col gap-1">
          <h1 className="text-2xl font-semibold tracking-tight text-foreground">Team</h1>
          <p className="text-sm text-muted-foreground">
            Organization operators and role-based access controls.
          </p>
        </div>
        <Card className="border-primary/30">
          <CardBody className="flex items-start gap-3">
            <Lock className="mt-0.5 h-5 w-5 shrink-0 text-primary" />
            <div>
              <h2 className="text-sm font-semibold text-foreground">
                Administrator privilege required
              </h2>
              <p className="mt-1 text-sm text-muted-foreground">
                Your active account (
                <span className="font-mono text-foreground">{currentUser?.email}</span>) holds the{" "}
                <span className="font-mono uppercase text-primary">{currentUser?.role}</span> role.
                Managing team operators requires the <span className="font-mono">users:manage</span>{" "}
                permission assigned to <span className="font-mono">admin</span> accounts.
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
    <div className="flex flex-col gap-6">
      {/* Header */}
      <div className="flex flex-wrap items-center justify-between gap-4">
        <div className="flex flex-col gap-1">
          <h1 className="text-2xl font-semibold tracking-tight text-foreground">Team</h1>
          <p className="text-sm text-muted-foreground">
            Tenant-scoped operators protected with Argon2id hashing and full audit logging.
          </p>
        </div>

        <div className="flex items-center gap-1 rounded-xl border border-border/60 bg-muted/60 p-1">
          <button
            type="button"
            onClick={() => setActiveTab("members")}
            className={`rounded-lg px-3.5 py-1.5 text-xs font-medium transition-colors ${
              activeTab === "members"
                ? "bg-card text-foreground shadow-sm"
                : "text-muted-foreground hover:text-foreground"
            }`}
          >
            Members ({users.length})
          </button>
          <button
            type="button"
            onClick={() => setActiveTab("roles")}
            className={`rounded-lg px-3.5 py-1.5 text-xs font-medium transition-colors ${
              activeTab === "roles"
                ? "bg-card text-foreground shadow-sm"
                : "text-muted-foreground hover:text-foreground"
            }`}
          >
            Roles ({ROLE_OPTIONS.length})
          </button>
        </div>
      </div>

      {/* Divided KPI Strip */}
      <div className="grid grid-cols-2 divide-y divide-border/50 rounded-2xl border border-border/50 bg-card/70 shadow-sm backdrop-blur-xl lg:grid-cols-4 lg:divide-x lg:divide-y-0">
        <MetricCell label="Total operators" value={String(users.length)} />
        <MetricCell label="Active accounts" value={String(activeCount)} tone="ok" />
        <MetricCell label="Administrators" value={String(adminCount)} tone="primary" />
        <MetricCell
          label="Suspended"
          value={String(suspendedCount)}
          tone={suspendedCount > 0 ? "destructive" : "default"}
        />
      </div>

      {banner && (
        <div
          role="status"
          className={`flex items-center gap-2.5 rounded-2xl border px-4 py-3 text-sm ${
            banner.kind === "ok"
              ? "border-chart-4/35 bg-chart-4/10 text-chart-4"
              : "border-destructive/35 bg-destructive/10 text-destructive"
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

      {activeTab === "members" ? (
        <div className="grid items-start gap-6 xl:grid-cols-12">
          {/* Directory Column */}
          <div className="flex flex-col gap-4 xl:col-span-8">
            <div className="flex flex-wrap items-center gap-3 rounded-2xl border border-border/50 bg-card/80 p-4 shadow-sm backdrop-blur-xl">
              <div className="relative min-w-[200px] flex-1">
                <Search className="pointer-events-none absolute left-3.5 top-3 h-4 w-4 text-muted-foreground" />
                <input
                  type="search"
                  value={search}
                  onChange={(e) => setSearch(e.target.value)}
                  placeholder="Search operators by name or email..."
                  className="h-10 w-full rounded-xl border border-border/50 bg-background/70 pl-10 pr-3.5 text-sm text-foreground placeholder:text-muted-foreground focus:border-primary focus:outline-none"
                />
              </div>
              <select
                value={roleFilter}
                onChange={(e) => setRoleFilter(e.target.value)}
                aria-label="Filter by role"
                className="h-10 rounded-xl border border-border/50 bg-background/70 px-3 text-sm text-foreground focus:border-primary focus:outline-none"
              >
                <option value="all">All roles</option>
                {ROLE_OPTIONS.map((opt) => (
                  <option key={opt.value} value={opt.value}>
                    {opt.label}
                  </option>
                ))}
              </select>
            </div>

            <Card className="overflow-hidden">
              {queryError ? (
                <CardBody>
                  <div className="rounded-xl border border-destructive/35 bg-destructive/10 p-4 text-xs text-destructive">
                    {queryError instanceof ApiError
                      ? queryError.message
                      : "Failed to load user directory."}
                  </div>
                </CardBody>
              ) : isLoading ? (
                <CardBody className="py-12 text-center text-sm text-muted-foreground">
                  Loading operators...
                </CardBody>
              ) : (
                <div className="overflow-x-auto">
                  <table className="w-full text-left text-sm">
                    <thead>
                      <tr className="h-11 border-b border-border/50 bg-muted/50 text-xs font-medium text-muted-foreground">
                        <th className="px-5">Member</th>
                        <th className="px-4">Role</th>
                        <th className="px-4">Status</th>
                        <th className="px-4">Added</th>
                        <th className="px-5 text-right">Actions</th>
                      </tr>
                    </thead>
                    <tbody className="divide-y divide-border/50">
                      {filteredUsers.map((u: UserAccount) => {
                        const isSelf = u.id === currentUser?.id;
                        return (
                          <tr key={u.id} className="transition-colors hover:bg-muted/35">
                            <td className="px-5 py-3.5">
                              <div className="flex items-center gap-3">
                                <div className="flex h-9 w-9 shrink-0 items-center justify-center rounded-full bg-muted text-xs font-semibold text-foreground">
                                  {initialsOf(u.full_name, u.email)}
                                </div>
                                <div className="min-w-0">
                                  <div className="flex items-center gap-2 font-medium text-foreground">
                                    <span className="truncate">{u.full_name}</span>
                                    {isSelf && (
                                      <span className="rounded-md bg-primary/15 px-1.5 py-0.5 font-mono text-[10px] font-semibold uppercase text-primary">
                                        You
                                      </span>
                                    )}
                                  </div>
                                  <div className="truncate font-mono text-xs text-muted-foreground">
                                    {u.email}
                                  </div>
                                </div>
                              </div>
                            </td>
                            <td className="px-4 py-3.5">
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
                                className="h-9 rounded-xl border border-border/60 bg-background/70 px-2.5 text-xs text-foreground disabled:cursor-not-allowed disabled:opacity-60"
                              >
                                {ROLE_OPTIONS.map((opt) => (
                                  <option key={opt.value} value={opt.value}>
                                    {opt.label}
                                  </option>
                                ))}
                              </select>
                            </td>
                            <td className="px-4 py-3.5">
                              <button
                                type="button"
                                disabled={isSelf || updateMutation.isPending}
                                onClick={() =>
                                  updateMutation.mutate({
                                    userId: u.id,
                                    payload: { is_active: !u.is_active },
                                  })
                                }
                                className={`inline-flex items-center gap-1.5 rounded-lg border px-2.5 py-1 font-mono text-[10px] font-semibold uppercase transition-colors disabled:cursor-not-allowed disabled:opacity-60 ${
                                  u.is_active
                                    ? "border-chart-4/35 bg-chart-4/10 text-chart-4 hover:bg-chart-4/20"
                                    : "border-destructive/35 bg-destructive/10 text-destructive hover:bg-destructive/20"
                                }`}
                              >
                                <LedDot tone={u.is_active ? "ok" : "critical"} />
                                <span>{u.is_active ? "Active" : "Suspended"}</span>
                              </button>
                            </td>
                            <td className="px-4 py-3.5 font-mono text-xs text-muted-foreground tabular-nums">
                              {new Date(u.created_at).toLocaleDateString()}
                            </td>
                            <td className="px-5 py-3.5 text-right">
                              {isSelf ? (
                                <span className="font-mono text-xs text-muted-foreground">
                                  Protected
                                </span>
                              ) : confirmDeleteId === u.id ? (
                                <div className="inline-flex items-center gap-1.5">
                                  <button
                                    type="button"
                                    disabled={deleteMutation.isPending}
                                    onClick={() => deleteMutation.mutate(u.id)}
                                    className="rounded-lg border border-destructive bg-destructive/15 px-2.5 py-1 text-xs font-medium text-destructive hover:bg-destructive/25"
                                  >
                                    Confirm
                                  </button>
                                  <button
                                    type="button"
                                    onClick={() => setConfirmDeleteId(null)}
                                    className="rounded-lg border border-border/60 px-2.5 py-1 text-xs text-muted-foreground hover:text-foreground"
                                  >
                                    Cancel
                                  </button>
                                </div>
                              ) : (
                                <button
                                  type="button"
                                  onClick={() => setConfirmDeleteId(u.id)}
                                  aria-label={`Delete ${u.email}`}
                                  className="inline-flex items-center gap-1.5 rounded-xl border border-border/60 px-2.5 py-1.5 text-xs text-muted-foreground transition-colors hover:border-destructive/40 hover:text-destructive"
                                >
                                  <Trash2 className="h-3.5 w-3.5" />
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

          {/* Provision New Operator Card */}
          <Card className="xl:col-span-4">
            <CardHeader
              title="Add operator"
              subtitle="Argon2id hashing with mandatory 12+ character passphrase"
              action={<UserPlus className="h-4 w-4 text-primary" />}
            />
            <CardBody>
              <form onSubmit={handleCreate} className="space-y-4">
                <div>
                  <label
                    htmlFor="new-user-name"
                    className="block text-xs font-medium text-muted-foreground"
                  >
                    Full name
                  </label>
                  <input
                    id="new-user-name"
                    type="text"
                    required
                    value={fullName}
                    onChange={(e) => setFullName(e.target.value)}
                    placeholder="Alex Morgan"
                    className="mt-1.5 h-10 w-full rounded-xl border border-border/60 bg-background/70 px-3.5 text-sm text-foreground focus:border-primary focus:outline-none"
                  />
                </div>

                <div>
                  <label
                    htmlFor="new-user-email"
                    className="block text-xs font-medium text-muted-foreground"
                  >
                    Email address
                  </label>
                  <input
                    id="new-user-email"
                    type="email"
                    required
                    value={email}
                    onChange={(e) => setEmail(e.target.value)}
                    placeholder="operator@organization.com"
                    className="mt-1.5 h-10 w-full rounded-xl border border-border/60 bg-background/70 px-3.5 text-sm text-foreground focus:border-primary focus:outline-none"
                  />
                </div>

                <div>
                  <label
                    htmlFor="new-user-role"
                    className="block text-xs font-medium text-muted-foreground"
                  >
                    RBAC role
                  </label>
                  <select
                    id="new-user-role"
                    value={role}
                    onChange={(e) => setRole(e.target.value as RbacRole)}
                    className="mt-1.5 h-10 w-full rounded-xl border border-border/60 bg-background/70 px-3 text-sm text-foreground focus:border-primary focus:outline-none"
                  >
                    {ROLE_OPTIONS.map((opt) => (
                      <option key={opt.value} value={opt.value}>
                        {opt.label}
                      </option>
                    ))}
                  </select>
                </div>

                <div>
                  <label
                    htmlFor="new-user-password"
                    className="block text-xs font-medium text-muted-foreground"
                  >
                    Initial password (min 12 chars)
                  </label>
                  <div className="relative mt-1.5">
                    <input
                      id="new-user-password"
                      type={showPassword ? "text" : "password"}
                      required
                      minLength={12}
                      value={password}
                      onChange={(e) => setPassword(e.target.value)}
                      placeholder="Minimum 12 characters"
                      className="h-10 w-full rounded-xl border border-border/60 bg-background/70 px-3.5 pr-10 text-sm text-foreground focus:border-primary focus:outline-none"
                    />
                    <button
                      type="button"
                      onClick={() => setShowPassword((v) => !v)}
                      aria-label={showPassword ? "Hide password" : "Show password"}
                      className="absolute right-3 top-1/2 -translate-y-1/2 text-muted-foreground hover:text-foreground"
                    >
                      {showPassword ? (
                        <EyeOff className="h-4 w-4" />
                      ) : (
                        <Eye className="h-4 w-4" />
                      )}
                    </button>
                  </div>
                </div>

                <button
                  type="submit"
                  disabled={createMutation.isPending}
                  className="inline-flex h-10 w-full items-center justify-center gap-2 rounded-xl bg-primary px-4 text-sm font-medium text-primary-foreground shadow-sm transition-opacity hover:opacity-90 disabled:opacity-50"
                >
                  <UserPlus className="h-4 w-4" />
                  <span>{createMutation.isPending ? "Provisioning..." : "Create operator"}</span>
                </button>
              </form>
            </CardBody>
          </Card>
        </div>
      ) : (
        <div className="grid gap-4 md:grid-cols-2">
          {ROLE_OPTIONS.map((opt) => (
            <Card key={opt.value} className="p-5">
              <div className="flex items-center gap-2">
                <Shield className="h-4 w-4 text-primary" />
                <h2 className="text-base font-semibold text-foreground">{opt.label}</h2>
                <span className="rounded-lg bg-muted/70 px-2 py-0.5 font-mono text-[11px] text-muted-foreground">
                  {opt.value}
                </span>
              </div>
              <p className="mt-2.5 text-sm leading-relaxed text-muted-foreground">{opt.summary}</p>
            </Card>
          ))}
        </div>
      )}
    </div>
  );
}

function MetricCell({
  label,
  value,
  tone = "default",
}: {
  label: string;
  value: string;
  tone?: "default" | "ok" | "primary" | "destructive";
}) {
  const color =
    tone === "ok"
      ? "text-chart-4"
      : tone === "primary"
        ? "text-primary"
        : tone === "destructive"
          ? "text-destructive"
          : "text-foreground";
  return (
    <div className="flex flex-col gap-1 px-5 py-4">
      <span className="text-xs text-muted-foreground">{label}</span>
      <span className={`font-mono text-2xl font-semibold tracking-tight tabular-nums ${color}`}>
        {value}
      </span>
    </div>
  );
}
