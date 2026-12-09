"use client";

import React, { useEffect, useState } from "react";
import { useRouter } from "next/navigation";
import {
  AlertCircle,
  ChevronDown,
  ChevronUp,
  KeyRound,
  Lock,
  Moon,
  ShieldCheck,
  Sun,
  UserPlus,
} from "lucide-react";
import { useAppPreferences } from "@/components/providers";
import { ApiError } from "@/lib/api-client";
import { LedDot } from "@/components/ui/badge";

type AuthMode = "signin" | "bootstrap";

function slugify(value: string): string {
  return value
    .toLowerCase()
    .trim()
    .replace(/[^a-z0-9]+/g, "-")
    .replace(/^-+|-+$/g, "")
    .slice(0, 64);
}

export default function LoginPage() {
  const router = useRouter();
  const {
    theme,
    toggleTheme,
    apiBaseUrl,
    isAuthenticated,
    isAuthReady,
    signIn,
    bootstrapOrganization,
  } = useAppPreferences();

  const [mode, setMode] = useState<AuthMode>("signin");
  const [showAdvanced, setShowAdvanced] = useState(false);
  const [endpointUrl, setEndpointUrl] = useState(apiBaseUrl);

  // Sign-In fields
  const [email, setEmail] = useState("");
  const [password, setPassword] = useState("");
  const [organizationId, setOrganizationId] = useState("");

  // Initial Setup (Bootstrap) fields
  const [orgName, setOrgName] = useState("");
  const [orgSlug, setOrgSlug] = useState("");
  const [slugTouched, setSlugTouched] = useState(false);
  const [adminName, setAdminName] = useState("");
  const [adminEmail, setAdminEmail] = useState("");
  const [adminPassword, setAdminPassword] = useState("");

  const [submitting, setSubmitting] = useState(false);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    setEndpointUrl(apiBaseUrl);
  }, [apiBaseUrl]);

  useEffect(() => {
    if (isAuthReady && isAuthenticated) {
      router.replace("/");
    }
  }, [isAuthReady, isAuthenticated, router]);

  function handleOrgNameChange(val: string) {
    setOrgName(val);
    if (!slugTouched) {
      setOrgSlug(slugify(val));
    }
  }

  async function handleSignIn(e: React.FormEvent) {
    e.preventDefault();
    setError(null);
    setSubmitting(true);
    try {
      await signIn(
        {
          email: email.trim(),
          password,
          organization_id: organizationId.trim() || undefined,
        },
        endpointUrl
      );
      router.replace("/");
    } catch (err) {
      if (err instanceof ApiError) {
        setError(err.message);
      } else {
        setError("Unable to reach the Blackwarden Control Plane. Verify the endpoint URL.");
      }
    } finally {
      setSubmitting(false);
    }
  }

  async function handleBootstrap(e: React.FormEvent) {
    e.preventDefault();
    setError(null);
    if (adminPassword.length < 12) {
      setError("Administrator password must be at least 12 characters.");
      return;
    }
    setSubmitting(true);
    try {
      await bootstrapOrganization(
        {
          organization_name: orgName.trim(),
          organization_slug: (orgSlug.trim() || slugify(orgName)) || "primary-org",
          admin_email: adminEmail.trim(),
          admin_password: adminPassword,
          admin_full_name: adminName.trim(),
        },
        endpointUrl
      );
      router.replace("/");
    } catch (err) {
      if (err instanceof ApiError) {
        setError(err.message);
      } else {
        setError("Unable to initialize organization. Verify the Control Plane endpoint is running.");
      }
    } finally {
      setSubmitting(false);
    }
  }

  return (
    <div className="relative flex min-h-screen flex-col justify-between bg-canvas px-4 py-8 text-foreground">
      {/* Top Bar */}
      <header className="mx-auto flex w-full max-w-5xl items-center justify-between">
        <div className="flex items-center gap-2.5">
          <div className="flex h-8 w-8 items-center justify-center rounded-[4px] border border-accent/50 bg-accent/15 font-mono text-xs font-bold text-accent">
            BW
          </div>
          <div className="leading-none">
            <div className="font-mono text-xs font-bold tracking-[0.08em] text-foreground">
              BLACKWARDEN
            </div>
            <div className="mt-1 font-mono text-[9px] uppercase tracking-[0.14em] text-muted">
              RING -3 OOB SECURITY CONTROL PLANE
            </div>
          </div>
        </div>

        <button
          type="button"
          onClick={toggleTheme}
          aria-label="Toggle color theme"
          className="inline-flex items-center gap-1.5 rounded-[4px] border border-border bg-surface px-2.5 py-1.5 font-mono text-[10px] font-medium uppercase tracking-[0.06em] text-foreground transition-colors hover:border-border-strong"
        >
          {theme === "dark" ? (
            <>
              <Sun className="h-3.5 w-3.5 text-accent" />
              <span>Light</span>
            </>
          ) : (
            <>
              <Moon className="h-3.5 w-3.5 text-foreground" />
              <span>Dark</span>
            </>
          )}
        </button>
      </header>

      {/* Main Centered Auth Chassis */}
      <main className="mx-auto my-8 w-full max-w-[440px]">
        <div className="overflow-hidden rounded-chassis border border-border-strong bg-surface shadow-2xl">
          {/* Hardware Header Strip */}
          <div className="border-b border-border bg-surface-elevated/60 px-6 py-5">
            <div className="flex items-center gap-2 font-mono text-[10px] uppercase tracking-[0.14em] text-muted">
              <LedDot tone="ok" />
              <span>Zero-Trust Operator Authentication</span>
            </div>
            <h1 className="mt-2 font-mono text-lg font-bold tracking-[-0.02em] text-foreground">
              {mode === "signin" ? "Operator Sign In" : "Initialize Control Plane"}
            </h1>
            <p className="mt-1 text-xs text-muted">
              {mode === "signin"
                ? "Authenticate with your organization credentials to access fleet posture and hardening controls."
                : "Create the initial organization and primary Administrator account on a fresh deployment."}
            </p>
          </div>

          {/* Mode Tabs */}
          <div className="grid grid-cols-2 border-b border-border bg-surface-elevated/30 font-mono text-[11px]">
            <button
              type="button"
              onClick={() => {
                setMode("signin");
                setError(null);
              }}
              className={`flex items-center justify-center gap-1.5 border-b-2 py-2.5 font-semibold uppercase tracking-[0.08em] transition-colors ${
                mode === "signin"
                  ? "border-accent text-foreground"
                  : "border-transparent text-muted hover:text-foreground"
              }`}
            >
              <KeyRound className="h-3.5 w-3.5" />
              Sign In
            </button>
            <button
              type="button"
              onClick={() => {
                setMode("bootstrap");
                setError(null);
              }}
              className={`flex items-center justify-center gap-1.5 border-b-2 py-2.5 font-semibold uppercase tracking-[0.08em] transition-colors ${
                mode === "bootstrap"
                  ? "border-accent text-foreground"
                  : "border-transparent text-muted hover:text-foreground"
              }`}
            >
              <UserPlus className="h-3.5 w-3.5" />
              Initial Setup
            </button>
          </div>

          {/* Form Body */}
          <div className="p-6">
            {error && (
              <div
                role="alert"
                className="mb-4 flex items-start gap-2.5 rounded-[4px] border border-led-critical/40 bg-led-critical/10 px-3 py-2.5 text-xs text-led-critical"
              >
                <AlertCircle className="mt-0.5 h-4 w-4 shrink-0" />
                <span>{error}</span>
              </div>
            )}

            {mode === "signin" ? (
              <form onSubmit={handleSignIn} className="space-y-4">
                <div>
                  <label
                    htmlFor="signin-email"
                    className="block font-mono text-[10px] font-semibold uppercase tracking-[0.12em] text-muted"
                  >
                    Email Address
                  </label>
                  <input
                    id="signin-email"
                    type="email"
                    required
                    autoComplete="username"
                    value={email}
                    onChange={(e) => setEmail(e.target.value)}
                    placeholder="admin@organization.com"
                    className="mt-1.5 w-full rounded-[4px] border border-border bg-surface-elevated px-3 py-2 font-mono text-xs text-foreground placeholder:text-muted/60 focus:border-accent focus:outline-none"
                  />
                </div>

                <div>
                  <label
                    htmlFor="signin-password"
                    className="block font-mono text-[10px] font-semibold uppercase tracking-[0.12em] text-muted"
                  >
                    Password
                  </label>
                  <input
                    id="signin-password"
                    type="password"
                    required
                    autoComplete="current-password"
                    value={password}
                    onChange={(e) => setPassword(e.target.value)}
                    placeholder="••••••••••••"
                    className="mt-1.5 w-full rounded-[4px] border border-border bg-surface-elevated px-3 py-2 font-mono text-xs text-foreground placeholder:text-muted/60 focus:border-accent focus:outline-none"
                  />
                </div>

                <div className="pt-1">
                  <button
                    type="button"
                    onClick={() => setShowAdvanced((v) => !v)}
                    className="inline-flex items-center gap-1 font-mono text-[10px] uppercase tracking-[0.1em] text-muted hover:text-foreground"
                  >
                    {showAdvanced ? (
                      <ChevronUp className="h-3.5 w-3.5" />
                    ) : (
                      <ChevronDown className="h-3.5 w-3.5" />
                    )}
                    <span>Connection &amp; Tenant Options</span>
                  </button>

                  {showAdvanced && (
                    <div className="mt-3 space-y-3 rounded-[4px] border border-border bg-surface-elevated/40 p-3">
                      <div>
                        <label
                          htmlFor="signin-endpoint"
                          className="block font-mono text-[10px] uppercase tracking-[0.1em] text-muted"
                        >
                          Control Plane API URL
                        </label>
                        <input
                          id="signin-endpoint"
                          type="url"
                          value={endpointUrl}
                          onChange={(e) => setEndpointUrl(e.target.value)}
                          placeholder="http://127.0.0.1:8000"
                          className="mt-1 w-full rounded-[4px] border border-border bg-surface px-2.5 py-1.5 font-mono text-xs text-foreground"
                        />
                      </div>
                      <div>
                        <label
                          htmlFor="signin-org"
                          className="block font-mono text-[10px] uppercase tracking-[0.1em] text-muted"
                        >
                          Organization UUID (Optional — Multi-Tenant)
                        </label>
                        <input
                          id="signin-org"
                          type="text"
                          value={organizationId}
                          onChange={(e) => setOrganizationId(e.target.value)}
                          placeholder="Auto-resolved if email is unique"
                          className="mt-1 w-full rounded-[4px] border border-border bg-surface px-2.5 py-1.5 font-mono text-xs text-foreground"
                        />
                      </div>
                    </div>
                  )}
                </div>

                <button
                  type="submit"
                  disabled={submitting}
                  className="inline-flex w-full items-center justify-center gap-2 rounded-[4px] bg-accent px-4 py-2.5 font-mono text-xs font-bold uppercase tracking-[0.08em] text-black transition-opacity hover:opacity-90 disabled:opacity-50"
                >
                  <Lock className="h-3.5 w-3.5" />
                  <span>{submitting ? "Authenticating..." : "Authenticate Session"}</span>
                </button>
              </form>
            ) : (
              <form onSubmit={handleBootstrap} className="space-y-3.5">
                <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
                  <div>
                    <label
                      htmlFor="boot-org-name"
                      className="block font-mono text-[10px] font-semibold uppercase tracking-[0.12em] text-muted"
                    >
                      Organization Name
                    </label>
                    <input
                      id="boot-org-name"
                      type="text"
                      required
                      value={orgName}
                      onChange={(e) => handleOrgNameChange(e.target.value)}
                      placeholder="Acme Infrastructure"
                      className="mt-1 w-full rounded-[4px] border border-border bg-surface-elevated px-3 py-2 font-mono text-xs text-foreground focus:border-accent focus:outline-none"
                    />
                  </div>
                  <div>
                    <label
                      htmlFor="boot-org-slug"
                      className="block font-mono text-[10px] font-semibold uppercase tracking-[0.12em] text-muted"
                    >
                      Tenant Slug
                    </label>
                    <input
                      id="boot-org-slug"
                      type="text"
                      required
                      pattern="[a-z0-9\-]+"
                      value={orgSlug}
                      onChange={(e) => {
                        setSlugTouched(true);
                        setOrgSlug(e.target.value.toLowerCase());
                      }}
                      placeholder="acme-infra"
                      className="mt-1 w-full rounded-[4px] border border-border bg-surface-elevated px-3 py-2 font-mono text-xs text-foreground focus:border-accent focus:outline-none"
                    />
                  </div>
                </div>

                <div>
                  <label
                    htmlFor="boot-admin-name"
                    className="block font-mono text-[10px] font-semibold uppercase tracking-[0.12em] text-muted"
                  >
                    Administrator Full Name
                  </label>
                  <input
                    id="boot-admin-name"
                    type="text"
                    required
                    value={adminName}
                    onChange={(e) => setAdminName(e.target.value)}
                    placeholder="Reza Zarei"
                    className="mt-1 w-full rounded-[4px] border border-border bg-surface-elevated px-3 py-2 font-mono text-xs text-foreground focus:border-accent focus:outline-none"
                  />
                </div>

                <div>
                  <label
                    htmlFor="boot-admin-email"
                    className="block font-mono text-[10px] font-semibold uppercase tracking-[0.12em] text-muted"
                  >
                    Administrator Email
                  </label>
                  <input
                    id="boot-admin-email"
                    type="email"
                    required
                    value={adminEmail}
                    onChange={(e) => setAdminEmail(e.target.value)}
                    placeholder="admin@organization.com"
                    className="mt-1 w-full rounded-[4px] border border-border bg-surface-elevated px-3 py-2 font-mono text-xs text-foreground focus:border-accent focus:outline-none"
                  />
                </div>

                <div>
                  <label
                    htmlFor="boot-admin-password"
                    className="block font-mono text-[10px] font-semibold uppercase tracking-[0.12em] text-muted"
                  >
                    Administrator Password (min 12 chars)
                  </label>
                  <input
                    id="boot-admin-password"
                    type="password"
                    required
                    minLength={12}
                    value={adminPassword}
                    onChange={(e) => setAdminPassword(e.target.value)}
                    placeholder="Minimum 12 characters"
                    className="mt-1 w-full rounded-[4px] border border-border bg-surface-elevated px-3 py-2 font-mono text-xs text-foreground focus:border-accent focus:outline-none"
                  />
                </div>

                <div>
                  <label
                    htmlFor="boot-endpoint"
                    className="block font-mono text-[10px] uppercase tracking-[0.1em] text-muted"
                  >
                    Control Plane API URL
                  </label>
                  <input
                    id="boot-endpoint"
                    type="url"
                    value={endpointUrl}
                    onChange={(e) => setEndpointUrl(e.target.value)}
                    className="mt-1 w-full rounded-[4px] border border-border bg-surface-elevated px-3 py-1.5 font-mono text-xs text-foreground"
                  />
                </div>

                <button
                  type="submit"
                  disabled={submitting}
                  className="inline-flex w-full items-center justify-center gap-2 rounded-[4px] bg-accent px-4 py-2.5 font-mono text-xs font-bold uppercase tracking-[0.08em] text-black transition-opacity hover:opacity-90 disabled:opacity-50"
                >
                  <ShieldCheck className="h-3.5 w-3.5" />
                  <span>{submitting ? "Initializing..." : "Create Organization & Admin"}</span>
                </button>
              </form>
            )}
          </div>
        </div>
      </main>

      {/* Footer Security Posture Notice */}
      <footer className="mx-auto flex w-full max-w-5xl flex-wrap items-center justify-between gap-2 border-t border-border pt-4 font-mono text-[10px] text-muted">
        <span>Argon2id Password Hashing · HS256 Short-Lived JWT · JTI Revocation</span>
        <span>Read-Only Assessment Mode Enforced</span>
      </footer>
    </div>
  );
}
