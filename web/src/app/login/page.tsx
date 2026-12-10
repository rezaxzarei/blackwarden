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

  const [email, setEmail] = useState("");
  const [password, setPassword] = useState("");
  const [organizationId, setOrganizationId] = useState("");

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
          organization_slug: orgSlug.trim() || slugify(orgName) || "primary-org",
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
        setError(
          "Unable to initialize organization. Verify the Control Plane endpoint is running."
        );
      }
    } finally {
      setSubmitting(false);
    }
  }

  return (
    <div className="relative flex min-h-screen flex-col justify-between bg-background px-4 py-6 text-foreground">
      {/* Top Floating Bar */}
      <header className="mx-auto flex h-16 w-full max-w-5xl items-center justify-between rounded-2xl border border-border/60 bg-card/70 px-6 shadow-sm backdrop-blur-xl">
        <div className="flex items-center gap-3">
          {/* eslint-disable-next-line @next/next/no-img-element */}
          <img
            src="/logo-mark.png"
            alt="Blackwarden"
            className="h-8 w-8 shrink-0 object-contain drop-shadow-[0_1px_6px_rgba(255,255,255,0.14)]"
          />
          <div className="flex items-baseline gap-2.5">
            <span className="text-sm font-semibold tracking-wide text-foreground">Blackwarden</span>
            <span className="hidden font-mono text-[10px] uppercase tracking-widest text-muted-foreground sm:inline">
              Physical Infrastructure Security
            </span>
          </div>
        </div>

        <button
          type="button"
          onClick={toggleTheme}
          aria-label="Toggle color theme"
          className="inline-flex items-center gap-2 rounded-xl border border-border/60 bg-background/70 px-3 py-1.5 text-xs font-medium text-foreground transition-colors hover:bg-muted/60"
        >
          {theme === "dark" ? (
            <>
              <Sun className="h-3.5 w-3.5 text-primary" />
              <span>Light</span>
            </>
          ) : (
            <>
              <Moon className="h-3.5 w-3.5" />
              <span>Dark</span>
            </>
          )}
        </button>
      </header>

      {/* Main Centered Glassmorphic Auth Card */}
      <main className="mx-auto my-8 w-full max-w-[460px]">
        <div className="overflow-hidden rounded-2xl border border-border/60 bg-card/75 shadow-xl backdrop-blur-xl">
          <div className="border-b border-border/60 px-6 py-6">
            <div className="flex items-center gap-2">
              <span className="h-1.5 w-1.5 rounded-full bg-primary" />
              <span className="font-mono text-[10px] font-semibold uppercase tracking-widest text-primary">
                Read-Only Control Plane
              </span>
            </div>
            <h1 className="mt-2.5 text-2xl font-semibold tracking-tight text-foreground">
              {mode === "signin" ? "Operator Sign In" : "Initialize Control Plane"}
            </h1>
            <p className="mt-1 text-sm text-muted-foreground">
              {mode === "signin"
                ? "Authenticate with your organization credentials to access fleet posture and hardening controls."
                : "Create the initial organization and primary Administrator account on a fresh deployment."}
            </p>
          </div>

          {/* Pill Tab Switcher */}
          <div className="px-6 pt-5">
            <div className="grid grid-cols-2 gap-1 rounded-xl border border-border/60 bg-muted/60 p-1">
              <button
                type="button"
                onClick={() => {
                  setMode("signin");
                  setError(null);
                }}
                className={`flex items-center justify-center gap-2 rounded-lg py-2 text-xs font-medium transition-colors ${
                  mode === "signin"
                    ? "bg-card text-foreground shadow-sm"
                    : "text-muted-foreground hover:text-foreground"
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
                className={`flex items-center justify-center gap-2 rounded-lg py-2 text-xs font-medium transition-colors ${
                  mode === "bootstrap"
                    ? "bg-card text-foreground shadow-sm"
                    : "text-muted-foreground hover:text-foreground"
                }`}
              >
                <UserPlus className="h-3.5 w-3.5" />
                Initial Setup
              </button>
            </div>
          </div>

          {/* Form Body */}
          <div className="p-6">
            {error && (
              <div
                role="alert"
                className="mb-5 flex items-start gap-2.5 rounded-xl border border-destructive/35 bg-destructive/10 px-4 py-3 text-xs text-destructive"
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
                    className="block text-xs font-medium text-muted-foreground"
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
                    className="mt-1.5 h-10 w-full rounded-xl border border-border/60 bg-background/70 px-3.5 text-sm text-foreground placeholder:text-muted-foreground/60 focus:border-primary focus:outline-none"
                  />
                </div>

                <div>
                  <label
                    htmlFor="signin-password"
                    className="block text-xs font-medium text-muted-foreground"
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
                    className="mt-1.5 h-10 w-full rounded-xl border border-border/60 bg-background/70 px-3.5 text-sm text-foreground placeholder:text-muted-foreground/60 focus:border-primary focus:outline-none"
                  />
                </div>

                <div className="pt-1">
                  <button
                    type="button"
                    onClick={() => setShowAdvanced((v) => !v)}
                    className="inline-flex items-center gap-1.5 text-xs text-muted-foreground transition-colors hover:text-foreground"
                  >
                    {showAdvanced ? (
                      <ChevronUp className="h-3.5 w-3.5" />
                    ) : (
                      <ChevronDown className="h-3.5 w-3.5" />
                    )}
                    <span>Connection &amp; Tenant Options</span>
                  </button>

                  {showAdvanced && (
                    <div className="mt-3 space-y-3 rounded-xl border border-border/60 bg-muted/35 p-4">
                      <div>
                        <label
                          htmlFor="signin-endpoint"
                          className="block text-xs font-medium text-muted-foreground"
                        >
                          Control Plane API URL
                        </label>
                        <input
                          id="signin-endpoint"
                          type="url"
                          value={endpointUrl}
                          onChange={(e) => setEndpointUrl(e.target.value)}
                          placeholder="http://127.0.0.1:8000"
                          className="mt-1.5 h-9 w-full rounded-xl border border-border/60 bg-background/80 px-3 font-mono text-xs text-foreground"
                        />
                      </div>
                      <div>
                        <label
                          htmlFor="signin-org"
                          className="block text-xs font-medium text-muted-foreground"
                        >
                          Organization UUID (Optional — Multi-Tenant)
                        </label>
                        <input
                          id="signin-org"
                          type="text"
                          value={organizationId}
                          onChange={(e) => setOrganizationId(e.target.value)}
                          placeholder="Auto-resolved if email is unique"
                          className="mt-1.5 h-9 w-full rounded-xl border border-border/60 bg-background/80 px-3 font-mono text-xs text-foreground"
                        />
                      </div>
                    </div>
                  )}
                </div>

                <button
                  type="submit"
                  disabled={submitting}
                  className="inline-flex h-10 w-full items-center justify-center gap-2 rounded-xl bg-primary px-4 text-sm font-medium text-primary-foreground shadow-sm transition-opacity hover:opacity-90 disabled:opacity-50"
                >
                  <Lock className="h-4 w-4" />
                  <span>{submitting ? "Authenticating..." : "Authenticate Session"}</span>
                </button>
              </form>
            ) : (
              <form onSubmit={handleBootstrap} className="space-y-4">
                <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
                  <div>
                    <label
                      htmlFor="boot-org-name"
                      className="block text-xs font-medium text-muted-foreground"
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
                      className="mt-1.5 h-10 w-full rounded-xl border border-border/60 bg-background/70 px-3 text-sm text-foreground focus:border-primary focus:outline-none"
                    />
                  </div>
                  <div>
                    <label
                      htmlFor="boot-org-slug"
                      className="block text-xs font-medium text-muted-foreground"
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
                      className="mt-1.5 h-10 w-full rounded-xl border border-border/60 bg-background/70 px-3 font-mono text-xs text-foreground focus:border-primary focus:outline-none"
                    />
                  </div>
                </div>

                <div>
                  <label
                    htmlFor="boot-admin-name"
                    className="block text-xs font-medium text-muted-foreground"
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
                    className="mt-1.5 h-10 w-full rounded-xl border border-border/60 bg-background/70 px-3.5 text-sm text-foreground focus:border-primary focus:outline-none"
                  />
                </div>

                <div>
                  <label
                    htmlFor="boot-admin-email"
                    className="block text-xs font-medium text-muted-foreground"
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
                    className="mt-1.5 h-10 w-full rounded-xl border border-border/60 bg-background/70 px-3.5 text-sm text-foreground focus:border-primary focus:outline-none"
                  />
                </div>

                <div>
                  <label
                    htmlFor="boot-admin-password"
                    className="block text-xs font-medium text-muted-foreground"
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
                    className="mt-1.5 h-10 w-full rounded-xl border border-border/60 bg-background/70 px-3.5 text-sm text-foreground focus:border-primary focus:outline-none"
                  />
                </div>

                <div>
                  <label
                    htmlFor="boot-endpoint"
                    className="block text-xs font-medium text-muted-foreground"
                  >
                    Control Plane API URL
                  </label>
                  <input
                    id="boot-endpoint"
                    type="url"
                    value={endpointUrl}
                    onChange={(e) => setEndpointUrl(e.target.value)}
                    className="mt-1.5 h-9 w-full rounded-xl border border-border/60 bg-background/70 px-3 font-mono text-xs text-foreground"
                  />
                </div>

                <button
                  type="submit"
                  disabled={submitting}
                  className="inline-flex h-10 w-full items-center justify-center gap-2 rounded-xl bg-primary px-4 text-sm font-medium text-primary-foreground shadow-sm transition-opacity hover:opacity-90 disabled:opacity-50"
                >
                  <ShieldCheck className="h-4 w-4" />
                  <span>{submitting ? "Initializing..." : "Create Organization & Admin"}</span>
                </button>
              </form>
            )}
          </div>
        </div>
      </main>

      {/* Footer Security Posture Notice */}
      <footer className="mx-auto flex w-full max-w-5xl flex-wrap items-center justify-between gap-2 border-t border-border/50 pt-4 font-mono text-[11px] text-muted-foreground">
        <span>Argon2id Password Hashing · HS256 Short-Lived JWT · JTI Revocation</span>
        <span>Read-Only Assessment Mode Enforced</span>
      </footer>
    </div>
  );
}
