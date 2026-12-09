"use client";

import React, { useState } from "react";
import Link from "next/link";
import { usePathname } from "next/navigation";
import {
  Activity,
  FileText,
  GitCompare,
  LayoutDashboard,
  Menu,
  Moon,
  Server,
  Settings,
  ShieldAlert,
  ShieldCheck,
  Sun,
  Wrench,
  X,
} from "lucide-react";
import { useAppPreferences } from "@/components/providers";
import { cn } from "@/lib/utils";

const NAV_ITEMS = [
  { href: "/", label: "Executive Overview", icon: LayoutDashboard },
  { href: "/inventory", label: "Fleet Inventory", icon: Server },
  { href: "/findings", label: "Findings & Firmware", icon: ShieldAlert },
  { href: "/anomalies", label: "Drift & ML Outliers", icon: GitCompare },
  { href: "/hardening", label: "Hardening & Compliance", icon: Wrench },
  { href: "/reports", label: "Reports & Audit Trail", icon: FileText },
  { href: "/settings", label: "Admin & Settings", icon: Settings },
] as const;

export function AppShell({ children }: { children: React.ReactNode }) {
  const pathname = usePathname();
  const { theme, toggleTheme, demoMode } = useAppPreferences();
  const [mobileOpen, setMobileOpen] = useState(false);

  return (
    <div className="flex min-h-screen bg-canvas text-foreground">
      {/* Desktop Sidebar */}
      <aside
        aria-label="Primary Navigation"
        className={cn(
          "fixed inset-y-0 left-0 z-40 flex w-64 flex-col border-r border-border bg-surface transition-transform lg:static lg:translate-x-0",
          mobileOpen ? "translate-x-0" : "-translate-x-full"
        )}
      >
        <div className="flex h-16 items-center justify-between border-b border-border px-5">
          <Link href="/" className="flex items-center gap-2.5 focus:outline-none">
            <div className="flex h-9 w-9 items-center justify-center rounded-lg bg-sky-500/15 text-sky-500 ring-1 ring-sky-500/30">
              <ShieldCheck className="h-5 w-5" />
            </div>
            <div>
              <div className="text-sm font-bold tracking-tight">Blackwarden</div>
              <div className="text-[11px] text-muted">OOB Security Posture</div>
            </div>
          </Link>
          <button
            type="button"
            onClick={() => setMobileOpen(false)}
            className="rounded-md p-1 text-muted hover:text-foreground lg:hidden"
            aria-label="Close navigation"
          >
            <X className="h-5 w-5" />
          </button>
        </div>

        <nav className="flex-1 space-y-1 p-3">
          {NAV_ITEMS.map(({ href, label, icon: Icon }) => {
            const active =
              href === "/"
                ? pathname === "/"
                : pathname === href || pathname.startsWith(`${href}/`);
            return (
              <Link
                key={href}
                href={href}
                onClick={() => setMobileOpen(false)}
                className={cn(
                  "flex items-center gap-3 rounded-lg px-3 py-2.5 text-sm font-medium transition-colors focus:outline-none focus:ring-2 focus:ring-sky-500",
                  active
                    ? "bg-sky-500/15 text-sky-600 dark:text-sky-400"
                    : "text-muted hover:bg-surface-elevated hover:text-foreground"
                )}
              >
                <Icon className="h-4 w-4 shrink-0" />
                <span>{label}</span>
              </Link>
            );
          })}
        </nav>

        <div className="border-t border-border p-4 text-xs text-muted">
          <div className="flex items-center gap-2 font-medium text-foreground">
            <Activity className="h-3.5 w-3.5 text-emerald-500" />
            Read-Only Assessment Mode
          </div>
          <p className="mt-1 leading-relaxed">
            Zero BMC admin creds in Control Plane. Auto-reboot & auto-flash disabled.
          </p>
        </div>
      </aside>

      {/* Main Content Area */}
      <div className="flex min-w-0 flex-1 flex-col">
        {demoMode && (
          <div
            role="status"
            className="flex flex-wrap items-center justify-between gap-2 border-b border-amber-500/30 bg-amber-500/10 px-6 py-2 text-xs text-amber-800 dark:text-amber-300"
          >
            <span>
              <strong>SYNTHETIC DEMO DATA ACTIVE:</strong> Displaying simulated HPE iLO, Dell
              iDRAC, Supermicro BMC, and OpenBMC telemetry. Connect a live Control Plane in{" "}
              <Link href="/settings" className="underline">
                Admin &amp; Settings
              </Link>
              .
            </span>
          </div>
        )}

        <header className="sticky top-0 z-30 flex h-16 items-center justify-between border-b border-border bg-surface/90 px-6 backdrop-blur">
          <div className="flex items-center gap-3">
            <button
              type="button"
              onClick={() => setMobileOpen(true)}
              className="rounded-md border border-border p-1.5 text-muted hover:text-foreground lg:hidden"
              aria-label="Open navigation"
            >
              <Menu className="h-5 w-5" />
            </button>
            <span className="text-xs font-medium uppercase tracking-wider text-muted">
              Out-of-Band Infrastructure SOC
            </span>
          </div>

          <div className="flex items-center gap-3">
            <button
              type="button"
              onClick={toggleTheme}
              aria-label="Toggle color theme"
              className="inline-flex items-center gap-1.5 rounded-lg border border-border bg-surface-elevated px-3 py-1.5 text-xs font-medium text-foreground hover:border-sky-500/40 focus:outline-none focus:ring-2 focus:ring-sky-500"
            >
              {theme === "dark" ? (
                <>
                  <Sun className="h-3.5 w-3.5 text-amber-400" /> Light
                </>
              ) : (
                <>
                  <Moon className="h-3.5 w-3.5 text-sky-600" /> Dark
                </>
              )}
            </button>
          </div>
        </header>

        <main className="mx-auto w-full max-w-7xl flex-1 p-6">{children}</main>
      </div>
    </div>
  );
}
