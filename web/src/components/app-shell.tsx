"use client";

import React, { useEffect, useState } from "react";
import Link from "next/link";
import { usePathname, useRouter } from "next/navigation";
import {
  Cpu,
  FileText,
  GitCompare,
  LayoutDashboard,
  LogOut,
  Menu,
  Moon,
  Search,
  Server,
  Settings,
  ShieldAlert,
  Sun,
  Users,
  Wrench,
  X,
} from "lucide-react";
import { useAppPreferences } from "@/components/providers";
import { CommandPalette } from "@/components/command-palette";
import { LedDot } from "@/components/ui/badge";
import { cn } from "@/lib/utils";

const NAV_GROUPS = [
  {
    title: "POSTURE",
    items: [
      { href: "/", label: "Executive Command", icon: LayoutDashboard },
      { href: "/inventory", label: "Fleet Inventory", icon: Server },
      { href: "/matrix", label: "20-Vendor Matrix", icon: Cpu },
      { href: "/findings", label: "Findings & Firmware", icon: ShieldAlert },
    ],
  },
  {
    title: "INTELLIGENCE",
    items: [
      { href: "/anomalies", label: "Drift & ML Outliers", icon: GitCompare },
      { href: "/hardening", label: "Hardening & Compliance", icon: Wrench },
    ],
  },
  {
    title: "GOVERNANCE",
    items: [
      { href: "/reports", label: "Reports & Audit Chain", icon: FileText },
      { href: "/users", label: "User Management", icon: Users },
      { href: "/settings", label: "System Settings", icon: Settings },
    ],
  },
] as const;

export function AppShell({ children }: { children: React.ReactNode }) {
  const pathname = usePathname();
  const router = useRouter();
  const { theme, toggleTheme, currentUser, isAuthenticated, isAuthReady, signOut } =
    useAppPreferences();
  const [mobileOpen, setMobileOpen] = useState(false);
  const [paletteOpen, setPaletteOpen] = useState(false);

  const isAuthPage = pathname === "/login";

  useEffect(() => {
    if (isAuthPage) return;
    const onKeyDown = (e: KeyboardEvent) => {
      if ((e.metaKey || e.ctrlKey) && e.key.toLowerCase() === "k") {
        e.preventDefault();
        setPaletteOpen((prev) => !prev);
      }
    };
    window.addEventListener("keydown", onKeyDown);
    return () => window.removeEventListener("keydown", onKeyDown);
  }, [isAuthPage]);

  useEffect(() => {
    if (!isAuthPage && isAuthReady && !isAuthenticated) {
      router.replace("/login");
    }
  }, [isAuthPage, isAuthReady, isAuthenticated, router]);

  if (isAuthPage) {
    return <>{children}</>;
  }

  if (!isAuthReady || !isAuthenticated) {
    return (
      <div className="flex min-h-screen items-center justify-center bg-canvas text-foreground">
        <div className="flex items-center gap-3 rounded-chassis border border-border bg-surface px-5 py-3.5 font-mono text-xs text-muted">
          <LedDot tone="accent" pulse />
          <span>{isAuthReady ? "Redirecting to authentication..." : "Verifying session..."}</span>
        </div>
      </div>
    );
  }

  async function handleSignOut() {
    await signOut();
    router.replace("/login");
  }

  return (
    <div className="flex min-h-screen bg-canvas text-foreground">
      {/* WCAG Skip Link */}
      <a
        href="#main-content"
        className="sr-only focus:not-sr-only focus:fixed focus:left-3 focus:top-3 focus:z-50 focus:rounded focus:bg-accent focus:px-3 focus:py-1.5 focus:font-mono focus:text-xs focus:font-bold focus:text-black"
      >
        Skip to main content
      </a>

      {/* Mobile Backdrop */}
      {mobileOpen && (
        <div
          className="fixed inset-0 z-30 bg-black/60 lg:hidden"
          onClick={() => setMobileOpen(false)}
        />
      )}

      {/* Left Anodized Rail */}
      <aside
        aria-label="Primary Navigation"
        className={cn(
          "fixed inset-y-0 left-0 z-40 flex w-[232px] shrink-0 flex-col border-r border-border bg-surface transition-transform duration-150 lg:static lg:translate-x-0",
          mobileOpen ? "translate-x-0" : "-translate-x-full"
        )}
      >
        <div className="flex h-[52px] items-center justify-between border-b border-border px-4">
          <Link href="/" className="flex items-center gap-2.5">
            <div className="flex h-7 w-7 items-center justify-center rounded-[4px] border border-accent/50 bg-accent/15 font-mono text-xs font-bold text-accent">
              BW
            </div>
            <div className="leading-none">
              <div className="font-mono text-xs font-bold tracking-[0.06em] text-foreground">
                BLACKWARDEN
              </div>
              <div className="mt-1 font-mono text-[9px] uppercase tracking-[0.14em] text-muted">
                RING -3 OOB CONSOLE
              </div>
            </div>
          </Link>
          <button
            type="button"
            onClick={() => setMobileOpen(false)}
            className="rounded p-1 text-muted hover:text-foreground lg:hidden"
            aria-label="Close navigation"
          >
            <X className="h-4 w-4" />
          </button>
        </div>

        <nav className="flex-1 space-y-5 overflow-y-auto px-2.5 py-4">
          {NAV_GROUPS.map((group) => (
            <div key={group.title}>
              <div className="px-2.5 pb-1.5 font-mono text-[9.5px] font-semibold uppercase tracking-[0.16em] text-muted/80">
                {group.title}
              </div>
              <div className="space-y-0.5">
                {group.items.map(({ href, label, icon: Icon }) => {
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
                        "group relative flex items-center gap-2.5 rounded-[4px] px-2.5 py-2 text-[13px] font-medium transition-colors duration-150",
                        active
                          ? "bg-surface-elevated text-foreground"
                          : "text-muted hover:bg-surface-elevated/60 hover:text-foreground"
                      )}
                    >
                      {active && (
                        <span
                          aria-hidden="true"
                          className="absolute inset-y-1.5 left-0 w-[2px] rounded-r bg-accent"
                        />
                      )}
                      <Icon
                        className={cn(
                          "h-4 w-4 shrink-0 transition-colors",
                          active ? "text-accent" : "text-muted group-hover:text-foreground"
                        )}
                      />
                      <span className="truncate">{label}</span>
                    </Link>
                  );
                })}
              </div>
            </div>
          ))}
        </nav>

        {/* Bottom Safety Telemetry Footer */}
        <div className="border-t border-border bg-surface-elevated/30 px-4 py-3 font-mono text-[10px]">
          <div className="flex items-center gap-2 text-foreground">
            <LedDot tone="ok" />
            <span className="font-semibold uppercase tracking-[0.08em]">Read-Only Enforced</span>
          </div>
          <p className="mt-1.5 font-sans text-[11px] leading-snug text-muted">
            Zero BMC credentials in Control Plane. Auto-reboot &amp; auto-flash disabled.
          </p>
        </div>
      </aside>

      {/* Main Viewport */}
      <div className="flex min-w-0 flex-1 flex-col">
        {/* Top Command Bar (52px) */}
        <header className="sticky top-0 z-30 flex h-[52px] items-center justify-between gap-3 border-b border-border bg-surface/95 px-4 backdrop-blur lg:px-6">
          <div className="flex items-center gap-2.5">
            <button
              type="button"
              onClick={() => setMobileOpen(true)}
              className="rounded-[4px] border border-border p-1.5 text-muted hover:text-foreground lg:hidden"
              aria-label="Open navigation"
            >
              <Menu className="h-4 w-4" />
            </button>

            <button
              type="button"
              onClick={() => setPaletteOpen(true)}
              className="flex items-center gap-2 rounded-[4px] border border-border bg-surface-elevated/70 px-2.5 py-1.5 font-mono text-[11px] text-muted transition-colors hover:border-border-strong hover:text-foreground"
            >
              <Search className="h-3.5 w-3.5 text-accent" />
              <span className="hidden sm:inline">Search IP, rule, or view...</span>
              <kbd className="ml-2 rounded border border-border bg-surface px-1 py-0.5 text-[9.5px] text-muted">
                ⌘K
              </kbd>
            </button>
          </div>

          <div className="flex items-center gap-2">
            <span className="hidden items-center gap-1.5 rounded-[4px] border border-border bg-surface-elevated/60 px-2.5 py-1 font-mono text-[10px] text-muted lg:inline-flex">
              <LedDot tone="ok" />
              <span>AUDIT CHAIN OK</span>
            </span>

            {currentUser && (
              <Link
                href={currentUser.role === "admin" ? "/users" : "/settings"}
                className="hidden items-center gap-2 rounded-[4px] border border-border bg-surface-elevated/60 px-2.5 py-1 font-mono text-[10px] text-foreground transition-colors hover:border-border-strong sm:inline-flex"
              >
                <span className="max-w-[160px] truncate">{currentUser.email}</span>
                <span className="rounded bg-accent/15 px-1.5 py-0.5 text-[9px] font-semibold uppercase tracking-[0.06em] text-accent">
                  {currentUser.role.replace("_", " ")}
                </span>
              </Link>
            )}

            <button
              type="button"
              onClick={handleSignOut}
              aria-label="Sign out"
              className="inline-flex items-center gap-1.5 rounded-[4px] border border-border bg-surface-elevated/60 px-2.5 py-1 font-mono text-[10px] font-medium uppercase tracking-[0.06em] text-muted transition-colors hover:border-led-critical/50 hover:text-led-critical"
            >
              <LogOut className="h-3.5 w-3.5" />
              <span className="hidden md:inline">Sign Out</span>
            </button>

            <button
              type="button"
              onClick={toggleTheme}
              aria-label="Toggle color theme"
              className="inline-flex items-center gap-1.5 rounded-[4px] border border-border bg-surface-elevated/60 px-2.5 py-1 font-mono text-[10px] font-medium uppercase tracking-[0.06em] text-foreground transition-colors hover:border-border-strong"
            >
              {theme === "dark" ? (
                <>
                  <Sun className="h-3.5 w-3.5 text-accent" />
                  <span className="hidden sm:inline">Light</span>
                </>
              ) : (
                <>
                  <Moon className="h-3.5 w-3.5 text-foreground" />
                  <span className="hidden sm:inline">Dark</span>
                </>
              )}
            </button>
          </div>
        </header>

        <main id="main-content" className="mx-auto w-full max-w-[1400px] flex-1 p-4 lg:p-6">
          {children}
        </main>
      </div>

      <CommandPalette open={paletteOpen} onClose={() => setPaletteOpen(false)} />
    </div>
  );
}
