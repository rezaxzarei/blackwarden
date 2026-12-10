"use client";

import React, { useEffect, useState } from "react";
import Link from "next/link";
import { usePathname, useRouter } from "next/navigation";
import {
  Box,
  Bug,
  ChevronRight,
  Cpu,
  LayoutDashboard,
  LogOut,
  Menu,
  Moon,
  ScrollText,
  Search,
  Settings,
  ShieldCheck,
  Siren,
  Sun,
  Users,
  X,
} from "lucide-react";
import { useAppPreferences } from "@/components/providers";
import { CommandPalette } from "@/components/command-palette";
import { LedDot } from "@/components/ui/badge";
import { cn } from "@/lib/utils";

const NAV_ITEMS = [
  { href: "/", label: "Overview", icon: LayoutDashboard },
  { href: "/inventory", label: "Assets", icon: Box },
  { href: "/findings", label: "Findings", icon: Bug },
  { href: "/hardening", label: "Policies & Hardening", icon: ShieldCheck },
  { href: "/matrix", label: "Hardware Matrix", icon: Cpu },
  { href: "/anomalies", label: "Drift & Anomalies", icon: Siren },
  { href: "/reports", label: "Audit & Reports", icon: ScrollText },
  { href: "/users", label: "Team", icon: Users },
  { href: "/settings", label: "Settings", icon: Settings },
] as const;

function getPageBreadcrumb(pathname: string): string {
  if (pathname === "/") return "Overview";
  if (pathname.startsWith("/inventory/")) return "Asset Detail";
  const found = NAV_ITEMS.find(
    (item) => item.href !== "/" && (pathname === item.href || pathname.startsWith(`${item.href}/`))
  );
  return found ? found.label : "Security Operations";
}

function getInitials(name?: string | null, email?: string | null): string {
  const source = (name && name.trim()) || (email && email.split("@")[0]) || "OP";
  const parts = source.split(/\s+/).filter(Boolean);
  const first = parts[0];
  const last = parts[parts.length - 1];
  if (parts.length >= 2 && first && last) {
    return `${first.charAt(0)}${last.charAt(0)}`.toUpperCase();
  }
  return source.slice(0, 2).toUpperCase();
}

function formatRoleLabel(role: string): string {
  return role
    .split("_")
    .map((part) => part.charAt(0).toUpperCase() + part.slice(1))
    .join(" ");
}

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
      <div className="flex min-h-screen items-center justify-center bg-background text-foreground">
        <div className="flex items-center gap-3 rounded-2xl border border-border/60 bg-card/75 px-5 py-3.5 text-xs text-muted-foreground shadow-sm backdrop-blur-xl">
          <LedDot tone="accent" pulse />
          <span className="font-mono">
            {isAuthReady ? "Redirecting to authentication..." : "Verifying operator session..."}
          </span>
        </div>
      </div>
    );
  }

  async function handleSignOut() {
    await signOut();
    router.replace("/login");
  }

  const pageTitle = getPageBreadcrumb(pathname);
  const initials = getInitials(currentUser?.full_name, currentUser?.email);

  return (
    <div className="flex min-h-screen bg-background text-foreground">
      {/* WCAG Skip Link */}
      <a
        href="#main-content"
        className="sr-only focus:not-sr-only focus:fixed focus:left-4 focus:top-4 focus:z-50 focus:rounded-xl focus:bg-primary focus:px-3.5 py-2 focus:text-xs focus:font-semibold focus:text-primary-foreground"
      >
        Skip to main content
      </a>

      {/* Mobile Backdrop */}
      {mobileOpen && (
        <div
          className="fixed inset-0 z-30 bg-black/60 backdrop-blur-xs lg:hidden"
          onClick={() => setMobileOpen(false)}
        />
      )}

      {/* Flowstep Left Glassmorphic Sidebar */}
      <aside
        aria-label="Primary Navigation"
        className={cn(
          "fixed inset-y-0 left-0 z-40 flex w-64 shrink-0 flex-col border-r border-border/60 bg-sidebar/85 shadow-sm backdrop-blur-xl transition-transform duration-200 lg:static lg:translate-x-0 xl:w-72",
          mobileOpen ? "translate-x-0" : "-translate-x-full"
        )}
      >
        {/* Brand Header */}
        <div className="flex h-20 items-center justify-between border-b border-border/60 px-6">
          <Link href="/" className="flex items-center gap-3">
            {/* eslint-disable-next-line @next/next/no-img-element */}
            <img
              src="/logo-mark.png"
              alt="Blackwarden"
              className="h-8 w-8 shrink-0 object-contain drop-shadow-[0_1px_6px_rgba(255,255,255,0.14)]"
            />
            <span className="text-sm font-semibold tracking-wide text-foreground">Blackwarden</span>
          </Link>
          <button
            type="button"
            onClick={() => setMobileOpen(false)}
            className="rounded-lg p-1.5 text-muted-foreground hover:bg-muted/50 hover:text-foreground lg:hidden"
            aria-label="Close navigation"
          >
            <X className="h-4 w-4" />
          </button>
        </div>

        {/* Navigation Links */}
        <nav className="flex flex-1 flex-col gap-1.5 overflow-y-auto px-4 py-6">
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
                  "flex items-center gap-3 rounded-xl border-l-2 px-3 py-2.5 text-sm transition-colors",
                  active
                    ? "border-l-primary bg-primary/10 font-medium text-primary"
                    : "border-l-transparent text-muted-foreground hover:bg-muted/40 hover:text-foreground"
                )}
              >
                <Icon className="h-4 w-4 shrink-0" />
                <span className="truncate">{label}</span>
              </Link>
            );
          })}
        </nav>

        {/* Read-Only Safety Footer */}
        <div className="flex flex-col gap-3 border-t border-border/60 px-6 py-5">
          <div className="flex items-center gap-2">
            <span className="h-1.5 w-1.5 rounded-full bg-primary" />
            <span className="font-mono text-[10px] font-semibold tracking-widest text-primary">
              READ-ONLY MODE
            </span>
          </div>
          <div className="flex items-center justify-between">
            <span className="text-xs text-muted-foreground">Coverage</span>
            <span className="font-mono text-[10px] tracking-wide text-foreground">
              20 VENDORS · 4 DOMAINS
            </span>
          </div>
        </div>
      </aside>

      {/* Main Column */}
      <div className="flex min-w-0 flex-1 flex-col bg-muted/20">
        {/* Flowstep Floating Glassmorphic Header */}
        <header className="sticky top-4 z-30 mx-4 mt-4 flex h-16 shrink-0 items-center justify-between gap-4 rounded-2xl border border-border/60 bg-background/75 px-4 shadow-sm backdrop-blur-xl lg:mx-6 lg:mt-5 lg:px-6">
          <div className="flex min-w-0 items-center gap-3 text-sm">
            <button
              type="button"
              onClick={() => setMobileOpen(true)}
              className="rounded-xl border border-border/60 p-2 text-muted-foreground hover:bg-muted/40 hover:text-foreground lg:hidden"
              aria-label="Open navigation"
            >
              <Menu className="h-4 w-4" />
            </button>
            <span className="hidden text-muted-foreground sm:inline">Security Operations</span>
            <ChevronRight className="hidden h-4 w-4 shrink-0 text-muted-foreground sm:inline" />
            <span className="truncate font-medium text-foreground">{pageTitle}</span>
          </div>

          <div className="flex items-center gap-3 lg:gap-4">
            <button
              type="button"
              onClick={() => setPaletteOpen(true)}
              className="flex h-10 w-10 items-center justify-center gap-2 rounded-xl border border-border/60 bg-card/70 text-left text-sm text-muted-foreground shadow-sm transition-colors hover:border-border-strong hover:text-foreground md:w-64 md:justify-start md:px-3 xl:w-72"
            >
              <Search className="h-4 w-4 shrink-0" />
              <span className="hidden flex-1 truncate md:inline">Search assets, findings...</span>
              <kbd className="hidden rounded-md border border-border/60 bg-muted px-1.5 py-0.5 font-mono text-[10px] text-muted-foreground md:inline">
                ⌘K
              </kbd>
            </button>

            <button
              type="button"
              onClick={toggleTheme}
              aria-label="Toggle color theme"
              title={theme === "dark" ? "Switch to light mode" : "Switch to dark mode"}
              className="flex h-10 w-10 items-center justify-center rounded-xl text-muted-foreground transition-colors hover:bg-muted/50 hover:text-foreground"
            >
              {theme === "dark" ? <Sun className="h-4 w-4" /> : <Moon className="h-4 w-4" />}
            </button>

            <button
              type="button"
              onClick={handleSignOut}
              aria-label="Sign out"
              title="Sign out"
              className="flex h-10 w-10 items-center justify-center rounded-xl text-muted-foreground transition-colors hover:bg-destructive/10 hover:text-destructive"
            >
              <LogOut className="h-4 w-4" />
            </button>

            {currentUser && (
              <Link
                href={currentUser.role === "admin" ? "/users" : "/settings"}
                className="hidden items-center gap-3 border-l border-border/60 pl-4 transition-opacity hover:opacity-85 sm:flex"
              >
                <div className="flex h-9 w-9 shrink-0 items-center justify-center rounded-full bg-muted text-xs font-semibold text-foreground">
                  {initials}
                </div>
                <div className="flex flex-col leading-tight">
                  <span className="max-w-[140px] truncate text-sm font-medium text-foreground">
                    {currentUser.full_name || currentUser.email}
                  </span>
                  <span className="text-xs text-muted-foreground">
                    {formatRoleLabel(currentUser.role)}
                  </span>
                </div>
              </Link>
            )}
          </div>
        </header>

        <main id="main-content" className="mx-auto w-full max-w-7xl flex-1 p-4 lg:p-6">
          {children}
        </main>
      </div>

      <CommandPalette open={paletteOpen} onClose={() => setPaletteOpen(false)} />
    </div>
  );
}
