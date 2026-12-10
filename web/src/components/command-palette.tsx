"use client";

import React, { useEffect, useMemo, useState } from "react";
import { useRouter } from "next/navigation";
import { useQuery } from "@tanstack/react-query";
import { ArrowRight, Command, Search, Server, ShieldAlert } from "lucide-react";
import { useAppPreferences } from "@/components/providers";
import { createBlackwardenClient } from "@/lib/api-client";
import { VENDOR_LABELS } from "@/lib/utils";

interface PaletteItem {
  id: string;
  group: "Navigate" | "Controllers" | "Findings";
  label: string;
  meta: string;
  href: string;
}

const ROUTE_ITEMS: PaletteItem[] = [
  { id: "r-home", group: "Navigate", label: "Executive Command", meta: "/", href: "/" },
  {
    id: "r-inv",
    group: "Navigate",
    label: "Fleet Inventory & Collectors",
    meta: "/inventory",
    href: "/inventory",
  },
  {
    id: "r-mat",
    group: "Navigate",
    label: "20-Vendor Hardware Hardening Matrix",
    meta: "/matrix",
    href: "/matrix",
  },
  {
    id: "r-find",
    group: "Navigate",
    label: "Findings & Firmware Lifecycle",
    meta: "/findings",
    href: "/findings",
  },
  {
    id: "r-anom",
    group: "Navigate",
    label: "Drift & Peer-Group ML Outliers",
    meta: "/anomalies",
    href: "/anomalies",
  },
  {
    id: "r-hard",
    group: "Navigate",
    label: "Hardening & Compliance Center",
    meta: "/hardening",
    href: "/hardening",
  },
  {
    id: "r-rep",
    group: "Navigate",
    label: "Reports & Audit Hash Chain",
    meta: "/reports",
    href: "/reports",
  },
  {
    id: "r-users",
    group: "Navigate",
    label: "User Management & RBAC",
    meta: "/users",
    href: "/users",
  },
  {
    id: "r-set",
    group: "Navigate",
    label: "System Settings",
    meta: "/settings",
    href: "/settings",
  },
];

export function CommandPalette({
  open,
  onClose,
}: {
  open: boolean;
  onClose: () => void;
}) {
  const router = useRouter();
  const { apiBaseUrl, accessToken, isAuthenticated } = useAppPreferences();
  const [query, setQuery] = useState("");
  const [activeIndex, setActiveIndex] = useState(0);

  const client = useMemo(
    () => createBlackwardenClient({ baseUrl: apiBaseUrl, accessToken: accessToken ?? undefined }),
    [apiBaseUrl, accessToken]
  );

  const { data: servers = [] } = useQuery({
    queryKey: ["servers", apiBaseUrl, accessToken],
    queryFn: () => client.listServers(),
    enabled: open && isAuthenticated,
  });

  const { data: findings = [] } = useQuery({
    queryKey: ["findings", apiBaseUrl, accessToken],
    queryFn: () => client.listFindings(),
    enabled: open && isAuthenticated,
  });

  const allItems = useMemo<PaletteItem[]>(() => {
    const serverItems: PaletteItem[] = servers.map((s) => ({
      id: `srv-${s.id}`,
      group: "Controllers",
      label: `${s.hostname ?? s.management_address} (${s.management_address})`,
      meta: `${VENDOR_LABELS[s.vendor]} · ${s.hardware_generation} · Risk ${s.latest_risk_score?.toFixed(1) ?? "--"}`,
      href: `/inventory/${s.id}`,
    }));
    const findingItems: PaletteItem[] = findings.map((f) => ({
      id: `fnd-${f.finding_id}`,
      group: "Findings",
      label: `${f.rule_id} — ${f.title}`,
      meta: `${f.severity.toUpperCase()} · ${f.affected_address}`,
      href: `/findings?rule=${encodeURIComponent(f.rule_id)}`,
    }));
    return [...ROUTE_ITEMS, ...serverItems, ...findingItems];
  }, [servers, findings]);

  const filtered = useMemo(() => {
    const q = query.trim().toLowerCase();
    if (!q) return allItems.slice(0, 12);
    return allItems
      .filter(
        (item) =>
          item.label.toLowerCase().includes(q) ||
          item.meta.toLowerCase().includes(q) ||
          item.group.toLowerCase().includes(q)
      )
      .slice(0, 12);
  }, [allItems, query]);

  useEffect(() => {
    setActiveIndex(0);
  }, [query, open]);

  useEffect(() => {
    if (!open) return;
    const onKeyDown = (e: KeyboardEvent) => {
      if (e.key === "Escape") {
        onClose();
      } else if (e.key === "ArrowDown") {
        e.preventDefault();
        setActiveIndex((prev) => (filtered.length ? (prev + 1) % filtered.length : 0));
      } else if (e.key === "ArrowUp") {
        e.preventDefault();
        setActiveIndex((prev) =>
          filtered.length ? (prev - 1 + filtered.length) % filtered.length : 0
        );
      } else if (e.key === "Enter" && filtered[activeIndex]) {
        e.preventDefault();
        router.push(filtered[activeIndex].href);
        onClose();
      }
    };
    window.addEventListener("keydown", onKeyDown);
    return () => window.removeEventListener("keydown", onKeyDown);
  }, [open, filtered, activeIndex, router, onClose]);

  if (!open) return null;

  return (
    <div
      className="fixed inset-0 z-50 flex items-start justify-center bg-black/65 px-4 pt-20 backdrop-blur-[2px]"
      role="dialog"
      aria-modal="true"
      aria-label="Blackwarden Command Palette"
      onClick={onClose}
    >
      <div
        className="w-full max-w-xl overflow-hidden rounded-chassis border border-border-strong bg-surface shadow-2xl"
        onClick={(e) => e.stopPropagation()}
      >
        <div className="flex items-center gap-2.5 border-b border-border px-4 py-3">
          <Search className="h-4 w-4 text-accent" />
          <input
            type="text"
            autoFocus
            value={query}
            onChange={(e) => setQuery(e.target.value)}
            placeholder="Jump to server IP, rule ID (BMC-IPMI-001), or view..."
            aria-label="Search commands, controllers, and findings"
            className="w-full bg-transparent font-mono text-xs text-foreground placeholder:text-muted focus:outline-none focus:ring-0"
          />
          <kbd className="rounded border border-border bg-surface-elevated px-1.5 py-0.5 font-mono text-[10px] text-muted">
            ESC
          </kbd>
        </div>

        <div className="max-h-80 overflow-y-auto p-2">
          {filtered.length === 0 ? (
            <div className="px-4 py-8 text-center font-mono text-xs text-muted">
              No matching controllers, findings, or views.
            </div>
          ) : (
            filtered.map((item, idx) => {
              const Icon =
                item.group === "Controllers"
                  ? Server
                  : item.group === "Findings"
                    ? ShieldAlert
                    : Command;
              return (
                <button
                  key={item.id}
                  type="button"
                  onMouseEnter={() => setActiveIndex(idx)}
                  onClick={() => {
                    router.push(item.href);
                    onClose();
                  }}
                  className={`flex w-full items-center justify-between gap-3 rounded-[4px] px-3 py-2 text-left text-xs transition-colors ${
                    idx === activeIndex
                      ? "bg-accent/15 text-foreground"
                      : "text-muted hover:bg-surface-elevated hover:text-foreground"
                  }`}
                >
                  <div className="flex min-w-0 items-center gap-2.5">
                    <Icon className="h-3.5 w-3.5 shrink-0 text-accent" />
                    <div className="min-w-0">
                      <div className="truncate font-medium text-foreground">{item.label}</div>
                      <div className="truncate font-mono text-[10px] text-muted">{item.meta}</div>
                    </div>
                  </div>
                  <ArrowRight className="h-3.5 w-3.5 shrink-0 opacity-60" />
                </button>
              );
            })
          )}
        </div>
      </div>
    </div>
  );
}
