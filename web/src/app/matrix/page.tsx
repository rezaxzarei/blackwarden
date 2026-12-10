"use client";

import React, { useMemo, useState } from "react";
import { useQuery } from "@tanstack/react-query";
import { Cpu, ExternalLink, HardDrive, Network, Search, Shield } from "lucide-react";
import { useAppPreferences } from "@/components/providers";
import { Card, CardBody, CardHeader } from "@/components/ui/card";
import { CompatibilityBadge, LedDot } from "@/components/ui/badge";
import { createBlackwardenClient } from "@/lib/api-client";
import { DOMAIN_LABELS } from "@/lib/utils";
import type { AssetDomain, RegistryProfile } from "@/lib/types";

const DOMAIN_TABS: Array<{ id: AssetDomain | "all"; label: string }> = [
  { id: "all", label: "All 4 Domains" },
  { id: "compute_bmc", label: "Compute / Ring -3" },
  { id: "storage_san", label: "Storage & SAN" },
  { id: "network_fabric", label: "Network Fabric" },
  { id: "security_adc", label: "Firewalls & ADCs" },
];

export default function HardwareMatrixPage() {
  const { apiBaseUrl, accessToken, isAuthenticated } = useAppPreferences();
  const client = useMemo(
    () => createBlackwardenClient({ baseUrl: apiBaseUrl, accessToken: accessToken ?? undefined }),
    [apiBaseUrl, accessToken]
  );

  const [domainFilter, setDomainFilter] = useState<AssetDomain | "all">("all");
  const [query, setQuery] = useState("");

  const { data: profiles = [], isLoading } = useQuery({
    queryKey: ["registry", apiBaseUrl, accessToken],
    queryFn: () => client.listRegistry(),
    enabled: isAuthenticated,
  });

  const manufacturers = useMemo(
    () => new Set(profiles.map((p) => p.manufacturer)),
    [profiles]
  );

  const filtered = useMemo(() => {
    const q = query.trim().toLowerCase();
    return profiles.filter((p) => {
      if (domainFilter !== "all" && p.asset_domain !== domainFilter) return false;
      if (!q) return true;
      return (
        p.manufacturer.toLowerCase().includes(q) ||
        p.product_family.toLowerCase().includes(q) ||
        p.hardware_generation.toLowerCase().includes(q) ||
        p.supported_protocols.some((pr) => pr.toLowerCase().includes(q)) ||
        p.available_security_features.some((f) => f.toLowerCase().includes(q))
      );
    });
  }, [profiles, domainFilter, query]);

  const countsByDomain = useMemo(() => {
    const counts: Record<AssetDomain, number> = {
      compute_bmc: 0,
      storage_san: 0,
      network_fabric: 0,
      security_adc: 0,
    };
    for (const p of profiles) {
      if (p.asset_domain in counts) {
        counts[p.asset_domain] += 1;
      }
    }
    return counts;
  }, [profiles]);

  return (
    <div className="space-y-5">
      <div className="flex flex-wrap items-end justify-between gap-4">
        <div>
          <div className="font-mono text-[10px] font-semibold uppercase tracking-[0.16em] text-accent">
            MULTI-DOMAIN PHYSICAL INFRASTRUCTURE REGISTRY
          </div>
          <h1 className="mt-1 text-xl font-bold tracking-[-0.025em]">
            20-Vendor Hardware Hardening Matrix
          </h1>
        </div>
        <div className="inline-flex items-center gap-2 rounded-[4px] border border-border bg-surface px-2.5 py-1 font-mono text-[11px] text-muted">
          <LedDot tone="ok" />
          <span>47 Deterministic Rules · 7 Read-Only Transports · Zero Creds in Control Plane</span>
        </div>
      </div>

      {/* Domain KPI Strip */}
      <div className="grid grid-cols-2 gap-4 lg:grid-cols-5">
        <DomainStatCard
          label="Enterprise Vendors"
          value={String(manufacturers.size)}
          sub={`${profiles.length} profiles`}
          icon={<Cpu className="h-4 w-4 text-accent" />}
        />
        <DomainStatCard
          label="Compute / Ring -3"
          value={String(countsByDomain.compute_bmc)}
          sub="BMCs, DPUs & HMC"
          icon={<Cpu className="h-4 w-4 text-led-ok" />}
        />
        <DomainStatCard
          label="Storage & SAN"
          value={String(countsByDomain.storage_san)}
          sub="Arrays & FC Fabrics"
          icon={<HardDrive className="h-4 w-4 text-accent" />}
        />
        <DomainStatCard
          label="Network Fabric"
          value={String(countsByDomain.network_fabric)}
          sub="Spines, Leafs & Routers"
          icon={<Network className="h-4 w-4 text-led-ml" />}
        />
        <DomainStatCard
          label="Firewalls & ADCs"
          value={String(countsByDomain.security_adc)}
          sub="NGFWs & Load Balancers"
          icon={<Shield className="h-4 w-4 text-led-critical" />}
        />
      </div>

      {/* Filter Bar */}
      <Card>
        <CardHeader
          eyebrow="GIT-MANAGED CAPABILITY REGISTRY (LIVE API)"
          title={`Supported Physical Hardware Profiles (${filtered.length} shown)`}
          subtitle="Honest verification status decoupled from NVD/CISA KEV feeds"
          action={
            <div className="relative">
              <Search className="pointer-events-none absolute left-2.5 top-2 h-3.5 w-3.5 text-muted" />
              <input
                type="search"
                value={query}
                onChange={(e) => setQuery(e.target.value)}
                placeholder="Search vendor, OS, protocol, SafeMode..."
                aria-label="Search hardware matrix"
                className="w-64 rounded-[4px] border border-border bg-surface-elevated py-1 pl-8 pr-2.5 font-mono text-xs text-foreground placeholder:text-muted"
              />
            </div>
          }
        />

        <div className="flex flex-wrap gap-1.5 border-b border-border bg-surface-elevated/30 px-4 py-2.5">
          {DOMAIN_TABS.map((tab) => (
            <button
              key={tab.id}
              type="button"
              onClick={() => setDomainFilter(tab.id)}
              className={`rounded-[4px] border px-2.5 py-1 font-mono text-[11px] font-medium transition-colors ${
                domainFilter === tab.id
                  ? "border-accent bg-accent/15 text-accent"
                  : "border-border bg-surface text-muted hover:border-border-strong hover:text-foreground"
              }`}
            >
              {tab.label}
            </button>
          ))}
        </div>

        <CardBody>
          {isLoading ? (
            <div className="py-10 text-center font-mono text-xs text-muted">
              Loading 20-vendor hardware compatibility registry...
            </div>
          ) : filtered.length === 0 ? (
            <div className="py-10 text-center font-mono text-xs text-muted">
              No hardware profiles match your filter.
            </div>
          ) : (
            <div className="grid gap-3 md:grid-cols-2 xl:grid-cols-3">
              {filtered.map((p: RegistryProfile) => (
                <div
                  key={p.profile_id}
                  className="flex flex-col justify-between rounded-chassis border border-border bg-surface-elevated/35 p-4 text-xs transition-colors hover:border-border-strong"
                >
                  <div>
                    <div className="flex items-start justify-between gap-2">
                      <div>
                        <div className="font-mono text-[10px] font-semibold uppercase tracking-[0.12em] text-accent">
                          {p.manufacturer}
                        </div>
                        <div className="mt-0.5 font-semibold text-foreground">
                          {p.product_family}
                        </div>
                        <div className="font-mono text-[10.5px] text-muted">
                          {p.hardware_generation}
                        </div>
                      </div>
                      <CompatibilityBadge tier={p.default_compatibility_tier} />
                    </div>

                    <div className="mt-2.5 flex flex-wrap items-center gap-1.5 font-mono text-[10px]">
                      <span className="rounded border border-border bg-surface px-1.5 py-0.5 text-foreground/85">
                        {DOMAIN_LABELS[p.asset_domain]}
                      </span>
                      {p.end_of_life && (
                        <span className="rounded bg-led-critical/15 px-1.5 py-0.5 font-bold text-led-critical">
                          EOL
                        </span>
                      )}
                    </div>

                    <div className="mt-3">
                      <div className="font-mono text-[9.5px] uppercase tracking-[0.12em] text-muted">
                        Read-Only Transports
                      </div>
                      <div className="mt-1 flex flex-wrap gap-1">
                        {p.supported_protocols.map((proto) => (
                          <span
                            key={proto}
                            className="rounded bg-surface px-1.5 py-0.5 font-mono text-[10px] text-foreground/90"
                          >
                            {proto}
                          </span>
                        ))}
                      </div>
                    </div>

                    {p.available_security_features.length > 0 && (
                      <div className="mt-3">
                        <div className="font-mono text-[9.5px] uppercase tracking-[0.12em] text-muted">
                          Hardening Controls
                        </div>
                        <div className="mt-1 flex flex-wrap gap-1">
                          {p.available_security_features.slice(0, 5).map((feat) => (
                            <span
                              key={feat}
                              className="rounded border border-border/70 bg-surface-elevated px-1.5 py-0.5 font-mono text-[9.5px] text-muted"
                            >
                              {feat.replaceAll("_", " ")}
                            </span>
                          ))}
                        </div>
                      </div>
                    )}
                  </div>

                  <div className="mt-3 flex items-center justify-between border-t border-border/70 pt-2.5 font-mono text-[10px] text-muted">
                    <span>{p.verification_status.replaceAll("_", " ")}</span>
                    {p.advisory_sources[0] && (
                      <a
                        href={p.advisory_sources[0].reference_url}
                        target="_blank"
                        rel="noreferrer"
                        className="inline-flex items-center gap-1 text-accent hover:underline"
                      >
                        Advisories <ExternalLink className="h-3 w-3" />
                      </a>
                    )}
                  </div>
                </div>
              ))}
            </div>
          )}
        </CardBody>
      </Card>
    </div>
  );
}

function DomainStatCard({
  label,
  value,
  sub,
  icon,
}: {
  label: string;
  value: string;
  sub: string;
  icon: React.ReactNode;
}) {
  return (
    <Card>
      <CardBody className="space-y-1">
        <div className="flex items-center justify-between">
          <span className="font-mono text-[10px] uppercase tracking-[0.12em] text-muted">
            {label}
          </span>
          {icon}
        </div>
        <div className="font-mono text-2xl font-bold tabular-nums text-foreground">{value}</div>
        <div className="font-mono text-[10px] text-muted">{sub}</div>
      </CardBody>
    </Card>
  );
}
