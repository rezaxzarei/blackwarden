"use client";

import React, { useMemo, useState } from "react";
import { useQuery } from "@tanstack/react-query";
import { ExternalLink, Search } from "lucide-react";
import { useAppPreferences } from "@/components/providers";
import { Card, CardBody } from "@/components/ui/card";
import { CompatibilityBadge } from "@/components/ui/badge";
import { createBlackwardenClient } from "@/lib/api-client";
import { DOMAIN_LABELS } from "@/lib/utils";
import type { AssetDomain, RegistryProfile } from "@/lib/types";

const DOMAIN_TABS: Array<{ id: AssetDomain | "all"; label: string }> = [
  { id: "all", label: "All 4 domains" },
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
    <div className="flex flex-col gap-6">
      {/* Header */}
      <div className="flex flex-wrap items-start justify-between gap-4">
        <div className="flex flex-col gap-1">
          <h1 className="text-2xl font-semibold tracking-tight text-foreground">
            Hardware Matrix
          </h1>
          <p className="text-sm text-muted-foreground">
            Git-managed read-only compatibility registry across 20 enterprise vendors and 4 physical
            infrastructure domains.
          </p>
        </div>
        <span className="inline-flex items-center gap-2 rounded-xl border border-border/60 bg-card/70 px-3.5 py-2 font-mono text-xs text-muted-foreground shadow-xs">
          47 Deterministic Rules · 7 Transports
        </span>
      </div>

      {/* 5-Column Divided KPI Strip */}
      <div className="grid grid-cols-2 divide-y divide-border/50 rounded-2xl border border-border/50 bg-card/70 shadow-sm backdrop-blur-xl lg:grid-cols-5 lg:divide-x lg:divide-y-0">
        <StatCell
          label="Enterprise vendors"
          value={String(manufacturers.size)}
          sub={`${profiles.length} hardware profiles`}
        />
        <StatCell
          label="Compute / Ring -3"
          value={String(countsByDomain.compute_bmc)}
          sub="BMCs, DPUs & HMC"
        />
        <StatCell
          label="Storage & SAN"
          value={String(countsByDomain.storage_san)}
          sub="Arrays & FC Fabrics"
        />
        <StatCell
          label="Network Fabric"
          value={String(countsByDomain.network_fabric)}
          sub="Spines, Leafs & Routers"
        />
        <StatCell
          label="Firewalls & ADCs"
          value={String(countsByDomain.security_adc)}
          sub="NGFWs & Load Balancers"
        />
      </div>

      {/* Filter Bar */}
      <div className="flex flex-wrap items-center justify-between gap-3 rounded-2xl border border-border/50 bg-card/80 p-4 shadow-sm backdrop-blur-xl">
        <div className="flex flex-wrap items-center gap-1 rounded-xl border border-border/60 bg-muted/60 p-1">
          {DOMAIN_TABS.map((tab) => (
            <button
              key={tab.id}
              type="button"
              onClick={() => setDomainFilter(tab.id)}
              className={`rounded-lg px-3 py-1.5 text-xs font-medium transition-colors ${
                domainFilter === tab.id
                  ? "bg-card text-foreground shadow-sm"
                  : "text-muted-foreground hover:text-foreground"
              }`}
            >
              {tab.label}
            </button>
          ))}
        </div>

        <div className="relative w-full sm:w-72">
          <Search className="pointer-events-none absolute left-3.5 top-3 h-4 w-4 text-muted-foreground" />
          <input
            type="search"
            value={query}
            onChange={(e) => setQuery(e.target.value)}
            placeholder="Search vendor, OS, protocol..."
            aria-label="Search hardware matrix"
            className="h-10 w-full rounded-xl border border-border/50 bg-background/70 pl-10 pr-3.5 text-sm text-foreground placeholder:text-muted-foreground focus:border-primary focus:outline-none"
          />
        </div>
      </div>

      {/* Registry Cards */}
      {isLoading ? (
        <Card>
          <CardBody className="py-12 text-center text-sm text-muted-foreground">
            Loading 20-vendor hardware compatibility registry...
          </CardBody>
        </Card>
      ) : filtered.length === 0 ? (
        <Card>
          <CardBody className="py-12 text-center text-sm text-muted-foreground">
            No hardware profiles match your filter.
          </CardBody>
        </Card>
      ) : (
        <div className="grid gap-4 md:grid-cols-2 xl:grid-cols-3">
          {filtered.map((p: RegistryProfile) => (
            <Card
              key={p.profile_id}
              className="flex flex-col justify-between p-5 transition-colors hover:border-border-strong"
            >
              <div className="space-y-3.5">
                <div className="flex items-start justify-between gap-3">
                  <div>
                    <div className="font-mono text-[11px] font-semibold uppercase tracking-wider text-primary">
                      {p.manufacturer}
                    </div>
                    <h2 className="mt-0.5 text-base font-semibold text-foreground">
                      {p.product_family}
                    </h2>
                    <div className="font-mono text-xs text-muted-foreground">
                      {p.hardware_generation}
                    </div>
                  </div>
                  <CompatibilityBadge tier={p.default_compatibility_tier} />
                </div>

                <div className="flex flex-wrap items-center gap-1.5 text-xs">
                  <span className="rounded-lg border border-border/60 bg-muted/50 px-2 py-0.5 text-foreground/85">
                    {DOMAIN_LABELS[p.asset_domain]}
                  </span>
                  {p.end_of_life && (
                    <span className="rounded-lg bg-destructive/15 px-2 py-0.5 font-mono text-[10px] font-semibold text-destructive">
                      EOL
                    </span>
                  )}
                </div>

                <div>
                  <div className="text-[11px] font-medium text-muted-foreground">
                    Read-only transports
                  </div>
                  <div className="mt-1.5 flex flex-wrap gap-1.5">
                    {p.supported_protocols.map((proto) => (
                      <span
                        key={proto}
                        className="rounded-lg bg-muted/60 px-2 py-0.5 font-mono text-[11px] text-foreground"
                      >
                        {proto}
                      </span>
                    ))}
                  </div>
                </div>

                {p.available_security_features.length > 0 && (
                  <div>
                    <div className="text-[11px] font-medium text-muted-foreground">
                      Hardening controls
                    </div>
                    <div className="mt-1.5 flex flex-wrap gap-1.5">
                      {p.available_security_features.slice(0, 5).map((feat) => (
                        <span
                          key={feat}
                          className="rounded-lg border border-border/50 bg-background/60 px-2 py-0.5 font-mono text-[10px] text-muted-foreground"
                        >
                          {feat.replaceAll("_", " ")}
                        </span>
                      ))}
                    </div>
                  </div>
                )}
              </div>

              <div className="mt-4 flex items-center justify-between border-t border-border/50 pt-3 font-mono text-[11px] text-muted-foreground">
                <span>{p.verification_status.replaceAll("_", " ")}</span>
                {p.advisory_sources[0] && (
                  <a
                    href={p.advisory_sources[0].reference_url}
                    target="_blank"
                    rel="noreferrer"
                    className="inline-flex items-center gap-1 text-primary hover:underline"
                  >
                    Advisories <ExternalLink className="h-3 w-3" />
                  </a>
                )}
              </div>
            </Card>
          ))}
        </div>
      )}
    </div>
  );
}

function StatCell({ label, value, sub }: { label: string; value: string; sub: string }) {
  return (
    <div className="flex flex-col gap-1 px-5 py-4">
      <span className="text-xs text-muted-foreground">{label}</span>
      <span className="font-mono text-2xl font-semibold tracking-tight text-foreground tabular-nums">
        {value}
      </span>
      <span className="text-xs text-muted-foreground">{sub}</span>
    </div>
  );
}
