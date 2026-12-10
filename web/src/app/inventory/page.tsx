"use client";

import React, { useMemo, useState } from "react";
import Link from "next/link";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { ArrowUpDown, KeyRound, Plus, Radio, Search, Upload } from "lucide-react";
import { useAppPreferences } from "@/components/providers";
import { BladeInspectorDrawer } from "@/components/blade-drawer";
import { Card, CardBody, CardHeader } from "@/components/ui/card";
import { CompatibilityBadge, LedDot } from "@/components/ui/badge";
import { ApiError, createBlackwardenClient } from "@/lib/api-client";
import { DOMAIN_LABELS, formatRelativeDate, VENDOR_LABELS } from "@/lib/utils";
import type { AssetDomain, CompatibilityTier, ServerSummary, VendorType } from "@/lib/types";

export default function FleetInventoryPage() {
  const queryClient = useQueryClient();
  const { apiBaseUrl, accessToken, currentUser, isAuthenticated } = useAppPreferences();
  const client = useMemo(
    () => createBlackwardenClient({ baseUrl: apiBaseUrl, accessToken: accessToken ?? undefined }),
    [apiBaseUrl, accessToken]
  );

  const [query, setQuery] = useState("");
  const [domainFilter, setDomainFilter] = useState<string>("all");
  const [vendorFilter, setVendorFilter] = useState<string>("all");
  const [tierFilter, setTierFilter] = useState<string>("all");
  const [riskTab, setRiskTab] = useState<"all" | "high" | "eol">("all");
  const [sortDesc, setSortDesc] = useState<boolean>(true);
  const [uploadStatus, setUploadStatus] = useState<string | null>(null);
  const [inspectedBlade, setInspectedBlade] = useState<ServerSummary | null>(null);

  const [showCollectorForm, setShowCollectorForm] = useState(false);
  const [collectorName, setCollectorName] = useState("");
  const [enclaveName, setEnclaveName] = useState("");
  const [issuedSecret, setIssuedSecret] = useState<{
    collector_id: string;
    signing_key: string;
  } | null>(null);
  const [collectorError, setCollectorError] = useState<string | null>(null);

  const canManageCollectors =
    currentUser?.role === "admin" || currentUser?.role === "security_engineer";

  const { data: servers = [] } = useQuery({
    queryKey: ["servers", apiBaseUrl, accessToken],
    queryFn: () => client.listServers(),
    enabled: isAuthenticated,
  });
  const { data: findings = [] } = useQuery({
    queryKey: ["findings", apiBaseUrl, accessToken],
    queryFn: () => client.listFindings(),
    enabled: isAuthenticated,
  });
  const { data: collectors = [] } = useQuery({
    queryKey: ["collectors", apiBaseUrl, accessToken],
    queryFn: () => client.listCollectors(),
    enabled: isAuthenticated,
  });

  const registerCollectorMutation = useMutation({
    mutationFn: async () => {
      const bytes = new Uint8Array(32);
      crypto.getRandomValues(bytes);
      const signingSecret = Array.from(bytes, (b) => b.toString(16).padStart(2, "0")).join("");
      const collector = await client.registerCollector({
        name: collectorName.trim(),
        enclave_name: enclaveName.trim(),
        signing_secret: signingSecret,
      });
      return { collector_id: collector.id, signing_key: signingSecret };
    },
    onSuccess: (res) => {
      queryClient.invalidateQueries({ queryKey: ["collectors"] });
      setIssuedSecret(res);
      setCollectorName("");
      setEnclaveName("");
      setCollectorError(null);
    },
    onError: (err) => {
      setCollectorError(err instanceof ApiError ? err.message : "Failed to register collector.");
    },
  });

  const filtered = useMemo(() => {
    const q = query.trim().toLowerCase();
    return servers
      .filter((s) => {
        if (domainFilter !== "all" && (s.asset_domain ?? "compute_bmc") !== domainFilter)
          return false;
        if (vendorFilter !== "all" && s.vendor !== vendorFilter) return false;
        if (tierFilter !== "all" && s.compatibility_tier !== tierFilter) return false;
        if (riskTab === "high" && (s.latest_risk_score ?? 0) < 50) return false;
        if (riskTab === "eol" && !s.firmware_eol) return false;
        if (!q) return true;
        return (
          s.management_address.toLowerCase().includes(q) ||
          (s.hostname ?? "").toLowerCase().includes(q) ||
          s.hardware_generation.toLowerCase().includes(q) ||
          s.enclave_name.toLowerCase().includes(q)
        );
      })
      .sort((a, b) => {
        const diff = (a.latest_risk_score ?? 0) - (b.latest_risk_score ?? 0);
        return sortDesc ? -diff : diff;
      });
  }, [servers, query, domainFilter, vendorFilter, tierFilter, riskTab, sortDesc]);

  const handleAirGapFile = async (e: React.ChangeEvent<HTMLInputElement>) => {
    const file = e.target.files?.[0];
    if (!file) return;
    try {
      const text = await file.text();
      const parsed = JSON.parse(text) as Record<string, unknown>;
      if (parsed.bundle_id && Array.isArray(parsed.snapshots) && parsed.signature) {
        const summary = await client.ingestSignedBundle(parsed);
        queryClient.invalidateQueries({ queryKey: ["servers"] });
        queryClient.invalidateQueries({ queryKey: ["findings"] });
        queryClient.invalidateQueries({ queryKey: ["overview"] });
        setUploadStatus(
          `Ingested SignedSnapshotBundle (${String(
            summary.devices_processed ?? parsed.snapshots.length
          )} asset(s), ${String(summary.critical_findings ?? 0)} critical finding(s)).`
        );
      } else {
        setUploadStatus("Invalid bundle format: missing bundle_id, snapshots, or signature.");
      }
    } catch (err) {
      setUploadStatus(
        err instanceof ApiError
          ? `Bundle ingestion failed: ${err.message}`
          : "Failed to parse JSON bundle file."
      );
    }
  };

  return (
    <div className="flex flex-col gap-6">
      {/* Header */}
      <div className="flex flex-wrap items-center justify-between gap-4">
        <div className="flex flex-col gap-1">
          <h1 className="text-2xl font-semibold tracking-tight text-foreground">Assets</h1>
          <p className="text-sm text-muted-foreground">
            {servers.length} managed hardware endpoint{servers.length === 1 ? "" : "s"} across{" "}
            {collectors.length} registered edge collector{collectors.length === 1 ? "" : "s"}
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-3">
          <label className="inline-flex h-10 cursor-pointer items-center gap-2 rounded-xl border border-border/60 bg-card/75 px-4 text-sm font-medium text-foreground shadow-sm transition-colors hover:bg-muted/60">
            <Upload className="h-4 w-4 text-muted-foreground" />
            Import air-gapped bundle
            <input type="file" accept=".json" onChange={handleAirGapFile} className="sr-only" />
          </label>
          {canManageCollectors && (
            <button
              type="button"
              onClick={() => setShowCollectorForm((v) => !v)}
              className="inline-flex h-10 items-center gap-2 rounded-xl bg-primary px-4 text-sm font-medium text-primary-foreground shadow-sm transition-opacity hover:opacity-90"
            >
              <Plus className="h-4 w-4" />
              Register collector
            </button>
          )}
        </div>
      </div>

      {uploadStatus && (
        <div className="rounded-2xl border border-primary/30 bg-primary/10 px-5 py-3.5 text-sm text-foreground">
          {uploadStatus}
        </div>
      )}

      {/* Collector Registration Panel */}
      {showCollectorForm && canManageCollectors && (
        <Card>
          <CardHeader
            title="Register OOB Edge Collector"
            subtitle="Issues a one-time HMAC-SHA256 signing key for authenticated snapshot bundles"
            action={<KeyRound className="h-4 w-4 text-primary" />}
          />
          <CardBody className="space-y-4">
            <form
              onSubmit={(e) => {
                e.preventDefault();
                registerCollectorMutation.mutate();
              }}
              className="grid gap-3 md:grid-cols-3"
            >
              <input
                type="text"
                required
                value={collectorName}
                onChange={(e) => setCollectorName(e.target.value)}
                placeholder="Collector name (e.g., dc1-edge-01)"
                className="h-10 rounded-xl border border-border/60 bg-background/70 px-3.5 text-sm text-foreground placeholder:text-muted-foreground focus:border-primary focus:outline-none"
              />
              <input
                type="text"
                required
                value={enclaveName}
                onChange={(e) => setEnclaveName(e.target.value)}
                placeholder="Enclave name (e.g., dc1-oob-vlan40)"
                className="h-10 rounded-xl border border-border/60 bg-background/70 px-3.5 text-sm text-foreground placeholder:text-muted-foreground focus:border-primary focus:outline-none"
              />
              <button
                type="submit"
                disabled={registerCollectorMutation.isPending}
                className="h-10 rounded-xl bg-primary px-4 text-sm font-medium text-primary-foreground shadow-sm transition-opacity hover:opacity-90 disabled:opacity-50"
              >
                {registerCollectorMutation.isPending ? "Generating Key..." : "Issue Collector Key"}
              </button>
            </form>
            {collectorError && <div className="text-xs text-destructive">{collectorError}</div>}
            {issuedSecret && (
              <div className="rounded-2xl border border-chart-4/35 bg-chart-4/10 p-4 font-mono text-xs">
                <div className="font-semibold text-chart-4">
                  Collector Registered — Save Signing Key Now (Displayed Once)
                </div>
                <div className="mt-2 space-y-1 text-foreground">
                  <div>Collector ID: {issuedSecret.collector_id}</div>
                  <div className="break-all">HMAC Signing Key: {issuedSecret.signing_key}</div>
                </div>
              </div>
            )}
          </CardBody>
        </Card>
      )}

      {/* Collector Status Cards */}
      {collectors.length > 0 && (
        <div className="grid gap-4 md:grid-cols-3">
          {collectors.map((coll) => (
            <Card key={coll.id}>
              <CardBody className="flex items-start justify-between gap-3 py-4">
                <div className="space-y-1">
                  <div className="flex items-center gap-2 font-mono text-sm font-semibold text-foreground">
                    <Radio className="h-4 w-4 text-chart-4" />
                    <span>{coll.name}</span>
                  </div>
                  <div className="text-xs text-muted-foreground">
                    Enclave: <span className="font-mono text-foreground">{coll.enclave_name}</span>
                  </div>
                  <div className="font-mono text-[11px] text-muted-foreground tabular-nums">
                    Heartbeat: {formatRelativeDate(coll.last_heartbeat_at)}
                  </div>
                </div>
                <span
                  className={`inline-flex items-center gap-1.5 rounded-lg border px-2 py-0.5 font-mono text-[10px] font-semibold uppercase ${
                    coll.is_active
                      ? "border-chart-4/35 bg-chart-4/10 text-chart-4"
                      : "border-border bg-muted/60 text-muted-foreground"
                  }`}
                >
                  <LedDot tone={coll.is_active ? "ok" : "muted"} />
                  {coll.is_active ? "Online" : "Inactive"}
                </span>
              </CardBody>
            </Card>
          ))}
        </div>
      )}

      {/* Flowstep Glassmorphic Filter Bar */}
      <div className="flex flex-wrap items-center gap-3 rounded-2xl border border-border/50 bg-card/80 p-4 shadow-sm backdrop-blur-xl">
        <div className="relative min-w-[220px] flex-1">
          <Search className="pointer-events-none absolute left-3.5 top-3 h-4 w-4 text-muted-foreground" />
          <input
            type="search"
            value={query}
            onChange={(e) => setQuery(e.target.value)}
            placeholder="Search hostname, IP, enclave..."
            aria-label="Search assets"
            className="h-10 w-full rounded-xl border border-border/50 bg-background/70 pl-10 pr-3.5 text-sm text-foreground placeholder:text-muted-foreground focus:border-primary focus:outline-none"
          />
        </div>

        <select
          value={domainFilter}
          onChange={(e) => setDomainFilter(e.target.value)}
          aria-label="Filter by hardware domain"
          className="h-10 rounded-xl border border-border/50 bg-background/70 px-3 text-sm text-foreground focus:border-primary focus:outline-none"
        >
          <option value="all">All domains</option>
          {(Object.keys(DOMAIN_LABELS) as AssetDomain[]).map((d) => (
            <option key={d} value={d}>
              {DOMAIN_LABELS[d]}
            </option>
          ))}
        </select>

        <select
          value={vendorFilter}
          onChange={(e) => setVendorFilter(e.target.value)}
          aria-label="Filter by vendor"
          className="h-10 rounded-xl border border-border/50 bg-background/70 px-3 text-sm text-foreground focus:border-primary focus:outline-none"
        >
          <option value="all">All 20 vendors</option>
          {(Object.keys(VENDOR_LABELS) as VendorType[]).map((v) => (
            <option key={v} value={v}>
              {VENDOR_LABELS[v]}
            </option>
          ))}
        </select>

        <select
          value={tierFilter}
          onChange={(e) => setTierFilter(e.target.value)}
          aria-label="Filter by compatibility tier"
          className="h-10 rounded-xl border border-border/50 bg-background/70 px-3 text-sm text-foreground focus:border-primary focus:outline-none"
        >
          <option value="all">All tiers</option>
          {(
            [
              "fully_tested",
              "partially_supported",
              "experimental",
              "end_of_life",
              "unsupported",
            ] as CompatibilityTier[]
          ).map((t) => (
            <option key={t} value={t}>
              {t.replaceAll("_", " ")}
            </option>
          ))}
        </select>

        <div className="flex items-center gap-1 rounded-xl border border-border/60 bg-muted/60 p-1">
          {(
            [
              ["all", "All"],
              ["high", "High risk"],
              ["eol", "EOL"],
            ] as const
          ).map(([id, label]) => (
            <button
              key={id}
              type="button"
              onClick={() => setRiskTab(id)}
              className={`rounded-lg px-3 py-1.5 text-xs font-medium transition-colors ${
                riskTab === id
                  ? "bg-card text-foreground shadow-sm"
                  : "text-muted-foreground hover:text-foreground"
              }`}
            >
              {label}
            </button>
          ))}
        </div>
      </div>

      {/* Assets Table */}
      <Card className="overflow-hidden">
        <div className="overflow-x-auto">
          {filtered.length === 0 ? (
            <div className="px-6 py-14 text-center text-sm text-muted-foreground">
              No hardware assets match your current filters. Register an Edge Collector or import a
              signed snapshot bundle to populate inventory.
            </div>
          ) : (
            <table className="w-full text-left text-sm">
              <thead>
                <tr className="h-11 border-b border-border/50 bg-muted/50 text-xs font-medium text-muted-foreground">
                  <th className="px-5">Asset</th>
                  <th className="px-4">Domain &amp; Vendor</th>
                  <th className="px-4">Firmware</th>
                  <th className="px-4">Signals</th>
                  <th className="px-4">Compatibility</th>
                  <th className="px-4">
                    <button
                      type="button"
                      onClick={() => setSortDesc((p) => !p)}
                      className="inline-flex items-center gap-1 hover:text-foreground"
                    >
                      Risk <ArrowUpDown className="h-3.5 w-3.5" />
                    </button>
                  </th>
                  <th className="px-4">Last assessed</th>
                  <th className="px-5 text-right">Actions</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-border/50">
                {filtered.map((srv) => {
                  const risk = srv.latest_risk_score ?? 0;
                  const hl = srv.posture_highlights;
                  return (
                    <tr
                      key={srv.id}
                      className={`transition-colors hover:bg-muted/35 ${
                        risk >= 65 ? "bg-destructive/5 hover:bg-destructive/10" : ""
                      }`}
                    >
                      <td className="px-5 py-3.5">
                        <div className="flex items-center gap-2.5">
                          <LedDot
                            tone={risk >= 65 ? "critical" : risk >= 35 ? "high" : "ok"}
                            pulse={risk >= 65}
                          />
                          <div>
                            <div className="font-mono text-sm font-medium text-foreground">
                              {srv.hostname ?? srv.management_address}
                            </div>
                            <div className="font-mono text-xs text-muted-foreground tabular-nums">
                              {srv.management_address} · {srv.enclave_name}
                            </div>
                          </div>
                        </div>
                      </td>
                      <td className="px-4 py-3.5">
                        <div className="text-sm font-medium text-foreground">
                          {VENDOR_LABELS[srv.vendor]}
                        </div>
                        <div className="text-xs text-muted-foreground">
                          {DOMAIN_LABELS[srv.asset_domain ?? "compute_bmc"]} ·{" "}
                          {srv.hardware_generation}
                        </div>
                      </td>
                      <td className="px-4 py-3.5 font-mono text-xs tabular-nums">
                        <span>{srv.firmware_version}</span>
                        {srv.firmware_eol && (
                          <span className="ml-2 rounded-md bg-destructive/15 px-1.5 py-0.5 text-[10px] font-semibold text-destructive">
                            EOL
                          </span>
                        )}
                      </td>
                      <td className="px-4 py-3.5 font-mono text-[10px]">
                        <div className="flex flex-wrap gap-1">
                          {hl?.ipmi_cipher_zero && (
                            <span className="rounded-md bg-destructive/15 px-1.5 py-0.5 font-semibold text-destructive">
                              IPMI-C0
                            </span>
                          )}
                          {hl?.kcs_policy === "unrestricted_open" && (
                            <span className="rounded-md bg-destructive/15 px-1.5 py-0.5 font-semibold text-destructive">
                              KCS-OPEN
                            </span>
                          )}
                          {hl?.silicon_rot_enabled === true && (
                            <span className="rounded-md bg-chart-4/15 px-1.5 py-0.5 font-semibold text-chart-4">
                              RoT
                            </span>
                          )}
                          {!hl?.ipmi_cipher_zero &&
                            hl?.kcs_policy !== "unrestricted_open" &&
                            hl?.silicon_rot_enabled !== true && (
                              <span className="text-muted-foreground">—</span>
                            )}
                        </div>
                      </td>
                      <td className="px-4 py-3.5">
                        <CompatibilityBadge tier={srv.compatibility_tier} />
                      </td>
                      <td className="px-4 py-3.5">
                        <span
                          className={`font-mono text-sm font-semibold tabular-nums ${
                            risk >= 65
                              ? "text-destructive"
                              : risk >= 35
                                ? "text-chart-3"
                                : "text-chart-4"
                          }`}
                        >
                          {risk.toFixed(1)}
                        </span>
                      </td>
                      <td className="px-4 py-3.5 font-mono text-xs text-muted-foreground tabular-nums">
                        {formatRelativeDate(srv.last_assessed_at)}
                      </td>
                      <td className="px-5 py-3.5 text-right">
                        <div className="inline-flex items-center gap-2">
                          <button
                            type="button"
                            onClick={() => setInspectedBlade(srv)}
                            className="rounded-xl border border-border/60 bg-background/70 px-3 py-1.5 text-xs font-medium text-foreground transition-colors hover:border-primary/40 hover:text-primary"
                          >
                            Quick view
                          </button>
                          <Link
                            href={`/inventory/${srv.id}`}
                            className="rounded-xl border border-border/60 px-3 py-1.5 text-xs font-medium text-muted-foreground transition-colors hover:bg-muted/60 hover:text-foreground"
                          >
                            Details
                          </Link>
                        </div>
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          )}
        </div>
      </Card>

      <BladeInspectorDrawer
        server={inspectedBlade}
        findings={findings}
        onClose={() => setInspectedBlade(null)}
      />
    </div>
  );
}
