"use client";

import React, { useMemo, useState } from "react";
import Link from "next/link";
import { useQuery } from "@tanstack/react-query";
import { ArrowUpDown, Radio, Search, Upload } from "lucide-react";
import { useAppPreferences } from "@/components/providers";
import { BladeInspectorDrawer } from "@/components/blade-drawer";
import { Card, CardBody, CardHeader } from "@/components/ui/card";
import { CompatibilityBadge, LedDot } from "@/components/ui/badge";
import { createBlackwardenClient } from "@/lib/api-client";
import { formatRelativeDate, VENDOR_LABELS } from "@/lib/utils";
import type { CompatibilityTier, ServerSummary, VendorType } from "@/lib/types";

export default function FleetInventoryPage() {
  const { demoMode, apiBaseUrl, accessToken } = useAppPreferences();
  const client = createBlackwardenClient(demoMode, { baseUrl: apiBaseUrl, accessToken });

  const [query, setQuery] = useState("");
  const [vendorFilter, setVendorFilter] = useState<string>("all");
  const [tierFilter, setTierFilter] = useState<string>("all");
  const [sortDesc, setSortDesc] = useState<boolean>(true);
  const [uploadStatus, setUploadStatus] = useState<string | null>(null);
  const [inspectedBlade, setInspectedBlade] = useState<ServerSummary | null>(null);

  const { data: servers = [] } = useQuery({
    queryKey: ["servers", demoMode],
    queryFn: () => client.listServers(),
  });
  const { data: findings = [] } = useQuery({
    queryKey: ["findings", demoMode],
    queryFn: () => client.listFindings(),
  });
  const { data: collectors = [] } = useQuery({
    queryKey: ["collectors", demoMode],
    queryFn: () => client.listCollectors(),
  });

  const filtered = useMemo(() => {
    const q = query.trim().toLowerCase();
    return servers
      .filter((s) => {
        if (vendorFilter !== "all" && s.vendor !== vendorFilter) return false;
        if (tierFilter !== "all" && s.compatibility_tier !== tierFilter) return false;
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
  }, [servers, query, vendorFilter, tierFilter, sortDesc]);

  const handleAirGapFile = async (e: React.ChangeEvent<HTMLInputElement>) => {
    const file = e.target.files?.[0];
    if (!file) return;
    try {
      const text = await file.text();
      const parsed = JSON.parse(text) as Record<string, unknown>;
      if (parsed.bundle_id && Array.isArray(parsed.snapshots) && parsed.signature) {
        if (!demoMode) {
          const summary = await client.ingestSignedBundle(parsed);
          setUploadStatus(
            `Ingested SignedSnapshotBundle into Live Control Plane (${String(
              summary.devices_processed ?? parsed.snapshots.length
            )} device(s), ${String(summary.critical_findings ?? 0)} critical finding(s)).`
          );
        } else {
          setUploadStatus(
            `Validated air-gapped SignedSnapshotBundle (${parsed.snapshots.length} snapshot(s), HMAC signature present). Switch to Live API in Admin & Live API to ingest.`
          );
        }
      } else {
        setUploadStatus("Invalid bundle format: missing bundle_id, snapshots, or signature.");
      }
    } catch {
      setUploadStatus("Failed to parse JSON bundle file.");
    }
  };

  return (
    <div className="space-y-5">
      <div className="flex flex-wrap items-end justify-between gap-4">
        <div>
          <div className="font-mono text-[10px] font-semibold uppercase tracking-[0.16em] text-accent">
            OOB ENCLAVE DISCOVERY
          </div>
          <h1 className="mt-1 text-xl font-bold tracking-[-0.025em]">
            Fleet Inventory &amp; Edge Collectors
          </h1>
        </div>

        <label className="inline-flex cursor-pointer items-center gap-2 rounded-[4px] border border-accent/50 bg-accent/15 px-3 py-1.5 font-mono text-[11px] font-semibold text-accent transition-colors hover:bg-accent/25">
          <Upload className="h-3.5 w-3.5" />
          Import Air-Gapped Bundle (.json)
          <input type="file" accept=".json" onChange={handleAirGapFile} className="sr-only" />
        </label>
      </div>

      {uploadStatus && (
        <div className="rounded-chassis border border-accent/40 bg-accent/10 px-4 py-2.5 font-mono text-xs text-foreground">
          {uploadStatus}
        </div>
      )}

      {/* Collector Status Strip */}
      <div className="grid gap-3 md:grid-cols-3">
        {collectors.map((coll) => (
          <Card key={coll.id}>
            <CardBody className="flex items-start justify-between gap-3 py-3">
              <div>
                <div className="flex items-center gap-2 font-mono text-xs font-semibold">
                  <Radio className="h-3.5 w-3.5 text-led-ok" />
                  <span>{coll.name}</span>
                </div>
                <div className="mt-1 font-mono text-[11px] text-muted">
                  Enclave: <span className="text-foreground/85">{coll.enclave_name}</span>
                </div>
                <div className="mt-0.5 font-mono text-[10px] text-muted tabular-nums">
                  {coll.air_gapped_mode ? "Air-Gapped Bundle" : "Outbound mTLS/HTTPS"} ·{" "}
                  {coll.targets_assigned} target(s)
                </div>
              </div>
              <span className="inline-flex items-center gap-1 rounded-[4px] border border-led-ok/35 bg-led-ok/10 px-1.5 py-0.5 font-mono text-[10px] font-semibold uppercase text-led-ok">
                <LedDot tone="ok" /> Online
              </span>
            </CardBody>
          </Card>
        ))}
      </div>

      {/* Data-Dense Sortable Inventory Table */}
      <Card>
        <CardHeader
          eyebrow="MANAGED CONTROLLERS"
          title={`Bare-Metal Fleet (${filtered.length} shown)`}
          action={
            <div className="flex flex-wrap items-center gap-2">
              <div className="relative">
                <Search className="pointer-events-none absolute left-2.5 top-2 h-3.5 w-3.5 text-muted" />
                <input
                  type="search"
                  value={query}
                  onChange={(e) => setQuery(e.target.value)}
                  placeholder="Filter IP, host, enclave..."
                  aria-label="Search servers"
                  className="rounded-[4px] border border-border bg-surface-elevated py-1 pl-8 pr-2.5 font-mono text-xs text-foreground placeholder:text-muted"
                />
              </div>
              <select
                value={vendorFilter}
                onChange={(e) => setVendorFilter(e.target.value)}
                aria-label="Filter by vendor"
                className="rounded-[4px] border border-border bg-surface-elevated px-2 py-1 font-mono text-xs text-foreground"
              >
                <option value="all">All Vendors</option>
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
                className="rounded-[4px] border border-border bg-surface-elevated px-2 py-1 font-mono text-xs text-foreground"
              >
                <option value="all">All Tiers</option>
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
            </div>
          }
        />
        <div className="overflow-x-auto">
          <table className="w-full text-left text-xs">
            <thead className="sticky top-0 border-b border-border bg-surface-elevated/80 font-mono text-[10px] uppercase tracking-[0.1em] text-muted">
              <tr>
                <th className="px-4 py-2.5">Controller / IP</th>
                <th className="px-3 py-2.5">Vendor &amp; Gen</th>
                <th className="px-3 py-2.5">Firmware</th>
                <th className="px-3 py-2.5">Ring -3 Signals</th>
                <th className="px-3 py-2.5">Compatibility</th>
                <th className="px-3 py-2.5">
                  <button
                    type="button"
                    onClick={() => setSortDesc((p) => !p)}
                    className="inline-flex items-center gap-1 hover:text-foreground"
                  >
                    Risk <ArrowUpDown className="h-3 w-3" />
                  </button>
                </th>
                <th className="px-3 py-2.5">Assessed</th>
                <th className="px-4 py-2.5 text-right">Actions</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-border/80">
              {filtered.map((srv) => {
                const risk = srv.latest_risk_score ?? 0;
                return (
                  <tr
                    key={srv.id}
                    className="transition-colors hover:bg-surface-elevated/50"
                  >
                    <td className="px-4 py-2.5">
                      <div className="flex items-center gap-2">
                        <LedDot
                          tone={risk >= 65 ? "critical" : risk >= 35 ? "accent" : "ok"}
                          pulse={risk >= 65}
                        />
                        <div>
                          <div className="font-mono font-semibold text-foreground">
                            {srv.hostname ?? srv.management_address}
                          </div>
                          <div className="font-mono text-[10px] text-muted tabular-nums">
                            {srv.management_address} · {srv.enclave_name}
                          </div>
                        </div>
                      </div>
                    </td>
                    <td className="px-3 py-2.5">
                      <div className="font-medium text-foreground">
                        {VENDOR_LABELS[srv.vendor]}
                      </div>
                      <div className="font-mono text-[10px] text-muted">
                        {srv.hardware_generation}
                      </div>
                    </td>
                    <td className="px-3 py-2.5 font-mono tabular-nums">
                      {srv.firmware_version}
                      {srv.firmware_eol && (
                        <span className="ml-1.5 rounded bg-led-critical/15 px-1 py-0.5 text-[9.5px] font-bold text-led-critical">
                          EOL
                        </span>
                      )}
                    </td>
                    <td className="px-3 py-2.5 font-mono text-[10px]">
                      <div className="flex flex-wrap gap-1">
                        {srv.posture_highlights.ipmi_cipher_zero && (
                          <span className="rounded bg-led-critical/15 px-1.5 py-0.5 font-semibold text-led-critical">
                            IPMI-C0
                          </span>
                        )}
                        {srv.posture_highlights.kcs_policy === "unrestricted_open" && (
                          <span className="rounded bg-led-critical/15 px-1.5 py-0.5 font-semibold text-led-critical">
                            KCS-OPEN
                          </span>
                        )}
                        {srv.posture_highlights.silicon_rot_enabled === true && (
                          <span className="rounded bg-led-ok/15 px-1.5 py-0.5 font-semibold text-led-ok">
                            RoT
                          </span>
                        )}
                        {!srv.posture_highlights.ipmi_cipher_zero &&
                          srv.posture_highlights.kcs_policy !== "unrestricted_open" &&
                          srv.posture_highlights.silicon_rot_enabled !== true && (
                            <span className="text-muted">—</span>
                          )}
                      </div>
                    </td>
                    <td className="px-3 py-2.5">
                      <CompatibilityBadge tier={srv.compatibility_tier} />
                    </td>
                    <td className="px-3 py-2.5">
                      <span
                        className={`font-mono font-bold tabular-nums ${
                          risk >= 65
                            ? "text-led-critical"
                            : risk >= 35
                              ? "text-accent"
                              : "text-led-ok"
                        }`}
                      >
                        {risk.toFixed(1)}
                      </span>
                    </td>
                    <td className="px-3 py-2.5 font-mono text-[10px] text-muted tabular-nums">
                      {formatRelativeDate(srv.last_assessed_at)}
                    </td>
                    <td className="px-4 py-2.5 text-right">
                      <div className="inline-flex items-center gap-1.5">
                        <button
                          type="button"
                          onClick={() => setInspectedBlade(srv)}
                          className="rounded-[4px] border border-border bg-surface-elevated/60 px-2 py-1 font-mono text-[10px] font-medium hover:border-accent/50 hover:text-accent"
                        >
                          Quick View
                        </button>
                        <Link
                          href={`/inventory/${srv.id}`}
                          className="rounded-[4px] border border-border px-2 py-1 font-mono text-[10px] font-medium text-muted hover:border-border-strong hover:text-foreground"
                        >
                          Profile
                        </Link>
                      </div>
                    </td>
                  </tr>
                );
              })}
            </tbody>
          </table>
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
