"use client";

import React, { useMemo, useState } from "react";
import Link from "next/link";
import { useQuery } from "@tanstack/react-query";
import { Radio, Search, Upload } from "lucide-react";
import { useAppPreferences } from "@/components/providers";
import { Card, CardBody, CardHeader } from "@/components/ui/card";
import { CompatibilityBadge } from "@/components/ui/badge";
import { createBlackwardenClient } from "@/lib/api-client";
import { formatRelativeDate, VENDOR_LABELS } from "@/lib/utils";
import type { CompatibilityTier, VendorType } from "@/lib/types";

export default function FleetInventoryPage() {
  const { demoMode, apiBaseUrl, accessToken } = useAppPreferences();
  const client = createBlackwardenClient(demoMode, { baseUrl: apiBaseUrl, accessToken });

  const [query, setQuery] = useState("");
  const [vendorFilter, setVendorFilter] = useState<string>("all");
  const [tierFilter, setTierFilter] = useState<string>("all");
  const [uploadStatus, setUploadStatus] = useState<string | null>(null);

  const { data: servers = [] } = useQuery({
    queryKey: ["servers", demoMode],
    queryFn: () => client.listServers(),
  });
  const { data: collectors = [] } = useQuery({
    queryKey: ["collectors", demoMode],
    queryFn: () => client.listCollectors(),
  });

  const filtered = useMemo(() => {
    const q = query.trim().toLowerCase();
    return servers.filter((s) => {
      if (vendorFilter !== "all" && s.vendor !== vendorFilter) return false;
      if (tierFilter !== "all" && s.compatibility_tier !== tierFilter) return false;
      if (!q) return true;
      return (
        s.management_address.toLowerCase().includes(q) ||
        (s.hostname ?? "").toLowerCase().includes(q) ||
        s.hardware_generation.toLowerCase().includes(q) ||
        s.enclave_name.toLowerCase().includes(q)
      );
    });
  }, [servers, query, vendorFilter, tierFilter]);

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
            `Ingested SignedSnapshotBundle into Live Control Plane (${String(summary.devices_processed ?? parsed.snapshots.length)} device(s), ${String(summary.critical_findings ?? 0)} critical finding(s)).`
          );
        } else {
          setUploadStatus(
            `Validated air-gapped SignedSnapshotBundle (${parsed.snapshots.length} snapshot(s), signature present). Switch to Live API in Admin & Settings to submit directly to /api/v1/ingest/bundle.`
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
    <div className="space-y-6">
      <div className="flex flex-wrap items-end justify-between gap-4">
        <div>
          <h1 className="text-2xl font-bold tracking-tight">Fleet Inventory &amp; Discovery</h1>
          <p className="mt-1 text-sm text-muted">
            Vendor-agnostic BMC inventory collected by isolated OOB Edge Collectors (zero raw BMC
            credentials stored).
          </p>
        </div>

        <label className="inline-flex cursor-pointer items-center gap-2 rounded-lg border border-sky-500/40 bg-sky-500/15 px-3.5 py-2 text-xs font-semibold text-sky-600 hover:bg-sky-500/25 dark:text-sky-300">
          <Upload className="h-4 w-4" />
          Import Air-Gapped Bundle (.json)
          <input type="file" accept=".json" onChange={handleAirGapFile} className="sr-only" />
        </label>
      </div>

      {uploadStatus && (
        <div className="rounded-lg border border-sky-500/30 bg-sky-500/10 px-4 py-3 text-xs text-foreground">
          {uploadStatus}
        </div>
      )}

      {/* Collector Enclave Strip */}
      <div className="grid gap-4 md:grid-cols-3">
        {collectors.map((coll) => (
          <Card key={coll.id}>
            <CardBody className="flex items-start justify-between gap-3 py-4">
              <div>
                <div className="flex items-center gap-2 text-sm font-semibold">
                  <Radio className="h-4 w-4 text-emerald-500" />
                  <span>{coll.name}</span>
                </div>
                <p className="mt-1 font-mono text-xs text-muted">Enclave: {coll.enclave_name}</p>
                <p className="mt-1 text-xs text-muted">
                  Mode: {coll.air_gapped_mode ? "Air-Gapped Bundle" : "Outbound mTLS/HTTPS"} ·{" "}
                  {coll.targets_assigned} target(s)
                </p>
              </div>
              <span className="rounded-full bg-emerald-500/15 px-2 py-0.5 text-[11px] font-medium text-emerald-700 dark:text-emerald-300">
                Active
              </span>
            </CardBody>
          </Card>
        ))}
      </div>

      {/* Filters + Inventory Table */}
      <Card>
        <CardHeader
          title={`Managed Controllers (${filtered.length})`}
          subtitle="Filter by vendor, compatibility tier, enclave, IP, or generation"
          action={
            <div className="flex flex-wrap items-center gap-2">
              <div className="relative">
                <Search className="pointer-events-none absolute left-2.5 top-2 h-3.5 w-3.5 text-muted" />
                <input
                  type="search"
                  value={query}
                  onChange={(e) => setQuery(e.target.value)}
                  placeholder="Search IP, host, enclave..."
                  aria-label="Search servers"
                  className="rounded-lg border border-border bg-surface-elevated py-1.5 pl-8 pr-3 text-xs text-foreground focus:border-sky-500 focus:outline-none"
                />
              </div>
              <select
                value={vendorFilter}
                onChange={(e) => setVendorFilter(e.target.value)}
                aria-label="Filter by vendor"
                className="rounded-lg border border-border bg-surface-elevated px-2.5 py-1.5 text-xs text-foreground"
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
                className="rounded-lg border border-border bg-surface-elevated px-2.5 py-1.5 text-xs text-foreground"
              >
                <option value="all">All Compatibility Tiers</option>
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
            <thead className="border-b border-border bg-surface-elevated/60 text-[11px] uppercase tracking-wider text-muted">
              <tr>
                <th className="px-5 py-3">Device / Address</th>
                <th className="px-4 py-3">Vendor &amp; Gen</th>
                <th className="px-4 py-3">Firmware</th>
                <th className="px-4 py-3">Compatibility</th>
                <th className="px-4 py-3">Enclave</th>
                <th className="px-4 py-3">Risk Score</th>
                <th className="px-4 py-3">Last Assessed</th>
                <th className="px-5 py-3 text-right">Profile</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-border">
              {filtered.map((srv) => (
                <tr key={srv.id} className="hover:bg-surface-elevated/40">
                  <td className="px-5 py-3.5">
                    <div className="font-medium text-foreground">
                      {srv.hostname ?? srv.management_address}
                    </div>
                    <div className="font-mono text-[11px] text-muted">{srv.management_address}</div>
                  </td>
                  <td className="px-4 py-3.5">
                    <div className="font-medium">{VENDOR_LABELS[srv.vendor]}</div>
                    <div className="text-muted">{srv.hardware_generation}</div>
                  </td>
                  <td className="px-4 py-3.5 font-mono">
                    {srv.firmware_version}
                    {srv.firmware_eol && (
                      <span className="ml-1.5 rounded bg-rose-500/15 px-1.5 py-0.5 text-[10px] font-semibold text-rose-500">
                        EOL
                      </span>
                    )}
                  </td>
                  <td className="px-4 py-3.5">
                    <CompatibilityBadge tier={srv.compatibility_tier} />
                  </td>
                  <td className="px-4 py-3.5 font-mono text-muted">{srv.enclave_name}</td>
                  <td className="px-4 py-3.5">
                    <span
                      className={
                        (srv.latest_risk_score ?? 0) >= 50
                          ? "font-mono font-bold text-red-500"
                          : "font-mono font-bold text-emerald-500"
                      }
                    >
                      {srv.latest_risk_score?.toFixed(1) ?? "--"}
                    </span>
                  </td>
                  <td className="px-4 py-3.5 text-muted">
                    {formatRelativeDate(srv.last_assessed_at)}
                  </td>
                  <td className="px-5 py-3.5 text-right">
                    <Link
                      href={`/inventory/${srv.id}`}
                      className="rounded-md border border-border px-2.5 py-1 font-medium text-foreground hover:border-sky-500/50 hover:text-sky-500"
                    >
                      Open Profile
                    </Link>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </Card>
    </div>
  );
}
