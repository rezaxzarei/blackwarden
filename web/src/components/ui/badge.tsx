import React from "react";
import { cn } from "@/lib/utils";
import type { CompatibilityTier, Severity } from "@/lib/types";

const SEVERITY_STYLES: Record<Severity, string> = {
  critical: "bg-red-500/15 text-red-600 dark:text-red-400 border-red-500/30",
  high: "bg-orange-500/15 text-orange-700 dark:text-orange-400 border-orange-500/30",
  medium: "bg-amber-500/15 text-amber-700 dark:text-amber-300 border-amber-500/30",
  low: "bg-sky-500/15 text-sky-700 dark:text-sky-300 border-sky-500/30",
  informational: "bg-slate-500/15 text-slate-600 dark:text-slate-300 border-slate-500/30",
};

const TIER_STYLES: Record<CompatibilityTier, string> = {
  fully_tested: "bg-emerald-500/15 text-emerald-700 dark:text-emerald-300 border-emerald-500/30",
  partially_supported: "bg-sky-500/15 text-sky-700 dark:text-sky-300 border-sky-500/30",
  experimental: "bg-violet-500/15 text-violet-700 dark:text-violet-300 border-violet-500/30",
  unsupported: "bg-slate-500/15 text-slate-600 dark:text-slate-300 border-slate-500/30",
  end_of_life: "bg-rose-500/15 text-rose-700 dark:text-rose-300 border-rose-500/30",
};

export function SeverityBadge({ severity }: { severity: Severity }) {
  return (
    <span
      className={cn(
        "inline-flex items-center rounded-md border px-2 py-0.5 text-xs font-semibold uppercase tracking-wide",
        SEVERITY_STYLES[severity]
      )}
    >
      {severity}
    </span>
  );
}

export function CompatibilityBadge({ tier }: { tier: CompatibilityTier }) {
  return (
    <span
      className={cn(
        "inline-flex items-center rounded-md border px-2 py-0.5 text-xs font-medium",
        TIER_STYLES[tier]
      )}
    >
      {tier.replaceAll("_", " ")}
    </span>
  );
}

export function SignalTypeBadge({ kind }: { kind: "deterministic" | "statistical_ml" }) {
  if (kind === "deterministic") {
    return (
      <span className="inline-flex items-center rounded-md border border-emerald-500/30 bg-emerald-500/10 px-2 py-0.5 text-xs font-medium text-emerald-700 dark:text-emerald-300">
        Deterministic Finding
      </span>
    );
  }
  return (
    <span className="inline-flex items-center rounded-md border border-purple-500/30 bg-purple-500/10 px-2 py-0.5 text-xs font-medium text-purple-700 dark:text-purple-300">
      Statistical ML Outlier (Not Confirmed Compromise)
    </span>
  );
}
