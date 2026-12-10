import React from "react";
import { cn } from "@/lib/utils";
import type { CompatibilityTier, Severity } from "@/lib/types";

export function LedDot({
  tone,
  pulse = false,
  label,
}: {
  tone: "critical" | "high" | "ok" | "accent" | "ml" | "muted";
  pulse?: boolean;
  label?: string;
}) {
  const colorMap: Record<typeof tone, string> = {
    critical: "bg-destructive",
    high: "bg-chart-3",
    ok: "bg-chart-4",
    accent: "bg-primary",
    ml: "bg-chart-2",
    muted: "bg-muted-foreground/60",
  };
  return (
    <span
      aria-label={label}
      className={cn(
        "inline-block h-2 w-2 shrink-0 rounded-full",
        colorMap[tone],
        pulse && tone === "critical" && "led-fault-pulse"
      )}
    />
  );
}

const SEVERITY_STYLES: Record<
  Severity,
  { wrap: string; dot: "critical" | "high" | "accent" | "muted" }
> = {
  critical: {
    wrap: "border-destructive/35 bg-destructive/10 text-destructive",
    dot: "critical",
  },
  high: {
    wrap: "border-primary/35 bg-primary/10 text-primary",
    dot: "accent",
  },
  medium: {
    wrap: "border-chart-3/35 bg-chart-3/10 text-chart-3",
    dot: "high",
  },
  low: {
    wrap: "border-border bg-muted/70 text-foreground/85",
    dot: "muted",
  },
  informational: {
    wrap: "border-border/60 bg-muted/50 text-muted-foreground",
    dot: "muted",
  },
};

const TIER_STYLES: Record<CompatibilityTier, string> = {
  fully_tested: "border-chart-4/35 bg-chart-4/10 text-chart-4",
  partially_supported: "border-chart-3/35 bg-chart-3/10 text-chart-3",
  experimental: "border-chart-2/35 bg-chart-2/10 text-chart-2",
  unsupported: "border-border bg-muted/60 text-muted-foreground",
  end_of_life: "border-destructive/35 bg-destructive/10 text-destructive",
};

export function SeverityBadge({ severity }: { severity: Severity }) {
  const style = SEVERITY_STYLES[severity];
  return (
    <span
      className={cn(
        "inline-flex items-center gap-1.5 rounded-lg border px-2 py-0.5 font-mono text-[10px] font-semibold uppercase tracking-[0.06em]",
        style.wrap
      )}
    >
      <LedDot tone={style.dot} pulse={severity === "critical"} />
      {severity}
    </span>
  );
}

export function CompatibilityBadge({ tier }: { tier: CompatibilityTier }) {
  return (
    <span
      className={cn(
        "inline-flex items-center rounded-lg border px-2 py-0.5 font-mono text-[10px] font-medium uppercase tracking-[0.05em]",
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
      <span className="inline-flex items-center gap-1.5 rounded-lg border border-chart-4/30 bg-chart-4/10 px-2 py-0.5 font-mono text-[10px] font-medium uppercase tracking-[0.06em] text-chart-4">
        <LedDot tone="ok" />
        Verified
      </span>
    );
  }
  return (
    <span className="inline-flex items-center gap-1.5 rounded-lg border border-chart-2/35 bg-chart-2/10 px-2 py-0.5 font-mono text-[10px] font-medium uppercase tracking-[0.06em] text-chart-2">
      <LedDot tone="ml" />
      Statistical
    </span>
  );
}
