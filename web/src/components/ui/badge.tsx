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
    critical: "bg-led-critical",
    high: "bg-led-high",
    ok: "bg-led-ok",
    accent: "bg-accent",
    ml: "bg-led-ml",
    muted: "bg-muted/60",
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

const SEVERITY_STYLES: Record<Severity, { wrap: string; dot: "critical" | "high" | "accent" | "muted" }> = {
  critical: {
    wrap: "border-led-critical/40 bg-led-critical/10 text-led-critical",
    dot: "critical",
  },
  high: {
    wrap: "border-led-high/40 bg-led-high/10 text-led-high",
    dot: "high",
  },
  medium: {
    wrap: "border-accent/40 bg-accent/10 text-accent",
    dot: "accent",
  },
  low: {
    wrap: "border-border-strong bg-surface-elevated text-foreground/80",
    dot: "muted",
  },
  informational: {
    wrap: "border-border bg-surface-elevated text-muted",
    dot: "muted",
  },
};

const TIER_STYLES: Record<CompatibilityTier, string> = {
  fully_tested: "border-led-ok/35 bg-led-ok/10 text-led-ok",
  partially_supported: "border-accent/35 bg-accent/10 text-accent",
  experimental: "border-led-ml/35 bg-led-ml/10 text-led-ml",
  unsupported: "border-border bg-surface-elevated text-muted",
  end_of_life: "border-led-critical/35 bg-led-critical/10 text-led-critical",
};

export function SeverityBadge({ severity }: { severity: Severity }) {
  const style = SEVERITY_STYLES[severity];
  return (
    <span
      className={cn(
        "inline-flex items-center gap-1.5 rounded-[4px] border px-1.5 py-0.5 font-mono text-[10px] font-semibold uppercase tracking-[0.08em]",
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
        "inline-flex items-center rounded-[4px] border px-1.5 py-0.5 font-mono text-[10px] font-medium uppercase tracking-[0.06em]",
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
      <span className="inline-flex items-center gap-1.5 rounded-[4px] border border-led-ok/35 bg-led-ok/10 px-1.5 py-0.5 font-mono text-[10px] font-medium uppercase tracking-[0.06em] text-led-ok">
        <LedDot tone="ok" />
        Deterministic
      </span>
    );
  }
  return (
    <span className="inline-flex items-center gap-1.5 rounded-[4px] border border-led-ml/40 bg-led-ml/10 px-1.5 py-0.5 font-mono text-[10px] font-medium uppercase tracking-[0.06em] text-led-ml">
      <LedDot tone="ml" />
      Statistical ML · Triage Only
    </span>
  );
}
