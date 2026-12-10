"use client";

import React, { useState } from "react";
import { Check, Copy, Download, Terminal } from "lucide-react";
import { triggerTextDownload } from "@/lib/utils";

export function CodeViewer({
  title,
  filename,
  content,
  mimeType = "text/plain",
}: {
  title: string;
  filename: string;
  content: string;
  mimeType?: string;
}) {
  const [copied, setCopied] = useState(false);
  const lines = content.split("\n");

  const handleCopy = async () => {
    try {
      await navigator.clipboard.writeText(content);
      setCopied(true);
      setTimeout(() => setCopied(false), 1800);
    } catch {
      setCopied(false);
    }
  };

  return (
    <div className="overflow-hidden rounded-2xl border border-border/60 bg-background/90 text-foreground shadow-sm">
      <div className="flex flex-wrap items-center justify-between gap-2 border-b border-border/50 bg-muted/50 px-4 py-2.5">
        <div className="flex items-center gap-2">
          <Terminal className="h-3.5 w-3.5 text-primary" />
          <span className="font-mono text-xs font-medium text-foreground">{title}</span>
        </div>
        <div className="flex items-center gap-2">
          <button
            type="button"
            onClick={handleCopy}
            className="inline-flex items-center gap-1.5 rounded-xl border border-border/60 bg-card/70 px-3 py-1 font-mono text-[11px] text-foreground transition-colors hover:border-primary/40 hover:bg-card"
          >
            {copied ? (
              <Check className="h-3 w-3 text-chart-4" />
            ) : (
              <Copy className="h-3 w-3 text-muted-foreground" />
            )}
            {copied ? "Copied" : "Copy"}
          </button>
          <button
            type="button"
            onClick={() => triggerTextDownload(filename, content, mimeType)}
            className="inline-flex items-center gap-1.5 rounded-xl border border-primary/35 bg-primary/10 px-3 py-1 font-mono text-[11px] font-medium text-primary transition-colors hover:bg-primary/20"
          >
            <Download className="h-3 w-3" />
            Export
          </button>
        </div>
      </div>
      <div className="max-h-[420px] overflow-auto bg-[oklch(0.14_0.015_275)] py-3 font-mono text-[11.5px] leading-relaxed text-[oklch(0.92_0.01_280)]">
        <table className="w-full border-collapse">
          <tbody>
            {lines.map((line, idx) => (
              <tr key={idx} className="hover:bg-white/[0.03]">
                <td className="w-10 select-none border-r border-white/[0.07] pr-3 text-right text-[10px] text-white/35 tabular-nums">
                  {idx + 1}
                </td>
                <td className="whitespace-pre pl-3.5 pr-4">{line || " "}</td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
    </div>
  );
}
