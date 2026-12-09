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
    <div className="overflow-hidden rounded-chassis border border-border bg-[#0B0D11] text-[#E5E9F0]">
      <div className="flex flex-wrap items-center justify-between gap-2 border-b border-[#222631] bg-[#12151C] px-3.5 py-2">
        <div className="flex items-center gap-2">
          <Terminal className="h-3.5 w-3.5 text-accent" />
          <span className="font-mono text-[11px] font-medium text-[#C8D0DC]">{title}</span>
        </div>
        <div className="flex items-center gap-1.5">
          <button
            type="button"
            onClick={handleCopy}
            className="inline-flex items-center gap-1.5 rounded-[4px] border border-[#2D3342] bg-[#181C25] px-2.5 py-1 font-mono text-[11px] text-[#DCE2EC] transition-colors hover:border-accent/50 hover:text-white"
          >
            {copied ? (
              <Check className="h-3 w-3 text-led-ok" />
            ) : (
              <Copy className="h-3 w-3" />
            )}
            {copied ? "Copied" : "Copy"}
          </button>
          <button
            type="button"
            onClick={() => triggerTextDownload(filename, content, mimeType)}
            className="inline-flex items-center gap-1.5 rounded-[4px] border border-accent/40 bg-accent/15 px-2.5 py-1 font-mono text-[11px] font-medium text-accent transition-colors hover:bg-accent/25"
          >
            <Download className="h-3 w-3" />
            Export
          </button>
        </div>
      </div>
      <div className="max-h-[420px] overflow-auto py-3 font-mono text-[11.5px] leading-relaxed">
        <table className="w-full border-collapse">
          <tbody>
            {lines.map((line, idx) => (
              <tr key={idx} className="hover:bg-white/[0.03]">
                <td className="w-10 select-none border-r border-[#1E222D] pr-3 text-right text-[10px] text-[#5B6475] tabular-nums">
                  {idx + 1}
                </td>
                <td className="whitespace-pre pl-3.5 pr-4 text-[#DCE2EC]">{line || " "}</td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
    </div>
  );
}
