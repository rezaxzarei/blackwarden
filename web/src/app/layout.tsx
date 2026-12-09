import type { Metadata } from "next";
import React from "react";
import "./globals.css";
import { Providers } from "@/components/providers";
import { AppShell } from "@/components/app-shell";

export const metadata: Metadata = {
  title: "Blackwarden — Out-of-Band Security Posture & Hardening Platform",
  description:
    "Defensive security assessment, deterministic risk intelligence, explainable peer-group analytics, and Remediation-as-Code for HPE iLO, Dell iDRAC, Supermicro BMC, and OpenBMC.",
};

export default function RootLayout({ children }: { children: React.ReactNode }) {
  return (
    <html lang="en" className="dark" suppressHydrationWarning>
      <body>
        <Providers>
          <AppShell>{children}</AppShell>
        </Providers>
      </body>
    </html>
  );
}
