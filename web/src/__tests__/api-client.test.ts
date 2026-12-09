import { describe, expect, it } from "vitest";
import { BlackwardenApiClient } from "@/lib/api-client";
import { DEMO_FINDINGS } from "@/lib/demo-data";
import { findingsToCsv, findingsToSarif } from "@/lib/utils";
import type { SecurityFinding } from "@/lib/types";

describe("BlackwardenApiClient & Report Exporters", () => {
  it("returns synthetic demo fleet data when demoMode is enabled", async () => {
    const client = new BlackwardenApiClient({
      baseUrl: "http://127.0.0.1:8000",
      demoMode: true,
    });
    const overview = await client.getOverview();
    const servers = await client.listServers();
    const findings = await client.listFindings();

    expect(overview.total_servers).toBe(servers.length);
    expect(overview.is_synthetic_demo).toBe(true);
    expect(findings.length).toBeGreaterThan(0);
  });

  it("escapes CSV formula-injection prefixes safely", () => {
    const injected: SecurityFinding = {
      ...DEMO_FINDINGS[0]!,
      title: "=HYPERLINK(\"http://evil.invalid\",\"Click\")",
    };
    const csv = findingsToCsv([injected]);
    expect(csv).toContain("\"'=HYPERLINK");
    expect(csv).not.toContain("\"=HYPERLINK");
  });

  it("produces valid SARIF 2.1.0 JSON output", () => {
    const raw = findingsToSarif(DEMO_FINDINGS);
    const parsed = JSON.parse(raw) as {
      version: string;
      runs: Array<{ results: Array<{ ruleId: string; level: string }> }>;
    };
    expect(parsed.version).toBe("2.1.0");
    expect(parsed.runs[0]?.results.length).toBe(DEMO_FINDINGS.length);
    expect(parsed.runs[0]?.results[0]?.level).toBe("error");
  });
});
