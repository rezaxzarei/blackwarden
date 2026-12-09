import { afterEach, describe, expect, it, vi } from "vitest";
import { BlackwardenApiClient } from "@/lib/api-client";
import { findingsToCsv, findingsToSarif } from "@/lib/utils";
import type { SecurityFinding } from "@/lib/types";

const SAMPLE_FINDING: SecurityFinding = {
  finding_id: "00000000-0000-0000-0000-000000000101",
  rule_id: "BMC-IPMI-001",
  title: "IPMI Cipher Suite 0 Enabled",
  severity: "critical",
  status: "open",
  affected_device_id: "00000000-0000-0000-0000-000000000010",
  affected_address: "10.200.10.21",
  detection_method: "deterministic_rule",
  evidence: { cipher_suite_zero_enabled: true },
  security_impact: "Allows unauthenticated IPMI session establishment.",
  remediation_recommendation: "Disable IPMI Cipher Suite 0 on all LAN channels.",
  references: ["CVE-2013-4786"],
  compliance_mappings: ["CIS-4.8", "NIST-IA-2"],
  confidence_score: 0.99,
  cve_id: "CVE-2013-4786",
  in_cisa_kev: false,
  detected_at: "2026-12-09T00:00:00Z",
};

describe("BlackwardenApiClient & Report Exporters", () => {
  afterEach(() => {
    vi.restoreAllMocks();
  });

  it("authenticates via /api/v1/auth/login and attaches Bearer tokens on protected endpoints", async () => {
    const fetchMock = vi
      .fn()
      .mockResolvedValueOnce(
        new Response(JSON.stringify({ access_token: "jwt-test-token", token_type: "bearer" }), {
          status: 200,
          headers: { "Content-Type": "application/json" },
        })
      )
      .mockResolvedValueOnce(
        new Response(
          JSON.stringify([
            {
              id: "u-1",
              organization_id: "org-1",
              email: "admin@example.com",
              full_name: "Reza Zarei",
              role: "admin",
              is_active: true,
              created_at: "2026-12-09T00:00:00Z",
            },
          ]),
          {
            status: 200,
            headers: { "Content-Type": "application/json" },
          }
        )
      );
    vi.stubGlobal("fetch", fetchMock);

    const anonClient = new BlackwardenApiClient({ baseUrl: "http://127.0.0.1:8000" });
    const token = await anonClient.login({
      email: "admin@example.com",
      password: "StrongPassword123!",
    });
    expect(token.access_token).toBe("jwt-test-token");

    const authedClient = new BlackwardenApiClient({
      baseUrl: "http://127.0.0.1:8000",
      accessToken: token.access_token,
    });
    const users = await authedClient.listUsers();
    expect(users).toHaveLength(1);
    expect(users[0]?.role).toBe("admin");

    const secondCallInit = fetchMock.mock.calls[1]?.[1] as RequestInit;
    const headers = secondCallInit.headers as Record<string, string>;
    expect(headers.Authorization).toBe("Bearer jwt-test-token");
  });

  it("escapes CSV formula-injection prefixes safely", () => {
    const injected: SecurityFinding = {
      ...SAMPLE_FINDING,
      title: '=HYPERLINK("http://evil.invalid","Click")',
    };
    const csv = findingsToCsv([injected]);
    expect(csv).toContain("\"'=HYPERLINK");
    expect(csv).not.toContain('"=HYPERLINK');
  });

  it("produces valid SARIF 2.1.0 JSON output", () => {
    const raw = findingsToSarif([SAMPLE_FINDING]);
    const parsed = JSON.parse(raw) as {
      version: string;
      runs: Array<{ results: Array<{ ruleId: string; level: string }> }>;
    };
    expect(parsed.version).toBe("2.1.0");
    expect(parsed.runs[0]?.results.length).toBe(1);
    expect(parsed.runs[0]?.results[0]?.ruleId).toBe("BMC-IPMI-001");
    expect(parsed.runs[0]?.results[0]?.level).toBe("error");
  });
});
