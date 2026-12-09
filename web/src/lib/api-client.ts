/**
 * Typed Control Plane REST API client with explicit Synthetic Demo Mode support.
 */

import {
  DEMO_AUDIT_LOGS,
  DEMO_COLLECTORS,
  DEMO_COMPLIANCE,
  DEMO_DRIFT_REPORTS,
  DEMO_FINDINGS,
  DEMO_ML_OUTLIERS,
  DEMO_OVERVIEW,
  DEMO_REMEDIATION_PLANS,
  DEMO_RISK_TREND,
  DEMO_SERVERS,
} from "@/lib/demo-data";
import type {
  AuditEvent,
  CollectorStatus,
  ConfigurationDriftReport,
  ExecutiveOverview,
  FrameworkComplianceReport,
  MlOutlierReport,
  RemediationPlan,
  RiskTrendPoint,
  SecurityFinding,
  ServerSummary,
} from "@/lib/types";

export interface ApiClientConfig {
  baseUrl: string;
  accessToken?: string;
  demoMode: boolean;
  timeoutMs?: number;
}

export class BlackwardenApiClient {
  private readonly baseUrl: string;
  private readonly accessToken?: string;
  private readonly demoMode: boolean;
  private readonly timeoutMs: number;

  constructor(config: ApiClientConfig) {
    this.baseUrl = config.baseUrl.replace(/\/+$/, "");
    this.accessToken = config.accessToken;
    this.demoMode = config.demoMode;
    this.timeoutMs = config.timeoutMs ?? 8000;
  }

  private async request<T>(path: string, init?: RequestInit): Promise<T> {
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), this.timeoutMs);
    try {
      const headers: Record<string, string> = {
        Accept: "application/json",
        ...(init?.body ? { "Content-Type": "application/json" } : {}),
        ...(this.accessToken ? { Authorization: `Bearer ${this.accessToken}` } : {}),
      };
      const resp = await fetch(`${this.baseUrl}${path}`, {
        ...init,
        headers: { ...headers, ...(init?.headers as Record<string, string> | undefined) },
        signal: controller.signal,
      });
      if (!resp.ok) {
        throw new Error(`Control Plane API error ${resp.status} on ${path}`);
      }
      return (await resp.json()) as T;
    } finally {
      clearTimeout(timer);
    }
  }

  async getOverview(): Promise<ExecutiveOverview> {
    if (this.demoMode) return DEMO_OVERVIEW;
    return this.request<ExecutiveOverview>("/api/v1/overview");
  }

  async getRiskTrend(): Promise<RiskTrendPoint[]> {
    return DEMO_RISK_TREND;
  }

  async listServers(): Promise<ServerSummary[]> {
    if (this.demoMode) return DEMO_SERVERS;
    return this.request<ServerSummary[]>("/api/v1/servers");
  }

  async getServer(id: string): Promise<ServerSummary | null> {
    if (this.demoMode) {
      return DEMO_SERVERS.find((s) => s.id === id) ?? null;
    }
    return this.request<ServerSummary>(`/api/v1/servers/${encodeURIComponent(id)}`);
  }

  async listFindings(): Promise<SecurityFinding[]> {
    if (this.demoMode) return DEMO_FINDINGS;
    return this.request<SecurityFinding[]>("/api/v1/findings");
  }

  async listDriftReports(): Promise<ConfigurationDriftReport[]> {
    if (this.demoMode) return DEMO_DRIFT_REPORTS;
    return this.request<ConfigurationDriftReport[]>("/api/v1/drift");
  }

  async listMlOutliers(): Promise<MlOutlierReport[]> {
    if (this.demoMode) return DEMO_ML_OUTLIERS;
    return this.request<MlOutlierReport[]>("/api/v1/analytics/outliers");
  }

  async listCompliance(): Promise<FrameworkComplianceReport[]> {
    if (this.demoMode) return DEMO_COMPLIANCE;
    return this.request<FrameworkComplianceReport[]>("/api/v1/compliance");
  }

  async listRemediationPlans(): Promise<RemediationPlan[]> {
    if (this.demoMode) return DEMO_REMEDIATION_PLANS;
    return this.request<RemediationPlan[]>("/api/v1/remediation/plans");
  }

  async listAuditLogs(): Promise<AuditEvent[]> {
    if (this.demoMode) return DEMO_AUDIT_LOGS;
    return this.request<AuditEvent[]>("/api/v1/audit-logs");
  }

  async login(payload: {
    organization_id: string;
    email: string;
    password: string;
  }): Promise<{ access_token: string; token_type: string }> {
    return this.request<{ access_token: string; token_type: string }>(
      "/api/v1/auth/login",
      {
        method: "POST",
        body: JSON.stringify(payload),
      }
    );
  }

  async ingestSignedBundle(bundle: Record<string, unknown>): Promise<Record<string, unknown>> {
    return this.request<Record<string, unknown>>("/api/v1/ingest/bundle", {
      method: "POST",
      body: JSON.stringify(bundle),
    });
  }

  async listCollectors(): Promise<CollectorStatus[]> {
    return DEMO_COLLECTORS;
  }
}

export function createBlackwardenClient(
  demoMode = true,
  options?: { baseUrl?: string; accessToken?: string | null }
): BlackwardenApiClient {
  const baseUrl =
    options?.baseUrl ??
    process.env.NEXT_PUBLIC_BLACKWARDEN_API_URL ??
    "http://127.0.0.1:8000";
  return new BlackwardenApiClient({
    baseUrl,
    demoMode,
    accessToken: options?.accessToken ?? undefined,
  });
}
