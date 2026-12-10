/**
 * Typed production REST API client for the Blackwarden Control Plane.
 */

import type {
  AssetDomain,
  AuditEvent,
  BootstrapPayload,
  BootstrapResponse,
  CollectorStatus,
  ConfigurationDriftReport,
  CreateUserPayload,
  CurrentUser,
  ExecutiveOverview,
  FrameworkComplianceReport,
  LoginPayload,
  MlOutlierReport,
  RegistryProfile,
  RemediationFormat,
  RemediationPlan,
  SecurityFinding,
  ServerSummary,
  UpdateUserPayload,
  UserAccount,
} from "@/lib/types";

export interface ApiClientConfig {
  baseUrl: string;
  accessToken?: string | null;
  timeoutMs?: number;
}

export class ApiError extends Error {
  readonly status: number;

  constructor(status: number, message: string) {
    super(message);
    this.status = status;
  }
}

export class BlackwardenApiClient {
  private readonly baseUrl: string;
  private readonly accessToken?: string;
  private readonly timeoutMs: number;

  constructor(config: ApiClientConfig) {
    this.baseUrl = config.baseUrl.replace(/\/+$/, "");
    this.accessToken = config.accessToken ?? undefined;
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
        let detail = `API error ${resp.status}`;
        try {
          const body = (await resp.json()) as { detail?: string };
          if (typeof body.detail === "string") detail = body.detail;
        } catch {
          // ignore non-JSON error bodies
        }
        throw new ApiError(resp.status, detail);
      }
      if (resp.status === 204) {
        return undefined as T;
      }
      return (await resp.json()) as T;
    } finally {
      clearTimeout(timer);
    }
  }

  // --- Authentication & Bootstrap ---

  async bootstrap(payload: BootstrapPayload): Promise<BootstrapResponse> {
    return this.request<BootstrapResponse>("/api/v1/auth/bootstrap", {
      method: "POST",
      body: JSON.stringify(payload),
    });
  }

  async login(payload: LoginPayload): Promise<{ access_token: string; token_type: string }> {
    const cleanPayload: Record<string, string> = {
      email: payload.email,
      password: payload.password,
    };
    if (payload.organization_id && payload.organization_id.trim()) {
      cleanPayload.organization_id = payload.organization_id.trim();
    }
    return this.request<{ access_token: string; token_type: string }>("/api/v1/auth/login", {
      method: "POST",
      body: JSON.stringify(cleanPayload),
    });
  }

  async logout(): Promise<void> {
    await this.request<void>("/api/v1/auth/logout", { method: "POST" });
  }

  async getCurrentUser(): Promise<CurrentUser> {
    return this.request<CurrentUser>("/api/v1/auth/me");
  }

  // --- Admin User Management ---

  async listUsers(): Promise<UserAccount[]> {
    return this.request<UserAccount[]>("/api/v1/users");
  }

  async createUser(payload: CreateUserPayload): Promise<UserAccount> {
    return this.request<UserAccount>("/api/v1/users", {
      method: "POST",
      body: JSON.stringify(payload),
    });
  }

  async updateUser(userId: string, payload: UpdateUserPayload): Promise<UserAccount> {
    return this.request<UserAccount>(`/api/v1/users/${encodeURIComponent(userId)}`, {
      method: "PATCH",
      body: JSON.stringify(payload),
    });
  }

  async deleteUser(userId: string): Promise<void> {
    await this.request<void>(`/api/v1/users/${encodeURIComponent(userId)}`, {
      method: "DELETE",
    });
  }

  // --- Fleet, Posture, Collectors & Ingestion ---

  async getOverview(): Promise<ExecutiveOverview> {
    return this.request<ExecutiveOverview>("/api/v1/overview");
  }

  async listServers(): Promise<ServerSummary[]> {
    return this.request<ServerSummary[]>("/api/v1/servers");
  }

  async getServer(id: string): Promise<ServerSummary | null> {
    try {
      return await this.request<ServerSummary>(`/api/v1/servers/${encodeURIComponent(id)}`);
    } catch (err) {
      if (err instanceof ApiError && err.status === 404) return null;
      throw err;
    }
  }

  async listCollectors(): Promise<CollectorStatus[]> {
    return this.request<CollectorStatus[]>("/api/v1/collectors");
  }

  async registerCollector(payload: {
    name: string;
    enclave_name: string;
    signing_secret: string;
  }): Promise<CollectorStatus> {
    return this.request<CollectorStatus>("/api/v1/collectors", {
      method: "POST",
      body: JSON.stringify(payload),
    });
  }

  async ingestSignedBundle(bundle: Record<string, unknown>): Promise<Record<string, unknown>> {
    return this.request<Record<string, unknown>>("/api/v1/ingest/bundle", {
      method: "POST",
      body: JSON.stringify(bundle),
    });
  }

  // --- Findings, Drift, ML Outliers, Compliance, Remediation & Audit ---

  async listFindings(): Promise<SecurityFinding[]> {
    return this.request<SecurityFinding[]>("/api/v1/findings");
  }

  async listDriftReports(): Promise<ConfigurationDriftReport[]> {
    return this.request<ConfigurationDriftReport[]>("/api/v1/drift");
  }

  async listMlOutliers(): Promise<MlOutlierReport[]> {
    return this.request<MlOutlierReport[]>("/api/v1/analytics/outliers");
  }

  async listCompliance(): Promise<FrameworkComplianceReport[]> {
    return this.request<FrameworkComplianceReport[]>("/api/v1/compliance");
  }

  async listRemediationPlans(): Promise<RemediationPlan[]> {
    return this.request<RemediationPlan[]>("/api/v1/remediation/plans");
  }

  async generateRemediationPlan(
    serverId: string,
    artifactFormat: RemediationFormat
  ): Promise<RemediationPlan> {
    return this.request<RemediationPlan>("/api/v1/remediation/generate", {
      method: "POST",
      body: JSON.stringify({ server_id: serverId, artifact_format: artifactFormat }),
    });
  }

  async listAuditLogs(): Promise<AuditEvent[]> {
    return this.request<AuditEvent[]>("/api/v1/audit-logs");
  }

  async listRegistry(domain?: AssetDomain): Promise<RegistryProfile[]> {
    const qs = domain ? `?domain=${encodeURIComponent(domain)}` : "";
    return this.request<RegistryProfile[]>(`/api/v1/registry${qs}`);
  }
}

export function createBlackwardenClient(options?: {
  baseUrl?: string;
  accessToken?: string | null;
}): BlackwardenApiClient {
  const baseUrl =
    options?.baseUrl ??
    process.env.NEXT_PUBLIC_BLACKWARDEN_API_URL ??
    "http://127.0.0.1:8000";
  return new BlackwardenApiClient({
    baseUrl,
    accessToken: options?.accessToken ?? undefined,
  });
}
