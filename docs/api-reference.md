# Control Plane REST API Reference (v1)

Base URL (local default): `http://127.0.0.1:8000`
Interactive OpenAPI docs (non-production only): `/api/docs`

All endpoints except `/healthz`, `/api/v1/auth/login`, and `/api/v1/ingest/bundle` (which authenticates via cryptographic `SignedSnapshotBundle` collector signature + replay nonce) require `Authorization: Bearer <HS256_JWT>` and enforce server-side RBAC + tenant scoping.

## Endpoints

| Method | Path | Required Permission | Purpose |
| :--- | :--- | :--- | :--- |
| `GET` | `/healthz` | Public | Liveness health check |
| `POST` | `/api/v1/auth/login` | Public | Authenticate user and mint short-lived HS256 JWT |
| `POST` | `/api/v1/collectors` | `collector:register` | Register an OOB Edge Collector & signing secret |
| `POST` | `/api/v1/ingest/bundle` | Collector HMAC Signature | Verify replay window/nonce + signature, normalize, evaluate 32 policy rules, risk, drift & CVEs |
| `GET` | `/api/v1/overview` | `servers:read` | Executive posture KPIs, vendor distribution & audit hash-chain status |
| `GET` | `/api/v1/servers` | `servers:read` | Tenant-scoped BMC inventory (zero BMC credentials) |
| `GET` | `/api/v1/servers/{server_id}` | `servers:read` | Single BMC profile (enforces cross-tenant IDOR denial) |
| `GET` | `/api/v1/findings` | `findings:read` | Deterministic policy/CVE/probe findings (optional `?severity=critical`) |
| `POST` | `/api/v1/baselines` | `baselines:write` | Approve a canonical organizational security baseline |
| `GET` | `/api/v1/drift` | `findings:read` | Deterministic baseline & snapshot-to-snapshot drift reports |
| `POST` | `/api/v1/advisories/sync` | `advisories:write` | Upsert NVD / CISA KEV / Vendor CSAF advisory records |
| `POST` | `/api/v1/analytics/peer-outliers` | `findings:read` | Execute IsolationForest + LOF peer-group outlier analysis |
| `POST` | `/api/v1/telemetry/auth` | `snapshot:ingest` | Ingest normalized Redfish EventService / SEL auth events |
| `POST` | `/api/v1/telemetry/syslog` | `snapshot:ingest` | Parse & ingest RFC 5424 BMC syslog lines |
| `POST` | `/api/v1/analytics/behavioral` | `findings:read` | Score behavioral auth anomalies from ingested telemetry |
| `GET` | `/api/v1/analytics/outliers` | `findings:read` | List statistical ML outlier reports (separate from findings) |
| `GET` | `/api/v1/compliance` | `findings:read` | NIST 800-53, CIS Controls v8 & DISA STIG coverage reports |
| `POST` | `/api/v1/remediation/generate` | `findings:triage` | Generate Ansible / vendor CLI / Redfish PATCH Remediation-as-Code plan |
| `GET` | `/api/v1/remediation/plans` | `findings:read` | List generated Remediation-as-Code hardening plans |
| `GET` | `/api/v1/audit-logs` | `audit:read` | Inspect append-only SHA-256 hash-chained audit logs |

## Security Response Headers

Every API response sets:
- `X-Content-Type-Options: nosniff`
- `X-Frame-Options: DENY`
- `Referrer-Policy: no-referrer`
- `Cache-Control: no-store`
