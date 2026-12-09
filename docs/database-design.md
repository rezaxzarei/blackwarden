# Blackwarden — PostgreSQL Database Design

## 1. Design Principles

- **PostgreSQL-First (Self-Hosted Default, Neon Compatible):** Uses standard PostgreSQL 16+ features (`UUID`, `JSONB`, `INET`/`CIDR`-compatible string storage with validation, `TIMESTAMPTZ`, partial/composite B-tree & GIN indexes) via async SQLAlchemy 2.0 + `asyncpg`. Runs identically on air-gapped on-prem PostgreSQL or cloud Neon PostgreSQL.
- **Zero Tier-0 BMC Secrets in DB:** The `servers` table intentionally stores **no BMC passwords, private keys, or SNMP community strings**. Only non-secret connection metadata (endpoint address, vendor profile, TLS policy, pinned leaf SHA-256 fingerprint, external secret reference URI such as `vault://oob/ilo-ro`) is stored.
- **Multi-Tenant Isolation by Default:** Every operational table carries `organization_id` with composite indexes (`(organization_id, ...)`) so tenant scoping is fast and enforced consistently.
- **Immutable Evidence & Audit Trails:** `posture_snapshots` and `audit_logs` are append-only; `audit_logs` includes cryptographic hash chaining (`prev_hash` → `event_hash`) for tamper evidence.
- **Deterministic vs. ML Separation:** `findings` stores deterministic rule/CVE/probe results, while `ml_outlier_reports` stores statistical/unsupervised peer-group and behavioral outlier scores separately—never conflating the two.

---

## 2. Entity Relationship Diagram (20 Core Tables)

```mermaid
erDiagram
    organizations ||--o{ users : "has"
    organizations ||--o{ roles : "defines"
    roles ||--o{ role_permissions : "grants"
    permissions ||--o{ role_permissions : "assigned_to"
    users }o--|| roles : "assigned"

    organizations ||--o{ edge_collectors : "operates"
    organizations ||--o{ trusted_cas : "trusts"
    organizations ||--o{ target_allowlists : "authorizes"
    organizations ||--o{ servers : "owns"
    edge_collectors ||--o{ servers : "scans"

    vendor_profiles ||--o{ firmware_releases : "publishes"
    vendor_profiles ||--o{ servers : "classifies"
    firmware_releases ||--o{ servers : "runs_on"

    servers ||--o{ posture_snapshots : "captures"
    posture_snapshots ||--o{ assessments : "evaluated_by"
    assessments ||--o{ findings : "produces"
    advisories ||--o{ findings : "referenced_by"

    organizations ||--o{ configuration_baselines : "approves"
    configuration_baselines ||--o{ drift_events : "compared_against"
    servers ||--o{ drift_events : "experiences"

    servers ||--o{ auth_telemetry_events : "emits"
    servers ||--o{ ml_outlier_reports : "scored_in"
    servers ||--o{ remediation_plans : "targets"
    organizations ||--o{ audit_logs : "records"
```

---

## 3. Table Catalog & Key Columns

| # | Table | Purpose | Key Indexes & Constraints |
| :--- | :--- | :--- | :--- |
| 1 | `organizations` | Tenant / enterprise boundary | `UNIQUE(slug)` |
| 2 | `users` | Platform operators & SSO subjects (Argon2id hash, optional OIDC subject) | `UNIQUE(organization_id, email)` |
| 3 | `roles` | Tenant-scoped RBAC roles (`admin`, `security_engineer`, `auditor`, `viewer`) | `UNIQUE(organization_id, name)` |
| 4 | `permissions` | Fine-grained capability catalog (`allowlist:write`, `collector:register`, etc.) | `UNIQUE(code)` |
| 5 | `role_permissions` | Join table binding roles to permissions | `PK(role_id, permission_id)` |
| 6 | `edge_collectors` | Registered OOB enclave collectors (hashed token, signing public key, heartbeat) | `UNIQUE(organization_id, name)` |
| 7 | `trusted_cas` | Per-org Custom Corporate PKI CA certificates (PEM + SHA-256 fingerprint) | `UNIQUE(organization_id, fingerprint_sha256)` |
| 8 | `target_allowlists` | Authorized OOB CIDR ranges / hostnames (SSRF guard) | `INDEX(organization_id, is_active)` |
| 9 | `vendor_profiles` | Hardware generation & capability registry cache (synced from YAML) | `UNIQUE(vendor, product_family, hardware_generation)` |
| 10 | `firmware_releases` | Known firmware versions, release dates, EOL dates, compatibility tier | `UNIQUE(vendor_profile_id, version)` |
| 11 | `servers` | Managed BMC endpoints (endpoint, enclave, TLS policy, pinned cert SHA-256, secret ref URI — **zero raw credentials**) | `UNIQUE(organization_id, management_address)` |
| 12 | `posture_snapshots` | Immutable normalized `CanonicalBmcPosture` JSONB payloads + SHA-256 digest | `INDEX(server_id, collected_at DESC)` |
| 13 | `assessments` | Assessment run metadata, deterministic risk score (0–100), risk breakdown JSONB | `INDEX(organization_id, server_id, started_at DESC)` |
| 14 | `findings` | Deduplicated deterministic security findings (rule/CVE/probe), severity, evidence JSONB, lifecycle status | `INDEX(organization_id, severity, status)`, `INDEX(server_id, rule_id)` |
| 15 | `advisories` | Synced CVE / CISA KEV / Vendor CSAF advisory catalog | `UNIQUE(cve_id)` |
| 16 | `configuration_baselines` | Approved canonical posture baselines per org/vendor/environment | `UNIQUE(organization_id, name, version)` |
| 17 | `drift_events` | Deterministic structured diffs between baseline/prior snapshot and current snapshot | `INDEX(organization_id, server_id, detected_at DESC)` |
| 18 | `auth_telemetry_events` | Normalized Syslog / Redfish EventService / SEL authentication events (partition-ready by `occurred_at`) | `INDEX(organization_id, server_id, occurred_at DESC)` |
| 19 | `ml_outlier_reports` | Unsupervised fleet peer-group & behavioral outlier scores + SHAP/feature explanations | `INDEX(organization_id, server_id, generated_at DESC)` |
| 20 | `remediation_plans` | Prioritized hardening plans & exported Remediation-as-Code artifacts (Ansible/CLI/Redfish diff + rollback) | `INDEX(organization_id, server_id, status)` |
| 21 | `audit_logs` | Append-only hash-chained platform audit trail (`prev_hash`, `event_hash`) | `INDEX(organization_id, created_at DESC)` |

*(Note: `role_permissions` is the 21st physical table joining `roles` and `permissions`.)*

---

## 4. Retention & Scaling Notes

- **`posture_snapshots` & `auth_telemetry_events`:** Designed for PostgreSQL monthly declarative partitioning on `collected_at` / `occurred_at` in large fleets (1,000+ BMCs) to allow zero-lock retention drops.
- **`findings` Deduplication:** Active findings are keyed logically by `(server_id, rule_id, cve_id)` so repeated scans update `last_seen_at` rather than flooding the table with duplicates, while preserving full historical state transitions (`open` → `resolved` / `accepted_risk`).
- **Migrations:** Managed via Alembic starting in Phase 3 against PostgreSQL; all foreign keys, unique constraints, and indexes use explicit SQLAlchemy naming conventions (`pk_`, `fk_`, `uq_`, `ix_`, `ck_`) defined in `packages/blackwarden_core/db/base.py` so Alembic autogeneration is deterministic.
