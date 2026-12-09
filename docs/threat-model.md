# Blackwarden — STRIDE Threat Model

## 1. Scope & High-Value Assets

Because Blackwarden inspects **Tier-0 out-of-band (OOB) management infrastructure**, the platform itself is a high-value target. Compromising the platform could expose topology, vulnerabilities, or credentials to bare-metal servers.

| Asset ID | Asset | Classification | Impact if Compromised |
| :--- | :--- | :--- | :--- |
| **A1** | Target BMC Credentials (read-only service accounts / mTLS keys) | **Tier-0 Critical** | Unauthorized OOB access, hardware recon, or (if misconfigured with admin perms) total bare-metal takeover. |
| **A2** | OOB Network Boundary (Management VLAN isolation) | **Tier-0 Critical** | Pivot path from corporate/internet network into bare-metal management plane. |
| **A3** | Posture Snapshots & Vulnerability Findings | **Confidential** | Complete attacker blueprint of unpatched CVEs, weak ciphers, and open IPMI/KVM surfaces. |
| **A4** | Collector Signing Keys & API Auth Tokens | **High** | Forged telemetry injection (hiding real misconfigurations) or unauthorized data exfiltration. |
| **A5** | Control Plane RBAC / Admin Accounts | **High** | Unauthorized allowlist modification (SSRF), policy tampering, or audit log suppression. |
| **A6** | Target BMC Availability (Embedded ARM SoC & Session Table) | **High** | Locking administrators out of OOB console/power controls during hardware incidents. |

---

## 2. Trust Boundaries

```mermaid
flowchart TB
    U["Human Operator / SOC Analyst\n(Browser / API Client)"]
    TB1{{"TB1: AuthN / RBAC / CSRF / TLS"}}
    CP["Control Plane API + DB"]
    TB2{{"TB2: Collector mTLS / Signed Snapshot / No Inbound OOB"}}
    COLL["Edge Collector (OOB Enclave)"]
    TB3{{"TB3: CIDR Allowlist / Custom CA & TOFU / Read-Only BMC Account"}}
    BMC["Target BMC (HPE iLO / Dell iDRAC / Supermicro / OpenBMC)"]
    TB4{{"TB4: External Feed Integrity (NVD / KEV / CSAF)"}}
    EXT["External Advisory Feeds (Optional / Air-Gap Import)"]

    U --- TB1 --- CP
    CP --- TB2 --- COLL
    COLL --- TB3 --- BMC
    CP --- TB4 --- EXT
```

---

## 3. STRIDE Threat Analysis & Controls

### S — Spoofing Identity

| ID | Threat | Attack Vector | Architectural Mitigation | Verification |
| :--- | :--- | :--- | :--- | :--- |
| **T-S1** | **Rogue Edge Collector submits forged "clean" posture snapshots** | Attacker compromises a host and posts fake JSON snapshots to mask backdoored BMCs. | Collectors authenticate via unique revocable API tokens or mTLS client certs; every `SignedSnapshotBundle` carries a cryptographic HMAC/Ed25519 signature bound to `collector_id`, `organization_id`, and `nonce`/`timestamp` (replay window). | Integration test rejecting unsigned, expired, or mismatched-org bundles. |
| **T-S2** | **MitM / Rogue BMC impersonation on OOB VLAN** | ARP spoofing or rogue device intercepts collector traffic to steal BMC credentials. | Strict TLS verification by default using Organization Custom CA Trust Store or **TOFU SHA-256 Leaf Certificate Pinning**; unexpected leaf fingerprint rotation aborts auth and raises a `Critical` finding. | Unit test verifying collector aborts on leaf pin mismatch. |
| **T-S3** | **Session hijacking on Control Plane UI/API** | Stolen session cookie or forged JWT. | Short-lived access tokens + HttpOnly/Secure/SameSite=Strict refresh cookies, Argon2id password hashing, CSRF protection on state-changing routes, optional OIDC/SSO. | Auth regression test suite (Phase 3). |

### T — Tampering with Data

| ID | Threat | Attack Vector | Architectural Mitigation | Verification |
| :--- | :--- | :--- | :--- | :--- |
| **T-T1** | **Audit log tampering to conceal unauthorized allowlist or baseline changes** | Compromised admin or insider alters audit records. | `audit_logs` table is append-only at the application layer with cryptographic hash chaining (`prev_hash` + `event_hash`), plus optional external SIEM syslog forwarding. | Unit test validating hash-chain integrity detection. |
| **T-T2** | **Poisoned air-gapped snapshot or advisory bundle** | Attacker modifies offline JSON bundle in transit between OOB enclave and Control Plane. | Strict Pydantic v2 validation (`extra="forbid"` on core envelopes), SHA-256 payload digest verification, and cryptographic signature check prior to ingestion. | Schema & signature verification tests. |
| **T-T3** | **Accidental or malicious BMC configuration mutation** | Bug or compromised Control Plane sends write requests to BMCs. | Collectors run strictly read-only HTTP verbs (`GET`/`HEAD` plus session `POST`/`DELETE` on `/SessionService/Sessions` only) and enforce read-only BMC service accounts. Hardening outputs **Remediation-as-Code** artifacts only. | Mock-BMC test asserting zero write calls to configuration URIs. |

### R — Repudiation

| ID | Threat | Attack Vector | Architectural Mitigation | Verification |
| :--- | :--- | :--- | :--- | :--- |
| **T-R1** | **Operator denies adding an unauthorized target CIDR or exporting remediation scripts** | No attribution for sensitive security operations. | Every target allowlist change, CA upload, collector registration, scan trigger, baseline approval, and report/script export records an immutable `audit_logs` entry with `actor_id`, `org_id`, `ip_address`, `action`, `resource_id`, and `diff_summary`. | API integration test asserting audit log creation on privileged routes. |

### I — Information Disclosure

| ID | Threat | Attack Vector | Architectural Mitigation | Verification |
| :--- | :--- | :--- | :--- | :--- |
| **T-I1** | **Tier-0 BMC credential leakage from Control Plane database** | SQL injection, backup exposure, or DB compromise reveals BMC passwords. | Control Plane database schema **intentionally contains zero BMC password/secret columns**. Credentials stay inside the OOB enclave via Vault/KMS/collector-local env/mTLS. | DB schema review & automated check ensuring no secret columns exist on `servers`. |
| **T-I2** | **Secret leakage in application logs, exception traces, or finding evidence** | Redfish `X-Auth-Token`, `Authorization` headers, SNMP strings, or private keys logged during errors. | Centralized `blackwarden_core.redaction` scrubber strips sensitive keys, bearer/basic/Redfish tokens, PEM blocks, and secret query params from all logs and `evidence` payloads before persistence. | Unit tests (`test_posture_schema.py`) feeding synthetic secrets through redactor. |
| **T-I3** | **Cross-tenant data leakage (IDOR / BOLA)** | User in Org A fetches server or finding UUID belonging to Org B. | Mandatory `organization_id` foreign key on all tenant-scoped tables and server-side RBAC + tenant-scoped repository queries on every endpoint. | Authorization regression tests across two tenants (Phase 3). |
| **T-I4** | **SSRF / Internal port scanning via target registration** | Attacker registers `http://169.254.169.254` or internal non-BMC hosts as a "server". | Collector enforces explicit `target_allowlists` (CIDR ranges), resolves DNS before connection, blocks cloud metadata (`169.254.169.254`, `fd00:ec2::254`), loopback, and non-allowlisted IPs, and disables arbitrary HTTP redirects across hosts. | SSRF regression test suite (Phase 2 & 3). |

### D — Denial of Service

| ID | Threat | Attack Vector | Architectural Mitigation | Verification |
| :--- | :--- | :--- | :--- | :--- |
| **T-D1** | **Self-inflicted BMC DoS / Session Table Exhaustion** | Concurrent scans flood embedded ARM BMC or leak Redfish sessions until max sessions (4–16) are exhausted, locking out sysadmins. | Durable scan queue enforces **per-target concurrency = 1**, minimum inter-request delay, strict connect/read timeouts, circuit breaker after repeated failures, and guaranteed `try/finally` Redfish session `DELETE`. | Mock-BMC concurrency & session-leak integration test (Phase 2). |
| **T-D2** | **Control Plane API / Ingestion flood** | Malicious client or misbehaving collector overwhelms FastAPI or PostgreSQL. | Per-IP and per-collector rate limiting, max request body size caps, pagination enforcement, and bounded query limits. | API rate-limit & payload-size tests (Phase 3). |

### E — Elevation of Privilege

| ID | Threat | Attack Vector | Architectural Mitigation | Verification |
| :--- | :--- | :--- | :--- | :--- |
| **T-E1** | **Viewer escalates to Admin or triggers unauthorized scans** | Missing role check on mutating endpoint or client-supplied role claim. | Explicit server-side permission dependencies (`require_permission("allowlist:write")`) mapped via `roles`/`permissions` tables; default-deny on all endpoints. | RBAC permission matrix tests (Phase 3). |
| **T-E2** | **Container / Collector host escape** | RCE via malformed vendor XML/JSON response (e.g., XXE in legacy RIBCL/WSMAN). | Use `defusedxml` exclusively for any legacy XML parsing (RIBCL/WSMAN), strict Pydantic validation, non-root minimal container images with read-only root filesystem and dropped Linux capabilities (`CAP_DROP: ALL`). | XXE unit test + Trivy/Bandit CI gates. |

---

## 4. Residual Risks & Explicit Non-Goals

- **Compromised Read-Only BMC Account Scope:** If an operator violates documentation and supplies an *Administrator* BMC account to the Edge Collector instead of a *ReadOnly* account, collector compromise carries higher blast radius. **Mitigation:** The assessment engine actively checks the privileges of its own scanning account (where exposed by Redfish `AccountService`) and raises a `High` self-hygiene warning if the collector is running with administrative privileges.
- **Zero-Day Undisclosed Firmware Flaws:** Automated CVE matching can only flag disclosed vulnerabilities; hardware/firmware integrity checks (Silicon RoT, Lockdown Mode, EOL status) provide defense-in-depth coverage.
- **No Active Exploitation:** Blackwarden will never verify CVEs via active exploit payloads or credential brute-forcing; findings report confidence levels honestly (`deterministic_rule`, `cve_match`, `passive_probe`).
