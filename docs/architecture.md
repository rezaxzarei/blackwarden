# Blackwarden — System Architecture (v2)

## 1. Architectural Vision

**Blackwarden** is a defensive, read-only-first security assessment, posture intelligence, and Remediation-as-Code platform for out-of-band (OOB) enterprise server management controllers (HPE iLO, Dell iDRAC, Supermicro BMC, OpenBMC, generic Redfish, and legacy IPMI/RIBCL/WSMAN).

The architecture is built around five non-negotiable engineering principles:

1. **Preserve OOB Network Isolation:** Never bridge an air-gapped or isolated OOB management VLAN directly to the public internet or a cloud database.
2. **Zero Tier-0 Credentials in the Control Plane:** The Control Plane never stores reusable BMC administrative credentials. Edge Collectors authenticate with least-privilege, read-only BMC service accounts resolved locally (Vault/KMS/mTLS/ephemeral injection).
3. **BMC Stability First:** Embedded BMCs run on low-power ARM SoCs with small session tables (4–16 concurrent sessions). All target communication enforces per-target concurrency = 1, jittered backoff, strict timeouts, circuit breakers, and explicit Redfish session teardown.
4. **Canonical Normalization Over Vendor Duplication:** Transport drivers and Vendor OEM profiles normalize heterogeneous telemetry into a single **Canonical BMC Security Posture Schema**. Security rules, drift diffing, risk scoring, and peer-group outlier detection run once against the canonical model.
5. **Deterministic Accuracy Before ML:** Policy checks, configuration drift, and risk scoring are deterministic and fully auditable. Unsupervised ML is scoped specifically to fleet peer-group outlier detection and log-backed behavioral anomalies, always visually and structurally separated from deterministic findings.

---

## 2. High-Level Two-Tier Topology

```mermaid
flowchart LR
    subgraph OOB["Isolated OOB Management Enclave (No Internet Egress)"]
        direction TB
        BMCS["Target Fleet\nHPE iLO | Dell iDRAC | Supermicro | OpenBMC"]
        COLL["Stateless Edge Collector\n(Per-target concurrency=1, Session-safe)"]
        SECRETS["Local Secret Provider\n(HashiCorp Vault / KMS / mTLS / Env)"]
        SYSLOG["Optional Syslog / Redfish Event Receiver"]

        BMCS <-->|"Redfish / IPMI / TLS Probe\n(Read-Only Account)"| COLL
        SECRETS -.->|"JIT Read-Only Creds"| COLL
        BMCS -->|"SEL / Audit Syslog"| SYSLOG
    end

    subgraph CP["Blackwarden Control Plane (On-Prem Default / Optional Cloud)"]
        direction TB
        INGEST["Signed Telemetry Ingestion API\n(HTTPS/mTLS or Air-Gapped Bundle Upload)"]
        NORM["Canonical Posture Normalizer\n(OEM Profiles -> Canonical Schema)"]
        DB[("PostgreSQL 16+\n(Self-Hosted Default / Optional Neon)")]
        ADVISORY["Advisory Feed Sync\n(NVD / CISA KEV / Vendor CSAF)"]

        subgraph ENGINE["Assessment, Analytics & Remediation Core"]
            POLICY["Policy-as-Code Rule Engine\n(25+ Canonical Checks)"]
            RISK["Deterministic Risk & Baseline Drift Engine"]
            ML["Peer-Group Outlier & Log Behavior Engine\n(Explainable Unsupervised ML)"]
            REMED["Remediation-as-Code Generator\n(Ansible / CLI / Redfish PATCH Diff)"]
        end

        API["FastAPI Control Plane\n(RBAC, OIDC/JWT, Audit Trail)"]
        UI["Next.js Enterprise Dashboard\n(8 Unified SOC Views)"]
    end

    COLL -->|"Outbound-Only HTTPS/mTLS\nor Offline Signed Bundle"| INGEST
    SYSLOG -->|"Normalized Auth Events"| INGEST
    INGEST --> NORM
    NORM --> DB
    ADVISORY --> DB
    DB <--> ENGINE
    ENGINE --> API
    API <--> UI
```

---

## 3. Core Subsystem Responsibilities

### 3.1 Edge Collector (`services/collector` — Phase 2)
- Runs inside each isolated OOB enclave with **zero inbound ports** required.
- Enforces target CIDR allowlists and blocks link-local/cloud metadata endpoints to prevent SSRF.
- Manages TLS via per-organization **Custom Corporate CA Trust Stores** and auditable **TOFU / SHA-256 Leaf Certificate Pinning**—never disabling certificate verification globally.
- Collects telemetry via decoupled **Transport Drivers**:
  - `RedfishTransport` (primary for modern iLO 5/6, iDRAC 8/9, Supermicro X11–X14, OpenBMC).
  - `IPMITransport` (RMCP/RMCP+ read-only assessment, Cipher Suite 0 & RAKP probe).
  - `LegacyVendorTransport` (version-aware read-only RIBCL / WSMAN parsers).
  - `NetworkProbeTransport` (passive TLS handshake/cipher audit, SSH kex/cipher banner check, HTTP redirect check, exposed port/service discovery).
- Strips secrets/tokens via `blackwarden_core.redaction` before emitting a **Signed Snapshot Bundle** (HMAC-SHA256 / Ed25519 envelope) for either HTTPS push or air-gapped file transfer.

### 3.2 Canonical Core & Compatibility Registry (`packages/blackwarden_core` — Phase 1)
- **`posture.py`:** Strict Pydantic v2 `CanonicalBmcPosture` model unifying identity, hardware/firmware, authentication, directory binding, TLS/certificates, SSH, IPMI, network/discovery services, Ring -3 / host-to-BMC pivot controls, hardware Root of Trust, remote console/virtual media, audit/NTP logging, and structured vendor OEM extensions.
- **`findings.py`:** Canonical `SecurityFinding`, `DeterministicRiskBreakdown`, `ConfigurationDriftEvent`, and `SignedSnapshotBundle` contracts shared across collector, control plane, and frontend codegen.
- **`registry.py` & `registry/vendors/*.yaml`:** Git-versioned Hardware & Firmware Capability Registry documenting what protocols, security features, and checks apply to each vendor generation, with honest compatibility tiers (`fully_tested`, `partially_supported`, `experimental`, `unsupported`, `end_of_life`).

### 3.3 Control Plane & Assessment Core (`services/control_plane` — Phases 3–4)
- **Ingestion & Normalization:** Verifies collector signature/identity, validates canonical schema, persists immutable `posture_snapshots`, and updates `servers` inventory state.
- **Policy-as-Code Rule Engine:** Evaluates modular security rules once against `CanonicalBmcPosture`, mapping findings to CIS, NIST 800-53, and DISA STIG controls.
- **Advisory Sync:** Separates static capability profiles from dynamic CVE intelligence (NVD, CISA KEV, vendor CSAF/VEX) matched via normalized CPE and semantic firmware ranges.
- **Deterministic Drift & Risk Engine:** Computes canonical baseline diffs and transparent weighted risk scores (Firmware/KEV, Authentication, Cryptography, Ring -3 Pivot, Network Exposure).
- **Explainable Analytics & ML:**
  - Unsupervised **Fleet Peer-Group Outlier Detection** fitted on homogeneous server groups inside the organization's own fleet with per-feature contribution breakdowns.
  - **Behavioral Auth Analytics** backed exclusively by ingested Syslog / Redfish EventService / SEL authentication telemetry.
- **Remediation-as-Code Engine:** Produces reviewable Ansible playbooks, vendor CLI scripts (`ilorest`, `racadm`, `sum`, `redfishtool`), and dry-run Redfish `PATCH` diffs with rollback steps.

### 3.4 Enterprise SOC Dashboard (`web` — Phase 5)
- Built with Next.js, TypeScript, Tailwind CSS, shadcn/ui, Recharts, TanStack Query, and an auto-generated OpenAPI TypeScript client.
- Consolidated into **8 vendor-agnostic views** (Executive Overview, Fleet Inventory, Device Security Profile, Findings & Vulnerability Intelligence, Drift & Peer-Group Anomalies, Hardening & Compliance, Reports & Audit Trail, Administration & Security Settings).

---

## 4. Key Architectural Trade-Offs

| Decision | Trade-Off Considered | Rationale |
| :--- | :--- | :--- |
| **Control Plane + Edge Collector split** | Slightly higher initial deployment complexity vs. a single container | Mandatory for real enterprise OOB VLAN isolation and air-gapped data centers. Single-host lab mode runs both via `docker-compose`. |
| **Self-hosted PostgreSQL default (Neon optional)** | Neon is convenient for cloud demos, but unacceptable for air-gapped OOB networks | Standard SQLAlchemy 2.0 + asyncpg works seamlessly on both self-hosted Postgres and Neon via `DATABASE_URL`. |
| **Canonical Posture Model** | Upfront schema modeling effort vs. quick per-vendor scripts | Eliminates 4x rule duplication across HPE/Dell/Supermicro/OpenBMC and guarantees consistent drift diffing, risk scoring, and UI rendering. |
| **Custom CA + TOFU Pinning** | More complex TLS configuration than a boolean `verify=False` flag | Never disabling TLS globally while remaining usable on factory self-signed BMCs, and automatically detecting unauthorized cert swaps. |
| **Remediation-as-Code before Direct Apply** | Does not mutate BMCs automatically in v1 | Matches enterprise change-control reality (GitOps/ITSM approval) and prevents catastrophic automated OOB lockouts. |
| **Peer-Group ML vs. Synthetic-Trained Models** | Synthetic-trained classifiers are easy to demo but fail in production | Fitting outlier detection on actual homogeneous peer groups produces actionable, zero-hallucination explanations grounded in real fleet baselines. |
