# Blackwarden

**Out-of-Band Bare-Metal Security Posture, Intelligence & Hardening Platform**

[![CI](https://github.com/rezool/blackwarden/actions/workflows/ci.yml/badge.svg)](https://github.com/rezool/blackwarden/actions/workflows/ci.yml)
[![DevSecOps Security](https://github.com/rezool/blackwarden/actions/workflows/security.yml/badge.svg)](https://github.com/rezool/blackwarden/actions/workflows/security.yml)
[![License: Apache-2.0](https://img.shields.io/badge/License-Apache--2.0-blue.svg)](LICENSE)
[![Python 3.12+](https://img.shields.io/badge/Python-3.12%2B-3776AB.svg)](pyproject.toml)
[![Next.js 15](https://img.shields.io/badge/Next.js-15-000000.svg)](web/package.json)

> **Your cloud and OS are locked down—your Ring -3 BMCs aren't.**
>
> **Blackwarden** assesses, monitors, and hardens out-of-band (OOB) server management controllers (**HPE iLO**, **Dell iDRAC**, **Supermicro BMC**, **OpenBMC**, generic DMTF Redfish, and legacy IPMI) without bridging isolated OOB VLANs to the internet, without storing BMC credentials in the web tier, and without ever mutating production hardware automatically.

![Blackwarden — Ring -3 Out-of-Band Security Console](docs/assets/dashboard-preview.png)

---

## Why Blackwarden?

Out-of-band management controllers sit in **Ring -3** beneath the hypervisor and OS with full control over power, KVM console, virtual media, and firmware flashing—yet traditional CSPM and OS vulnerability scanners ignore them completely.

Blackwarden is architected specifically for real bare-metal data centers:

- **OOB-Safe Two-Tier Topology ([docs/architecture.md](docs/architecture.md)):** Stateless **Edge Collectors** (`blackwarden_collector`) run inside isolated OOB management VLANs with **zero inbound ports**, shipping signed snapshots via outbound-only HTTPS/mTLS or **air-gapped JSON bundles** to a self-hosted PostgreSQL Control Plane (optional Neon PostgreSQL supported).
- **Zero Tier-0 BMC Credentials in the Control Plane ([docs/threat-model.md](docs/threat-model.md)):** The Control Plane database intentionally has **zero BMC password or private-key columns**. Collectors use least-privilege `ReadOnly` Redfish / `USER` IPMI accounts resolved locally via env, Vault/KMS, or mTLS.
- **Session-Safe & Enterprise-TLS Native:** Enforces strict SSRF/CIDR allowlists (blocking cloud metadata & link-local ranges), **Custom Corporate PKI CA Trust Stores**, and auditable **TOFU SHA-256 leaf pinning** for factory self-signed BMCs. Protects fragile embedded ARM BMCs with **per-target concurrency = 1**, circuit breakers, and guaranteed Redfish session teardown.
- **32-Rule Policy-as-Code Engine (Vendor-Agnostic):** Normalizes HPE iLO, Dell iDRAC, Supermicro, and OpenBMC telemetry into one strict Pydantic v2 `CanonicalBmcPosture` schema and audits **IPMI Cipher Suite 0 (CVE-2013-4786)**, **Ring -3 Host-to-BMC pivots (KCS / OS-to-BMC USB NIC)**, **Silicon Root of Trust / Dell System Lockdown**, plaintext LDAP, expired/weak TLS, EOL firmware, and collector least-privilege self-hygiene.
- **Deterministic Core + Explainable Peer-Group Analytics:** Risk scoring, baseline/snapshot drift, and **NIST SP 800-53 / CIS v8 / DISA STIG** compliance are 100% deterministic. Unsupervised `IsolationForest` + `LOF` peer-group outlier detection and RFC 5424 syslog behavioral burst analytics are cleanly separated from deterministic findings and never mislabeled as confirmed compromises.
- **Remediation-as-Code First:** Generates parameterized, dry-run-ready **Ansible playbooks**, vendor CLI scripts (`ilorest`, `racadm`, `sum`, `redfishtool`), and Redfish `PATCH` diffs with pre-change backup and rollback guidance.
- **Enterprise SOC Console & RBAC (`web/`):** Next.js 15 + TypeScript + Tailwind CSS + Recharts + TanStack Query featuring **Argon2id + HS256 JWT login & first-run organization bootstrap (`/login`)**, **Admin User Management & RBAC provisioning (`/users`)**, interactive bare-metal Rack Elevation, dark/light themes, SHA-256 hash-chained audit logs, and SARIF 2.1.0 / OWASP-safe CSV / JSON exports.

---

## Quick Start (Production Stack via Docker Compose)

```bash
git clone https://github.com/rezool/blackwarden.git
cd blackwarden
cp .env.example .env
# Edit .env to set strong POSTGRES_PASSWORD and BLACKWARDEN_JWT_SECRET
docker compose up -d --build
```

1. Open **http://localhost:3000/login** and switch to **Initial Setup** to create your organization and primary Administrator account (`POST /api/v1/auth/bootstrap`).
2. Provision additional operators with least-privilege roles (`admin`, `security_engineer`, `auditor`, `viewer`) in **User Management (`/users`)**.
3. Register an OOB Edge Collector in **Fleet Inventory (`/inventory`)** to obtain its one-time HMAC-SHA256 signing key, or import a signed air-gapped `.json` snapshot bundle.

### Local Development Setup

```bash
# Backend Control Plane API (port 8000)
uv sync --dev
uv run uvicorn blackwarden_control.api.app:create_app --factory --host 127.0.0.1 --port 8000

# Frontend Console (port 3000)
cd web && npm ci && npm run dev
```

### Optional Local 4-Vendor Mock BMC Lab (Collector Testing)

Validate the Edge Collector locally against ephemeral simulated HPE iLO 6, Dell iDRAC 9, Supermicro X13 (Cipher Suite 0), and OpenBMC targets without physical servers:

```bash
uv run python -m blackwarden_collector.cli --demo-mock-lab --out /tmp/mock-oob-bundle.json
```

---

## Honest Compatibility Registry

Profiles are Git-versioned in `registry/vendors/*.yaml` and decoupled from dynamic NVD/CISA KEV/CSAF advisory sync:

| Vendor | Generations | Current Tier | Verification Status |
| :--- | :--- | :--- | :--- |
| **HPE iLO** | iLO 6, iLO 5 / iLO 4 | Partially Supported / End of Life | `documented_unverified` (Mock Lab tested) |
| **Dell iDRAC** | iDRAC 9 / iDRAC 8, iDRAC 7 | Partially Supported / Experimental & End of Life | `documented_unverified` (Mock Lab tested) |
| **Supermicro BMC** | X12/X13 / X10/X11 | Partially Supported / Experimental | `documented_unverified` (Mock Lab tested) |
| **OpenBMC** | bmcweb Redfish | Experimental | `documented_unverified` (Mock Lab tested) |

*(Blackwarden never claims `fully_tested` or `hardware_verified` until validated against physical hardware.)*

---

## Documentation

- [System Architecture](docs/architecture.md)
- [STRIDE Threat Model](docs/threat-model.md)
- [PostgreSQL Database Design](docs/database-design.md)
- [Installation & Deployment Guide](docs/installation.md)
- [Control Plane REST API Reference](docs/api-reference.md)
- [Developer Guide](docs/developer-guide.md)
- [Testing & Security Verification](docs/testing.md)
- [Security & Authorized-Use Policy](SECURITY.md)
- [Contributing Guidelines](CONTRIBUTING.md)
- [Changelog](CHANGELOG.md)

## Author & Maintainer

Created and maintained by **Reza Zarei**:

- **GitHub:** [github.com/rezool](https://github.com/rezool)
- **LinkedIn:** [linkedin.com/in/rezaxzarei](https://www.linkedin.com/in/rezaxzarei)
- **Telegram:** [@rezaxzarei](https://t.me/rezaxzarei)

## Authorized Defensive Use & License

Blackwarden is strictly a defensive platform for authorized infrastructure owners and administrators. It never implements exploitation, brute-forcing, automatic reboots, or automatic firmware flashing. See [SECURITY.md](SECURITY.md).

Licensed under the [Apache License 2.0](LICENSE).
