<p align="center">
  <img src="docs/assets/logo.png" alt="Blackwarden Logo" width="220" />
</p>

<h1 align="center">Blackwarden</h1>

<p align="center">
  <strong>Unified Out-of-Band Physical Infrastructure Security, Posture Intelligence &amp; Hardening Platform (20 Enterprise Hardware Vendors)</strong>
</p>

<p align="center">
  <a href="https://github.com/rezool/blackwarden/actions/workflows/ci.yml"><img src="https://github.com/rezool/blackwarden/actions/workflows/ci.yml/badge.svg" alt="CI" /></a>
  <a href="https://github.com/rezool/blackwarden/actions/workflows/security.yml"><img src="https://github.com/rezool/blackwarden/actions/workflows/security.yml/badge.svg" alt="DevSecOps Security" /></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/License-Apache--2.0-blue.svg" alt="License: Apache-2.0" /></a>
  <a href="pyproject.toml"><img src="https://img.shields.io/badge/Python-3.12%2B-3776AB.svg" alt="Python 3.12+" /></a>
  <a href="web/package.json"><img src="https://img.shields.io/badge/Next.js-15-000000.svg" alt="Next.js 15" /></a>
</p>

> **Your cloud and OS are locked down—your physical hardware management planes aren't.**
>
> **Blackwarden** assesses, monitors, and hardens physical enterprise infrastructure across **20 major hardware vendors** (+ OpenBMC) and **4 infrastructure domains**—**Compute & Ring -3 BMCs**, **Enterprise Storage & SAN Fabrics**, **Core Network Switching & Routing**, and **Security Appliances & Hardware ADCs**—without bridging isolated OOB VLANs to the internet, without storing hardware credentials in the web tier, and without ever mutating production hardware automatically.

![Blackwarden — Executive Security Overview](docs/assets/dashboard-preview.png)

---

## Why Blackwarden?

Out-of-band management controllers sit in **Ring -3** beneath the hypervisor and OS with full control over power, KVM console, virtual media, and firmware flashing—yet traditional CSPM and OS vulnerability scanners ignore them completely.

Blackwarden is architected specifically for real bare-metal data centers:

- **OOB-Safe Two-Tier Topology ([docs/architecture.md](docs/architecture.md)):** Stateless **Edge Collectors** (`blackwarden_collector`) run inside isolated OOB management VLANs with **zero inbound ports**, shipping HMAC-SHA256 signed snapshots via outbound-only HTTPS/mTLS or **air-gapped JSON bundles** to a self-hosted PostgreSQL Control Plane (Neon PostgreSQL supported).
- **Zero Tier-0 Credentials in the Control Plane ([docs/threat-model.md](docs/threat-model.md)):** The Control Plane database intentionally has **zero hardware password or private-key columns**. Collectors use least-privilege `ReadOnly` Redfish / `USER` IPMI / read-only REST accounts resolved locally via environment secrets, Vault/KMS, or mTLS.
- **Session-Safe & Enterprise-TLS Native:** Enforces strict SSRF/CIDR allowlists (blocking cloud metadata & link-local ranges), **Custom Corporate PKI CA Trust Stores**, and auditable **TOFU SHA-256 leaf pinning** for factory self-signed devices. Protects embedded ARM BMCs with **per-target concurrency = 1**, circuit breakers, and guaranteed Redfish session teardown.
- **47-Rule Multi-Domain Policy-as-Code Engine:** Normalizes all 4 physical infrastructure domains into `CanonicalHardwarePosture` v2 and audits **Ring -3 BMC/DPU pivots** (IPMI Cipher Suite 0, KCS/USB-NIC, BlueField Zero-Trust Restricted Mode, Silicon RoT), **Storage anti-ransomware resilience** (Pure SafeMode, NetApp SnapLock/MAV, KMIP, FC SAN Zoning/DH-CHAP), **Core Network control planes** (CoPP/CPM/lo0 filters, Mgmt VRF, BGP/OSPF auth, gNMI mTLS), and **Firewall/ADC isolation** (F5 Self-IP Port Lockdown & Secure LCD, FortiOS WAN `allowaccess`, PAN-OS Permitted IPs, HA link encryption).
- **Remediation-as-Code First:** Generates parameterized, dry-run-ready **Ansible playbooks**, Redfish `PATCH` diffs, and native vendor CLI scripts (`ilorest`, `racadm`, `OneCli`, `sum`, `chhmc`, ONTAP/Pure/Brocade FOS CLI, Cisco/Arista/Junos/Nokia MD-CLI/Extreme/NVUE CLI, FortiOS/PAN-OS/`clish`/`tmsh`) with pre-change backup and rollback guidance.
- **Modern Enterprise Security Console (`web/`):** Built with Next.js 15, TypeScript, Tailwind CSS, Recharts, and TanStack Query with Dark & Light themes, **Argon2id + HS256 JWT login & first-run bootstrap (`/login`)**, **RBAC Team management (`/users`)**, **20-Vendor Hardware Matrix (`/matrix`)**, deterministic **Findings & Evidence Inspector (`/findings`)**, explainable peer-group **Drift & Anomalies (`/anomalies`)**, SHA-256 hash-chained **Audit & Reports (`/reports`)**, and SARIF 2.1.0 / OWASP-safe CSV / JSON exports.

---

## Console Gallery

| 20-Vendor Hardware Hardening Matrix (`/matrix`) | Deterministic Findings & Evidence Inspector (`/findings`) |
| :---: | :---: |
| ![Blackwarden Hardware Matrix](docs/assets/hardware-matrix.png) | ![Blackwarden Findings Inspector](docs/assets/findings-inspector.png) |

---

## 20-Vendor / 4-Domain Hardware Coverage Matrix

Profiles are Git-versioned in `registry/vendors/*.yaml` (46 hardware profiles across 20 commercial enterprise vendors + OpenBMC) and decoupled from dynamic NVD/CISA KEV/CSAF advisory feeds. Blackwarden never claims `fully_tested` or `hardware_verified` until validated against physical hardware.

| Domain | Supported Vendors & Platforms | Read-Only Transports | Key Hardening Controls Audited |
| :--- | :--- | :--- | :--- |
| **Compute & Ring -3 BMCs** | **Dell** iDRAC 7/8/9, **HPE** iLO 4/5/6, **Lenovo** XCC/XCC2, **Supermicro** X10–X13, **Cisco** UCS CIMC, **NVIDIA** DGX BMC & BlueField-2/3 DPU, **Huawei** iBMC, **IBM** Power eBMC & HMC, **OpenBMC** | Redfish HTTPS, IPMI RMCP+, Passive TLS/SSH | IPMI Cipher Suite 0, KCS/Host-BMC pivot, Silicon RoT, System Lockdown, BlueField Zero-Trust mode, LDAPS, MFA, Virtual Media |
| **Storage & SAN Fabrics** | **NetApp** ONTAP, **Pure Storage** FlashArray Purity, **Broadcom** Brocade FOS, **Seagate** Exos CORVAULT, **IBM** FlashSystem, **Dell** PowerStore, **HPE** Alletra, **Huawei** OceanStor | Vendor REST API, Redfish/Swordfish, Passive TLS/SSH | Pure SafeMode, NetApp SnapLock & Multi-Admin Verification (MAV), KMIP external KMS, FC SAN Strict Zoning & DH-CHAP |
| **Core Network Fabric** | **Cisco** IOS-XE/NX-OS, **Arista** EOS, **Juniper** Junos, **Nokia** SR OS / SR Linux, **Extreme** EXOS/VOSS, **Huawei** CloudEngine VRP, **Dell** OS10, **HPE** Aruba AOS-CX, **NVIDIA** Cumulus NVUE | Vendor REST/eAPI, gNMI, NETCONF/YANG, Passive TLS/SSH | Control Plane Policing (CoPP/CPM/`lo0`), Dedicated Mgmt VRF, BGP/OSPF auth, SNMPv3 AuthPriv, gNMI mTLS, MACsec |
| **Firewalls & Hardware ADCs** | **Fortinet** FortiGate FortiOS, **Palo Alto** PAN-OS, **Check Point** Quantum Gaia, **F5** BIG-IP TMOS/F5OS, **Cisco** Secure Firewall FTD, **Juniper** SRX | Vendor REST/XML API, Passive TLS/SSH | Mgmt interface WAN isolation, Permitted IP / Trusted Host allowlists, F5 Self-IP Port Lockdown & Secure LCD, HA link encryption |

*(Verification status across all profiles is honestly tracked as `documented_unverified` with Mock Hardware Lab CI verification until physical lab sign-off.)*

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
2. Provision additional operators with least-privilege roles (`admin`, `security_engineer`, `auditor`, `viewer`) in **Team (`/users`)**.
3. Register an OOB Edge Collector in **Assets (`/inventory`)** to obtain its one-time HMAC-SHA256 signing key, or import a signed air-gapped `.json` snapshot bundle.

### Local Development Setup

```bash
# Backend Control Plane API (port 8000)
uv sync --dev
uv run uvicorn blackwarden_control.api.app:create_app --factory --host 127.0.0.1 --port 8000

# Frontend Console (port 3000)
cd web && npm ci && npm run dev
```

### Local Mock Hardware Lab (Offline Collector Validation)

Validate the Edge Collector locally against ephemeral simulated Redfish, Vendor REST, and UDP IPMI devices without physical lab hardware:

```bash
uv run python -m blackwarden_collector.cli --demo-mock-lab --out /tmp/mock-oob-bundle.json
```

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
