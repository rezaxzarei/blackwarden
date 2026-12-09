# Changelog

All notable changes to **Blackwarden** are documented in this file.

## [0.6.0] — 2026-12-09 (Phase 6 — Containerization, DevSecOps CI/CD & Public Release)
- Added hardened multi-stage non-root Dockerfiles for Control Plane, Stateless OOB Edge Collector, and Next.js Web Dashboard.
- Added full-stack `docker-compose.yml` with isolated `oob_isolated_net` (`internal: true`), `cap_drop: [ALL]`, and `no-new-privileges:true`.
- Added GitHub Actions CI (`ci.yml`) and DevSecOps security pipelines (`security.yml`: Gitleaks, Bandit, pip-audit, npm audit, Trivy).
- Added Apache-2.0 `LICENSE`, `CONTRIBUTING.md`, `CODE_OF_CONDUCT.md`, installation/API/developer/testing guides, anonymized synthetic sample dataset, and repository security hygiene tests.

## [0.5.0] — 2026-12-09 (Phase 5 — Enterprise Next.js SOC Dashboard)
- Built decoupled Next.js 15 + TypeScript + Tailwind CSS + Recharts + TanStack Query dashboard (`web/`) with all 8 unified SOC views.
- Added dark/light SOC themes, typed API client, OWASP-safe CSV & SARIF 2.1.0 report exporters, clearly badged Synthetic Demo Mode, and Vitest unit tests.

## [0.4.0] — 2026-12-09 (Phase 4 — Explainable ML, Behavioral Telemetry & Remediation-as-Code)
- Added Explainable Fleet Peer-Group Outlier Engine (`IsolationForest` + `LOF` + standardized median-L2) with leakage-free holdout evaluation and anonymized dataset export.
- Added RFC 5424 Syslog/SEL Auth Telemetry parser and Behavioral Auth Anomaly Engine.
- Added Compliance Center (NIST 800-53, CIS Controls v8, DISA STIG) and Remediation-as-Code Generator (Ansible, `ilorest`/`racadm`/`sum`, Redfish `PATCH` diff previews with rollback steps).

## [0.3.0] — 2026-12-08 (Phase 3 — Control Plane Core, Policy Engine & Advisory Sync)
- Implemented 32-rule Policy-as-Code Security Assessment Engine, Deterministic Weighted Risk Scoring Engine, Baseline & Snapshot Configuration Drift Engine, and Offline/Synced Advisory Matcher.
- Implemented Argon2id/scrypt + HS256 JWT authentication, default-deny RBAC, cross-tenant isolation, replay-protected signed bundle ingestion, hash-chained audit logs, FastAPI v1 API, and async Alembic PostgreSQL migrations.

## [0.2.0] — 2026-12-08 (Phase 2 — Edge Collector, Transports & Mock BMC Lab)
- Implemented SSRF/CIDR allowlist guard, Custom CA & TOFU leaf-pinning TLS manager, per-target concurrency=1 scheduler with circuit breaker, read-only Redfish/IPMI/HTTP/SSH transports, HPE/Dell/Supermicro/OpenBMC OEM profiles, air-gapped bundle export, and local Mock BMC Lab simulator.

## [0.1.0] — 2026-12-08 (Phase 1 — Architecture, Threat Model & Canonical Core)
- Authored system architecture, STRIDE threat model, and 21-table PostgreSQL schema design.
- Implemented `blackwarden_core` Pydantic v2 canonical posture contracts, secret redaction scrubber, Git-managed YAML Compatibility Registry, and SQLAlchemy 2.0 ORM models.
