# Testing & Security Verification Guide

## Test Pyramid

| Suite | Scope | Location |
| :--- | :--- | :--- |
| **Phase 1 — Core Contracts & DB** | Canonical posture schema, `extra="forbid"`, secret redaction, HMAC bundle integrity, YAML registry honesty checks, PostgreSQL DDL & zero-BMC-credential ORM invariant | `tests/phase1/` |
| **Phase 2 — Edge Collector & Mock Lab** | SSRF/CIDR allowlist & metadata blocking, real RFC 5280 Custom CA & TOFU leaf pinning / MitM abort, concurrency=1 & circuit breaker, zero Redfish session leaks, live UDP RMCP+ IPMI Cipher 0 probe, 4-vendor E2E sweep & air-gap export | `tests/phase2/` |
| **Phase 3 — Control Plane & Security Regression** | 32-rule Policy Engine, exact weighted risk scoring, baseline & snapshot drift, offline CVE/KEV matching, password hashing, JWT tamper/expiry/revocation, RBAC denial, cross-tenant IDOR denial, bundle replay protection, audit hash-chain tamper detection, Mock Lab → Control Plane E2E | `tests/phase3/` |
| **Phase 4 — Explainable ML, Syslog & Hardening** | Peer-group IsolationForest+LOF outlier detection & feature attributions, strictly leakage-free holdout evaluation (`roc_auc >= 0.90`), anonymized feature export, RFC 5424 syslog parsing & behavioral burst detection, NIST/CIS/STIG compliance coverage, Ansible/CLI/Redfish Remediation-as-Code generation | `tests/phase4/` |
| **Phase 5 — Frontend Unit Tests** | `BlackwardenApiClient` demo mode, OWASP CSV formula-injection escaping, SARIF 2.1.0 output validation, synthetic demo honesty invariants | `web/src/__tests__/` |
| **Phase 6 — Repository Security Hygiene** | Zero committed private keys or `.env` secrets, non-root Dockerfiles, `cap_drop: ALL` in Compose, YAML syntax validation across registry & CI workflows | `tests/phase6/` |

## Running All Tests

```bash
# Backend + Security Hygiene (via uv)
uv run pytest -v

# Frontend (Vitest + TypeScript + Next.js build)
cd web
npm run typecheck
npm test
npm run build
```

## Honest Verification Boundaries

- **Mock vs. Physical Hardware:** All Phase 2 vendor tests run against synthetic HTTPS Redfish + UDP IPMI servers in `blackwarden_collector.mock_lab`. Physical hardware testing across HPE iLO, Dell iDRAC, Supermicro, and OpenBMC generations is tracked explicitly via `verification_status` in `registry/vendors/*.yaml`.
- **PostgreSQL / ASGI Integration:** `test_db_models.py` validates SQLAlchemy PostgreSQL DDL compilation and SQLite FK/CHECK round-trips; full live PostgreSQL + Alembic + FastAPI ASGI tests run in CI (`.github/workflows/ci.yml`) when `sqlalchemy`, `fastapi`, `alembic`, and `asyncpg` are installed.
