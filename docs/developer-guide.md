# Developer Guide

## Monorepo Architecture

- `packages/blackwarden_core/` — Shared Pydantic v2 canonical schemas (`CanonicalBmcPosture`, `SecurityFindingContract`, `SignedSnapshotBundle`), recursive secret redaction (`redaction.py`), Git-managed Compatibility Registry loader (`registry.py`), and 21-table SQLAlchemy 2.0 ORM (`db/models.py`).
- `services/collector/blackwarden_collector/` — Stateless OOB Edge Collector: SSRF CIDR guard, Custom CA & TOFU leaf-pinning TLS manager, concurrency=1 scheduler, read-only Redfish/IPMI/HTTP/SSH transports, HPE/Dell/Supermicro/OpenBMC OEM profiles, and local Mock BMC Lab.
- `services/control_plane/blackwarden_control/` — Control Plane core: 32-rule Policy-as-Code engine, Deterministic Risk & Drift engines, Advisory Sync matcher, Explainable Peer-Group ML (`IsolationForest` + `LOF`), RFC 5424 Syslog Behavioral Analytics, Compliance Center, Remediation-as-Code generator, RBAC/JWT auth, hash-chained audit log, FastAPI v1 API, and Alembic migrations.
- `web/` — Next.js 15 + TypeScript + Tailwind CSS + Recharts + TanStack Query SOC Dashboard (8 unified views).

## Adding a New Security Assessment Rule

1. Add a pure evaluator function `(CanonicalBmcPosture, UUID) -> SecurityFindingContract | None` in `services/control_plane/blackwarden_control/engine/policy.py`.
2. Register the `PolicyRule` in `DEFAULT_POLICY_RULES` with a unique `BMC-<DOMAIN>-<NNN>` ID and NIST 800-53 / CIS v8 / DISA STIG mappings.
3. Map the rule ID in `hardening/compliance.py` and optionally add a dry-run Redfish `PATCH` entry in `hardening/remediation.py`.
4. Add unit tests in `tests/phase3/test_policy_risk_drift_advisories.py`.

## Adding a New Vendor OEM Profile

1. Add a YAML capability profile in `registry/vendors/<vendor>.yaml` honestly marked `documented_unverified` until verified against mock/physical hardware.
2. Subclass `BaseOemProfile` in `services/collector/blackwarden_collector/profiles/vendors.py` and override `detect_generation()` and `apply_oem_overrides()`.
3. Register vendor detection in `resolve_oem_profile()`.
4. Add a synthetic fixture in `services/collector/blackwarden_collector/mock_lab/fixtures.py` and end-to-end integration assertions in `tests/phase2/test_collector_end_to_end.py`.
