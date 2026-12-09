# Installation & Deployment Guide

## 1. Deployment Modes

Blackwarden supports three deployment patterns depending on your OOB network security posture:

1. **Local Evaluation & Mock BMC Lab (No Physical Servers Required):** Run the self-contained 4-vendor Mock BMC Lab + Control Plane + Next.js SOC Dashboard locally.
2. **Enterprise On-Prem / Air-Gapped OOB Deployment (Recommended):** Deploy the Control Plane backed by self-hosted PostgreSQL 16+ on your management network, and deploy stateless **Edge Collectors** inside each isolated OOB VLAN. Transfer signed JSON snapshot bundles either over outbound-only HTTPS/mTLS or via offline air-gapped bundle export/import.
3. **Optional Cloud Control Plane (Neon PostgreSQL):** Point `DATABASE_URL` on the Control Plane to Neon PostgreSQL (`?ssl=require`). **Never** connect OOB Edge Collectors directly to Neon or expose OOB VLANs to the internet.

---

## 2. Quickstart via Docker Compose

```bash
cp .env.example .env
# Edit .env and replace all CHANGE_ME secrets before starting

# Start PostgreSQL, Control Plane API (:8000), and Next.js Dashboard (:3000)
docker compose up -d --build

# Run the isolated Mock BMC Lab collector sweep (zero internet egress)
docker compose --profile lab run --rm collector-mock-lab
```

---

## 3. Manual Local Development Setup

### Backend & Edge Collector (Python 3.12+)

```bash
uv sync --dev

# Run database migrations against PostgreSQL
export DATABASE_URL="postgresql+asyncpg://blackwarden:CHANGE_ME@localhost:5432/blackwarden"
cd services/control_plane && uv run alembic upgrade head

# Start Control Plane API
uv run uvicorn blackwarden_control.api.app:create_app --factory --host 127.0.0.1 --port 8000

# In another terminal, run the 4-vendor Mock BMC Lab collector sweep
uv run python -m blackwarden_collector.cli --demo-mock-lab --out /tmp/mock-oob-bundle.json
```

### Frontend Enterprise Dashboard (Node.js 22+)

```bash
cd web
npm ci
npm run dev
# Visit http://localhost:3000 (Synthetic Demo Mode enabled by default)
```

---

## 4. Production Hardening Checklist

- [ ] Set `BLACKWARDEN_ENV=production` and generate a 64-char random `BLACKWARDEN_JWT_SECRET`.
- [ ] Provision dedicated **ReadOnly** Redfish / **USER** IPMI service accounts for Edge Collectors—never supply BMC Administrator accounts for routine scanning.
- [ ] Configure `TargetAllowlist` CIDRs strictly to your OOB management subnets.
- [ ] Upload your corporate PKI Root/Intermediate CA to the Custom CA Trust Store or record verified SHA-256 leaf pins (`tofu_leaf_pinned`) for factory self-signed controllers.
- [ ] Terminate TLS in front of the Control Plane and Dashboard using a hardened reverse proxy (Nginx/Envoy/Caddy) with HSTS and mTLS for collector ingestion.
