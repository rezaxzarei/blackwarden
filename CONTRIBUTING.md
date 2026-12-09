# Contributing to Blackwarden

Thank you for contributing to **Blackwarden**! Because this platform assesses Tier-0 out-of-band server management controllers, we hold all contributions to strict defensive security and engineering honesty standards.

## Non-Negotiable Contribution Rules

1. **Defensive-Only Scope:** Never submit exploit payloads, credential brute-forcing, credential spraying, stealth persistence, or destructive BMC mutation logic.
2. **No Fabricated Compatibility or Advisories:**
   - Never mark a `registry/vendors/*.yaml` entry as `hardware_verified` or `fully_tested` unless you have genuinely validated it against physical hardware and documented sanitized evidence in the PR.
   - Never invent CVE IDs or security advisories; reference official NVD, CISA KEV, or vendor CSAF/security bulletin feeds.
3. **Zero Secrets or Real Infrastructure Data:** Never commit real BMC IPs, hostnames, serial numbers, certificates, private keys, SNMP communities, or `.env` files. All test fixtures must use RFC 5737 / private lab addresses (`10.200.x.x` / `127.0.0.1`) and ephemeral certs generated at runtime.
4. **Preserve OOB Isolation & Read-Only Safety:** Any change to `blackwarden_collector` must preserve SSRF CIDR allowlisting, per-target concurrency = 1, explicit Redfish session teardown, and zero global TLS verification disabling.

## Development Workflow

```bash
# 1. Backend setup & validation
uv sync --dev
uv run ruff check .
uv run mypy packages/blackwarden_core services/collector/blackwarden_collector services/control_plane/blackwarden_control
uv run pytest -v

# 2. Frontend setup & validation
cd web
npm ci
npm run typecheck
npm test
npm run build
```

## Pull Request Checklist

- [ ] Architecture and threat-model impact considered ([docs/threat-model.md](docs/threat-model.md)).
- [ ] New security rules include unit tests and compliance mappings (NIST 800-53 / CIS v8 / DISA STIG).
- [ ] All secret-bearing inputs pass through `blackwarden_core.redaction`.
- [ ] No new `ruff`, `mypy`, `tsc`, `pytest`, or `vitest` failures.
