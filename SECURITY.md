# Security Policy — Blackwarden

## Authorized Use Policy

Blackwarden is a defensive security engineering platform intended **exclusively** for authorized assessment and hardening of infrastructure you own or have explicit written permission to assess.

- **Read-Only Default:** Assessment workflows strictly avoid destructive actions, credential brute-forcing, firmware flashing, or automatic server reboots.
- **Target Allowlisting:** Scanning outside explicitly allowlisted OOB CIDRs/hosts is prohibited by design.
- **Zero Production Secrets in Git:** Never commit credentials, private keys, certificates, internal OOB IP inventories, or production BMC snapshots to this repository.

## Responsible Vulnerability Disclosure

If you discover a security vulnerability in Blackwarden (e.g., SSRF bypass, RBAC escalation, secret redaction bypass, XXE/deserialization issue, or signature verification flaw):

1. **Do not** open a public GitHub issue with exploit details.
2. Report privately via [GitHub Security Advisories](https://github.com/rezool/blackwarden/security/advisories/new) or contact the maintainer directly:
   - **LinkedIn:** [linkedin.com/in/rezaxzarei](https://www.linkedin.com/in/rezaxzarei)
   - **Telegram:** [@rezaxzarei](https://t.me/rezaxzarei)
3. Include reproduction steps, affected component/version, and impact assessment.

We aim to acknowledge reports within 48 hours and provide a remediation timeline within 7 days.
