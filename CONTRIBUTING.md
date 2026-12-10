# Contributing to NetworkGrapher

Contributions are welcome! Before opening a pull request, please review the guidelines below.

## Contributor License Agreement (CLA)

NetworkGrapher is dual-licensed under **AGPL-3.0-only** and commercial license agreements. To allow the project to remain both copyleft open source and available for commercial licensing, all contributors must agree to the [Contributor License Agreement](CLA.md).

- You retain copyright ownership of your contributions.
- By submitting a pull request and checking the CLA acknowledgment box in the PR template (or confirming agreement in a PR comment), you grant the project maintainer the copyright and patent licenses described in [CLA.md](CLA.md).

## Core Project Rules

1. **Strict Read-Only Device Safety (`NG_READ_ONLY=true`):**
   - All discovery, backup, and audit drivers must strictly use read-only primitives (`show ...`, HTTP `GET`, SNMP `GET`/`WALK`).
   - Never add configuration-writing, state-modifying, or reboot commands to discovery drivers.
2. **Privacy & Sanitized Fixtures:**
   - Never commit real IP addresses, subnets, MAC addresses, hostnames, FQDNs, serial numbers, credentials, `.env` files, or private `sites/*.yaml` inventories.
   - Use only RFC 5737 documentation IPs (`198.51.100.x`, `203.0.113.x`), generic RFC 1918 examples (`10.0.10.x`, `192.168.1.x`), and RFC 7042 documentation MACs (`00:00:5e:00:53:xx`) in tests, docs, and examples.

## Development & Verification

Before submitting a pull request, verify both backend tests and the frontend build:

```bash
# Backend offline unit tests
.venv/bin/pytest

# Frontend type-check & production build
cd frontend && npm run build
```

For architecture details, driver conventions, and Vue 3 / Vue Flow invariants, see [ARCHITECTURE.md](ARCHITECTURE.md) and [AGENTS.md](AGENTS.md).
