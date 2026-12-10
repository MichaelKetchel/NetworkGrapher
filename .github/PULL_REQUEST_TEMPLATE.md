## Summary

<!-- Describe what this pull request changes and why. -->

## Verification

- [ ] Backend unit tests pass (`.venv/bin/pytest`)
- [ ] Frontend build succeeds (`cd frontend && npm run build`) *(if frontend files changed)*
- [ ] All driver changes are strictly read-only (`show ...`, HTTP `GET`, SNMP `GET`/`WALK`) *(if applicable)*
- [ ] No real IPs, MACs, hostnames, credentials, or private site inventories are included (sanitized RFC 5737 / RFC 1918 / RFC 7042 fixtures only)

## Contributor License Agreement

- [ ] I have read and agree to the [Contributor License Agreement](CLA.md).
