# AGENTS.md — Coding Agent Rules & Project Guardrails

Instructions for AI coding agents working in this repository.

---

## 1. Privacy, OPSEC & Public-Repo Hygiene (Mandatory)

This repository may be published publicly on GitHub. **NEVER** leave or commit any information that could reveal the maintainer's private work or home infrastructure without explicit user consent.

### Never Commit or Write into Tracked Files:
- **Secrets & credentials:** Passwords, SSH keys, API keys/secrets, SNMP community strings, bearer tokens, `.env` values.
- **Network identifiers:** Real internal or public IP addresses, CIDR subnets, MAC addresses, VLAN IDs/names tied to a real site, serial numbers, hostnames, FQDNs, or domain names. (Use only RFC 5737 documentation IPs like `198.51.100.x`, generic RFC 1918 examples like `10.0.10.x` / `192.168.1.x`, and RFC 7042 documentation MACs `00:00:5e:00:53:xx` in examples, tests, and code comments.)
- **Environment fingerprinting:** Do not tie specific hardware models, firmware versions, reverse-proxy/port layouts, virtualization hosts, or vendor stacks to the maintainer's personal "work" or "home" environments in tracked docs, commit messages, or comments.
- **Private local files:** `.env`, `sites/*.yaml` (except `sites/demo.yaml` and `sites/*.example.yaml`), `data/`, and `HANDOFF.md` must remain gitignored and untracked.
- **Work email addresses:** Keep repo-local `git config user.email` set to the maintainer's personal GitHub email (never a work domain email).

### Required Pre-Commit Privacy Audit
Before **every** `git commit`, always run a verification pass over `git diff --cached` and `git status`:
1. Confirm no gitignored/private files (`.env`, `sites/*.yaml` other than `demo.yaml`/`*.example.yaml`, `HANDOFF.md`, `data/`) are staged.
2. Scan staged diffs for accidental IPs, MACs, domains, email addresses, hostnames, passwords/tokens, or personal site references.
3. Verify the commit author (`git config user.name` / `git config user.email`) matches the intended GitHub identity.
4. Keep commit messages generic and free of private environment details.

---

## 2. Strict Read-Only Device Safety Invariant

- `NG_READ_ONLY=true` is the default globally and per site.
- **NEVER** execute configuration, write, reboot, or state-modifying commands on any network device unless a Phase 3 guarded write workflow is explicitly designed, enabled, dry-run previewed, and confirmed by the user.
- All discovery drivers must strictly use read-only primitives (`show ...`, HTTP `GET`, SNMP `GET`/`WALK`).

---

## 3. Key Technical Invariants

- **Paramiko pin (`pyproject.toml`):** Keep `paramiko>=3.5.0,<4.0.0`. Paramiko 4+/5+ removed legacy KEX/host-key algorithms (`diffie-hellman-group14-sha1`, `ssh-rsa`) needed by older managed switches (e.g., Ruckus ICX IronWare 08.0.x).
- **Driver timeouts:** Always read `settings.device_timeout_seconds` from `networkgrapher.config.settings`.
- **Per-site isolation:** Inventories, snapshots, saved canvas positions, and hidden-node lists must remain strictly scoped by `site_id`.
- **Frontend stack (`frontend/`):** Vue 3 (`<script setup>`), TypeScript, Pinia, `@vue-flow/core`, `elkjs`.
  - Always use `shallowRef` (not `ref`) for Vue Flow `nodes` and `edges` to avoid TypeScript `TS2589` recursive type instantiation errors.
  - Keep `import.meta.hot.invalidate()` (not `acceptHMRUpdate`) in the Pinia setup store (`stores/topology.ts`) so newly added store refs/actions never leave stale proxies during `npm run dev`.
  - In `DeviceNode.vue`, keep `.is-dimmed` rules *after* `.is-stopped` so stopped VMs/LXCs dim properly during hover-to-focus and VLAN tracing.
  - Verify frontend changes with `npm run build` (`vue-tsc -b && vite build`).
- **Backend testing:** Verify backend changes with `.venv/bin/pytest` (all tests must remain offline and use only sanitized RFC 5737 / RFC 1918 / RFC 7042 fixtures).
- **Config backup determinism:** Strip volatile wall-clock lines (`clock set ...`, `! Time:`) and runtime telemetry (`statistics`, packet/byte counters) before hashing/saving configs, and anchor TP-Link JetStream config reads on `^end\n<prompt>#` with a truncation guard before flagging unsaved changes.
- **No secret logging:** Never print `.env` contents, credentials, or tokens in terminal output, logs, or responses.
