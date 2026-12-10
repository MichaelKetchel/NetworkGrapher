# NetworkGrapher — Project Plan & Roadmap

Vendor-agnostic network discovery, interactive multi-layer topology visualization (L1/L2, VLANs, LAGs, HA/MLAG, L3 subnets), and future configuration backup & guarded rollout tooling — with strict **per-site isolation** (`demo`, `site-a`, `site-b`, etc.) and **read-only safety by default**.

---

## Core Design Principles

1. **Read-Only by Default:** `NG_READ_ONLY=true` globally and per-site until Phase 3 write workflows are explicitly enabled and confirmed. Every Phase 1/2 driver uses strictly read-only commands (`show ...`, HTTP `GET`, SNMP `GET`/`WALK`).
2. **Per-Site Isolation:** Inventories (`sites/<site>.yaml`, gitignored for private sites), credentials (`.env`), SQLite topology snapshots, saved canvas layouts, and hidden-node filters are isolated per site.
3. **Vendor-Agnostic Canonical Schema:** Every driver normalizes raw device output into [`DeviceFactSheet`](src/networkgrapher/models/topology.py) so stitching, VLAN validation, HA grouping, and the Vue 3 UI work identically across Arista, SonicWall, OPNsense, Ruckus/Brocade ICX, TP-Link, TRENDnet, Proxmox, and OpenWrt.

---

## Phase 1 — Read-Only Discovery & Interactive Topology ✅

- [x] **Backend Core:** Python 3.14 + FastAPI + Pydantic v2 + NetworkX + SQLite (`data/networkgrapher.db`)
- [x] **Multi-Site Inventory:** Per-site YAML configs with `${ENV_VAR}` credential expansion and per-device credential support
- [x] **Drivers (Read-Only):**
  - [x] `arista_ssh` — Native EOS `show ... | json` over SSH (works on older EOS and unprivileged `>` prompts; interfaces, switchports, `trunk_allows_all`, Port-Channels, LLDP, ARP, MAC table, routes, `show mlag | json`)
  - [x] `napalm` — Strictly read-only NAPALM getters with automatic fallback to `arista_ssh` on older EOS
  - [x] `sonicwall` — SonicOS 7.x REST API (Bearer JWT auth, `/arp/entries`, subinterface VLAN rollup onto parent trunk port, SNMP fallback)
  - [x] `snmp` — Universal SNMP v2c baseline (`IF-MIB`, `IP-MIB`, `ARP`, `LLDP-MIB`, `Q-BRIDGE-MIB` VLAN names & PVIDs)
  - [x] `demo` — Built-in sample site for offline testing
- [x] **Topology Stitcher (`stitcher.py`):**
  - [x] Quote-normalized LLDP deduplication + uninventoried neighbor stubs
  - [x] Asymmetric & symmetric Port-Channel/LAG collapsing
  - [x] Cross-device ARP-assisted MAC-table link inference (nearest-port heuristic, transit/SVI safe)
  - [x] Smart directional VLAN mismatch detection (`source_only_vlans`, `target_only_vlans`) with `trunk allowed vlan ALL` pruning (`pruned_vlans`)
  - [x] Automatic MLAG / HA cluster assembly (`ha_groups`, plus manual `ha_group` override in site YAML)
- [x] **Vue 3 + Vue Flow Frontend (`frontend/`):**
  - [x] Site switcher, Read-Only indicator, on-demand discovery trigger
  - [x] Hierarchical top-down ELK auto-layout with HA/MLAG super-node grouping and persistent drag-and-drop layouts
  - [x] Draggable HA / MLAG container boxes (`HaGroupNode`)
  - [x] Dynamic spread port handles (`top/bottom/left/right`) sorted by neighbor coordinates + PCB-style orthogonal fanout (high-fanout ready)
  - [x] Curved vs. Staggered Orthogonal edge toggle, speed-based link color coding + legend, hover-to-focus with inline port labels
  - [x] Hide/Unhide nodes (persisted per site), Hide MAC-only LLDP endpoints, Show/Hide MAC-inferred links, Hide Vlan/SVIs toggle
  - [x] Inspector panel for Devices (with MLAG/HA details), Links (with directional VLAN diffs + pruned VLAN info), and Site Overview (VLAN/L3 subnet tracing)

---

## Phase 1.5 — Multi-Vendor Driver Expansion & Hardening ✅

Additional vendor coverage: **OPNsense** (API), **Brocade/Ruckus ICX** (SSH), **TP-Link** (SNMP + SSH), **TRENDnet** (SNMP + SSH), and full-depth **SNMP v2c**.

- [x] **OPNsense Read-Only Driver (`opnsense`):**
  - [x] REST API key/secret (`GET /api/interfaces/overview/export` + OPNsense 25.7+ `snake_case` ARP/routes/DHCP leases with `camelCase` fallback, HTTP `GET` only)
- [x] **Brocade / Ruckus ICX Read-Only SSH Driver (`ruckus_icx`):**
  - [x] Netmiko (`ruckus_fastiron`) read-only commands: `show version`, `show interfaces brief`, `show vlan`, `show lag brief`, `show lldp neighbors detail`, `show mac-address`, `show inline power` (PoE watts), `show arp`, `show ip`
- [x] **SNMP v2c Driver Depth (`snmp`):**
  - [x] Safe LLDP local/remote port decoding (handles binary MAC-encoded `lldpLocPortId` via `lldpLocPortDesc`)
  - [x] `Q-BRIDGE-MIB` egress & untagged VLAN port bitmaps (`dot1qVlanCurrentEgressPorts` / `dot1qVlanCurrentUntaggedPorts` with static fallback + `dot1dBasePortIfIndex` mapping) for full trunk VLAN visibility
  - [x] `Q-BRIDGE-MIB` / `BRIDGE-MIB` FDB MAC table (`dot1qTpFdbPort` + `dot1dTpFdbPort` fallback + `dot1dBasePortIfIndex`) for MAC-table link inference & client discovery on SNMP switches
  - [x] `POWER-ETHERNET-MIB` PoE status & watt draw (`pethPsePortAdminEnable`, `pethPsePortDetectionStatus`, optional per-port milliwatts)
- [x] **TP-Link & TRENDnet Driver Support:**
  - [x] `tplink_ssh` — Read-only TP-Link JetStream / Omada SSH driver (interfaces, VLANs, switchports, live PoE watts, MAC table, LLDP)
  - [x] `trendnet_ssh` — Read-only TRENDnet managed switch SSH driver (interfaces, VLANs, LAGs, LLDP, MAC table, SVI IPs)
- [x] **Small UI & Stitcher Polish:**
  - [x] Surface collected PoE wattage totals/per-port draw in `DeviceNode.vue` and `InspectorPanel.vue`
  - [x] Handle untagged native VLAN `1` on router parent trunk interfaces and switch-to-hypervisor unused VLAN pruning without flagging false mismatch warnings
- [x] **Automated Test Suite (`pytest`):**
  - [x] Unit tests for `stitcher.py` (VLAN directional diffs, `ALL` pruning, native VLAN 1, LAG collapsing, MAC inference, HA/PVE groups), driver parsers using sanitized fixtures, and SQLite per-site isolation

---

## Phase 1.6 — Edge Devices & Virtualization Layer ✅

- [x] **Proxmox VE Read-Only Driver (`proxmox`):**
  - [x] Poll Proxmox API token (read-only `PVEAuditor` role) for cluster nodes, physical NICs/bonds, VLAN-aware Linux/OVS bridges, and QEMU VMs / LXC containers
- [x] **Collapsible / Toggleable Edge Layer in UI:**
  - [x] Toggle to show/hide hypervisors & guests without cluttering the core network view, with Top-Down / Left-to-Right layout switching and spined child packing
- [x] **OpenWrt Access Point Driver & Wi-Fi Telemetry (`openwrt`):**
  - [x] Strictly read-only SSH collector driver (`openwrt_driver.py`) consuming `/usr/libexec/ng-collect.uc` (interfaces, bridge VLANs/FDB, `lldpcli` JSON/JSON0 neighbors, per-radio channel/airtime stats, and MLO-deduplicated per-client SSID, band, Wi-Fi standard, RSSI/SNR, and TX/RX bitrates) + sanitized `uci export` config backups
  - [x] Authoritative AP client re-parenting with roaming tie-breaking (`inactive_ms`), AP trunk VLAN pruning, and AP radio + Wi-Fi client SSID/RSSI/bitrate UI views
- [x] **Toggleable Client / End-Device Layer (Read-Only):**
  - [x] Correlate switch FDB MAC tables + router ARP/DHCP tables (+ local OUI vendor & optional bounded PTR lookups) to discover end-user/IoT clients on access ports (works with or without DHCP)
  - [x] Render under a separate **Clients (N)** toggle using the same spined child-packing layout under their attached switch/AP port, with client/switch Inspector views and automatic exclusion from drift & NetBox audits

---

## Phase 2 — Read-Only Operations: Backups, Diffing & Drift Detection ✅

- [x] **Running-Config Backups:** Read-only `show running-config` / `show current running-config` / OPNsense XML or JSON export / Proxmox node+guest JSON export / OpenWrt sanitized `uci export` stored per site in SQLite with SHA-256 change detection
- [x] **Config Diff Viewer & Inline Unsaved-Config Diffs:** Side-by-side and unified diff modal between any two historical backup revisions or Startup/Flash vs. Running (with inline **Diff Running vs Flash** buttons in Device Details and Site Overview warnings, on-demand single-device read-only capture, **Refresh Live**, and config download)
- [x] **Topology Drift Alerts:** Compare any two persisted `TopologySnapshot` runs (defaults to latest vs. previous) to surface new/missing devices & links, speed downgrades (e.g., 10G → 1G), LAG member drops, VM migrations, new/resolved VLAN mismatches, and HA/MLAG state degradation
- [x] **Read-Only Telemetry, Containerization & Scheduling:**
  - [x] Port packet/traffic/error/drop counters (`IF-MIB`/`IF-X-MIB`, Arista EOS JSON, OPNsense statistics, NAPALM, Ruckus ICX) and expandable per-port observed downstream MACs/IPs in the Device Inspector
  - [x] Docker container packaging (`Dockerfile`, `compose.yaml`, `.dockerignore`) with optional asyncio background discovery & config backup scheduler (`NG_AUTO_DISCOVER_INTERVAL_MINUTES`, `NG_AUTO_BACKUP_INTERVAL_MINUTES`) + optional local Git backup export (`NG_BACKUP_EXPORT_DIR`)

---

## Phase 3 — Guarded Write & Rollout Workflows (Opt-In Only)

- [ ] **Strict Safety Gates:** Requires `NG_READ_ONLY=false`, per-site `read_only: false`, explicit dry-run diff preview, and interactive confirmation before any change is pushed
- [ ] **Automatic Pre-Change Backups & Rollback:** Capture running config prior to every write; support rollback on validation failure
- [ ] **Targeted Operations:**
  - [ ] Bulk VLAN / trunk allowed-list remediation (e.g., fixing detected directional VLAN mismatches)
  - [ ] Access port VLAN assignment & PoE cycle/toggle
  - [ ] Scoped multi-switch rollout plans with post-change read-only verification

---

## Stretch Goals — NetBox Integration

- [x] **NetBox Read-Only Audit & Reconciliation Diff (Stage 1 — `GET` Only):**
  - [x] Per-site `netbox:` config (`url`, `token` supporting v1 `Token` & v2 `Bearer` tokens, optional `site_slug`)
  - [x] Multi-key live-vs-NetBox reconciliation engine (`dcim.devices`, `dcim.interfaces`, `dcim.cables`, `ipam.vlans`, `ipam.prefixes`, `virtualization.virtual-machines`)
  - [x] REST endpoint (`GET /api/sites/{site_id}/netbox/audit`), CLI command (`networkgrapher netbox-audit <site>`), and interactive **NetBox Audit** UI panel with direct NetBox links & canvas tracing
- [ ] **NetBox Read-Only Inventory Source (Pull):**
  - [ ] Optional `inventory_source: netbox` per site to pull devices, primary management IPs, roles, vendors/models, site/rack/location metadata, and custom fields from NetBox (avoiding duplicate manual YAML maintenance)
  - [ ] Keep secrets/credentials resolved locally via `.env` or secret references rather than storing passwords in NetBox
- [ ] **NetBox Sync & Reconciliation (Push — Gated):**
  - [ ] Per-diff **Push to NetBox** action buttons right inside the NetBox Audit panel (explicitly opt-in, while keeping network switches strictly read-only) for manual infrastructure drift (serials, primary IPs, missing ports, LLDP cables, VLANs/prefixes) without touching external VM sync tools

---

## Future Maintenance & Governance

- [ ] **Automated CLA Enforcement Workflow (GitHub Actions):** If external PR volume grows, add `.github/workflows/cla.yml` using `contributor-assistant/github-action` (CLA Assistant Lite) to prompt first-time contributors to sign [CLA.md](CLA.md) via PR comment, persist an auditable signature ledger on a dedicated `cla-signatures` branch (or separate repo), and optionally enforce it via a branch protection rule on `main`.
