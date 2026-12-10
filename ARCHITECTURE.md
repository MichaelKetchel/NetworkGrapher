# NetworkGrapher — Architecture & Engineering Notes

This document captures the system architecture, canonical data model, vendor driver quirks, stitching heuristics, NetBox reconciliation, Phase 2 history/backups, and frontend rendering design.

---

## 1. End-to-End Data Flow

```text
sites/<site>.yaml + .env
        │  (Pydantic SiteConfig + ${ENV_VAR} expansion + optional NetBoxConfig)
        ▼
discovery/collector.py  (asyncio semaphore, per-device timeout, flattens 1-to-many cluster drivers)
        │  dispatches by DeviceTarget.driver
        ▼
drivers/*.py            (strictly read-only: SSH show / HTTP GET / SNMP WALK)
        │  normalizes every vendor into canonical schema (+ inline unsaved-config check)
        ▼
models/topology.py      (list[DeviceFactSheet])
        │
        ▼
discovery/stitcher.py   (guest dedup, LLDP dedup, LAG collapse, MAC inference, VLAN diff, HA/PVE groups)
        │
        ▼
TopologySnapshot ──► storage/store.py (SQLite: data/networkgrapher.db)
        │                ├── discovery/drift.py       (snapshot-to-snapshot topology drift)
        │                ├── backup/collector.py      (read-only config backups + running vs. flash check)
        │                ├── backup/differ.py         (aligned side-by-side & unified config diff)
        │                └── integrations/netbox_*.py (read-only live vs. NetBox reconciliation)
        ▼
api/app.py (FastAPI) ──► frontend/ (Vue 3 + Pinia + @vue-flow/core + elkjs)
```

---

## 2. Canonical Data Model

Defined in `src/networkgrapher/models/`:

- **`site.py`**:
  - `SiteConfig`: Per-site inventory (`id`, `name`, `description`, `read_only`, `devices`, optional `netbox: NetBoxConfig`).
  - `NetBoxConfig`: Per-site read-only NetBox target (`url`, `token`, optional `site_slug`, `verify_ssl`). `SiteSummary` exposes only a safe boolean `has_netbox` — never URLs or tokens.
  - `DeviceTarget`: Host, driver type (`napalm`, `arista_ssh`, `sonicwall`, `opnsense`, `ruckus_icx`, `tplink_ssh`, `trendnet_ssh`, `proxmox`, `openwrt`, `snmp`, `demo`), role (`firewall`, `router`, `core_switch`, `access_switch`, `ap`, `hypervisor`, `vm`, `container`, `client`, `unknown`), optional `ha_group` override, credential fields (`username`, `password`, `enable_password`, `api_key`, `api_secret`, `snmp_community`), and driver-specific `optional_args`.
  - `${ENV_VAR}` placeholders in YAML are expanded on every site load from `.env` (re-read live via `dotenv_values()`) and process environment variables (`os.environ` takes precedence).
- **`topology.py`**:
  - `DeviceFactSheet`: Unified per-device state — metadata, `interfaces: list[InterfaceInfo]`, `vlans`, `lldp_neighbors`, `mac_table`, `arp_table`, `dhcp_leases`, `routes`, wireless AP/client telemetry (`wireless_radios`, `wireless_clients`, `wireless`), HA/MLAG/cluster fields (`ha_group_id`, `ha_state`, `ha_peer_link`, `ha_system_id`), virtualization fields (`parent_device_id`, `vmid`, `guest_type`), and `has_unsaved_config: bool | None`.
  - `InterfaceInfo`: Port status, speed (`speed_mbps`), MAC, IP addresses, `is_trunk`, `trunk_allows_all`, `access_vlan`, `tagged_vlans`, `lag_member_of`, `bridge_ports`, `parent_bridge`, `poe_enabled`, `poe_watts`, and optional port telemetry counters (`rx_bytes`, `tx_bytes`, `rx_packets`, `tx_packets`, `rx_errors`, `tx_errors`, `rx_drops`, `tx_drops`).
  - `TopologyLink`: Stitched edge (`link_type`: `physical`, `lag`, `inferred_mac`, `l3_gateway`, `virtual`, `client`), endpoints, member links, speed, carried VLANs (`vlans`), directional mismatches (`source_only_vlans`, `target_only_vlans`, `vlan_mismatch`), and informational `pruned_vlans`.
  - `HaGroupInfo`: 2+ member HA/MLAG/PVE cluster record (`id`, `name`, `protocol`: `mlag`/`ha`/`pve`, `state`, `device_ids`, `peer_link_ids`).
  - `TopologySnapshot`: Complete per-site snapshot including `devices`, `links`, `vlans`, `subnets`, `ha_groups`, `positions`, `hidden_node_ids`, and `warnings`.
- **`netbox.py`**: Canonical read-only reconciliation report (`NetBoxAuditReport`, `NetBoxDeviceAudit`, `NetBoxCableAudit`, `NetBoxVlanAudit`, `NetBoxPrefixAudit`, `NetBoxFieldDiff`).
- **`history.py`**: Phase 2 models (`SnapshotSummary`, `DriftEvent`, `TopologyDriftReport`, `ConfigBackupSummary`, `ConfigBackupDetail`, `ConfigBackupRunResult`, `DiffRow`, `ConfigDiffReport`).

---

## 3. Read-Only Drivers & Vendor Quirks

All drivers implement `DiscoveryDriver` (`src/networkgrapher/drivers/base.py`), returning `DeviceFactSheet | list[DeviceFactSheet]`. Every driver uses `settings.device_timeout_seconds` and strictly read-only operations.

| Driver | File | Protocol / Commands | Important Quirks & Notes |
| --- | --- | --- | --- |
| `arista_ssh` | `arista_ssh_driver.py` | Netmiko (`arista_eos`) `show ... \| json` | Works on older EOS versions and unprivileged `>` prompts. Parses interfaces, switchports (`trunk_allows_all`), Port-Channels, LLDP, ARP, MAC table, routes, `show mlag \| json`, and checks unsaved config via `show running-config diffs`. |
| `napalm` | `napalm_driver.py` | NAPALM read-only getters | Automatically falls back to `arista_ssh` when EOS eAPI/NAPALM fails on older switches. |
| `sonicwall` | `sonicwall_driver.py` | SonicOS 7 REST API (`GET`, Bearer JWT) + SNMP fallback | Rolls up VLAN subinterfaces (`X0:V10`, etc.) onto the parent trunk port so VLANs stitch properly to downstream switches. Merges live dynamic ARP (`/reporting/arp/cache`) and static entries (`/arp/entries`) for MAC stitching and client IP correlation. |
| `opnsense` | `opnsense_driver.py` | OPNsense REST API (`GET` only, Basic Auth API key/secret) | Uses `/api/interfaces/overview/export` as the primary endpoint (minimal read-only role; firmware/ARP/routes/DHCP gracefully skip on 403/404). Tries OPNsense 25.7+ `snake_case` routes first (`get_arp`, `search_arp`, `get_routes`, `search_lease`) with `camelCase` fallback for older versions, plus optional Kea/Dnsmasq/ISC DHCP leases. Rolls up child VLAN tags onto the parent trunk NIC. Config backup uses `GET /api/core/backup/download/this` (`config.xml`), falling back to sanitized JSON (stripping volatile `statistics` counters) if `System: Backup` isn't granted. |
| `ruckus_icx` | `ruckus_icx_driver.py` | Netmiko (`ruckus_fastiron`) SSH | Parses `show version`, `show interfaces brief`, `show vlan`, `show lag brief`, `show lldp neighbors detail`, `show inline power` (mW → W), `show mac-address`, `show arp`, `show ip`. Checks unsaved config via `show running-config` vs `show configuration` (stripping `Startup configuration:` / flash location headers). **Requires `paramiko<4.0.0`** for legacy IronWare `08.0.x` KEX (`diffie-hellman-group14-sha1` + `ssh-rsa`). |
| `tplink_ssh` | `tplink_ssh_driver.py` | Netmiko (`tplink_jetstream`) SSH | Parses `show system-info`, `show interface status`, `show interface switchport`, `show vlan brief`, `show ip interface brief`, `show power inline information interface`, `show lldp neighbor-information` (header-aligned 6-column table handling blank trailing columns), and `show mac address-table dynamic`. Re-syncs prompt explicitly to avoid Netmiko `global_cmd_verify=False` buffer desync. Config/unsaved reads (`show running-config` vs `show startup-config`) anchor `expect_string` on `(?m)^end[ \t]*[\r\n]+<prompt>#` with channel drain before retry so `#` body separators or in-flight reads never truncate or overlap. |
| `trendnet_ssh` | `trendnet_ssh_driver.py` | Netmiko (`cisco_ios`) SSH | Parses `show system information`, `show interfaces status`, `show interfaces description`, `show vlan`, `show lldp neighbors detail`, `show mac-address-table`, `show ip interface`, `show etherchannel summary`. Running-config backup uses **`show current running-config`** (not `show running-config`) and strips the live wall-clock `clock set ...` line for deterministic SHA-256 hashing. No separate startup-config CLI command. |
| `proxmox` | `proxmox_driver.py` | Proxmox VE REST API (`GET` only, `PVEAPIToken`) | Single cluster target discovers all cluster nodes (`role=hypervisor`, grouped under `pve:<cluster>`), physical NICs, bonds (`lag_member_of`), VLAN-aware Linux/OVS bridges (`vmbr*`), QEMU VMs (`role=vm`), LXC containers (`role=container`), and optional QEMU guest-agent IPs. Rolls guest VLAN tags up onto host bridges and physical uplinks. Checks `/access/permissions` and warns if empty (Proxmox's default "Privilege Separation" trap requires assigning `PVEAuditor` directly to the API token on `/`). |
| `openwrt` | `openwrt_driver.py` | Paramiko SSH (`exec_command` → read-only `/usr/libexec/ng-collect.uc`) | Single-shot JSON collector for OpenWrt APs (supports forced-command read-only SSH keys or password auth with Dropbear-safe `allow_agent=False`). Collects system facts, Ethernet/bridge/VAP interfaces & counters, bridge VLANs/FDB, `lldpcli` JSON/JSON0 neighbors, per-radio channel/airtime telemetry (`WirelessRadioInfo`), and MLO-deduplicated Wi-Fi client associations (`WirelessClientInfo` with SSID, band, Wi-Fi gen, RSSI/SNR, TX/RX rates). Config backup runs read-only `uci export` with PSKs/secrets redacted. |
| `snmp` | `snmp_driver.py` | PySNMP v2c (`GET`/`WALK`) | Walks `IF-MIB`, `IP-MIB`, ARP, `LLDP-MIB`, `BRIDGE-MIB` (`dot1dBasePortIfIndex`, `dot1dTpFdbPort`), `Q-BRIDGE-MIB` (VLAN `PortList` egress/untagged bitmaps, PVIDs, `dot1qTpFdbPort` FDB MACs), and `POWER-ETHERNET-MIB` (PoE status & milliwatt draw). Uses `_safe_snmp_port_name()` to avoid binary 6-byte MAC mojibake in `lldpLocPortId`. |
| `demo` | `demo_driver.py` | Static in-memory fixtures | Models firewall + MLAG core pair (`mlag:demo-core`) + access switches + sample backups for offline testing. |

---

## 4. Topology Stitching Pipeline (`discovery/stitcher.py`)

`build_topology_snapshot()` performs deterministic multi-stage graph assembly:

1. **Virtualized Managed-Device Deduplication:** Matches discovered VMs/LXCs against inventoried primary devices by interface MAC or management IP (e.g., a virtualized firewall). Deduplicates into the single managed device node while preserving `parent_device_id`/`vmid`/`guest_type` and emitting `link_type="virtual"` bridge links to its host hypervisor.
2. **Device Indexing & Interface Normalization:** Indexes devices by ID, normalized hostname/FQDN, management IP, interface IP, and MACs. `_norm_if()` normalizes vendor port names (including quoted names and hyphenated/spaced forms like `ten-gigabitEthernet 1/0/6` → `te1/0/6`). Guest MACs are mapped to their hosting hypervisor's physical/bond uplink so switch FDB tables infer `switch ↔ hypervisor` cables rather than bypassing the hypervisor.
3. **LLDP Stitching & Deduplication:** Matches LLDP neighbors (or creates `status="discovered_neighbor"` stubs) and merges bidirectional observations into one canonical edge.
4. **Transit-Safe ARP-Assisted MAC-Table Link Inference:** For non-LLDP devices, correlates ARP + switch FDB tables using a nearest-port fewest-MACs heuristic (skipping LLDP-occupied ports and SVIs). If a hypervisor and its hosted managed children share a single switch port, collapses the children onto their hypervisor instead of misclassifying the port as a multi-device transit trunk.
5. **Virtual Hypervisor ↔ Guest Links & LAG Collapsing:** Emits `link_type="virtual"` bridge-to-vNIC links (never flagged for VLAN mismatches) and collapses parallel physical LAG members into `link_type="lag"` edges.
6. **Smart Directional VLAN Diff & Pruning:**
   - Computes `source_only_vlans` and `target_only_vlans`.
   - Classifies `trunk_allows_all` surplus VLANs (undefined on neighbor) and unused switch-offered VLANs on switch ↔ hypervisor and switch ↔ AP trunks as informational `pruned_vlans`, while still flagging any VLAN required by a hypervisor/VM/AP that is missing on the switch.
   - Suppresses false-positive untagged native VLAN `1` mismatches on switch trunks (`access_vlan == 1`) connected to router/firewall/hypervisor parent interfaces carrying an untagged L3 IP (`access_vlan is None` and `ip_addresses` non-empty).
7. **Client / End-Device Layer (`discovery/enrichment.py` + `stitcher.py`):** Correlates switch FDB entries on non-infrastructure ports with router/L3-switch ARP tables, optional DHCP leases (e.g., OPNsense Kea/ISC/Dnsmasq `GET`), optional bounded reverse-DNS PTR lookups (`NG_ENABLE_PTR_LOOKUP`), and offline OUI vendor lookup (including randomized locally-administered MAC detection). Authoritatively re-parents wireless clients under their associated OpenWrt AP (with roaming tie-breaking by `inactive_ms` then `signal_dbm`). Works identically on static-IP-only networks without DHCP. Emits `role="client"` nodes attached via `link_type="client"` edges and excludes ephemeral clients from topology drift (`drift.py`) and NetBox DCIM/cable audits (`netbox_diff.py`).
8. **HA / MLAG / PVE Cluster Assembly & Unsaved-Config Warnings:** Groups 2+ devices sharing `ha_group_id` (`mlag:`, `pve:`, or manual `ha_group`) into `HaGroupInfo`, aggregates VLANs/subnets, and surfaces `has_unsaved_config=True` warnings on devices and the snapshot.

---

## 5. Integrations, History, Backups & REST API

- **Read-Only NetBox Reconciliation (`integrations/netbox_client.py`, `netbox_diff.py`):**
  - Strictly HTTP `GET` only; auto-detects NetBox v1 `Token`, v2 `Bearer <key>.<token>`, and pre-prefixed auth headers; supports NetBox 4.2+ `primary_mac_address` and paginated endpoints.
  - Multi-key matching (`hostname` → normalized `slug/id` → `primary_ip` → `MAC`) across DCIM devices, interfaces, cables, IPAM VLANs/prefixes, and Virtualization VMs.
- **Snapshot Drift (`discovery/drift.py`):** Compares any two persisted `TopologySnapshot`s for device status/OS/HA changes, VM migrations, link additions/removals, speed downgrades, LAG member drops, and VLAN mismatch changes.
- **Config Backups & Diffing (`backup/collector.py`, `backup/differ.py`):**
  - Captures running configs (and startup/flash configs where supported) per site into SQLite (`config_backups` table) with SHA-256 deduplication and aligned side-by-side + unified diffs.
  - `store._attach_unsaved_warnings()` reconciles discovery-time `has_unsaved_config` with backup-time `has_unsaved_changes` using timestamps so whichever ran most recently wins.
- **SQLite (`storage/store.py` → `data/networkgrapher.db`):**
  - Tables: `snapshots`, `site_layouts`, `site_hidden_nodes`, `config_backups` (all strictly scoped by `site_id`, with safe `ALTER TABLE` migrations).
- **FastAPI (`api/app.py`) & Optional Scheduler (`scheduler.py`):**
  - Core: `GET /api/health`, `GET /api/scheduler/status`, `GET /api/sites`, `GET /api/sites/{site_id}/topology`, `POST /api/sites/{site_id}/discover`, `PUT /api/sites/{site_id}/layout`, `PUT /api/sites/{site_id}/hidden-nodes`
  - NetBox: `GET /api/sites/{site_id}/netbox/audit`
  - Phase 2: `GET /api/sites/{site_id}/snapshots`, `GET /api/sites/{site_id}/drift`, `POST /api/sites/{site_id}/backups/run`, `GET /api/sites/{site_id}/backups`, `GET /api/sites/{site_id}/backups/diff`, `GET /api/sites/{site_id}/backups/{id}`, `GET /api/sites/{site_id}/backups/{id}/unsaved-diff`, `GET /api/sites/{site_id}/devices/{device_id}/unsaved-diff` (cached fast path + on-demand single-device read-only capture)
  - Containerization & Scheduling: Multi-stage `Dockerfile` (Node 22 frontend build → Python 3.14 non-root runtime) + `compose.yaml` + `.dockerignore`, with opt-in read-only background discovery/backup loops (`NG_AUTO_DISCOVER_INTERVAL_MINUTES`, `NG_AUTO_BACKUP_INTERVAL_MINUTES`, `NG_SCHEDULED_SITES`) and optional local Git backup export (`NG_BACKUP_EXPORT_DIR`).

---

## 6. Frontend Architecture (`frontend/src/`)

- **Stack:** Vue 3 (`<script setup>`), TypeScript 5.8, Pinia 3, `@vue-flow/core` 1.48, `elkjs` 0.12, `lucide-vue-next`.
- **Key Frontend Invariants:**
  - Use `shallowRef` (not `ref`) for Vue Flow `nodes`/`edges` arrays (`TS2589`).
  - `stores/topology.ts` persists active site (`localStorage` + `?site=` query param) and layout direction (`TB` / `LR`), and uses `import.meta.hot.invalidate()` for clean Vite dev reloads on store shape changes.
  - `DeviceNode.vue` keeps `.is-dimmed` rules *after* `.is-stopped` so stopped VMs/LXCs dim cleanly on hover and VLAN tracing.
- **Auto-Layout (`composables/useAutoLayout.ts`):**
  - Supports **Top-Down (`TB`)** and **Left-to-Right (`LR`)** ELK layered layouts with HA/MLAG/PVE cluster super-nodes (side-by-side in `TB`, stacked vertically in `LR`).
  - Algorithmically packs VMs/LXCs (and 4+ single-parent leaf endpoints) directly against their parent with reserved footprints: single vertical column or 2-column center bus spine in `TB`, single vertical stack or 2-row horizontal spine in `LR` — eliminating horizontal sprawl and card-crossing edges.
- **UI Panels & Modals:**
  - `TopologyCanvas.vue`, `DeviceNode.vue`, `HaGroupNode.vue`, `LinkEdge.vue` (Edge Layer toggles: **Hypervisors** default on, **VMs & LXCs** and **Clients** default off; AP radio count / Wi-Fi client SSID+RSSI+band/MLO pills; hover/select client edge badges).
  - `InspectorPanel.vue`: Device (Hosted VMs/LXCs, Attached Clients with search/filter, AP Radios & SSIDs, Wi-Fi Client Wireless Connection telemetry, PoE wattage, port traffic/error/drop counters with expandable per-port MAC drawer, HA/Cluster info, inline **Diff Running vs Flash** buttons on unsaved-config alerts), Link (directional VLAN diffs + pruned VLANs), and Site Overview (with inline **Diff Running vs Flash** / **Inspect** buttons on unsaved-config warnings).
  - `NetBoxAuditPanel.vue`: Tabbed live-vs-NetBox drift viewer with direct NetBox links and canvas tracing.
  - `HistoryPanel.vue` + `ConfigModal.vue`: Snapshot drift timeline picker, per-device config backup history, line-numbered config viewer/downloader, and Side-by-Side / Unified diff modal (including Startup/Flash vs. Running diff with **Refresh Live**).
