# NetworkGrapher — Architecture & Engineering Notes

This document captures the system architecture, canonical data model, vendor driver quirks, stitching heuristics, and frontend rendering design.

---

## 1. End-to-End Data Flow

```text
sites/<site>.yaml + .env
        │  (Pydantic SiteConfig + ${ENV_VAR} expansion)
        ▼
discovery/collector.py  (asyncio semaphore, per-device timeout)
        │  dispatches by DeviceTarget.driver
        ▼
drivers/*.py            (strictly read-only: SSH show / HTTP GET / SNMP WALK)
        │  normalizes every vendor into canonical schema
        ▼
models/topology.py      (list[DeviceFactSheet])
        │
        ▼
discovery/stitcher.py   (LLDP dedup, LAG collapse, MAC inference, VLAN diff, HA groups)
        │
        ▼
TopologySnapshot ──► storage/store.py (SQLite: data/networkgrapher.db)
        │
        ▼
api/app.py (FastAPI) ──► frontend/ (Vue 3 + Pinia + @vue-flow/core + elkjs)
```

---

## 2. Canonical Data Model

Defined in `src/networkgrapher/models/`:

- **`site.py`**:
  - `SiteConfig`: Per-site inventory (`id`, `name`, `description`, `read_only`, `devices`).
  - `DeviceTarget`: Host, driver type (`napalm`, `arista_ssh`, `sonicwall`, `opnsense`, `ruckus_icx`, `tplink_ssh`, `trendnet_ssh`, `snmp`, `demo`), role (`firewall`, `router`, `core_switch`, `access_switch`, `ap`, `server`, `unknown`), optional `ha_group` override, credential fields (`username`, `password`, `enable_password`, `api_key`, `api_secret`, `snmp_community`), and driver-specific `optional_args`.
  - `${ENV_VAR}` placeholders in YAML are expanded at load time from `.env` or shell environment.
- **`topology.py`**:
  - `DeviceFactSheet`: Unified per-device state — metadata, `interfaces: list[InterfaceInfo]`, `vlans`, `lldp_neighbors`, `mac_table`, `arp_table`, `routes`, `chassis_macs`, and HA/MLAG fields (`ha_group_id`, `ha_state`, `ha_peer_link`, `ha_system_id`).
  - `InterfaceInfo`: Port status, speed (`speed_mbps`), MAC, IPv4 addresses, `is_trunk`, `trunk_allows_all`, `native_vlan`, `allowed_vlans`, `lag_member_of`, `poe_watts`.
  - `TopologyLink`: Stitched edge (`link_type`: `physical`, `lag`, `inferred_mac`), endpoints, member links, speed, VLAN intersection (`vlans`), directional mismatches (`source_only_vlans`, `target_only_vlans`, `vlan_mismatch`), and `pruned_vlans` (VLANs allowed on an `ALL`-trunk side but unused on the peer).
  - `HaGroupInfo`: 2+ member HA/MLAG cluster record (`id`, `label`, `kind`, `member_ids`, `peer_link_ids`, `status`).
  - `TopologySnapshot`: Complete per-site snapshot including `devices`, `links`, `vlans`, `subnets`, `ha_groups`, `positions`, `hidden_node_ids`, and `warnings`.

---

## 3. Read-Only Drivers & Vendor Quirks

All drivers inherit from `BaseDriver` (`src/networkgrapher/drivers/base.py`) and are registered in `DRIVER_REGISTRY`. Every driver uses `settings.device_timeout_seconds` and strictly read-only operations.

| Driver | File | Protocol / Commands | Important Quirks & Notes |
| --- | --- | --- | --- |
| `arista_ssh` | `arista_ssh_driver.py` | Netmiko (`arista_eos`) `show ... \| json` | Works on older EOS versions and unprivileged `>` prompts without enable mode. Parses interfaces, switchports (`trunk_allows_all`), Port-Channels, LLDP, ARP, MAC table, routes, and `show mlag \| json`. |
| `napalm` | `napalm_driver.py` | NAPALM read-only getters | Automatically falls back to `arista_ssh` when EOS eAPI/NAPALM fails on older switches. |
| `sonicwall` | `sonicwall_driver.py` | SonicOS 7 REST API (`GET`, Bearer JWT) + SNMP fallback | Rolls up VLAN subinterfaces (`X0:V10`, etc.) onto the parent trunk port so VLANs stitch properly to downstream switches. Parses `/arp/entries` for MAC-based stitching. |
| `opnsense` | `opnsense_driver.py` | OPNsense REST API (`GET` only, Basic Auth API key/secret) | Uses `/api/interfaces/overview/export` as the primary endpoint (works under a minimally privileged read-only API role; optional firmware/ARP/routes gracefully skip on 403/404). Rolls up child VLAN tags onto the parent trunk NIC. Supports custom `port` and `verify_ssl` via `optional_args`. |
| `ruckus_icx` | `ruckus_icx_driver.py` | Netmiko (`ruckus_fastiron`) SSH | Parses `show version`, `show interfaces brief`, `show vlan`, `show lag brief`, `show lldp neighbors detail`, `show inline power` (mW → W), `show mac-address`, `show arp`, `show ip`. **Requires `paramiko<4.0.0`** for legacy IronWare `08.0.x` SSH KEX (`diffie-hellman-group14-sha1` + `ssh-rsa`). |
| `tplink_ssh` | `tplink_ssh_driver.py` | Netmiko (`tplink_jetstream`) SSH | Supports TP-Link JetStream / Omada managed switches. Parses `show system-info`, `show interface status`, `show interface switchport`, `show vlan brief`, `show ip interface brief`, `show power inline information interface` (live PoE watts), `show lldp neighbor-information`, `show mac address-table dynamic`. Uplink chassis-MAC selection sorts `(0 if poe_watts > 0 else 1, speed_mbps, mac_count)` descending so non-PoE high-speed uplinks beat busy PoE access/AP ports. |
| `trendnet_ssh` | `trendnet_ssh_driver.py` | Netmiko (`cisco_ios`) SSH | Supports TRENDnet managed switches with Cisco-like CLI. Parses `show system information`, `show interfaces status`, `show interfaces description`, `show vlan`, `show lldp neighbors detail`, `show mac-address-table`, `show ip interface`, `show etherchannel summary`. |
| `snmp` | `snmp_driver.py` | PySNMP v2c (`GET`/`WALK`) | Walks `IF-MIB`, `IP-MIB`, ARP, `LLDP-MIB`, and `Q-BRIDGE-MIB` (VLAN names & PVIDs). Uses `lldpLocPortDesc`/`lldpRemPortDesc` with `_safe_snmp_port_name()` to avoid binary 6-byte MAC mojibake in `lldpLocPortId` (seen on Ruckus ICX). |
| `demo` | `demo_driver.py` | Static in-memory fixtures | Models firewall + MLAG core pair (`mlag:demo-core`) + access switches for offline testing. |

---

## 4. Topology Stitching Pipeline (`discovery/stitcher.py`)

`build_topology_snapshot()` performs deterministic multi-stage graph assembly:

1. **Device Indexing & Normalization:** Indexes devices by ID, normalized hostname/FQDN, management IP, interface IP, and chassis/interface MACs. Strips quotes from LLDP remote names/ports.
2. **LLDP Stitching & Deduplication:** Matches LLDP neighbors to inventoried devices (or creates `status="discovered_neighbor"` stubs for uninventoried neighbors) and merges bidirectional observations into a single canonical link.
3. **LAG / Port-Channel Collapsing:** Collapses parallel member links sharing a local or remote `lag_member_of` (supports both symmetric and asymmetric LAG visibility) into a single `link_type="lag"` edge with aggregated speed and `member_links`.
4. **ARP-Assisted MAC-Table Link Inference:** For devices lacking LLDP (e.g., firewalls or switches with LLDP disabled), matches device chassis/interface MACs (and cross-device ARP discoveries) against switch FDB tables using a nearest-port heuristic (preferring ports seeing the fewest remote device MACs, ignoring SVIs/VLAN interfaces). Emits `link_type="inferred_mac"` links.
5. **Directional VLAN Diff & `ALL` Pruning:**
   - Computes `source_only_vlans` and `target_only_vlans` on trunk/multi-VLAN links.
   - When one side has `trunk_allows_all=True` (e.g., Arista `switchport trunk allowed vlan ALL`), VLANs present only on the `ALL` side are classified as informational `pruned_vlans` rather than triggering false mismatch warnings.
6. **HA / MLAG Group Assembly:** Groups 2+ devices sharing `ha_group_id` (from live `show mlag` or manual `ha_group` in site YAML) into `HaGroupInfo` entries. Single-member/inactive MLAG configs stay ungrouped.
7. **VLAN & L3 Subnet Aggregation:** Correlates VLAN IDs/names and IPv4 interface CIDRs into `VlanSummary` and `SubnetSummary` collections for UI filtering and tracing.

---

## 5. Persistence & REST API

- **SQLite (`storage/store.py` → `data/networkgrapher.db`):**
  - `snapshots (id, site_id, collected_at, payload_json)` — full historical snapshot log per site (ready for Phase 2 drift comparison).
  - `site_layouts (site_id, positions_json)` — persisted canvas coordinates per site.
  - `site_hidden_nodes (site_id, hidden_ids_json)` — persisted hidden/ignored node IDs per site.
- **FastAPI (`api/app.py`):**
  - `GET /api/health`
  - `GET /api/sites`
  - `GET /api/sites/{site_id}/topology` (auto-populates `demo` on first load; waits for explicit discover on real sites)
  - `POST /api/sites/{site_id}/discover`
  - `PUT /api/sites/{site_id}/layout`
  - `PUT /api/sites/{site_id}/hidden-nodes`
  - Mounts `frontend/dist` at `/` when built.

---

## 6. Frontend Architecture (`frontend/src/`)

- **Stack:** Vue 3 (`<script setup>`), TypeScript 5.8, Pinia 3, `@vue-flow/core` 1.48, `elkjs` 0.12, `lucide-vue-next`.
- **Important TypeScript note:** Use `shallowRef` (not `ref`) for Vue Flow `nodes`/`edges` arrays to prevent recursive type instantiation errors (`TS2589`).
- **Auto-Layout (`composables/useAutoLayout.ts`):**
  - Runs ELK layered top-down layout (`DOWN`), assigning hierarchical ranks by device role (firewall → core/spine → access/leaf → edge).
  - Collapses 2+ member HA/MLAG groups into side-by-side super-nodes (`HA_MEMBER_GAP = 120`) so paired switches stay aligned and adjacent.
- **Canvas & Edges (`components/TopologyCanvas.vue`, `DeviceNode.vue`, `HaGroupNode.vue`, `LinkEdge.vue`):**
  - Renders `HaGroupNode` parent containers before child `DeviceNode`s; converts parent-relative ↔ absolute positions cleanly on `node-drag-stop`.
  - `DeviceNode` dynamically creates `N` evenly distributed handles per side (`top-0..n`, `bottom-0..n`, `left-0..n`, `right-0..n`) sorted by neighbor coordinates, calling `updateNodeInternals([props.id])` reactively when handle counts change.
  - Supports both **Curved** and **Staggered Orthogonal** edge routing with symmetric PCB-style fanout offsets for high-fanout topologies.
  - Speed-coded edge colors, hover-to-focus dimming with inline port labels, and interactive VLAN/L3 subnet highlighting.
- **Inspector (`components/InspectorPanel.vue`):** Displays Device details (interfaces, MLAG/HA status + clickable peer links), Link details (directional VLAN mismatches + informational `pruned_vlans`), and Site Overview (HA pairs, VLANs, subnets).
