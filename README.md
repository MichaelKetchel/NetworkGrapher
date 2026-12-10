# NetworkGrapher

Vendor-agnostic, **read-only-by-default** network topology discovery and interactive visualizer for L1/L2 links, VLANs, LAGs/Port-Channels, HA/MLAG pairs, and L3 subnets — with strict **per-site isolation**.

- **Roadmap:** [PLAN.md](PLAN.md)
- **Architecture & Driver Reference:** [ARCHITECTURE.md](ARCHITECTURE.md)
- **Agent & Privacy Guardrails:** [AGENTS.md](AGENTS.md)
- **Contributing & CLA:** [CONTRIBUTING.md](CONTRIBUTING.md) · [CLA.md](CLA.md)
- **License:** [AGPL-3.0-only](LICENSE) (commercial licensing available)

---

## Key Features

- **Multi-vendor read-only discovery:** Arista EOS (native SSH JSON + NAPALM), SonicWall (SonicOS 7 REST API + SNMP fallback), OPNsense (REST API), Ruckus/Brocade ICX (SSH), TP-Link JetStream/Omada (SSH), TRENDnet (SSH), Proxmox VE clusters (REST API), OpenWrt Wi-Fi APs (read-only SSH collector + radio/SSID/Wi-Fi 7 MLO client telemetry), universal SNMP v2c (`IF-MIB`, `LLDP-MIB`, `Q-BRIDGE-MIB`, `BRIDGE-MIB`, `POWER-ETHERNET-MIB`), plus an offline `demo` fixture site.
- **Intelligent topology stitching & edge layers:** LLDP deduplication & uninventoried neighbor stubs, Port-Channel/LAG collapsing, ARP-assisted MAC-table link inference, directional VLAN mismatch detection with `trunk allowed vlan ALL` and hypervisor/AP trunk pruning, automatic MLAG/HA/PVE cluster grouping, and toggleable **VMs & LXCs** and **Clients** layers (wired FDB/ARP/DHCP/PTR/OUI + authoritative OpenWrt Wi-Fi client re-parenting).
- **Read-only operations (backups, diffs, drift & NetBox audit):** Running-config backups with SHA-256 deduplication, side-by-side/unified config diff viewer, running-vs-startup/flash unsaved-config detection (with inline **Diff Running vs Flash** buttons in Device Details and Site Overview), snapshot-to-snapshot topology drift alerts, port telemetry counters + expandable per-port MAC drawer, NetBox read-only reconciliation audit, Docker packaging, and optional scheduled discovery/backup loops.
- **Interactive Vue 3 + Vue Flow UI:** Hierarchical Top-Down / Left-to-Right ELK auto-layout with HA/MLAG/PVE group boxes, persistent drag-and-drop layouts per site, spread port handles with orthogonal or curved edges, speed color-coding, hover-to-focus, VLAN/L3 subnet tracing, and per-site hidden-node filters.
- **Read-only safety guardrail:** `NG_READ_ONLY=true` globally and per-site; every implemented driver executes only read-only commands (`show ...`, HTTP `GET`, SNMP `GET`/`WALK`).

---

## Requirements

- **Python:** 3.14+ (managed with [`uv`](https://docs.astral.sh/uv/) or `venv`)
- **Node.js:** 22+ / `npm` 10+ (for building/developing the Vue 3 frontend)

---

## Quick Start

1. **Clone & install the Python backend:**
   ```bash
   uv venv --python 3.14
   source .venv/bin/activate
   uv pip install -e .
   ```
   > **Note on Paramiko:** `pyproject.toml` pins `paramiko>=3.5.0,<4.0.0` intentionally so Netmiko can connect to older SSH stacks (e.g., Ruckus ICX IronWare `08.0.x` requiring `diffie-hellman-group14-sha1` / `ssh-rsa`). Do not upgrade Paramiko to 4.x/5.x without verifying legacy switch support.

2. **Install & build the Vue 3 frontend:**
   ```bash
   cd frontend
   npm install
   npm run build
   cd ..
   ```

3. **Configure environment & site inventories (gitignored):**
   ```bash
   cp .env.example .env
   # Copy and customize an example template for your own site(s):
   cp sites/campus.example.yaml sites/campus.yaml
   cp sites/lab.example.yaml sites/lab.yaml
   ```
   `.env`, `sites/*.yaml` (except `demo.yaml` and `*.example.yaml`), `HANDOFF.md`, and `data/` are all gitignored so credentials, hostnames, and snapshots are never committed.

4. **Verify with the built-in `demo` site:**
   ```bash
   .venv/bin/networkgrapher sites
   .venv/bin/networkgrapher discover demo
   .venv/bin/networkgrapher serve
   ```
   Open <http://127.0.0.1:8000> in your browser.

---

## CLI Commands

```bash
# List configured sites and read-only status
.venv/bin/networkgrapher sites

# Run strictly read-only discovery for a site and persist to SQLite
.venv/bin/networkgrapher discover <site_id>

# Capture read-only running configs (and startup/flash unsaved checks)
.venv/bin/networkgrapher backup <site_id>

# Compare latest two discovery snapshots for topology drift
.venv/bin/networkgrapher drift <site_id>

# Run strictly read-only live-vs-NetBox reconciliation audit
.venv/bin/networkgrapher netbox-audit <site_id>

# Serve the FastAPI backend (and compiled frontend/dist if built)
.venv/bin/networkgrapher serve --host 127.0.0.1 --port 8000
```

### Docker Compose

Build and run the combined backend + compiled frontend container with mounted `sites/`, `.env`, and persistent `data/` volume:

```bash
docker compose up -d --build
```

Optional read-only background scheduling is controlled via `.env` (`NG_AUTO_DISCOVER_INTERVAL_MINUTES`, `NG_AUTO_BACKUP_INTERVAL_MINUTES`, `NG_SCHEDULED_SITES`, `NG_BACKUP_EXPORT_DIR`).

### Frontend Hot-Reload Development

Run the FastAPI backend in one terminal and Vite in another:

```bash
# Terminal 1 (API on :8000)
.venv/bin/networkgrapher serve

# Terminal 2 (Vite dev server on :5173, proxying /api to :8000)
cd frontend && npm run dev
```

Rebuild static assets for single-server serving whenever frontend code changes:

```bash
cd frontend && npm run build
```

---

## Project Layout

```text
NetworkGrapher/
├── pyproject.toml              # Python dependencies & `networkgrapher` CLI entrypoint
├── Dockerfile                  # Multi-stage container build (Node 22 frontend -> Python 3.14 runtime)
├── compose.yaml                # Docker Compose service with sites/, .env, and data/ mounts
├── .env.example                # Template for local credentials (copy to .env)
├── AGENTS.md                   # Agent safety, privacy/OPSEC & engineering guardrails
├── ARCHITECTURE.md             # System architecture, drivers & stitching reference
├── PLAN.md                     # Feature roadmap
├── LICENSE                     # GNU Affero General Public License v3.0 (AGPL-3.0-only)
├── CLA.md                      # Inbound Contributor License Agreement
├── CONTRIBUTING.md             # Contribution guidelines & CLA instructions
├── sites/
│   ├── demo.yaml               # Built-in offline fixture site (tracked)
│   ├── campus.example.yaml     # Example SonicWall + Arista EOS template (tracked)
│   └── lab.example.yaml        # Example OPNsense + ICX/TP-Link/TRENDnet template (tracked)
├── src/networkgrapher/
│   ├── config.py               # Global Settings (NG_READ_ONLY, paths, timeouts, scheduler)
│   ├── cli.py                  # Typer CLI (`sites`, `discover`, `backup`, `drift`, `netbox-audit`, `serve`)
│   ├── scheduler.py            # Opt-in read-only background discovery & backup loops
│   ├── models/                 # Pydantic v2 inventory, topology, history & NetBox models
│   ├── drivers/                # Read-only vendor drivers normalizing into DeviceFactSheet
│   ├── discovery/              # Async collector, client enrichment, stitcher & drift diffing
│   ├── backup/                 # Read-only running/startup config backups & diff engine
│   ├── integrations/           # Read-only NetBox API client & reconciliation diff
│   ├── storage/                # SQLite snapshot, layout, hidden-node & backup persistence
│   └── api/                    # FastAPI REST endpoints + static frontend mount
├── tests/                      # Offline pytest suite with sanitized RFC 5737 / 1918 / 7042 fixtures
└── frontend/                   # Vue 3 + TypeScript + Pinia + Vue Flow + ELK
```

---

## License & Contributing

### Dual Licensing

- **Open Source (`AGPL-3.0-only`):** NetworkGrapher is licensed under the **GNU Affero General Public License v3.0** — see [LICENSE](LICENSE) for full terms. You are free to use, modify, and redistribute it under AGPLv3, including its requirement to make modified source code available to users interacting with the software over a network (Section 13).
- **Commercial Licensing:** If you wish to use, embed, or distribute NetworkGrapher or derivative works in a commercial product or environment without the copyleft and source-disclosure obligations of AGPLv3, a separate commercial license is available from the copyright holder (Michael Ketchel). All rights not expressly granted under AGPLv3 are reserved. Please reach out via the GitHub repository to request a commercial license agreement.

### Contributing

Contributions are welcome! Please read [CONTRIBUTING.md](CONTRIBUTING.md) before opening a pull request. To support both AGPLv3 and commercial dual-licensing, all contributions are subject to the inbound [Contributor License Agreement (CLA)](CLA.md).
