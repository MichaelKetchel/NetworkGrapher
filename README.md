# NetworkGrapher

Vendor-agnostic, **read-only-by-default** network topology discovery and interactive visualizer for L1/L2 links, VLANs, LAGs/Port-Channels, HA/MLAG pairs, and L3 subnets — with strict **per-site isolation**.

- **Roadmap:** [PLAN.md](PLAN.md)
- **Architecture & Driver Reference:** [ARCHITECTURE.md](ARCHITECTURE.md)
- **Agent & Privacy Guardrails:** [AGENTS.md](AGENTS.md)

---

## Key Features

- **Multi-vendor read-only discovery:** Arista EOS (native SSH JSON + NAPALM), SonicWall (SonicOS 7 REST API + SNMP fallback), OPNsense (REST API), Ruckus/Brocade ICX (SSH), TP-Link JetStream/Omada (SSH), TRENDnet (SSH), universal SNMP v2c, plus an offline `demo` fixture site.
- **Intelligent topology stitching:** LLDP deduplication & uninventoried neighbor stubs, Port-Channel/LAG collapsing, ARP-assisted MAC-table link inference (for firewalls/switches without LLDP), directional VLAN mismatch detection with `trunk allowed vlan ALL` pruning, and automatic MLAG/HA cluster grouping.
- **Interactive Vue 3 + Vue Flow UI:** Hierarchical ELK auto-layout with HA/MLAG group boxes, persistent drag-and-drop layouts per site, spread port handles with PCB-style orthogonal or curved edges, speed color-coding, hover-to-focus with inline port labels, VLAN/L3 subnet tracing, and per-site hidden-node filters.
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

# Serve the FastAPI backend (and compiled frontend/dist if built)
.venv/bin/networkgrapher serve --host 127.0.0.1 --port 8000
```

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
├── .env.example                # Template for local credentials (copy to .env)
├── AGENTS.md                   # Agent safety, privacy/OPSEC & engineering guardrails
├── ARCHITECTURE.md             # System architecture, drivers & stitching reference
├── PLAN.md                     # Feature roadmap
├── sites/
│   ├── demo.yaml               # Built-in offline fixture site (tracked)
│   ├── campus.example.yaml     # Example SonicWall + Arista EOS template (tracked)
│   └── lab.example.yaml        # Example OPNsense + ICX/TP-Link/TRENDnet template (tracked)
├── src/networkgrapher/
│   ├── config.py               # Global Settings (NG_READ_ONLY, paths, timeouts)
│   ├── cli.py                  # Typer CLI (`sites`, `discover`, `serve`)
│   ├── models/                 # Pydantic v2 inventory (site.py) & canonical topology (topology.py)
│   ├── drivers/                # Read-only vendor drivers normalizing into DeviceFactSheet
│   ├── discovery/              # Async collector (collector.py) & graph stitcher (stitcher.py)
│   ├── storage/                # SQLite snapshot, layout, and hidden-node persistence
│   └── api/                    # FastAPI REST endpoints + static frontend mount
└── frontend/                   # Vue 3 + TypeScript + Pinia + Vue Flow + ELK
```
