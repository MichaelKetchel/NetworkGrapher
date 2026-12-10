"""End-to-end offline tests for site YAML loading, demo discovery, and SQLite isolation."""

from __future__ import annotations

from pathlib import Path

import pytest

from networkgrapher.discovery.collector import collect_site
from networkgrapher.discovery.stitcher import build_topology_snapshot
from networkgrapher.models.site import list_site_files, load_site
from networkgrapher.models.topology import DeviceRole, LinkType, NodePosition
from networkgrapher.storage.store import TopologyStore


def test_site_yaml_env_expansion_and_example_filtering(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    monkeypatch.setenv("TEST_SWITCH_USER", "auditor")
    monkeypatch.setenv("TEST_SWITCH_PASS", "demo-token")

    (tmp_path / "campus.example.yaml").write_text("id: example\nname: Example\n", encoding="utf-8")
    active = tmp_path / "lab.yaml"
    active.write_text(
        "id: lab\n"
        "name: Lab Site\n"
        "read_only: true\n"
        "devices:\n"
        "  - id: sw-01\n"
        "    hostname: sw-01\n"
        "    host: 198.51.100.10\n"
        "    driver: arista_ssh\n"
        "    username: ${TEST_SWITCH_USER}\n"
        "    password: ${TEST_SWITCH_PASS}\n",
        encoding="utf-8",
    )

    files = list_site_files(tmp_path)
    assert files == [active]

    cfg = load_site(active)
    assert cfg.id == "lab"
    assert cfg.read_only is True
    assert cfg.devices[0].username == "auditor"
    assert cfg.devices[0].password == "demo-token"


@pytest.mark.asyncio
async def test_demo_site_end_to_end_and_sqlite_per_site_isolation(tmp_path: Path):
    demo_path = Path(__file__).resolve().parents[1] / "sites" / "demo.yaml"
    demo_site = load_site(demo_path)

    collected = await collect_site(demo_site)
    snap = build_topology_snapshot(demo_site, collected)
    infra_devices = [d for d in snap.devices if d.role != DeviceRole.CLIENT]
    client_devices = [d for d in snap.devices if d.role == DeviceRole.CLIENT]
    assert len(infra_devices) == 6
    assert len(client_devices) == 7
    assert len([l for l in snap.links if l.link_type != LinkType.CLIENT]) >= 7
    assert len([l for l in snap.links if l.link_type == LinkType.CLIENT]) == 7
    assert any(g.protocol == "mlag" for g in snap.ha_groups)
    assert snap.read_only is True

    store = TopologyStore(tmp_path / "test.db")
    store.save_snapshot(snap)
    store.save_layout("demo", {"fw-edge-01": NodePosition(x=100, y=50)})
    store.save_hidden_nodes("demo", ["sw-lab-01"])

    # Another site must remain completely isolated
    store.save_layout("other", {"fw-edge-01": NodePosition(x=999, y=999)})
    store.save_hidden_nodes("other", ["different-node"])

    loaded_demo = store.get_latest_snapshot("demo")
    assert loaded_demo is not None
    assert loaded_demo.positions["fw-edge-01"] == NodePosition(x=100, y=50)
    assert loaded_demo.hidden_node_ids == ["sw-lab-01"]
    assert store.get_latest_snapshot("other") is None
    assert store.get_layout("other")["fw-edge-01"] == NodePosition(x=999, y=999)
    assert store.get_hidden_nodes("other") == ["different-node"]
