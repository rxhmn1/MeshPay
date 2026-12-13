from __future__ import annotations

import json

from meshpaysim.cli import main


def test_demo_command_prints_json(capsys):
    assert main(["demo", "--json"]) == 0
    data = json.loads(capsys.readouterr().out)
    assert data["mesh_result"]["approved"] is True
    assert data["mesh_result"]["uploads"] >= 1
    assert data["mesh_result"]["receipt_verified"] is True
    assert data["replay_result"]["status"] == "DUPLICATE"


def test_http_demo_command_prints_json(capsys):
    assert main(["demo", "--http", "--json"]) == 0
    data = json.loads(capsys.readouterr().out)
    assert data["mesh_result"]["approved"] is True
    assert data["transport"].startswith("http")
