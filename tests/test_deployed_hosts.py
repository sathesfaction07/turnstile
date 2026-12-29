"""The gateway as deployed: built from the environment and called by its real host names.

Every other test calls localhost, which the MCP SDK always allows. That hid a fault: any other
host was answered with 421, so the deployed gateway would have refused every request.
"""

import json
from pathlib import Path

import pytest
from starlette.testclient import TestClient

from turnstile.cli import create_gateway_app

ROOT = Path(__file__).resolve().parents[1]
PUBLIC = "api.example.com"


def edge_host(env: str) -> str:
    path = ROOT / "apigee" / "environments" / env / "targetservers.json"
    return json.loads(path.read_text("utf-8"))[0]["host"]


@pytest.mark.parametrize(
    ("host", "status"),
    [(PUBLIC, 200), (edge_host("test"), 200), (edge_host("prod"), 200), ("evil.example.net", 421)],
)
def test_the_gateway_answers_to_its_own_names(monkeypatch, host, status):
    monkeypatch.delenv("TURNSTILE_AGENTS_FILE", raising=False)
    monkeypatch.setenv("TURNSTILE_RESOURCE_URL", f"https://{PUBLIC}/turnstile/mcp")
    monkeypatch.setenv("TURNSTILE_DEV", "1")
    monkeypatch.setenv("TURNSTILE_ALLOWED_HOSTS", f"{edge_host('test')}, {edge_host('prod')}")
    with TestClient(create_gateway_app(), base_url=f"https://{host}") as client:
        response = client.post(
            "/mcp",
            headers={
                "Authorization": "Bearer dev-claims-token",
                "Accept": "application/json, text/event-stream",
            },
            json={"jsonrpc": "2.0", "id": 1, "method": "tools/list", "params": {}},
        )
    assert response.status_code == status
