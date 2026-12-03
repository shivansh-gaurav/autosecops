"""Baseline functional tests for the AutoSecOps benchmark FastAPI app.

These tests verify intended application functionality and must continue to pass
after any security patch is applied.
"""

from fastapi.testclient import TestClient

from benchmark_app.main import app

client = TestClient(app)


def test_health() -> None:
    resp = client.get("/health")
    assert resp.status_code == 200
    assert resp.json() == {"status": "ok"}


def test_search_users_valid() -> None:
    resp = client.get("/users/search", params={"username": "alice"})
    assert resp.status_code == 200
    data = resp.json()
    assert len(data["users"]) == 1
    assert data["users"][0]["username"] == "alice"
    assert data["users"][0]["role"] == "developer"


def test_search_users_not_found() -> None:
    resp = client.get("/users/search", params={"username": "nonexistent_user"})
    assert resp.status_code == 200
    assert resp.json() == {"users": []}


def test_echo_host_valid() -> None:
    resp = client.get("/tools/echo-host", params={"host": "localhost"})
    assert resp.status_code == 200
    assert resp.json() == {"output": "Checking host localhost"}


def test_read_sample_file_valid() -> None:
    resp = client.get("/files/read", params={"name": "welcome.txt"})
    assert resp.status_code == 200
    data = resp.json()
    assert data["name"] == "welcome.txt"
    assert "Welcome to AutoSecOps" in data["content"]


def test_read_sample_file_missing() -> None:
    resp = client.get("/files/read", params={"name": "does_not_exist.txt"})
    assert resp.status_code == 404
