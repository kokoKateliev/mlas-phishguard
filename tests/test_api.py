import pytest
from fastapi.testclient import TestClient

from backend.app.main import app

client = TestClient(app)


def test_health():
    r = client.get("/api/v1/health")
    assert r.status_code == 200 and r.json()["status"] == "ok" and r.json()["mock_mode"] is True
    assert "X-Request-ID" in r.headers
    assert "/" not in r.json()["api_version"]  # no filesystem paths


def test_models_are_marked_mock():
    ms = client.get("/api/v1/models").json()["models"]
    assert {m["configuration_id"] for m in ms} == {"mock-lr", "mock-rf"}
    assert all(m["mock"] and m["version"] == "mock" for m in ms)


def test_predict_mock_is_consistent_with_threshold():
    r = client.post("/api/v1/predict", json={"url": "https://login.example/verify?x=1", "configuration_id": "mock-lr"})
    assert r.status_code == 200
    b = r.json()
    assert b["mock"] is True and b["model_version"] == "mock"
    assert (b["positive_score"] >= b["threshold"]) == (b["predicted_class"] == "phishing")
    assert b["features"]["query_params"] == 1 and b["features"]["path_depth"] == 1
    assert b["request_id"] == r.headers["X-Request-ID"]


@pytest.mark.parametrize("url,code", [
    ("example.com", "MISSING_SCHEME"),
    ("ftp://example.com", "UNSUPPORTED_SCHEME"),
    ("https://u:p@example.com", "EMBEDDED_CREDENTIALS"),
    ("https://example.com:70000", "INVALID_PORT"),
    ("https://exa mple.com", "INTERNAL_WHITESPACE"),
])
def test_invalid_urls_get_field_errors_without_echo(url, code):
    r = client.post("/api/v1/predict", json={"url": url, "configuration_id": "mock-lr"})
    assert r.status_code == 422
    b = r.json()
    assert b["code"] == "invalid_url" and b["field_errors"][0]["field"] == "url"
    assert b["field_errors"][0]["code"] == code and b["request_id"]
    assert url not in r.text


def test_too_long_url():
    r = client.post("/api/v1/predict", json={"url": "https://a.example/" + "a" * 4100, "configuration_id": "mock-lr"})
    assert r.status_code == 422 and r.json()["field_errors"][0]["code"] == "TOO_LONG"


def test_schema_validation_uses_error_format():
    r = client.post("/api/v1/predict", json={"configuration_id": "mock-lr"})
    assert r.status_code == 422 and r.json()["code"] == "invalid_input" and r.json()["field_errors"]


def test_unknown_and_unavailable_models(monkeypatch):
    r = client.post("/api/v1/predict", json={"url": "https://a.example/", "configuration_id": "nope"})
    assert r.status_code == 404 and r.json()["code"] == "unknown_model"
    monkeypatch.setenv("PHISHGUARD_UNAVAILABLE_MODELS", "mock-rf")
    r = client.post("/api/v1/predict", json={"url": "https://a.example/", "configuration_id": "mock-rf"})
    assert r.status_code == 503 and r.json()["code"] == "model_unavailable"
    assert [m["available"] for m in client.get("/api/v1/models").json()["models"]] == [True, False]


def test_body_limit():
    r = client.post("/api/v1/predict", content=b"x" * 20000, headers={"content-type": "application/json"})
    assert r.status_code == 413 and r.json()["code"] == "payload_too_large"


def test_no_network_calls(monkeypatch):
    import socket

    def boom(*a, **k):
        raise AssertionError("network access attempted")
    monkeypatch.setattr(socket, "getaddrinfo", boom)
    monkeypatch.setattr(socket.socket, "connect", boom)
    r = client.post("/api/v1/predict", json={"url": "https://does-not-resolve.invalid/x", "configuration_id": "mock-lr"})
    assert r.status_code == 200
