import json
import shutil
from pathlib import Path

import pytest

from backend.app import models
from ml.features import FEATURE_NAMES
from ml.parse import parse_url


def test_health_lists_real_models(api_client):
    r = api_client.get("/api/v1/health")
    b = r.json()
    assert r.status_code == 200
    assert b["status"] == "ok"
    assert b["ready"]
    assert b["mock_mode"] is False
    assert b["models_available"] == 2
    assert "X-Request-ID" in r.headers


def test_models_come_from_manifests(api_client, trained):
    ms = {m["configuration_id"]: m for m in api_client.get("/api/v1/models").json()["models"]}
    assert set(ms) == {"lr-full", "rf-full"}
    for man in trained["models"].values():
        m = ms[man["configuration_id"]]
        assert m["available"]
        assert not m["mock"]
        assert m["version"] == man["version"]
        assert m["threshold"] == man["threshold"]


def test_predict_matches_offline_pipeline(api_client, trained):
    """Same parser + extractor + model at inference as in training."""
    df, X = trained["df"], trained["X"]
    man = trained["models"]["rf"]
    est = models.registry.get("rf-full").estimator
    row = df[df["partition"] == "val"].iloc[0]
    url = parse_url(row["raw_url"], missing_scheme="infer_http")
    full_url = f"{url.scheme}://{url.host}{'' if url.port is None else ':' + str(url.port)}{url.path}{'?' + url.query if url.query else ''}"
    r = api_client.post("/api/v1/predict", json={"url": full_url, "configuration_id": "rf-full"})
    assert r.status_code == 200, r.text
    b = r.json()
    idx = df.index.get_loc(row.name)
    cols = [FEATURE_NAMES.index(n) for n in man["feature_order"]]  # the matrix also holds newer columns
    offline = est.predict_proba(X[idx:idx + 1, cols])[0, 1]
    assert abs(b["positive_score"] - offline) < 1e-6
    assert (b["positive_score"] >= b["threshold"]) == (b["predicted_class"] == "phishing")
    assert b["mock"] is False
    assert b["model_version"] == man["version"]
    assert b["feature_schema_version"] == "fs-1"
    assert list(b["features"]) == man["feature_order"]


@pytest.mark.parametrize("url,code", [
    ("example.com", "MISSING_SCHEME"),
    ("ftp://example.com", "UNSUPPORTED_SCHEME"),
    ("https://u:p@example.com", "EMBEDDED_CREDENTIALS"),
    ("https://example.com:70000", "INVALID_PORT"),
    ("https://exa mple.com", "INTERNAL_WHITESPACE"),
])
def test_invalid_urls_get_field_errors_without_echo(api_client, url, code):
    r = api_client.post("/api/v1/predict", json={"url": url, "configuration_id": "lr-full"})
    assert r.status_code == 422
    b = r.json()
    assert b["code"] == "invalid_url"
    assert b["field_errors"][0]["field"] == "url"
    assert b["field_errors"][0]["code"] == code
    assert b["request_id"]
    assert url not in r.text


def test_too_long_url(api_client):
    r = api_client.post("/api/v1/predict", json={"url": "https://a.example/" + "a" * 4100, "configuration_id": "lr-full"})
    assert r.status_code == 422
    assert r.json()["field_errors"][0]["code"] == "TOO_LONG"


def test_schema_validation_uses_error_format(api_client):
    r = api_client.post("/api/v1/predict", json={"configuration_id": "lr-full"})
    assert r.status_code == 422
    assert r.json()["code"] == "invalid_input"
    assert r.json()["field_errors"]


def test_unknown_and_simulated_unavailable(api_client, monkeypatch):
    r = api_client.post("/api/v1/predict", json={"url": "https://a.example/", "configuration_id": "nope"})
    assert r.status_code == 404
    assert r.json()["code"] == "unknown_model"
    monkeypatch.setenv("PHISHGUARD_UNAVAILABLE_MODELS", "rf-full")
    r = api_client.post("/api/v1/predict", json={"url": "https://a.example/", "configuration_id": "rf-full"})
    assert r.status_code == 503
    assert r.json()["code"] == "model_unavailable"


def test_tampered_or_missing_model_is_unavailable(trained, tmp_path, monkeypatch):
    src = Path(trained["cfg"]["paths"]["artifacts_dir"]) / "models"
    dst = tmp_path / "models"
    shutil.copytree(src, dst)
    (dst / "lr-full" / "model.joblib").write_bytes(b"not a model")
    (dst / "rf-full" / "model.joblib").unlink()
    monkeypatch.setenv("PHISHGUARD_ARTIFACTS_DIR", str(tmp_path))
    models.registry.reload()
    try:
        info = {m.configuration_id: m for m in models.list_models()}
        assert not info["lr-full"].available
        assert "hash" in info["lr-full"].unavailable_reason
        assert not info["rf-full"].available
        assert "missing" in info["rf-full"].unavailable_reason
        assert str(tmp_path) not in json.dumps([m.model_dump() for m in info.values()])
    finally:
        monkeypatch.undo()
        models.registry.reload()


def test_no_models_means_503_not_a_fallback(tmp_path, monkeypatch):
    from fastapi.testclient import TestClient

    from backend.app.main import app
    monkeypatch.setenv("PHISHGUARD_ARTIFACTS_DIR", str(tmp_path))
    monkeypatch.delenv("PHISHGUARD_ENABLE_MOCK", raising=False)
    with TestClient(app) as c:
        assert c.get("/api/v1/models").json()["models"] == []
        assert c.get("/api/v1/health").json()["ready"] is False
        r = c.post("/api/v1/predict", json={"url": "https://a.example/", "configuration_id": "lr-full"})
        assert r.status_code == 404
    monkeypatch.undo()
    models.registry.reload()


def test_mock_only_when_enabled(tmp_path, monkeypatch):
    from fastapi.testclient import TestClient

    from backend.app.main import app
    monkeypatch.setenv("PHISHGUARD_ARTIFACTS_DIR", str(tmp_path))
    monkeypatch.setenv("PHISHGUARD_ENABLE_MOCK", "1")
    with TestClient(app) as c:
        b = c.post("/api/v1/predict", json={"url": "https://a.example/x", "configuration_id": "mock-lr"}).json()
        assert b["mock"] is True
        assert b["model_version"] == "mock"
        assert c.get("/api/v1/health").json()["mock_mode"] is True
    monkeypatch.undo()
    models.registry.reload()


def test_body_limit(api_client):
    r = api_client.post("/api/v1/predict", content=b"x" * 20000, headers={"content-type": "application/json"})
    assert r.status_code == 413
    assert r.json()["code"] == "payload_too_large"


def test_no_network_calls(api_client, monkeypatch):
    import socket

    def boom(*a, **k):
        raise AssertionError("network access attempted")
    monkeypatch.setattr(socket, "getaddrinfo", boom)
    monkeypatch.setattr(socket.socket, "connect", boom)
    r = api_client.post("/api/v1/predict", json={"url": "https://does-not-resolve.invalid/x", "configuration_id": "lr-full"})
    assert r.status_code == 200
