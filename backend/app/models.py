"""Model registry.

M1 serves two clearly labelled MOCK configurations so the frontend can be
built against the real contract. M2 replaces them with trusted artifacts
from artifacts/models/. A mock can never be mistaken for a measured model:
every response carries mock=true and the version string "mock".

Set PHISHGUARD_UNAVAILABLE_MODELS=mock-rf (comma separated) to simulate an
unavailable model for the Scanner's model-unavailable state.
"""

from __future__ import annotations

import hashlib
import os
from dataclasses import dataclass

from backend.app.schemas import ModelInfo, Observation
from ml.parse import ParsedURL

LIMITATION = ("This score estimates phishing risk from the URL text alone. PhishGuard does not open the page, "
              "resolve the host or check reputation. A benign result means \"not flagged by this model\", "
              "not \"safe\".")


@dataclass(frozen=True)
class MockModel:
    configuration_id: str
    family: str
    label: str
    threshold: float = 0.5

    def score(self, url: ParsedURL) -> float:
        # Deterministic stand-in: a hash of the canonical URL. Not a model.
        digest = hashlib.sha256(f"{self.configuration_id}|{url.canonical}".encode()).digest()
        return round(int.from_bytes(digest[:4], "big") / 0xFFFFFFFF, 4)


MOCK_MODELS = [
    MockModel("mock-lr", "logistic_regression", "Logistic Regression (mock)"),
    MockModel("mock-rf", "random_forest", "Random Forest (mock)"),
]


def _unavailable() -> set[str]:
    return {s.strip() for s in os.environ.get("PHISHGUARD_UNAVAILABLE_MODELS", "").split(",") if s.strip()}


def list_models() -> list[ModelInfo]:
    off = _unavailable()
    return [ModelInfo(configuration_id=m.configuration_id, family=m.family, label=m.label, version="mock",
                      threshold=m.threshold, feature_schema_version="none", available=m.configuration_id not in off,
                      unavailable_reason="Simulated outage (PHISHGUARD_UNAVAILABLE_MODELS)" if m.configuration_id in off else None,
                      calibrated=False, mock=True) for m in MOCK_MODELS]


def get_model(configuration_id: str) -> tuple[MockModel | None, bool]:
    """(model, available). model is None when the ID is unknown."""
    for m in MOCK_MODELS:
        if m.configuration_id == configuration_id:
            return m, configuration_id not in _unavailable()
    return None, False


def components(url: ParsedURL) -> dict[str, float | int | bool | str]:
    """Parsed URL components shown by the Scanner. The real feature vector arrives in M2."""
    q = url.query
    return {
        "scheme": url.scheme,
        "host_length": len(url.host),
        "host_labels": 0 if url.is_ip else url.host.count(".") + 1,
        "host_is_ip": url.is_ip,
        "explicit_port": url.port is not None,
        "path_length": len(url.path),
        "path_depth": len([p for p in url.path.split("/") if p]),
        "query_length": len(q),
        "query_params": len([p for p in q.split("&") if p]) if q else 0,
    }


def observations(url: ParsedURL) -> list[Observation]:
    obs = [Observation(key="scheme", text=f"Uses {url.scheme.upper()}.")]
    if url.is_ip:
        obs.append(Observation(key="ip_host", text="The host is an IP address, not a domain name."))
    if url.port is not None:
        obs.append(Observation(key="port", text=f"Specifies a non-default port ({url.port})."))
    if not url.path or url.path == "/":
        obs.append(Observation(key="path", text="No path beyond the root."))
    if url.query:
        obs.append(Observation(key="query", text="Has a query string."))
    return obs
