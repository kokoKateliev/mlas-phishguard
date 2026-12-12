"""Model registry: loads and verifies saved model artifacts for the scanner.

A model under <artifacts>/models/<id>/ is only served if:
  - manifest.json exists, uses schema fs-1, has class order [0, 1], and only
    requests features known to ml.features;
  - model.joblib exists and its SHA-256 matches the manifest's model_sha256.
Because joblib files are pickles, we never load anything outside the project
artifacts folder, and request parameters never construct file paths.

Development mock models can be enabled with PHISHGUARD_ENABLE_MOCK=1.
PHISHGUARD_UNAVAILABLE_MODELS=<id>[,<id>] simulates unavailable models.
PHISHGUARD_ARTIFACTS_DIR overrides the artifacts directory in tests.
"""

from __future__ import annotations

import hashlib
import json
import logging
import os
import threading
from dataclasses import dataclass, field
from pathlib import Path

import joblib
import numpy as np

from backend.app.schemas import ModelInfo, Observation
from ml.config import REPO_ROOT, sha256_file
from ml.explain import Contribution, explain
from ml.features import ALL_FEATURE_NAMES, FEATURE_NAMES, FEATURE_SCHEMA_VERSION, SCHEMA_VERSIONS, extract_all
from ml.normalize import NORMALIZATIONS, normalize
from ml.parse import ParsedURL
from ml.popularity import POP_FEATURE
from ml.scoring import ArtifactError, load_popularity

log = logging.getLogger("phishguard.models")

LIMITATION = ("This score estimates phishing risk from the URL text alone. PhishGuard does not open the page, "
              "resolve the host or check reputation. A benign result means \"not flagged by this model\", "
              "not \"safe\".")


@dataclass
class ServedModel:
    configuration_id: str
    family: str
    label: str
    version: str
    threshold: float
    feature_schema_version: str
    feature_order: list[str] = field(default_factory=list)
    estimator: object | None = None
    positive_index: int = 1
    unavailable_reason: str | None = None
    mock: bool = False
    feature_set: str = "full"
    normalization: str = "none"
    defense: str = "none"
    threshold_low_fpr: float | None = None  # the M3 1% validation FPR operating point
    popularity: dict[str, int] | None = None  # Tranco table for pop-1 models (ml.popularity)

    @property
    def available(self) -> bool:
        return self.unavailable_reason is None

    def score(self, url: ParsedURL) -> tuple[float, dict[str, float]]:
        feats = extract_all(normalize(url, self.normalization), self.popularity)  # the manifest's normalization, as in training
        if self.mock:
            digest = hashlib.sha256(f"{self.configuration_id}|{url.canonical}".encode()).digest()
            return round(int.from_bytes(digest[:4], "big") / 0xFFFFFFFF, 4), feats
        if hasattr(self.estimator, "score_urls"):  # the blend reads the URL itself (ml.blend)
            return float(self.estimator.score_urls([normalize(url, self.normalization)])[0]), feats
        x = np.array([[feats[n] for n in self.feature_order]], dtype=np.float64)
        return float(self.estimator.predict_proba(x)[0, self.positive_index]), feats

    def explain(self, url: ParsedURL) -> tuple[list[Contribution], str | None]:
        """Top SHAP reasons for one link (ml.explain) and a note on what was left out; ([], note) when unexplainable."""
        if self.mock or self.estimator is None:
            return [], "Mock models have no explanation."
        u = normalize(url, self.normalization)
        if hasattr(self.estimator, "score_urls"):  # blend: explain its Random Forest half
            from ml.blend import numeric_rows

            extras = getattr(self.estimator, "extras", [])  # blend v2: randomness and brand features
            names = [*FEATURE_NAMES, POP_FEATURE, *(n for e in extras for n in e.names)]
            row = dict(zip(names, (float(v) for v in numeric_rows([u], self.estimator.ranks, extras)[0]), strict=True))
            return (explain(self.estimator.forest, names, row, u),
                    "Reasons cover the blend's Random Forest half; its character n-gram half is not broken down.")
        row = extract_all(u, self.popularity)
        return explain(self.estimator, self.feature_order, row, u, self.positive_index), None

    def score_many(self, urls: list[ParsedURL]) -> np.ndarray:
        """Batch scoring for the lab (same features and normalization as score)."""
        if self.mock:
            return np.array([self.score(u)[0] for u in urls])
        if not urls:
            return np.zeros(0)
        if hasattr(self.estimator, "score_urls"):
            return self.estimator.score_urls([normalize(u, self.normalization) for u in urls])
        rows = [extract_all(normalize(u, self.normalization), self.popularity) for u in urls]
        X = np.array([[f[n] for n in self.feature_order] for f in rows], dtype=np.float64)
        return self.estimator.predict_proba(X)[:, self.positive_index]


def _artifacts_dir() -> Path:
    return Path(os.environ.get("PHISHGUARD_ARTIFACTS_DIR", REPO_ROOT / "artifacts"))


def _load_one(manifest_path: Path) -> ServedModel:
    m = json.loads(manifest_path.read_text(encoding="utf-8"))
    sm = ServedModel(configuration_id=m["configuration_id"], family=m["family"], label=m["label"], version=m["version"],
                     threshold=float(m["threshold"]), feature_schema_version=m["feature_schema_version"],
                     feature_order=list(m["feature_order"]), feature_set=m.get("feature_set", "full"),
                     normalization=m.get("normalization", "none"), defense=m.get("defense", {}).get("kind", "none"),
                     threshold_low_fpr=m.get("threshold_low_fpr",
                                             (m.get("operating_points", {}).get("val_fpr_target") or {}).get("threshold")))
    model_file = manifest_path.parent / m["model_file"]
    if Path(m["model_file"]).name != m["model_file"] or manifest_path.parent.name != m["configuration_id"]:
        sm.unavailable_reason = "Manifest does not match its directory."
    elif m["feature_schema_version"] not in SCHEMA_VERSIONS or not set(sm.feature_order) <= set(ALL_FEATURE_NAMES):
        sm.unavailable_reason = f"Trained with feature schema {m['feature_schema_version']}; the server uses {FEATURE_SCHEMA_VERSION}."
    elif m.get("class_order") != [0, 1]:
        sm.unavailable_reason = "Unexpected class order in the manifest."
    elif sm.normalization not in NORMALIZATIONS:
        sm.unavailable_reason = f"Unknown URL normalization {sm.normalization!r}."
    elif not model_file.exists():
        sm.unavailable_reason = "Model file missing. Run `make train` to build it."
    elif sha256_file(model_file) != m["model_sha256"]:
        sm.unavailable_reason = "Model file does not match its manifest hash."
    else:
        try:
            sm.popularity = load_popularity(manifest_path.parent.parent, m)
        except ArtifactError:
            sm.unavailable_reason = "Popularity table missing or changed. Run the trusted-data training again."
            return sm
        try:
            est = _single_threaded(joblib.load(model_file))
            sm.estimator = est
            sm.positive_index = list(est.classes_).index(1)
            if getattr(est, "n_features_in_", len(sm.feature_order)) != len(sm.feature_order):
                raise ValueError("feature count mismatch")
        except Exception as exc:  # corrupt or incompatible artifact
            log.warning("model %s failed to load: %s", sm.configuration_id, type(exc).__name__)
            sm.estimator = None
            sm.unavailable_reason = "Model file could not be loaded."
    return sm


def _single_threaded(est):
    """Score with one thread (n_jobs=1).

    The forests were trained with n_jobs=-1. Predicting that way runs sklearn's joblib workers in threads, and each
    worker resets the process-wide warning filters inside catch_warnings(). Concurrent workers race on that list and
    can leave it empty, after which every prediction prints sklearn's "delayed should be used with Parallel" warning.
    The API scores a handful of links at a time, so one thread costs nothing measurable."""
    for obj in (est, getattr(est, "forest", None), *(step for _, step in getattr(est, "steps", []))):
        if obj is not None and hasattr(obj, "n_jobs"):
            obj.n_jobs = 1
    return est


MOCKS = [
    ServedModel("mock-lr", "logistic_regression", "Logistic Regression (mock)", "mock", 0.5, "none", mock=True),
    ServedModel("mock-rf", "random_forest", "Random Forest (mock)", "mock", 0.5, "none", mock=True),
]


class Registry:
    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._models: dict[str, ServedModel] | None = None

    def reload(self) -> None:
        models: dict[str, ServedModel] = {}
        root = _artifacts_dir() / "models"
        for mp in sorted(root.glob("*/manifest.json")) if root.exists() else []:
            try:
                sm = _load_one(mp)
            except (KeyError, ValueError, json.JSONDecodeError):
                continue
            models[sm.configuration_id] = sm
        if os.environ.get("PHISHGUARD_ENABLE_MOCK") == "1":
            for mock in MOCKS:
                models.setdefault(mock.configuration_id, mock)
        with self._lock:
            self._models = models
        log.info("model registry: %s", {k: v.available for k, v in models.items()})

    def all(self) -> list[ServedModel]:
        if self._models is None:
            self.reload()
        return list(self._models.values())

    def get(self, configuration_id: str) -> ServedModel | None:
        return next((m for m in self.all() if m.configuration_id == configuration_id), None)


registry = Registry()


def _simulated_outage() -> set[str]:
    return {s.strip() for s in os.environ.get("PHISHGUARD_UNAVAILABLE_MODELS", "").split(",") if s.strip()}


def unavailable_reason(m: ServedModel) -> str | None:
    if m.configuration_id in _simulated_outage():
        return "Simulated outage (PHISHGUARD_UNAVAILABLE_MODELS)."
    return m.unavailable_reason


def list_models() -> list[ModelInfo]:
    out = []
    for m in registry.all():
        reason = unavailable_reason(m)
        out.append(ModelInfo(configuration_id=m.configuration_id, family=m.family, label=m.label, version=m.version,
                             threshold=m.threshold, feature_schema_version=m.feature_schema_version,
                             feature_set=m.feature_set, normalization=m.normalization, defense=m.defense,
                             available=reason is None, unavailable_reason=reason, calibrated=False, mock=m.mock))
    return out


def display_features(m: ServedModel, feats: dict[str, float]) -> dict[str, float | int]:
    names = m.feature_order if not m.mock else list(FEATURE_NAMES)
    return {n: (round(feats[n], 4) if isinstance(feats[n], float) and not float(feats[n]).is_integer() else int(feats[n]))
            for n in names}


def observations(url: ParsedURL, f: dict[str, float]) -> list[Observation]:
    """Plain descriptions of notable values. They describe the URL, not why the model scored it."""
    obs: list[Observation] = []
    if f["host_is_ip"]:
        obs.append(Observation(key="host_is_ip", text="The host is an IP address, not a domain name."))
    if f["host_subdomain_depth"] >= 3:
        obs.append(Observation(key="host_subdomain_depth", text=f"The host has {int(f['host_subdomain_depth'])} subdomain levels."))
    if f["host_hyphens"] >= 2:
        obs.append(Observation(key="host_hyphens", text=f"The host contains {int(f['host_hyphens'])} hyphens."))
    if f["host_punycode"]:
        obs.append(Observation(key="host_punycode", text="The host uses internationalized (punycode) labels."))
    if f["host_explicit_port"]:
        obs.append(Observation(key="host_explicit_port", text=f"The URL names a non-default port ({url.port})."))
    kw = int(f["host_keywords"] + f["path_keywords"] + f["query_keywords"])
    if kw:
        obs.append(Observation(key="keywords", text=f"Contains {kw} account or sign-in related word(s)."))
    if f["path_has_file_ext"]:
        obs.append(Observation(key="path_has_file_ext", text="The path ends in a script or file name."))
    if f["path_at_sign"]:
        obs.append(Observation(key="path_at_sign", text="The path contains an @ sign."))
    if f["query_has_url"]:
        obs.append(Observation(key="query_has_url", text="The query string contains another web address."))
    if f["path_pct_encoded"] + f["query_pct_encoded"] >= 5:
        obs.append(Observation(key="pct_encoded", text="Many percent-encoded characters."))
    if not obs:
        obs.append(Observation(key="none", text="No notable structural indicators."))
    return obs
