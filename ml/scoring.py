"""Load a trained configuration from the project's own artifact directory and score parsed URLs.

Shared by the lab CLI and the lab summary. The backend registry applies the
same checks (manifest in its own directory, SHA-256 match, fs-1 schema,
class order [0, 1]) before it serves a model.
"""

from __future__ import annotations

import json
from dataclasses import dataclass
from pathlib import Path

import joblib
import numpy as np

from ml.config import sha256_file
from ml.features import ALL_FEATURE_NAMES, SCHEMA_VERSIONS, extract_all, uses_popularity
from ml.normalize import NORMALIZATIONS, normalize
from ml.parse import ParsedURL
from ml.popularity import TABLE_FILE, read_table


class ArtifactError(RuntimeError):
    pass


@dataclass
class Scorer:
    configuration_id: str
    label: str
    threshold: float
    feature_order: list[str]
    normalization: str
    estimator: object
    positive_index: int = 1
    popularity: dict[str, int] | None = None

    def features(self, url: ParsedURL) -> dict[str, float]:
        return extract_all(normalize(url, self.normalization), self.popularity)

    def score_many(self, urls: list[ParsedURL]) -> np.ndarray:
        if not urls:
            return np.zeros(0)
        X = np.array([[f[n] for n in self.feature_order] for f in map(self.features, urls)], dtype=np.float64)
        return self.estimator.predict_proba(X)[:, self.positive_index]


def load_manifest(models_dir: Path, configuration_id: str) -> dict:
    path = Path(models_dir) / configuration_id / "manifest.json"
    if not path.exists():
        raise ArtifactError(f"{configuration_id}: manifest not found")
    m = json.loads(path.read_text(encoding="utf-8"))
    if m.get("configuration_id") != configuration_id:
        raise ArtifactError(f"{configuration_id}: manifest does not match its directory")
    if m.get("feature_schema_version") not in SCHEMA_VERSIONS or not set(m["feature_order"]) <= set(ALL_FEATURE_NAMES):
        raise ArtifactError(f"{configuration_id}: feature schema mismatch")
    if m.get("class_order") != [0, 1]:
        raise ArtifactError(f"{configuration_id}: unexpected class order")
    if m.get("normalization", "none") not in NORMALIZATIONS:
        raise ArtifactError(f"{configuration_id}: unknown normalization")
    return m


def load_scorer(models_dir: Path, configuration_id: str) -> Scorer:
    m = load_manifest(models_dir, configuration_id)
    model_file = Path(models_dir) / configuration_id / Path(m["model_file"]).name
    if not model_file.exists():
        raise ArtifactError(f"{configuration_id}: model file not found (run training)")
    if sha256_file(model_file) != m["model_sha256"]:
        raise ArtifactError(f"{configuration_id}: model hash does not match the manifest")
    return Scorer(configuration_id, m["label"], float(m["threshold"]), list(m["feature_order"]),
                  m.get("normalization", "none"), joblib.load(model_file), popularity=load_popularity(models_dir, m))


def load_popularity(models_dir: Path, m: dict) -> dict[str, int] | None:
    """The model's own Tranco table (ml.popularity), checked against the manifest hash; None if not used."""
    if not uses_popularity(m["feature_order"]):
        return None
    pop = m.get("popularity") or {}
    path = Path(models_dir) / m["configuration_id"] / TABLE_FILE
    if not path.exists() or not pop.get("sha256"):
        raise ArtifactError(f"{m['configuration_id']}: popularity table missing (run training)")
    try:
        return read_table(path, pop["sha256"])
    except ValueError as exc:
        raise ArtifactError(f"{m['configuration_id']}: {exc}") from exc
