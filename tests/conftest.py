import json
from pathlib import Path

import pytest

from ml.config import REPO_ROOT, load_config


@pytest.fixture(scope="session")
def dev_cfg(tmp_path_factory) -> dict:
    """The dev-fixture config, redirected to a temporary output directory."""
    tmp = tmp_path_factory.mktemp("pipeline")
    cfg = load_config(REPO_ROOT / "configs" / "dev_fixtures.json")
    cfg["paths"] = {"raw_dir": str(tmp / "raw"), "processed_dir": str(tmp / "processed"),
                    "artifacts_dir": str(tmp / "artifacts")}
    return cfg


@pytest.fixture(scope="session")
def pipeline(dev_cfg) -> dict:
    """Run acquire -> prepare -> split -> baseline once on the synthetic fixtures."""
    from ml.acquire import write_snapshot
    from ml.baseline import run_baseline
    from ml.config import repo_path
    from ml.prepare import prepare
    from ml.split import make_split

    for src in ("kaggle", "phishtank", "openphish"):
        write_snapshot(dev_cfg, src, repo_path(dev_cfg["sources"][src]["file"]), "2026-12-04T00:00:00Z", "test")
    manifest = prepare(dev_cfg)
    split = make_split(dev_cfg, manifest["dataset_id"])
    run = run_baseline(dev_cfg, manifest["dataset_id"], split["split_id"])
    art = Path(dev_cfg["paths"]["artifacts_dir"])
    audit = json.loads((art / "audit" / f"{manifest['dataset_id']}.json").read_text())
    return {"manifest": manifest, "split": split, "run": run, "audit": audit, "cfg": dev_cfg}


@pytest.fixture(scope="session")
def trained(pipeline) -> dict:
    """Train LR and RF (full features) on the synthetic fixtures into the temporary artifacts dir."""
    from ml.data import load_split
    from ml.train import feature_matrix, train_family

    cfg = pipeline["cfg"]
    ds, sid = pipeline["manifest"]["dataset_id"], pipeline["split"]["split_id"]
    df = load_split(cfg, ds, sid)
    X = feature_matrix(cfg, ds, df)
    manifests = {fam: train_family(cfg, fam, "full", ds, sid, df, X, 0.02) for fam in ("lr", "rf")}
    return {**pipeline, "models": manifests, "X": X, "df": df}


@pytest.fixture()
def api_client(trained, monkeypatch):
    from fastapi.testclient import TestClient

    from backend.app import models
    from backend.app.main import app

    monkeypatch.setenv("PHISHGUARD_ARTIFACTS_DIR", trained["cfg"]["paths"]["artifacts_dir"])
    monkeypatch.delenv("PHISHGUARD_ENABLE_MOCK", raising=False)
    models.registry.reload()
    with TestClient(app) as client:
        yield client
    models.registry.reload()


@pytest.fixture(scope="session")
def evaluated(trained) -> dict:
    """Train the remaining pre-registered feature sets on the fixtures and run the frozen evaluation."""
    from ml.evaluate import evaluate
    from ml.train import train_family

    cfg = trained["cfg"]
    ds, sid = trained["manifest"]["dataset_id"], trained["split"]["split_id"]
    for fs in cfg["evaluation"]["feature_set_runs"]:
        if fs != "full":
            for fam in ("lr", "rf"):
                train_family(cfg, fam, fs, ds, sid, trained["df"], trained["X"], 0.02)
    return {**trained, "run": evaluate(cfg, ds, sid)}


@pytest.fixture(autouse=True)
def _private_mailbox_dir(tmp_path, monkeypatch):
    """Never read or write the developer's real data/mailbox (trusted domains, link labels) in tests."""
    monkeypatch.setenv("PHISHGUARD_MAILBOX_DIR", str(tmp_path / "mailbox"))
