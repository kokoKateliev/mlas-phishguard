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
