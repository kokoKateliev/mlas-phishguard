"""Check that saved predictions rebuild every reported count and the API serves saved runs."""

import pandas as pd

from ml.config import repo_path
from ml.evaluate import redact
from ml.metrics import binary_metrics


def _preds(ev):
    run = ev["run"]
    return pd.read_csv(repo_path(ev["cfg"]["paths"]["artifacts_dir"]) / "runs" / run["run_id"] / "predictions.csv.gz")


def test_counts_rebuild_from_saved_predictions(evaluated):
    run, preds = evaluated["run"], _preds(evaluated)
    assert len(run["models"]) == 10
    for m in run["models"]:
        for op, o in m["operating_points"].items():
            for part in ("val", "test"):
                g = preds[preds["partition"] == part]
                rebuilt = binary_metrics(g["y_true"], g[f"{m['configuration_id']}__{op}"])["confusion"]
                assert rebuilt == o[part]["confusion"], (m["configuration_id"], op, part)
                # predictions are exactly score >= frozen threshold
                assert ((g[f"{m['configuration_id']}__score"] >= o["threshold"]).astype(int)
                        == g[f"{m['configuration_id']}__{op}"]).all()


def test_baseline_and_partitions(evaluated):
    run, preds = evaluated["run"], _preds(evaluated)
    assert run["baseline"]["metrics"]["test"]["n"] == run["dataset"]["partitions"]["test"]["urls"]
    assert set(preds["partition"]) == {"val", "test"}
    assert "raw_url" not in preds.columns


def test_comparisons_are_complete(evaluated):
    c = evaluated["run"]["comparisons"]
    assert {r["configuration_id"] for r in c["be03_host_vs_full"]["rows"]} == {"lr-full", "lr-host-only", "rf-full", "rf-host-only"}
    assert len(c["ablation"]) == 10
    assert all(r["delta_f1"] == 0 for r in c["ablation"] if r["feature_set"] == "full")


def test_openphish_is_positive_only(evaluated):
    op = evaluated["run"]["openphish"]
    assert op["status"] == "measured"
    assert op["positive_only"] is True
    assert op["eligible"] == op["lines"] - op["invalid"] - op["duplicates"] - op["removed_url_overlap"] - op["removed_group_overlap"]


def test_redaction_is_defanged_and_hides_query_values():
    r = redact("https://login.bank.example/verify/abcdefghijklmnopqrstuvwxyz0123/x.php?user=alice&token=s3cret", "reject")
    assert r.startswith("hxxps://login[.]bank[.]example/")
    assert "alice" not in r
    assert "s3cret" not in r
    assert "user=…" in r
    assert "abcdefghijklmnopqrstuvwxyz0123" not in r


def test_api_serves_saved_runs(evaluated, monkeypatch):
    from fastapi.testclient import TestClient

    from backend.app import models
    from backend.app.main import app

    monkeypatch.setenv("PHISHGUARD_ARTIFACTS_DIR", evaluated["cfg"]["paths"]["artifacts_dir"])
    with TestClient(app) as c:
        runs = c.get("/api/v1/evaluations").json()["runs"]
        assert [r["run_id"] for r in runs] == [evaluated["run"]["run_id"]]
        b = c.get(f"/api/v1/evaluations/{runs[0]['run_id']}").json()
        assert b["measured"] is True
        assert len(b["models"]) == 10
        assert b["models"][0]["operating_points"]["max_val_f1"]["test"]["confusion"] == \
            evaluated["run"]["models"][0]["operating_points"]["max_val_f1"]["test"]["confusion"]
        for bad in ("../etc", "run-x", "run-20261205T000000Z-eval-zzzzzz", "run-20991231T000000Z-eval-abcdef"):
            r = c.get(f"/api/v1/evaluations/{bad}")
            assert r.status_code == 404, bad
    monkeypatch.undo()
    models.registry.reload()


def test_no_runs_is_an_empty_list(tmp_path, monkeypatch):
    from fastapi.testclient import TestClient

    from backend.app.main import app
    monkeypatch.setenv("PHISHGUARD_ARTIFACTS_DIR", str(tmp_path))
    with TestClient(app) as c:
        assert c.get("/api/v1/evaluations").json() == {"runs": []}
