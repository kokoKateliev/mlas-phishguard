import pandas as pd

from ml.config import repo_path
from ml.metrics import binary_metrics


def test_known_confusion():
    m = binary_metrics([1, 1, 0, 0, 0], [1, 0, 1, 0, 0], [0.9, 0.2, 0.7, 0.1, 0.3])
    assert m["confusion"] == {"tp": 1, "fp": 1, "tn": 2, "fn": 1}
    assert m["precision"]["value"] == 0.5
    assert m["recall"]["value"] == 0.5
    assert round(m["fpr"]["value"], 4) == round(1 / 3, 4)
    assert round(m["mcc"]["value"], 4) == round((1 * 2 - 1 * 1) / (2 * 2 * 3 * 3) ** 0.5, 4)


def test_undefined_metrics_are_na_not_zero():
    m = binary_metrics([0, 0, 1], [0, 0, 0], [0.1, 0.1, 0.1])
    assert m["precision"]["value"] is None
    assert m["precision"]["reason"]
    assert m["f1"]["value"] is None
    assert m["mcc"]["value"] is None
    assert m["recall"]["value"] == 0.0
    only_benign = binary_metrics([0, 0], [0, 1], [0.1, 0.9])
    assert only_benign["recall"]["value"] is None
    assert only_benign["roc_auc"]["value"] is None


def test_baseline_counts_rebuild_from_saved_predictions(pipeline):
    run = pipeline["run"]
    preds = pd.read_csv(repo_path(pipeline["cfg"]["paths"]["artifacts_dir"]) / "runs" / run["run_id"] / "predictions.csv.gz")
    for part, g in preds.groupby("partition"):
        assert binary_metrics(g["y_true"], g["y_pred"])["confusion"] == run["metrics"][part]["confusion"]
    split = pipeline["split"]["partitions"]
    assert run["metrics"]["test"]["n"] == split["test"]["urls"]
    assert run["model"]["majority_class"] == 0  # fixtures have more benign than phishing in train
