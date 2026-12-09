import numpy as np

from ml.train import choose_threshold_f1, choose_threshold_fpr


def test_f1_threshold_ties_go_to_higher_recall():
    y = np.array([1, 1, 0, 0])
    s = np.array([0.9, 0.8, 0.3, 0.2])
    assert choose_threshold_f1(y, s) == 0.8  # every t in (0.3, 0.8] gives F1 = 1; lowest wins


def test_fpr_threshold_respects_target():
    y = np.array([1] * 5 + [0] * 100)
    s = np.r_[np.linspace(0.9, 0.5, 5), np.linspace(0.6, 0.0, 100)]
    t = choose_threshold_fpr(y, s, 0.01)
    fpr = ((s >= t) & (y == 0)).sum() / 100
    assert fpr <= 0.01
    assert choose_threshold_fpr(y, s, 0.0) is not None


def test_manifests_record_the_protocol(trained):
    for fam, m in trained["models"].items():
        assert m["test_partition_used"] is False
        assert m["class_order"] == [0, 1]
        assert m["split_id"] == trained["split"]["split_id"]
        assert m["seed"] == trained["cfg"]["seed"]
        assert len(m["selection"]["candidates"]) == (3 if fam == "lr" else 4)
        assert all(len(c["fold_f1"]) == 3 for c in m["selection"]["candidates"])
        assert 0 <= m["threshold"] <= 1
