"""Split isolation: zero URL, hostname and group overlap across partitions."""

import pandas as pd

from ml.data import load_split
from ml.groups import group_for_host
from ml.split import assign_partitions, check_isolation


def test_zero_overlap_on_fixtures(pipeline):
    cfg, ds, sid = pipeline["cfg"], pipeline["manifest"]["dataset_id"], pipeline["split"]["split_id"]
    df = load_split(cfg, ds, sid)
    zero = {"canonical_url": 0, "normalized_url": 0, "host": 0, "group": 0}
    assert check_isolation(df) == zero
    assert pipeline["split"]["overlap"] == zero
    for col in ("canonical", "normalized_key", "host", "group_id"):
        sets = [set(df.loc[df["partition"] == p, col]) for p in ("train", "val", "test")]
        assert not (sets[0] & sets[1]) and not (sets[0] & sets[2]) and not (sets[1] & sets[2])


def test_every_partition_has_both_classes(pipeline):
    for p in pipeline["split"]["partitions"].values():
        assert p["benign"] > 0
        assert p["phishing"] > 0


def test_cv_folds_only_in_train(pipeline):
    df = load_split(pipeline["cfg"], pipeline["manifest"]["dataset_id"], pipeline["split"]["split_id"])
    assert (df.loc[df["partition"] != "train", "cv_fold"] == -1).all()
    train = df[df["partition"] == "train"]
    assert set(train["cv_fold"]) == {0, 1, 2}
    assert (train.groupby("group_id")["cv_fold"].nunique() == 1).all()


def test_split_is_deterministic_and_roughly_70_15_15():
    n = 3000
    df = pd.DataFrame({
        "record_id": [f"r{i}" for i in range(n)],
        "group_id": [f"g{i // 3}" for i in range(n)],
        "label": [int(i % 7 == 0) for i in range(n)],
    })
    cfg = {"n_buckets": 20, "train_buckets": 14, "val_buckets": 3, "test_buckets": 3, "cv_folds": 3}
    a, b = assign_partitions(df, cfg, 1), assign_partitions(df, cfg, 1)
    assert a.equals(b)
    shares = a["partition"].value_counts(normalize=True)
    assert abs(shares["train"] - 0.70) < 0.02
    assert abs(shares["val"] - 0.15) < 0.02
    merged = df.merge(a, on="record_id")
    assert (merged.groupby("group_id")["partition"].nunique() == 1).all()
    assert assign_partitions(df, cfg, 2)["partition"].tolist() != a["partition"].tolist()


def test_subdomains_share_a_group():
    assert group_for_host("a.login.example.co.uk") == group_for_host("www.example.co.uk") == "example.co.uk"
    assert group_for_host("x.y.shop.example") == "shop.example"  # reserved TLD: last two labels
    assert group_for_host("192.0.2.1", is_ip=True) == "ip:192.0.2.1"
    # private PSL suffixes are not used by default: shared hosts form one group
    assert group_for_host("a.blogspot.com") == group_for_host("b.blogspot.com")
