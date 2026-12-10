"""Trusted-data experiment: popularity feature, extra benign sources, inherited split, training and comparison."""

import copy
import csv
import json
import math
import shutil
from pathlib import Path

import pytest

from ml.config import REPO_ROOT, load_config
from ml.parse import parse_url
from ml.popularity import POP_FEATURE, UNLISTED, load_tranco, lookup_rank, popularity_features, read_table, write_table

DEV = REPO_ROOT / "fixtures" / "dev"


# ---------------------------------------------------------------- popularity

def test_popularity_lookup_uses_registrable_domain():
    table = {"example.com": 1, "shop.test": 1000}
    assert lookup_rank(parse_url("https://www.example.com/a"), table) == 1
    assert lookup_rank(parse_url("https://mail.sub.example.com/"), table) == 1
    assert lookup_rank(parse_url("http://192.0.2.1/login"), table) is None
    assert popularity_features(parse_url("https://other.example/"), table)[POP_FEATURE] == UNLISTED
    assert popularity_features(parse_url("https://shop.test/"), table)[POP_FEATURE] == pytest.approx(3.0)


def test_tranco_table_cut_and_round_trip(tmp_path):
    table = load_tranco(DEV / "tranco-top.csv", top_n=5)
    assert len(table) == 5 and min(table.values()) == 1 and max(table.values()) == 5
    sha = write_table(table, tmp_path / "popularity.csv")
    assert read_table(tmp_path / "popularity.csv", sha) == table
    (tmp_path / "popularity.csv").write_text("1,evil.example\n")
    with pytest.raises(ValueError):
        read_table(tmp_path / "popularity.csv", sha)


# ---------------------------------------------------------------- Common Crawl sampling

def test_commoncrawl_sampling_is_seeded_and_resumable(tmp_path):
    from ml import trusted_fetch as tf

    tranco = tmp_path / "tranco.csv"
    tranco.write_text("1,a.example\n2,b.example\n3,c.example\n")
    calls = []

    def fake_query(api, dom, limit, retries=5, sleep=None):
        calls.append(dom)
        if dom == "b.example" and calls.count(dom) == 1:
            raise ValueError("unexpected")  # not an index error: the run stops and can be resumed
        if dom == "c.example":
            raise RuntimeError("index keeps timing out")
        return [{"url": f"https://{dom}/p/{i}", "timestamp": "20261101000000"} for i in range(20)] + [{"url": "ftp://x"}]

    tf.cdx_query, orig = fake_query, tf.cdx_query
    try:
        dest = tmp_path / "urls.csv"
        kw = dict(domains=3, per_domain=4, fetch_limit=1000, delay=0, seed=7, crawl="CC-MAIN-TEST", log=lambda *_: None,
                  sleep=lambda *_: None)
        with pytest.raises(ValueError):
            tf.fetch_commoncrawl(tranco, dest, **kw)
        assert not dest.exists()
        info = tf.fetch_commoncrawl(tranco, dest, **kw)  # resumes: a.example is not queried again
    finally:
        tf.cdx_query = orig
    assert calls == ["a.example", "b.example", "b.example", "c.example", "c.example", "c.example"]  # limits 1000, 300, 100
    rows = list(csv.DictReader(dest.open()))
    assert info["skipped_domains"] == ["c.example"]
    assert len(rows) == 8 and {r["crawl_id"] for r in rows} == {"CC-MAIN-TEST"}
    assert all(r["url"].startswith("https://") for r in rows)
    assert info["crawl_id"] == "CC-MAIN-TEST"
    assert tf.sample_urls([{"url": f"https://a/{i}"} for i in range(50)], 5, 7, "a") == \
        tf.sample_urls([{"url": f"https://a/{i}"} for i in range(50)], 5, 7, "a")


# ---------------------------------------------------------------- pipeline

@pytest.fixture(scope="module")
def trusted(trained, tmp_path_factory):
    from ml.acquire import write_snapshot
    from ml.prepare import prepare
    from ml.split import make_split

    parent = trained["cfg"]
    tmp = tmp_path_factory.mktemp("trusted")
    cfg = copy.deepcopy(parent)
    base = load_config(REPO_ROOT / "configs" / "experiment-trusted.json")
    cfg["paths"] = {**parent["paths"], "processed_dir": str(tmp / "processed"), "artifacts_dir": str(tmp / "artifacts")}
    cfg["sources"].update({"tranco": {"file": str(DEV / "tranco-top.csv")},
                           "commoncrawl": {"file": str(DEV / "commoncrawl-urls.csv")},
                           "phiusiil": {"file": str(DEV / "phiusiil.csv")}})
    cfg["prepare"] = base["prepare"]
    cfg["trusted"] = base["trusted"]
    cfg["split"] = {**parent["split"], "inherit": {"config": "dev_fixtures.json",
                                                   "processed_dir": parent["paths"]["processed_dir"]}}
    for src in ("tranco", "commoncrawl", "phiusiil"):
        write_snapshot(cfg, src, Path(cfg["sources"][src]["file"]), "2026-12-09T00:00:00Z", "test",
                       {"tranco_list_id": "DEV"} if src == "tranco" else None)
    # baselines live next to the new models, as in the real artifacts directory
    for fam in ("lr", "rf"):
        src = Path(parent["paths"]["artifacts_dir"]) / "models" / f"{fam}-full"
        shutil.copytree(src, tmp / "artifacts" / "models" / f"{fam}-full")
        shutil.copytree(Path(parent["paths"]["artifacts_dir"]) / "models" / f"{fam}-full",
                        tmp / "artifacts" / "models" / f"{fam}-host-only")
        m = json.loads((tmp / "artifacts" / "models" / f"{fam}-host-only" / "manifest.json").read_text())
        m["configuration_id"] = f"{fam}-host-only"
        (tmp / "artifacts" / "models" / f"{fam}-host-only" / "manifest.json").write_text(json.dumps(m))
    manifest = prepare(cfg)
    split = make_split(cfg, manifest["dataset_id"])
    return {"cfg": cfg, "manifest": manifest, "split": split, "parent": trained}


def test_prepare_adds_benign_sources(trusted):
    m = trusted["manifest"]
    assert set(m["sources"]) == {"kaggle", "phishtank", "commoncrawl", "phiusiil"}
    assert m["dataset_id"] != trusted["parent"]["manifest"]["dataset_id"]
    from ml.data import load_records
    df = load_records(trusted["cfg"], m["dataset_id"])
    by = df.groupby(["source", "label"]).size().to_dict()
    assert by[("commoncrawl", 0)] == 200
    assert by[("phiusiil", 0)] == 30  # 60 rows, 30 distinct URLs; its phishing rows are excluded
    assert ("phiusiil", 1) not in by


def test_split_inherits_parent_partitions(trusted):
    from ml.data import load_split

    s = trusted["split"]
    assert not any(s["overlap"].values())
    inh = s["inherited_from"]
    assert inh["new_groups"] >= 20 and inh["inherited_records"] > 0
    cfg, parent = trusted["cfg"], trusted["parent"]
    new = load_split(cfg, trusted["manifest"]["dataset_id"], s["split_id"]).set_index("record_id")
    old = parent["df"].set_index("record_id")
    common = old.index.intersection(new.index)
    assert len(common) == len(old)
    assert (new.loc[common, "partition"] == old.loc[common, "partition"]).all()
    assert (new.loc[common, "cv_fold"] == old.loc[common, "cv_fold"]).all()


@pytest.fixture(scope="module")
def trusted_models(trusted):
    from ml.data import load_split
    from ml.train import full_matrix, popularity_table, train_family

    cfg = trusted["cfg"]
    ds, sid = trusted["manifest"]["dataset_id"], trusted["split"]["split_id"]
    df = load_split(cfg, ds, sid)
    pop = popularity_table(cfg)
    X = full_matrix(cfg, ds, df, popularity=pop[0])
    out = {}
    for fs in cfg["trusted"]["feature_sets"]:
        for fam in ("lr", "rf"):
            m = train_family(cfg, fam, fs, ds, sid, df, X, 0.02, pop if "pop" in fs else None)
            out[m["configuration_id"]] = m
    return out


def test_trusted_models_carry_their_popularity_table(trusted, trusted_models):
    from ml.scoring import ArtifactError, load_scorer

    assert set(trusted_models) == {"lr-full-trusted", "rf-full-trusted", "lr-full-pop-trusted", "rf-full-pop-trusted",
                                   "lr-host-only-pop-trusted", "rf-host-only-pop-trusted",
                                   "lr-full-platform-pop-trusted", "rf-full-platform-pop-trusted"}
    m = trusted_models["rf-full-pop-trusted"]
    assert m["feature_schema_version"] == "fs-1+pop-1" and m["feature_order"][-1] == POP_FEATURE
    assert m["popularity"]["tranco_list_id"] == "DEV" and m["popularity"]["domains"] == 60
    assert trusted_models["rf-full-trusted"]["feature_schema_version"] == "fs-1"
    models_dir = Path(trusted["cfg"]["paths"]["artifacts_dir"]) / "models"
    sc = load_scorer(models_dir, "rf-full-pop-trusted")
    f = sc.features(parse_url("https://www.trusted3.example/a"))
    assert f[POP_FEATURE] == pytest.approx(math.log10(14))
    table = models_dir / "rf-full-pop-trusted" / "popularity.csv"
    saved = table.read_bytes()
    table.write_bytes(saved + b"999,added.example\n")
    with pytest.raises(ArtifactError):
        load_scorer(models_dir, "rf-full-pop-trusted")
    table.write_bytes(saved)


def test_api_serves_trusted_models(trusted, trusted_models, monkeypatch):
    from fastapi.testclient import TestClient

    from backend.app import inbox, models
    from backend.app.main import app

    monkeypatch.setenv("PHISHGUARD_ARTIFACTS_DIR", trusted["cfg"]["paths"]["artifacts_dir"])
    monkeypatch.delenv("PHISHGUARD_ENABLE_MOCK", raising=False)
    models.registry.reload()
    try:
        with TestClient(app) as client:
            listed = {m["configuration_id"]: m for m in client.get("/api/v1/models").json()["models"]}
            assert listed["rf-full-pop-trusted"]["available"], listed["rf-full-pop-trusted"]
            r = client.post("/api/v1/predict", json={"url": "https://www.trusted3.example/a", "configuration_id": "rf-full-pop-trusted"})
            assert r.status_code == 200, r.text
            assert POP_FEATURE in r.json()["features"]
        assert inbox.host_model(models.registry.get("rf-full-pop-trusted")).configuration_id == "rf-host-only-pop-trusted"
        assert inbox.host_model(models.registry.get("rf-full-platform-pop-trusted")).configuration_id == "rf-host-only-pop-trusted"
        assert inbox.host_model(models.registry.get("rf-full-trusted")).configuration_id == "rf-host-only"
    finally:
        models.registry.reload()


def test_trusted_comparison(trusted, trusted_models):
    from ml.trusted_eval import compare

    res = compare(trusted["cfg"])
    assert set(res["models"]) == {"lr-full", "rf-full", *trusted_models}
    assert res["test_rows"]["m3_sources"] < res["test_rows"]["all"]
    x = res["models"]["rf-full-pop-trusted"]["operating_points"]["max_val_f1"]
    assert x["synthetic_benign_email_links_flagged"]["n"] == 600
    assert "commoncrawl" in x["test_benign_flagged_by_source"]
    assert "http" not in json.dumps(res)  # aggregate counts only
