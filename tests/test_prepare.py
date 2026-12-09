"""Label mapping, rejection reasons, duplicates and conflicts on the synthetic fixtures."""

import pandas as pd

from ml.data import load_records


def test_label_mapping(pipeline):
    rec = load_records(pipeline["cfg"], pipeline["manifest"]["dataset_id"])
    assert set(rec.loc[rec["source"] == "kaggle", "label"]) == {0}
    assert set(rec.loc[rec["source"] == "phishtank", "label"]) == {1}
    assert not rec["original_label"].eq("malicious").any()
    assert not rec["original_label"].eq("verified=no").any()


def test_no_duplicate_canonical_keys(pipeline):
    rec = load_records(pipeline["cfg"], pipeline["manifest"]["dataset_id"])
    assert rec["canonical"].is_unique
    assert rec["record_id"].is_unique


def test_conflicts_are_quarantined(pipeline):
    a = pipeline["audit"]
    assert a["duplicates"]["label_conflict_keys"] == 1
    rec = load_records(pipeline["cfg"], pipeline["manifest"]["dataset_id"])
    assert not rec["host"].eq("conflict-site.example").any()


def test_rejections_are_counted_by_reason(pipeline):
    reasons = pipeline["audit"]["per_source"]["kaggle"]["rejected_by_reason"]
    for code in ("LABEL_EXCLUDED", "EMBEDDED_CREDENTIALS", "UNSUPPORTED_SCHEME", "INVALID_PORT",
                 "INTERNAL_WHITESPACE", "DUPLICATE_CANONICAL", "LABEL_CONFLICT"):
        assert reasons.get(code, 0) >= 1, code
    t = pipeline["audit"]["totals"]
    assert t["raw"] == t["label_excluded"] + t["parse_rejected"] + t["dedup_dropped"] + t["retained"]


def test_audit_and_manifests_hold_no_raw_urls(pipeline):
    import json
    for name in ("manifest", "split", "audit", "run"):
        text = json.dumps(pipeline[name])
        assert "://" not in text.replace("https://www.kaggle.com", "").replace("http://data.phishtank.com", "") \
            .replace("https://openphish.com", "").replace("https://phishtank.org", "") \
            .replace("https://www.openphish.com", ""), name


def test_snapshot_mismatch_is_refused(dev_cfg, tmp_path):
    import pytest

    from ml.acquire import verify_snapshot, write_snapshot

    cfg = dict(dev_cfg)
    f = tmp_path / "urldata.csv"
    pd.DataFrame({"url": ["https://a.example/"], "label": ["benign"]}).to_csv(f, index=False)
    cfg["paths"] = dict(dev_cfg["paths"], raw_dir=str(tmp_path / "raw"))
    cfg["sources"] = dict(dev_cfg["sources"], kaggle={"file": str(f)})
    write_snapshot(cfg, "kaggle", f, None, "test")
    f.write_text("url,label\nhttps://b.example/,benign\n")
    with pytest.raises(SystemExit):
        verify_snapshot(cfg, "kaggle")


def test_prefix_only_duplicates_are_removed(pipeline):
    rec = load_records(pipeline["cfg"], pipeline["manifest"]["dataset_id"])
    assert rec["normalized_key"].is_unique
    assert pipeline["audit"]["duplicates"]["prefix_only_duplicate_keys"] >= 1


def test_www_prefix_is_measured_per_class(pipeline):
    cov = pipeline["audit"]["coverage_after_preparation"]
    assert "www_host" in cov["kaggle"]["benign"]
    assert "www_host" in cov["phishtank"]["phishing"]
