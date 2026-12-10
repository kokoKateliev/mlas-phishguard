"""The user's link labels: storage, the inbox override and the adapted Inbox model (inbox-1)."""

import base64
import json
import os
from pathlib import Path

import pytest

from tests.test_inbox import _eml

PHISHY = "http://login-verify-account.example/secure/confirm.php?id=1"


def _b64(raw: bytes) -> str:
    return base64.b64encode(raw).decode()


def test_labels_are_stored_locally_and_override_the_scan(api_client):
    r = api_client.put("/api/v1/inbox/labels", json={"items": [
        {"url": PHISHY, "label": "safe"}, {"url": "https://www.news.example/a", "label": "phishing"},
        {"url": "not a url", "label": "safe"}]})
    assert r.status_code == 200, r.text
    body = r.json()
    assert body["safe"] == 1 and body["phishing"] == 1 and body["rejected"] == 1 and body["labels"][PHISHY] == "safe"
    stored = Path(os.environ["PHISHGUARD_MAILBOX_DIR"]) / "labels.json"
    assert stored.exists()

    raw = _eml(f"log in: {PHISHY}\nnews: http://news.example/a")  # same normalized key as the labelled www/https form
    scan = api_client.post("/api/v1/inbox/scan", json={"configuration_id": "rf-full",
                                                       "emails": [{"filename": "a.eml", "content_base64": _b64(raw)}]}).json()
    links = {lnk["url"]: lnk for lnk in scan["emails"][0]["links"]}
    assert links[PHISHY]["policy"] == "labelled" and links[PHISHY]["predicted_class"] == "benign"
    assert links["http://news.example/a"]["predicted_class"] == "phishing"
    assert scan["emails"][0]["verdict"] == "flagged"

    api_client.put("/api/v1/inbox/labels", json={"items": [{"url": PHISHY, "label": "none"}]})
    assert PHISHY not in api_client.get("/api/v1/inbox/labels").json()["labels"]


def test_training_needs_enough_labels(api_client):
    r = api_client.post("/api/v1/inbox/model")
    assert r.status_code == 409 and r.json()["code"] == "not_enough_labels"
    assert api_client.get("/api/v1/inbox/model").json()["status"] in ("idle", "complete", "failed")


def test_adapted_model_learns_labels_and_reports_held_out(trained):
    from ml.email_adapt import adapt, label_weight
    from ml.scoring import load_scorer

    cfg = trained["cfg"]
    safe = [f"https://news{i}.example/s/{'Ab9x' * 15}{i}?u={'Q' * 70}" for i in range(24)]
    phish = [f"http://secure-login{i}.example/verify/account.php" for i in range(6)]
    labels = [(u, 0) for u in safe] + [(u, 1) for u in phish] + [("bad url", 0)]
    rep = adapt(cfg, labels, log=lambda *_: None)
    assert rep["labels"] == {"safe": 24, "phishing": 6, "domains": 30, "unparseable_skipped": 1}
    assert rep["label_weight"] == label_weight(int((trained["df"]["partition"] == "train").sum()), 30)
    full = rep["models"]["rf-full-inbox"]
    h = full["held_out"]
    assert h["safe_flagged"]["before"]["n"] == 24 and h["phishing_detected"]["after"]["n"] == 6
    assert "rf-host-only-inbox" in rep["models"]
    models_dir = Path(cfg["paths"]["artifacts_dir"]) / "models"
    m = json.loads((models_dir / "rf-full-inbox" / "manifest.json").read_text())
    assert m["defense"]["adaptation"] == "inbox-1" and "http" not in json.dumps(m)
    assert load_scorer(models_dir, "rf-full-inbox").threshold > 0


def test_adapt_refuses_too_few_labels(trained):
    from ml.email_adapt import adapt

    with pytest.raises(ValueError):
        adapt(trained["cfg"], [("https://a.example/", 0)] * 5)


def test_label_proposals_summary_and_apply(tmp_path, monkeypatch):
    from backend.app import labels
    from ml import propose_labels as pl

    prop = {"rule": pl.RULE_VERSION, "emails_read": 10, "domains": {
        "shop.example": {"tranco_rank": 50, "emails": 3, "flagged_links": 4,
                         "proposed": ["https://shop.example/a/" + "x" * 50, "https://www.shop.example/b"]},
        "news.example": {"tranco_rank": 900, "emails": 1, "flagged_links": 1, "proposed": ["https://news.example/c"]}}}
    path = pl._proposals_path()
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(prop))
    s = pl.summary(prop)
    assert s["links_proposed_safe"] == 3 and "http" not in json.dumps(s)
    labels.set_labels([("https://www.shop.example/b", "phishing")])  # an existing label is never overwritten
    res = pl.apply({"news.example"})
    assert res["added_safe"] == 1 and res["totals"] == {"safe": 1, "phishing": 1}
