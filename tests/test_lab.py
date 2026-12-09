import json
import socket
import threading

import numpy as np
import pytest

from ml import lab as core
from ml import lab_fixtures
from ml.config import REPO_ROOT, load_config


@pytest.fixture(scope="module")
def cfg():
    return load_config(None)


class Const:
    def __init__(self, cid="const", value=0.9, threshold=0.5):
        self.configuration_id = cid
        self.value = value
        self.threshold = threshold
        self.calls = 0

    def score_many(self, urls):
        self.calls += 1
        return np.full(len(urls), self.value)


class Keyword:
    """Flags URLs whose path contains 'login'; anything else is benign."""
    configuration_id, threshold = "kw", 0.5

    def score_many(self, urls):
        return np.array([0.9 if "login" in u.path.lower() else 0.1 for u in urls])


def test_committed_suites_are_reproducible(tmp_path, monkeypatch):
    monkeypatch.setattr(lab_fixtures, "OUT", tmp_path)
    for sid in lab_fixtures.generate():
        assert (tmp_path / f"{sid}.json").read_bytes() == (REPO_ROOT / "fixtures" / "lab" / f"{sid}.json").read_bytes()


@pytest.mark.parametrize("sid", ["lexical-structure-v1", "keyword-dependence-v1", "parser-normalization-v1"])
def test_suites_reserved_budgeted_and_partitioned(cfg, sid):
    s = core.load_suite(cfg, sid)
    assert s["synthetic"] is True
    core.check_budget(s, cfg["lab"]["budget"])
    fams = {"eval": set(), "augment": set()}
    for f in s["fixtures"]:
        fams[f["partition"]].add(f["family"])
        for u in [f["url"], *(v["url"] for v in f["variants"])]:
            p, why = core.validate(u)
            assert p is not None, (u, why)
    assert fams["eval"] and fams["augment"] and not fams["eval"] & fams["augment"]
    assert "zentrabank" in json.dumps(s) or sid != "keyword-dependence-v1"


def test_unknown_suite_is_refused_before_any_path_is_built(cfg):
    with pytest.raises(core.LabError):
        core.suite_file(cfg, "../../etc/passwd")


def test_validity_rule():
    assert core.validate("https://a.example/x")[0] is not None
    assert core.validate("https://a.example.com/x")[1] == "NOT_RESERVED_DOMAIN"
    assert core.validate("a.example/x")[1] == "MISSING_SCHEME"
    assert core.validate("https://192.0.2.1/x")[1] == "NOT_RESERVED_DOMAIN"


def test_budget_rejected_before_scoring(cfg):
    s = core.load_suite(cfg, "lexical-structure-v1")
    m = Const()
    with pytest.raises(core.LabBudgetError):
        core.run_suite(s, [m], budget={"max_originals": 10, "max_variants_per_original": 5}, deadline_s=30)
    with pytest.raises(core.LabBudgetError):
        core.run_suite(s, [m], budget={"max_originals": 100, "max_variants_per_original": 2}, deadline_s=30)
    assert m.calls == 0


def test_deadline_marks_run_incomplete_and_not_comparable(cfg):
    s = core.load_suite(cfg, "lexical-structure-v1")
    ticks = iter(range(0, 10_000, 100))
    r = core.run_suite(s, [Const()], budget=cfg["lab"]["budget"], deadline_s=30, clock=lambda: next(ticks))
    assert r["status"] == "incomplete"
    assert r["comparable"] is False
    assert 0 < r["originals_evaluated"] < len(core.eval_fixtures(s))
    assert "Deadline" in r["incomplete_reason"]


def test_constant_model_has_no_flips_or_violations(cfg):
    s = core.load_suite(cfg, "parser-normalization-v1")
    r = core.run_suite(s, [Const()], budget=cfg["lab"]["budget"], deadline_s=30)
    m = r["models"][0]
    assert r["status"] == "complete"
    assert r["banner"] == core.BANNER
    assert m["flip_rate"]["value"] == 0
    assert m["asr"]["value"]["value"] == 0
    assert m["invariance"]["violations"] == 0
    assert m["invariance"]["checked"] == m["variants"]
    assert m["query_count"] == r["originals_evaluated"] + r["variants_valid"]


def test_asr_is_na_when_nothing_is_detected(cfg):
    s = core.load_suite(cfg, "lexical-structure-v1")
    m = core.run_suite(s, [Const(value=0.1)], budget=cfg["lab"]["budget"], deadline_s=30)["models"][0]
    assert m["asr"]["eligible"] == 0
    assert m["asr"]["value"]["value"] is None
    assert m["asr"]["value"]["reason"]


def test_keyword_model_is_evaded_by_synonyms(cfg):
    s = core.load_suite(cfg, "keyword-dependence-v1")
    m = core.run_suite(s, [Keyword()], budget=cfg["lab"]["budget"], deadline_s=30)["models"][0]
    per = {t["transform"]: t for t in m["per_transform"]}
    assert per["synonym_path"]["evasions"] == per["synonym_path"]["eligible"] > 0
    assert per["uppercase_keywords"]["evasions"] == 0  # the stub lowercases, like the feature extractor


# Defenses and lab API endpoints

@pytest.fixture(scope="module")
def defended(trained):
    from ml.defenses import train_defenses
    return {**trained, "defenses": train_defenses(trained["cfg"])}


def test_defense_manifests_record_normalization_and_augmentation(defended):
    d = defended["defenses"]
    assert set(d) == {"lr-norm", "rf-norm", "lr-aug", "rf-aug"}
    assert d["lr-norm"]["normalization"] == "norm-1"
    assert d["lr-norm"]["defense"]["kind"] == "normalization"
    aug = d["rf-aug"]["defense"]
    assert aug["kind"] == "augmentation"
    assert aug["source_partition"] == "augment"
    assert aug["ratio"] in defended["cfg"]["lab"]["defenses"]["augmentation"]["ratios"]
    assert d["rf-aug"]["training"]["synthetic_rows"] == aug["rows_added"] > 0
    assert all(not m["test_partition_used"] for m in d.values())


def test_norm_model_scores_equivalent_urls_identically(defended):
    from pathlib import Path

    from ml.parse import parse_url
    from ml.scoring import load_scorer
    sc = load_scorer(Path(defended["cfg"]["paths"]["artifacts_dir"]) / "models", "lr-norm")
    a, b = sc.score_many([parse_url("https://a.example/%6Cogin//x/"), parse_url("https://a.example/login/x")])
    assert a == b


@pytest.fixture()
def lab_client(defended, api_client):
    return api_client


def _no_network(monkeypatch):
    def boom(*a, **k):
        raise AssertionError("network access attempted")
    monkeypatch.setattr(socket, "getaddrinfo", boom)
    monkeypatch.setattr(socket.socket, "connect", boom)


def test_api_lab_run_offline(lab_client, monkeypatch):
    from backend.app import models
    models.registry.reload()
    _no_network(monkeypatch)
    suites = lab_client.get("/api/v1/lab/suites").json()
    assert [s["suite_id"] for s in suites["suites"]] == ["lexical-structure-v1", "keyword-dependence-v1", "parser-normalization-v1"]
    infos = {m["configuration_id"]: m for m in lab_client.get("/api/v1/models").json()["models"]}
    assert infos["lr-norm"]["defense"] == "normalization"
    assert infos["lr-norm"]["normalization"] == "norm-1"
    r = lab_client.post("/api/v1/lab/runs", json={"suite_id": "parser-normalization-v1", "configuration_ids": ["lr-full", "lr-norm"]})
    assert r.status_code == 200, r.text
    body = r.json()
    assert body["kind"] == "api"
    assert body["synthetic"] is True
    assert body["status"] == "complete"
    norm = next(m for m in body["models"] if m["configuration_id"] == "lr-norm")
    assert norm["invariance"]["violations"] == 0
    assert lab_client.get(f"/api/v1/lab/runs/{body['run_id']}").status_code == 200
    assert body["run_id"] in [x["run_id"] for x in lab_client.get("/api/v1/lab/runs").json()["runs"]]


def test_api_lab_errors(lab_client, monkeypatch):
    from backend.app import lab
    ok = {"suite_id": "lexical-structure-v1", "configuration_ids": ["lr-full"]}
    assert lab_client.post("/api/v1/lab/runs", json={**ok, "suite_id": "nope"}).status_code == 404
    assert lab_client.post("/api/v1/lab/runs", json={**ok, "configuration_ids": ["nope"]}).status_code == 404
    assert lab_client.post("/api/v1/lab/runs", json={**ok, "configuration_ids": ["lr-full", "lr-full"]}).status_code == 422
    assert lab_client.post("/api/v1/lab/runs", json={**ok, "configuration_ids": []}).status_code == 422
    assert lab_client.get("/api/v1/lab/runs/../../x").status_code == 404
    assert lab_client.get("/api/v1/lab/runs/lab-20990101T000000Z-abcdef").status_code == 404
    monkeypatch.setenv("PHISHGUARD_UNAVAILABLE_MODELS", "lr-full")
    assert lab_client.post("/api/v1/lab/runs", json=ok).status_code == 503
    monkeypatch.delenv("PHISHGUARD_UNAVAILABLE_MODELS")
    # one active run at a time
    assert lab._active.acquire(blocking=False)
    try:
        r = lab_client.post("/api/v1/lab/runs", json=ok)
        assert r.status_code == 409 and r.json()["code"] == "lab_busy"
    finally:
        lab._active.release()
    # deadline: saved as incomplete, reported as 504, excluded from comparisons
    monkeypatch.setenv("PHISHGUARD_LAB_DEADLINE_S", "0")
    r = lab_client.post("/api/v1/lab/runs", json=ok)
    assert r.status_code == 504
    assert r.json()["code"] == "lab_timeout"
    run_id = r.json()["message"].split("saved as ")[1].split(" ")[0]
    saved = lab_client.get(f"/api/v1/lab/runs/{run_id}").json()
    assert saved["status"] == "incomplete"
    assert saved["comparable"] is False
    assert isinstance(threading.Lock(), type(lab._active))
    assert not lab._active.locked()


def test_api_lab_summary_404_without_summary(lab_client):
    r = lab_client.get("/api/v1/lab/summary")
    assert r.status_code == 404
    assert "make lab" in r.json()["message"]
