"""The blended model trains, saves, and is served through the normal loader."""

import numpy as np

from backend.app.models import _load_one
from ml.blend import UNRANKED, popularity
from ml.parse import parse_url
from ml.train_blend import fit, save


def _urls():
    legit = [parse_url(f"https://www.site{i}.com/docs/page-{i}") for i in range(40)]
    phish = [parse_url(f"http://secure-login{i}.example.test/verify/account.php?id={i}") for i in range(40)]
    return legit + phish, np.array([0] * 40 + [1] * 40)


def test_popularity_uses_the_registrable_domain():
    ranks = {"example.com": 100}
    assert popularity(parse_url("https://a.b.example.com/x"), ranks) == 2.0
    assert popularity(parse_url("https://unknown.test/"), ranks) == UNRANKED


def test_blend_round_trip_through_the_server_loader(tmp_path):
    urls, y = _urls()
    model = fit(urls, y, {}, trees=10, min_df=1)
    scores = model.score_urls(urls)
    out = tmp_path / "blend"
    save(model, out, y, scores, 0.01, {})
    served = _load_one(out / "manifest.json")
    assert served.available, served.unavailable_reason
    assert served.family == "blend"
    assert np.allclose(served.score_many(urls), scores)
    score, feats = served.score(urls[-1])
    assert abs(score - scores[-1]) < 1e-9 and "host_len" in feats
    assert scores[y == 1].mean() > scores[y == 0].mean()
    assert "rl_word" in served.estimator.extra_names


def test_calibrated_threshold_is_served(tmp_path):
    from backend.app.models import _load_one
    from ml.train_blend import calibration_threshold

    urls, y = _urls()
    model = fit(urls, y, {}, trees=10, min_df=1)
    t = calibration_threshold(model, urls[:40])
    out = tmp_path / "blend"
    m = save(model, out, y, model.score_urls(urls), 0.01, {}, {"target": 0.01, "threshold": t, "links": 40})
    assert m["threshold"] == t and m["threshold_rule"].startswith("flags_1pct")
    served = _load_one(out / "manifest.json")
    assert served.threshold == t and served.threshold_low_fpr >= t


def test_models_saved_without_extras_still_score():
    urls, y = _urls()
    model = fit(urls, y, {}, trees=10, min_df=1, extras=False)
    del model.extras  # as unpickled from a version-1 file
    assert model.score_urls(urls[:3]).shape == (3,)


def test_blend_v2_explanations_cover_the_extra_features(tmp_path):
    from backend.app.models import _load_one

    urls, y = _urls()
    model = fit(urls, y, {}, trees=10, min_df=1)
    out = tmp_path / "blend"
    save(model, out, y, model.score_urls(urls), 0.01, {})
    reasons, note = _load_one(out / "manifest.json").explain(parse_url("http://qzxkvbw.example.test/xJkQpWzr/"))
    assert note and isinstance(reasons, list)


def test_extra_feature_sentences():
    from ml.explain import sentence

    u = parse_url("https://paypa1.com/xQwErTyU")
    assert "brand" in sentence("brand_lookalike", 1, u)
    assert "real words" in sentence("rl_word", -4.5, u)
    assert sentence("rl_word", -2.0, u) is None


def test_blend_v3_logit_average_and_tenant_popularity():
    from ml.blend import popularity

    ranks = {"blogspot.com": 30}
    tenant = parse_url("https://instagramlogin68.blogspot.com/")
    assert popularity(tenant, ranks) < 2 and popularity(tenant, ranks, private=True) == UNRANKED
    urls, y = _urls()
    v3 = fit(urls, y, ranks, trees=10, min_df=1)
    assert v3.combine == "logit" and v3.private_popularity and v3.extra_names[-1] == "tld_vs_tranco"
    s = v3.score_urls(urls)
    assert ((s >= 0) & (s <= 1)).all() and s[y == 1].mean() > s[y == 0].mean()
    v2 = fit(urls, y, ranks, trees=10, min_df=1, version=2)
    assert v2.combine == "mean" and "tld_vs_tranco" not in v2.extra_names
    del v2.combine, v2.private_popularity  # as unpickled from a version-2 file
    assert v2.score_urls(urls[:2]).shape == (2,)


def test_tranco_csv_and_fingerprint(tmp_path):
    from ml.train_blend import fingerprint, load_ranks

    f = tmp_path / "tranco.csv"
    f.write_bytes(b"1,google.com\n2,example.org\n")
    assert load_ranks(f) == {"google.com": 1, "example.org": 2}
    s = np.array([0.1234567, 0.5])
    assert fingerprint(s) == fingerprint(s + 1e-9) != fingerprint(s + 1e-3)
