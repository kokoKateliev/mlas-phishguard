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
