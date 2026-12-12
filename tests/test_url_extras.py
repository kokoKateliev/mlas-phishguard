"""Randomness and brand features used by the blend (ml.url_extras)."""

import numpy as np

from ml.parse import parse_url
from ml.url_extras import BrandFeatures, RandomnessFeatures, find_brands, fit_extras

WORDS = ["information", "national", "research", "university", "community", "football", "station", "library",
         "history", "science", "museum", "journal", "archive", "network", "festival", "company", "official",
         "products", "weather", "language", "council", "children", "medicine", "insurance", "travel"]


def _legit():
    return [parse_url(f"https://{a}{b}.org/{c}/{d}-{a}") for a in WORDS for b, c, d in zip(WORDS, WORDS[3:], WORDS[7:], strict=False)]


def _feats(rf, url):
    return dict(zip(rf.names, rf(parse_url(url)), strict=True))


def test_random_names_score_lower_than_words():
    urls = _legit()
    rf = RandomnessFeatures.fit(urls, np.zeros(len(urls), dtype=int))
    word = _feats(rf, "https://museumlibrary.org/history/national-archive")
    rand = _feats(rf, "https://zqlkfx.com/press/qbvmhzeevawq")
    assert rand["rl_word"] < word["rl_word"]
    assert rand["rl_cons_run"] > word["rl_cons_run"]
    assert rand["path_min_word"] < word["path_min_word"]
    assert rand["path_rand_share"] > word["path_rand_share"]
    assert len(rf(parse_url("http://192.168.0.1/"))) == len(rf.names)


def test_brands_come_from_training_phishing():
    ranks = {"paypal.com": 5, "wikipedia.org": 10, "example.com": 20}
    phish = [parse_url(f"http://paypal.login{i}.test/verify") for i in range(10)]
    legit = [parse_url(f"https://site{i}.org/wikipedia-notes") for i in range(10)]
    brands = find_brands(phish + legit, np.array([1] * 10 + [0] * 10), ranks)
    assert brands == ["paypal"]


def test_brand_features():
    bf = BrandFeatures(["paypal", "kuronekoyamato"])
    names = bf.names

    def f(url):
        return dict(zip(names, bf(parse_url(url)), strict=True))

    assert f("https://kuronekoyamato.abcd.cn/")["brand_elsewhere"] == 1
    assert f("https://paypal-secure-login.com/")["brand_in_domain"] == 1
    assert f("https://paypa1.com/")["brand_lookalike"] == 1
    own = f("https://www.paypal.com/signin")
    assert own["is_brand_domain"] == 1 and own["brand_lookalike"] == 0 and own["brand_elsewhere"] == 0


def test_fit_extras_without_ranks_still_gives_fixed_width_rows():
    urls = _legit()
    extras = fit_extras(urls, np.zeros(len(urls), dtype=int), {})
    assert extras[1].brands == []
    assert len([v for e in extras for v in e(urls[0])]) == 14
