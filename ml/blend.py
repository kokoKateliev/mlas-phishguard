"""Blended URL model: the average of two views of the same link.

1. A Random Forest on the 50 lexical features, the domain's popularity
   (log10 of its Tranco rank; 7 means "not in the top million") and, from
   version 2, the randomness and brand features of ml.url_extras.
2. A logistic regression on character 3-5 grams of the URL text.

Version 3 averages the two halves' log-odds instead of their probabilities,
looks popularity up for the tenant on shared hosting (x.blogspot.com is its
own site, not blogspot.com) and adds the TLD prior of ml.url_extras.

Unlike the other models it needs the parsed URL, not only the feature row, so
it exposes `score_urls`. Trained by ml.train_blend.
"""

from __future__ import annotations

import math

import numpy as np

from ml.features import matrix
from ml.groups import registrable_domain
from ml.parse import ParsedURL, strip_www
from ml.url_extras import extra_matrix

UNRANKED = 7.0


def popularity(url: ParsedURL, ranks: dict[str, int], private: bool = False) -> float:
    domain = registrable_domain(url.host, url.is_ip, private)
    rank = ranks.get(domain) if domain else None
    return math.log10(rank) if rank else UNRANKED


def numeric_rows(urls: list[ParsedURL], ranks: dict[str, int], extras: list | tuple = (),
                 private: bool = False) -> np.ndarray:
    pop = np.array([[popularity(u, ranks, private)] for u in urls], dtype=np.float32).reshape(len(urls), 1)
    parts = [matrix(urls).astype(np.float32), pop]
    if extras:
        parts.append(extra_matrix(urls, list(extras)))
    return np.hstack(parts)


def url_text(url: ParsedURL) -> str:
    """Scheme and a leading "www." are left out, as in the lexical features."""
    query = f"?{url.query}" if url.query else ""
    return (strip_www(url.host, url.is_ip) + url.path + query).lower()[:300]


class BlendModel:
    classes_ = np.array([0, 1])

    def __init__(self, forest, vectorizer, linear, ranks: dict[str, int], extras: list | tuple = (),
                 combine: str = "mean", private_popularity: bool = False):
        self.forest, self.vectorizer, self.linear, self.ranks = forest, vectorizer, linear, ranks
        self.extras = list(extras)
        self.combine, self.private_popularity = combine, private_popularity

    def numeric(self, urls: list[ParsedURL]) -> np.ndarray:
        """The Random Forest's input rows (older saved models lack the version-2/3 attributes)."""
        return numeric_rows(urls, self.ranks, getattr(self, "extras", ()), getattr(self, "private_popularity", False))

    @property
    def extra_names(self) -> list[str]:
        return [n for e in getattr(self, "extras", ()) for n in e.names]

    def score_urls(self, urls: list[ParsedURL]) -> np.ndarray:
        """Phishing score in [0, 1] for each URL."""
        if not urls:
            return np.zeros(0)
        a = self.forest.predict_proba(self.numeric(urls))[:, 1]
        b = self.linear.predict_proba(self.vectorizer.transform([url_text(u) for u in urls]))[:, 1]
        if getattr(self, "combine", "mean") == "logit":
            a, b = np.clip(a, 1e-6, 1 - 1e-6), np.clip(b, 1e-6, 1 - 1e-6)
            z = (np.log(a / (1 - a)) + np.log(b / (1 - b))) / 2
            return 1 / (1 + np.exp(-z))
        return (a + b) / 2
