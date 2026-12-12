"""Blended URL model: the average of two views of the same link.

1. A Random Forest on the 50 lexical features, the domain's popularity
   (log10 of its Tranco rank; 7 means "not in the top million") and, from
   version 2, the randomness and brand features of ml.url_extras.
2. A logistic regression on character 3-5 grams of the URL text.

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


def popularity(url: ParsedURL, ranks: dict[str, int]) -> float:
    domain = registrable_domain(url.host, url.is_ip)
    rank = ranks.get(domain) if domain else None
    return math.log10(rank) if rank else UNRANKED


def numeric_rows(urls: list[ParsedURL], ranks: dict[str, int], extras: list | tuple = ()) -> np.ndarray:
    pop = np.array([[popularity(u, ranks)] for u in urls], dtype=np.float32).reshape(len(urls), 1)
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

    def __init__(self, forest, vectorizer, linear, ranks: dict[str, int], extras: list | tuple = ()):
        self.forest, self.vectorizer, self.linear, self.ranks = forest, vectorizer, linear, ranks
        self.extras = list(extras)

    @property
    def extra_names(self) -> list[str]:
        return [n for e in getattr(self, "extras", ()) for n in e.names]

    def score_urls(self, urls: list[ParsedURL]) -> np.ndarray:
        """Phishing score in [0, 1] for each URL."""
        if not urls:
            return np.zeros(0)
        extras = getattr(self, "extras", ())  # models saved before version 2 have none
        a = self.forest.predict_proba(numeric_rows(urls, self.ranks, extras))[:, 1]
        b = self.linear.predict_proba(self.vectorizer.transform([url_text(u) for u in urls]))[:, 1]
        return (a + b) / 2
