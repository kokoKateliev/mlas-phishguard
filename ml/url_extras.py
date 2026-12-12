"""Extra URL features for the blend (ml.blend), learned from the training rows.

Randomness: a character-bigram model of the words in legitimate training URLs
scores how word-like the domain label, subdomain parts and path parts are.
Generated names such as `zqlkf.com/press/qbvmhzeeva` score low.

    rl_word          bigram score of the registrable label (higher is more word-like)
    rl_vowel         vowel share of that label
    rl_cons_run      longest consonant run in that label
    rl_digits        digits in that label
    sub_min_word     lowest score of a subdomain part (0 if none)
    path_ntok        path and query parts of 5+ characters
    path_min_word    lowest score among them
    path_mean_word   their mean score
    path_mixcase     parts of 6+ characters that mix upper and lower case
    path_rand_share  share of parts scoring below the 5th percentile of legitimate words

Brands: names of popular sites (Tranco) that training phishing names outside its
own domain much more often than legitimate links do. Nothing is hand-listed.

    brand_elsewhere  brands in the subdomain, path or query, other than the site's own label
    brand_in_domain  the registrable label contains a brand but is not one (paypal-secure.com)
    brand_lookalike  the label is 1 edit (2 for 9+ characters) from a brand (paypa1.com)
    is_brand_domain  the label is itself a brand

TLD prior (blend version 3): how much more common the public suffix is among
training phishing than among the Tranco top million.

    tld_vs_tranco    log((phishing share + 0.001) / (Tranco share + 0.001)) of the suffix
"""

from __future__ import annotations

import hashlib
import math
import re
from collections import Counter

import numpy as np

from ml.groups import group_for_host, registrable_domain
from ml.parse import ParsedURL

_SPLIT = re.compile(r"[^A-Za-z0-9]+")
_TOKEN = re.compile(r"[a-z0-9]+")
_VOWELS = set("aeiou")


def _label(u: ParsedURL) -> tuple[str, str]:
    reg = registrable_domain(u.host, u.is_ip) or ""
    return (reg.split(".")[0] if reg else ""), reg


def _subdomain(u: ParsedURL, reg: str) -> str:
    if not reg:
        return "" if u.is_ip else u.host
    return u.host[: -len(reg)].strip(".") if u.host.endswith(reg) else ""


class BigramLM:
    """Add-one smoothed character bigrams; digits are folded to 0."""

    VOCAB = 40

    def __init__(self, tokens: list[str]):
        pairs: Counter = Counter()
        self.first: Counter = Counter()
        for t in tokens:
            s = self._wrap(t)
            for a, b in zip(s, s[1:], strict=False):
                pairs[a + b] += 1
                self.first[a] += 1
        self.logp = {k: math.log((v + 1) / (self.first[k[0]] + self.VOCAB)) for k, v in pairs.items()}

    @staticmethod
    def _wrap(t: str) -> str:
        return "^" + re.sub(r"\d", "0", t.lower()) + "$"

    def score(self, t: str) -> float:
        """Mean log-probability per bigram."""
        s = self._wrap(t)
        vals = [self.logp.get(a + b, -math.log(self.first.get(a, 0) + self.VOCAB)) for a, b in zip(s, s[1:], strict=False)]
        return sum(vals) / len(vals)


def _cons_run(t: str) -> int:
    best = cur = 0
    for ch in t.lower():
        cur = cur + 1 if ch.isalpha() and ch not in _VOWELS else 0
        best = max(best, cur)
    return best


class RandomnessFeatures:
    names = ("rl_word", "rl_vowel", "rl_cons_run", "rl_digits", "sub_min_word", "path_ntok", "path_min_word",
             "path_mean_word", "path_mixcase", "path_rand_share")

    def __init__(self, lm: BigramLM, cut: float):
        self.lm, self.cut = lm, cut

    @classmethod
    def fit(cls, urls: list[ParsedURL], y: np.ndarray) -> RandomnessFeatures:
        tokens = []
        for u, label in zip(urls[::3], y[::3], strict=True):  # a third of the rows is plenty
            if label == 0:
                tokens.append(_label(u)[0])
                tokens += [t for t in _SPLIT.split(u.path) if len(t) >= 5]
        tokens = [t for t in tokens if t]
        lm = BigramLM(tokens)
        long = [lm.score(t) for t in tokens[:200_000] if len(t) >= 5]
        return cls(lm, float(np.quantile(long, 0.05)) if long else -4.0)

    def __call__(self, u: ParsedURL) -> list[float]:
        lab, reg = _label(u)
        sub_toks = [t for t in _SPLIT.split(_subdomain(u, reg)) if len(t) >= 4 and t != "www"]
        ptoks = [t for t in _SPLIT.split(u.path + " " + u.query) if len(t) >= 5]
        pw = [self.lm.score(t) for t in ptoks]
        letters = [c for c in lab if c.isalpha()]
        return [
            self.lm.score(lab) if lab else 0.0,
            sum(c in _VOWELS for c in letters) / len(letters) if letters else 0.0,
            _cons_run(lab),
            sum(c.isdigit() for c in lab),
            min((self.lm.score(t) for t in sub_toks), default=0.0),
            len(ptoks),
            min(pw, default=0.0),
            float(np.mean(pw)) if pw else 0.0,
            sum(1 for t in ptoks if len(t) >= 6 and any(c.isupper() for c in t) and any(c.islower() for c in t)),
            sum(w < self.cut for w in pw) / len(pw) if pw else 0.0,
        ]


def _within(a: str, b: str, limit: int) -> bool:
    """Levenshtein(a, b) <= limit, stopping early."""
    if abs(len(a) - len(b)) > limit:
        return False
    prev = list(range(len(b) + 1))
    for i, ca in enumerate(a, 1):
        cur = [i] + [0] * len(b)
        for j, cb in enumerate(b, 1):
            cur[j] = min(prev[j] + 1, cur[j - 1] + 1, prev[j - 1] + (ca != cb))
        if min(cur) > limit:
            return False
        prev = cur
    return prev[-1] <= limit


def find_brands(urls: list[ParsedURL], y: np.ndarray, ranks: dict[str, int], *, top: int = 10_000,
                min_phish: int = 8, ratio: float = 4.0) -> list[str]:
    """Popular site names that training phishing uses outside its own domain."""
    cands = {d.split(".")[0] for d, r in ranks.items() if r <= top}
    cands = {c for c in cands if len(c) >= 4 and c.isalpha()}
    phish: Counter = Counter()
    legit: Counter = Counter()
    for u, label in zip(urls, y, strict=True):
        lab, reg = _label(u)
        outside = (_subdomain(u, reg) + " " + u.path + " " + u.query).lower()
        (phish if label else legit).update((set(_TOKEN.findall(outside)) & cands) - {lab})
    n_phish = int(np.sum(y)) or 1
    n_legit = (len(y) - n_phish) or 1
    return sorted(c for c in cands
                  if phish[c] >= min_phish and phish[c] / n_phish >= ratio * (legit[c] + 1) / n_legit)


class BrandFeatures:
    names = ("brand_elsewhere", "brand_in_domain", "brand_lookalike", "is_brand_domain")

    def __init__(self, brands: list[str]):
        self.brands = sorted(brands)
        self._set = set(brands)
        self._by_len: dict[int, list[str]] = {}
        for b in brands:
            self._by_len.setdefault(len(b), []).append(b)

    def __call__(self, u: ParsedURL) -> list[float]:
        lab, reg = _label(u)
        outside = (_subdomain(u, reg) + " " + u.path + " " + u.query).lower()
        elsewhere = len((set(_TOKEN.findall(outside)) & self._set) - {lab})
        own = lab in self._set
        in_domain = int(not own and any(b in lab for b in self.brands if len(b) >= 5))
        look = 0
        if lab and not own and len(lab) >= 5:
            lim = 1 if len(lab) < 9 else 2
            look = int(any(_within(lab, b, lim) for n in range(len(lab) - lim, len(lab) + lim + 1)
                           for b in self._by_len.get(n, ())))
        return [elsewhere, in_domain, look, int(own)]


def public_suffix(u: ParsedURL) -> str:
    if u.is_ip:
        return "<ip>"
    reg = registrable_domain(u.host, u.is_ip) or ""
    return reg.split(".", 1)[1] if "." in reg else u.host.rsplit(".", 1)[-1]


class TLDPrior:
    """Suffix phishing rate in training, relative to the suffix's share of popular sites.

    Measured against Tranco rather than against the training legitimate URLs: those come from a few sources and
    make common country suffixes (.de, .br, .ru) look like phishing."""

    names = ("tld_vs_tranco",)

    def __init__(self, table: dict[str, float], default: float):
        self.table, self.default = table, default

    @classmethod
    def fit(cls, urls: list[ParsedURL], y: np.ndarray, ranks: dict[str, int], a: float = 1e-3) -> TLDPrior:
        phish = Counter(public_suffix(u) for u, label in zip(urls, y, strict=True) if label)
        n = sum(phish.values()) or 1
        tranco = Counter(d.split(".", 1)[1] if "." in d else d for d in ranks)
        m = sum(tranco.values()) or 1
        table = {s: math.log((phish[s] / n + a) / (tranco[s] / m + a)) for s in set(phish) | set(tranco)}
        return cls(table, 0.0)

    def __call__(self, u: ParsedURL) -> list[float]:
        return [self.table.get(public_suffix(u), self.default)]

    @staticmethod
    def out_of_fold(urls: list[ParsedURL], y: np.ndarray, ranks: dict[str, int], folds: int = 5) -> np.ndarray:
        """Training-row values from priors fitted without the row's site, so the forest never sees its own label."""
        fold = np.array([int(hashlib.sha256(group_for_host(u.host, u.is_ip, True).encode()).hexdigest(), 16) % folds
                         for u in urls])
        y = np.asarray(y)
        out = np.zeros(len(urls), dtype=np.float32)
        for f in range(folds):
            idx = np.where(fold != f)[0]
            prior = TLDPrior.fit([urls[i] for i in idx], y[idx], ranks)
            for i in np.where(fold == f)[0]:
                out[i] = prior(urls[i])[0]
        return out


def fit_extras(urls: list[ParsedURL], y: np.ndarray, ranks: dict[str, int], tld_prior: bool = False) -> list:
    """The extractors, fitted on training rows only (the TLD prior from blend version 3)."""
    extras = [RandomnessFeatures.fit(urls, y), BrandFeatures(find_brands(urls, y, ranks))]
    if tld_prior:
        extras.append(TLDPrior.fit(urls, y, ranks))
    return extras


def extra_matrix(urls: list[ParsedURL], extras: list) -> np.ndarray:
    return np.array([[v for e in extras for v in e(u)] for u in urls], dtype=np.float32).reshape(len(urls), -1)
