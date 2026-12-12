"""Why did the model flag this link? Per-feature contributions (SHAP) turned into plain sentences.

Explanation version "explain-1". Everything runs locally on the feature row
the model already scored; nothing is sent anywhere.

  - Random Forest: exact TreeSHAP (shap.TreeExplainer, path-dependent). The
    contributions are in probability units and add up to the score minus the
    forest's average score on its training data.
  - Logistic Regression (StandardScaler + LR): coef * standardized value. With
    the scaler's training mean as the baseline this is the exact linear SHAP
    value, in log-odds units.
  - Blend: the Random Forest half is explained with TreeSHAP. The character
    n-gram half is not broken down, and the result says so.

Only features that pushed the score towards phishing become reasons; the
largest come first. A sentence states the URL fact the feature measured (for
example "The domain name contains 3 hyphens"). It says what the model weighed,
not that the fact is suspicious on its own.
"""

from __future__ import annotations

import logging
import threading
import weakref
from dataclasses import dataclass

import numpy as np

from ml.features import _KEYWORD_RE, FEATURE_TAGS
from ml.groups import registrable_domain
from ml.parse import ParsedURL, strip_www
from ml.popularity import POP_FEATURE, UNLISTED

log = logging.getLogger("phishguard.explain")

EXPLAIN_VERSION = "explain-1"
TOP_K = 3

_explainers: weakref.WeakKeyDictionary = weakref.WeakKeyDictionary()
_lock = threading.Lock()


@dataclass
class Contribution:
    feature: str
    value: float
    weight: float  # SHAP value towards phishing (probability units for forests, log-odds for LR)
    text: str


# ------------------------------------------------------------------ SHAP values

def _tree_explainer(forest):
    with _lock:
        ex = _explainers.get(forest)
        if ex is None:
            import shap  # imported lazily: only needed when a link is explained

            ex = shap.TreeExplainer(forest)
            _explainers[forest] = ex
        return ex


def _forest_shap(forest, x: np.ndarray, positive_index: int = 1) -> np.ndarray:
    vals = _tree_explainer(forest).shap_values(x.reshape(1, -1), check_additivity=False)
    vals = np.asarray(vals[positive_index] if isinstance(vals, list) else vals)
    if vals.ndim == 3:  # (rows, features, classes)
        vals = vals[..., positive_index]
    return vals.reshape(-1)


def _linear_shap(pipeline, x: np.ndarray, positive_index: int = 1) -> np.ndarray:
    steps = dict(pipeline.steps)
    clf = steps["clf"]
    scaler = steps.get("scale")
    z = scaler.transform(x.reshape(1, -1))[0] if scaler is not None else x
    coef = clf.coef_[0] if positive_index == 1 else -clf.coef_[0]
    return coef * z


def shap_values(estimator, names: list[str], row: dict[str, float], positive_index: int = 1) -> dict[str, float]:
    """name -> SHAP value towards the phishing class. Raises ValueError for estimators it cannot explain."""
    x = np.array([row[n] for n in names], dtype=np.float64)
    if hasattr(estimator, "estimators_") and hasattr(estimator, "n_features_in_"):
        vals = _forest_shap(estimator, x, positive_index)
    elif hasattr(estimator, "steps") and hasattr(dict(estimator.steps).get("clf"), "coef_"):
        vals = _linear_shap(estimator, x, positive_index)
    else:
        raise ValueError(f"cannot explain {type(estimator).__name__}")
    return dict(zip(names, (float(v) for v in vals), strict=True))


# ----------------------------------------------------------------- sentences

_PART = {"host": "domain name", "path": "path (after the domain)", "query": "query string (after ?)"}


def _part_text(url: ParsedURL, comp: str) -> str:
    return {"host": strip_www(url.host, url.is_ip), "path": url.path, "query": url.query}[comp]


def _n(v: float) -> int:
    return int(round(v))


def _plural(n: int, one: str, many: str | None = None) -> str:
    return f"{n} {one if n == 1 else (many or one + 's')}"


def _site_label(url: ParsedURL) -> str:
    reg = registrable_domain(url.host, url.is_ip) or url.host
    return reg.split(".")[0]


# The blend's extra features (ml.url_extras). Word scores are mean log-probabilities: about -2 is word-like, -4 random.
_EXTRA_SENTENCES = {
    "rl_word": lambda v, n, u: f"The site name \"{_site_label(u)}\" does not look like real words." if v < -3.2 else None,
    "rl_vowel": lambda v, n, u: f"The site name \"{_site_label(u)}\" has unusually few vowels." if 0 < v < 0.2 else None,
    "rl_cons_run": lambda v, n, u: f"The site name has {n} consonants in a row." if n >= 5 else None,
    "rl_digits": lambda v, n, u: f"The site name contains {_plural(n, 'digit')}." if n else None,
    "sub_min_word": lambda v, n, u: "A subdomain looks like random characters." if v < -3.2 else None,
    "path_ntok": lambda v, n, u: None,
    "path_min_word": lambda v, n, u: "Part of the path looks like random characters." if v < -3.2 else None,
    "path_mean_word": lambda v, n, u: "The path is made of random-looking strings." if v < -3.0 else None,
    "path_mixcase": lambda v, n, u: "The path contains a random-looking code in mixed upper and lower case." if n else None,
    "path_rand_share": lambda v, n, u: f"{v:.0%} of the path's words look randomly generated." if v >= 0.5 else None,
    "brand_elsewhere": lambda v, n, u: ("A well-known brand name appears in the link, but the site is not that brand's own."
                                        if n else None),
    "brand_in_domain": lambda v, n, u: (f"The site name \"{_site_label(u)}\" contains a well-known brand name "
                                        "but is not that brand's site." if n else None),
    "brand_lookalike": lambda v, n, u: (f"The site name \"{_site_label(u)}\" is one or two letters away from a well-known brand."
                                        if n else None),
    "is_brand_domain": lambda v, n, u: None,
    "tld_vs_tranco": lambda v, n, u: ("The domain ending is used far more often by phishing than by popular websites."
                                      if v >= 1.0 else None),
}


def sentence(name: str, v: float, url: ParsedURL) -> str | None:
    """A plain sentence for one feature value, or None when the value is not worth stating (for example "0 hyphens")."""
    n = _n(v)
    if name == POP_FEATURE:
        if v >= UNLISTED:
            return "The domain is not on the list of the top million most visited websites."
        return f"The domain ranks about #{10 ** v:,.0f} among popular websites."
    if name.startswith("host_reg_label") or name == "host_shared_platform":
        reg = registrable_domain(url.host, url.is_ip, private=True) or url.host
        label = reg.split(".")[0]
        return {
            "host_shared_platform": f"The link is on a shared hosting platform ({reg}) where anyone can create a site." if n else None,
            "host_reg_label_len": f"The site name \"{label}\" is {_plural(n, 'character')} long." if n else None,
            "host_reg_label_entropy": f"The site name \"{label}\" looks random." if v >= 3.0 else None,
            "host_reg_label_digit_ratio": f"{v:.0%} of the site name \"{label}\" is digits." if v > 0 else None,
            "host_reg_label_hyphens": f"The site name \"{label}\" contains {_plural(n, 'hyphen')}." if n else None,
        }.get(name)
    if name in _EXTRA_SENTENCES:
        return _EXTRA_SENTENCES[name](v, n, url)
    fixed = {
        "host_len": f"The domain name is {_plural(n, 'character')} long.",
        "host_labels": f"The domain name has {_plural(n, 'dot-separated part')}.",
        "host_subdomain_depth": f"There {'is' if n == 1 else 'are'} {_plural(n, 'subdomain level')} in front of the real domain." if n else None,
        "host_max_label_len": f"One part of the domain name is {_plural(n, 'character')} long." if n else None,
        "host_hyphens": f"The domain name contains {_plural(n, 'hyphen')}." if n else None,
        "host_is_ip": "The link points to a raw IP address instead of a domain name." if n else None,
        "host_explicit_port": f"The link uses a non-standard port ({url.port})." if n else None,
        "host_punycode": "The domain name uses international characters (punycode), which can imitate other letters." if n else None,
        "path_len": f"The path after the domain is {_plural(n, 'character')} long." if n else "The link has no path after the domain.",
        "path_depth": f"The path has {_plural(n, 'folder level')}." if n else None,
        "path_max_segment_len": f"One part of the path is {_plural(n, 'character')} long." if n else None,
        "path_has_file_ext": "The path ends in a file or script name (such as .php or .html)." if n else None,
        "path_double_slash": "The path contains a double slash (//)." if n else None,
        "path_at_sign": "The path contains an @ sign, which can disguise where a link goes." if n else None,
        "query_len": f"The query string (after ?) is {_plural(n, 'character')} long." if n else None,
        "query_params": f"The link carries {_plural(n, 'query parameter')}." if n else None,
        "query_max_value_len": f"A query value is {_plural(n, 'character')} long." if n else None,
        "query_has_url": "The query string contains another web address (a redirect)." if n else None,
    }
    if name in fixed:
        return fixed[name]
    comp, _ = FEATURE_TAGS.get(name, (name.split("_", 1)[0], ""))
    part = _PART.get(comp, comp)
    suffix = name.split("_", 1)[1]
    if suffix == "keywords":
        words = sorted(set(_KEYWORD_RE.findall(_part_text(url, comp).lower())))
        return (f"The {part} contains account or sign-in words: {', '.join(words)}." if words
                else f"The {part} contains {_plural(n, 'account or sign-in word')}.") if n else None
    if suffix == "entropy":
        return f"The {part} looks random ({v:.1f} bits of entropy per character)." if v >= 3.0 else None
    return {
        "digits": f"The {part} contains {_plural(n, 'digit')}." if n else None,
        "letters": f"The {part} contains {_plural(n, 'letter')}." if n else None,
        "special": f"The {part} contains {_plural(n, 'symbol')} (such as - . _ = &)." if n else None,
        "digit_ratio": f"{v:.0%} of the {part} is digits." if v > 0 else None,
        "special_ratio": f"{v:.0%} of the {part} is symbols." if v > 0 else None,
        "upper": f"The {part} contains {_plural(n, 'capital letter')}." if n else None,
        "pct_encoded": f"The {part} contains {_plural(n, 'percent-encoded character')} (%xx), which can hide text." if n else None,
    }.get(suffix)


def top_reasons(contrib: dict[str, float], row: dict[str, float], url: ParsedURL, k: int = TOP_K) -> list[Contribution]:
    """The k features that pushed the score most towards phishing, with a sentence each."""
    out: list[Contribution] = []
    for name, w in sorted(contrib.items(), key=lambda kv: -kv[1]):
        if w <= 0 or len(out) >= k:
            break
        text = sentence(name, row[name], url)
        if text:
            out.append(Contribution(name, float(row[name]), round(w, 6), text))
    return out


def explain(estimator, names: list[str], row: dict[str, float], url: ParsedURL, positive_index: int = 1,
            k: int = TOP_K) -> list[Contribution]:
    """Top reasons for one scored link; [] when the estimator cannot be explained."""
    try:
        contrib = shap_values(estimator, names, row, positive_index)
    except Exception as exc:  # an explanation must never break scoring
        log.warning("explanation failed: %s", type(exc).__name__)
        return []
    return top_reasons(contrib, row, url, k)
