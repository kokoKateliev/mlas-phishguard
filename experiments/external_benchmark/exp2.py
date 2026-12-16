"""Round 2: ideas on top of V5, scored on the dev half only (final half once, at the end).

    python exp2.py prep                 # cache V5 parts (numeric matrices, n-gram model)
    python exp2.py run W0 W1 ...        # variants (see VARIANTS)
    python exp2.py final W..            # final half, run once
Extra training data files can be added via EXTRA_PHISH / EXTRA_LEGIT (list of (path, per_site, limit)).
"""
import math
import re
import sys
import time
from collections import Counter
from pathlib import Path
from urllib.parse import parse_qsl, unquote

import joblib
import numpy as np

sys.path.insert(0, str(Path(__file__).resolve().parent))
import bench  # noqa: E402
import exp  # noqa: E402
from ml.blend import numeric_rows, url_text  # noqa: E402
from ml.groups import registrable_domain  # noqa: E402
from ml.parse import try_parse, strip_www  # noqa: E402
from ml.url_extras import fit_extras, extra_matrix  # noqa: E402

C2 = bench.SC / "exp2"
C2.mkdir(exist_ok=True)
T0 = time.time()


def log(m):
    print(f"[{time.time() - T0:6.0f}s] {m}", flush=True)


X2 = Path(__file__).resolve().parents[2] / "data" / "scratch" / "external2"
EXTRA = {  # name -> (path, label, per_site, limit)
    "pp_phish": (X2 / "phreshphish/phish.txt", 1, 4, 80_000),
    "pp_legit": (X2 / "phreshphish/benign.txt", 0, 10, 80_000),
    "fresh": (X2 / "fresh_phish.txt", 1, 3, 5_000),
    "gdelt": (X2 / "gdelt/urls.txt", 0, 10, 40_000),
}
DATASETS = {  # prep tag -> extra sources
    "base": [],
    "D1": ["pp_phish", "pp_legit"],
    "D2": ["pp_phish", "pp_legit", "fresh"],
    "D3": ["gdelt"],
    "D4": ["pp_phish", "pp_legit", "fresh", "gdelt"],
}


def extra_rows(name, excluded, known):
    path, label, per, limit = EXTRA[name]
    out, cnt = [], Counter()
    lines = bench.lines(Path(path))
    rng = np.random.default_rng(3)
    for i in rng.permutation(len(lines)):
        u = try_parse(lines[i])[0]
        if u is None or u.normalized_key in known:
            continue
        s = bench.site(u)
        if s in excluded or cnt[s] >= per:
            continue
        cnt[s] += 1
        known.add(u.normalized_key)
        out.append((u, label, "val" if exp.h(s, "split") < 15 else "train", name))
        if len(out) >= limit:
            break
    return out


# ------------------------------------------------------------------ new feature ideas
def suffix(u):
    reg = registrable_domain(u.host, u.is_ip) or ""
    return "<ip>" if u.is_ip else (reg.split(".", 1)[1] if "." in reg else u.host.rsplit(".", 1)[-1])


class TLDPrior:
    """Smoothed log-odds of phishing per public suffix, learned on training rows."""
    names = ("tld_logodds",)

    def __init__(self, urls, y, k=50.0):
        ph, tot = Counter(), Counter()
        for u, lab in zip(urls, y):
            s = suffix(u)
            tot[s] += 1
            ph[s] += lab
        p0 = float(np.mean(y))
        self.p0, self.k = p0, k
        self.table = {s: math.log(((ph[s] + k * p0) / (tot[s] + k)) / (1 - (ph[s] + k * p0) / (tot[s] + k)))
                      for s in tot}
        self.default = math.log(p0 / (1 - p0))

    def __call__(self, u):
        return [self.table.get(suffix(u), self.default)]


def oof_tld(urls, y, folds=5):
    """Out-of-fold TLD prior for training rows (grouped by site) so the forest does not see its own labels."""
    sites = [exp.h(bench.site(u), "tldfold") % folds for u in urls]
    out = np.zeros((len(urls), 1), dtype=np.float32)
    y = np.asarray(y)
    for f in range(folds):
        idx_tr = [i for i, s in enumerate(sites) if s != f]
        idx_te = [i for i, s in enumerate(sites) if s == f]
        pr = TLDPrior([urls[i] for i in idx_tr], y[idx_tr])
        for i in idx_te:
            out[i, 0] = pr(urls[i])[0]
    return out


class TrancoLM:
    """Char 3-gram LM on Tranco top-1M registrable labels: is the domain label shaped like real site names?"""
    names = ("tr_mean", "tr_min3", "tr_seg")

    def __init__(self, ranks, n=3):
        c, ctx = Counter(), Counter()
        labels = [d.split(".")[0] for d in ranks]
        for lab in labels:
            s = "^^" + re.sub(r"\d", "0", lab) + "$"
            for i in range(2, len(s)):
                c[s[i - 2:i + 1]] += 1
                ctx[s[i - 2:i]] += 1
        self.c, self.ctx = c, ctx
        words = Counter()
        for lab in labels[:300000]:
            for w in re.split(r"[^a-z]+", lab):
                if 3 <= len(w) <= 12:
                    words[w] += 1
        self.words = {w for w, n in words.items() if n >= 3}

    def lp(self, s, i):
        return math.log((self.c[s[i - 2:i + 1]] + 0.1) / (self.ctx[s[i - 2:i]] + 4.0))

    def __call__(self, u):
        reg = registrable_domain(u.host, u.is_ip) or ""
        lab = reg.split(".")[0] if reg else ""
        if not lab:
            return [0.0, 0.0, 0.0]
        s = "^^" + re.sub(r"\d", "0", lab) + "$"
        v = [self.lp(s, i) for i in range(2, len(s))]
        win = [sum(v[i:i + 3]) / 3 for i in range(max(1, len(v) - 2))]
        return [sum(v) / len(v), min(win), self.segment(lab)]

    def segment(self, lab):
        """Share of letters covered by known words (greedy longest match)."""
        letters = re.sub(r"[^a-z]", "", lab)
        if not letters:
            return 0.0
        i = cov = 0
        while i < len(letters):
            for L in range(min(12, len(letters) - i), 2, -1):
                if letters[i:i + L] in self.words:
                    cov += L
                    i += L
                    break
            else:
                i += 1
        return cov / len(letters)


REDIRECT_KEYS = {"url", "u", "q", "target", "dest", "destination", "redirect", "redirect_uri", "redirect_url",
                 "next", "continue", "goto", "link", "r", "to", "out"}


def inner_url(u):
    for k, v in parse_qsl(u.query, keep_blank_values=False):
        if k.lower() in REDIRECT_KEYS:
            v = unquote(v)
            if v.startswith(("http://", "https://")):
                w = try_parse(v)[0]
                if w is not None:
                    return w
    return None


def host_text(u):
    return strip_www(u.host, u.is_ip).lower()


def path_text(u):
    return (u.path + ("?" + u.query if u.query else "")).lower()[:300]



# ------------------------------------------------------------------ round 3 (from the error analysis)
def private_popularity(u, ranks):
    """log10 Tranco rank of the private-suffix site: x.blogspot.com is its own site, so usually unranked."""
    from ml.groups import group_for_host
    g = group_for_host(u.host, u.is_ip, True)
    r = ranks.get(g)
    return math.log10(r) if r else 7.0


class TrancoTLDPrior:
    """log((share of training phishing on this suffix + a) / (share of Tranco top-1M on it + a))."""
    names = ("tld_vs_tranco",)

    def __init__(self, urls, y, ranks, a=1e-3):
        ph = Counter(suffix(u) for u, lab in zip(urls, y) if lab)
        n = sum(ph.values()) or 1
        tr = Counter(d.split(".", 1)[1] if "." in d else d for d in ranks)
        m = sum(tr.values())
        self.f = lambda s: math.log((ph[s] / n + a) / (tr[s] / m + a))

    def __call__(self, u):
        return [self.f(suffix(u))]


def oof_tranco_tld(urls, y, ranks, folds=5):
    sites = [exp.h(bench.site(u), "tldfold") % folds for u in urls]
    out = np.zeros((len(urls), 1), dtype=np.float32)
    y = np.asarray(y)
    for f in range(folds):
        tr = [i for i, s in enumerate(sites) if s != f]
        pr = TrancoTLDPrior([urls[i] for i in tr], y[tr], ranks)
        for i, s in enumerate(sites):
            if s == f:
                out[i, 0] = pr(urls[i])[0]
    return out


RESTRICTED = re.compile(r"(^|\.)(gov|gouv|gob|go|govt|gv|mil|edu|ac|lg|ed|or|ne)\.[a-z]{2}$|\.(gov|edu|mil|int)$"
                        r"|(^|\.)(lg|ac|go|ed)\.jp$")


def restricted(u):
    reg = registrable_domain(u.host, u.is_ip) or ""
    suf = reg.split(".", 1)[1] if "." in reg else reg
    return [float(bool(RESTRICTED.search("." + suf)))]

# ------------------------------------------------------------------ variants
VARIANTS = {
    "W0": dict(desc="V5 baseline"),
    "W1": dict(desc="+ TLD prior (out-of-fold)", tld=True),
    "W2": dict(desc="+ Tranco 3-gram LM features", tlm=True),
    "W3": dict(desc="n-gram split: host model + path model (3-way average)", split="3way"),
    "W4": dict(desc="n-gram on host only (path model dropped)", split="host"),
    "W5": dict(desc="logit average instead of probability average", combine="logit"),
    "W6": dict(desc="redirect links: max(outer, inner) score", redirect=True),
    "W7": dict(desc="TLD prior + Tranco LM", tld=True, tlm=True),
    "W8": dict(desc="W5 + popularity on the private-suffix site", privpop=True, combine="logit"),
    "W9": dict(desc="W5 + TLD prior against Tranco (out-of-fold)", trtld=True, combine="logit"),
    "W10": dict(desc="W5 + government/education domain flag", restr=True, combine="logit"),
    "W11": dict(desc="W5 + W8 + W9 + W10", privpop=True, trtld=True, restr=True, combine="logit"),
    "W12": dict(desc="W5 + W8 + W9", privpop=True, trtld=True, combine="logit"),
}


def prep(tag="base"):
    D = exp.load()
    ranks = D["ranks"]
    rows = D["rows"] + D["jp_pool"]
    for name in DATASETS[tag]:
        log(f"adding {name}")
        rows += extra_rows(name, {bench.site(u) for u, *_ in D["test"]} | {bench.site(u) for u, *_ in D["bench"]}
                           | {bench.site(u) for u, *_ in D["calib"]}, {u.normalized_key for u, *_ in rows + D["test"]})
    train = [(u, y) for u, y, p, _ in rows if p == "train"]
    val = [(u, y) for u, y, p, _ in rows if p == "val"]
    tu, ty = [u for u, _ in train], np.array([y for _, y in train])
    vu, vy = [u for u, _ in val], np.array([y for _, y in val])
    ev = [r for r in D["bench"]]
    eu = [u for u, *_ in ev]
    cu = [u for u, *_ in D["calib"]]
    extras = fit_extras(tu, ty, ranks)
    log(f"train {len(tu)} val {len(vu)} bench {len(eu)}; brands {len(extras[1].brands)}")
    X = {k: numeric_rows(us, ranks, extras) for k, us in (("tr", tu), ("va", vu), ("ev", eu), ("cal", cu))}
    log("numeric matrices built")
    vec, lr = exp.fit_ngram([url_text(u) for u in tu], ty)
    log("n-gram model fitted")
    joblib.dump({"X": X, "ty": ty, "vy": vy, "tu": tu, "vu": vu, "eu": eu, "cu": cu,
                 "ev_meta": [(y, s, hf) for _, y, s, hf in ev], "vec": vec, "lr": lr},
                C2 / ("prep.joblib" if tag == "base" else f"prep_{tag}.joblib"))
    log("saved")


def fit_lr_text(texts, y, ngram=(3, 5)):
    from sklearn.feature_extraction.text import TfidfVectorizer
    from sklearn.linear_model import LogisticRegression
    vec = TfidfVectorizer(analyzer="char", ngram_range=ngram, min_df=5, max_features=300_000, sublinear_tf=True,
                          lowercase=False, dtype=np.float32)
    return vec, LogisticRegression(C=5.0, solver="liblinear", max_iter=300).fit(vec.fit_transform(texts), y)


def run(names, half="dev", tag="base"):
    P = joblib.load(C2 / ("prep.joblib" if tag == "base" else f"prep_{tag}.joblib"))
    ranks = exp.load()["ranks"]
    meta = P["ev_meta"]
    sel = np.array([hf == half for _, _, hf in meta])
    ev_y = np.array([y for y, _, _ in meta])[sel]
    ev_src = np.array([s for _, s, _ in meta])[sel]
    eu = [u for u, m in zip(P["eu"], sel) if m]
    Xev = P["X"]["ev"][sel]
    cache = {}
    for name in names:
        cfg = VARIANTS[name]
        log(f"{name}: {cfg['desc']}")
        add_tr, add = [], {"va": [], "ev": [], "cal": []}
        urls = {"va": P["vu"], "ev": eu, "cal": P["cu"]}
        if cfg.get("tld"):
            add_tr.append(oof_tld(P["tu"], P["ty"]))
            pr = TLDPrior(P["tu"], P["ty"])
            for k in add:
                add[k].append(np.array([pr(u) for u in urls[k]], dtype=np.float32).reshape(-1, 1))
        if cfg.get("tlm"):
            if "tlm" not in cache:
                cache["tlm"] = TrancoLM(ranks)
            lm = cache["tlm"]
            add_tr.append(extra_matrix(P["tu"], [lm]))
            for k in add:
                add[k].append(extra_matrix(urls[k], [lm]))
        if cfg.get("trtld"):
            add_tr.append(oof_tranco_tld(P["tu"], P["ty"], ranks))
            pr2 = TrancoTLDPrior(P["tu"], P["ty"], ranks)
            for k in add:
                add[k].append(np.array([pr2(u) for u in urls[k]], dtype=np.float32).reshape(-1, 1))
        if cfg.get("restr"):
            add_tr.append(np.array([restricted(u) for u in P["tu"]], dtype=np.float32))
            for k in add:
                add[k].append(np.array([restricted(u) for u in urls[k]], dtype=np.float32).reshape(-1, 1))
        base = {"tr": P["X"]["tr"], "va": P["X"]["va"], "ev": Xev, "cal": P["X"]["cal"]}
        if cfg.get("privpop"):
            base = {k: v.copy() for k, v in base.items()}
            for k, us in (("tr", P["tu"]), ("va", P["vu"]), ("ev", eu), ("cal", P["cu"])):
                base[k][:, 50] = [private_popularity(u, ranks) for u in us]
            add_tr.append(np.zeros((len(P["tu"]), 0), dtype=np.float32))  # forces a refit
        Xtr = np.hstack([base["tr"]] + add_tr)
        Xs = {"va": np.hstack([base["va"]] + add["va"]), "ev": np.hstack([base["ev"]] + add["ev"]),
              "cal": np.hstack([base["cal"]] + add["cal"])}
        if not add_tr and "forest" in cache:
            forest = cache["forest"]
        else:
            forest = exp.fit_numeric("rf", Xtr, P["ty"])
            if not add_tr:
                cache["forest"] = forest
        log("  forest fitted")
        split = cfg.get("split")
        if split:
            if "host_lr" not in cache:
                cache["host_lr"] = fit_lr_text([host_text(u) for u in P["tu"]], P["ty"], (2, 5))
                cache["path_lr"] = fit_lr_text([path_text(u) for u in P["tu"]], P["ty"])
                log("  host/path n-gram models fitted")

        def text_scores(us):
            if split == "3way":
                hv, hl = cache["host_lr"]
                pv, pl = cache["path_lr"]
                return [hl.predict_proba(hv.transform([host_text(u) for u in us]))[:, 1],
                        pl.predict_proba(pv.transform([path_text(u) for u in us]))[:, 1]]
            if split == "host":
                hv, hl = cache["host_lr"]
                return [hl.predict_proba(hv.transform([host_text(u) for u in us]))[:, 1]]
            return [P["lr"].predict_proba(P["vec"].transform([url_text(u) for u in us]))[:, 1]]

        def combine(parts):
            if cfg.get("combine") == "logit":
                return 1 / (1 + np.exp(-np.mean([exp.logit(p) for p in parts], axis=0)))
            return np.mean(parts, axis=0)

        def score(us, X):
            return combine([forest.predict_proba(X)[:, 1]] + text_scores(us))

        s_ev = score(eu, Xs["ev"])
        s_cal = score(P["cu"], Xs["cal"])
        if cfg.get("redirect"):
            def redirect_max(us, s):
                s = s.copy()
                inner = [(i, w) for i, u in enumerate(us) if (w := inner_url(u)) is not None]
                if inner:
                    ws = [w for _, w in inner]
                    Xw = numeric_rows(ws, ranks, [])  # placeholder, replaced below
                    del Xw
                    sw = score_urls_full(ws)
                    for (i, _), v in zip(inner, sw):
                        s[i] = max(s[i], v)
                log(f"  redirect links decoded: {len(inner)}")
                return s

            def score_urls_full(ws):
                from ml.url_extras import fit_extras as _fe  # noqa: F401
                Xw = P_extra(ws)
                return score(ws, Xw)

            def P_extra(ws):
                if "extras" not in cache:
                    cache["extras"] = fit_extras(P["tu"], P["ty"], ranks)
                return numeric_rows(ws, ranks, cache["extras"])

            s_ev = redirect_max(eu, s_ev)
            s_cal = redirect_max(P["cu"], s_cal)
        label = name if tag == "base" else f"{tag}+{name}"
        exp.report(label, s_ev, ev_y, ev_src, s_cal)
        joblib.dump({"cfg": cfg, "s_ev": s_ev, "s_cal": s_cal, "y": ev_y, "src": ev_src, "half": half},
                    C2 / f"scores_{label}_{half}.joblib")


if __name__ == "__main__":
    cmd = sys.argv[1]
    if cmd == "prep":
        prep(*(sys.argv[2:3] or ["base"]))
    elif cmd == "run":
        run(sys.argv[2:])
    elif cmd == "runon":  # runon TAG W..
        run(sys.argv[3:], tag=sys.argv[2])
    elif cmd == "final":  # final TAG W..
        run(sys.argv[3:], half="final", tag=sys.argv[2])
