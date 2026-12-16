"""Random-links experiment: fixed benchmark, several model variants, dev half only unless --final.

    python exp.py build            # parse data, fix the benchmark, cache it
    python exp.py run V0 V1 ...    # train and score variants on the dev half
    python exp.py final V..        # score the chosen variants on the final half (run once)
"""
import csv
import hashlib
import math
import pickle
import re
import sys
import time
import zipfile
import io
from collections import Counter
from pathlib import Path

import joblib
import numpy as np

sys.path.insert(0, str(Path(__file__).resolve().parent))
import bench  # noqa: E402
from brands import BrandFeatures, build_brands  # noqa: E402
from ml.blend import numeric_rows, url_text  # noqa: E402
from ml.groups import registrable_domain  # noqa: E402
from ml.parse import try_parse  # noqa: E402

CACHE = bench.SC / "exp"
CACHE.mkdir(exist_ok=True)
T0 = time.time()


def log(m):
    print(f"[{time.time() - T0:6.0f}s] {m}", flush=True)


def h(s, salt):
    return int(hashlib.sha256((salt + "|" + s).encode()).hexdigest(), 16) % 100


# ------------------------------------------------------------------ build
def build():
    rows, test = bench.training_rows()
    log(f"base training rows {len(rows)} (+{len(test)} project test)")
    # JPCERT pool (2025-01 .. 2026-06) as optional extra phishing training data
    jp_pool, jp_bench = [], []
    with open(bench.BENCH / "jpcert_dated.csv", encoding="utf-8") as f:
        for month, url in csv.reader(f):
            u = try_parse(url)[0]
            if u is not None:
                (jp_pool if month <= "2026-06" else jp_bench).append(u)
    known = {u.normalized_key for u, *_ in rows + test}
    cnt, pool = Counter(), []
    for i in np.random.default_rng(1).permutation(len(jp_pool)):
        u = jp_pool[i]
        s = bench.site(u)
        if u.normalized_key in known or cnt[s] >= 3:
            continue
        cnt[s] += 1
        known.add(u.normalized_key)
        pool.append((u, 1, "val" if h(s, "split") < 15 else "train", "jpcert_old"))
    log(f"JPCERT training pool {len(pool)} (from {len(jp_pool)})")

    # Wikipedia: 25% of sites kept apart for threshold calibration, the rest is benchmark
    wiki = []
    for lg in ("en", "de", "fr", "es", "pt", "ja", "nl"):
        p = bench.BENCH / f"wiki_{lg}.txt"
        if p.exists():
            wiki += [(x, lg) for x in bench.lines(p)]
    excluded = {bench.site(u) for u, *_ in rows + test + pool}
    jp_old_sites = {bench.site(u) for u in jp_pool}  # also sites seen in older JPCERT months, even if not sampled
    excluded |= jp_old_sites

    def take(items, label, src, per=3):
        out, cnt, taken = [], Counter(), set()
        rng = np.random.default_rng(7)
        for i in rng.permutation(len(items)):
            u = items[i] if not isinstance(items[i], str) else try_parse(items[i])[0]
            if u is None or u.normalized_key in taken:
                continue
            s = bench.site(u)
            if s in excluded or cnt[s] >= per:
                continue
            cnt[s] += 1
            taken.add(u.normalized_key)
            out.append((u, label, src, "final" if h(s, "bench") % 2 else "dev"))
        return out

    calib, bench_rows = [], []
    for lg in sorted({lg for _, lg in wiki}):
        items = [try_parse(x)[0] for x, l in wiki if l == lg]
        items = [u for u in items if u is not None]
        for u, y, src, half in take(items, 0, f"wiki_{lg}"):
            (calib if h(bench.site(u), "calib") < 25 else bench_rows).append((u, y, src, half))
    bench_rows += take(jp_bench, 1, "jpcert_new")
    bench_rows += take(bench.lines(bench.BENCH / "openphish.txt"), 1, "openphish")
    bench_rows += take(bench.lines(bench.BENCH / "phishtank_new.txt"), 1, "phishtank_new")
    for src, n in sorted(Counter((s, hf) for _, _, s, hf in bench_rows).items()):
        log(f"bench {src}: {n}")
    log(f"wiki calibration rows {len(calib)}")

    with zipfile.ZipFile(bench.EXT / "tranco/top1m.zip") as z:
        ranks = {d: int(r) for r, d in (l.strip().split(",") for l in io.TextIOWrapper(z.open("top-1m.csv"), "utf-8"))}
    pickle.dump({"rows": rows, "test": test, "jp_pool": pool, "bench": bench_rows, "calib": calib, "ranks": ranks},
                open(CACHE / "data.pkl", "wb"))
    log("saved")


# ------------------------------------------------------------------ randomness features
SPLIT = re.compile(r"[^A-Za-z0-9]+")


def norm_tok(t):
    return re.sub(r"\d", "0", t.lower())


class BigramLM:
    def __init__(self, tokens):
        c, uni = Counter(), Counter()
        for t in tokens:
            s = "^" + norm_tok(t) + "$"
            for a, b in zip(s, s[1:]):
                c[a + b] += 1
                uni[a] += 1
        V = 40
        self.lp = {k: math.log((v + 1) / (uni[k[0]] + V)) for k, v in c.items()}
        self.uni = uni
        self.V = V

    def score(self, t):
        s = "^" + norm_tok(t) + "$"
        vals = [self.lp.get(a + b, math.log(1 / (self.uni.get(a, 0) + self.V))) for a, b in zip(s, s[1:])]
        return sum(vals) / len(vals)


VOWELS = set("aeiou")


def cons_run(t):
    best = cur = 0
    for ch in t.lower():
        if ch.isalpha() and ch not in VOWELS:
            cur += 1
            best = max(best, cur)
        else:
            cur = 0
    return best


class RandomnessFeatures:
    names = ("rl_word", "rl_vowel", "rl_cons_run", "rl_digits", "sub_min_word", "path_ntok", "path_min_word",
             "path_mean_word", "path_mixcase", "path_rand_share")

    def __init__(self, lm, cut):
        self.lm, self.cut = lm, cut

    def __call__(self, u):
        reg = registrable_domain(u.host, u.is_ip) or ""
        lab = reg.split(".")[0] if reg else ""
        sub = u.host[: -len(reg)].strip(".") if reg and u.host.endswith(reg) else ""
        sub_toks = [t for t in SPLIT.split(sub) if len(t) >= 4 and t != "www"]
        ptoks = [t for t in SPLIT.split(u.path + " " + u.query) if len(t) >= 5]
        pw = [self.lm.score(t) for t in ptoks]
        letters = [c for c in lab if c.isalpha()]
        return [
            self.lm.score(lab) if lab else 0.0,
            (sum(c in VOWELS for c in letters) / len(letters)) if letters else 0.0,
            cons_run(lab),
            sum(c.isdigit() for c in lab),
            min((self.lm.score(t) for t in sub_toks), default=0.0),
            len(ptoks),
            min(pw, default=0.0),
            float(np.mean(pw)) if pw else 0.0,
            sum(1 for t in ptoks if any(c.isupper() for c in t) and any(c.islower() for c in t) and len(t) >= 6),
            (sum(w < self.cut for w in pw) / len(pw)) if pw else 0.0,
        ]


# ------------------------------------------------------------------ variants
VARIANTS = {
    "V0": dict(desc="current blend", rand=False, brand=False, jp=False, combine="avg", numeric="rf"),
    "V1": dict(desc="+ randomness features", rand=True, brand=False, jp=False, combine="avg", numeric="rf"),
    "V2": dict(desc="+ brand features", rand=False, brand=True, jp=False, combine="avg", numeric="rf"),
    "V3": dict(desc="+ randomness + brand", rand=True, brand=True, jp=False, combine="avg", numeric="rf"),
    "V4": dict(desc="+ older JPCERT data", rand=False, brand=False, jp=True, combine="avg", numeric="rf"),
    "V5": dict(desc="rand + brand + JPCERT", rand=True, brand=True, jp=True, combine="avg", numeric="rf"),
    "V6": dict(desc="V5, gradient boosting", rand=True, brand=True, jp=True, combine="avg", numeric="hgb"),
    "V7": dict(desc="V5, stacked (learned weights)", rand=True, brand=True, jp=True, combine="stack", numeric="rf"),
    "V8": dict(desc="V6, stacked", rand=True, brand=True, jp=True, combine="stack", numeric="hgb"),
}


def load():
    return pickle.load(open(CACHE / "data.pkl", "rb"))


def make_extractors(train, ranks, cfg):
    ext = []
    if cfg["rand"]:
        legit_tokens = []
        for u, y, *_ in train[::3]:
            if y == 0:
                reg = registrable_domain(u.host, u.is_ip) or ""
                legit_tokens += [reg.split(".")[0]] + [t for t in SPLIT.split(u.path) if len(t) >= 5]
        lm = BigramLM(legit_tokens)
        scores = np.array([lm.score(t) for t in legit_tokens[:200000] if len(t) >= 5])
        ext.append(RandomnessFeatures(lm, float(np.quantile(scores, 0.05))))
    if cfg["brand"]:
        brands = build_brands([(u, y) for u, y, *_ in train], ranks, top=10000)
        log(f"  brands from training: {len(brands)} e.g. {brands[:25]}")
        ext.append(BrandFeatures(brands))
    return ext


def numeric(urls, ranks, ext):
    X = numeric_rows(urls, ranks)
    if ext:
        X = np.hstack([X, np.array([[v for e in ext for v in e(u)] for u in urls], dtype=np.float32)])
    return X


def fit_numeric(kind, X, y):
    if kind == "rf":
        from sklearn.ensemble import RandomForestClassifier
        m = RandomForestClassifier(n_estimators=150, min_samples_leaf=2, n_jobs=-1, random_state=7)
    else:
        from sklearn.ensemble import HistGradientBoostingClassifier
        m = HistGradientBoostingClassifier(max_iter=400, learning_rate=0.08, max_leaf_nodes=63, l2_regularization=1.0,
                                           random_state=7)
    return m.fit(X, y)


def fit_ngram(texts, y):
    from sklearn.feature_extraction.text import TfidfVectorizer
    from sklearn.linear_model import LogisticRegression
    vec = TfidfVectorizer(analyzer="char", ngram_range=(3, 5), min_df=5, max_features=300_000, sublinear_tf=True,
                          lowercase=False, dtype=np.float32)
    lr = LogisticRegression(C=5.0, solver="liblinear", max_iter=300).fit(vec.fit_transform(texts), y)
    return vec, lr


def logit(p):
    p = np.clip(p, 1e-5, 1 - 1e-5)
    return np.log(p / (1 - p))


def run(names, half="dev"):
    D = load()
    ranks = D["ranks"]
    ev = [r for r in D["bench"] if r[3] == half]
    ev_urls = [u for u, *_ in ev]
    ev_y = np.array([y for _, y, *_ in ev])
    ev_src = np.array([s for _, _, s, _ in ev])
    cal_urls = [u for u, *_ in D["calib"]]
    results = {}
    ngram_cache = {}
    for name in names:
        cfg = VARIANTS[name]
        log(f"{name}: {cfg['desc']}")
        rows = D["rows"] + (D["jp_pool"] if cfg["jp"] else [])
        train = [(u, y) for u, y, p, _ in rows if p == "train"]
        val = [(u, y) for u, y, p, _ in rows if p == "val"]
        tu, ty = [u for u, _ in train], np.array([y for _, y in train])
        vu, vy = [u for u, _ in val], np.array([y for _, y in val])
        ext = make_extractors(rows and [(u, y) for u, y, p, _ in rows if p == "train"], ranks, cfg)
        num = fit_numeric(cfg["numeric"], numeric(tu, ranks, ext), ty)
        log("  numeric model fitted")
        key = cfg["jp"]
        if key not in ngram_cache:
            ngram_cache[key] = fit_ngram([url_text(u) for u in tu], ty)
            log("  n-gram model fitted")
        vec, lr = ngram_cache[key]

        def scores(urls):
            a = num.predict_proba(numeric(urls, ranks, ext))[:, 1]
            b = lr.predict_proba(vec.transform([url_text(u) for u in urls]))[:, 1]
            return a, b

        va, vb = scores(vu)
        if cfg["combine"] == "stack":
            from sklearn.linear_model import LogisticRegression
            meta = LogisticRegression().fit(np.c_[logit(va), logit(vb)], vy)
            comb = lambda a, b: meta.predict_proba(np.c_[logit(a), logit(b)])[:, 1]  # noqa: E731
            log(f"  stack weights {meta.coef_.round(2).tolist()} bias {meta.intercept_.round(2).tolist()}")
        else:
            comb = lambda a, b: (a + b) / 2  # noqa: E731
        s_ev = comb(*scores(ev_urls))
        s_cal = comb(*scores(cal_urls))
        results[name] = report(name, s_ev, ev_y, ev_src, s_cal)
        joblib.dump({"cfg": cfg, "s_ev": s_ev, "s_cal": s_cal, "y": ev_y, "src": ev_src, "half": half},
                    CACHE / f"scores_{name}_{half}.joblib")
    return results


def report(name, s, y, src, s_cal):
    legit = s[y == 0]
    out = {}
    line = f"  {name}"
    for fp in (0.005, 0.01, 0.03):
        t = np.quantile(legit, 1 - fp)
        rec = {k: float(np.mean(s[(src == k)] > t)) for k in sorted(set(src[y == 1]))}
        out[fp] = (float(np.mean(list(rec.values()))), rec)
        line += f" | @{fp:.1%} macro {out[fp][0]:.1%} " + " ".join(f"{k.split('_')[0]}={v:.0%}" for k, v in rec.items())
    t_cal = np.quantile(s_cal, 0.99)
    out["calibrated"] = (float(np.mean(legit >= t_cal)),
                         float(np.mean([np.mean(s[src == k] >= t_cal) for k in sorted(set(src[y == 1]))])))
    line += f" | calibrated thr {t_cal:.3f}: FP {out['calibrated'][0]:.2%} macro recall {out['calibrated'][1]:.1%}"
    print(line, flush=True)
    return out


if __name__ == "__main__":
    cmd = sys.argv[1]
    if cmd == "build":
        build()
    elif cmd == "run":
        run(sys.argv[2:])
    elif cmd == "final":
        run(sys.argv[2:], half="final")
