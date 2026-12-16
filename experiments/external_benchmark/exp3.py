"""Round 4: the course's methods (aas slides and notebooks) on the W12 feature setup, dev half only.

    python exp3.py prep              # W12 numeric matrices + char TF-IDF matrices, cached
    python exp3.py member M1 M2 ...  # fit single models, cache their scores (val / bench / calib)
    python exp3.py ensemble          # every ensemble/cascade/threshold rule over cached members; McNemar + bootstrap
Settings follow the course code where it gives them (see the method inventory).
"""
from pathlib import Path
import re
import sys
import time

import joblib
import numpy as np
from scipy import sparse

sys.path.insert(0, str(Path(__file__).resolve().parent))
import exp  # noqa: E402
import exp2  # noqa: E402
from ml.blend import url_text  # noqa: E402

C3 = exp.bench.SC / "exp3"
C3.mkdir(exist_ok=True)
T0 = time.time()


def log(m):
    print(f"[{time.time() - T0:6.0f}s] {m}", flush=True)


KEYS = ("tr", "va", "ev", "cal")


def prep():
    P = joblib.load(exp2.C2 / "prep.joblib")
    ranks = exp.load()["ranks"]
    urls = {"tr": P["tu"], "va": P["vu"], "ev": P["eu"], "cal": P["cu"]}
    X = {k: P["X"][k].copy() for k in KEYS}
    for k in KEYS:  # W8: popularity of the private-suffix site
        X[k][:, 50] = [exp2.private_popularity(u, ranks) for u in urls[k]]
    oof = exp2.oof_tranco_tld(P["tu"], P["ty"], ranks)  # W9
    pr = exp2.TrancoTLDPrior(P["tu"], P["ty"], ranks)
    X["tr"] = np.hstack([X["tr"], oof])
    for k in ("va", "ev", "cal"):
        X[k] = np.hstack([X[k], np.array([pr(u) for u in urls[k]], dtype=np.float32).reshape(-1, 1)])
    log("numeric W12 matrices")
    T = {k: P["vec"].transform([url_text(u) for u in urls[k]]) for k in KEYS}
    log("char TF-IDF matrices")
    texts = {k: [url_text(u) for u in urls[k]] for k in KEYS}
    joblib.dump({"X": X, "T": T, "ty": P["ty"], "vy": P["vy"], "ev_meta": P["ev_meta"], "texts": texts},
                C3 / "prep.joblib")
    log("saved")


def tok(s):
    return [t for t in re.split(r"[/.?=&\-_:]+", s) if t]


def member(name, D):
    from sklearn.ensemble import (ExtraTreesClassifier, HistGradientBoostingClassifier, IsolationForest,
                                  RandomForestClassifier)
    from sklearn.feature_extraction.text import TfidfVectorizer
    from sklearn.linear_model import LogisticRegression
    from sklearn.naive_bayes import GaussianNB, MultinomialNB
    from sklearn.neighbors import KNeighborsClassifier
    from sklearn.neural_network import MLPClassifier
    from sklearn.preprocessing import StandardScaler
    from sklearn.svm import SVC, LinearSVC
    from sklearn.tree import DecisionTreeClassifier

    X, T, y = D["X"], D["T"], D["ty"]
    rng = np.random.default_rng(0)

    def proba(m, M):
        return {k: m.predict_proba(M[k])[:, 1] for k in ("va", "ev", "cal")}

    def decision(m, M):
        return {k: m.decision_function(M[k]) for k in ("va", "ev", "cal")}

    def scaled():
        sc = StandardScaler().fit(X["tr"])
        return {k: np.nan_to_num(sc.transform(X[k])) for k in KEYS}

    def sub(n):
        return rng.choice(len(y), n, replace=False)

    if name == "rf":  # current numeric member
        m = RandomForestClassifier(n_estimators=150, min_samples_leaf=2, n_jobs=-1, random_state=7).fit(X["tr"], y)
        return proba(m, X)
    if name == "rf_course":  # 03-malware: n_estimators=200
        m = RandomForestClassifier(n_estimators=200, n_jobs=-1, random_state=0).fit(X["tr"], y)
        return proba(m, X)
    if name == "rf_balanced":
        m = RandomForestClassifier(n_estimators=150, min_samples_leaf=2, n_jobs=-1, random_state=7,
                                   class_weight="balanced").fit(X["tr"], y)
        return proba(m, X)
    if name == "rf_undersample":  # 04-extra: RandomUnderSampler(sampling_strategy='majority')
        pos, neg = np.where(y == 1)[0], np.where(y == 0)[0]
        idx = np.concatenate([pos, rng.choice(neg, len(pos), replace=False)])
        m = RandomForestClassifier(n_estimators=150, min_samples_leaf=2, n_jobs=-1, random_state=7).fit(X["tr"][idx], y[idx])
        return proba(m, X)
    if name == "hgb":  # 03-malware nb_03: HistGradientBoostingClassifier(max_iter=200)
        m = HistGradientBoostingClassifier(max_iter=200, random_state=0).fit(X["tr"], y)
        return proba(m, X)
    if name == "et":
        m = ExtraTreesClassifier(n_estimators=200, min_samples_leaf=2, n_jobs=-1, random_state=0).fit(X["tr"], y)
        return proba(m, X)
    if name == "dt":
        m = DecisionTreeClassifier(min_samples_leaf=5, random_state=0).fit(X["tr"], y)
        return proba(m, X)
    if name == "gnb":
        S = scaled()
        return proba(GaussianNB().fit(S["tr"], y), S)
    if name == "lr_num":
        S = scaled()
        return proba(LogisticRegression(max_iter=2000).fit(S["tr"], y), S)
    if name == "mlp":  # 03-malware: MLPClassifier(hidden_layer_sizes=(128,), early_stopping=True)
        S = scaled()
        return proba(MLPClassifier(hidden_layer_sizes=(128,), early_stopping=True, random_state=0).fit(S["tr"], y), S)
    if name == "knn":  # course: KNeighborsClassifier(n_neighbors=5); 60k-row subsample for cost
        S = scaled()
        i = sub(60_000)
        return proba(KNeighborsClassifier(n_neighbors=5, n_jobs=-1).fit(S["tr"][i], y[i]), S)
    if name == "svc_rbf":  # course: SVC(probability=True); 15k-row subsample
        S = scaled()
        i = sub(15_000)
        return proba(SVC(probability=True, random_state=0).fit(S["tr"][i], y[i]), S)
    if name == "lr_text":  # current text member
        return proba(LogisticRegression(C=5.0, solver="liblinear", max_iter=300).fit(T["tr"], y), T)
    if name == "lr_text_c30":  # 01-spam: LogisticRegression(C=30, max_iter=2000)
        return proba(LogisticRegression(C=30, solver="liblinear", max_iter=2000).fit(T["tr"], y), T)
    if name == "lr_text_bal":  # 03-malware: class_weight="balanced"
        return proba(LogisticRegression(C=5.0, solver="liblinear", max_iter=300, class_weight="balanced").fit(T["tr"], y), T)
    if name == "svm_text":  # 01-spam: LinearSVC(C=1.0)
        return decision(LinearSVC(C=1.0).fit(T["tr"], y), T)
    if name == "mnb_text":  # 01-spam: MultinomialNB(alpha=0.1)
        return proba(MultinomialNB(alpha=0.1).fit(T["tr"], y), T)
    if name == "chi2_text":  # 01-spam nb02: chi2 vocabulary selection, top 50k
        from sklearn.feature_selection import chi2
        chi, _ = chi2(T["tr"], y)
        keep = np.argsort(-np.nan_to_num(chi))[:50_000]
        M = {k: T[k][:, keep] for k in KEYS}
        return proba(LogisticRegression(C=5.0, solver="liblinear", max_iter=300).fit(M["tr"], y), M)
    if name == "charwb_text":  # 01-spam nb04: char_wb (2,5), min_df=3, sublinear_tf, lowercase
        vec = TfidfVectorizer(analyzer="char_wb", ngram_range=(2, 5), min_df=3, sublinear_tf=True, lowercase=True,
                              max_features=300_000, dtype=np.float32)
        M = {"tr": vec.fit_transform(D["texts"]["tr"])}
        M.update({k: vec.transform(D["texts"][k]) for k in ("va", "ev", "cal")})
        return proba(LogisticRegression(C=5.0, solver="liblinear", max_iter=300).fit(M["tr"], y), M)
    if name == "word_text":  # 01-spam nb04: word 1-2-gram TF-IDF with a custom tokenizer, stacked with chars
        vec = TfidfVectorizer(tokenizer=tok, token_pattern=None, lowercase=False, ngram_range=(1, 2), min_df=2,
                              sublinear_tf=True, max_features=300_000, dtype=np.float32)
        W = {"tr": vec.fit_transform(D["texts"]["tr"])}
        W.update({k: vec.transform(D["texts"][k]) for k in ("va", "ev", "cal")})
        M = {k: sparse.hstack([T[k], W[k]]).tocsr() for k in KEYS}
        return proba(LogisticRegression(C=5.0, solver="liblinear", max_iter=300).fit(M["tr"], y), M)
    if name in ("iforest", "pca_rec", "gmm", "mahal"):  # 02-anomaly anomlib, fitted on legitimate training rows
        from sklearn.covariance import LedoitWolf
        from sklearn.decomposition import PCA
        from sklearn.mixture import GaussianMixture
        S = scaled()
        legit = S["tr"][y == 0]
        if name == "iforest":
            m = IsolationForest(n_estimators=200, random_state=0, n_jobs=-1).fit(legit)
            f = lambda M: -m.score_samples(M)  # noqa: E731
        elif name == "pca_rec":
            p = PCA(n_components=0.95, svd_solver="full").fit(legit)
            f = lambda M: np.sum((M - p.inverse_transform(p.transform(M))) ** 2, axis=1)  # noqa: E731
        elif name == "gmm":
            g = GaussianMixture(10, covariance_type="diag", reg_covar=1e-3, random_state=0).fit(legit[sub(100_000) % len(legit)])
            f = lambda M: -g.score_samples(M)  # noqa: E731
        else:
            lw = LedoitWolf().fit(legit[: 100_000])
            f = lambda M: lw.mahalanobis(M)  # noqa: E731
        out = {k: f(S[k]) for k in ("va", "ev", "cal")}
        out["tr"] = f(S["tr"])  # kept so the score can be used as a feature
        return out
    raise KeyError(name)


def run_members(names):
    D = joblib.load(C3 / "prep.joblib")
    for n in names:
        log(f"member {n}")
        s = member(n, D)
        joblib.dump(s, C3 / f"m_{n}.joblib")
        quick(n, s["ev"], D)


def dev_mask(D):
    return np.array([hf == "dev" for _, _, hf in D["ev_meta"]])


def quick(n, s_ev, D, s_cal=None):
    sel = dev_mask(D)
    y = np.array([y for y, _, _ in D["ev_meta"]])[sel]
    src = np.array([s for _, s, _ in D["ev_meta"]])[sel]
    s = np.asarray(s_ev)[sel]
    out = [n]
    for fp in (0.005, 0.01, 0.03):
        t = np.quantile(s[y == 0], 1 - fp)
        out.append(f"@{fp:.1%} {np.mean([np.mean(s[src == k] > t) for k in sorted(set(src[y == 1]))]):.1%}")
    if s_cal is not None:
        t = np.quantile(s_cal, 0.99)
        out.append(f"cal: FP {np.mean(s[y == 0] >= t):.2%} R {np.mean([np.mean(s[src == k] >= t) for k in sorted(set(src[y == 1]))]):.1%}")
    print("  " + " | ".join(out), flush=True)


# ------------------------------------------------------------------ anomaly scores as extra RF features
def rf_plus_anomaly(D):
    from sklearn.ensemble import RandomForestClassifier
    extra = {k: [] for k in KEYS}
    for a in ("iforest", "pca_rec", "gmm", "mahal"):
        m = joblib.load(C3 / f"m_{a}.joblib")
        for k in KEYS:
            extra[k].append(np.asarray(m[k], dtype=np.float32).reshape(-1, 1))
    M = {k: np.hstack([D["X"][k]] + extra[k]) for k in KEYS}
    rf = RandomForestClassifier(n_estimators=150, min_samples_leaf=2, n_jobs=-1, random_state=7).fit(M["tr"], D["ty"])
    return {k: rf.predict_proba(M[k])[:, 1] for k in ("va", "ev", "cal")}


# ------------------------------------------------------------------ thresholds (aas src/thresholds.py, verbatim logic)
def th_quantile(s, fpr=0.01): return float(np.quantile(s, 1 - fpr))
def th_sigma(s, k=3.0): return float(np.mean(s) + k * np.std(s))
def th_mad(s, k=3.5):
    m = np.median(s); return float(m + k * 1.4826 * np.median(np.abs(s - m)))
def th_isodata(s, tol=1e-9, max_iter=200):
    s = np.asarray(s, dtype=float); t = float(np.mean(s))
    for _ in range(max_iter):
        lo, hi = s[s <= t], s[s > t]
        if len(lo) == 0 or len(hi) == 0: break
        new = (np.mean(lo) + np.mean(hi)) / 2
        if abs(new - t) < tol: break
        t = float(new)
    return t
def th_otsu(s, bins=256):
    h, edges = np.histogram(np.asarray(s, dtype=float), bins=bins)
    p, mid = h / h.sum(), (edges[:-1] + edges[1:]) / 2
    w0 = np.cumsum(p); mu0 = np.cumsum(p * mid) / np.maximum(w0, 1e-12)
    mu1 = (np.sum(p * mid) - np.cumsum(p * mid)) / np.maximum(1 - w0, 1e-12)
    return float(mid[np.argmax(w0 * (1 - w0) * (mu0 - mu1) ** 2)])


# ------------------------------------------------------------------ evaluation helpers (aas malwlib.mcnemar, bootstrap)
def mcnemar(y, pa, pb):
    from scipy.stats import binom, chi2
    ra, rb = np.asarray(pa) == np.asarray(y), np.asarray(pb) == np.asarray(y)
    b, c = int((ra & ~rb).sum()), int((~ra & rb).sum()); n = b + c
    stat = (abs(b - c) - 1) ** 2 / n if n else 0.0
    p_exact = min(1.0, 2 * binom.cdf(min(b, c), n, 0.5)) if n else 1.0
    return {"b": b, "c": c, "p_exact": float(p_exact)}


def macro_recall_at(s, y, src, fp=0.01):
    t = np.quantile(s[y == 0], 1 - fp)
    return float(np.mean([np.mean(s[src == k] > t) for k in sorted(set(src[y == 1]))]))


def bootstrap(s, y, src, n=500, seed=0):
    rng = np.random.default_rng(seed)
    vals = []
    for _ in range(n):
        i = rng.integers(0, len(y), len(y))
        vals.append(macro_recall_at(s[i], y[i], src[i]))
    return np.percentile(vals, [2.5, 97.5])


# ------------------------------------------------------------------ combiners
def logit(p):
    p = np.clip(p, 1e-6, 1 - 1e-6); return np.log(p / (1 - p))


def ecdf_rank(ref, s):
    """robustlib.RankEnsemble: share of legitimate validation scores below s."""
    ref = np.sort(ref); return np.searchsorted(ref, s, side="right") / len(ref)


def combine(kind, members, M, vy):
    """M[name][k] scores; returns dict k -> combined score for va/ev/cal."""
    out = {}
    for k in ("va", "ev", "cal"):
        S = [np.asarray(M[n][k], dtype=float) for n in members]
        if kind == "prob_avg":  # soft voting
            out[k] = np.mean(S, axis=0)
        elif kind == "logit_avg":
            out[k] = np.mean([logit(x) if (x.min() >= 0 and x.max() <= 1) else x for x in S], axis=0)
        elif kind in ("rank_mean", "rank_max"):
            R = [ecdf_rank(np.asarray(M[n]["va"])[vy == 0], x) for n, x in zip(members, S)]
            out[k] = np.mean(R, axis=0) if kind == "rank_mean" else np.max(R, axis=0)
        elif kind == "zmax":  # 01-spam nb10: max of member scores standardised by their legit spread
            Z = []
            for n, x in zip(members, S):
                ref = np.asarray(M[n]["va"])[vy == 0]
                Z.append((x - np.mean(ref)) / (np.std(ref) + 1e-12))
            out[k] = np.max(Z, axis=0)
    if kind == "stack":  # LR meta-model on validation outputs (validation is not used for any test choice)
        from sklearn.linear_model import LogisticRegression
        F = {k: np.column_stack([logit(np.clip(M[n][k], 0, 1)) if np.min(M[n][k]) >= 0 and np.max(M[n][k]) <= 1
                                 else M[n][k] for n in members]) for k in ("va", "ev", "cal")}
        meta = LogisticRegression(max_iter=1000).fit(F["va"], vy)
        out = {k: meta.predict_proba(F[k])[:, 1] for k in ("va", "ev", "cal")}
    return out


def cascade(fast, heavy, M, lo, hi):
    """03-malware nb_05: the fast model decides outside [lo, hi]; inside, the heavy model's score is used."""
    out, frac = {}, None
    for k in ("va", "ev", "cal"):
        f, h = np.asarray(M[fast][k]), np.asarray(M[heavy][k])
        band = (f >= lo) & (f <= hi)
        out[k] = np.where(band, h, np.where(f > hi, 1.0 + f, f - 1.0))  # keeps fast-only decisions outside the band
        if k == "ev":
            frac = band.mean()
    return out, frac


def ensembles():
    D = joblib.load(C3 / "prep.joblib")
    vy = D["vy"]
    names = sorted(p.stem[2:] for p in C3.glob("m_*.joblib"))
    M = {n: joblib.load(C3 / f"m_{n}.joblib") for n in names}
    if all(a in M for a in ("iforest", "pca_rec", "gmm", "mahal")) and not (C3 / "m_rf_anom.joblib").exists():
        log("member rf_anom (RF + anomaly scores as features)")
        M["rf_anom"] = rf_plus_anomaly(D); joblib.dump(M["rf_anom"], C3 / "m_rf_anom.joblib")
    sel = dev_mask(D)
    y = np.array([a for a, _, _ in D["ev_meta"]])[sel]
    src = np.array([b for _, b, _ in D["ev_meta"]])[sel]

    print("\n== single members (dev, recall at FP rate; calibrated = 99th pct of calibration links) ==")
    for n in sorted(M, key=lambda n: -macro_recall_at(np.asarray(M[n]["ev"])[sel], y, src)):
        quick(n, M[n]["ev"], D, M[n]["cal"])

    num = [n for n in ("rf", "hgb", "et", "rf_anom", "mlp") if n in M]
    txt = [n for n in ("lr_text", "word_text", "charwb_text", "svm_text", "mnb_text", "lr_text_c30") if n in M]
    best_num = max(num, key=lambda n: macro_recall_at(np.asarray(M[n]["ev"])[sel], y, src))
    best_txt = max(txt, key=lambda n: macro_recall_at(np.asarray(M[n]["ev"])[sel], y, src))
    combos = {
        "W12 = rf + lr_text": ["rf", "lr_text"],
        f"best pair = {best_num} + {best_txt}": [best_num, best_txt],
        "rf + hgb + lr_text": ["rf", "hgb", "lr_text"],
        "rf + lr_text + mnb_text": ["rf", "lr_text", "mnb_text"],
        "rf + lr_text + word_text": ["rf", "lr_text", "word_text"],
        "all numeric + all text": num + txt,
        "course spam OR (mnb, lr_text, svm_text, word_text)": ["mnb_text", "lr_text", "svm_text", "word_text"],
    }
    results = {}
    print("\n== ensembles ==")
    for label, mem in combos.items():
        mem = [m for m in mem if m in M]
        for kind in ("prob_avg", "logit_avg", "rank_mean", "rank_max", "zmax", "stack"):
            if kind == "prob_avg" and any(np.min(M[m]["ev"]) < 0 for m in mem):
                continue
            c = combine(kind, mem, M, vy)
            results[f"{label} [{kind}]"] = c
            quick(f"{label} [{kind}]", c["ev"], D, c["cal"])

    print("\n== cascades (fast model decides outside the band) ==")
    W12 = results["W12 = rf + lr_text [logit_avg]"]
    M["W12"] = W12
    for fast in ("mnb_text", "lr_text"):
        for lo, hi in ((0.3, 0.7), (0.2, 0.8), (0.1, 0.9)):
            c, frac = cascade(fast, "W12", M, lo, hi)
            quick(f"cascade {fast} -> W12, band {lo}-{hi} ({frac:.0%} sent on)", c["ev"], D, c["cal"])

    best = max(results, key=lambda r: macro_recall_at(np.asarray(results[r]["ev"])[sel], y, src))
    print(f"\n== best ensemble: {best} ==")
    B = results[best]
    print("\n== threshold rules (aas src/thresholds.py) on the calibration links; dev FP and recall ==")
    for nm, f in (("quantile 1%", th_quantile), ("sigma k=3", th_sigma), ("mad k=3.5", th_mad), ("isodata", th_isodata),
                  ("otsu", th_otsu)):
        for lab, S in (("W12", W12), ("best", B)):
            t = f(np.asarray(S["cal"]))
            s = np.asarray(S["ev"])[sel]
            r = np.mean([np.mean(s[src == k] >= t) for k in sorted(set(src[y == 1]))])
            print(f"  {nm:12s} {lab:5s} thr {t:8.3f}  dev FP {np.mean(s[y == 0] >= t):6.2%}  recall {r:.1%}")

    print("\n== significance: best vs W12 ==")
    sb, sw = np.asarray(B["ev"])[sel], np.asarray(W12["ev"])[sel]
    tb, tw = th_quantile(np.asarray(B["cal"])), th_quantile(np.asarray(W12["cal"]))
    print("  McNemar at calibrated thresholds:", mcnemar(y, sb >= tb, sw >= tw))
    print("  bootstrap 95% CI, recall @1% FP: best", bootstrap(sb, y, src).round(3), "W12", bootstrap(sw, y, src).round(3))
    joblib.dump({"best": best, "results": {k: results[k] for k in (best, "W12 = rf + lr_text [logit_avg]")}},
                C3 / "ensembles.joblib")


if __name__ == "__main__":
    cmd = sys.argv[1]
    if cmd == "prep":
        prep()
    elif cmd == "member":
        run_members(sys.argv[2:])
    elif cmd == "ensemble":
        ensembles()
