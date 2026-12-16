"""Train improved URL models and judge them on sources never used in training.

argv: exported branch code dir, repo dir. Reads/writes only data/scratch.

Variants
  A current      RF, 45 features, original data (Kaggle + PhishTank)
  B more data    RF, 45 features, + Hacker News (legit) + Phishing.Database (phishing)
  C popularity   RF, 50 features + Tranco rank, same data as B
  D n-grams old  char 3-5 gram TF-IDF + logistic regression, original data
  E n-grams      same, data as B
  F blend        average of C and E

Held out (never trained on, unseen domains only): JPCERT + OpenPhish phishing; Wikipedia external links
and Tranco homepages as legitimate. Variant choice uses validation data only.
"""
import hashlib
import io
import math
import sys
import time
import zipfile
from collections import Counter
from pathlib import Path

import joblib
import numpy as np
import pandas as pd

CODE, REPO = Path(sys.argv[1]), Path(sys.argv[2])
sys.path.insert(0, str(CODE))
from sklearn.ensemble import RandomForestClassifier  # noqa: E402
from sklearn.feature_extraction.text import TfidfVectorizer  # noqa: E402
from sklearn.linear_model import LogisticRegression  # noqa: E402
from sklearn.metrics import average_precision_score  # noqa: E402

from ml.features import FEATURE_NAMES, FEATURE_SETS, matrix  # noqa: E402
from ml.groups import group_for_host, registrable_domain  # noqa: E402
from ml.parse import strip_www, try_parse  # noqa: E402

SC = REPO / "data" / "scratch"
EXT = SC / "external"
OUT = SC / "improved"
OUT.mkdir(exist_ok=True)
rng = np.random.default_rng(7)
T0 = time.time()


def log(msg):
    print(f"[{time.time()-T0:6.0f}s] {msg}", flush=True)


def group(p):
    return group_for_host(p.host, p.is_ip, True)


def lines(path):
    return [x.strip() for x in open(path, encoding="utf-8", errors="replace") if x.strip()]


def parse_all(urls):
    return [p for p in (try_parse(u)[0] for u in urls) if p is not None]


# ---------------------------------------------------------------- original data
PROC = next((SC / "processed").glob("ds-*"))
rec = pd.read_csv(PROC / "records.csv.gz", usecols=["record_id", "raw_url", "label"], low_memory=False)
asg = pd.read_csv(next(PROC.glob("split-*.assignments.csv.gz")), usecols=["record_id", "partition"])
orig = rec.merge(asg, on="record_id")
parsed = [try_parse(u, missing_scheme="infer_http")[0] for u in orig.raw_url]
keep = [p is not None for p in parsed]
orig = orig[keep].reset_index(drop=True)
orig["p"] = [p for p in parsed if p is not None]
orig["g"] = [group(p) for p in orig.p]
log(f"original data {len(orig)}")

# ---------------------------------------------------------------- new training data
frozen_eval_groups = set(orig.loc[orig.partition != "train", "g"])
known = {p.normalized_key for p in orig.p}


def new_source(urls, label, per_group, limit):
    order = rng.permutation(len(urls))
    seen, out = Counter(), []
    for i in order:
        p = try_parse(urls[i])[0]
        if p is None or p.normalized_key in known:
            continue
        g = group(p)
        if g in frozen_eval_groups or seen[g] >= per_group:
            continue
        seen[g] += 1
        known.add(p.normalized_key)
        part = "val" if int(hashlib.sha256(g.encode()).hexdigest(), 16) % 100 < 15 else "train"
        out.append((p, g, label, part))
        if len(out) >= limit:
            break
    return pd.DataFrame(out, columns=["p", "g", "label", "partition"])


hn = new_source(lines(EXT / "hn_train/urls.txt") + lines(EXT / "hn/stories.txt"), 0, per_group=15, limit=80000)
pdb = new_source(lines(EXT / "phishdb/active.txt"), 1, per_group=4, limit=60000)
log(f"new data: Hacker News legit {len(hn)}, Phishing.Database phishing {len(pdb)}")
mixed = pd.concat([orig[["p", "g", "label", "partition"]], hn, pdb], ignore_index=True)

# ---------------------------------------------------------------- held-out sets
seen_groups = set(mixed.g)


def heldout(name, urls, per_group=3, limit=30000):
    seen, out = Counter(), []
    for i in rng.permutation(len(urls)):
        p = try_parse(urls[i])[0]
        if p is None:
            continue
        g = group(p)
        if g in seen_groups or seen[g] >= per_group:
            continue
        seen[g] += 1
        out.append(p)
        if len(out) >= limit:
            break
    log(f"held out {name}: {len(out)} of {len(urls)}")
    return out


with zipfile.ZipFile(EXT / "tranco/top1m.zip") as z:
    tranco = [line.strip().split(",") for line in io.TextIOWrapper(z.open("top-1m.csv"), "utf-8")]
RANK = {d: int(r) for r, d in tranco}
HELD = {
    "phish": heldout("JPCERT+OpenPhish phishing", lines(EXT / "jpcert/urls.txt") + lines(REPO / "data/raw/openphish/feed.txt")),
    "wiki": heldout("Wikipedia links (legit)", lines(EXT / "wikipedia/urls.txt")),
    "tranco": heldout("Tranco homepages (legit)", [f"https://{d}/" for _, d in tranco[:100000]]),
}


# ---------------------------------------------------------------- representations
def popularity(p):
    reg = registrable_domain(p.host, p.is_ip)
    r = RANK.get(reg) if reg else None
    return math.log10(r) if r else 7.0  # 7 = not in the top million


def numeric(ps):
    return matrix(ps).astype(np.float32)


def with_pop(X, ps):
    return np.hstack([X, np.array([[popularity(p)] for p in ps], dtype=np.float32)])


def text(p):
    s = strip_www(p.host, p.is_ip) + p.path + (("?" + p.query) if p.query else "")
    return s.lower()[:300]


base_cols = [FEATURE_NAMES.index(n) for n in FEATURE_SETS["full"]]
X = numeric(list(mixed.p))
Xpop = with_pop(X, list(mixed.p))
HX = {k: numeric(v) for k, v in HELD.items()}
HXpop = {k: with_pop(HX[k], v) for k, v in HELD.items()}
log("numeric features done")

y = mixed.label.to_numpy().astype(int)
is_orig = np.zeros(len(mixed), bool)
is_orig[: len(orig)] = True
tr_all = (mixed.partition == "train").to_numpy()
tr_old = tr_all & is_orig
va = (mixed.partition == "val").to_numpy()
te = (mixed.partition == "test").to_numpy()  # original test only
texts = [text(p) for p in mixed.p]
htexts = {k: [text(p) for p in v] for k, v in HELD.items()}

val_s, test_s, held_s = {}, {}, {}


def run_rf(name, M, HM, train_mask, cols=None):
    cols = list(range(M.shape[1])) if cols is None else cols
    clf = RandomForestClassifier(n_estimators=150, min_samples_leaf=2, n_jobs=-1, random_state=7)
    clf.fit(M[train_mask][:, cols], y[train_mask])
    val_s[name] = clf.predict_proba(M[va][:, cols])[:, 1]
    test_s[name] = clf.predict_proba(M[te][:, cols])[:, 1]
    held_s[name] = {k: clf.predict_proba(v[:, cols])[:, 1] for k, v in HM.items()}
    log(f"trained {name}")
    return clf


def run_ngram(name, train_mask):
    vec = TfidfVectorizer(analyzer="char", ngram_range=(3, 5), min_df=5, max_features=300000, sublinear_tf=True,
                          lowercase=False, dtype=np.float32)
    idx = np.flatnonzero(train_mask)
    Xt = vec.fit_transform([texts[i] for i in idx])
    clf = LogisticRegression(C=5.0, solver="liblinear", max_iter=300)
    clf.fit(Xt, y[idx])
    score = lambda t: clf.predict_proba(vec.transform(t))[:, 1]  # noqa: E731
    val_s[name] = score([texts[i] for i in np.flatnonzero(va)])
    test_s[name] = score([texts[i] for i in np.flatnonzero(te)])
    held_s[name] = {k: score(v) for k, v in htexts.items()}
    log(f"trained {name}")
    return vec, clf


run_rf("A current", X, HX, tr_old, base_cols)
run_rf("B more data", X, HX, tr_all, base_cols)
rf_c = run_rf("C data+popularity", Xpop, HXpop, tr_all)
run_ngram("D n-grams old data", tr_old)
vec_e, clf_e = run_ngram("E data+n-grams", tr_all)
blend = "F blend C+E"
val_s[blend] = (val_s["C data+popularity"] + val_s["E data+n-grams"]) / 2
test_s[blend] = (test_s["C data+popularity"] + test_s["E data+n-grams"]) / 2
held_s[blend] = {k: (held_s["C data+popularity"][k] + held_s["E data+n-grams"][k]) / 2 for k in HELD}

joblib.dump({"vectorizer": vec_e, "classifier": clf_e}, OUT / "ngram.joblib", compress=3)
joblib.dump({"scores_val": val_s, "scores_test": test_s, "scores_held": held_s, "y_val": y[va], "y_test": y[te]},
            OUT / "scores.joblib", compress=3)


def at_fpr(neg, pos, f):
    t = np.quantile(neg, 1 - f)
    return float(np.mean(pos > t))


print("\nVALIDATION (used to choose): average precision, mixed sources")
for n in val_s:
    print(f"  {n:20s} AP {average_precision_score(y[va], val_s[n]):.3f}")
for title, neg_key in (("HELD OUT: phishing caught, false alarms measured on Wikipedia links", "wiki"),
                       ("HELD OUT: phishing caught, false alarms measured on Tranco homepages", "tranco")):
    print(f"\n{title}")
    print(f"  {'variant':20s} {'@1%':>7s} {'@3%':>7s} {'@5%':>7s}")
    for n in val_s:
        h = held_s[n]
        print(f"  {n:20s} " + " ".join(f"{at_fpr(h[neg_key], h['phish'], f):7.1%}" for f in (0.01, 0.03, 0.05)))
print("\nORIGINAL TEST SPLIT (same sources as old training data): recall at 1% / 3% false alarms")
yt = y[te]
for n in val_s:
    s = test_s[n]
    print(f"  {n:20s} {at_fpr(s[yt==0], s[yt==1], 0.01):7.1%} {at_fpr(s[yt==0], s[yt==1], 0.03):7.1%}")
log("done")
