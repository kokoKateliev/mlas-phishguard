"""Where does the current blend fail on random links? Dev half only."""
from pathlib import Path
import pickle
import re
import sys
from collections import Counter

import joblib
import numpy as np

sys.path.insert(0, str(Path(__file__).resolve().parent))
import bench  # noqa: E402
from ml.groups import registrable_domain  # noqa: E402

rows, test = bench.training_rows()
B = bench.benchmark(rows, test)
pickle.dump((rows, test, B), open(bench.SC / "bench_cache.pkl", "wb"))
for k, v in B.items():
    print(f"{k:22s} total {len(v):6d}  dev {sum(h == 'dev' for *_, h in v):6d}")

model = joblib.load(bench.SC / "artifacts/models/blend/model.joblib")
import json  # noqa: E402

man = json.load(open(bench.SC / "artifacts/models/blend/manifest.json"))
t_serve = man["threshold"]

dev = {k: [(u, y) for u, y, h in v if h == "dev"] for k, v in B.items()}
legit = [u for k, v in dev.items() if k.startswith("legit") for u, _ in v]
phish = [u for k, v in dev.items() if k.startswith("phish") for u, _ in v]
sl, sp = model.score_urls(legit), model.score_urls(phish)
t1 = np.quantile(sl, 0.99)
print(f"\nserved threshold {t_serve:.3f}: legit flagged {np.mean(sl >= t_serve):.2%}, phishing caught {np.mean(sp >= t_serve):.1%}")
print(f"threshold for 1% FP on dev legit {t1:.3f}: phishing caught {np.mean(sp > t1):.1%}")
for k, v in dev.items():
    s = model.score_urls([u for u, _ in v])
    tag = "flagged" if k.startswith("legit") else "caught"
    print(f"  {k:22s} n={len(v):5d}  {tag} @served {np.mean(s >= t_serve):6.1%}  @1%FP {np.mean(s > t1):6.1%}")


def tld(u):
    return "ip" if u.is_ip else u.host.rsplit(".", 1)[-1]


def traits(u):
    reg = registrable_domain(u.host, u.is_ip) or ""
    sub = u.host[: -len(reg)].rstrip(".") if reg and u.host.endswith(reg) else ""
    sub = sub[4:] if sub.startswith("www") else sub
    t = {
        "subdomain": bool(sub.strip(".")),
        "bare_root": len(u.path) <= 1 and not u.query,
        "long_path>60": len(u.path) > 60,
        "query": bool(u.query),
        "http": u.scheme == "http",
        "non_ascii/idn": "xn--" in u.host or bool(re.search(r"%[89a-fA-F][0-9a-fA-F]", u.path)),
        "digits_in_host": bool(re.search(r"\d", reg)),
        "hyphen_in_reg": "-" in reg,
        "wp_path": "/wp-" in u.path,
        "file_ext": bool(re.search(r"\.(php|html?|aspx?)$", u.path, re.I)),
    }
    return t


def profile(urls, mask, title):
    err = [u for u, m in zip(urls, mask) if m]
    print(f"\n{title}: {len(err)} of {len(urls)}")
    for key in traits(urls[0]):
        a = np.mean([traits(u)[key] for u in err]) if err else 0
        b = np.mean([traits(u)[key] for u in urls])
        print(f"  {key:16s} errors {a:6.1%}   all {b:6.1%}")
    print("  top TLDs among errors:", Counter(tld(u) for u in err).most_common(10))
    print("  top TLDs overall     :", Counter(tld(u) for u in urls).most_common(10))
    return err


fp = profile(legit, sl > t1, "FALSE POSITIVES at 1% FP (legit dev)")
fn = profile(phish, sp <= t1, "FALSE NEGATIVES at 1% FP (phishing dev)")


def red(u):
    s = f"{u.scheme}://{u.host}{u.path}{'?' + u.query if u.query else ''}"
    s = s.replace("http", "hxxp", 1).replace(".", "[.]")
    return s[:110]


rng = np.random.default_rng(3)
print("\nSample false positives:")
for i in rng.choice(len(fp), min(25, len(fp)), replace=False):
    print("  ", red(fp[i]))
print("\nSample false negatives:")
for i in rng.choice(len(fn), 35, replace=False):
    print("  ", red(fn[i]))
print("\nFN registrable domains (top):", Counter(bench.site(u) for u in fn).most_common(15))
