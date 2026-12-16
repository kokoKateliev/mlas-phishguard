"""Second pass: near-miss counts, campaign templates, TLD prior FP sources, rule simulations (dev only)."""
from pathlib import Path
import pickle
import re
import sys
from collections import Counter

REPO = str(Path(__file__).resolve().parents[2])
SP = str(Path(__file__).resolve().parent)
sys.path.insert(0, REPO)
sys.path.insert(0, SP)
import numpy as np  # noqa: E402
from ml.groups import registrable_domain  # noqa: E402

rows = pickle.load(open(SP + r"\ea_rows.pkl", "rb"))
D = pickle.load(open(REPO + r"\data\scratch\exp\data.pkl", "rb"))
P = [r for r in rows if r["y"] == 1]
L = [r for r in rows if r["y"] == 0]
FN = [r for r in P if r["e5"]]
t5 = 0.642
s = np.array([r["s5"] for r in FN])
print("FN score bins:", {f"{a:.1f}-{b:.1f}": int(((s >= a) & (s < b)).sum()) for a, b in
                         ((0, .2), (.2, .4), (.4, .5), (.5, .6), (.6, .65))})
ls = np.sort([r["s5"] for r in L])[::-1]
print("legit scores rank 50..60:", ls[50:60].round(3), "rank 100:", ls[100].round(3), "rank 200:", ls[200].round(3))

# legacy vs new TLD
LEGACY = {"com", "net", "org", "edu", "gov", "mil", "int", "info", "biz"}


def is_new_g(t):
    return t not in LEGACY and len(t) > 2 and t != "IP" and not t.startswith("xn--")


print("\nnew gTLD (not legacy, not ccTLD): FN", sum(is_new_g(r["tld"]) for r in FN), "phish",
      sum(is_new_g(r["tld"]) for r in P), "legit", sum(is_new_g(r["tld"]) for r in L),
      Counter(r["tld"] for r in L if is_new_g(r["tld"])).most_common(8))

# TLD prior >0.8 legit sources
tr = [(u, yy) for u, yy, p, _ in D["rows"] + D["jp_pool"] if p == "train"]
tc, tp = Counter(), Counter()
for u, yy in tr:
    t = "IP" if u.is_ip else u.host.rsplit(".", 1)[-1]
    tc[t] += 1
    tp[t] += yy
base = sum(yy for _, yy in tr) / len(tr)
prior = lambda t: (tp[t] + 20 * base) / (tc[t] + 20)  # noqa: E731
print("legit dev TLDs with prior>0.8:", [(t, n, round(prior(t), 2)) for t, n in
                                         Counter(r["tld"] for r in L if prior(r["tld"]) > 0.8).most_common(8)])
print("jp prior", round(prior("jp"), 2), "train n", tc["jp"])

# path shape templates
def shape(url):
    m = re.match(r"https?://([^/?]+)(.*)", url)
    host, rest = m.group(1), m.group(2)
    rest = re.sub(r"[a-z]+", "a", rest)
    rest = re.sub(r"[A-Z]+", "A", rest)
    rest = re.sub(r"[0-9]+", "0", rest)
    return rest[:40]


fs = Counter(shape(r["url"]) for r in FN)
ls_ = Counter(shape(r["url"]) for r in L)
print("\nFN path shapes (FN count / all-phish / legit):")
ps = Counter(shape(r["url"]) for r in P)
for k, n in fs.most_common(15):
    print(f"  {k!r:35s} {n:4d} {ps[k]:4d} {ls_[k]:4d}  e.g. {[r['url'][:70] for r in FN if shape(r['url']) == k][:2]}")

# campaign templates: repeated non-host path across distinct domains
pathkey = lambda url: re.sub(r"https?://[^/?]+", "", url)  # noqa: E731
fp_paths = Counter(pathkey(r["url"]) for r in FN if pathkey(r["url"]) not in ("", "/"))
print("\nrepeated literal paths among FNs (count, distinct domains):")
for k, n in fp_paths.most_common(12):
    if n < 2:
        break
    doms = {r["reg"] for r in FN if pathkey(r["url"]) == k}
    print(f"  {n:3d} {len(doms):3d} {k[:70]}")

# pseudo-word (Markov) subdomain + two path words pattern
PSW = re.compile(r"^https://[a-z]{5,20}\.[a-z0-9]{5,15}\.com/[a-z]{5,20}/[a-z]{5,20}$")
f = lambda r: bool(PSW.match(r["url"]))  # noqa: E731
print("\npseudo-word sub + /word/word template: FN", sum(map(f, FN)), "phish", sum(map(f, P)), "legit", sum(map(f, L)))
RP = re.compile(r"/(page|content|archive|cart|press)/[a-z]{10}$")
f = lambda r: bool(RP.search(r["url"]))  # noqa: E731
print("/(page|content|...)/[a-z]{10}: FN", sum(map(f, FN)), "phish", sum(map(f, P)), "legit", sum(map(f, L)))

# root-path FNs: what do the labels look like
root = [r for r in FN if r["path"] == "root"]
print("\nroot FNs:", len(root), "tld", Counter(r["tld"] for r in root).most_common(6),
      "has subdomain", sum(bool(r["sub"]) for r in root), "rand label", sum(r["rand"] for r in root),
      "hyphen", sum("-" in r["lab"] for r in root), "digits", sum(any(c.isdigit() for c in r["lab"]) for r in root))
print(" examples:", [r["url"][:60] for r in root[5:25]])
legit_root = [r for r in L if r["path"] == "root"]
print("legit root:", len(legit_root), "ranked", sum(bool(r["rank"]) for r in legit_root))

# training-data: were these templates present in training (JPCERT pool)?
train_paths = Counter()
for u, yy, p, src in D["rows"] + D["jp_pool"]:
    if yy == 1:
        train_paths[u.path] += 1
for k in ["/domesticescv/shoufu/standardsets/reevglularcidio=PR1002", "/jiwhsaly/company", "/screen/", "/cloud.doc",
          "/VioletStowe/", "/addr.php", "/Home.php"]:
    print(f"  training phish with path {k[:40]!r}: {train_paths[k.split('reevg')[0] if 'shoufu' in k else k]}")
jpp = Counter(src for *_, src in D["jp_pool"])
print("jp pool sources", jpp, "size", len(D["jp_pool"]))

# blogspot
print("\nblogspot legit dev:", [r["url"][:60] for r in L if r["plat"] == "blogspot.com"][:5])
print("blogspot phish dev:", [(r["url"][:60], round(r["s5"], 2)) for r in P if r["plat"] == "blogspot.com"][:11])

# simulate rule: platform host + (hyphen or brand or digits in first label) -> legit hits
def plat_suspicious(r):
    if not r["plat"]:
        return False
    first = r["sub"].split(".")[-1] if r["sub"] else ""
    return bool(first) and (r["brand"] or r["sub_rand"] or "-" in first or any(c.isdigit() for c in first))


print("\nplatform & sub suspicious: FN", sum(map(plat_suspicious, FN)), "phish", sum(map(plat_suspicious, P)),
      "legit", sum(map(plat_suspicious, L)))
print("FP IP hosts legit dev total", sum(r["ip"] for r in L), "phish", sum(r["ip"] for r in P))
