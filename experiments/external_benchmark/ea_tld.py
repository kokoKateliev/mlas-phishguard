from pathlib import Path
import pickle, sys, math
from collections import Counter
REPO = str(Path(__file__).resolve().parents[2])
SP = str(Path(__file__).resolve().parent)
sys.path.insert(0, REPO); sys.path.insert(0, SP)
rows = pickle.load(open(SP + r"\ea_rows.pkl", "rb"))
D = pickle.load(open(REPO + r"\data\scratch\exp\data.pkl", "rb"))
tr = Counter()
for u, yy, p, _ in D["rows"] + D["jp_pool"]:
    if p == "train" and yy == 1:
        tr["IP" if u.is_ip else u.host.rsplit(".", 1)[-1]] += 1
tranco = Counter(d.rsplit(".", 1)[-1] for d in D["ranks"])
NP, NT = sum(tr.values()), sum(tranco.values())
def lr(t):  # log ratio phish share / tranco share, add-5 smoothing
    return math.log(((tr[t] + 5) / NP) / ((tranco[t] + 5) / NT))
P = [r for r in rows if r["y"] == 1]; L = [r for r in rows if r["y"] == 0]; FN = [r for r in P if r["e5"]]
for th in (1.0, 1.5, 2.0):
    f = lambda r: r["tld"] != "IP" and lr(r["tld"]) > th and not r["rank"]
    print(th, "FN", sum(map(f, FN)), "phish", sum(map(f, P)), "legit", sum(map(f, L)),
          Counter(r["tld"] for r in L if f(r)).most_common(5), Counter(r["tld"] for r in FN if f(r)).most_common(8))
for t in ("de","br","jp","com","me","shop","study","cfd","info","cat","top"):
    print(t, round(lr(t),2), tr[t], tranco[t])
# combined near-threshold rule: flagged FN with score>=0.5
f = lambda r: r["tld"] != "IP" and lr(r["tld"]) > 1.5 and not r["rank"] and r["s5"] >= 0.5
print("tld>1.5 & near (>=0.5) FN", sum(map(f, FN)))
