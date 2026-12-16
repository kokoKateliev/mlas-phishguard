from pathlib import Path
import pickle, re
from collections import Counter
SP = str(Path(__file__).resolve().parent)
rows = pickle.load(open(SP + r"\ea_rows.pkl", "rb"))
P = [r for r in rows if r["y"] == 1]; L = [r for r in rows if r["y"] == 0]
FP = [r for r in L if r["e5"]]
R = re.compile(r"\.(ac|go|lg|ed|or|gov|gouv|gob|edu|mil|govt|nic|sch|kommune|museum)\.[a-z]{2,3}$|\.(gov|edu)$|\.(tokyo|osaka|hokkaido|kyoto|[a-z]+)\.jp$")
f = lambda r: bool(R.search(r["url"].split("/")[2]))
print("restricted SLD: FP", sum(map(f, FP)), "legit", sum(map(f, L)), "phish", sum(map(f, P)), [r["url"][:50] for r in P if f(r)][:5])
print("FP jp:", [r["url"][:60] for r in FP if r["tld"] == "jp"])
