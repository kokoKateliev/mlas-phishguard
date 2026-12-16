import csv, io, json, sys, time, urllib.request
from pathlib import Path
REPO = Path(sys.argv[1]); OUT = REPO / "data/scratch/bench"
UA = {"User-Agent": "link-list-client/1.0"}

def get(url, timeout=120):
    try:
        with urllib.request.urlopen(urllib.request.Request(url, headers=UA), timeout=timeout) as r:
            return r.read()
    except Exception as exc:
        print("  error", type(exc).__name__, str(exc)[:80], flush=True)
        return None

# PhishTank entries added since the 9 December snapshot
old = set()
with open(REPO / "data/raw/phishtank/verified_online.csv", encoding="utf-8", errors="replace") as f:
    for row in csv.DictReader(f):
        old.add(row["url"].strip())
raw = get("http://data.phishtank.com/data/online-valid.csv", timeout=600)
new = []
if raw:
    for row in csv.DictReader(io.StringIO(raw.decode("utf-8", "replace"))):
        if row["url"].strip() not in old:
            new.append(row["url"].strip())
(OUT / "phishtank_new.txt").write_text("\n".join(new), encoding="utf-8")
print("phishtank_new:", len(new), flush=True)

for lang, target in (("en", 20000), ("fr", 6000), ("es", 5000), ("ja", 5000), ("nl", 4000)):
    path = OUT / f"wiki_{lang}.txt"
    links = dict.fromkeys(x for x in path.read_text(encoding="utf-8").split() if x) if path.exists() else {}
    api = (f"https://{lang}.wikipedia.org/w/api.php?action=query&generator=random&grnnamespace=0&grnlimit=50"
           "&prop=extlinks&ellimit=max&format=json")
    errors = 0
    for _ in range(2500):
        if len(links) >= target or errors >= 25:
            break
        raw = get(api, timeout=60)
        if raw is None:
            errors += 1
            time.sleep(10)
            continue
        for page in json.loads(raw).get("query", {}).get("pages", {}).values():
            for e in page.get("extlinks", []):
                u = e.get("*", "")
                u = "https:" + u if u.startswith("//") else u
                if u.startswith(("http://", "https://")) and "archive.org" not in u and "wikipedia.org" not in u:
                    links[u] = 1
        time.sleep(0.5)
    path.write_text("\n".join(links), encoding="utf-8")
    print(f"wiki_{lang}: {len(links)} (errors {errors})", flush=True)
