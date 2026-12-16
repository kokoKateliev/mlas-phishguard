"""Fetch a "random links" benchmark into data/scratch/bench/ (gitignored). Nothing listed is visited.

- phishdb_new.txt   Phishing.Database ACTIVE links not present in the 9 December copy (newer than training)
- openphish.txt     today's OpenPhish feed
- jpcert.txt        JPCERT/CC 2026 lists (all months available)
- wiki_<lang>.txt   external links cited on random Wikipedia articles, several languages
"""
import csv
import io
import json
import sys
import time
import urllib.request
from pathlib import Path

REPO = Path(sys.argv[1])
OUT = REPO / "data" / "scratch" / "bench"
OUT.mkdir(parents=True, exist_ok=True)
UA = {"User-Agent": "link-list-client/1.0"}


def get(url, tries=4, timeout=120):
    for i in range(tries):
        try:
            with urllib.request.urlopen(urllib.request.Request(url, headers=UA), timeout=timeout) as r:
                return r.read()
        except Exception as exc:
            if "404" in str(exc) or i == tries - 1:
                return None
            time.sleep(5 * (i + 1))


def save(name, urls):
    (OUT / name).write_text("\n".join(dict.fromkeys(urls)), encoding="utf-8")
    print(f"{name}: {len(set(urls))}", flush=True)


old = set((REPO / "data/scratch/external/phishdb/active.txt").read_text(encoding="utf-8", errors="replace").split())
raw = get("https://raw.githubusercontent.com/Phishing-Database/Phishing.Database/master/phishing-links-ACTIVE.txt", timeout=600)
new = [u for u in raw.decode("utf-8", "replace").split() if u not in old]
save("phishdb_new.txt", new)

raw = get("https://openphish.com/feed.txt")
save("openphish.txt", raw.decode("utf-8", "replace").split() if raw else [])

jp = []
for m in range(1, 13):
    raw = get(f"https://raw.githubusercontent.com/JPCERTCC/phishurl-list/main/2026/2026{m:02d}.csv")
    if raw is None:
        continue
    months = m
    for row in csv.reader(io.StringIO(raw.decode("utf-8-sig", "replace"))):
        jp += [c.strip() for c in row if c.startswith(("http://", "https://"))]
save("jpcert.txt", jp)
print("jpcert last month:", months, flush=True)

for lang, target in (("en", 25000), ("de", 6000), ("fr", 6000), ("es", 5000), ("pt", 5000), ("ja", 5000), ("nl", 4000)):
    links = {}
    api = (f"https://{lang}.wikipedia.org/w/api.php?action=query&generator=random&grnnamespace=0&grnlimit=50"
           "&prop=extlinks&ellimit=max&format=json")
    for _ in range(1500):
        raw = get(api, tries=3, timeout=60)
        if raw is None:
            break
        for page in json.loads(raw).get("query", {}).get("pages", {}).values():
            for e in page.get("extlinks", []):
                u = e.get("*", "")
                u = "https:" + u if u.startswith("//") else u
                if u.startswith(("http://", "https://")) and "archive.org" not in u and "wikipedia.org" not in u:
                    links[u] = 1
        if len(links) >= target:
            break
        time.sleep(0.3)
    save(f"wiki_{lang}.txt", list(links))
