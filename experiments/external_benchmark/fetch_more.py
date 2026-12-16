"""Download held-out (JPCERT, Wikipedia external links) and extra training (Hacker News) lists.

argv: output dir (data/scratch/external). Sends only a generic client name.
"""
import csv
import io
import json
import sys
import time
import urllib.request
from pathlib import Path

OUT = Path(sys.argv[1])
UA = {"User-Agent": "link-list-client/1.0"}


def get(url, tries=4):
    for i in range(tries):
        try:
            return urllib.request.urlopen(urllib.request.Request(url, headers=UA), timeout=60).read()
        except Exception as exc:  # rate limits and network hiccups
            if "404" in str(exc) or i == tries - 1:
                return None
            time.sleep(5 * (i + 1))


# JPCERT/CC confirmed phishing URLs, 2026
(OUT / "jpcert").mkdir(exist_ok=True)
urls = {}
for m in range(1, 13):
    raw = get(f"https://raw.githubusercontent.com/JPCERTCC/phishurl-list/main/2026/2026{m:02d}.csv")
    if raw is None:
        continue
    for row in csv.reader(io.StringIO(raw.decode("utf-8-sig", errors="replace"))):
        for cell in row:
            if cell.startswith(("http://", "https://")):
                urls[cell.strip()] = 1
(OUT / "jpcert" / "urls.txt").write_text("\n".join(urls), encoding="utf-8")
print("jpcert", len(urls), flush=True)

# External links cited on random English Wikipedia articles
(OUT / "wikipedia").mkdir(exist_ok=True)
links = {}
base = ("https://en.wikipedia.org/w/api.php?action=query&generator=random&grnnamespace=0&grnlimit=50"
        "&prop=extlinks&ellimit=max&format=json")
for i in range(150):
    raw = get(base)
    if raw is None:
        break
    for page in json.loads(raw).get("query", {}).get("pages", {}).values():
        for e in page.get("extlinks", []):
            u = e.get("*", "")
            u = "https:" + u if u.startswith("//") else u
            # archive copies embed another URL and would dominate the sample
            if u.startswith(("http://", "https://")) and "web.archive.org" not in u:
                links[u] = 1
    if len(links) >= 20000:
        break
    time.sleep(0.4)
(OUT / "wikipedia" / "urls.txt").write_text("\n".join(links), encoding="utf-8")
print("wikipedia", len(links), flush=True)

# Hacker News stories with >5 points (training data, much of it on personal and project subdomains)
(OUT / "hn_train").mkdir(exist_ok=True)
hn, before = {}, None
for i in range(120):
    f = "points%3E5" + (f",created_at_i%3C{before}" if before else "")
    raw = get(f"https://hn.algolia.com/api/v1/search_by_date?tags=story&hitsPerPage=1000&numericFilters={f}")
    if raw is None:
        break
    hits = json.loads(raw)["hits"]
    if not hits:
        break
    hn.update({h["url"]: 1 for h in hits if h.get("url")})
    before = hits[-1]["created_at_i"]
    time.sleep(0.3)
(OUT / "hn_train" / "urls.txt").write_text("\n".join(hn), encoding="utf-8")
print("hn_train", len(hn), flush=True)
