"""Download the extra public lists that ml.train_blend needs, into data/extra/.

    python -m ml.fetch_extra

Sources are listed in dataset_links.md. Nothing in the lists is visited.
"""

from __future__ import annotations

import json
import sys
import time
import urllib.request

from ml.config import repo_path

PHISHING = "https://raw.githubusercontent.com/Phishing-Database/Phishing.Database/master/phishing-links-ACTIVE.txt"
TRANCO = "https://tranco-list.eu/top-1m.csv.zip"
HN = "https://hn.algolia.com/api/v1/search_by_date?tags=story&hitsPerPage=1000&numericFilters="


def _get(url: str) -> bytes:
    req = urllib.request.Request(url, headers={"User-Agent": "link-list-client/1.0"})
    with urllib.request.urlopen(req, timeout=300) as r:
        return r.read()


def hacker_news(pages: int = 120) -> list[str]:
    """Links of stories with more than 5 points, newest first."""
    urls: dict[str, None] = {}
    before = None
    for _ in range(pages):
        query = "points%3E5" + (f",created_at_i%3C{before}" if before else "")
        hits = json.loads(_get(HN + query))["hits"]
        if not hits:
            break
        urls.update({h["url"]: None for h in hits if h.get("url")})
        before = hits[-1]["created_at_i"]
        time.sleep(0.3)
    return list(urls)


def main() -> int:
    out = repo_path("data/extra")
    out.mkdir(parents=True, exist_ok=True)
    (out / "phishing_database.txt").write_bytes(_get(PHISHING))
    print("phishing_database.txt done", flush=True)
    (out / "tranco.zip").write_bytes(_get(TRANCO))
    print("tranco.zip done", flush=True)
    urls = hacker_news()
    (out / "hackernews.txt").write_text("\n".join(urls), encoding="utf-8")
    print(f"hackernews.txt done ({len(urls)} links)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
