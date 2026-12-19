# Datasets used in PhishGuard

Last updated 18 December 2026. Raw files are kept in `data/`, which is gitignored: share the links, not the data.

## How to download the data and where to put it

All commands run from the repository root, with the virtual environment from the README active. Everything goes under
`data/`, which git ignores. When you are done, the layout should be:

```
data/
  raw/
    kaggle/urldata.csv                          step 1 (required)
    phishtank/verified_online.csv               step 2 (required)
    phishtank-2026-12-09/verified_online.csv    step 2 (blend model only, a copy of the file above)
    openphish/feed.txt                          step 3 (optional)
  extra/                                        step 4 (blend model only)
    phishing_database.txt  tranco.csv  hackernews.txt  jpcert.txt
    phreshphish_phish.txt  phreshphish_legit.txt  wikipedia_links.txt
```

1. **Kaggle (benign URLs, required).** Sign in to Kaggle, open
   [Malicious and Benign URLs](https://www.kaggle.com/datasets/siddharthkumar25/malicious-and-benign-urls), click
   **Download**, unzip the archive and put `urldata.csv` in `data/raw/kaggle/`. It can't be downloaded by script
   because Kaggle needs a login.
2. **PhishTank (phishing URLs, required).** The submission zip already has our 9 December 2026 file in
   `data/raw/phishtank/` (and a copy in `data/raw/phishtank-2026-12-09/` for the blend), with its `snapshot.json`, so you
   don't have to download anything. PhishTank only serves today's feed, so a new download gives different phishing URLs
   and **the numbers will not match the report**. To refresh anyway, run `python -m ml.acquire fetch phishtank`: it
   downloads the current verified feed (no account needed) into `data/raw/phishtank/verified_online.csv` and records its
   hash. That also overwrites the tracked files in `artifacts/snapshots/`; `git restore artifacts/snapshots` puts ours
   back.
3. **OpenPhish (optional external check).** `python -m ml.acquire fetch openphish` saves the feed to
   `data/raw/openphish/feed.txt`. Its terms forbid redistribution, and it changes daily.
4. **Extra lists for the blend model (only to retrain the blend).** Run
   `pip install -r requirements-blend.txt`, then `python -m ml.fetch_extra` (about 30 minutes, ~130 MB). It downloads
   the seven pinned files above into `data/extra/` and ends by comparing each with the hashes in
   `configs/extra_data.json`; `python -m ml.fetch_extra --check` repeats that check. Hacker News and Wikipedia are live
   sources, so those two may print `DIFFERENT`; the others must print `same`.
5. **Not needed to reproduce the report.** The trusted-data sources (Tranco, PhiUSIIL, Common Crawl) can be fetched
   with `python -m ml.acquire fetch tranco|phiusiil|commoncrawl`, and the exploratory files under `data/scratch/` were
   only used in experiments.

## Used for the project's reported results

| Dataset | Contains | Link | Local file |
|---|---|---|---|
| Kaggle: Malicious and Benign URLs | Legitimate URLs (only the benign rows are used) | https://www.kaggle.com/datasets/siddharthkumar25/malicious-and-benign-urls | `data/raw/kaggle/urldata.csv` (needs a Kaggle login) |
| PhishTank verified feed | Phishing URLs | http://data.phishtank.com/data/online-valid.csv ([info](https://phishtank.org/developer_info.php)) | `data/raw/phishtank/verified_online.csv` |
| OpenPhish community feed | Phishing URLs, external check only | https://openphish.com/feed.txt ([terms](https://www.openphish.com/terms.html)) | `data/raw/openphish/feed.txt` |

OpenPhish allows academic use but **not redistribution**, so leave it out of the submission ZIP.

## Used for the blend model and for experiments

| Dataset | Contains | Link | Used for | Local file (in `data/scratch/external/`) |
|---|---|---|---|---|
| Phishing.Database | Phishing URLs (active links list) | https://github.com/Phishing-Database/Phishing.Database ([file](https://raw.githubusercontent.com/Phishing-Database/Phishing.Database/master/phishing-links-ACTIVE.txt)) | Testing, then extra training | `phishdb/active.txt` |
| Tranco top sites | Popular domains | https://tranco-list.eu ([file](https://tranco-list.eu/top-1m.csv.zip)) | Legitimate test homepages, popularity feature | `tranco/top1m.zip` |
| Hacker News (Algolia API) | Links people submitted and upvoted | https://hn.algolia.com/api | Legitimate links for testing and training | `hn/stories.txt`, `hn_train/urls.txt` |
| JPCERT/CC phishing URL list | Confirmed phishing URLs, one CSV per month (mostly Japanese brands) | https://github.com/JPCERTCC/phishurl-list | Blend training (2025-01 to 2026-06); held-out test (2026-07 to 09) | `data/extra/jpcert.txt`, `data/scratch/bench/jpcert_dated.csv` |
| PhreshPhish | Phishing and legitimate URLs with pages, Jul 2024 – Sep 2025 (CC-BY-4.0) | https://huggingface.co/datasets/phreshphish/phreshphish | Blend v3 training (url and label columns only) | `data/extra/phreshphish_{phish,legit}.txt` |
| PhiUSIIL Phishing URL Dataset (UCI, id 967) | Legitimate URLs (only label 1 is used; all are bare home pages) | https://archive.ics.uci.edu/dataset/967/phiusiil+phishing+url+dataset ([file](https://archive.ics.uci.edu/static/public/967/phiusiil+phishing+url+dataset.zip)) | Trusted-data experiment | `data/raw/phiusiil/` |
| Common Crawl URL index (CDX API) | URLs captured on Tranco top domains (index only, no pages) | https://index.commoncrawl.org ([crawls](https://index.commoncrawl.org/collinfo.json)) | Trusted-data experiment, crawl `CC-MAIN-2026-47` | `data/raw/commoncrawl/urls.csv` |
| PhishTank, entries after 9 Dec | Phishing URLs not in the frozen snapshot | http://data.phishtank.com/data/online-valid.csv | Held-out test for the blend | `data/scratch/bench/phishtank_new.txt` |
| TweetFeed / Phishunt | Community phishing IOCs (CC0) | https://github.com/0xDanielLopez/TweetFeed, https://phishunt.io/feed.txt | Tested, not used (no gain) | `data/scratch/external2/` |
| GDELT 2.0 events | News article links | http://data.gdeltproject.org/gdeltv2/masterfilelist.txt | Tested as legitimate training data, not used (no gain) | `data/scratch/external2/gdelt/` |
| Wikipedia external links (API) | Links cited on random articles in en, de, fr, es, pt, ja, nl | https://en.wikipedia.org/w/api.php (same path on each language's site) | Held-out legitimate test; setting the blend's served threshold | `wikipedia/urls.txt`, `data/scratch/bench/wiki_*.txt`, `data/extra/wikipedia_links.txt` |

## What date is the data from?

| Dataset | Date of the data |
|---|---|
| Kaggle | downloaded 4 Dec 2026, no dates inside the file |
| PhishTank | feed of 9 Dec 2026 (main results and blend; it is in the submission zip) |
| OpenPhish | feed of 5 Dec 2026 |
| Phishing.Database | commit `bd042b7`, file last changed 22 Dec 2025 |
| JPCERT/CC | commit `e19b194`; 2025-01 to 2026-06 for training, 2026-07 to 2026-09 as held-out test |
| PhreshPhish | revision `eca603e`, URLs from Jul 2024 to Sep 2025 |
| Hacker News | links submitted before 10 Dec 2026 |
| Wikipedia links | fetched in Dec 2026 (live) |
| Tranco | list `GQ5JK`, downloaded 9 Dec 2026 |
| PhiUSIIL | downloaded 9 Dec 2026 (the dataset has no dates) |
| Common Crawl | crawl `CC-MAIN-2026-47`, sampled 9 Dec 2026 |

## Notes

- `python -m ml.fetch_extra` downloads the files `ml.train_blend` needs into `data/extra/`: Phishing.Database, Tranco, Hacker News, JPCERT (2025 onwards), PhreshPhish (needs `pip install pyarrow fsspec aiohttp`) and Wikipedia external links.
- `python -m ml.acquire fetch tranco|phiusiil|commoncrawl` downloads the trusted-data sources (`configs/experiment-trusted.json`); all source URLs are also in `configs/sources.json`.
- PhishTank entries added after the 9 December snapshot (`data/scratch/bench/phishtank_new.txt`) were used only as a held-out test.
- Phishing.Database's links file has not changed since 22 December 2025, so it adds no recent phishing.

- The feeds change daily, so a new download will not match the files used before.
- "Legitimate" lists are not hand-checked: popular or upvoted does not guarantee safe.
- Check each source's licence before citing or sharing it in the report.
- To download the PhishTank and OpenPhish feeds: `python -m ml.acquire fetch phishtank` and `python -m ml.acquire fetch openphish`. This also overwrites the tracked files in `artifacts/snapshots/`, so restore them with `git restore artifacts/snapshots` if you want to keep the frozen ones.
