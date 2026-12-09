# Datasets used in PhishGuard

Last updated 9 December 2026. Raw files are kept in `data/`, which is gitignored: share the links, not the data.

## Used for the project's reported results

| Dataset | Contains | Link | Local file |
|---|---|---|---|
| Kaggle: Malicious and Benign URLs | Legitimate URLs (only the benign rows are used) | https://www.kaggle.com/datasets/siddharthkumar25/malicious-and-benign-urls | `data/raw/kaggle/urldata.csv` (needs a Kaggle login) |
| PhishTank verified feed | Phishing URLs | http://data.phishtank.com/data/online-valid.csv ([info](https://phishtank.org/developer_info.php)) | `data/raw/phishtank/verified_online.csv` |
| OpenPhish community feed | Phishing URLs, external check only | https://openphish.com/feed.txt ([terms](https://www.openphish.com/terms.html)) | `data/raw/openphish/feed.txt` |

OpenPhish allows academic use but **not redistribution**, so leave it out of the submission ZIP.

## Used for exploratory experiments (not in the reported results)

| Dataset | Contains | Link | Used for | Local file (in `data/scratch/external/`) |
|---|---|---|---|---|
| Phishing.Database | Phishing URLs (active links list) | https://github.com/Phishing-Database/Phishing.Database ([file](https://raw.githubusercontent.com/Phishing-Database/Phishing.Database/master/phishing-links-ACTIVE.txt)) | Testing, then extra training | `phishdb/active.txt` |
| Tranco top sites | Popular domains | https://tranco-list.eu ([file](https://tranco-list.eu/top-1m.csv.zip)) | Legitimate test homepages, popularity feature | `tranco/top1m.zip` |
| Hacker News (Algolia API) | Links people submitted and upvoted | https://hn.algolia.com/api | Legitimate links for testing and training | `hn/stories.txt`, `hn_train/urls.txt` |
| JPCERT/CC phishing URL list | Confirmed phishing URLs, 2026 | https://github.com/JPCERTCC/phishurl-list | Held-out phishing test | `jpcert/urls.txt` |
| Wikipedia external links (API) | Links cited on random English articles | https://en.wikipedia.org/w/api.php | Held-out legitimate test | `wikipedia/urls.txt` |

## Notes

- The feeds change daily, so a new download will not match the files used before.
- "Legitimate" lists are not hand-checked: popular or upvoted does not guarantee safe.
- Check each source's licence before citing or sharing it in the report.
- To download the PhishTank and OpenPhish feeds: `python -m ml.acquire fetch phishtank` and `python -m ml.acquire fetch openphish`. This also overwrites the tracked files in `artifacts/snapshots/`, so restore them with `git restore artifacts/snapshots` if you want to keep the frozen ones.
