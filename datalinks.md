# Data links and download

All datasets PhishGuard uses, where to get them, and one command that downloads them. The zip has no data
files, only these links and the scripts.

## 1. Links

This is the same table as in the [README](README.md) (Section 3.1). *Blend* is the optional second model.

| Source and link | Used for | Size | Date | Note |
|:--|:--|:--|:--|:--|
| [Kaggle: Malicious and Benign URLs](https://www.kaggle.com/datasets/siddharthkumar25/malicious-and-benign-urls) | benign URLs (main) | 345,573 benign URLs kept, 35 MB file | downloaded 4 Dec 2026, no dates inside | Fixed file. Our script gets it without an account, the website may ask you to sign in. We drop its "malicious" rows, they mix phishing, malware and defacement. |
| [PhishTank](https://phishtank.org/) ([feed](https://data.phishtank.com/data/online-valid.csv)) | phishing URLs (main) | 41,616 kept, 8 MB | feed of 9 Dec 2026 | **Updates all the time** and only the current feed is served, so every download is different. No account needed. |
| [OpenPhish](https://openphish.com/) ([feed](https://openphish.com/feed.txt)) | external check only | 300 URLs, 29 usable | feed of 5 Dec 2026 | **Updates daily**, 300 entries at a time. Not allowed to be redistributed. |
| [Phishing.Database](https://github.com/Phishing-Database/Phishing.Database) | phishing, blend | 789,054 URLs, 66 MB (60,000 used) | file last changed 22 Dec 2025 | We always download the same fixed version (`bd042bb`). |
| [JPCERT/CC phishurl-list](https://github.com/JPCERTCC/phishurl-list) | phishing, blend | 62,283 URLs, 3 MB | monthly files, Jan 2025 to Sep 2026 | New month added every month, we always download the same fixed version (`e19b194`). Mostly Japanese brands. |
| [PhreshPhish](https://huggingface.co/datasets/phreshphish/phreshphish) | phishing and benign, blend | 298,322 phishing and 362,247 benign URLs, 160,000 used | Jul 2024 to Sep 2025 | We pin revision `eca603e`. |
| [Hacker News API](https://hn.algolia.com/api) | benign, blend | 107,954 links, 8 MB | submitted before 10 Dec 2026 | **Live API**, new links every day, so a rerun gives other links. |
| [Wikipedia API](https://en.wikipedia.org/w/api.php) | benign, blend threshold and test | 15,763 links | fetched Dec 2026 | **Live**, we sample random pages with a fixed seed but the articles change. |
| [Tranco](https://tranco-list.eu/list/GQ5JK) ([file](https://tranco-list.eu/top-1m.csv.zip)) | popularity feature | 1,000,000 domains, 22 MB | list `GQ5JK`, 9 Dec 2026 | A new list every day, we pin the list ID. |

## 2. Download with one command

You need Python 3.12 or higher. Run this in the unzipped project folder, the one with `README.md` in it
(PowerShell):

```powershell
python -m venv .venv
.venv\Scripts\activate                    # Linux, macOS: source .venv/bin/activate
pip install -r requirements.txt
pip install -r requirements-blend.txt     # only for choice 2 below

python -m ml.download_data
```

The script asks which datasets you want. Type 1 or 2:

| Choice | Downloads | Use it when | Time and size | Without the question |
|:--|:--|:--|:--|:--|
| **1) Main only** | Kaggle, PhishTank, OpenPhish | you want to reproduce the main results or run the app | about a minute, 45 MB | `--main-only` |
| **2) Everything** | those three plus Phishing.Database, JPCERT/CC, Tranco, Hacker News, PhreshPhish and Wikipedia | you also want to retrain the blend | 10 to 30 minutes, 200 MB | `--all` |

To skip the question, add the flag from the last column, for example `python -m ml.download_data --main-only`.
`python -m ml.download_data --folders-only` creates the empty folders, if you want to place the files by hand.

The command keeps files that are already there. If a source fails, the others still download, and running the same
command again only fetches what is missing.

## 3. Logins and keys

**Normally you need none.** On 22 December 2026 the script downloaded the Kaggle file without an account, and the
other eight sources never ask for one.

Kaggle is the only one that could still ask, because its website may want you to sign in and it can change its rules.
If the script says that Kaggle refused, do **one** of the two options below. Option A is the easiest.

### Option A: download it in the browser

1. Open <https://www.kaggle.com> and press **Register** (free) or **Sign In**.
2. Open [Malicious and Benign URLs](https://www.kaggle.com/datasets/siddharthkumar25/malicious-and-benign-urls).
3. Press **Download**. If Kaggle asks how, choose to download the dataset as a zip.
4. Move the zip to `data/raw/kaggle/`. You don't have to unzip it.
5. Run `python -m ml.download_data` again. It takes `urldata.csv` out of the zip and checks it.

### Option B: use a Kaggle API token

1. Sign in at <https://www.kaggle.com> (register first if you have no account, it is free).
2. Open <https://www.kaggle.com/settings/api> and press **Generate New Token**.
3. Copy the token. It starts with `KGAT_`. Treat it like a password and don't share it.
4. Give it to the script, in the same terminal you run the script in:

   ```bash
   export KAGGLE_API_TOKEN=KGAT_...            # Linux, macOS
   $env:KAGGLE_API_TOKEN = "KGAT_..."          # Windows PowerShell
   ```

   To keep it for next time, save only the token in a file called `access_token` (no `.txt`) in the folder `.kaggle`
   in your home directory (`~/.kaggle/access_token`, on Windows `C:\Users\<you>\.kaggle\access_token`).
5. Run `python -m ml.download_data` again.

An older `kaggle.json` key file in the same `.kaggle` folder also works.

## 4. What you get

```
data/
├── raw/
│   ├── kaggle/urldata.csv                          benign URLs, required
│   ├── phishtank/verified_online.csv               phishing URLs, required
│   ├── phishtank-2026-12-09/verified_online.csv    copy of the file above, the blend reads it from here
│   └── openphish/feed.txt                          external check, optional
└── extra/                                          only for the blend
    ├── phishing_database.txt
    ├── jpcert.txt
    ├── tranco.csv
    ├── hackernews.txt
    ├── phreshphish_phish.txt
    ├── phreshphish_legit.txt
    └── wikipedia_links.txt
```

The three main folders also get a `snapshot.json` with the hash of the file, which the next steps check. Continue with
`python -m ml.acquire verify` and `python -m ml.prepare` (Section 5.3 in the README).

## 5. Good to know

* **The PhishTank and OpenPhish files will differ from ours.** They are live feeds, so your numbers will be a bit
  different too. The README says how much. If PhishTank refuses, you have probably downloaded it a few times today
  already, so try again later.
* **`same` and `DIFFERENT`.** At the end the script compares the extra lists with ours. Hacker News and Wikipedia are
  live and may say `DIFFERENT`. The others must say `same`.
* **"429 Too Many Requests" from Wikipedia** means it is rate-limiting you. Wait a while and run the command again. The
  blend also trains without this list, but then uses a looser threshold (see the README).
* **`artifacts/snapshots/` changes.** The script writes the new hashes there. To get ours back, copy that folder from
  the zip again.
* **Don't share the data.** OpenPhish doesn't allow redistribution, so leave `data/` out of any zip you send.

**Next steps:** open the [README](README.md) and continue with the train model step (Section 5.3, "Rebuild
the results table", or Section 7.1 if you only want to run the app).
