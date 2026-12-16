# External benchmark and blend experiments (exploratory scripts)

These scripts produced the external-benchmark and blend-development numbers in the report (Section 5.2) and in
`docs/development_history.md` (steps 3 and 5–8). They are kept as they were run on 9–12 December 2026, with only the
hard-coded paths made relative to the repository. They are exploratory: untested, excluded from `ruff`, and some
error-analysis scripts build Windows-style paths. The reported models themselves are built by `ml.train_blend`, not
by these scripts.

None of the URLs is ever visited; the scripts read and write only `data/scratch/` (git-ignored).

## Scripts

| Script | What it does | History step |
|:--|:--|:--|
| `scratch_experiment.json` | Configuration of the scratch dataset the scripts read (copy it to `data/scratch/experiment.json`) | – |
| `fetch_more.py` | Downloads JPCERT/CC and Wikipedia held-out lists and Hacker News training links into `data/scratch/external/` | 3 |
| `improve.py` | First outside test and blend v1: RF against n-gram and blend variants on JPCERT + OpenPhish against Wikipedia and Tranco | 3 |
| `fetch_bench.py`, `fetch_bench2.py` | Download the benchmark lists into `data/scratch/bench/`: JPCERT/CC 2026, OpenPhish, Wikipedia links in 7 languages, PhishTank entries added after 9 December | 5 |
| `bench.py` | Shared loader: training rows as `ml.train_blend` builds them, and the benchmark rules (unseen sites only, at most 3 URLs per site, dev and final halves by a hash of the site) | 5–8 |
| `diagnose.py` | Error analysis of blend v1 on the dev half; caches the benchmark | 5 |
| `brands.py` | Prototype of the brand features (now in `ml/url_extras.py`) | 5 |
| `exp.py` | Variants V0–V8 on the dev half; `final` scores the chosen ones once on the final half | 5 |
| `exp2.py` | Variants W0–W12 and the extra training data (PhreshPhish, TweetFeed/Phishunt, GDELT) | 6, 8 |
| `fetch_new.py` | Downloads PhreshPhish, TweetFeed, Phishunt and GDELT into `data/scratch/external2/` (needs `requirements-blend.txt`) | 8 |
| `exp3.py` | Every applicable method from the course material, ensembles, cascades, threshold rules, McNemar and bootstrap tests | 7 |
| `ea_analyze.py`, `ea_deep.py`, `ea_tld.py`, `ea_sld.py` | Error analysis of V5 against V0 on the dev half | 6 |
| `metrics_all.py` | Summary metrics of every cached variant (dev half) | 5–8 |
| `projtest.py` | Blend v3 on the project test set at matched false-positive rates | 8 |

Each script's docstring lists its commands. Run them from the repository root, for example
`python experiments/external_benchmark/exp.py build`.

## Order

1. Copy `scratch_experiment.json` to `data/scratch/experiment.json`, then build the scratch dataset with
   `python -m ml.prepare --config data/scratch/experiment.json` and `python -m ml.split --config data/scratch/experiment.json`.
2. Step 3: `fetch_more.py data/scratch/external`, then `improve.py <code dir> <repo>`. It was run with an export of
   the code as of 9 December, before the blend entered `ml/`.
3. Step 5: `fetch_bench.py <repo>`, `fetch_bench2.py <repo>`, `diagnose.py`, then `exp.py build`, `exp.py run V0 … V8`
   and `exp.py final V0 V5`.
4. Steps 6–8: `exp2.py` (see its docstring), the `ea_*.py` scripts, `fetch_new.py <repo>`, `exp3.py`, `metrics_all.py`
   and `projtest.py`.

## Limits

The benchmark lists come from live feeds (OpenPhish, PhishTank, Wikipedia, the newest JPCERT/CC months), so a rerun
builds a different benchmark and gives somewhat different numbers. The lists and caches from our run are not in the
repository, and OpenPhish's terms forbid redistributing its feed.
