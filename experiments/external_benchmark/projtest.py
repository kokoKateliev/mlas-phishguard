"""Project test set: new blend (data/scratch/artifacts/models/blend) at matched false-alarm rates."""
from pathlib import Path
import sys
sys.path.insert(0, str(Path(__file__).resolve().parent))
sys.path.insert(0, ".")
import joblib, numpy as np
import exp
D = exp.load()
test = D["test"]
y = np.array([r[1] for r in test]); urls = [r[0] for r in test]
for name, path in (("v3", "data/scratch/artifacts/models/blend/model.joblib"),):
    m = joblib.load(path)
    s = m.score_urls(urls)
    np.save(f"data/scratch/exp/projtest_{name}.npy", s)
    leg = s[y == 0]
    for fpr in (0.001, 0.005, 0.0095, 0.01):
        t = np.quantile(leg, 1 - fpr)
        print(f"{name} FPR {fpr:.2%}: thr {t:.3f} recall {np.mean(s[y == 1] > t):.1%}", flush=True)
