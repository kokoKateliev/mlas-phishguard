from pathlib import Path
import sys, glob, os
sys.path.insert(0, str(Path(__file__).resolve().parent)); sys.path.insert(0, ".")
import joblib, numpy as np
from sklearn.metrics import average_precision_score, roc_auc_score

def m(y, s, t):
    p = s >= t
    tp = int(np.sum(p & (y == 1))); fp = int(np.sum(p & (y == 0))); fn = int(np.sum(~p & (y == 1))); tn = int(np.sum(~p & (y == 0)))
    prec = tp / (tp + fp) if tp + fp else float("nan"); rec = tp / (tp + fn); f1 = 2 * prec * rec / (prec + rec) if tp else 0
    return f"thr {t:.3f} | P {prec:.3f} R {rec:.3f} F1 {f1:.3f} FPR {fp/(fp+tn):.2%} | TP {tp} FP {fp} FN {fn} TN {tn}"

def macro_at(s, y, src, fp):
    t = np.quantile(s[y == 0], 1 - fp)
    return float(np.mean([np.mean(s[src == k] > t) for k in sorted(set(src[y == 1]))]))

rows = []
for f in sorted(glob.glob("data/scratch/exp/scores_*.joblib") + glob.glob("data/scratch/exp2/scores_*.joblib")):
    d = joblib.load(f)
    name = os.path.basename(f)[7:-7]
    y, s, src = d["y"], d["s_ev"], d["src"]
    t_cal = float(np.quantile(d["s_cal"], 0.99))
    print(f"{name:14s} n={len(y)} (phish {int(y.sum())}) | PR-AUC {average_precision_score(y, s):.3f} ROC-AUC {roc_auc_score(y, s):.3f} "
          f"| macroR@1% {macro_at(s, y, src, .01):.1%} | calibrated {m(y, s, t_cal)}")

D = joblib.load("data/scratch/exp/data.pkl") if False else None
import exp
test = exp.load()["test"]; y = np.array([r[1] for r in test]); s = np.load("data/scratch/exp/projtest_new.npy")
print(f"PROJECT TEST blend v2 n={len(y)} phish {int(y.sum())} PR-AUC {average_precision_score(y, s):.3f} ROC-AUC {roc_auc_score(y, s):.3f}")
for lab, t in (("max-val-F1", 0.4269), ("1% val FPR", 0.4700), ("served (Wikipedia 1%)", 0.6671)):
    print(f"  {lab:22s} {m(y, s, t)}")
