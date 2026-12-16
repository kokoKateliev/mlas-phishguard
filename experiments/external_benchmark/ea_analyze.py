"""Error analysis of V5 vs V0 on the dev half only. URLs are treated as text."""
from pathlib import Path
import math
import pickle
import re
import sys
from collections import Counter, defaultdict

REPO = str(Path(__file__).resolve().parents[2])
SP = str(Path(__file__).resolve().parent)
sys.path.insert(0, REPO)
sys.path.insert(0, SP)
import joblib  # noqa: E402
import numpy as np  # noqa: E402
from ml.groups import registrable_domain  # noqa: E402

D = pickle.load(open(REPO + r"\data\scratch\exp\data.pkl", "rb"))
ranks = D["ranks"]
dev = [r for r in D["bench"] if r[3] == "dev"]
S5 = joblib.load(REPO + r"\data\scratch\exp\scores_V5_dev.joblib")
S0 = joblib.load(REPO + r"\data\scratch\exp\scores_V0_dev.joblib")
y = S5["y"]
assert len(dev) == len(y) and all(int(r[1]) == int(v) for r, v in zip(dev, y))
s5, s0 = S5["s_ev"], S0["s_ev"]
t5 = np.quantile(s5[y == 0], 0.99)
t0 = np.quantile(s0[y == 0], 0.99)
print(f"dev n={len(y)} phish={int(y.sum())} legit={int((y == 0).sum())} thr V5={t5:.3f} V0={t0:.3f}")
print("by src:", Counter(S5["src"]))

PLAT = ["pages.dev", "workers.dev", "vercel.app", "netlify.app", "firebaseapp.com", "web.app", "weebly.com",
        "weeblysite.com", "wixsite.com", "github.io", "r2.dev", "glitch.me", "herokuapp.com", "blogspot.com",
        "000webhostapp.com", "sites.google.com", "docs.google.com", "storage.googleapis.com", "appspot.com",
        "azurewebsites.net", "web.core.windows.net", "blob.core.windows.net", "amazonaws.com", "cloudfront.net",
        "ipfs", "webflow.io", "framer", "godaddysites.com", "square.site", "mystrikingly.com", "yolasite.com",
        "jimdosite.com", "wordpress.com", "replit", "onrender.com", "fly.dev", "surge.sh", "translate.goog",
        "carrd.co", "notion.site", "gitbook.io", "typedream", "webcindario", "ngrok", "trycloudflare.com",
        "duckdns.org", "firebasestorage", "dweb.link", "sharepoint.com", "forms.gle", "qrco.de", "canva.site",
        "wix.com", "my.id", "biz.id", "workers", "linktr.ee", "telegra.ph", "start.page", "webwave", "tilda.ws",
        "lovable.app", "bolt.host", "zohosites", "site123", "wcomhost", "temp", "vusercontent", "cprapid.com",
        "s3."]
SHORT = {"bit.ly", "tinyurl.com", "t.co", "goo.gl", "is.gd", "cutt.ly", "rb.gy", "t.ly", "ow.ly", "shorturl.at",
         "rebrand.ly", "tiny.cc", "s.id", "v.gd", "bitly.com", "qrco.de", "x.gd", "urlz.fr", "lnkd.in", "buff.ly",
         "u.to", "shorturl.asia", "surl.li", "clck.ru", "tny.sh", "q-r.to", "l.ead.me", "me-qr.com"}
BRANDS = ["paypal", "apple", "microsoft", "office", "outlook", "amazon", "netflix", "google", "facebook", "instagram",
          "whatsapp", "meta", "bank", "chase", "wells", "dhl", "fedex", "ups", "usps", "post", "aeon", "smbc", "mufg",
          "rakuten", "docomo", "au", "sbi", "jcb", "mitsui", "etc", "mercari", "amex", "visa", "mastercard", "coinbase",
          "binance", "metamask", "ledger", "trezor", "steam", "roblox", "adobe", "dropbox", "docusign", "sharepoint",
          "onedrive", "wallet", "login", "signin", "verify", "secure", "account", "update", "auth", "support", "ebay",
          "att", "yahoo", "aol", "telegram", "linkedin", "irs", "gov", "orange", "sfr", "laposte", "ameli", "correos",
          "poste", "santander", "bbva", "itau", "bradesco", "caixa", "nubank", "ing", "rabobank", "abn", "kpn", "evri",
          "royalmail", "hmrc", "netvisor", "swisscom", "booking", "airbnb", "spotify", "disney", "costco", "walmart",
          "toll", "ezpass", "epass", "sunpass", "fastrak", "txtag", "pay", "invoice", "track", "delivery", "parcel"]
BRAND_RE = re.compile("|".join(sorted(BRANDS, key=len, reverse=True)))
TRUSTED_BRANDS = ["paypal", "apple", "microsoft", "amazon", "netflix", "google", "facebook", "instagram", "whatsapp",
                  "dhl", "fedex", "usps", "aeon", "smbc", "mufg", "rakuten", "docomo", "mercari", "amex", "coinbase",
                  "binance", "metamask", "ledger", "steam", "adobe", "docusign", "ebay", "yahoo", "telegram", "netflix",
                  "santander", "itau", "bradesco", "caixa", "nubank", "royalmail", "evri", "laposte", "ameli",
                  "correos", "orange", "jcb", "sbi", "ezpass", "sunpass", "epass", "txtag", "fastrak", "trezor",
                  "roblox", "spotify", "costco", "walmart", "booking", "airbnb", "linkedin", "dropbox", "outlook",
                  "office365", "sharepoint", "onedrive", "chase", "wellsfargo", "bankofamerica", "att"]


def tld(u):
    return "IP" if u.is_ip else u.host.rsplit(".", 1)[-1]


def platform(u):
    h = u.host
    for p in PLAT:
        if p in h:
            return p
    return ""


def vowel_ratio(s):
    L = [c for c in s if c.isalpha()]
    return sum(c in "aeiou" for c in L) / len(L) if L else 0


def looks_random(lab):
    if len(lab) < 6:
        return False
    digits = sum(c.isdigit() for c in lab)
    cr = max((len(m) for m in re.findall(r"[bcdfghjklmnpqrstvwxz]+", lab)), default=0)
    return vowel_ratio(lab) < 0.2 or cr >= 5 or (digits >= 3 and digits < len(lab))


def path_pat(u):
    p = (u.path + ("?" + u.query if u.query else "")).lower()
    if p in ("", "/"):
        return "root"
    if re.search(r"\.(php|html?|aspx?|jsp)\b", p):
        return "script/html file"
    if re.search(r"login|signin|verify|auth|account|secure|update|wallet|session", p):
        return "login words"
    if re.search(r"/[a-z0-9]{1,3}/?$", p) and p.count("/") <= 2:
        return "short code"
    if re.search(r"[A-Za-z0-9_-]{20,}", u.path + u.query):
        return "long token"
    if p.startswith("/wiki/") or "/wiki/" in p:
        return "wiki"
    return "other"


def info(u):
    reg = registrable_domain(u.host, u.is_ip) or ""
    lab = reg.split(".")[0] if reg else ""
    sub = u.host[: -len(reg)].strip(".") if reg and u.host.endswith(reg) else ""
    text = (u.host + u.path + "?" + u.query).lower()
    b = [x for x in TRUSTED_BRANDS if x in text and x not in lab]
    return dict(reg=reg, lab=lab, sub=sub, tld=tld(u), ip=u.is_ip, plat=platform(u),
                short=reg in SHORT or u.host in SHORT, path=path_pat(u), brand=bool(b), brand_hit=b[:2],
                rank=ranks.get(reg), lablen=len(lab), rand=looks_random(lab), sub_rand=any(looks_random(t) for t in re.split(r"[.-]", sub)),
                nsub=sub.count(".") + 1 if sub else 0)


def show(u):
    s = (u.scheme + "://" + u.host + u.path + ("?" + u.query if u.query else ""))
    return s[:100]


rows = []
for i, (u, lab_, src, _) in enumerate(dev):
    d = info(u)
    d.update(i=i, u=u, y=int(lab_), src=src, s5=float(s5[i]), s0=float(s0[i]),
             e5=(int(lab_) == 1 and s5[i] <= t5) or (int(lab_) == 0 and s5[i] > t5),
             e0=(int(lab_) == 1 and s0[i] <= t0) or (int(lab_) == 0 and s0[i] > t0))
    rows.append(d)

FN = [r for r in rows if r["y"] == 1 and r["e5"]]
FP = [r for r in rows if r["y"] == 0 and r["e5"]]
P = [r for r in rows if r["y"] == 1]
L = [r for r in rows if r["y"] == 0]
print(f"\nV5: FN {len(FN)}/{len(P)}  FP {len(FP)}/{len(L)}")
print(f"V0: FN {sum(r['e0'] for r in P)}  FP {sum(r['e0'] for r in L)}")


def table(name, key, errs, base, top=12, ex=5):
    c = Counter(key(r) for r in errs)
    cb = Counter(key(r) for r in base)
    print(f"\n== {name} (errors {len(errs)}) ==")
    for k, n in c.most_common(top):
        print(f"  {str(k)[:30]:30s} err {n:4d}  of {cb[k]:5d} in class  ({n / max(cb[k], 1):.0%} miss)")
        for r in [r for r in errs if key(r) == k][:ex]:
            print(f"       {r['s5']:.3f} [{r['src']}] {show(r['u'])}")


for label, errs, base in (("FN", FN, P), ("FP", FP, L)):
    print(f"\n################ {label}")
    table(f"{label} by source", lambda r: r["src"], errs, base, ex=2)
    table(f"{label} by TLD", lambda r: r["tld"], errs, base, top=15, ex=3)
    table(f"{label} by IP", lambda r: r["ip"], errs, base, ex=3)
    table(f"{label} by platform", lambda r: r["plat"] or "-", errs, base, top=20)
    table(f"{label} by shortener", lambda r: r["reg"] if r["short"] else "-", errs, base)
    table(f"{label} by path pattern", lambda r: r["path"], errs, base)
    table(f"{label} by brand word", lambda r: r["brand"], errs, base, ex=5)
    table(f"{label} by ranked domain", lambda r: "ranked" if r["rank"] else "unranked", errs, base)
    table(f"{label} by label random", lambda r: ("rand-lab" if r["rand"] else "") + ("|rand-sub" if r["sub_rand"] else ""), errs, base)
    table(f"{label} by label length", lambda r: min(r["lablen"] // 4 * 4, 20), errs, base, ex=2)
    table(f"{label} by registrable domain", lambda r: r["reg"] or "IP", errs, base, top=15, ex=2)

# V0 vs V5
fixed = [r for r in P if r["e0"] and not r["e5"]]
newfn = [r for r in P if r["e5"] and not r["e0"]]
fixedfp = [r for r in L if r["e0"] and not r["e5"]]
newfp = [r for r in L if r["e5"] and not r["e0"]]
print(f"\nV5 fixed FN {len(fixed)}, new FN {len(newfn)}, fixed FP {len(fixedfp)}, new FP {len(newfp)}")
for nm, lst in (("fixed FN", fixed), ("new FN", newfn), ("fixed FP", fixedfp), ("new FP", newfp)):
    print(f"-- {nm}: src {Counter(r['src'] for r in lst).most_common()}")
    print(f"   plat {Counter(r['plat'] or '-' for r in lst).most_common(6)}  tld {Counter(r['tld'] for r in lst).most_common(6)}"
          f" brand {sum(r['brand'] for r in lst)} rand {sum(r['rand'] for r in lst)} ranked {sum(bool(r['rank']) for r in lst)}")
    for r in lst[:6]:
        print(f"     v0 {r['s0']:.3f} v5 {r['s5']:.3f} [{r['src']}] {show(r['u'])}")

# --- training-data priors for candidate fixes (training rows only)
tr = [(u, yy) for u, yy, p, _ in D["rows"] + D["jp_pool"] if p == "train"]
tc, tp = Counter(), Counter()
pc, pp = Counter(), Counter()
for u, yy in tr:
    t = tld(u)
    tc[t] += 1
    tp[t] += yy
    p = platform(u)
    if p:
        pc[p] += 1
        pp[p] += yy
base = sum(yy for _, yy in tr) / len(tr)
print(f"\ntraining rows {len(tr)} phish share {base:.2f}")
A = 20


def tld_prior(t):
    return (tp[t] + A * base) / (tc[t] + A)


print("training TLD prior for top FN TLDs:")
for t, n in Counter(r["tld"] for r in FN).most_common(12):
    print(f"  {t:8s} FN {n:3d} train n={tc[t]:6d} prior {tld_prior(t):.2f}  legit-dev {sum(r['tld'] == t for r in L)} FP {sum(r['tld'] == t for r in FP)}")
print("training platform counts for FN platforms:")
for p, n in Counter(r["plat"] for r in FN if r["plat"]).most_common(15):
    print(f"  {p:20s} FN {n:3d}/{sum(r['plat'] == p for r in P)} train n={pc[p]:5d} phish {pp[p]:5d}  legit-dev {sum(r['plat'] == p for r in L)}")

# simulated rules: how many FNs flagged, how many legit dev flagged
def rule_eval(nm, f):
    a = sum(1 for r in FN if f(r))
    b = sum(1 for r in L if f(r))
    c = sum(1 for r in P if f(r))
    print(f"  rule {nm:45s} FN hit {a:4d}  all-phish {c:4d}  legit hit {b:4d}")


print("\nsimple rule coverage (dev legit hits = potential FPs):")
rule_eval("platform host", lambda r: bool(r["plat"]))
rule_eval("platform & (sub random or brand)", lambda r: bool(r["plat"]) and (r["sub_rand"] or r["brand"]))
rule_eval("brand word outside reg label", lambda r: r["brand"])
rule_eval("brand & unranked", lambda r: r["brand"] and not r["rank"])
rule_eval("IP host", lambda r: r["ip"])
rule_eval("shortener", lambda r: r["short"])
rule_eval("tld prior>0.8", lambda r: tld_prior(r["tld"]) > 0.8)
rule_eval("tld prior>0.8 & unranked", lambda r: tld_prior(r["tld"]) > 0.8 and not r["rank"])
rule_eval("random label & unranked", lambda r: r["rand"] and not r["rank"])
rule_eval("ranked (Tranco) domain", lambda r: bool(r["rank"]))
rule_eval("root path & unranked", lambda r: r["path"] == "root" and not r["rank"])
pickle.dump([{k: v for k, v in r.items() if k != "u"} | {"url": show(r["u"])} for r in rows],
            open(SP + r"\ea_rows.pkl", "wb"))
