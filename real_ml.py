"""Train and test ML on REAL vulnerability fixes.
Train: Project KB fix commits (before = vulnerable 1, after = fixed 0), grouped CV by repository.
Test : Vul4J CVEs (no repository or CVE overlap with training).
Features: the scanner's 57 hand/data-flow features + TF-IDF + counts of the new parser findings per type."""
import os, sys, glob, json, collections, numpy as np, pandas as pd
sys.path.insert(0, "/home/claude/p237/project")
import features as F, javaflow
from sklearn.model_selection import GroupKFold, cross_val_predict
from sklearn.metrics import roc_auc_score, average_precision_score
from sklearn.compose import ColumnTransformer
from sklearn.pipeline import Pipeline
from sklearn.preprocessing import StandardScaler
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.linear_model import LogisticRegression
from sklearn.ensemble import GradientBoostingClassifier
FTYPES = ["sql", "cmd", "path", "xss", "ldap", "xpath", "ssrf", "redirect", "expr", "deser", "regex", "xxe", "xxe_t", "tls", "cipher", "hash", "random", "secret", "cookie", "csrf"]
def rows(base):
    out = []
    for meta in sorted(glob.glob(base + "/*/meta.json")):
        d = os.path.dirname(meta); m = json.load(open(meta))
        for side, lab in (("before", 1), ("after", 0)):
            for f in glob.glob(os.path.join(d, side, "*.java")):
                src = open(f, errors="replace").read()
                if len(src) > 400_000: continue
                text = F.clean(src); r = {"repo": m["repo"], "cve": m["cve"], "pair": os.path.basename(d) + "/" + os.path.basename(f), "label": lab, "text": text}
                r.update(F.hand_features(text))
                fs = javaflow.analyse(src); c = collections.Counter(h["type"] for h in fs if h["severity"] != "LOW")
                for t in FTYPES: r["jf_" + t] = c.get(t, 0)
                r["jf_total"] = sum(c.values())
                out.append(r)
    return pd.DataFrame(out)
cache = "/home/claude/rw/ml/data.pkl"
if os.path.exists(cache):
    tr, te = pd.read_pickle(cache)
else:
    tr, te = rows("/home/claude/rw/data/kb_fixes"), rows("/home/claude/rw/data/vul4j_fixes")
    pd.to_pickle((tr, te), cache)
print("train files", len(tr), "repos", tr.repo.nunique(), "| test files", len(te), "CVEs", te.cve.nunique())
NUM = F.HAND_FEATURES + ["jf_" + t for t in FTYPES] + ["jf_total"]
def pipe(clf, text=True):
    parts = [("num", StandardScaler(), NUM)] + ([("tfidf", TfidfVectorizer(**F.TFIDF_ARGS), "text")] if text else [])
    return Pipeline([("f", ColumnTransformer(parts)), ("m", clf)])
def pair_acc(df, p):
    """For each fixed file: does the model give the vulnerable version a higher score than the fixed one?"""
    d = df.assign(p=p); g = d.groupby("pair")
    ok = [ (x[x.label == 1].p.mean() > x[x.label == 0].p.mean()) for _, x in g if x.label.nunique() == 2]
    return np.mean(ok), len(ok)
for name, clf, text in [("LogReg+TFIDF", LogisticRegression(max_iter=3000, C=0.5), True), ("GradBoost numeric", GradientBoostingClassifier(random_state=42), False)]:
    p_cv = cross_val_predict(pipe(clf, text), tr, tr.label, cv=GroupKFold(5), groups=tr.repo, method="predict_proba")[:, 1]
    m = pipe(clf, text).fit(tr, tr.label); p_te = m.predict_proba(te)[:, 1]
    pa_cv, n1 = pair_acc(tr, p_cv); pa_te, n2 = pair_acc(te, p_te)
    print(f"{name:18s} grouped-CV AUC {roc_auc_score(tr.label, p_cv):.3f}  pair-acc {pa_cv:.3f} (n={n1}) | Vul4J AUC {roc_auc_score(te.label, p_te):.3f}  pair-acc {pa_te:.3f} (n={n2})")
