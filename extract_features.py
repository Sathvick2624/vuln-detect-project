"""
Step 2 - feature extraction.
Input : OWASP Benchmark v1.2 Java test cases + expectedresults-1.2.csv (vulnerable / safe labels)
Output: <out>/features.csv, <out>/summary.json

Run:  python extract_features.py <path-to-BenchmarkJava> <output-folder>
"""
import csv, json, os, sys
import pandas as pd
from sklearn.feature_extraction.text import TfidfVectorizer
import features as F

def load_dataset(root):
    """Return DataFrame: test_name, category, label_vulnerable, text (cleaned source), hand features."""
    code_dir = os.path.join(root, "src/main/java/org/owasp/benchmark/testcode")
    labels = {}
    with open(os.path.join(root, "expectedresults-1.2.csv")) as f:
        for row in csv.reader(f):
            if row and not row[0].startswith("#"):
                labels[row[0].strip()] = (row[1].strip(), int(row[2].strip().lower() == "true"))
    rows = []
    for fn in sorted(os.listdir(code_dir)):
        name = fn[:-5]
        if not fn.endswith(".java") or name not in labels:
            continue
        text = F.clean(F.read_java(os.path.join(code_dir, fn)))
        r = {"test_name": name, "category": labels[name][0], "label_vulnerable": labels[name][1], "text": text}
        r.update(F.hand_features(text))
        rows.append(r)
    return pd.DataFrame(rows)

if __name__ == "__main__":
    root, out = sys.argv[1], sys.argv[2]
    os.makedirs(out, exist_ok=True)
    df = load_dataset(root)
    tfidf = TfidfVectorizer(**F.TFIDF_ARGS)
    X = tfidf.fit_transform(df["text"])
    tf_cols = ["tfidf_" + t for t in tfidf.get_feature_names_out()]
    full = pd.concat([df.drop(columns=["text"]), pd.DataFrame(X.toarray(), columns=tf_cols)], axis=1)
    full.to_csv(os.path.join(out, "features.csv"), index=False)

    y = df["label_vulnerable"]
    prevalence = [{"feature": c,
                   "present_in_vulnerable_pct": round(100 * float((df.loc[y == 1, c] > 0).mean()), 1),
                   "present_in_safe_pct": round(100 * float((df.loc[y == 0, c] > 0).mean()), 1)} for c in F.HAND_FEATURES]
    summary = {
        "test_cases": int(len(df)), "vulnerable": int(y.sum()), "safe": int((1 - y).sum()),
        "categories": int(df["category"].nunique()),
        "pattern_features": len(F.PATTERNS), "size_features": len(F.SIZE_FEATURES),
        "tfidf_features": len(tf_cols), "total_features": len(F.HAND_FEATURES) + len(tf_cols),
        "per_category": df.groupby("category")["label_vulnerable"].agg(["count", "sum"]).rename(columns={"sum": "vulnerable"}).astype(int).to_dict("index"),
        "feature_prevalence": prevalence,
    }
    json.dump(summary, open(os.path.join(out, "summary.json"), "w"), indent=2)
    print(json.dumps({k: v for k, v in summary.items() if k not in ("feature_prevalence", "per_category")}, indent=2))
    print("saved", os.path.join(out, "features.csv"))
