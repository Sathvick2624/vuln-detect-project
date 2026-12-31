"""
Step 3 - train and compare models, keep the best one.

  1. Split: 80% training / 20% held-out test (stratified by category and label, fixed seed).
  2. Compare 4 classifiers with 5-fold cross-validation on the training part only.
  3. Pick the best by cross-validated F1, retrain on all training data, test once on the held-out 20%.
  4. Harder check: leave-one-category-out (model never saw that vulnerability type).
  5. Save model.joblib + metrics.json for the scanner and the report.

Run:  python train_models.py <path-to-BenchmarkJava> <output-folder>
"""
import json, os, sys, time
import numpy as np
import joblib
from sklearn.compose import ColumnTransformer
from sklearn.ensemble import GradientBoostingClassifier, RandomForestClassifier
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import accuracy_score, confusion_matrix, f1_score, precision_score, recall_score, roc_auc_score
from sklearn.model_selection import LeaveOneGroupOut, StratifiedKFold, cross_val_predict, train_test_split
from sklearn.pipeline import Pipeline
from sklearn.preprocessing import StandardScaler
from sklearn.calibration import CalibratedClassifierCV
from sklearn.svm import SVC
import features as F
from extract_features import load_dataset

SEED = 42

def make_pipeline(clf):
    # TF-IDF vocabulary is learned inside the pipeline, i.e. from training files only.
    pre = ColumnTransformer([
        ("hand", StandardScaler(), F.HAND_FEATURES),
        ("tfidf", TfidfVectorizer(**F.TFIDF_ARGS), "text"),
    ])
    return Pipeline([("features", pre), ("model", clf)])

MODELS = {
    "Logistic Regression": lambda: LogisticRegression(max_iter=3000, C=1.0, random_state=SEED),
    "Random Forest": lambda: RandomForestClassifier(n_estimators=300, n_jobs=-1, random_state=SEED),
    "Gradient Boosting": lambda: GradientBoostingClassifier(random_state=SEED),
    "SVM (RBF)": lambda: CalibratedClassifierCV(SVC(C=3.0, gamma="scale", random_state=SEED), cv=3),
}

def scores(y, proba, thr=0.5):
    pred = (proba >= thr).astype(int)
    tn, fp, fn, tp = confusion_matrix(y, pred, labels=[0, 1]).ravel()
    return {"accuracy": round(accuracy_score(y, pred), 4), "precision": round(precision_score(y, pred, zero_division=0), 4),
            "recall": round(recall_score(y, pred, zero_division=0), 4), "f1": round(f1_score(y, pred, zero_division=0), 4),
            "roc_auc": round(roc_auc_score(y, proba), 4) if len(set(y)) > 1 else None,
            "tp": int(tp), "fp": int(fp), "tn": int(tn), "fn": int(fn)}

if __name__ == "__main__":
    root, out = sys.argv[1], sys.argv[2]
    os.makedirs(out, exist_ok=True)
    df = load_dataset(root)
    y = df["label_vulnerable"].values
    strat = df["category"] + "_" + df["label_vulnerable"].astype(str)
    tr, te = train_test_split(np.arange(len(df)), test_size=0.20, stratify=strat, random_state=SEED)
    dtr, dte = df.iloc[tr].reset_index(drop=True), df.iloc[te].reset_index(drop=True)
    ytr, yte = dtr["label_vulnerable"].values, dte["label_vulnerable"].values
    print(f"train {len(dtr)}  test {len(dte)}")

    # ---- 2. cross-validation on the training part
    cv = StratifiedKFold(n_splits=5, shuffle=True, random_state=SEED)
    cv_results = {}
    for name, mk in MODELS.items():
        t0 = time.time()
        proba = cross_val_predict(make_pipeline(mk()), dtr, ytr, cv=cv, method="predict_proba")[:, 1]
        fold_f1 = [f1_score(ytr[idx], (proba[idx] >= 0.5).astype(int)) for _, idx in cv.split(dtr, ytr)]
        cv_results[name] = scores(ytr, proba)
        cv_results[name]["f1_fold_std"] = round(float(np.std(fold_f1)), 4)
        cv_results[name]["seconds"] = round(time.time() - t0, 1)
        print(f"{name:20s}", cv_results[name])
    best = max(cv_results, key=lambda k: cv_results[k]["f1"])
    print("best by CV F1:", best)

    # ---- 2b. choose the fail threshold from the TRAINING cross-validation (never from the test set)
    cv_proba_best = cross_val_predict(make_pipeline(MODELS[best]()), dtr, ytr, cv=cv, method="predict_proba")[:, 1]
    grid = [round(t, 2) for t in np.arange(0.20, 0.81, 0.05)]
    cv_thr = {str(t): scores(ytr, cv_proba_best, t) for t in grid}
    best_thr = max(grid, key=lambda t: (cv_thr[str(t)]["f1"], -abs(t - 0.5)))
    print("threshold chosen from training CV (best F1):", best_thr, cv_thr[str(best_thr)])

    # ---- 3. final model, tested once on the held-out 20%
    model = make_pipeline(MODELS[best]()).fit(dtr, ytr)
    p_te = model.predict_proba(dte)[:, 1]
    test = scores(yte, p_te)
    test_by_cat = {}
    for c in sorted(dte["category"].unique()):
        m = (dte["category"] == c).values
        s = scores(yte[m], p_te[m]); s["n"] = int(m.sum())
        test_by_cat[c] = s
    # threshold used by the scanner to fail a build
    thr_table = {str(t): scores(yte, p_te, t) for t in sorted({0.4, 0.5, 0.6, 0.75, best_thr})}
    test_at_thr = scores(yte, p_te, best_thr)
    n_features = model.named_steps["features"].transform(dtr.iloc[:2]).shape[1]

    # ---- 4. harder check: leave one vulnerability category out
    logo = LeaveOneGroupOut()
    p_logo = cross_val_predict(make_pipeline(MODELS[best]()), df, y, cv=logo, groups=df["category"], method="predict_proba")[:, 1]
    unseen = scores(y, p_logo)
    unseen_by_cat = {}
    for c in sorted(df["category"].unique()):
        m = (df["category"] == c).values
        s = scores(y[m], p_logo[m]); s["n"] = int(m.sum())
        unseen_by_cat[c] = s

    # ---- top features of the final model (if it exposes importances / coefficients)
    names = F.HAND_FEATURES + ["tfidf_" + t for t in model.named_steps["features"].named_transformers_["tfidf"].get_feature_names_out()]
    est = model.named_steps["model"]
    top = []
    if hasattr(est, "feature_importances_"):
        imp = est.feature_importances_
        top = [{"feature": names[i], "importance": round(float(imp[i]), 4)} for i in np.argsort(-imp)[:15]]
    elif hasattr(est, "coef_"):
        co = est.coef_.ravel()
        top = [{"feature": names[i], "importance": round(float(co[i]), 4)} for i in np.argsort(-np.abs(co))[:15]]

    joblib.dump({"pipeline": model, "model_name": best, "trained_on": len(dtr), "seed": SEED,
                 "threshold": best_thr, "dataflow": F.USE_DATAFLOW}, os.path.join(out, "model.joblib"))
    dte[["test_name", "category", "label_vulnerable"]].assign(risk=np.round(p_te, 4)).to_csv(os.path.join(out, "test_predictions.csv"), index=False)
    metrics = {"split": {"train": len(dtr), "test": len(dte), "seed": SEED}, "model_features": int(n_features),
               "cv_5fold_on_train": cv_results, "best_model": best, "test_holdout": test,
               "dataflow_features": F.USE_DATAFLOW,
               "threshold": {"chosen": best_thr, "how": "best F1 in 5-fold CV on the training 80%",
                             "cv_by_threshold": cv_thr, "test_at_chosen": test_at_thr},
               "test_by_category": test_by_cat, "test_by_threshold": thr_table,
               "unseen_category": unseen, "unseen_by_category": unseen_by_cat, "top_features": top}
    json.dump(metrics, open(os.path.join(out, "metrics.json"), "w"), indent=2)
    print("TEST (held-out 20%):", test)
    print("UNSEEN CATEGORY    :", unseen)
    print("model features:", n_features, "| saved", os.path.join(out, "model.joblib"))
