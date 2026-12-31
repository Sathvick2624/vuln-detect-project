"""Charts for the report / slides, drawn from out/metrics.json.  Run: python make_charts.py out"""
import json, os, sys
import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
out = sys.argv[1] if len(sys.argv) > 1 else "out"
m = json.load(open(os.path.join(out, "metrics.json")))
INK, MUTED, ACC, GREY = "#1A1A1A", "#6B7280", "#D14124", "#9AA0A6"
plt.rcParams.update({"font.family": "DejaVu Sans", "font.size": 10, "axes.spines.top": False, "axes.spines.right": False,
                     "axes.edgecolor": "#C8CBD0", "xtick.color": MUTED, "ytick.color": INK, "axes.labelcolor": MUTED})

# 1. model comparison (5-fold CV F1 on the training set)
cv = m["cv_5fold_on_train"]; names = sorted(cv, key=lambda k: cv[k]["f1"])
fig, ax = plt.subplots(figsize=(6.2, 3.3))
bars = ax.barh(names, [cv[n]["f1"] * 100 for n in names], height=0.55, color=[ACC if n == m["best_model"] else GREY for n in names])
for b, n in zip(bars, names):
    ax.text(b.get_width() + 0.8, b.get_y() + b.get_height() / 2, f'{cv[n]["f1"]*100:.1f}%', va="center", fontsize=10, color=INK,
            fontweight="bold" if n == m["best_model"] else "normal")
ax.set_xlim(0, 100); ax.set_xlabel("F1 score, 5-fold cross-validation on training data")
ax.set_title("Model comparison", loc="left", fontsize=11, color=INK)
ax.tick_params(length=0)
fig.tight_layout(); fig.savefig(os.path.join(out, "chart_models.png"), dpi=200); plt.close(fig)

# 2. held-out test accuracy per vulnerability category
NAMES = {"cmdi": "Command injection", "crypto": "Weak encryption", "hash": "Weak hashing", "ldapi": "LDAP injection", "pathtraver": "Path traversal",
         "securecookie": "Insecure cookie", "sqli": "SQL injection", "trustbound": "Trust boundary", "weakrand": "Weak randomness",
         "xpathi": "XPath injection", "xss": "Cross-site scripting"}
bc = m["test_by_category"]; order = sorted(bc, key=lambda k: bc[k]["accuracy"])
fig, ax = plt.subplots(figsize=(6.2, 4.3))
bars = ax.barh([f'{NAMES[k]}  (n={bc[k]["n"]})' for k in order], [bc[k]["accuracy"] * 100 for k in order], height=0.6, color=ACC)
for b, k in zip(bars, order):
    ax.text(b.get_width() + 1, b.get_y() + b.get_height() / 2, f'{bc[k]["accuracy"]*100:.0f}%', va="center", fontsize=9.5, color=INK)
ax.set_xlim(0, 112); ax.set_xticks([0, 25, 50, 75, 100]); ax.set_xlabel("Accuracy on held-out test files")
ax.set_title("Accuracy by vulnerability category (held-out 20%)", loc="left", fontsize=11, color=INK)
ax.tick_params(length=0)
fig.tight_layout(); fig.savefig(os.path.join(out, "chart_category.png"), dpi=200); plt.close(fig)
print("charts saved in", out)
