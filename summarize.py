"""Print the metrics of one or more evaluation JSON files side by side.  Usage: python summarize.py a.json [b.json ...]"""
import json, sys, collections
IN_SCOPE_CWE = {"CWE-22", "CWE-611", "CWE-79", "CWE-502", "CWE-74", "CWE-918", "CWE-77", "CWE-78", "CWE-89", "CWE-90", "CWE-601", "CWE-327", "CWE-328", "CWE-330", "CWE-798"}
def metrics(res):
    m = collections.OrderedDict()
    for k, v in res.items():
        if k.startswith("clean_"):
            m[f"{k[6:]}: flagged / files"] = f"{v['flagged']} / {v['files']}"
    clean_f = sum(v["flagged"] for k, v in res.items() if k.startswith("clean_test")); clean_n = sum(v["files"] for k, v in res.items() if k.startswith("clean_test"))
    m["CLEAN held-out: files flagged"] = f"{clean_f} / {clean_n}"
    m["CLEAN held-out: false alarms per 1,000 files"] = f"{1000 * clean_f / clean_n:.1f}"
    for key, label in (("jsc_methods", "java-sec-code"), ("vulnapp_methods", "VulnerableApp [dev]")):
      rows = res.get(key, [])
      if not rows: continue
      for scope in (True, None):
        sel = [r for r in rows if scope is None or r["in_scope"] == scope]
        vul = [r for r in sel if not r["secure"]]; sec = [r for r in sel if r["secure"]]
        tp = sum(r["detected"] for r in vul); fp = sum(r["detected"] for r in sec)
        name = "in-scope types" if scope else "all types"
        m[f"{label} ({name}): vulnerable endpoints detected"] = f"{tp} / {len(vul)} ({100 * tp / max(1, len(vul)):.0f}%)"
        m[f"{label} ({name}): secure endpoints wrongly flagged"] = f"{fp} / {len(sec)}"
        m[f"{label} ({name}): precision"] = f"{100 * tp / max(1, tp + fp):.0f}%"
    by = collections.defaultdict(lambda: {"before": [], "after": []})
    for f in res["vul4j_files"]:
        by[f["cve_dir"]][f["side"]].append(f)
    meta = res["vul4j_meta"]
    for scope in (True, None):
        keys = [k for k in by if scope is None or (meta[k]["cwe_id"] in IN_SCOPE_CWE)]
        det = sum(any(f["flagged"] for f in by[k]["before"]) for k in keys)
        fixed = sum(any(f["flagged"] for f in by[k]["before"]) and not any(f["flagged"] for f in by[k]["after"]) for k in keys)
        name = "in-scope CWEs" if scope else "all CVEs"
        m[f"Vul4J ({name}): vulnerable version flagged"] = f"{det} / {len(keys)} ({100 * det / max(1, len(keys)):.0f}%)"
        m[f"Vul4J ({name}): flagged before AND passes after fix"] = f"{fixed} / {len(keys)}"
    return m
if __name__ == "__main__":
    ms = [metrics(json.load(open(p))) for p in sys.argv[1:]]
    w = max(len(k) for k in ms[0])
    print(" " * w + "  " + "  ".join(f"{p.split('/')[-1][:22]:>22}" for p in sys.argv[1:]))
    for k in ms[0]:
        print(f"{k:<{w}}  " + "  ".join(f"{m.get(k, '-'):>22}" for m in ms))
