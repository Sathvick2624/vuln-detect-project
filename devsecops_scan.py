"""
Version 1 - DevSecOps scanner for the command line and CI/CD (security-as-code).

Scores Java files with the trained model and returns an exit code a CI/CD pipeline can act on.

  python devsecops_scan.py <file-or-folder> [more paths...] [--model out/model.joblib]
                           [--threshold 0.5] [--report scan_report]

Risk level : HIGH >= 0.75, MEDIUM >= 0.40, LOW below that.
Threshold  : default = the value chosen during training (best F1 in cross-validation), stored in the model.
Hints      : for each flagged file the line numbers of the risky code and a suggested fix are printed.
Fail rule  : a HIGH or MEDIUM finding from the parser-based analysis (javaflow.py) fails the file.
             The ML risk score is shown for prioritising. Files with only LOW warnings = "review".
             --mode score+evidence also requires risk >= threshold;  --strict fails on the model score alone.
Exit code  : 0 = pass (no file at or above the threshold)
             1 = fail (at least one file at or above the threshold)
             2 = error (model missing, no Java files, ...)
"""
import argparse, json, os, sys
import features as F
import scanner_core as core

def java_files(paths):
    out = []
    for p in paths:
        if os.path.isdir(p):
            for d, _, fs in os.walk(p):
                out += [os.path.join(d, f) for f in sorted(fs) if f.endswith(".java")]
        elif p.endswith(".java") and os.path.isfile(p):
            out.append(p)
    return sorted(set(out))

def main():
    ap = argparse.ArgumentParser(description="ML-based vulnerability scan for Java source files")
    ap.add_argument("paths", nargs="+")
    ap.add_argument("--model", default=os.path.join(os.path.dirname(os.path.abspath(__file__)), "out", "model.joblib"))
    ap.add_argument("--threshold", type=float, default=None, help="default: value chosen during training")
    ap.add_argument("--report", default="scan_report")
    ap.add_argument("--strict", action="store_true", help="fail on the model score alone, even without line evidence")
    ap.add_argument("--mode", choices=["evidence", "score+evidence"], default=None, help="decision rule (default: evidence)")
    a = ap.parse_args()

    if not os.path.isfile(a.model):
        print(f"ERROR: model not found at {a.model}. Run train_models.py first."); return 2
    files = java_files(a.paths)
    if not files:
        print("ERROR: no .java files found in", a.paths); return 2
    bundle = core.load_model(a.model)
    if a.threshold is None:
        a.threshold = core.default_threshold(bundle)
    summary = core.score_sources([(f, F.read_java(f)) for f in files], bundle, a.threshold, a.strict, a.mode)
    results = summary["results"]

    print(f"Model: {summary['model']}  |  files scanned: {len(results)}  |  fail threshold: {a.threshold}")
    print(f"{'RISK':>6}  {'LEVEL':<6}  FILE")
    for x in results:
        print(f"{x['risk']:6.3f}  {x['level']:<6}  {x['file']}" + ("   <-- flagged" if x["flagged"] else "   (review)" if x["review"] else ""))
        if x["flagged"]:
            for h in [h for h in x["findings"] if h.get("severity", "MEDIUM") != "LOW"][:3]:
                print(f"{'':16}line {h['line']} [{h.get('severity', 'MEDIUM')}]: {h['finding']}")
                print(f"{'':16}  fix: {h['fix']}")
    why = "low-severity warnings only" if (a.mode or core.DECISION) == "evidence" and not a.strict else "high score, no line evidence"
    extra = f", {summary['review']} more to review ({why})" if summary["review"] else ""
    print(f"\nRESULT: {summary['status']}  ({summary['flagged']} of {len(results)} files flagged{extra})")

    json.dump(summary, open(a.report + ".json", "w"), indent=2)
    with open(a.report + ".md", "w") as md:
        md.write(f"# Security scan: {summary['status']}\n\nModel: {summary['model']} | threshold {a.threshold} | {summary['flagged']} of {len(results)} files flagged | {summary['review']} to review\n\n")
        md.write("| Risk | Level | File | What the file contains |\n|---|---|---|---|\n")
        for x in results:
            md.write(f"| {x['risk']:.3f} | {x['level']} | {x['file']} | {', '.join(x['signals']) or '-'} |\n")
        md.write("\n## Where to look and how to fix\n\n")
        for x in results:
            if x["findings"]:
                md.write(f"### {x['file']} (risk {x['risk']:.3f}{', flagged' if x['flagged'] else ''})\n\n")
                md.write("| Line | Severity | Finding | CWE | Suggested fix |\n|---|---|---|---|---|\n")
                for h in x["findings"]:
                    md.write(f"| {h['line']} | {h.get('severity', 'MEDIUM')} | {h['finding']} | {h.get('cwe', '')} | {h['fix']} |\n")
                md.write("\n")
        md.write("\nThe risk score is a model prediction, not proof. Flagged files need a human security review.\n")
    return 1 if summary["flagged"] else 0

if __name__ == "__main__":
    sys.exit(main())
