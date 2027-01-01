"""
scanner_core.py - the scoring logic shared by BOTH versions of the scanner:
  version 1: devsecops_scan.py  (command line, used in CI/CD)
  version 2: webapp.py          (web page + JSON API)
Because both call score_sources(), they always give the same result for the same code.
"""
import pandas as pd
import joblib
import features as F
import findings as FD
import syntax as SX
import compilecheck as CC

HIGH, MEDIUM = 0.75, 0.40
import os as _os
DECISION = _os.environ.get("SCAN_MODE", "evidence")   # "evidence": parser findings decide; "score+evidence": also needs ML score >= threshold

def load_model(path):
    return joblib.load(path)

def level(r):
    return "HIGH" if r >= HIGH else "MEDIUM" if r >= MEDIUM else "LOW"

def reasons(h):
    """Plain-language hints from the pattern features (what the file contains, not proof)."""
    hints = [("sink_weak_random", "uses Math.random / java.util.Random"), ("alg_DES", "DES cipher"), ("alg_MD5", "MD5 hash"),
             ("alg_SHA1", "SHA-1 hash"), ("guard_insecure_cookie", "cookie with setSecure(false)"), ("sink_sql_execute", "SQL execution call"),
             ("sink_cmd_exec", "OS command execution"), ("sink_file_access", "file access built in code"), ("sink_html_write", "writes to HTTP response"),
             ("sink_ldap", "LDAP query"), ("sink_xpath", "XPath query"), ("sink_session_store", "stores value in session")]
    return [text for key, text in hints if h.get(key, 0) > 0][:4]

def default_threshold(bundle):
    """Fail threshold chosen during training (best F1 in cross-validation); 0.6 for older models."""
    return float(bundle.get("threshold", 0.6))

def score_sources(sources, bundle, threshold=None, strict=False, mode=None, compile_check=False):
    """sources: list of (name, java_source_text). Returns the scan summary as a dict.

    A file FAILS the scan when its risk is at or above the threshold AND the line-level analysis found concrete
    evidence (a weak algorithm, or untrusted input reaching a risky call). A high score with no evidence is listed
    as "review" and does not fail the build - this keeps false alarms on real projects down.
    In the default "evidence" mode a HIGH/MEDIUM finding fails the file and "review" means only LOW warnings were found.
    strict=True fails on the model score alone (the original behaviour)."""
    if threshold is None:
        threshold = default_threshold(bundle)
    originals = dict(sources)
    rows = []
    for name, src in sources:
        text = F.clean(src)
        r = {"file": name, "text": text}
        r.update(F.hand_features(text))
        rows.append(r)
    df = pd.DataFrame(rows)
    df["risk"] = bundle["pipeline"].predict_proba(df)[:, 1]
    allf = FD.project_findings(sources)
    # step 1: does it compile? syntax (always) + javac (when asked for and installed)
    syn = {n: SX.as_findings(s) for n, s in sources}
    comp = CC.check(sources, syntax_bad={n for n, f in syn.items() if f}) if compile_check else None
    results = []
    for _, r in df.sort_values("risk", ascending=False, kind="stable").iterrows():
        fnd = syn[r["file"]] + (CC.as_findings(comp, r["file"]) if comp else []) + allf.get(r["file"], [])   # errors first, then security findings
        over = bool(r["risk"] >= threshold)
        evidence = any(f.get("severity", "MEDIUM") in ("HIGH", "MEDIUM", "ERROR") for f in fnd)   # ERROR = syntax error: code that does not compile fails
        if strict:
            flagged = over
        elif (mode or DECISION) == "evidence":
            flagged = evidence                     # a HIGH/MEDIUM finding fails the file, whatever the score
        else:
            flagged = (over and evidence) or any(f.get("kind") in ("syntax", "compile") for f in fnd)
        results.append({"file": r["file"], "risk": round(float(r["risk"]), 3), "level": level(r["risk"]),
                        "flagged": flagged, "review": (not flagged) and (over if (strict or (mode or DECISION) != "evidence") else any(f.get("severity") == "LOW" for f in fnd)),
                        "signals": reasons(r),
                        "lines": int(r["size_lines"]), "findings": fnd,
                        "syntax_errors": sum(f.get("kind") == "syntax" for f in fnd),
                        "compile_errors": sum(f.get("kind") == "compile" for f in fnd)})
    flagged = sum(x["flagged"] for x in results)
    return {"status": "FAIL" if flagged else "PASS", "threshold": threshold, "model": bundle["model_name"],
            "strict": strict, "files_scanned": len(results), "flagged": flagged,
            "review": sum(x["review"] for x in results),
            "syntax_errors": sum(x["syntax_errors"] for x in results),
            "compile_errors": sum(x["compile_errors"] for x in results),
            "compile_check": {"used": bool(comp and comp["available"]), "note": comp["note"] if comp else "Syntax checked (compiler check not requested)."},
            "high": sum(x["level"] == "HIGH" for x in results), "medium": sum(x["level"] == "MEDIUM" for x in results),
            "low": sum(x["level"] == "LOW" for x in results), "results": results}
