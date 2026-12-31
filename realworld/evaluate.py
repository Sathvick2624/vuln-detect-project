"""Real-world evaluation of a scanner version.
Usage: python -I evaluate.py <scanner_project_dir> <out_json>
Runs <scanner>/devsecops_scan.py (no --strict) on every real-world set and writes per-file results + metrics."""
import json, os, re, subprocess, sys, glob, shutil, collections, tempfile
RW = "/home/claude/rw"; APPS = RW + "/apps"; PY = "/home/claude/v315/bin/python"
IN_SCOPE_APP = {"xss", "sqlInjection", "pathTraversal", "openRedirect", "ssrf", "xxe", "commandInjection", "ldapInjection",
                "deserialization", "cryptographicFailures"}
CLEAN = {"dev": ["gson/gson/src/main", "commons-lang/src/main", "commons-io/src/main"],
         "test": ["commons-text/src/main", "spring-petclinic/src/main", "commons-codec/src/main", "commons-collections/src/main", "jhipster-sample-app/src/main"]}
JSC_IN_SCOPE = {"XXE.java", "SSRF.java", "SQLI.java", "SpEL.java", "Deserialize.java", "PathTraversal.java", "XSS.java", "URLRedirect.java",
                "CommandInject.java", "URLWhiteList.java"}

def methods_jsc(root):
    """java-sec-code endpoints whose URL marks them vulnerable ('vul...') or safe ('sec...'/'safe...')."""
    out = []
    for f in glob.glob(root + "/src/main/java/**/*.java", recursive=True):
        s = open(f, errors="replace").read()
        for m in re.finditer(r'@(GetMapping|PostMapping|RequestMapping|PutMapping)\((?:value\s*=\s*)?\{?\s*"([^"]+)"', s):
            last = m.group(2).rstrip("/").split("/")[-1].lower()
            lab = "vuln" if "vul" in last else ("secure" if ("sec" in last or "safe" in last) else None)
            if not lab: continue
            body_start = s.index("{", s.index(")", m.end())); depth, i = 1, body_start + 1
            while depth and i < len(s):
                depth += {"{": 1, "}": -1}.get(s[i], 0); i += 1
            out.append((os.path.abspath(f), m.group(2), s.count("\n", 0, m.start()) + 1, s.count("\n", 0, i) + 1, lab == "secure", os.path.basename(f)))
    return out

def endpoint_eval(r, meths, in_scope):
    def owner(fl, ln):
        c = [m for m in meths if m[0] == fl and m[2] - 60 <= ln <= m[3]]
        return min(c, key=lambda m: m[3]) if c else None
    attributed = collections.defaultdict(list)
    for fl, x in r.items():
        for h in x["findings"]:
            if h.get("severity", "MEDIUM") == "LOW": continue
            for o in h.get("origins") or []:
                m = owner(o[0], o[1])
                if m: attributed[(m[0], m[2])].append(h)
    rows = []
    for f, name, a, b, secure, cat in meths:
        fr = r.get(f, {"findings": [], "flagged": False, "risk": 0})
        inside = [h for h in fr["findings"] if a <= h["line"] <= b and h.get("severity", "MEDIUM") != "LOW"]
        att = attributed.get((f, a), [])
        rows.append({"file": os.path.relpath(f, APPS), "method": name, "secure": secure, "category": cat, "in_scope": cat in in_scope,
                     "detected": (bool(inside) and fr["flagged"]) or bool(att), "findings": [h["finding"] for h in inside + att]})
    return rows

def scan(scanner, path, tag):
    rep = os.path.join(tempfile.mkdtemp(), tag)
    subprocess.run([PY, os.path.join(scanner, "devsecops_scan.py"), path, "--report", rep], capture_output=True, cwd=scanner)
    return {os.path.abspath(os.path.join(scanner, r["file"])) if not os.path.isabs(r["file"]) else r["file"]: r
            for r in json.load(open(rep + ".json"))["results"]}

def methods_vulnapp(root):
    """(file, name, start_line, end_line, secure, category) for every @VulnerableAppRequestMapping method."""
    out = []
    for f in glob.glob(root + "/src/main/java/**/*.java", recursive=True):
        s = open(f, errors="replace").read()
        for m in re.finditer(r"@VulnerableAppRequestMapping\((.*?)\)\s*(?:@\w+(?:\([^)]*\))?\s*)*public\s+[\w<>\[\], ?]+\s+(\w+)\s*\(", s, re.S):
            body_start = s.index("{", m.end()); depth, i = 1, body_start + 1
            while depth and i < len(s):
                depth += {"{": 1, "}": -1}.get(s[i], 0); i += 1
            cat = f.split("vulnerability/")[-1].split("/")[0]
            out.append((os.path.abspath(f), m.group(2), s.count("\n", 0, m.start()) + 1, s.count("\n", 0, i) + 1, "Variant.SECURE" in m.group(1), cat))
    return out

def main(scanner, out_json):
    res = {"scanner": scanner}
    # ---------- clean projects
    for split, dirs in CLEAN.items():
        for d in dirs:
            r = scan(scanner, os.path.join(APPS, d), d.split("/")[0])
            kinds = collections.Counter(h["finding"].split(" (")[0] for x in r.values() if x["flagged"] for h in x["findings"])
            res[f"clean_{split}_{d.split('/')[0]}"] = {"files": len(r), "flagged": sum(x["flagged"] for x in r.values()),
                "review": sum(x.get("review", False) for x in r.values()), "flagged_files": sorted(os.path.relpath(k, APPS) for k, x in r.items() if x["flagged"]),
                "finding_types": dict(kinds)}
    # ---------- VulnerableApp, method level (held-out)
    va = os.path.join(APPS, "VulnerableApp")
    r = scan(scanner, va + "/src/main", "vulnapp")
    rows = []
    meths = methods_vulnapp(va)
    def owner(fl, ln):      # mapped endpoint method an origin (file, line) belongs to
        c = [m for m in meths if m[0] == fl and m[2] - 60 <= ln <= m[3]]
        return min(c, key=lambda m: m[3]) if c else None
    attributed = collections.defaultdict(list)
    for fl, x in r.items():
        for h in x["findings"]:
            if h.get("severity", "MEDIUM") == "LOW": continue
            for o in h.get("origins") or []:
                m = owner(o[0], o[1])
                if m: attributed[(m[0], m[2])].append(h)
    for f, name, a, b, secure, cat in meths:
        fr = r.get(f, {"findings": [], "flagged": False, "risk": 0})
        hit = [h for h in fr["findings"] if a <= h["line"] <= b and h.get("severity", "MEDIUM") != "LOW"] + attributed.get((f, a), [])
        rows.append({"file": os.path.relpath(f, APPS), "method": name, "secure": secure, "category": cat, "in_scope": cat in IN_SCOPE_APP,
                     "detected": bool(hit) and (fr["flagged"] or any(h in attributed.get((f, a), []) for h in hit)), "findings": [h["finding"] for h in hit], "file_risk": fr["risk"]})
    res["vulnapp_methods"] = rows
    # ---------- java-sec-code endpoints (held-out)
    jsc = os.path.join(APPS, "java-sec-code")
    rj = scan(scanner, jsc + "/src/main", "jsc")
    res["jsc_methods"] = endpoint_eval(rj, methods_jsc(jsc), JSC_IN_SCOPE)
    other = [k for k in r if not any(k == m[0] for m in methods_vulnapp(va))]
    res["vulnapp_other_files"] = {"files": len(other), "flagged": sum(r[k]["flagged"] for k in other)}
    # ---------- Vul4J real CVEs (held-out): scan all before and all after files in one go each
    pairs = []
    for side in ("before", "after"):
        tmp = os.path.join(tempfile.mkdtemp(), side)
        for d in sorted(glob.glob(RW + "/data/vul4j_fixes/*/meta.json")):
            cdir = os.path.dirname(d)
            for f in glob.glob(os.path.join(cdir, side, "*.java")):
                dst = os.path.join(tmp, os.path.basename(cdir), os.path.basename(f)); os.makedirs(os.path.dirname(dst), exist_ok=True); shutil.copy(f, dst)
        rr = scan(scanner, tmp, "vul4j_" + side)
        for k, x in rr.items():
            pairs.append({"cve_dir": k.split(os.sep)[-2], "file": k.split(os.sep)[-1], "side": side, "risk": x["risk"], "flagged": x["flagged"],
                          "review": x.get("review", False), "findings": [h["finding"] for h in x["findings"]]})
    meta = {os.path.basename(os.path.dirname(d)): json.load(open(d)) for d in glob.glob(RW + "/data/vul4j_fixes/*/meta.json")}
    res["vul4j_files"] = pairs; res["vul4j_meta"] = {k: {"cve": v["cve"], "cwe_id": v.get("cwe_id", ""), "cwe_name": v.get("cwe_name", ""), "repo": v["repo"]} for k, v in meta.items()}
    json.dump(res, open(out_json, "w"), indent=1)

if __name__ == "__main__":
    main(sys.argv[1], sys.argv[2])
