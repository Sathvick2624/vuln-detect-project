"""
Version 5 - web app for the vulnerability scanner (deployable online).

  pip install -r requirements.txt
  python webapp.py            then open  http://127.0.0.1:5000
  (online: gunicorn webapp:app  - see Dockerfile / render.yaml / DEPLOY.md)

What it does, in order:
  1. error check - syntax (tree-sitter) and, where a JDK is installed, the real Java compiler (javac)
  2. security scan - the parser-based detector: line, severity, CWE, fix
  3. ML risk score per file, and the PASS / FAIL decision
  4. dashboard, code view with highlighted lines, fix preview (before / after), fixed file download,
     reports as PDF, JSON, SARIF and Markdown

Input: pasted code, uploaded .java files or a .zip, or a public GitHub repository link.

API (for other programs):
  POST /api/scan     multipart (files=..., code=...) or JSON {"files": [{"name": "A.java", "code": "..."}], "compile": true}
  POST /api/github   JSON {"url": "https://github.com/owner/repo"}
  GET  /api/scan/<id>/file?name=...    code, findings and fix previews of one file
  GET  /api/scan/<id>/fixed?name=...   the file with all automatic fixes applied
  GET  /report/<id>.pdf | .json | .sarif | .md
  GET  /api/health
"""
import argparse, collections, io, json, os, threading, time, uuid, zipfile
from flask import Flask, Response, abort, jsonify, render_template, request
import scanner_core as core
import autofix, compilecheck, errorfix, github_fetch, reports, syntax

HERE = os.path.dirname(os.path.abspath(__file__))
MODEL_PATH = os.path.join(HERE, "out", "model.joblib")
METRICS_PATH = os.path.join(HERE, "out", "metrics.json")
SAMPLES = os.path.join(HERE, "samples")

# Limits so that a huge or malicious upload cannot hang or crash the app.
MAX_REQUEST_BYTES = 8 * 1024 * 1024      # whole upload
MAX_FILE_BYTES = 1 * 1024 * 1024         # one .java file
MAX_FILES = 300                          # files per scan
MAX_ZIP_UNPACKED = 30 * 1024 * 1024      # total size of .java files inside a zip
KEEP_SCANS, KEEP_SECONDS = 40, 2 * 3600  # results are kept in memory only, for the reports and the code view
RATE = (int(os.environ.get("RATE_SCANS", "30")), 600)   # scans per IP address per 10 minutes

app = Flask(__name__)
app.config["MAX_CONTENT_LENGTH"] = MAX_REQUEST_BYTES
_bundle, _about, _lock = None, None, threading.Lock()
_scans = collections.OrderedDict()
_hits = collections.defaultdict(collections.deque)


class ScanError(Exception):
    pass


def bundle():
    global _bundle
    if _bundle is None:
        if not os.path.isfile(MODEL_PATH):
            raise ScanError("Model not found. Run train_models.py first to create out/model.joblib.")
        _bundle = core.load_model(MODEL_PATH)
    return _bundle


def about():
    """Model facts shown on the page (read from the training run's metrics.json)."""
    global _about
    if _about is None:
        _about = {}
        if os.path.isfile(METRICS_PATH):
            m = json.load(open(METRICS_PATH))
            t = m["test_holdout"]
            _about = {"model": m["best_model"], "test_files": m["split"]["test"], "train_files": m["split"]["train"],
                      "accuracy": round(t["accuracy"] * 100, 1), "precision": round(t["precision"] * 100, 1),
                      "recall": round(t["recall"] * 100, 1), "f1": round(t["f1"] * 100, 1),
                      "unseen_accuracy": round(m["unseen_category"]["accuracy"] * 100, 1)}
        _about["javac"] = bool(compilecheck.javac_path())
    return _about


# ------------------------------------------------------------------ input
def add_source(sources, name, data):
    if len(data) > MAX_FILE_BYTES:
        raise ScanError(f"{name} is larger than {MAX_FILE_BYTES // (1024 * 1024)} MB.")
    if len(sources) >= MAX_FILES:
        raise ScanError(f"Too many files. The limit is {MAX_FILES} per scan.")
    sources.append((name, data.decode("utf-8", errors="ignore") if isinstance(data, bytes) else data))


def sources_from_zip(sources, zip_name, data):
    """Read .java files straight from the zip in memory. Nothing is written to disk."""
    try:
        zf = zipfile.ZipFile(io.BytesIO(data))
    except zipfile.BadZipFile:
        raise ScanError(f"{zip_name} is not a valid zip file.")
    total = 0
    for info in zf.infolist():
        if info.is_dir() or not info.filename.lower().endswith(".java") or info.filename.startswith("__MACOSX/"):
            continue
        total += info.file_size
        if info.file_size > MAX_FILE_BYTES:
            raise ScanError(f"{info.filename} inside {zip_name} is larger than {MAX_FILE_BYTES // (1024 * 1024)} MB.")
        if total > MAX_ZIP_UNPACKED:
            raise ScanError(f"{zip_name} contains too much Java code to scan at once.")
        add_source(sources, info.filename, zf.read(info))


def collect_form_sources():
    sources = []
    for f in request.files.getlist("files"):
        name = os.path.basename((f.filename or "").replace("\\", "/"))
        if not name:
            continue
        data = f.read()
        if name.lower().endswith(".zip"):
            sources_from_zip(sources, name, data)
        elif name.lower().endswith(".java"):
            add_source(sources, name, data)
        else:
            raise ScanError(f"{name} is not a .java or .zip file.")
    pasted = request.form.get("code", "")
    if pasted.strip():
        add_source(sources, request.form.get("name") or guess_name(pasted), pasted.encode("utf-8"))
    return sources


def guess_name(code):
    import re
    m = re.search(r"\bpublic\s+(?:(?:final|abstract)\s+)*(?:class|interface|enum|record)\s+(\w+)", code)
    return (m.group(1) if m else "Pasted") + ".java"


def parse_threshold(value):
    try:
        t = float(value)
    except (TypeError, ValueError):
        return core.default_threshold(bundle())
    return t if 0.05 <= t <= 0.99 else core.default_threshold(bundle())


def truthy(v, default=True):
    if v is None or v == "":
        return default
    return str(v).lower() in ("1", "true", "yes", "on")


# ------------------------------------------------------------------ scans kept in memory
def limited():
    ip = (request.headers.get("X-Forwarded-For") or request.remote_addr or "?").split(",")[0].strip()
    now, q = time.time(), _hits[ip]
    while q and now - q[0] > RATE[1]:
        q.popleft()
    if len(q) >= RATE[0]:
        return True
    q.append(now)
    return False


def store(label, sources, summary, notes=()):
    sid = uuid.uuid4().hex[:12]
    with _lock:
        _scans[sid] = {"id": sid, "label": label, "sources": dict(sources), "summary": summary, "time": reports.now(),
                       "notes": list(notes), "at": time.time()}
        while len(_scans) > KEEP_SCANS or (_scans and time.time() - next(iter(_scans.values()))["at"] > KEEP_SECONDS):
            _scans.popitem(last=False)
    return sid


def get_scan(sid):
    with _lock:
        s = _scans.get(sid)
    if not s:
        abort(404, "This scan is no longer kept on the server (results are kept for 2 hours). Please scan again.")
    return s


def run_scan(label, sources, threshold, compile_check, notes=()):
    if not sources:
        raise ScanError("No Java code to scan. Paste code, upload .java files or a .zip, or give a GitHub link.")
    t0 = time.time()
    summary = core.score_sources(sources, bundle(), threshold, compile_check=compile_check)
    summary["seconds"] = round(time.time() - t0, 2)
    sid = store(label, sources, summary, notes)
    return {**summary, "scan_id": sid, "source": label, "notes": list(notes), "stats": reports.stats(summary),
            "fixable": {r["file"]: fix_counts(sources, r) for r in summary["results"]}}


def fix_counts(sources, r):
    src = dict(sources)[r["file"]]
    auto = manual = 0
    for f in r["findings"]:
        s = autofix.suggest(src, f, r["findings"])
        if s:
            auto += s["auto"]; manual += not s["auto"]
    return {"auto": auto, "manual": manual}


# ------------------------------------------------------------------ pages
@app.get("/")
def index():
    return render_template("index.html", about=about(), threshold=core.default_threshold(bundle()))


@app.get("/api/samples")
def samples():
    out = []
    for name, title in (("LoginServlet.java", "Vulnerable login"), ("FileTools.java", "File download + ping"),
                        ("LoginCheckSafe.java", "Safe login"), ("VulnerableApp.java", "Console app"), ("SyntaxError.java", "Syntax errors"), ("CompileError.java", "Compile errors")):
        p = os.path.join(SAMPLES, name)
        if os.path.isfile(p):
            out.append({"name": name, "title": title, "code": open(p, encoding="utf-8").read()})
    return jsonify(out)


# ------------------------------------------------------------------ JSON API
@app.post("/api/scan")
def api_scan():
    if limited():
        return jsonify({"error": "Too many scans from your network. Please wait a few minutes."}), 429
    try:
        if request.is_json:
            body = request.get_json(silent=True) or {}
            threshold, comp = parse_threshold(body.get("threshold")), truthy(body.get("compile"))
            sources = []
            for item in body.get("files", []):
                if not isinstance(item, dict) or not isinstance(item.get("code"), str):
                    raise ScanError('Each entry in "files" needs a "name" and a "code" string.')
                add_source(sources, str(item.get("name") or "Code.java"), item["code"].encode("utf-8"))
        else:
            threshold, comp = parse_threshold(request.form.get("threshold")), truthy(request.form.get("compile"))
            sources = collect_form_sources()
        label = sources[0][0] if len(sources) == 1 else f"{len(sources)} uploaded files"
        return jsonify(run_scan(label, sources, threshold, comp))
    except ScanError as e:
        return jsonify({"error": str(e)}), 400


@app.post("/api/github")
def api_github():
    if limited():
        return jsonify({"error": "Too many scans from your network. Please wait a few minutes."}), 429
    body = request.get_json(silent=True) or request.form
    try:
        label, sources, notes = github_fetch.fetch(body.get("url", ""), max_files=MAX_FILES, max_total=MAX_ZIP_UNPACKED)
        return jsonify(run_scan(label, sources, parse_threshold(body.get("threshold")), truthy(body.get("compile")), notes))
    except github_fetch.FetchError as e:
        return jsonify({"error": str(e)}), 400
    except ScanError as e:
        return jsonify({"error": str(e)}), 400


@app.get("/api/scan/<sid>/file")
def api_file(sid):
    s = get_scan(sid)
    name = request.args.get("name", "")
    if name not in s["sources"]:
        abort(404, "File not in this scan.")
    src = s["sources"][name]
    res = next(r for r in s["summary"]["results"] if r["file"] == name)
    fixes = []
    for f in res["findings"]:
        sug = autofix.suggest(src, f, res["findings"])
        fixes.append({"finding": f, "fix": sug and {k: sug[k] for k in ("line", "title", "before", "after", "auto", "note")}})
    return jsonify({"name": name, "code": src, "result": res, "fixes": fixes})


@app.get("/api/scan/<sid>/fixed")
def api_fixed(sid):
    """The file with every automatic fix applied, checked again (syntax, compiler, detector)."""
    s = get_scan(sid)
    name = request.args.get("name", "")
    if name not in s["sources"]:
        abort(404, "File not in this scan.")
    src = s["sources"][name]
    res = next(r for r in s["summary"]["results"] if r["file"] == name)
    fixed, applied, manual = autofix.apply_all(src, [f for f in res["findings"] if f.get("kind") != "library"])
    rounds = 0
    if compilecheck.javac_path() and not syntax.check(fixed):
        # fixing one compile error (a misspelled class, say) lets javac find the next one: repeat a few times
        for rounds in range(1, 4):
            comp = compilecheck.check([(name, fixed)])
            errs = [f for f in compilecheck.as_findings(comp, name) if f["kind"] == "compile"]
            if not errs:
                break
            fixed2, more, _m = autofix.apply_all(fixed, errs)
            if not more or fixed2 == fixed:
                break
            fixed, applied = fixed2, applied + more
    if request.args.get("download"):
        base = os.path.basename(name)
        return Response(fixed, mimetype="text/x-java", headers={"Content-Disposition": f'attachment; filename="{base[:-5] if base.endswith(".java") else base}_fixed.java"'})
    import findings as FD
    after = [f for f in FD.line_findings(fixed) if f.get("severity") in ("HIGH", "MEDIUM")]
    syn = syntax.check(fixed)
    comp = compilecheck.check([(name, fixed)]) if truthy(request.args.get("compile")) and not syn else None
    comp_errs = [] if comp is None else [dict(e, fix=(errorfix.suggest_compile(fixed, {"line": e["line"], "finding": "compile error: " + e["message"]}) or {}).get("note", ""))
                                          for e in comp["errors"].get(name, [])]
    return jsonify({"name": name, "fixed": fixed, "applied": len(applied), "manual": len(manual),
                    "remaining": after, "syntax_errors": syn,
                    "compile": None if comp is None else {"used": comp["available"], "errors": comp_errs, "note": comp["note"]}})


@app.get("/report/<sid>.<fmt>")
def report(sid, fmt):
    s = get_scan(sid)
    stem = "scan_report_" + sid
    if fmt == "pdf":
        return Response(reports.to_pdf(s), mimetype="application/pdf", headers={"Content-Disposition": f'attachment; filename="{stem}.pdf"'})
    if fmt == "json":
        return Response(reports.to_json(s), mimetype="application/json", headers={"Content-Disposition": f'attachment; filename="{stem}.json"'})
    if fmt == "sarif":
        return Response(reports.to_sarif(s), mimetype="application/sarif+json", headers={"Content-Disposition": f'attachment; filename="{stem}.sarif"'})
    if fmt == "md":
        return Response(reports.to_markdown(s), mimetype="text/markdown", headers={"Content-Disposition": f'attachment; filename="{stem}.md"'})
    abort(404)


@app.get("/api/health")
def health():
    return jsonify({"ok": os.path.isfile(MODEL_PATH), "model": about().get("model"), "javac": about().get("javac")})


@app.errorhandler(413)
def too_large(_):
    return jsonify({"error": f"Upload is larger than {MAX_REQUEST_BYTES // (1024 * 1024)} MB."}), 413


@app.errorhandler(404)
def not_found(e):
    if request.path.startswith(("/api/", "/report/")):
        return jsonify({"error": getattr(e, "description", "Not found")}), 404
    return e


@app.after_request
def security_headers(r):
    r.headers.setdefault("X-Content-Type-Options", "nosniff")
    r.headers.setdefault("Referrer-Policy", "no-referrer")
    r.headers.setdefault("X-Frame-Options", "DENY")
    r.headers.setdefault("Content-Security-Policy", "default-src 'self'; img-src 'self' data:; style-src 'self' 'unsafe-inline'; script-src 'self'; frame-ancestors 'none'")
    return r


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("--host", default="127.0.0.1", help="127.0.0.1 = only this computer (default)")
    ap.add_argument("--port", type=int, default=int(os.environ.get("PORT", 5000)))
    a = ap.parse_args()
    print(f"Vulnerability scanner web app:  http://{a.host}:{a.port}")
    app.run(host=a.host, port=a.port, debug=False, threaded=True)
