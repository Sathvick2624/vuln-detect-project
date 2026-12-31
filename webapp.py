"""
Version 2 - web app for the vulnerability scanner.

  pip install flask
  python webapp.py            then open  http://127.0.0.1:5000

Upload .java files (or a .zip of a project), or paste Java code. The page shows a risk score per file
and an overall PASS / FAIL. The same scoring code as the command-line scanner is used (scanner_core.py).

Other applications can call it too:
  POST /api/scan   multipart form (files=...) or JSON {"files": [{"name": "A.java", "code": "..."}], "threshold": 0.5}
"""
import argparse, io, json, os, zipfile
from flask import Flask, jsonify, render_template, request
import scanner_core as core

HERE = os.path.dirname(os.path.abspath(__file__))
MODEL_PATH = os.path.join(HERE, "out", "model.joblib")
METRICS_PATH = os.path.join(HERE, "out", "metrics.json")

# Limits so that a huge or malicious upload cannot hang or crash the app.
MAX_REQUEST_BYTES = 8 * 1024 * 1024      # whole upload
MAX_FILE_BYTES = 1 * 1024 * 1024         # one .java file
MAX_FILES = 300                          # files per scan
MAX_ZIP_UNPACKED = 30 * 1024 * 1024      # total size of .java files inside a zip
THRESHOLDS = [0.4, 0.5, 0.6, 0.75]

app = Flask(__name__)
app.config["MAX_CONTENT_LENGTH"] = MAX_REQUEST_BYTES
_bundle = None
_about = None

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
    return _about

def decode(data):
    return data.decode("utf-8", errors="ignore")

def add_source(sources, name, data):
    if len(data) > MAX_FILE_BYTES:
        raise ScanError(f"{name} is larger than {MAX_FILE_BYTES // (1024 * 1024)} MB.")
    if len(sources) >= MAX_FILES:
        raise ScanError(f"Too many files. The limit is {MAX_FILES} per scan.")
    sources.append((name, decode(data)))

def sources_from_zip(sources, zip_name, data):
    """Read .java files straight from the zip in memory. Nothing is written to disk."""
    try:
        zf = zipfile.ZipFile(io.BytesIO(data))
    except zipfile.BadZipFile:
        raise ScanError(f"{zip_name} is not a valid zip file.")
    total = 0
    for info in zf.infolist():
        if info.is_dir() or not info.filename.lower().endswith(".java"):
            continue
        total += info.file_size
        if info.file_size > MAX_FILE_BYTES:
            raise ScanError(f"{info.filename} inside {zip_name} is larger than {MAX_FILE_BYTES // (1024 * 1024)} MB.")
        if total > MAX_ZIP_UNPACKED:
            raise ScanError(f"{zip_name} contains too much Java code to scan at once.")
        add_source(sources, info.filename, zf.read(info))

def parse_threshold(value):
    try:
        t = float(value)
    except (TypeError, ValueError):
        return core.default_threshold(bundle())
    return t if 0.05 <= t <= 0.99 else core.default_threshold(bundle())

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
        add_source(sources, "pasted_code.java", pasted.encode("utf-8"))
    return sources

def run_scan(sources, threshold):
    if not sources:
        raise ScanError("No Java code to scan. Upload .java files, a .zip containing them, or paste code.")
    return core.score_sources(sources, bundle(), threshold)

# ------------------------------------------------------------------ pages
@app.get("/")
def index():
    return render_template("index.html", about=about(), thresholds=THRESHOLDS, threshold=core.default_threshold(bundle()), summary=None, error=None, pasted="")

@app.post("/scan")
def scan():
    threshold = parse_threshold(request.form.get("threshold"))
    pasted = request.form.get("code", "")
    try:
        summary, error = run_scan(collect_form_sources(), threshold), None
    except ScanError as e:
        summary, error = None, str(e)
    return render_template("index.html", about=about(), thresholds=THRESHOLDS, threshold=threshold, summary=summary, error=error,
                           pasted=pasted), (400 if error else 200)

# ------------------------------------------------------------------ JSON API (for integration with other tools)
@app.post("/api/scan")
def api_scan():
    try:
        if request.is_json:
            body = request.get_json(silent=True) or {}
            threshold = parse_threshold(body.get("threshold"))
            sources = []
            for item in body.get("files", []):
                if not isinstance(item, dict) or not isinstance(item.get("code"), str):
                    raise ScanError('Each entry in "files" needs a "name" and a "code" string.')
                add_source(sources, str(item.get("name") or "code.java"), item["code"].encode("utf-8"))
        else:
            threshold = parse_threshold(request.form.get("threshold"))
            sources = collect_form_sources()
        return jsonify(run_scan(sources, threshold))
    except ScanError as e:
        return jsonify({"error": str(e)}), 400

@app.get("/api/health")
def health():
    return jsonify({"ok": os.path.isfile(MODEL_PATH), "model": about().get("model")})

@app.errorhandler(413)
def too_large(_):
    msg = f"Upload is larger than {MAX_REQUEST_BYTES // (1024 * 1024)} MB."
    if request.path.startswith("/api/"):
        return jsonify({"error": msg}), 413
    return render_template("index.html", about=about(), thresholds=THRESHOLDS, threshold=core.default_threshold(bundle()), summary=None, error=msg, pasted=""), 413

if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("--host", default="127.0.0.1", help="127.0.0.1 = only this computer (default)")
    ap.add_argument("--port", type=int, default=5000)
    a = ap.parse_args()
    print(f"Vulnerability scanner web app:  http://{a.host}:{a.port}")
    app.run(host=a.host, port=a.port, debug=False)
