"""Tests for the web version.  Run:  python test_webapp.py"""
import io, json, os, zipfile
import webapp

HERE = os.path.dirname(os.path.abspath(__file__))
DEMO = os.path.join(HERE, "demo_heldout")
c = webapp.app.test_client()
ok = 0
def check(name, cond):
    global ok
    assert cond, "FAILED: " + name
    ok += 1; print("ok  ", name)

demo_files = sorted(os.listdir(DEMO))
cli = {os.path.basename(r["file"]): r["risk"] for r in json.load(open(os.path.join(HERE, "out", "demo_scan.json")))["results"]}

# 1. home page
r = c.get("/"); check("home page loads", r.status_code == 200 and b"Software Vulnerability Scanner" in r.data)

# 2. upload all demo files through the API -> same scores as the command-line scanner
data = {"files": [(open(os.path.join(DEMO, f), "rb"), f) for f in demo_files]}
r = c.post("/api/scan", data=data, content_type="multipart/form-data"); j = r.get_json()
check("API scans 10 uploaded files", r.status_code == 200 and j["files_scanned"] == 10)
check("web scores equal command-line scores", {x["file"]: x["risk"] for x in j["results"]} == cli)
check("verdict FAIL with 4 flagged", j["status"] == "FAIL" and j["flagged"] == 4)

# 3. zip upload through the page
buf = io.BytesIO()
with zipfile.ZipFile(buf, "w") as z:
    for f in demo_files[:3]: z.write(os.path.join(DEMO, f), "src/app/" + f)
    z.writestr("README.txt", "not java")
buf.seek(0)
r = c.post("/scan", data={"files": [(buf, "project.zip")], "threshold": "0.5"}, content_type="multipart/form-data")
check("zip upload shows results, ignores non-Java", r.status_code == 200 and b"src/app/" + demo_files[0].encode() in r.data and b"README.txt" not in r.data)

# 4. pasted code
safe = open(os.path.join(DEMO, "BenchmarkTest02667.java")).read()
r = c.post("/scan", data={"code": safe, "threshold": "0.5"})
check("pasted safe code gives PASS", r.status_code == 200 and b'badge PASS' in r.data and b"pasted_code.java" in r.data)

# 5. JSON API
r = c.post("/api/scan", json={"files": [{"name": "A.java", "code": safe}], "threshold": 0.5}); j = r.get_json()
check("JSON API works", r.status_code == 200 and j["status"] == "PASS" and j["results"][0]["risk"] == cli["BenchmarkTest02667.java"])

# 6. threshold changes the verdict, not the scores; line hints are returned
des = open(os.path.join(DEMO, "BenchmarkTest00057.java")).read()
r1 = c.post("/api/scan", json={"files": [{"name": "B.java", "code": des}], "threshold": 0.5}).get_json()
r2 = c.post("/api/scan", json={"files": [{"name": "B.java", "code": des}], "threshold": 0.99}).get_json()
check("threshold never changes the score; a real finding fails at any threshold", r1["status"] == "FAIL" and r2["status"] == "FAIL" and r1["results"][0]["risk"] == r2["results"][0]["risk"])
check("line hint points at the DES line", any(h["line"] == 84 and "DES" in h["finding"] for h in r1["results"][0]["findings"]))
r = c.post("/scan", data={"code": des}); check("page shows line hint and fix", b"Line 84" in r.data and b"AES/GCM" in r.data)

# 7. bad inputs
r = c.post("/scan", data={"threshold": "0.5"}); check("empty scan gives a clear error", r.status_code == 400 and b"No Java code to scan" in r.data)
r = c.post("/scan", data={"files": [(io.BytesIO(b"hello"), "notes.txt")]}, content_type="multipart/form-data")
check("wrong file type rejected", r.status_code == 400 and b"not a .java or .zip" in r.data)
r = c.post("/scan", data={"files": [(io.BytesIO(b"this is not a zip"), "bad.zip")]}, content_type="multipart/form-data")
check("corrupt zip rejected", r.status_code == 400 and b"not a valid zip" in r.data)
r = c.post("/scan", data={"files": [(io.BytesIO(b"x" * (webapp.MAX_FILE_BYTES + 1)), "Big.java")]}, content_type="multipart/form-data")
check("oversized file rejected", r.status_code == 400 and b"larger than" in r.data)
r = c.post("/scan", data={"files": [(io.BytesIO(b"x" * (webapp.MAX_REQUEST_BYTES + 10)), "Huge.java")]}, content_type="multipart/form-data")
check("oversized upload rejected", r.status_code == 413)
r = c.post("/api/scan", json={"files": [{"name": "A.java"}]}); check("API bad JSON rejected", r.status_code == 400 and "error" in r.get_json())

# 8. file names and code are escaped, never run as HTML
evil = '<script>alert(1)</script>.java'
r = c.post("/scan", data={"files": [(io.BytesIO(safe.encode()), evil)], "code": "</textarea><script>alert(2)</script>"}, content_type="multipart/form-data")
check("HTML in file names / pasted code is escaped", b"<script>alert(1)" not in r.data and b"<script>alert(2)" not in r.data)

# 9. zip path tricks: nothing is written to disk, names are only displayed
buf = io.BytesIO()
with zipfile.ZipFile(buf, "w") as z: z.writestr("../../evil.java", safe)
buf.seek(0)
r = c.post("/api/scan", data={"files": [(buf, "t.zip")]}, content_type="multipart/form-data")
check("zip with ../ path is scored in memory only", r.status_code == 200 and not os.path.exists(os.path.join(HERE, "..", "..", "evil.java")))

print(f"\n{ok} checks passed")
