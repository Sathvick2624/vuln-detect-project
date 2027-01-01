"""Tests for the web version (v5).  Run:  python test_webapp.py
GitHub is replaced by a small local stand-in server, so the tests need no internet."""
import http.server, io, json, os, threading, zipfile
os.environ["RATE_SCANS"] = "1000"
HERE = os.path.dirname(os.path.abspath(__file__))

# ---- stand-in for api.github.com + codeload.github.com
def repo_zip():
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as z:
        z.writestr("shop-main/README.md", "# shop")
        z.writestr("shop-main/src/main/java/com/shop/Login.java", open(os.path.join(HERE, "samples", "LoginCheck.java")).read())
        z.writestr("shop-main/src/main/java/com/shop/Safe.java", open(os.path.join(HERE, "samples", "LoginCheckSafe.java")).read())
        z.writestr("shop-main/src/test/java/com/shop/LoginTest.java", "class LoginTest { }")
        z.writestr("shop-main/docs/Other.java", "class Other { }")
    return buf.getvalue()
ZIP = repo_zip()
class GH(http.server.BaseHTTPRequestHandler):
    def log_message(self, *a): pass
    def do_GET(self):
        p = self.path
        if p == "/repos/acme/shop": body, ct = json.dumps({"default_branch": "main", "private": False}).encode(), "application/json"
        elif p == "/repos/acme/shop/branches/main": body, ct = b"{}", "application/json"
        elif p == "/acme/shop/zip/refs/heads/main": body, ct = ZIP, "application/zip"
        else: self.send_response(404); self.end_headers(); return
        self.send_response(200); self.send_header("Content-Type", ct); self.send_header("Content-Length", str(len(body))); self.end_headers(); self.wfile.write(body)
srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), GH); threading.Thread(target=srv.serve_forever, daemon=True).start()
os.environ["GITHUB_API"] = os.environ["GITHUB_CODELOAD"] = f"http://127.0.0.1:{srv.server_port}"

import webapp
DEMO = os.path.join(HERE, "demo_heldout")
c = webapp.app.test_client()
ok = 0
def check(name, cond):
    global ok
    assert cond, "FAILED: " + name
    ok += 1; print("ok  ", name)

demo_files = sorted(os.listdir(DEMO))
cli = {os.path.basename(r["file"]): r["risk"] for r in json.load(open(os.path.join(HERE, "out", "demo_scan.json")))["results"]}

# 1. home page + samples
r = c.get("/"); check("home page loads", r.status_code == 200 and b"Software Vulnerability Scanner" in r.data and b"app.js" in r.data)
check("security headers set", r.headers.get("X-Frame-Options") == "DENY" and "script-src 'self'" in r.headers.get("Content-Security-Policy", ""))
s = c.get("/api/samples").get_json(); check("samples offered (incl. syntax and compile errors)", {"SyntaxError.java", "CompileError.java", "LoginServlet.java"} <= {x["name"] for x in s})

# 2. upload all demo files -> same scores as the command-line scanner
data = {"files": [(open(os.path.join(DEMO, f), "rb"), f) for f in demo_files], "compile": "0"}
r = c.post("/api/scan", data=data, content_type="multipart/form-data"); j = r.get_json()
check("API scans 10 uploaded files", r.status_code == 200 and j["files_scanned"] == 10 and j["scan_id"])
check("web scores equal command-line scores", {x["file"]: x["risk"] for x in j["results"]} == cli)
check("verdict FAIL with 4 flagged", j["status"] == "FAIL" and j["flagged"] == 4)
check("dashboard numbers returned", j["stats"]["findings"] >= 4 and sum(j["stats"]["by_severity"].values()) == j["stats"]["findings"])

# 3. zip upload
buf = io.BytesIO()
with zipfile.ZipFile(buf, "w") as z:
    for f in demo_files[:3]: z.write(os.path.join(DEMO, f), "src/app/" + f)
    z.writestr("README.txt", "not java")
buf.seek(0)
j = c.post("/api/scan", data={"files": [(buf, "project.zip")], "compile": "0"}, content_type="multipart/form-data").get_json()
check("zip upload: Java files only, paths kept", j["files_scanned"] == 3 and all(x["file"].startswith("src/app/") for x in j["results"]))

# 4. step 1 - error check before the security scan
j = c.post("/api/scan", data={"code": open(os.path.join(HERE, "samples", "CompileError.java")).read(), "compile": "1"}).get_json()
lines = sorted(f["line"] for f in j["results"][0]["findings"] if f["kind"] == "compile")
check("compiler finds undefined name, wrong types, misspelled method", j["compile_check"]["used"] and lines == [10, 14, 20, 21] and j["status"] == "FAIL")
check("file named after its public class", j["results"][0]["file"] == "CompileError.java")
j = c.post("/api/scan", data={"code": open(os.path.join(HERE, "samples", "SyntaxError.java")).read()}).get_json()
check("syntax errors reported (missing ; and ))", j["syntax_errors"] == 2 and j["status"] == "FAIL")
j = c.post("/api/scan", data={"code": open(os.path.join(HERE, "samples", "LoginCheckSafe.java")).read()}).get_json()
check("missing library is a note, not an error: safe file PASSES", j["status"] == "PASS" and j["compile_errors"] == 0 and any(f["kind"] == "library" for f in j["results"][0]["findings"]))
j = c.post("/api/scan", data={"code": open(os.path.join(HERE, "samples", "CompileError.java")).read(), "compile": "0"}).get_json()
check("compile check can be switched off", j["compile_errors"] == 0 and not j["compile_check"]["used"])

# 5. fix preview + fixed file
j = c.post("/api/scan", data={"code": open(os.path.join(HERE, "samples", "LoginServlet.java")).read()}).get_json()
sid, name = j["scan_id"], j["results"][0]["file"]
check("4 automatic fixes offered", j["fixable"][name] == {"auto": 4, "manual": 0})
d = c.get(f"/api/scan/{sid}/file?name={name}").get_json()
sql = next(x["fix"] for x in d["fixes"] if x["finding"].get("type") == "sql")
check("SQL fix preview: before = joined text, after = PreparedStatement with ?", "+ user +" in sql["before"][0][1] and any("prepareStatement(\"SELECT * FROM users WHERE name=? AND pass=?\")" in a for a in sql["after"]) and sql["auto"])
fx = c.get(f"/api/scan/{sid}/fixed?name={name}&compile=1").get_json()
check("fixed file: all 4 fixes applied, no findings left, syntax OK, compiles", fx["applied"] == 4 and not fx["remaining"] and not fx["syntax_errors"] and fx["compile"]["used"] and not fx["compile"]["errors"])
r = c.get(f"/api/scan/{sid}/fixed?download=1&name={name}")
check("fixed file downloads as LoginServlet_fixed.java", r.status_code == 200 and "LoginServlet_fixed.java" in r.headers["Content-Disposition"] and b"SHA-256" in r.data)
j2 = c.post("/api/scan", data={"code": open(os.path.join(HERE, "samples", "FileTools.java")).read()}).get_json()
check("manual fixes are marked manual (OS command, raw bytes)", j2["fixable"][j2["results"][0]["file"]]["manual"] == 2)

# 5b. corrections for syntax and compile errors
j = c.post("/api/scan", data={"code": open(os.path.join(HERE, "samples", "SyntaxError.java")).read()}).get_json(); n = j["results"][0]["file"]
d = c.get(f"/api/scan/{j['scan_id']}/file?name={n}").get_json()
fx = {x["finding"]["line"]: x["fix"] for x in d["fixes"]}
check("syntax: missing ';' and ')' corrected automatically", fx[3]["auto"] and fx[3]["after"][0].rstrip().endswith("0;") and fx[7]["auto"] and fx[7]["after"][0].rstrip().endswith("total);"))
fd = c.get(f"/api/scan/{j['scan_id']}/fixed?compile=1&name={n}").get_json()
check("syntax: fixed file parses and compiles", fd["applied"] == 2 and not fd["syntax_errors"] and fd["compile"]["used"] and not fd["compile"]["errors"])
j = c.post("/api/scan", data={"code": open(os.path.join(HERE, "samples", "CompileError.java")).read()}).get_json(); n = j["results"][0]["file"]
d = c.get(f"/api/scan/{j['scan_id']}/file?name={n}").get_json()
fx = {x["finding"]["line"]: x["fix"] for x in d["fixes"]}
check("compile: 'summ' -> 'sum' and 'printn' -> 'println' automatic", fx[10]["auto"] and "return sum;" in fx[10]["after"][0] and fx[21]["auto"] and ".println(" in fx[21]["after"][0])
check("compile: wrong types get a manual suggestion", not fx[14]["auto"] and "String.valueOf(score / 10)" in fx[14]["after"][0] and not fx[20]["auto"] and "ninety" in fx[20]["note"])
fd = c.get(f"/api/scan/{j['scan_id']}/fixed?compile=1&name={n}").get_json()
check("compile: fixed file keeps only the 2 manual errors, each with advice", sorted(e["line"] for e in fd["compile"]["errors"]) == [14, 20] and all(e["fix"] for e in fd["compile"]["errors"]))
student = """public class Student {
    public static void main(String[] args) {
        Scanner sc = new Scanner(System.in);
        Strng name = sc.nextLine();
        int count = "5";
        System.out.prinln(name + count);
    }
}"""
j = c.post("/api/scan", data={"code": student}).get_json(); n = j["results"][0]["file"]
check("missing import and misspelled class are errors, not 'library' notes", j["compile_errors"] == 3 and j["status"] == "FAIL")
fd = c.get(f"/api/scan/{j['scan_id']}/fixed?compile=1&name={n}").get_json()
check("import added, Strng/\"5\"/prinln corrected (2 compile rounds), file compiles", fd["fixed"].startswith("import java.util.Scanner;") and "String name" in fd["fixed"] and "int count = 5;" in fd["fixed"] and ".println(" in fd["fixed"] and not fd["compile"]["errors"])

# 5c. console programs: keyboard input (Scanner) and command-line arguments count as untrusted
j = c.post("/api/scan", data={"code": open(os.path.join(HERE, "samples", "VulnerableApp.java")).read()}).get_json()
types = {(f["type"], f["severity"]) for f in j["results"][0]["findings"]}
check("console app: secret, SQL injection, command injection, deserialization found", {("secret", "MEDIUM"), ("sql", "HIGH"), ("cmd", "HIGH"), ("deser", "HIGH")} <= types)
check("console app: file name typed by the user is a LOW warning, not a failure", ("path", "LOW") in types)
cli_code = "public class Tool { public static void main(String[] args) throws Exception { Runtime.getRuntime().exec(\"ping \" + args[0]); } }"
j = c.post("/api/scan", data={"code": cli_code}).get_json()
check("command-line argument reaching a command is found", any(f["type"] == "cmd" for f in j["results"][0]["findings"]))

# 6. reports
pdf = c.get(f"/report/{sid}.pdf"); check("PDF report", pdf.status_code == 200 and pdf.data[:5] == b"%PDF-" and len(pdf.data) > 3000)
rj = json.loads(c.get(f"/report/{sid}.json").data); check("JSON report", rj["status"] == "FAIL" and rj["stats"]["findings"] == 4)
sa = json.loads(c.get(f"/report/{sid}.sarif").data); check("SARIF report (2.1.0, 4 results, CWE rules)", sa["version"] == "2.1.0" and len(sa["runs"][0]["results"]) == 4 and "CWE-89" in {x["id"] for x in sa["runs"][0]["tool"]["driver"]["rules"]})
md = c.get(f"/report/{sid}.md").data.decode(); check("Markdown report", md.startswith("# Security scan: FAIL") and "CWE-89" in md)
check("unknown scan id -> 404 JSON", c.get("/report/nope.pdf").status_code == 404 and c.get("/api/scan/nope/file?name=x").get_json()["error"])

# 7. GitHub repository by link
j = c.post("/api/github", json={"url": "https://github.com/acme/shop", "compile": "0"}).get_json()
files = [x["file"] for x in j["results"]]
check("GitHub repo scanned: 4 Java files, README ignored", j["files_scanned"] == 4 and "src/main/java/com/shop/Login.java" in files and j["source"].startswith("acme/shop"))
check("GitHub scan finds the SQL injection", any(f.get("type") == "sql" for x in j["results"] if x["file"].endswith("Login.java") for f in x["findings"]))
j = c.post("/api/github", json={"url": "https://github.com/acme/shop/tree/main/src/main", "compile": "0"}).get_json()
check("link to a folder scans only that folder", j["files_scanned"] == 2)
r = c.post("/api/github", json={"url": "https://gitlab.com/acme/shop"}); check("non-GitHub link rejected", r.status_code == 400 and "GitHub" in r.get_json()["error"])
r = c.post("/api/github", json={"url": "https://github.com/acme/missing"}); check("missing repo: clear message", r.status_code == 400 and "not found" in r.get_json()["error"])

# 8. bad inputs
r = c.post("/api/scan", data={"threshold": "0.5"}); check("empty scan gives a clear error", r.status_code == 400 and "No Java code" in r.get_json()["error"])
r = c.post("/api/scan", data={"files": [(io.BytesIO(b"hello"), "notes.txt")]}, content_type="multipart/form-data")
check("wrong file type rejected", r.status_code == 400 and "not a .java or .zip" in r.get_json()["error"])
r = c.post("/api/scan", data={"files": [(io.BytesIO(b"this is not a zip"), "bad.zip")]}, content_type="multipart/form-data")
check("corrupt zip rejected", r.status_code == 400 and "not a valid zip" in r.get_json()["error"])
r = c.post("/api/scan", data={"files": [(io.BytesIO(b"x" * (webapp.MAX_FILE_BYTES + 1)), "Big.java")]}, content_type="multipart/form-data")
check("oversized file rejected", r.status_code == 400 and "larger than" in r.get_json()["error"])
r = c.post("/api/scan", data={"files": [(io.BytesIO(b"x" * (webapp.MAX_REQUEST_BYTES + 10)), "Huge.java")]}, content_type="multipart/form-data")
check("oversized upload rejected", r.status_code == 413)
r = c.post("/api/scan", json={"files": [{"name": "A.java"}]}); check("API bad JSON rejected", r.status_code == 400 and "error" in r.get_json())

# 9. JSON API, threshold, zip path tricks
safe = open(os.path.join(DEMO, "BenchmarkTest02667.java")).read()
j = c.post("/api/scan", json={"files": [{"name": "A.java", "code": safe}], "threshold": 0.5, "compile": False}).get_json()
check("JSON API works", j["status"] == "PASS" and j["results"][0]["risk"] == cli["BenchmarkTest02667.java"])
des = open(os.path.join(DEMO, "BenchmarkTest00057.java")).read()
r1 = c.post("/api/scan", json={"files": [{"name": "B.java", "code": des}], "threshold": 0.5}).get_json()
r2 = c.post("/api/scan", json={"files": [{"name": "B.java", "code": des}], "threshold": 0.99}).get_json()
check("threshold never changes the score; a real finding fails at any threshold", r1["status"] == "FAIL" and r2["status"] == "FAIL" and r1["results"][0]["risk"] == r2["results"][0]["risk"])
buf = io.BytesIO()
with zipfile.ZipFile(buf, "w") as z: z.writestr("../../evil.java", safe)
buf.seek(0)
r = c.post("/api/scan", data={"files": [(buf, "t.zip")]}, content_type="multipart/form-data")
check("zip with ../ path is scanned in memory only", r.status_code == 200 and not os.path.exists(os.path.join(HERE, "..", "..", "evil.java")))

# 10. rate limit
webapp.RATE = (3, 600); webapp._hits.clear()
codes = [c.post("/api/scan", json={"files": [{"name": "A.java", "code": "class A {}"}]}, environ_base={"REMOTE_ADDR": "9.9.9.9"}).status_code for _ in range(4)]
check("rate limit per address (429 after the limit)", codes == [200, 200, 200, 429])

print(f"\n{ok} checks passed")
srv.shutdown()
