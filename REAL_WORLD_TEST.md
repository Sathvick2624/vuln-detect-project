# Showing correct files and real-world programs (version 4)

## 1. Vulnerable vs fixed demo files
`demo_fixed/` holds the four vulnerable demo files with the suggested fix applied (look for `// FIX:` comments).

| File | Problem in the original | Fix applied |
|---|---|---|
| BenchmarkTest00810_fixed.java | user input written to the page (XSS) | `ESAPI.encoder().encodeForHTML(bar)` |
| BenchmarkTest01889_fixed.java | user input joined into SQL (SQL injection) | `PreparedStatement` with `?` and `setString` |
| BenchmarkTest01642_fixed.java | user input used as a file path (path traversal) | `FilenameUtils.getName(bar)` keeps only the file name |
| BenchmarkTest00057_fixed.java | DES encryption (broken) | AES-256 in GCM mode with a 12-byte IV |

```
python devsecops_scan.py demo_heldout      -> RESULT: FAIL  (4 of 10 files flagged)
python devsecops_scan.py demo_fixed        -> RESULT: PASS  (0 of 4 files flagged)
```

## 2. Real-world programs (download the ZIP in a browser, extract it inside this folder)

| Program | What it is | Download | Command | Our result (29 Dec 2026) |
|---|---|---|---|---|
| java-sec-code | Spring app with vulnerable and safe versions of each endpoint | github.com/JoyChou93/java-sec-code/archive/refs/heads/master.zip | `python devsecops_scan.py java-sec-code-master\src\main` | FAIL, 19 of 80 files flagged |
| VulnerableApp | OWASP-style app, 198 labelled endpoints | github.com/SasanLabs/VulnerableApp/archive/refs/heads/master.zip | `python devsecops_scan.py VulnerableApp-master\src\main` | FAIL, 23 of 164 files flagged |
| OWASP WebGoat | training app with deliberate vulnerabilities | github.com/WebGoat/WebGoat/archive/refs/heads/main.zip | `python devsecops_scan.py WebGoat-main\src\main` | FAIL, 38 of 468 files flagged (12 of 13 SQL-injection lessons) |
| Google Gson | popular, well-maintained JSON library | github.com/google/gson/archive/refs/heads/main.zip | `python devsecops_scan.py gson-main\gson\src\main` | PASS, 0 of 88 |
| Spring PetClinic | clean Spring web app | github.com/spring-projects/spring-petclinic/archive/refs/heads/main.zip | `python devsecops_scan.py spring-petclinic-main\src\main` | PASS, 0 of 30 |

These projects change over time, so your numbers may differ slightly. Open `scan_report.md` after each scan
for the line, severity, CWE number and fix of every finding.

## 3. Measured accuracy on real code
See the "Real-world results" section of `README.md` and the files in `realworld/`:
* java-sec-code endpoints: 12 of 26 vulnerable endpoints caught (version 3: 2 of 26)
* real CVEs (Vul4J, supported types): 8 of 26 vulnerable versions flagged (version 3: 2 of 26)
* clean projects: 2 files flagged out of 686 (2.9 per 1,000)
