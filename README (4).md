# Project 237 – Software Vulnerability Detection with Machine Learning + DevSecOps Scanning

Ch. Sathvick (23ME1A0512) · Mentor: Mrs. P. Anusha, Assistant Professor · Ramachandra College of Engineering (A), Eluru

A scanner that reads Java source files, follows untrusted input through the code with a real Java parser,
points at the risky line with a suggested fix, gives each file a machine-learning risk score (0–1), and returns
an exit code so a CI/CD pipeline (GitHub Actions) can block unsafe code automatically.
With `--sarif scan_report.sarif` it also writes SARIF 2.1.0, the standard format GitHub uses to show security findings
in the Security > Code scanning tab and on the changed lines of pull requests.

**Version 5 (31 Dec 2026)** turns the web version into a complete online tool (live demo: see `DEPLOY.md`):
**error check before scanning** (syntax + the real Java compiler), **scan a GitHub repository by link**, a **dashboard**
with charts, a **code view** with the risky lines highlighted, a **fix preview** (before / after) with a downloadable
fixed file, and **reports** as PDF, JSON, SARIF and Markdown. See "Version 5" below.

**Version 4 (29 Dec 2026)** adds a parser-based detector (`javaflow.py`) and was measured on real-world programs:
see "Real-world results" below.

## Folder contents

| File | What it does |
|---|---|
| `features.py` | Cleans a Java file and turns it into numbers: 48 pattern features, 3 size features, 6 data-flow features (TF-IDF is added in the model) |
| `dataflow.py` | Light data-flow (taint) analysis: does user input really reach a risky call, or is it replaced by a constant / sanitiser on the way? |
| `syntax.py` | Syntax check (tree-sitter): reports missing `;`, `)`, `}`, unclosed strings and other syntax errors with line numbers |
| `javaflow.py` | **Detector v4**: parses Java (tree-sitter), follows user input across methods and files to 15+ kinds of risky calls, checks crypto / TLS / XML / secrets; gives line, severity, CWE and fix |
| `findings.py` | Connects the detector to the scanner (falls back to the older pattern rules if the parser is missing) |
| `extract_features.py` | Builds the feature table `out/features.csv` and `out/summary.json` |
| `train_models.py` | Trains and compares 4 models, picks the best, chooses the fail threshold, saves `out/model.joblib` and `out/metrics.json` |
| `scanner_core.py` | Scoring logic shared by the command-line scanner and the web version |
| `devsecops_scan.py` | **The scanner** (command line / CI/CD) |
| `.github/workflows/security-scan.yml` | GitHub Actions workflow: scans changed Java files on every push / pull request, fails the check on HIGH/MEDIUM findings, shows findings in the Security tab (SARIF) and comments the report on pull requests |
| `webapp.py`, `templates/`, `static/` | **Web app (v5)**: paste / upload / GitHub link, dashboard, code view, fix preview, reports; JSON API |
| `compilecheck.py` | Step 1 error check with the Java compiler (javac): undefined names, wrong types, missing methods; missing libraries are kept apart as notes |
| `autofix.py` | Fix preview: before / after for every finding; applies the safe automatic fixes and returns the fixed file |
| `errorfix.py` | Corrections for syntax and compile errors: missing `;` `)` `}`, unclosed strings, misspelled keywords, names and classes, missing imports; suggestions for type errors |
| `github_fetch.py` | Downloads a public GitHub repository (or a folder of it) in memory and keeps its .java files |
| `reports.py` | PDF, JSON, SARIF and Markdown reports of a scan |
| `test_webapp.py` | 48 tests of the web app (GitHub is replaced by a local stand-in, so no internet is needed) |
| `Dockerfile`, `render.yaml`, `requirements-web.txt`, `DEPLOY.md` | Deployment: free hosting on Render (step-by-step guide in `DEPLOY.md`) |
| `samples/` | Small examples: vulnerable and safe servlets, a vulnerable console program, a file with syntax errors, a file with compile errors |
| `demo_heldout/` | 10 test files the model never saw during training (4 vulnerable, 6 safe) |
| `demo_fixed/` | The 4 vulnerable demo files with the suggested fixes applied (they pass) – see `REAL_WORLD_TEST.md` |
| `REAL_WORLD_TEST.md` | How to show fixed files and scan real programs yourself |
| `realworld/` | The real-world evaluation: scripts, the train/test split, and all measured results (JSON) |
| `out/` | Trained model, metrics, reports. `out_v1/` = the first version (without data-flow features) for comparison |

## How to run

```
pip install -r requirements.txt
python webapp.py                                      # web app: open http://127.0.0.1:5000
python devsecops_scan.py demo_heldout                 # command line: scan the 10 demo files
python devsecops_scan.py path\to\any\java\folder      # scan any Java project
python devsecops_scan.py samples --compile            # also compile with javac first (needs a JDK)
python test_webapp.py                                 # 48 tests of the web app
```
The compiler check needs a JDK (`javac`); without one, only the syntax is checked. The online version has it built in.

Retrain from scratch (needs the OWASP Benchmark v1.2 folder `BenchmarkJava`):

```
python extract_features.py BenchmarkJava out
python train_models.py BenchmarkJava out              # about 4 minutes
set USE_DATAFLOW=0 & python train_models.py BenchmarkJava out_v1    # first version, for comparison (Windows cmd)
```

## How the scanner decides

* **Syntax check first** (`syntax.py`): every file is parsed with tree-sitter; missing `;` / `)` / `}`, unclosed strings,
  misspelled keywords and stray characters are reported with their line number (severity ERROR). A file with a syntax
  error fails, because it would not compile. Tested on 3,899 real, compiling Java files from 12 projects: 0 false syntax
  errors. It checks syntax only; type errors and undefined names still need `javac`. Example: `samples/SyntaxError.java`.

* **Findings** from the parser-based detector, each with a line, severity (HIGH / MEDIUM / LOW), CWE number and fix.
  Types: SQL / JPA injection, OS command, path traversal (incl. zip slip), XSS, LDAP, XPath, SSRF, open redirect,
  SpEL/OGNL expression injection, unsafe deserialization (Java, XStream, SnakeYAML, Jackson default typing),
  XXE, insecure TLS, weak ciphers, weak hashes for passwords, predictable random secrets, hard-coded secrets,
  insecure cookies, disabled CSRF.
* **Fail rule (default):** any HIGH or MEDIUM finding fails the file. LOW findings are warnings only.
* **Risk score** from the ML model (HIGH ≥ 0.75, MEDIUM ≥ 0.40). It is shown to help prioritise; a high score with
  no finding is listed as "review" and does not fail the build. `--mode score+evidence` also requires score ≥ 0.5;
  `--strict` fails on the score alone (version 1 behaviour).
* **Exit code:** 0 = pass, 1 = fail, 2 = error. Reports: `scan_report.json` and `scan_report.md`.

## Version 5: the online web app

The scan runs in four steps, shown on the page:

1. **Error check.** Syntax (tree-sitter) and then the real Java compiler (`javac`). It finds what syntax alone cannot:
   undefined variables, wrong types, calling a method that does not exist, a wrong `throws` on an overriding method.
   Libraries that were not uploaded (Spring, servlets, ...) make javac complain about every class from them; those
   messages are kept apart as "library not available" notes, so they never count as mistakes. The server includes the
   servlet API, so servlet code is checked completely. javac only compiles: no uploaded code is run.
2. **Security scan** with the parser-based detector (unchanged results: 95.5% accuracy, 100% precision on the Benchmark).
   Besides web requests, it now also treats **keyboard input** (`Scanner.nextLine()`, `Console.readLine()`,
   `BufferedReader` on `System.in`, input dialogs) and **command-line arguments** (`main(String[] args)`) as untrusted,
   so console programs are checked too. A file name typed by the person running the program is a LOW warning (that
   person can usually open the file anyway); SQL and command injection from that input stay HIGH. Secret names now
   include `PASS`, `PWD`, `PASSWD` as words (`DB_PASS`, `dbPwd`), but not sentences like `"Invalid password"`.
3. **ML risk score** per file.
4. **Dashboard and fixes.** Charts by severity, type and risk; a code view with the risky lines marked; for every finding
   the code **before** and **after** the fix. Safe fixes are applied automatically and the fixed file is scanned and
   compiled again on request, then downloaded. Reports: PDF, JSON, SARIF, Markdown.

| Automatic fix | What it changes |
|---|---|
| SQL injection | Joined SQL text becomes a `PreparedStatement` with `?` placeholders and `setObject(...)` |
| XSS | Only the user's part of the output is escaped (`escapeHtml(...)`; OWASP Encoder's `Encode.forHtml` in real projects) |
| Path traversal | Only the user's part of the path is reduced to a bare file name (`safeFileName(...)`) |
| Weak hash / randomness | `"MD5"`/`"SHA-1"` becomes `"SHA-256"`; `Random`/`Math.random()` becomes `SecureRandom` |
| Hard-coded secret | The value is read from an environment variable |
| Insecure cookie / regex input | `setSecure(true)`; `Pattern.quote(...)` |

Ciphers, OS commands, XML parsers, deserialization, LDAP, XPath, SSRF and redirects get a suggested fix marked **manual**,
because they change keys, design or behaviour and need a person.

**Errors are corrected too** (`errorfix.py`):

| Error | Correction |
|---|---|
| Missing `;` `)` `]` `}`, string not closed | Automatic: the parser shows where the character is missing; a missing `}` is placed where the indentation says the block ends |
| Misspelled keyword (`pubic`, `retrun`, `staitc`) or `if x > 1)` | Automatic |
| Misspelled variable, method or class (`summ`, `printn`, `Strng`) | Automatic: the closest name that exists ("did you mean `sum`?"); no guess when two names are equally close |
| Class used without its import (`Scanner`, `ArrayList`, `Connection` ...) | Automatic: the import line is added |
| A number written as text (`int count = "5";`) | Automatic: the quotes are removed |
| Wrong type, wrong number of arguments, missing return, unreported exception, uninitialised variable ... | Suggestion with the usual fix, marked manual (only the programmer knows which fix is meant) |

"Apply all automatic fixes & check" repeats compile-and-correct up to 3 times, because correcting one error
(a misspelled class, say) lets javac find the next one.

**Measured** (scripts and results in `realworld/`):

| Test | Result |
|---|---|
| Automatic fixes on all 1,319 OWASP Benchmark files with findings | 761 fixes applied; **761 / 761 findings gone** after rescanning; **0** files broken |
| Original vs fixed files compiled with javac (696 files) | **0** compile errors added by the fixes |
| Compiler check on real projects that compile (WebGoat 468 files, Gson 214 files) | **0** false compile errors |
| Detector results on all 2,740 Benchmark files before / after the v5 changes | identical |
| Syntax repair: 575 real Gson / WebGoat files, each broken in one place (deleted `;` `)` `}` or a misspelled keyword) | **457 (79%) restored correctly** (semicolons 91%, keywords 89%, `)` 73%, `}` 66%); 95 (17%) left for the user with the error shown; 23 (4%) made valid but different from the original - which is why every fixed file is compiled and scanned again |
| Compile check on real projects after adding "missing import / misspelled class" detection | still **0** false errors in 682 files |
| Keyboard / command-line input as untrusted (real-world sets, `realworld/results_v5.json`) | java-sec-code vulnerable endpoints caught **15 / 26** (v4: 12 / 26), safe endpoints flagged unchanged (10 / 29); clean projects: **no new flags** (3 files in 1,316, same as v4); VulnerableApp and Vul4J unchanged; Benchmark identical |
| Web app tests (`test_webapp.py`) | **48 / 48** |

On the Benchmark, SQL fixes stay manual: its code gets the database connection from a helper class, so the automatic
rewrite cannot know the connection's name. On ordinary JDBC code (the samples) the SQL fix is automatic and compiles.

## Results (OWASP Benchmark v1.2, 2,740 Java files, 11 vulnerability types)

| | First version (patterns + TF-IDF) | Improved version (+ data-flow features) |
|---|---|---|
| Best model (5-fold CV on 80% training data) | Gradient Boosting, F1 85.3% | SVM (RBF), F1 99.9% |
| Held-out test (548 files): accuracy | 83.8% | 99.6% |
| Held-out test: precision / recall / F1 | 82.8% / 86.6% / 84.6% | 99.7% / 99.7% / 99.7% |
| Held-out test: wrong answers | 51 false alarms, 38 missed | 1 false alarm, 1 missed |
| Unseen vulnerability type (leave-one-category-out) | 63.3% accuracy | 73.9% accuracy |
| Held-out test with the evidence fail rule | – | 97.3% accuracy, precision 99.6%, recall 95.1% |

**Read these numbers carefully.** The OWASP Benchmark is synthetic: its safe files are made safe by a small set of
tricks (a constant `if` condition, a list or map that swaps the input for a constant, a sanitiser). The data-flow
rules were written after studying those tricks in Benchmark files, so 99.6% is an optimistic, Benchmark-specific
figure. The unseen-type test (73.9%) and the real-project test below are better guides to real-world behaviour.
Weak-randomness is the worst unseen type (27%): without examples, the model cannot learn that `Math.random` is the problem.

## Real-world results (version 4)

Measured on code with **known answers**, kept apart from the code used to build the detector
(`realworld/SPLIT.md`). "Held-out" sets were never inspected while improving the rules.

| Test set (held-out) | What is counted | Version 3 | **Version 4** |
|---|---|---|---|
| java-sec-code (Spring app, endpoints marked vulnerable / safe) | vulnerable endpoints caught | 2 / 26 (8%) | **12 / 26 (46%)** |
| | safe endpoints wrongly flagged | 1 / 29 | 10 / 29 |
| Vul4J: 26 real CVEs of supported types, before vs after the fix | vulnerable version flagged | 2 / 26 (8%) | **8 / 26 (31%)** |
| | flagged before **and** passes after the fix | 0 / 26 | 4 / 26 |
| Vul4J: all 104 real CVEs (incl. logic bugs) | vulnerable version flagged | 6 / 104 | 15 / 104 |
| 5 clean projects, 686 files (Commons Text/Codec/Collections, PetClinic, JHipster) | files flagged | 3 (4.4 per 1,000) | **2 (2.9 per 1,000)** |

| Development set (used while building) | What is counted | Version 3 | Version 4 |
|---|---|---|---|
| VulnerableApp (198 endpoints labelled by its authors) | vulnerable endpoints caught (supported types) | 8 / 75 | 49 / 75 (65%), precision 80% |
| OWASP WebGoat | SQL-injection lesson files flagged | 11 / 13 | 12 / 13 |
| OWASP Benchmark, all 2,740 files (detector alone) | accuracy / precision / recall | – | 95.5% / 100% / 91.3% |

What this shows:
* The detector now finds a large share of injection, SSRF, XXE, redirect and deserialization flaws in real Spring code,
  and stays quiet on well-maintained libraries (the 2 flags there are a deliberately disabled CSRF setting in JHipster
  and an `ObjectInputStream` in Commons Collections – both real patterns, debatable as bugs).
* Its main weakness is code that is made safe by **validation logic** (allow-lists, pattern checks passed around as
  lambdas): it cannot always tell a strong check from a weak one, so some safe endpoints are still flagged.
* Most real CVEs that it misses are logic bugs (denial of service, missing checks, auth flaws) that no
  pattern- or taint-based tool can see.

**ML on real code.** The model was also retrained on 913 real before/after-fix file pairs from 125 open-source
projects (Project KB) and tested on Vul4J. It could not tell vulnerable from fixed files (AUC 0.53, where 0.5 is a coin
flip) – the same result reported by the PrimeVul study for much larger deep-learning models, because a fix usually
changes only one or two lines of a file. That is why, from version 4, the **parser-based findings make the decision**
and the ML score is used only to rank files for review. Details: `realworld/real_ml_results.json`.

## Limitations

* Java only. Data flow is followed inside a project, but calls between files are linked only when the method name
  is unique in the project, and frameworks that wire code together by configuration are not modelled.
* Validation done in separate helper functions or lambdas is not understood (see above).
* The ML model is trained on synthetic Benchmark code; its score alone is unreliable on real projects.
* The GitHub Actions workflow has been run on GitHub (red X on vulnerable code, green tick on the fixed version). The Security-tab and pull-request-comment steps (v4.1) were checked with actionlint, the SARIF output against the official SARIF 2.1.0 schema, and the scan step with simulated commits.

## Note on model.joblib
`out/model.joblib` was saved with scikit-learn 1.10.0 (pandas 3.1.2, numpy 2.5.5); the parser needs tree-sitter 0.27.0
and tree-sitter-java 0.23.5 (`pip install -r requirements-ci.txt`); these install on Python 3.11 to 3.15. If your scikit-learn version is different and the scanner
shows a version warning or fails to load the model, run `python train_models.py BenchmarkJava out` once on your
own computer. Your numbers may differ slightly from the slides.
