# Security scan: FAIL

Model: SVM (RBF) | threshold 0.5 | 4 of 10 files flagged | 0 to review

| Risk | Level | File | What the file contains |
|---|---|---|---|
| 1.000 | HIGH | demo_heldout/BenchmarkTest00810.java | writes to HTTP response |
| 1.000 | HIGH | demo_heldout/BenchmarkTest01889.java | SQL execution call, writes to HTTP response |
| 0.999 | HIGH | demo_heldout/BenchmarkTest01642.java | file access built in code, writes to HTTP response |
| 0.988 | HIGH | demo_heldout/BenchmarkTest00057.java | DES cipher, file access built in code, writes to HTTP response |
| 0.002 | LOW | demo_heldout/BenchmarkTest02252.java | OS command execution, file access built in code, writes to HTTP response |
| 0.001 | LOW | demo_heldout/BenchmarkTest01532.java | OS command execution, file access built in code, writes to HTTP response |
| 0.001 | LOW | demo_heldout/BenchmarkTest02481.java | writes to HTTP response |
| 0.001 | LOW | demo_heldout/BenchmarkTest02033.java | file access built in code, writes to HTTP response |
| 0.001 | LOW | demo_heldout/BenchmarkTest02010.java | writes to HTTP response, stores value in session |
| 0.000 | LOW | demo_heldout/BenchmarkTest02667.java | file access built in code, writes to HTTP response |

## Where to look and how to fix

### demo_heldout/BenchmarkTest00810.java (risk 1.000, flagged)

| Line | Severity | Finding | CWE | Suggested fix |
|---|---|---|---|---|
| 74 | HIGH | untrusted input reaches HTML response | CWE-79 | Encode output first: ESAPI.encoder().encodeForHTML(value) or HtmlUtils.htmlEscape(value). |

### demo_heldout/BenchmarkTest01889.java (risk 1.000, flagged)

| Line | Severity | Finding | CWE | Suggested fix |
|---|---|---|---|---|
| 73 | HIGH | untrusted input reaches SQL query (sql) | CWE-89 | Use a PreparedStatement (or JPA parameters) with ? placeholders; never join input into SQL text. |

### demo_heldout/BenchmarkTest01642.java (risk 0.999, flagged)

| Line | Severity | Finding | CWE | Suggested fix |
|---|---|---|---|---|
| 73 | HIGH | untrusted input reaches file path | CWE-22 | Do not build paths from input; keep only the file name and check getCanonicalPath() stays in a safe folder. |

### demo_heldout/BenchmarkTest00057.java (risk 0.988, flagged)

| Line | Severity | Finding | CWE | Suggested fix |
|---|---|---|---|---|
| 84 | MEDIUM | weak cipher DES/CBC/PKCS5Padding | CWE-327 | Use AES/GCM/NoPadding with a 256-bit key. |


The risk score is a model prediction, not proof. Flagged files need a human security review.
