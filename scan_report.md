# Security scan: FAIL

Model: SVM (RBF) | threshold 0.5 | 1 of 1 files flagged | 0 to review

| Risk | Level | File | What the file contains |
|---|---|---|---|
| 0.995 | HIGH | mycode\logincheck.java | SQL execution call, writes to HTTP response |

## Where to look and how to fix

### mycode\logincheck.java (risk 0.995, flagged)

| Line | Severity | Finding | CWE | Suggested fix |
|---|---|---|---|---|
| 8 | MEDIUM | hard-coded database password | CWE-798 | Do not hard-code secrets; read them from configuration or a secrets manager. |
| 10 | HIGH | untrusted input reaches SQL query ("SELECT * FROM users WHERE name='" + use) | CWE-89 | Use a PreparedStatement (or JPA parameters) with ? placeholders; never join input into SQL text. |
| 11 | HIGH | untrusted input reaches HTML response | CWE-79 | Encode output first: ESAPI.encoder().encodeForHTML(value) or HtmlUtils.htmlEscape(value). |


The risk score is a model prediction, not proof. Flagged files need a human security review.
