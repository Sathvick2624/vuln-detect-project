"""
findings.py - line-level hints for the scanner: WHERE in the file the risk is and HOW to fix it.

The model gives one risk score per file. This module adds the "why": it points at the exact line numbers of
  * weak crypto / hashing / randomness / cookie settings (risky on their own), and
  * injection sinks (SQL, OS command, file path, HTML output, LDAP, XPath, session) that the data-flow analysis
    says receive untrusted input.
Each finding carries a suggested fix. Hints explain the score; they are not proof and need a human review.
"""
import re
import features as F
import dataflow as D

FIXES = {
    "SQL query":     "Use a PreparedStatement with ? placeholders; never join input into SQL text.",
    "OS command":    "Never pass user input to exec(); use a fixed command and an allow-list.",
    "file path":     "Do not build paths from input; check getCanonicalPath() stays in a safe folder.",
    "HTML output":   "Encode output first: ESAPI.encoder().encodeForHTML(value).",
    "LDAP query":    "Escape input with encodeForLDAP() or check it against an allow-list.",
    "XPath query":   "Use XPath variables or encodeForXPath(); never join input into the query.",
    "session store": "Validate input against an allow-list before storing it in the session.",
}
# (regex on the original line, finding, fix) - weaknesses that are risky wherever they appear
WEAK = [
    (re.compile(r'"DES(?:ede)?[/"]'), "DES cipher (broken encryption)", "Use AES/GCM/NoPadding with a 256-bit key."),
    (re.compile(r"/ECB/"), "ECB cipher mode (leaks patterns)", "Use GCM mode with a random IV."),
    (re.compile(r'"MD5"'), "MD5 hash (broken)", "Use SHA-256 or stronger (passwords: bcrypt or PBKDF2)."),
    (re.compile(r'"SHA-?1"'), "SHA-1 hash (weak)", "Use SHA-256 or stronger (passwords: bcrypt or PBKDF2)."),
    (re.compile(r"\bMath\.random\(|\bnew\s+(?:java\.util\.)?Random\s*\(|\bThreadLocalRandom\b"),
     "predictable random number", "Use java.security.SecureRandom for tokens and keys."),
    (re.compile(r"\bsetSecure\(\s*false\s*\)"), "cookie sent without the Secure flag", "Call cookie.setSecure(true) and setHttpOnly(true)."),
]
SINK_RX = dict(D.SINKS)


def _mask_comments(src):
    """Blank out comments but keep every newline, so line numbers stay the same as in the editor."""
    def keep_lines(m):
        return re.sub(r"[^\n]", " ", m.group(0))
    out, i = [], 0
    for m in re.finditer(r'"(?:[^"\\\n]|\\.)*"|/\*.*?\*/|//[^\n]*', src, re.S):
        out.append(src[i:m.start()])
        out.append(m.group(0) if m.group(0).startswith('"') else keep_lines(m))
        i = m.end()
    out.append(src[i:])
    return "".join(out)


def line_findings(src):
    """List of {line, finding, fix, severity, cwe} for one Java source file.
    Uses the parser-based analysis (javaflow.py); falls back to the older pattern rules if the parser is unavailable."""
    try:
        import javaflow
        return javaflow.analyse(src)
    except ImportError:
        return [dict(f, severity="MEDIUM") for f in line_findings_regex(src)]


def project_findings(sources):
    """{name: findings} for a whole scan, following calls between files."""
    try:
        import javaflow
        return javaflow.analyse_project(sources)
    except ImportError:
        return {n: line_findings(s) for n, s in sources}


def line_findings_regex(src):
    """Older pattern-based hints (version 3), kept as a fallback."""
    masked = _mask_comments(src)
    lines = masked.split("\n")
    found, used = [], set()
    for no, text in enumerate(lines, 1):
        for rx, what, fix in WEAK:
            if rx.search(text):
                found.append({"line": no, "finding": what, "fix": fix})
    _, hits = D.analyse(F.clean(src))
    for kind, _stmt, tvars in hits:
        rx = SINK_RX[kind]
        for no, text in enumerate(lines, 1):
            window = " ".join(lines[no - 1:no + 3])
            if no not in used and rx.search(text) and any(re.search(r"\b%s\b" % re.escape(v), window) for v in tvars):
                used.add(no)
                via = ", ".join(tvars[:2])
                found.append({"line": no, "finding": f"untrusted input reaches {kind} (via {via})", "fix": FIXES[kind]})
                break
    found.sort(key=lambda f: f["line"])
    return found
