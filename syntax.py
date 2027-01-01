"""
syntax.py - syntax check for Java source files, run before the security scan.

Uses the same tree-sitter Java parser as the vulnerability detector. tree-sitter does not stop at the first mistake:
it marks the places it could not understand (ERROR nodes) and the tokens it had to assume were there (MISSING nodes,
for example a ';' or a '}'), so every mistake in a file can be reported with its line number.

This finds syntax mistakes (missing ; or ), unclosed { or ", misspelled keywords, stray characters). It does not
check types or undefined names - that needs the full Java compiler (javac). Code with syntax errors does not compile,
so the scan fails the file and the security results for it may be incomplete.
"""
import tree_sitter_java as _tsj
from tree_sitter import Language, Parser

_PARSER = Parser(Language(_tsj.language()))
MAX_PER_FILE = 5
NAMES = {";": "';'", ")": "')'", "(": "'('", "}": "'}'", "{": "'{'", "]": "']'", ",": "','", ">": "'>'", "identifier": "a name",
         "\"": "closing '\"'", "string_literal": "a string"}

def _snippet(src_bytes, node, width=30):
    t = src_bytes[node.start_byte:node.end_byte].decode("utf-8", "replace").strip().splitlines()
    t = t[0] if t else ""
    return t if len(t) <= width else t[:width] + "..."

def unclosed_strings(src):
    """Lines with a string that is opened but never closed. Such a string swallows the rest of the file, so the parser
    alone would only report a vague error far away; this points at the real line."""
    bad, in_block, in_text = [], False, False
    for no, line in enumerate(src.splitlines(), 1):
        i, n, in_str = 0, len(line), False
        while i < n:
            c, two = line[i], line[i:i + 2]
            if in_block:
                if two == "*/": in_block, i = False, i + 2; continue
                i += 1; continue
            if in_text:
                if line.startswith('"""', i): in_text, i = False, i + 3; continue
                i += 2 if c == "\\" else 1; continue
            if in_str:
                if c == "\\": i += 2; continue
                if c == '"': in_str = False
                i += 1; continue
            if two == "//": break
            if two == "/*": in_block, i = True, i + 2; continue
            if line.startswith('"""', i): in_text, i = True, i + 3; continue
            if c == "'":                                   # char literal such as '"' or '\''
                j = line.find("'", i + 2 if line[i + 1:i + 2] == "\\" else i + 1)
                i = j + 1 if j > 0 else n; continue
            if c == '"': in_str = True
            i += 1
        if in_str:
            bad.append(no)
    return bad

def check(src):
    """Return a list of syntax problems: [{"line": n, "message": text}], at most MAX_PER_FILE, in line order."""
    data = src.replace("\x00", " ").encode("utf-8", "replace")   # raw zero bytes (seen in fuzz tests) confuse the parser
    tree = _PARSER.parse(data)
    if not tree.root_node.has_error:
        return []
    strings = unclosed_strings(src)
    if strings:                                   # the real cause; everything after it is noise
        return [{"line": no, "message": "string is not closed (missing '\"')"} for no in strings][:MAX_PER_FILE]
    out, stack = [], [tree.root_node]
    while stack:
        n = stack.pop()
        if n.is_missing:
            out.append({"line": n.start_point[0] + 1, "message": f"missing {NAMES.get(n.type, repr(n.type))}"})
            continue
        if n.type == "ERROR":
            s = _snippet(data, n)
            out.append({"line": n.start_point[0] + 1, "message": f"code not understood here: '{s}'" if s else "unexpected end of code"})
            continue                              # report the outermost error only, not every piece inside it
        if n.has_error:
            stack.extend(reversed(n.children))
    if not out and tree.root_node.has_error:      # error hidden at the very end (e.g. an unclosed comment or string)
        out.append({"line": tree.root_node.end_point[0] + 1, "message": "the file ends before the code is complete (unclosed '{', string or comment?)"})
    out.sort(key=lambda e: e["line"])
    return out[:MAX_PER_FILE]

def as_findings(src):
    """Syntax problems in the same shape as security findings, so every report (screen, Markdown, SARIF, web page) shows them."""
    return [{"line": e["line"], "severity": "ERROR", "finding": f"syntax error: {e['message']}", "cwe": "",
             "fix": "Correct the code on this line so it compiles (if the line looks right, check the line just before it).",
             "kind": "syntax"} for e in check(src)]
