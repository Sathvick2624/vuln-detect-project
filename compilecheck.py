"""
compilecheck.py - step 1 of a scan: "does this code compile?", checked BEFORE the security scan.

Two levels:
  1. Syntax (syntax.py, tree-sitter): missing ; ) }, unclosed strings, misspelled keywords. Always available.
  2. Compiler (javac, the real Java compiler), when a JDK is installed: everything syntax cannot see -
     undefined variables, wrong types, missing return, calling a method that does not exist, unreachable code ...

Real projects use libraries (servlets, Spring, ...) that are not uploaded with the code. javac then reports
"package ... does not exist" and every use of those classes as an error. Those are NOT mistakes in the code, so they
are separated out as "library not available" notes and do not fail the scan. Jars placed in lib/ (the deployed server
downloads the servlet API there) are put on the class path, so code using them is checked fully.

javac only compiles: no code from the upload is run (annotation processing is switched off), it works in a temporary
folder that is deleted afterwards, and it has a time and memory limit.
"""
import glob, os, re, shutil, subprocess, tempfile, threading

HERE = os.path.dirname(os.path.abspath(__file__))
LIB = os.path.join(HERE, "lib")
MAX_FILES = 250
TIMEOUT = 60
MAX_PER_FILE = 8
_ONE_AT_A_TIME = threading.Semaphore(1)       # one javac at a time keeps memory low on a small server
HEAP = os.environ.get("JAVAC_HEAP", "256m")
_ERR = re.compile(r"^(.*?\.java):(\d+): (error|warning): (.*)$")


def javac_path():
    j = shutil.which("javac")
    if j:
        return j
    home = os.environ.get("JAVA_HOME")
    if home and os.path.isfile(os.path.join(home, "bin", "javac")):
        return os.path.join(home, "bin", "javac")
    return None


def _target(src, name):
    """Where the file must sit so javac accepts it: package folders + the public class name."""
    m = re.search(r"^\s*package\s+([\w.]+)\s*;", src, re.M)
    pkg = m.group(1).split(".") if m else []
    pub = re.search(r"^\s*public\s+(?:(?:abstract|final|sealed|non-sealed|strictfp)\s+)*(?:class|interface|enum|record|@interface)\s+(\w+)", src, re.M)
    base = (pub.group(1) if pub else os.path.splitext(os.path.basename(name))[0]) + ".java"
    return os.path.join(*pkg, base) if pkg else base


def _messages(out):
    """javac output -> [(path, line, text_with_detail_lines)]"""
    items, cur = [], None
    for line in out.splitlines():
        m = _ERR.match(line)
        if m:
            if cur:
                items.append(cur)
            cur = [m.group(1), int(m.group(2)), m.group(3), m.group(4), []]
        elif cur is not None:
            s = line.strip()
            if s.startswith(("symbol:", "location:", "required:", "found:", "reason:")):
                cur[4].append(s)
            elif s == "^" or (s.endswith("^") and not s.strip("^ ")):
                cur.append("caret")
            elif len(cur) > 5 and line.startswith("  ") and s and not re.match(r"^\d+ (errors?|warnings?)$", s):
                cur[4].append("why: " + s)          # javac's reason, e.g. "overridden method does not throw Exception"
            elif re.match(r"^\d+ (errors?|warnings?)$", s):
                pass
    if cur:
        items.append(cur)
    return [i[:5] for i in items]


def _missing_names(sources, outputs):
    """Simple names of classes that come from libraries we do not have."""
    missing_pk = set()
    for _p, _l, _k, msg, _d in outputs:
        m = re.match(r"package ([\w.]+) does not exist", msg)
        if m:
            missing_pk.add(m.group(1))
    names = set()
    for _n, src in sources:
        for m in re.finditer(r"^\s*import\s+(static\s+)?([\w.]+)\.(\w+|\*)\s*;", src, re.M):
            pk, nm = m.group(2), m.group(3)
            if any(pk == p or pk.startswith(p + ".") or (pk + "." + nm).startswith(p) for p in missing_pk) and nm != "*":
                names.add(nm)
    for _p, _l, _k, msg, det in outputs:
        if msg.startswith("cannot find symbol"):
            for d in det:
                m = re.match(r"symbol:\s+class (\w+)", d)
                if m:
                    names.add(m.group(1))
    return missing_pk, names


def _is_dependency(msg, det, missing_pk, names, wild):
    text = msg + " " + " ".join(det)
    if re.match(r"package [\w.]+ does not exist", msg) or msg.startswith(("cannot access", "module not found")):
        return True
    if any(re.search(r"\b%s\b" % re.escape(n), text) for n in names):
        return True
    if msg.startswith("cannot find symbol") and any(re.match(r"symbol:\s+class ", d) for d in det):
        return True
    if wild and msg.startswith("cannot find symbol"):       # import x.y.*; from a missing library: cannot tell what is missing
        return True
    if msg.startswith("method does not override or implement a method from a supertype") and names:
        return True                                          # @Override on a method of a missing library class
    return False


def _student_class_error(cls, code, sources):
    """A class that is not found and that no import explains: a missing JDK import (Scanner, ArrayList ...) or a
    misspelling (Strng, Scaner, retrun ...). Those are real mistakes, not a missing library."""
    import errorfix
    if re.search(r"^\s*import\s+[\w.]*\b%s\s*;" % re.escape(cls), code, re.M):
        return False                                           # imported by name: the library is missing
    wild = re.findall(r"^\s*import\s+([\w.]+)\.\*\s*;", code, re.M)
    if any(not p.startswith(("java.", "javax.crypto", "javax.net")) for p in wild):
        return False                                           # could come from a wildcard import of a library
    if cls in errorfix.JDK:
        return not any(p == errorfix.JDK[cls] for p in wild)
    # classes of the same package need no import and may simply not be uploaded: only files without a package
    # (single-file programs) are compared with their own classes
    own = [] if re.search(r"^\s*package\s+[\w.]+\s*;", code, re.M) else \
        [c for _n, s in sources for c in re.findall(r"\b(?:class|interface|enum|record)\s+(\w+)", s)]
    best = errorfix.closest(cls, list(errorfix.JDK) + errorfix.JAVA_LANG + own + [k for k in errorfix.KEYWORDS if k[0].islower() and len(k) >= 3])
    return bool(best) and errorfix.dist(cls, best) <= 2 and cls.lower() not in best.lower() and best.lower() not in cls.lower()


def check(sources, syntax_bad=()):
    """sources: [(name, code)]. Returns {"available": bool, "note": str, "errors": {name: [...]}, "libraries": {name: [...]}}.
    Files listed in syntax_bad already have syntax errors (reported by syntax.py) and get no compiler messages."""
    res = {"available": False, "note": "", "errors": {}, "libraries": {}}
    javac = javac_path()
    if not javac:
        res["note"] = "Java compiler (javac) not installed here: only the syntax was checked."
        return res
    if len(sources) > MAX_FILES:
        res["note"] = f"More than {MAX_FILES} files: the compiler check was skipped (syntax was checked)."
        return res
    tmp = tempfile.mkdtemp(prefix="cc_")
    try:
        srcdir, outdir = os.path.join(tmp, "src"), os.path.join(tmp, "out")
        os.makedirs(outdir)
        where, used = {}, set()
        for name, code in sources:
            if name in syntax_bad:                                # javac stops at the first syntax error in ANY file, so leave these out
                continue
            rel = _target(code, name)
            if rel in used:                                       # two files with the same class: check the second alone
                rel = os.path.join(f"_dup{len(used)}", rel)
            used.add(rel)
            path = os.path.join(srcdir, rel)
            os.makedirs(os.path.dirname(path), exist_ok=True)
            with open(path, "w", encoding="utf-8") as fh:
                fh.write(code)
            where[os.path.normpath(path)] = name
        jars = sorted(glob.glob(os.path.join(LIB, "*.jar")))
        cmd = [javac, f"-J-Xmx{HEAP}", "-J-XX:+UseSerialGC", "-J-XX:TieredStopAtLevel=1", "-proc:none", "-implicit:none", "-nowarn", "-Xmaxerrs", "1000", "-encoding", "UTF-8",
               "-d", outdir, "-sourcepath", srcdir] + (["-cp", os.pathsep.join(jars)] if jars else []) + list(where)
        env = {k: v for k, v in os.environ.items() if not k.startswith(("JAVA_TOOL_OPTIONS", "_JAVA_OPTIONS", "JDK_JAVA_OPTIONS"))}
        try:
            with _ONE_AT_A_TIME:
                p = subprocess.run(cmd, capture_output=True, text=True, timeout=TIMEOUT, cwd=tmp, env=env)
        except subprocess.TimeoutExpired:
            res["note"] = f"The compiler check took longer than {TIMEOUT} s and was stopped (syntax was checked)."
            return res
        res["available"] = True
        outs = [o for o in _messages(p.stdout + "\n" + p.stderr) if o[2] == "error"]
        missing_pk, names = _missing_names(sources, outs)
        for path, line, _kind, msg, det in outs:
            name = where.get(os.path.normpath(path if os.path.isabs(path) else os.path.join(tmp, path)))
            if name is None or name in syntax_bad:
                continue
            code = dict(sources)[name]
            wild = any(re.search(r"^\s*import\s+%s\.\*\s*;" % re.escape(pk), code, re.M) for pk in missing_pk)
            src_line = code.split("\n")[line - 1] if 0 < line <= code.count("\n") + 1 else ""
            if msg.startswith("static import only from classes and interfaces"):
                m2 = re.search(r"import\s+static\s+([\w.]+)\.\w+\s*;", src_line)
                cls = m2.group(1).split(".")[-1] if m2 else ""
                defined = any(re.search(r"\b(?:class|interface|enum|record)\s+%s\b" % re.escape(cls), c) for _n, c in sources) if cls else True
                if not defined:
                    continue                                   # static import from a class that was not uploaded (a library or other module)
            cls = next((re.match(r"symbol:\s+class (\w+)", d).group(1) for d in det if re.match(r"symbol:\s+class (\w+)", d)), None)
            if cls and _student_class_error(cls, code, sources):
                lst = res["errors"].setdefault(name, [])
                item = {"line": line, "message": f"cannot find symbol (symbol: class {cls})"}
                if len(lst) < MAX_PER_FILE and item not in lst:
                    lst.append(item)
                continue
            if _is_dependency(msg, det, missing_pk, names, wild):
                m = re.match(r"package ([\w.]+) does not exist", msg)
                if m:
                    lst = res["libraries"].setdefault(name, [])
                    if m.group(1) not in [x["package"] for x in lst]:
                        lst.append({"line": line, "package": m.group(1)})
                continue
            lst = res["errors"].setdefault(name, [])
            if len(lst) < MAX_PER_FILE and not any(x["line"] == line and x["message"].startswith(msg) for x in lst):
                extra = "; ".join(d.replace("why: ", "") for d in det if d.startswith(("symbol:", "required:", "found:", "why:")))
                lst.append({"line": line, "message": re.sub(r"\s+", " ", msg + (f" ({extra})" if extra else ""))})
        if jars:
            res["note"] = "Compiled with javac. Libraries available: " + ", ".join(os.path.basename(j).rsplit("-", 1)[0] for j in jars) + "."
        else:
            res["note"] = "Compiled with javac."
        return res
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


def as_findings(result, name):
    """Compiler errors in the same shape as security findings (severity ERROR fails the file, like a syntax error)."""
    out = [{"line": e["line"], "severity": "ERROR", "finding": f"compile error: {e['message']}", "cwe": "",
            "fix": "Correct this so the file compiles (javac's message says what it expected).", "kind": "compile"}
           for e in result["errors"].get(name, [])]
    out += [{"line": l["line"], "severity": "INFO", "finding": f"library not available here: {l['package']} (its use was not compile-checked)",
             "cwe": "", "fix": "Not a mistake in your code. Add the library's jar to lib/ to check it fully.", "kind": "library"}
            for l in result["libraries"].get(name, [])]
    return out
