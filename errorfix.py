"""
errorfix.py - corrections for syntax and compile errors (step 1 of the scan).

Syntax errors (from the tree-sitter parser) are corrected automatically when the right correction is clear:
  * a missing  ;  )  ]  }  - the parser knows the exact place where the character is missing
  * a string that is not closed - the closing quote is added before the end of the statement
  * a misspelled keyword (pubic -> public, retrun -> return, viod -> void ...)
  * if / while / for / switch without '('
The file is parsed again after each correction, because one missing character can hide the next mistake.

Compile errors (from javac) get a correction or a concrete suggestion:
  * misspelled variable, method or class name -> the closest name that exists ("did you mean sum?")   [automatic]
  * a class used without its import (Scanner, ArrayList, ...) -> the import line is added           [automatic]
  * a number written as text ("90" where an int is needed) -> the quotes are removed                  [automatic]
  * wrong types, wrong number of arguments, missing return, unreported exceptions ...  -> suggestion with the
    usual fix, marked "manual", because only the programmer knows which one is meant.
"""
import collections, re
import syntax

KEYWORDS = ("abstract assert boolean break byte case catch char class continue default do double else enum extends final "
            "finally float for if implements import instanceof int interface long native new package private protected "
            "public return short static strictfp super switch synchronized this throw throws transient try void volatile "
            "while true false null String System").split()
JDK = {  # common classes that need an import -> their package
    "Scanner": "java.util", "ArrayList": "java.util", "List": "java.util", "LinkedList": "java.util", "HashMap": "java.util",
    "Map": "java.util", "HashSet": "java.util", "Set": "java.util", "TreeMap": "java.util", "TreeSet": "java.util",
    "Arrays": "java.util", "Collections": "java.util", "Random": "java.util", "Iterator": "java.util", "Optional": "java.util",
    "Date": "java.util", "Queue": "java.util", "Deque": "java.util", "ArrayDeque": "java.util", "Stack": "java.util",
    "LinkedHashMap": "java.util", "Objects": "java.util", "UUID": "java.util", "Properties": "java.util", "Vector": "java.util",
    "Collectors": "java.util.stream", "Stream": "java.util.stream", "IntStream": "java.util.stream",
    "File": "java.io", "FileReader": "java.io", "FileWriter": "java.io", "BufferedReader": "java.io", "BufferedWriter": "java.io",
    "InputStreamReader": "java.io", "PrintWriter": "java.io", "IOException": "java.io", "FileNotFoundException": "java.io",
    "FileInputStream": "java.io", "FileOutputStream": "java.io", "InputStream": "java.io", "OutputStream": "java.io",
    "Serializable": "java.io", "ObjectInputStream": "java.io", "ObjectOutputStream": "java.io",
    "Connection": "java.sql", "DriverManager": "java.sql", "Statement": "java.sql", "PreparedStatement": "java.sql",
    "ResultSet": "java.sql", "SQLException": "java.sql",
    "LocalDate": "java.time", "LocalDateTime": "java.time", "LocalTime": "java.time", "Duration": "java.time", "Instant": "java.time",
    "BigDecimal": "java.math", "BigInteger": "java.math", "Path": "java.nio.file", "Paths": "java.nio.file", "Files": "java.nio.file",
    "MessageDigest": "java.security", "SecureRandom": "java.security", "Pattern": "java.util.regex", "Matcher": "java.util.regex",
}
JAVA_LANG = ["String", "Integer", "Long", "Double", "Float", "Boolean", "Character", "Byte", "Short", "Math", "System", "Object",
             "StringBuilder", "Exception", "RuntimeException", "Thread", "Runnable", "Override", "IllegalArgumentException",
             "NullPointerException", "ArithmeticException", "Iterable", "Comparable", "Number", "Void", "Class", "Enum", "Record"]
PRINT_METHODS = ["println", "print", "printf", "format", "write", "flush", "close", "append", "checkError"]
COMMON_METHODS = ["length", "size", "equals", "equalsIgnoreCase", "substring", "charAt", "append", "toString", "add", "addAll",
                  "get", "put", "set", "contains", "containsKey", "isEmpty", "remove", "clear", "parseInt", "parseDouble", "valueOf",
                  "format", "split", "trim", "strip", "toUpperCase", "toLowerCase", "startsWith", "endsWith", "indexOf",
                  "lastIndexOf", "replace", "replaceAll", "nextInt", "nextLine", "next", "nextDouble", "hasNext", "hasNextInt",
                  "close", "compareTo", "hashCode", "getClass", "toCharArray", "isBlank", "join", "sort", "max", "min", "abs",
                  "sqrt", "pow", "round", "floor", "ceil", "random", "currentTimeMillis", "getParameter", "getWriter",
                  "executeQuery", "executeUpdate", "prepareStatement", "createStatement", "getConnection", "readLine",
                  "getInstance", "digest", "keySet", "values", "entrySet", "getKey", "getValue", "stream", "forEach", "iterator"]
_STR = re.compile(r'"(?:[^"\\\n]|\\.)*"')


def dist(a, b):
    """Edit distance with swaps (Damerau-Levenshtein, optimal string alignment)."""
    a, b = a.lower(), b.lower()
    d = [[0] * (len(b) + 1) for _ in range(len(a) + 1)]
    for i in range(len(a) + 1): d[i][0] = i
    for j in range(len(b) + 1): d[0][j] = j
    for i in range(1, len(a) + 1):
        for j in range(1, len(b) + 1):
            c = 0 if a[i - 1] == b[j - 1] else 1
            d[i][j] = min(d[i - 1][j] + 1, d[i][j - 1] + 1, d[i - 1][j - 1] + c)
            if i > 1 and j > 1 and a[i - 1] == b[j - 2] and a[i - 2] == b[j - 1]:
                d[i][j] = min(d[i][j], d[i - 2][j - 2] + 1)
    return d[-1][-1]


def closest(word, candidates):
    """The single best candidate that is clearly a misspelling of word, or None."""
    limit = 1 if len(word) <= 4 else 2 if len(word) <= 9 else 3
    def affix(c):                                            # letters shared at the start and at the end
        p = 0
        while p < min(len(c), len(word)) and c[p].lower() == word[p].lower(): p += 1
        q = 0
        while q < min(len(c), len(word)) - p and c[-1 - q].lower() == word[-1 - q].lower(): q += 1
        return p + q
    scored = sorted({c for c in candidates if c != word and abs(len(c) - len(word)) <= limit}, key=lambda c: (dist(word, c), -affix(c), c))
    if not scored:
        return None
    best = scored[0]
    bd = dist(word, best)
    if bd > limit:
        return None
    if len(scored) > 1 and dist(word, scored[1]) == bd and affix(scored[1]) == affix(best) and scored[1].lower() != best.lower():
        return None                                          # two equally good answers: do not guess
    return best


def _code_words(line):
    return re.findall(r"\b[A-Za-z_]\w*\b", _STR.sub('""', re.sub(r"//.*$", "", line)))


def declared_names(src):
    """Variable, field, parameter, method and class names declared in the file."""
    code = _STR.sub('""', src)
    names = set(re.findall(r"\b(?:class|interface|enum|record)\s+(\w+)", code))
    names |= set(re.findall(r"\b[A-Za-z_][\w.]*(?:<[^<>;()]*(?:<[^<>;()]*>[^<>;()]*)*>)?(?:\[\])*\s+([a-z_]\w*)\s*(?=[=;,):])", code))
    names |= set(re.findall(r"\b(?:for\s*\(\s*)?(?:final\s+)?[A-Za-z_][\w.<>\[\]]*\s+([a-z_]\w*)\s*:", code))
    names |= set(re.findall(r"\b[A-Za-z_][\w.<>\[\]]*\s+([a-z_]\w*)\s*\(", code))            # methods
    return names - set(KEYWORDS)


# ------------------------------------------------------------------ syntax
def _missing_nodes(tree):
    out, stack = [], [tree.root_node]
    while stack:
        n = stack.pop()
        if n.is_missing:
            out.append(n)
        elif n.has_error or n.type == "ERROR":
            stack.extend(reversed(n.children))
    return sorted(out, key=lambda n: n.start_byte)


def _error_lines(tree):
    out, stack = [], [tree.root_node]
    while stack:
        n = stack.pop()
        if n.type == "ERROR":
            out.append(n.start_point[0] + 1); continue
        if n.has_error:
            stack.extend(reversed(n.children))
    return sorted(set(out))


def _fix_line_words(line, known):
    """Misspelled keyword or control statement without '(' on one line -> (new_line, note) or None."""
    m = re.match(r"^(\s*(?:\}\s*)?(?:else\s+)?)(if|while|for|switch|catch)\s+(?!\()(.*?)\)(.*)$", line)
    if m:
        return m.group(1) + m.group(2) + " (" + m.group(3) + ")" + m.group(4), f"'{m.group(2)}' needs '(' before its condition"
    code = _STR.sub('""', re.sub(r"//.*$", "", line))
    if code.count("(") > code.count(")"):                    # a ')' is missing before the '{' or ';' that ends the line
        mm = re.search(r"(\s*[{;]\s*(?://.*)?)$", line)
        if mm:
            k = code.count("(") - code.count(")")
            return line[:mm.start()] + ")" * k + line[mm.start():], "missing ')': added it"
    for w in _code_words(line):
        if w in known or w in KEYWORDS or len(w) < 4:
            continue
        kw = closest(w, [k for k in KEYWORDS if (k[0].islower() and len(k) >= 3) or k in ("String", "System")])
        if kw:
            return re.sub(r"\b%s\b" % re.escape(w), kw, line, count=1), f"'{w}' is a misspelling of the keyword '{kw}'"
    return None


def _mask(text):
    """Comments and string contents replaced by spaces (same length), so positions stay the same."""
    return re.sub(r'"(?:[^"\\\n]|\\.)*"|/\*.*?\*/|//[^\n]*', lambda m: (m.group(0)[0] + " " * (len(m.group(0)) - 2) + m.group(0)[-1]) if m.group(0).startswith('"') else re.sub(r"[^\n]", " ", m.group(0)), text, flags=re.S)


def _indent_of(line):
    return len(line) - len(line.lstrip(" \t").expandtabs(4)) if False else len(line.expandtabs(4)) - len(line.expandtabs(4).lstrip())


def _place_closing_brace(cur):
    """A '{' that is never closed: put its '}' where the indentation says the block ends. Returns (new_text, line) or None."""
    lines, masked = cur.split("\n"), _mask(cur).split("\n")
    stack = []
    for i, (ln, mk) in enumerate(zip(lines, masked)):
        code = mk.strip()
        if code and stack and not code.startswith("}"):
            top_line, top_ind = stack[-1]
            if i > top_line and _indent_of(ln) <= top_ind:
                ind = lines[top_line][:len(lines[top_line]) - len(lines[top_line].lstrip())]
                k = i
                while k - 1 > top_line and not masked[k - 1].strip():
                    k -= 1                                   # keep blank lines after the block
                lines.insert(k, ind + "}")
                return "\n".join(lines), k + 1
        for c in mk:
            if c == "{": stack.append((i, _indent_of(ln)))
            elif c == "}" and stack: stack.pop()
    return None


def repair_syntax(src, rounds=20):
    """Correct syntax errors step by step. Returns (fixed_source, [notes], fully_fixed)."""
    cur, notes = src, []
    known = declared_names(src)
    for _ in range(rounds):
        data = cur.encode("utf-8")
        tree = syntax._PARSER.parse(data)
        if not tree.root_node.has_error:
            return cur, notes, True
        lines = cur.split("\n")
        bad = syntax.unclosed_strings(cur)
        if bad:
            no = bad[0]; line = lines[no - 1]
            m = re.search(r"(\s*\)*\s*;\s*)$", line) if line.rstrip().endswith(";") else None
            lines[no - 1] = (line[:m.start()] + '"' + line[m.start():]) if m else line.rstrip() + '"'
            notes.append((no, "the string was not closed: added the closing '\"'"))
            cur = "\n".join(lines); continue
        miss = _missing_nodes(tree)
        kw_done = False
        mlines = _mask(cur).split("\n")
        counts = collections.Counter(re.findall(r"\b[A-Za-z_]\w*\b", "\n".join(mlines)))
        for no in sorted(set(_error_lines(tree) + [n.start_point[0] + 1 for n in miss])):
            if 1 <= no <= len(lines):
                for w in re.findall(r"\b[A-Za-z_]\w*\b", mlines[no - 1]):
                    if w in known or w in KEYWORDS or len(w) < 4 or counts[w] > 1:
                        continue                              # a word used more than once is a real name, not a typo
                    kw = closest(w, [k for k in KEYWORDS if k[0].islower() and len(k) >= 3])
                    if kw and dist(w, kw) <= (1 if len(w) <= 5 else 2):
                        lines[no - 1] = re.sub(r"\b%s\b" % re.escape(w), kw, lines[no - 1], count=1)
                        notes.append((no, f"'{w}' is a misspelling of the keyword '{kw}'")); kw_done = True; break
            if kw_done:
                break
        if kw_done:
            cur = "\n".join(lines); continue
        if _mask(cur).count("{") > _mask(cur).count("}"):
            placed = _place_closing_brace(cur)
            if placed:
                cur, at = placed
                notes.append((at, "missing '}': added it where the block ends (by indentation)")); continue
        if miss and miss[0].type in (";", ")", "]", "}", ">", ",", "("):
            n = miss[0]; b = n.start_byte; ch = n.type
            if ch == "}" and b >= len(data.rstrip()):
                cur = cur.rstrip("\n") + "\n}\n"
                notes.append((cur.count("\n"), "missing '}' at the end of the file: added it"))
            else:
                i = len(data[:b].decode("utf-8", "replace"))         # byte position -> character position
                if ch == ";":                                # put it right after the code, not after a following comment
                    mk = _mask(cur)
                    while i > 0 and mk[i - 1] in " \n\t\r":
                        i -= 1
                cur = cur[:i] + ch + cur[i:]
                notes.append((cur[:i].count("\n") + 1, f"missing '{ch}': added it"))
            continue
        done = False
        for no in _error_lines(tree):
            for k in (no, no - 1):
                if 1 <= k <= len(lines):
                    r = _fix_line_words(lines[k - 1], known)
                    if r:
                        lines[k - 1] = r[0]; notes.append((k, r[1])); cur = "\n".join(lines); done = True; break
            if done:
                break
        if not done:
            placed = _place_closing_brace(cur) if _mask(cur).count("{") > _mask(cur).count("}") else None
            if placed:
                cur, at = placed
                notes.append((at, "missing '}': added it where the block ends (by indentation)")); continue
            opens = _STR.sub('""', cur).count("{") - _STR.sub('""', cur).count("}")
            if opens > 0:
                cur = cur.rstrip("\n") + "\n" + "}\n" * opens
                notes.append((cur.count("\n"), f"{opens} '{{' never closed: added '}}' at the end")); continue
            return cur, notes, False
    return cur, notes, not syntax._PARSER.parse(cur.encode()).root_node.has_error


# ------------------------------------------------------------------ compile errors
def _type_fix(line, have, need):
    """incompatible types: have cannot be converted to need -> (new_line, auto, note) or None."""
    m = re.search(r"(=\s*|return\s+|\(\s*|,\s*)([^;]+?)(\s*;|\s*\)\s*;)\s*$", line)
    nums = {"int": "Integer.parseInt", "Integer": "Integer.parseInt", "long": "Long.parseLong", "Long": "Long.parseLong",
            "double": "Double.parseDouble", "Double": "Double.parseDouble", "float": "Float.parseFloat", "Float": "Float.parseFloat",
            "boolean": "Boolean.parseBoolean", "Boolean": "Boolean.parseBoolean"}
    if have == "String" and need in nums:
        lit = re.search(r'"(-?\d+(?:\.\d+)?)"', line)
        if lit:                                              # "90" -> 90
            return line[:lit.start()] + lit.group(1) + line[lit.end():], True, f"the number {lit.group(1)} was written as text: removed the quotes"
        txt = re.search(r'"([^"]*)"', line)
        if txt:
            return None, False, f'"{txt.group(1)}" is text, but a number ({need}) is needed here. Write the number itself, e.g. 90 instead of "ninety".'
        if m:
            e = m.group(2)
            return line[:m.start(2)] + f"{nums[need]}({e})" + line[m.end(2):], False, f"convert the text to a number with {nums[need]}(...) (only works if the text is a number)"
    if need == "String" and m:
        e = m.group(2)
        decl = re.match(r"^(\s*)String(\s+\w+\s*=)", line)
        alt = (f" Or, if the variable should hold a number, declare it as {have}: {have}{decl.group(2)} {e};" if decl else "")
        return line[:m.start(2)] + f"String.valueOf({e})" + line[m.end(2):], False, f"{'an' if have[:1].lower() in 'aeiou' else 'a'} {have} is not text: String.valueOf(...) turns it into text.{alt}"
    lossy = re.match(r"possible lossy conversion from (\w+) to (\w+)", have) if have else None
    return None


def suggest_compile(src, f):
    """Correction for one compile error finding: {before, after, auto, note, import?} or None."""
    lines = src.split("\n")
    no = f.get("line", 0)
    if not (1 <= no <= len(lines)):
        return None
    line, msg = lines[no - 1], f.get("finding", "").replace("compile error: ", "")
    out = {"line": no, "title": "Correct the code", "before": [(no, line)], "after": None, "auto": False, "note": ""}

    def done(new, auto, note, imp=None):
        out.update(after=[new] if isinstance(new, str) else new, auto=auto, note=note)
        if imp: out["import"] = imp
        return out

    m = re.search(r"cannot find symbol \(symbol: (variable|method|class) (\w+)", msg)
    if m:
        kind, name = m.group(1), m.group(2)
        if kind == "variable":
            best = closest(name, declared_names(src) | {"System", "Math", "args", "length"})
            if best:
                return done(re.sub(r"\b%s\b(?!\s*\()" % re.escape(name), best, line, count=1), True, f"'{name}' does not exist. Did you mean '{best}'?")
            return done(line, False, f"'{name}' is used but never declared. Declare it first, e.g. int {name} = 0;")
        if kind == "method":
            recv = re.search(r"([\w.]+)\s*\.\s*%s\s*\(" % re.escape(name), line)
            cands = PRINT_METHODS if recv and re.search(r"System\.(out|err)$", recv.group(1)) else list(declared_names(src)) + COMMON_METHODS
            best = closest(name, cands)
            if best:
                return done(re.sub(r"\b%s(\s*\()" % re.escape(name), best + r"\1", line, count=1), True, f"there is no method '{name}'. Did you mean '{best}'?")
            return done(line, False, f"there is no method '{name}' here. Check its spelling, or write the method.")
        if kind == "class":
            if name in JDK:
                r = done(line, True, f"'{name}' needs an import: added 'import {JDK[name]}.{name};' at the top", imp=f"import {JDK[name]}.{name};")
                r["preview"] = [f"import {JDK[name]}.{name};      // added at the top of the file", "...", line]
                return r
            best = closest(name, list(JDK) + JAVA_LANG + [c for c in declared_names(src) if c[:1].isupper()] +
                           [k for k in KEYWORDS if k[0].islower()])
            if best:
                imp = f"import {JDK[best]}.{best};" if best in JDK and not re.search(r"import\s+%s\.(%s|\*)\s*;" % (re.escape(JDK[best]), best), src) else None
                return done(re.sub(r"\b%s\b" % re.escape(name), best, line, count=1), True, f"'{name}' does not exist. Did you mean '{best}'?", imp=imp)
            return done(line, False, f"the class '{name}' was not found. Check the spelling, or add its import.")
    m = re.search(r"incompatible types: (?:possible lossy conversion from )?(\w[\w<>]*) (?:cannot be converted )?to (\w[\w<>]*)", msg)
    if m:
        have, need = m.group(1), m.group(2)
        if "lossy" in msg:
            mm = re.search(r"(=\s*)([^;]+?)(\s*;)\s*$", line)
            if mm:
                return done(line[:mm.start(2)] + f"({need}) ({mm.group(2)})" + line[mm.end(2):], False,
                            f"{'an' if have[:1].lower() in 'aeiou' else 'a'} {have} can hold more than {'an' if need[:1].lower() in 'aeiou' else 'a'} {need}: add a cast ({need}) if losing the decimals is fine, or make the variable {have}.")
        r = _type_fix(line, have, need)
        if r:
            new, auto, note = r
            return done(new if new else line, auto and bool(new), note)
        return done(line, False, f"{'an' if have[:1].lower() in 'aeiou' else 'a'} {have} is given where {'an' if need[:1].lower() in 'aeiou' else 'a'} {need} is needed. Change the value, or the variable's type.")
    m = re.search(r"method (\w+) in class \w+ cannot be applied to given types; \(required: ([^;]*); found: ([^)]*)", msg)
    if m:
        req = [x.strip() for x in m.group(2).split(",") if x.strip() and x.strip() != "no arguments"]
        got = [x.strip() for x in m.group(3).split(",") if x.strip() and x.strip() != "no arguments"]
        return done(line, False, f"{m.group(1)}(...) needs {len(req)} value(s) ({', '.join(req) or 'none'}), but {len(got)} ({', '.join(got) or 'none'}) were given. "
                                 f"Give it exactly the values it needs, in that order.")
    if "missing return statement" in msg:
        return done(line, False, "this method promises to return a value, but some path reaches the end without 'return'. Add a return statement before the closing '}'.")
    m = re.search(r"unreported exception ([\w.]+); must be caught or declared to be thrown", msg)
    if m:
        return done(line, False, f"{m.group(1)} may happen here. Add 'throws {m.group(1).split('.')[-1]}' to the method, or put this line in try {{ ... }} catch ({m.group(1).split('.')[-1]} e) {{ ... }}.")
    m = re.search(r"variable (\w+) might not have been initialized", msg)
    if m:
        return done(line, False, f"'{m.group(1)}' has no value yet on some path. Give it a starting value where it is declared, e.g. = 0 or = \"\".")
    if "cannot override" in msg and "does not throw" in msg:
        return done(line, False, "an overriding method cannot throw more than the original. For servlets: 'throws ServletException, IOException', "
                                 "and wrap the rest in try { ... } catch (Exception e) { throw new ServletException(e); }.")
    if "non-static" in msg and "static context" in msg:
        return done(line, False, "main() is static and cannot use this directly. Create an object first (new MyClass().method()) or make the member static.")
    if "already defined" in msg:
        return done(line, False, "this name is declared twice in the same place. Rename one of them, or remove the second 'int'/'String' and just assign.")
    if "unreachable statement" in msg:
        return done(line, False, "this line can never run (it comes after return/break/throw). Move it before that line or delete it.")
    return done(line, False, "javac's message: " + msg)


def suggest_syntax(src, f, repaired=None):
    """Correction for one syntax error finding, from the whole-file repair."""
    fixed, notes, ok = repaired or repair_syntax(src)
    no = f.get("line", 0)
    lines, flines = src.split("\n"), fixed.split("\n")
    near = [n for n in notes if abs(n[0] - no) <= 1] or notes[:1]
    if not near:
        return {"line": no, "title": "Correct the code", "before": [(no, lines[no - 1] if 0 < no <= len(lines) else "")], "after": None, "auto": False,
                "note": "could not be corrected automatically: check this line and the one before it."}
    k = near[0][0]
    k = min(k, len(flines))
    before = [(j, lines[j - 1]) for j in range(max(1, k - 0), min(len(lines), k) + 1)] or [(no, lines[no - 1])]
    after = [flines[j - 1] for j in range(max(1, k), min(len(flines), k) + 1)]
    if k > len(lines):                                 # something was added at the end of the file
        before = [(len(lines), lines[-1] if lines[-1].strip() else lines[-2])]
        after = [l for l in flines[len(lines) - 1:] if l.strip()] or ["}"]
    return {"line": no, "title": "Correct the syntax", "before": before, "after": after, "auto": ok,
            "note": "; ".join(n[1] for n in near) + ("" if ok else " (more mistakes remain: fix them by hand)")}
