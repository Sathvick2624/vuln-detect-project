"""
dataflow.py - lightweight data-flow (taint) analysis for one Java file.

Question it answers: does untrusted input (request parameters, headers, cookies ...) actually reach a
risky call (SQL, OS command, file, HTML output, LDAP, XPath, session), or is it replaced by a constant
or a sanitizer on the way?

It is deliberately simple (regular expressions over statements, no full Java parser), but it handles the
patterns that decide many injection cases:
  * if / else with a constant condition         if ((7*42) - num > 200) bar = "safe"; else bar = param;
  * ternary with a constant condition           bar = (7*18) + num > 200 ? "safe" : param;
  * switch on a constant character              char t = "ABC".charAt(1); switch (t) { case 'B': ... }
  * list operations                             list.add(param); list.remove(0); bar = list.get(1);
  * map put / get                               map.put("k", param); bar = (String) map.get("k");
  * helper methods                              bar = doSomething(request, param);
  * sanitizers                                  ESAPI encodeForHTML(...), encodeForSQL(...), escapeHtml(...)
The result is a handful of numeric features that the model learns from, plus the lines where tainted data
reaches a sink (used for line-level hints).
"""
import re

SOURCE_RE = re.compile(r"\b(getParameter|getParameterValues|getParameterMap|getParameterNames|getHeader|getHeaders|"
                       r"getHeaderNames|getCookies|getQueryString|getTheValue|getTheParameter|getInputStream|getReader|getValue)\s*\(")
SPRING_PARAM_RE = re.compile(r"@(?:RequestParam|PathVariable|RequestBody|RequestHeader|CookieValue|ModelAttribute)\b(?:\([^)]*\))?"
                             r"\s+(?:final\s+)?[\w.<>\[\]]+(?:\s*<[^>]*>)?\s+(\w+)")
SANITIZER_RE = re.compile(r"\b(encodeFor\w+|escapeHtml\w*|htmlEscape|StringEscapeUtils\.\w+|URLEncoder\.encode|FilenameUtils\.getName)\s*\(")
SINKS = [
    ("SQL query", re.compile(r"(?<!super)\.(execute|executeQuery|executeUpdate|executeBatch|addBatch|prepareStatement|prepareCall)\s*\(|"
                             r"\b(?i:jdbc\w*|\w*template)\.(query\w*|update|batchUpdate|execute)\s*\(")),
    ("OS command", re.compile(r"\.exec\s*\(|\bProcessBuilder\s*\(|\.command\s*\(")),
    ("file path", re.compile(r"\bnew\s+(?:java\.io\.)?(?:File|FileInputStream|FileOutputStream|FileReader|FileWriter)\s*\(|Paths\.get\s*\(")),
    ("HTML output", re.compile(r"getWriter\(\)\s*\.\s*(print|println|write|format|printf)\s*\(|(?<!System\.)\b(out|writer|pw|printWriter)\.(print|println|write|format|printf)\s*\(")),
    ("LDAP query", re.compile(r"\b(ctx|idc|\w*[Cc]ontext)\.search\s*\(")),
    ("XPath query", re.compile(r"\b(?i:\w*xp\w*)\.(evaluate|compile)\s*\(")),
    ("session store", re.compile(r"\.(setAttribute|putValue)\s*\(")),
]
STR_LIT = re.compile(r'"(?:[^"\\]|\\.)*"')
IDENT = re.compile(r"\b[A-Za-z_]\w*\b")
JAVA_WORDS = {"new", "String", "int", "char", "null", "true", "false", "this", "return", "java", "org", "lang", "util"}


def _strip_strings(expr):
    return STR_LIT.sub('""', expr)


def _safe_int_eval(cond, ints):
    """Evaluate a numeric condition such as '(7 * 42) - num > 200' with known int variables. None if unknown."""
    c = cond
    for k, v in ints.items():
        c = re.sub(r"\b%s\b" % re.escape(k), str(v), c)
    if not re.fullmatch(r"[\d\s+\-*/%()<>=!&|]+", c):
        return None
    c = c.replace("&&", " and ").replace("||", " or ").replace("/", "//")
    try:
        return bool(eval(c, {"__builtins__": {}}, {}))
    except Exception:
        return None


def _resolve_constructs(src):
    """Rewrite constant-decided constructs into plain assignments. Returns (new_src, resolved, killed)."""
    resolved = killed = 0
    ints = {m.group(1): int(m.group(2)) for m in re.finditer(r"\bint\s+(\w+)\s*=\s*(-?\d+)\s*;", src)}

    def pick(cond, a, b, var):
        nonlocal resolved, killed
        val = _safe_int_eval(cond, ints)
        if val is None:
            return None
        resolved += 1
        chosen, other = (a, b) if val else (b, a)
        if STR_LIT.fullmatch(chosen.strip()) and not STR_LIT.fullmatch(other.strip()):
            killed += 1
        return "%s = %s;" % (var, chosen.strip())

    # if (cond) X = A; else X = B;
    def if_sub(m):
        r = pick(m.group(1), m.group(3), m.group(5), m.group(2))
        return r if r and m.group(2) == m.group(4) else m.group(0)
    src = re.sub(r"if\s*\(([^;{}]+?)\)\s*(\w+)\s*=\s*([^;]+?);\s*else\s*(\w+)\s*=\s*([^;]+?);", if_sub, src)

    # X = cond ? A : B;
    def tern_sub(m):
        r = pick(m.group(2), m.group(3), m.group(4), m.group(1))
        return r or m.group(0)
    src = re.sub(r"\b(\w+)\s*=\s*([^;?\"=]+?)\s*\?\s*([^;:]+?)\s*:\s*([^;]+?);", tern_sub, src)

    # switch on a constant char:  String g = "ABC"; char t = g.charAt(1); switch (t) { case 'A': X = ...; break; ... }
    strs = {m.group(1): m.group(2) for m in re.finditer(r"\bString\s+(\w+)\s*=\s*\"([^\"]*)\"\s*;", src)}
    chars = {}
    for m in re.finditer(r"\bchar\s+(\w+)\s*=\s*(\w+)\.charAt\((\d+)\)\s*;", src):
        s, i = strs.get(m.group(2)), int(m.group(3))
        if s is not None and i < len(s):
            chars[m.group(1)] = s[i]

    def switch_sub(m):
        nonlocal resolved, killed
        target, body = m.group(1), m.group(2)
        if target not in chars:
            return m.group(0)
        ch = chars[target]
        labels = [(mm.start(), mm.group(1)) for mm in re.finditer(r"case\s+'(.)'\s*:|default\s*:", body)]
        for idx, (pos, lab) in enumerate(labels):
            if lab == ch or (lab is None and not any(l == ch for _, l in labels)):
                seg = body[pos:]
                a = re.search(r"(\w+)\s*=\s*([^;]+?);", seg)
                if a:
                    resolved += 1
                    if STR_LIT.fullmatch(a.group(2).strip()) and re.search(r"=\s*(?!\")\w", body):
                        killed += 1
                    return "%s = %s;" % (a.group(1), a.group(2))
        return m.group(0)
    src = re.sub(r"switch\s*\(\s*(\w+)\s*\)\s*\{(.*?)\}", switch_sub, src, flags=re.S)

    # list add / remove / get
    for lv in set(re.findall(r"\b(\w+)\.add\(", src)):
        ops = list(re.finditer(r"\b%s\.(add|remove|get)\(\s*([^;]*?)\s*\)\s*;?" % re.escape(lv), src))
        if not any(o.group(1) == "get" for o in ops):
            continue
        items, out, ok = [], src, True
        for o in ops:
            kind, arg = o.group(1), o.group(2)
            if kind == "add":
                items.append(arg)
            elif kind == "remove" and arg.isdigit() and int(arg) < len(items):
                items.pop(int(arg))
            elif kind == "get" and arg.isdigit() and int(arg) < len(items):
                expr = items[int(arg)]
                out = out.replace(o.group(0), "(" + expr + ")" + (";" if o.group(0).endswith(";") else ""), 1)
                resolved += 1
                if STR_LIT.fullmatch(expr.strip()) and any(not STR_LIT.fullmatch(x.strip()) for x in items):
                    killed += 1
            elif kind != "add":
                ok = False
        if ok:
            src = out

    # map put / get with constant keys
    for mv in set(re.findall(r"\b(\w+)\.put\(\s*\"", src)):
        puts = {k: v for k, v in re.findall(r"\b%s\.put\(\s*\"([^\"]+)\"\s*,\s*([^;]+?)\)\s*;" % re.escape(mv), src)}

        def get_sub(m):
            nonlocal resolved, killed
            k = m.group(1)
            if k not in puts:
                return m.group(0)
            resolved += 1
            if STR_LIT.fullmatch(puts[k].strip()) and any(not STR_LIT.fullmatch(v.strip()) for v in puts.values()):
                killed += 1
            return "(" + puts[k] + ")"
        src = re.sub(r"(?:\(\s*String\s*\)\s*)?\b%s\.get\(\s*\"([^\"]+)\"\s*\)" % re.escape(mv), get_sub, src)
    return src, resolved, killed


def _statements(src):
    src = STR_LIT.sub('""', src)                            # braces / semicolons inside strings are not code
    src = re.sub(r"(=\s*|new\s+[\w.]+\s*\[\s*\]\s*)\{([^{}]*)\}", r"\1(\2)", src)   # array initialisers {x, y}
    return [s.strip() for s in re.split(r";|\{|\}", src) if s.strip()]


def _split_args(text):
    """Split the argument list that starts right after '(' at top-level commas; stops at the matching ')'."""
    args, depth, cur = [], 0, ""
    for ch in text:
        if ch in "([{":
            depth += 1
        elif ch in ")]}":
            if depth == 0:
                break
            depth -= 1
        if ch == "," and depth == 0:
            args.append(cur); cur = ""
        else:
            cur += ch
    args.append(cur)
    return [a.strip() for a in args]


def _taint_pass(stmts, tainted, helper_taints, methods=None):
    """Propagate taint through assignments, appends, helper calls and calls to methods of the same file.
    Returns (tainted set, sanitized count)."""
    sanitized = 0
    methods = methods or {}
    for _ in range(3):  # several passes so loops, late declarations and method calls settle
        for st in stmts:
            # a call to a method defined in this file: tainted argument -> that method's parameter is tainted
            for name, pnames in methods.items():
                for cm in re.finditer(r"\b%s\s*\(" % re.escape(name), st):
                    for pn, arg in zip(pnames, _split_args(st[cm.end():])):
                        if set(IDENT.findall(_strip_strings(arg))) & tainted and not SANITIZER_RE.search(arg):
                            tainted.add(pn)
            m = re.match(r"(?:final\s+)?(?:[\w.<>\[\],\s]+\s+)?(\w+)\s*(\+?=)\s*(.+)$", st, re.S)
            if m and not st.startswith(("if", "for", "while", "return", "case")):
                var, op, expr = m.group(1), m.group(2), m.group(3)
                plain = _strip_strings(expr)
                names = set(IDENT.findall(plain)) - JAVA_WORDS
                t = bool(SOURCE_RE.search(expr)) or bool(names & tainted)
                for h, ht in helper_taints.items():
                    if re.search(r"\b%s\s*\(" % re.escape(h), expr):
                        t = ht and bool(names & tainted)
                if t and SANITIZER_RE.search(expr):
                    sanitized += 1
                    t = False
                if t:
                    tainted.add(var)
                elif op == "=" and var in tainted and var != "param":
                    tainted.discard(var)
                continue
            a = re.match(r"(\w+)\.(append|add|put|write)\s*\((.+)\)$", st, re.S)
            if a and (set(IDENT.findall(_strip_strings(a.group(3)))) & tainted) and not SANITIZER_RE.search(a.group(3)):
                tainted.add(a.group(1))
    return tainted, sanitized


def analyse(cleaned):
    """Return (features dict, list of (sink kind, statement, tainted variables) where tainted data reaches a sink)."""
    # comment stripping can cut a string such as "http://..." in half; close any string left open on a line
    cleaned = "\n".join(l + '"' if len(re.findall(r'(?<!\\)"', l)) % 2 else l for l in cleaned.split("\n"))
    src, resolved, killed = _resolve_constructs(cleaned)
    helper_taints = {}
    # helper methods: private static String doSomething(HttpServletRequest request, String param) { ... return bar; }
    blank = STR_LIT.sub(lambda q: '"' + "x" * (len(q.group(0)) - 2) + '"', src)   # same length, no braces in strings
    for m in re.finditer(r"\bString\s+(\w+)\s*\(([^)]*)\)\s*(?:throws[^{]*)?\{", blank):
        name, params = m.group(1), m.group(2)
        depth, i = 1, m.end()
        while i < len(blank) and depth:
            depth += {"{": 1, "}": -1}.get(blank[i], 0)
            i += 1
        body = src[m.end():i - 1]
        if name in ("doGet", "doPost"):
            continue
        pnames = re.findall(r"String\s+(\w+)", params)
        t, _ = _taint_pass(_statements(body), set(pnames), {})
        ret = re.search(r"return\s+(\w+)\s*;", body)
        helper_taints[name] = bool(ret and ret.group(1) in t)
    stmts = _statements(src)
    start = {"param"} if SOURCE_RE.search(src) else set()
    # Spring MVC style: method parameters filled from the HTTP request are untrusted too
    start |= set(SPRING_PARAM_RE.findall(src))
    methods = {}
    for m in re.finditer(r"(?:public|private|protected|static|final|\s)+[\w.<>\[\]]+\s+(\w+)\s*\(([^()]*)\)\s*(?:throws[^{;]*)?\{", src):
        if m.group(1) not in ("if", "for", "while", "switch", "catch", "doGet", "doPost"):
            pn = re.findall(r"(\w+)\s*(?:,|$)", m.group(2).strip())
            if pn:
                methods[m.group(1)] = pn
    tainted, sanitized = _taint_pass(stmts, start, helper_taints, methods)
    hits = []
    for st in stmts:
        for kind, rx in SINKS:
            mm = rx.search(st)
            if mm and (set(IDENT.findall(_strip_strings(st[mm.start():]))) & (tainted - {"request", "response"})):
                if kind == "HTML output" and SANITIZER_RE.search(st):
                    continue
                hits.append((kind, st, sorted(set(IDENT.findall(_strip_strings(st[mm.start():]))) & (tainted - {"request", "response"}))))
                break
    bar_t = 1 if "bar" in tainted else 0
    feats = {
        "df_bar_tainted": bar_t,
        "df_sink_tainted": 1 if hits else 0,
        "df_tainted_sinks": len(hits),
        "df_constructs_resolved": resolved,
        "df_const_replaced_input": killed,
        "df_sanitized": sanitized,
    }
    return feats, hits

DF_FEATURES = ["df_bar_tainted", "df_sink_tainted", "df_tainted_sinks", "df_constructs_resolved", "df_const_replaced_input", "df_sanitized"]
