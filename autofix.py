"""
autofix.py - fix preview: for each finding, the risky code ("before") and the corrected code ("after").

Two kinds of fix:
  * automatic ("auto"): a safe, local rewrite that can be applied to the file as it is -
      weak hash -> SHA-256, java.util.Random -> SecureRandom, cookie Secure flag, hard-coded secret -> environment variable,
      SQL built by joining text -> PreparedStatement with ? placeholders, HTML output -> escaped output,
      file name from the user -> only the bare file name, user input in a regular expression -> Pattern.quote.
    apply_all() applies all of them and returns the fixed file, which the scanner checks again.
  * manual: a suggested rewrite that needs a person (it changes keys, design or behaviour) -
      ciphers, OS commands, XML parsers, deserialization, LDAP, XPath, SSRF, redirects ...

Two small helper methods may be added to the class: escapeHtml() and safeFileName(). They are plain Java with no
library, so the fixed file still compiles; the detector knows them as sanitizers. In a real project the library versions
(OWASP Java Encoder's Encode.forHtml, Apache Commons IO's FilenameUtils.getName) do the same job.
"""
import functools, re
import errorfix

HELPERS = {
    "escapeHtml": """
    /** Added by the scanner's fix: escapes text before it is written into an HTML page (stops XSS). */
    private static String escapeHtml(Object value) {
        String s = String.valueOf(value);
        StringBuilder b = new StringBuilder(s.length() + 16);
        for (char c : s.toCharArray()) {
            switch (c) {
                case '<': b.append("&lt;"); break;
                case '>': b.append("&gt;"); break;
                case '&': b.append("&amp;"); break;
                case '"': b.append("&quot;"); break;
                case '\\'': b.append("&#39;"); break;
                default: b.append(c);
            }
        }
        return b.toString();
    }

    private static String escapeHtml(char[] value) {
        return escapeHtml(new String(value));
    }
""",
    "safeFileName": """
    /** Added by the scanner's fix: keeps only a plain file name, so "../" cannot leave the folder (stops path traversal). */
    private static String safeFileName(String name) {
        String n = String.valueOf(name).replace('\\\\', '/');
        n = n.substring(n.lastIndexOf('/') + 1).replaceAll("[^A-Za-z0-9._-]", "_");
        if (n.isEmpty() || n.equals(".") || n.equals("..")) {
            throw new IllegalArgumentException("invalid file name");
        }
        return n;
    }
""",
}

TITLES = {"sql": "Use a PreparedStatement", "xss": "Escape the output", "path": "Use only the bare file name", "hash": "Use SHA-256",
          "random": "Use SecureRandom", "cookie": "Set the Secure flag", "secret": "Read the secret from the environment",
          "regex": "Quote the user input", "cipher": "Use AES-GCM", "cmd": "Fixed command, checked argument",
          "xxe": "Switch off DTDs", "xxe_t": "Switch off DTDs", "tls": "Use the default certificate checks", "deser": "Do not deserialize user data",
          "ldap": "Escape LDAP input", "xpath": "Use XPath variables", "ssrf": "Allow-list the host", "redirect": "Redirect only to known paths",
          "expr": "Do not evaluate user input", "csrf": "Keep CSRF protection on"}

# examples shown for manual fixes (adapted with the variable names where they are known)
EXAMPLES = {
    "cipher": ['Cipher c = Cipher.getInstance("AES/GCM/NoPadding");',
               'byte[] iv = new byte[12]; new SecureRandom().nextBytes(iv);',
               'c.init(Cipher.ENCRYPT_MODE, aesKey256, new GCMParameterSpec(128, iv));'],
    "xxe": ['factory.setFeature("http://apache.org/xml/features/disallow-doctype-decl", true);',
            'factory.setXIncludeAware(false);', 'factory.setExpandEntityReferences(false);'],
    "tls": ['// delete the custom TrustManager / HostnameVerifier', 'SSLContext ctx = SSLContext.getDefault();'],
    "deser": ['// accept JSON with fixed classes instead of Java serialization', 'MyData d = new ObjectMapper().readValue(json, MyData.class);',
              '// or, if you must: in.setObjectInputFilter(ObjectInputFilter.Config.createFilter("com.myapp.*;!*"));'],
    "ldap": ['String safe = ESAPI.encoder().encodeForLDAP({v});', 'String filter = "(uid=" + safe + ")";'],
    "xpath": ['xp.setXPathVariableResolver(q -> {v});', 'XPathExpression e = xp.compile("/users/user[@name=$name]");'],
    "ssrf": ['URI u = URI.create({v});', 'if (!Set.of("api.example.com").contains(u.getHost())) throw new IllegalArgumentException("host not allowed");'],
    "redirect": ['if (!Set.of("/home", "/account").contains({v})) {v} = "/home";', 'response.sendRedirect({v});'],
    "expr": ['// use a fixed expression; pass user data only as a variable', 'EvaluationContext ctx = SimpleEvaluationContext.forReadOnlyDataBinding().build();'],
    "csrf": ['// remove .csrf().disable() / csrf(c -> c.disable())', 'http.csrf(Customizer.withDefaults());'],
}

_STR = re.compile(r'"(?:[^"\\\n]|\\.)*"')


def _code_sub(rx, repl, text):
    """re.sub outside string literals only."""
    out, i = [], 0
    for m in _STR.finditer(text):
        out.append(re.sub(rx, repl, text[i:m.start()])); out.append(m.group(0)); i = m.end()
    out.append(re.sub(rx, repl, text[i:]))
    return "".join(out)


def _indent(s):
    return s[:len(s) - len(s.lstrip())]


def _close(text, i):
    """text[i] == '(' -> index of the matching ')' (strings and chars skipped), or -1."""
    depth, j, n = 0, i, len(text)
    while j < n:
        c = text[j]
        if c == '"':
            m = _STR.match(text, j)
            j = m.end() if m else j + 1; continue
        if c == "'":
            k = text.find("'", j + (3 if text[j + 1:j + 2] == "\\" else 2))
            j = (k + 1) if k > 0 else j + 1; continue
        if c in "([{":
            depth += 1
        elif c in ")]}":
            depth -= 1
            if depth == 0:
                return j
        j += 1
    return -1


def _split_top(text, sep):
    """Split on sep at bracket depth 0, outside strings. Returns [(part, start, end)]."""
    parts, depth, j, start, n = [], 0, 0, 0, len(text)
    while j < n:
        c = text[j]
        if c == '"':
            m = _STR.match(text, j)
            j = m.end() if m else j + 1; continue
        if c == "'":
            k = text.find("'", j + (3 if text[j + 1:j + 2] == "\\" else 2))
            j = (k + 1) if k > 0 else j + 1; continue
        if c in "([{":
            depth += 1
        elif c in ")]}":
            depth -= 1
        elif c == sep and depth == 0:
            parts.append((text[start:j], start, j)); start = j + 1
        j += 1
    parts.append((text[start:], start, n))
    return parts


def _statement(lines, no, max_lines=15):
    """Lines no..end (1-based) covering the statement that starts on line no (until a ';' or '{' at depth 0)."""
    depth, end = 0, no
    for k in range(no, min(len(lines), no + max_lines) + 1):
        t = _STR.sub('""', lines[k - 1])
        for c in t:
            if c in "([{": depth += 1
            elif c in ")]}": depth -= 1
        end = k
        if depth <= 0 and (t.rstrip().endswith(";") or t.rstrip().endswith("{") or t.rstrip().endswith("}")):
            break
    return end


def _uses(text, names):
    code = _STR.sub('""', text)
    return any(re.search(r"\b%s\b" % re.escape(v), code) for v in names)


def _is_literal(t):
    return bool(re.fullmatch(r'\s*"(?:[^"\\\n]|\\.)*"\s*', t))


def _concat(expr):
    """'"a'" + x + "'b"' -> [("lit", "a'"), ("expr", "x"), ("lit", "'b")] ; None if it is not a simple + chain."""
    out = []
    flat = _STR.sub('""', expr)
    if re.search(r"\?|(?<!:):(?!:)", flat) or re.search(r"[-*/%]", re.sub(r"\([^()]*\)", "", flat)):
        return None                                   # a ?: or arithmetic expression, not a plain text join
    for part, _s, _e in _split_top(expr, "+"):
        p = part.strip()
        if not p:
            return None
        if _is_literal(p):
            out.append(("lit", p[1:-1]))
        else:
            out.append(("expr", p))
    return out


def _sql_parts(parts):
    """Turn a joined SQL string into SQL text with ? placeholders and the list of parameters."""
    sql, params = "", []
    k = 0
    while k < len(parts):
        kind, val = parts[k]
        if kind == "lit":
            sql += val
        else:
            before = sql
            nxt = parts[k + 1][1] if k + 1 < len(parts) and parts[k + 1][0] == "lit" else ""
            if before.endswith("'%") and nxt.startswith("%'"):           # LIKE '%" + x + "%'
                sql = before[:-2] + "?"; params.append(f'"%" + {val} + "%"'); parts[k + 1] = ("lit", nxt[2:])
            elif before.endswith("'") and nxt.startswith("'"):
                sql = before[:-1] + "?"; params.append(val); parts[k + 1] = ("lit", nxt[1:])
            else:
                sql += "?"; params.append(val)
        k += 1
    return sql, params


def _free_name(src, base):
    name, i = base, 2
    while re.search(r"\b%s\b" % name, src):
        name = f"{base}{i}"; i += 1
    return name


def _wrap_args(seg, call_rx, vars_, wrap, skip_receiver=True, parts_only=False):
    """In seg, find the call matched by call_rx and wrap its arguments that use the tainted variables.
    parts_only: wrap only the tainted pieces of a + chain (keeps a fixed folder in front of a file name)."""
    m = call_rx.search(seg)
    if not m:
        return None
    op = seg.find("(", m.end() - 1)
    cl = _close(seg, op)
    if cl < 0:
        return None
    inner = seg[op + 1:cl]
    recv = set(re.findall(r"\b\w+\b", seg[:m.start()])) if skip_receiver else set()
    names = [v for v in vars_ if v not in recv] or vars_
    out, changed = [], False
    for part, _s, _e in _split_top(inner, ","):
        p = part.strip()
        if p and not _is_literal(p) and _uses(p, names):
            pieces = _concat(p) if parts_only else None
            if pieces and len(pieces) > 1:
                new = " + ".join(f'"{v}"' if k == "lit" else (wrap(v) if _uses(v, names) else v) for k, v in pieces)
            else:
                new = wrap(p)
            out.append(part.replace(p, new, 1)); changed = True
        else:
            out.append(part)
    if not changed:
        return None
    return seg[:op + 1] + ",".join(out) + seg[cl:]


def _html_wrap(p):
    if p.endswith(".toCharArray()"):
        return f"escapeHtml({p[:-len('.toCharArray()')]}).toCharArray()"
    return f"escapeHtml({p})"


def suggest(src, f, all_findings=()):
    """The fix for one finding: {line, type, title, before:[(no, text)], after:[text], edit, helpers, auto, note}."""
    lines = src.split("\n")
    no, kind = f.get("line", 0), f.get("type") or ""
    if f.get("kind") == "syntax":
        r = errorfix.suggest_syntax(src, f, _repaired(src))
        return r and {**r, "type": "syntax", "edit": None, "helpers": []}
    if f.get("kind") == "compile":
        r = errorfix.suggest_compile(src, f)
        if not r:
            return None
        edit = [{"start": r["line"], "end": r["line"], "new": r["after"]}] if r["auto"] and r["after"] else None
        return {**r, "after": r.get("preview") or r["after"], "type": "compile", "helpers": [], "edit": edit}
    if not (1 <= no <= len(lines)) or f.get("kind") == "library":
        return None
    vars_ = list(f.get("vars") or [])
    end = _statement(lines, no)
    seg = "\n".join(lines[no - 1:end])
    res = {"line": no, "type": kind, "title": TITLES.get(kind, "Suggested fix"), "before": [(k, lines[k - 1]) for k in range(no, end + 1)],
           "after": None, "edit": None, "helpers": [], "auto": False, "note": f.get("fix", "")}

    def done(new_seg, helpers=(), auto=True, note=None, extra_edits=()):
        res["after"] = new_seg.split("\n")
        res["edit"] = [{"start": no, "end": end, "new": res["after"]}] + list(extra_edits)
        res["helpers"], res["auto"] = list(helpers), auto
        if note: res["note"] = note
        return res

    if kind == "hash":
        new = re.sub(r'"(MD5|MD4|MD2|SHA-?1|SHA)"', '"SHA-256"', seg)
        if new != seg:
            return done(new, note="SHA-256 instead of a broken hash. For passwords, use bcrypt or PBKDF2 with a salt.")
    if kind == "random":
        new = _code_sub(r"\bnew\s+(?:java\.util\.)?Random\s*\([^()]*\)", "new java.security.SecureRandom()", seg)
        new = _code_sub(r"\b(?:java\.lang\.)?Math\.random\(\)", "new java.security.SecureRandom().nextDouble()", new)
        new = _code_sub(r"\b(?:java\.util\.concurrent\.)?ThreadLocalRandom\.current\(\)", "new java.security.SecureRandom()", new)
        if new != seg:
            return done(new, note="SecureRandom cannot be predicted. It extends Random, so the rest of the code stays the same.")
    if kind == "cookie":
        if "setSecure(false)" in seg:
            return done(seg.replace("setSecure(false)", "setSecure(true)"), note="The cookie is now sent only over HTTPS. Also call setHttpOnly(true).")
        m = re.search(r"(\w+)\s*=\s*new\s+(?:javax\.servlet\.http\.|jakarta\.servlet\.http\.)?Cookie\s*\(", seg)
        if m:
            ind = _indent(lines[end - 1])
            return done(seg + f"\n{ind}{m.group(1)}.setSecure(true);\n{ind}{m.group(1)}.setHttpOnly(true);")
    if kind == "secret":
        m = re.search(r'\b(\w+)\s*=\s*"(?:[^"\\\n]|\\.)*"', seg)
        if m and not re.search(r"getConnection", seg):
            env = re.sub(r"(?<=[a-z0-9])(?=[A-Z])", "_", m.group(1)).upper()
            new = seg[:m.start()] + f'{m.group(1)} = System.getenv("{env}")' + seg[m.end():]
            new = re.sub(r"\bstatic\s+final\b", "static final", new)
            return done(new, note=f"Set the {env} environment variable on the server instead of keeping the secret in the code.")
        g = re.search(r"getConnection\s*\(", seg)
        if g:
            op = seg.find("(", g.end() - 1); cl = _close(seg, op)
            args = _split_top(seg[op + 1:cl], ",")
            if len(args) == 3 and _is_literal(args[2][0]):
                a = args[2]
                new = seg[:op + 1 + a[1]] + seg[op + 1 + a[1]:op + 1 + a[2]].replace(a[0].strip(), 'System.getenv("DB_PASSWORD")') + seg[op + 1 + a[2]:]
                return done(new, note="Set the DB_PASSWORD environment variable on the server instead of keeping the password in the code.")
    if kind == "regex" and vars_:
        new = _wrap_args(seg, re.compile(r"\b(?:Pattern\.compile|matches|replaceAll|replaceFirst|split)\s*\("), vars_, lambda p: f"java.util.regex.Pattern.quote({p})")
        if new:
            return done(new, note="Pattern.quote makes the user's text match literally, so it cannot be a slow or wrong pattern.")
    if kind == "xss" and vars_:
        num = [v for v in vars_ if re.search(r"\b(?:int|long|short|byte|double|float|char|boolean)\s+%s\b" % re.escape(v), src)]
        text_vars = [v for v in vars_ if v not in num]
        wm = re.search(r"\.write\s*\(", seg)
        if wm and len(_split_top(seg[wm.end():_close(seg, wm.end() - 1)], ",")) == 3 and not re.search(r"toCharArray", seg):
            res["after"] = [_indent(lines[no - 1]) + "// bytes copied straight into the page: send the file as a download instead",
                            _indent(lines[no - 1]) + 'response.setContentType("application/octet-stream");',
                            _indent(lines[no - 1]) + 'response.setHeader("Content-Disposition", "attachment");'] + [l for _, l in res["before"]]
            res["note"] = "Raw bytes cannot be escaped. Serve the file as a download (or with a safe content type) so the browser does not run it."
            return res
        new = _wrap_args(seg, re.compile(r"\.(println|print|write|format|printf|append)\s*\("), text_vars or text_vars, _html_wrap, parts_only=True) if text_vars else None
        if new:
            return done(new, helpers=["escapeHtml"],
                        note="The user's text is escaped, so < > & \" ' are shown as text and cannot run as script. "
                             "In a project with libraries, OWASP Java Encoder's Encode.forHtml(...) does the same.")
    if kind == "path" and vars_:
        earlier = [g for g in all_findings if g.get("type") == "path" and g.get("line", 0) < no and
                   any(re.search(r"\b%s\s*=" % re.escape(v), lines[g["line"] - 1]) for v in vars_)]
        if earlier:
            res["after"] = [l for _, l in res["before"]]
            res["note"] = f"Fixed by the change on line {earlier[0]['line']}: the value used here comes from there."
            res["auto"], res["edit"] = True, []
            return res
        fix = _path_fix(src, lines, no, seg, vars_)
        if fix:
            new, extra = fix
            if extra:                                  # the path text is built on an earlier line: sanitise the user's part there
                k, kend, knew = extra
                res["before"] = [(j, lines[j - 1]) for j in range(k, kend + 1)]
                res["after"] = knew
                res["edit"] = [{"start": k, "end": kend, "new": knew}]
                res["helpers"], res["auto"] = ["safeFileName"], True
                res["note"] = (f"The user's part of the path (built on line {k}) is reduced to a bare file name, so \"../\" cannot reach other folders.")
                return res
        else:
            new = None
        if new:
            return done(new, helpers=["safeFileName"],
                        note="Only the bare file name is used, so \"../\" cannot reach other folders. "
                             "Apache Commons IO's FilenameUtils.getName(...) does the same in a project with libraries.")
    if kind == "sql":
        return _sql_fix(src, lines, f, res, no, end, seg, done)
    if kind == "cmd":
        m = re.search(r"Runtime\.getRuntime\(\)\.exec\s*\(", seg)
        if m:
            op = seg.find("(", m.end() - 1); cl = _close(seg, op)
            parts = _concat(seg[op + 1:cl])
            if parts and len(parts) >= 2:
                words, args, glue = [], [], False
                for k, v in parts:
                    if k == "lit":
                        toks = v.split()
                        if glue and toks and not v[:1].isspace():       # text right after a variable belongs to it
                            args[-1] += f' + "{toks.pop(0)}"'
                        args += [f'"{w}"' for w in toks]
                        glue = bool(toks) and not v[-1:].isspace()      # "/var/log/" + name -> one argument
                    else:
                        args[-1:] = [f"{args[-1]} + {v}"] if glue and args else (args[-1:] + [v])
                        words.append(v); glue = False
                ind = _indent(lines[no - 1])
                prog = parts[0][1].split()[0] if parts[0][0] == "lit" and parts[0][1].split() else ""
                if prog in ("cat", "type", "more", "less", "head", "tail") and len(args) == 2 and len(words) == 1:
                    folder = re.match(r'"([^"]*)"\s*\+', args[1])
                    base = f'java.nio.file.Paths.get("{folder.group(1)}")' if folder else 'java.nio.file.Paths.get(".")'
                    new = (f"{ind}java.nio.file.Path logFile = {base}.resolve(safeFileName({words[0]})).normalize();\n"
                           f"{ind}java.util.List<String> fileLines = java.nio.file.Files.readAllLines(logFile);")
                    return done(new, helpers=["safeFileName"], auto=False,
                                note=f"No need to run '{prog}': read the file in Java. safeFileName keeps only the file name, so '../' and extra "
                                     "arguments cannot reach other files. Then print fileLines.")
                check = [f'{ind}if (!{w}.matches("[A-Za-z0-9._-]+")) {{\n{ind}    throw new IllegalArgumentException("invalid input");\n{ind}}}' for w in words if re.fullmatch(r"\w+", w)]
                new = "\n".join(check + [seg[:m.start()] + "new ProcessBuilder(" + ", ".join(args) + ").start()" + seg[cl + 1:]])
                return done(new, auto=False, note="Each argument is passed separately (no shell), and the user's value is checked against an allow-list "
                                                   "first. Review the allowed characters for your case before using it.")
    if kind == "cipher":
        new = re.sub(r'"(?:DES(?:ede)?|RC2|RC4|Blowfish|AES)(?:/[^"]*)?"', '"AES/GCM/NoPadding"', seg)
        res["after"] = new.split("\n") + ["// also: a 256-bit AES key, and a new random 12-byte IV for every message (GCMParameterSpec)"]
        res["note"] = "AES-GCM replaces the broken cipher. The key and IV code must change too, so this fix is manual."
        return res
    ex = EXAMPLES.get("xxe" if kind == "xxe_t" else kind)
    if ex:
        v = vars_[0] if vars_ else "input"
        res["after"] = [_indent(lines[no - 1]) + e.replace("{v}", v) for e in ex]
        return res
    res["after"] = ["// " + f.get("fix", "see the suggested fix")]
    return res


_FILE_CALL = re.compile(r"new\s+(?:java\.io\.)?(?:File|FileInputStream|FileOutputStream|FileReader|FileWriter|RandomAccessFile)\s*\(|"
                        r"\b(?:java\.nio\.file\.)?(?:Paths\.get|Path\.of)\s*\(|\b(?:java\.nio\.file\.)?Files\.\w+\s*\(")
_CONST = re.compile(r"(?:[\w.]*\.)?[A-Z][A-Z0-9_]+$")


def _string_var(src, v):
    """True when v is declared as a String (a File / Path / stream must not be passed to safeFileName)."""
    if re.search(r"\b(?:java\.lang\.)?String\s+%s\b" % re.escape(v), src):
        return True
    return not re.search(r"\b[\w.]*(?:File|Path|Stream|Reader|Writer|Descriptor|URI|URL)\s+%s\b" % re.escape(v), src)


def _path_fix(src, lines, no, seg, vars_):
    """Returns (new_segment, None) for a fix on the risky line, or (None, (start, end, new_lines)) for a fix on the
    earlier line that builds the path text, or None."""
    for v in vars_:                                 # 1) path text built earlier with + : wrap only the user's piece there
        if not _string_var(src, v):
            continue
        for k in range(no - 1, max(0, no - 30), -1):
            d = re.search(r"(?<![\w.])%s\s*=(?!=)\s*" % re.escape(v), _STR.sub('""', lines[k - 1]))
            if not d:
                continue
            kend = _statement(lines, k)
            kseg = "\n".join(lines[k - 1:kend])
            dm = re.search(r"(?<![\w.])%s\s*=(?!=)\s*" % re.escape(v), kseg)
            semi = kseg.rfind(";")
            expr = kseg[dm.end():semi]
            parts = _concat(" ".join(expr.split()))
            if parts and len(parts) > 1:
                dyn = [x for k2, x in parts if k2 == "expr" and not _CONST.fullmatch(x.strip())]
                if dyn and all(re.fullmatch(r"[\w.]+(?:\(\))?", x.strip()) for x in dyn):
                    new_expr = " + ".join(f'"{x}"' if k2 == "lit" else (f"safeFileName({x})" if x in dyn else x) for k2, x in parts)
                    return None, (k, kend, (kseg[:dm.end()] + new_expr + kseg[semi:]).split("\n"))
            break
    for m in reversed(list(_FILE_CALL.finditer(seg))):   # 2) innermost file call whose argument is user text
        op = seg.find("(", m.end() - 1); cl = _close(seg, op)
        if cl < 0:
            continue
        inner = seg[op + 1:cl]
        out, changed = [], False
        for part, _s, _e in _split_top(inner, ","):
            p = part.strip()
            ok = p and not _is_literal(p) and _uses(p, vars_) and not p.startswith("new ") and not re.search(r"\.(getFD|toPath|toFile)\(\)$", p) \
                and not _FILE_CALL.search(p) and not (re.fullmatch(r"\w+", p) and not _string_var(src, p))
            if ok:
                pieces = _concat(p)
                if pieces and len(pieces) > 1:
                    new = " + ".join(f'"{x}"' if k2 == "lit" else (f"safeFileName({x})" if _uses(x, vars_) else x) for k2, x in pieces)
                else:
                    new = f"safeFileName({p})"
                out.append(part.replace(p, new, 1)); changed = True
            else:
                out.append(part)
        if changed:
            return seg[:op + 1] + ",".join(out) + seg[cl:], None
    return None


def _sql_fix(src, lines, f, res, no, end, seg, done):
    m = re.search(r"\b(\w+)\s*\.\s*(executeQuery|executeUpdate|executeLargeUpdate|execute|addBatch)\s*\(", seg)
    if not m:
        res["after"] = ['PreparedStatement ps = connection.prepareStatement("... WHERE name = ?");', "ps.setString(1, name);"]
        return res
    stmt_var, method = m.group(1), m.group(2)
    op = seg.find("(", m.end() - 1); cl = _close(seg, op)
    args = _split_top(seg[op + 1:cl], ",")
    arg0 = args[0][0].strip()
    define = None                                       # the line that builds the SQL text, when the call uses a variable
    parts = _concat(arg0)
    if parts is None or len(parts) < 2:
        if re.fullmatch(r"\w+", arg0):
            for k in range(no - 1, max(0, no - 40), -1):
                d = re.search(r"\b(?:String\s+)?%s\s*=\s*" % re.escape(arg0), lines[k - 1])
                if d and "==" not in lines[k - 1][d.end() - 1:d.end() + 1]:
                    dend = _statement(lines, k)
                    dseg = "\n".join(lines[k - 1:dend])
                    dm = re.search(r"\b(?:String\s+)?%s\s*=\s*" % re.escape(arg0), dseg)
                    expr = dseg[dm.end():dseg.rfind(";")].strip()
                    parts = _concat(" ".join(expr.split("\n")))
                    define = (k, dend, dseg, dm, expr)
                    break
    if not parts or len(parts) < 2 or not any(k == "expr" for k, _ in parts):
        res["after"] = [f'PreparedStatement ps = connection.prepareStatement("... ?");', "ps.setString(1, value);"]
        return res
    sql, params = _sql_parts(list(parts))
    ind = _indent(lines[no - 1])
    stmt_line = re.search(r"\b%s\s*=\s*(\w+)\s*\.\s*createStatement\s*\(\s*\)" % re.escape(stmt_var), src)
    con = stmt_line.group(1) if stmt_line else "connection"
    ps = _free_name(src, "ps")
    sql_lit = '"' + sql + '"'
    first = f"{ind}java.sql.PreparedStatement {ps} = {con}.prepareStatement({arg0 if define else sql_lit});"
    sets = [f"{ind}{ps}.setObject({i}, {p});" for i, p in enumerate(params, 1)]
    call = seg[:m.start()] + f"{ps}.{method if method != 'addBatch' else 'addBatch'}()" + seg[cl + 1:]
    call = call.lstrip() if call.startswith(ind) else call
    new = "\n".join([first] + sets + [ind + call.lstrip()])
    auto = bool(stmt_line) and len(args) == 1 and method != "addBatch"
    extra = []
    if define:
        k, dend, dseg, dm, _expr = define
        extra = [{"start": k, "end": dend, "new": (dseg[:dm.end()] + sql_lit + ";").split("\n")}]
        res["before"] = [(j, lines[j - 1]) for j in range(k, dend + 1)] + res["before"]
    note = ("The user's values are sent separately from the SQL text (? placeholders), so they can never change the query.")
    if not auto:
        why = "the connection variable was not found" if not stmt_line else "the call has extra arguments"
        note += f" Manual: {why}; adapt the names."
    out = done(new, auto=auto, note=note, extra_edits=extra)
    if define:
        out["after"] = (dseg[:dm.end()] + sql_lit + ";").split("\n") + ["..."] + out["after"]
    return out


@functools.lru_cache(maxsize=32)
def _repaired(src):
    return errorfix.repair_syntax(src)


def _add_imports(text, imports):
    have = set(re.findall(r"^\s*(import\s+[\w.]+\s*;)", text, re.M))
    new = [i for i in dict.fromkeys(imports) if i not in have]
    if not new:
        return text
    lines = text.split("\n")
    at = 0
    for k, l in enumerate(lines):
        if re.match(r"\s*(package|import)\b", l):
            at = k + 1
    lines[at:at] = new
    return "\n".join(lines)


def apply_all(src, findings):
    """Apply every automatic fix (security, compile and syntax). Returns (fixed_source, applied_findings, manual_findings)."""
    lines = src.split("\n")
    edits, applied, manual, helpers, imports = [], [], [], set(), []
    syntax_findings = [f for f in findings if f.get("kind") == "syntax"]
    for f in findings:
        if f.get("kind") in ("syntax", "library"):
            continue
        s = suggest(src, f, findings)
        if not s:
            continue
        if s["auto"] and s["edit"] is not None:
            edits.extend(s["edit"]); applied.append(f); helpers.update(s["helpers"])
            if s.get("import"): imports.append(s["import"])
        else:
            manual.append(f)
    taken, ok_edits = set(), []
    for e in sorted(edits, key=lambda e: (e["start"], e["end"])):
        rng = set(range(e["start"], e["end"] + 1))
        if rng & taken:
            continue                                   # two fixes on the same lines: keep the first
        taken |= rng; ok_edits.append(e)
    for e in sorted(ok_edits, key=lambda e: e["start"], reverse=True):
        lines[e["start"] - 1:e["end"]] = e["new"]
    fixed = "\n".join(lines)
    need = [h for h in sorted(helpers) if not re.search(r"\b(?:static\s+)?String\s+%s\s*\(" % h, fixed)]
    if need:
        k = fixed.rstrip().rfind("}")
        fixed = fixed[:k].rstrip("\n") + "\n" + "".join(HELPERS[h] for h in need) + fixed[k:]
    if syntax_findings:                                # syntax repair works on the whole text, so it goes last
        rep, notes, ok = errorfix.repair_syntax(fixed)
        if notes:
            fixed = rep
            (applied if ok else manual).extend(syntax_findings)
        else:
            manual.extend(syntax_findings)
    fixed = _add_imports(fixed, imports)
    return fixed, applied, manual
