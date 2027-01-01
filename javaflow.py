"""
javaflow.py - parser-based security analysis of one Java file (detector v2).

Uses a real Java parser (tree-sitter) instead of regular expressions, so it understands modern Java
(Spring, lambdas, var, records, switch expressions) the way the compiler does.

1. Taint tracking: untrusted input (servlet requests, Spring/JAX-RS parameters, cookies, headers,
   uploaded file names, zip entry names) is followed through assignments, string building, collections,
   setters, branches and loops, and into other methods of the same file (method summaries).
   Constant conditions (if (7*42 - num > 200) ...) are folded, so dead branches are ignored.
2. Sinks per vulnerability type, each with its own sanitisers:
   SQL / JPA, OS command, file path, HTML output (XSS), LDAP, XPath, SSRF, open redirect,
   expression injection (SpEL / OGNL), unsafe deserialization, regular-expression injection.
3. Configuration / API checks that need no taint: XXE-prone XML parsers, insecure TLS trust managers and
   hostname verifiers, weak ciphers, weak hashes for passwords, predictable random numbers for secrets,
   hard-coded credentials, insecure cookies, disabled CSRF protection.

analyse(source) -> list of findings {line, finding, fix, severity, cwe}.  Severity HIGH / MEDIUM fail a
scan, LOW is reported as a warning only.
"""
import re
import tree_sitter_java as _tsj
from tree_sitter import Language, Parser

_PARSER = Parser(Language(_tsj.language()))

# ------------------------------------------------------------------ vocabulary
WEB_PARAM_ANN = {"RequestParam", "PathVariable", "RequestBody", "RequestHeader", "CookieValue", "ModelAttribute", "RequestPart",
                 "QueryParam", "PathParam", "FormParam", "HeaderParam", "CookieParam", "MatrixParam", "BeanParam", "FormDataParam"}
WEB_METHOD_ANN = {"RequestMapping", "GetMapping", "PostMapping", "PutMapping", "DeleteMapping", "PatchMapping",
                  "GET", "POST", "PUT", "DELETE", "PATCH", "Path"}
SOURCE_CALLS = {"getParameter", "getParameterValues", "getParameterMap", "getParameterNames", "getHeader", "getHeaders",
                "getHeaderNames", "getQueryString", "getCookies", "getPathInfo", "getRequestURI", "getRequestURL",
                "getInputStream", "getReader", "getOriginalFilename", "getPart", "getParts", "getTheParameter"}
CONSOLE_SOURCE = re.compile(r"\b(nextLine|readLine|readPassword|showInputDialog)\s*\(|\bnext\s*\(\s*\)")   # keyboard / dialog input
TAINTED_TYPES = {"MultipartFile", "Part", "Cookie", "HttpEntity"}          # parameters of these types carry user data
UNTAINT_CALLS = {"parseInt", "parseLong", "parseDouble", "parseFloat", "parseShort", "parseBoolean", "valueOf_num",
                 "equals", "equalsIgnoreCase", "contains", "containsKey", "startsWith", "endsWith", "isEmpty", "isBlank",
                 "isNotBlank", "isNotEmpty", "matches", "length", "size", "hashCode", "compareTo", "indexOf", "lastIndexOf",
                 "exists", "isDirectory", "isFile", "canRead", "getClass", "hasNext", "booleanValue", "intValue", "longValue",
                 "count", "getId", "fromString"}
NUMERIC_TYPES = {"int", "long", "short", "byte", "double", "float", "boolean", "char", "Integer", "Long", "Short", "Double",
                 "Float", "Boolean", "UUID", "LocalDate", "LocalDateTime", "Date", "BigDecimal", "BigInteger"}
SANITIZERS = {  # call name -> vulnerability types it makes safe
    "escapeHtml": {"xss"}, "safeFileName": {"path"},   # helpers added by the fix preview (autofix.py)
    "encodeForHTML": {"xss"}, "encodeForHTMLAttribute": {"xss"}, "encodeForJavaScript": {"xss"}, "htmlEscape": {"xss"},
    "escapeHtml": {"xss"}, "escapeHtml3": {"xss"}, "escapeHtml4": {"xss"}, "escapeEcmaScript": {"xss"}, "escapeXml": {"xss"},
    "escapeXml10": {"xss"}, "escapeXml11": {"xss"}, "forHtml": {"xss"}, "forHtmlContent": {"xss"}, "forHtmlAttribute": {"xss"},
    "forJavaScript": {"xss"}, "sanitize": {"xss"},
    "encodeForSQL": {"sql"}, "escapeSql": {"sql"},
    "encodeForLDAP": {"ldap"}, "encodeForDN": {"ldap"}, "escapeLDAPSearchFilter": {"ldap"}, "filterEncode": {"ldap"},
    "encodeForXPath": {"xpath"}, "encodeForOS": {"cmd"},
    "getName_filename": {"path"}, "getFileName": {"path"}, "getBaseName": {"path"}, "cleanPath_safe": {"path"},
    "encode_url": {"xss"},
}
FIX = {
    "sql": "Use a PreparedStatement (or JPA parameters) with ? placeholders; never join input into SQL text.",
    "cmd": "Never pass user input to exec()/ProcessBuilder; use a fixed command and an allow-list of arguments.",
    "path": "Do not build paths from input; keep only the file name and check getCanonicalPath() stays in a safe folder.",
    "xss": "Encode output first: ESAPI.encoder().encodeForHTML(value) or HtmlUtils.htmlEscape(value).",
    "ldap": "Escape input with encodeForLDAP() or check it against an allow-list.",
    "xpath": "Use XPath variables or encodeForXPath(); never join input into the query.",
    "ssrf": "Only request URLs from an allow-list of hosts; never fetch a URL taken from the request.",
    "redirect": "Redirect only to relative paths or an allow-list of URLs.",
    "expr": "Never evaluate user input as an expression; use a SimpleEvaluationContext or fixed expressions.",
    "deser": "Do not deserialize untrusted data; use JSON with fixed classes or an ObjectInputFilter allow-list.",
    "regex": "Do not compile user input as a regular expression; use Pattern.quote(input).",
    "xxe_t": 'Disable DTDs: factory.setFeature("http://apache.org/xml/features/disallow-doctype-decl", true).',
    "xxe": 'Disable DTDs: factory.setFeature("http://apache.org/xml/features/disallow-doctype-decl", true).',
    "tls": "Do not trust all certificates or host names; use the default TrustManager and HostnameVerifier.",
    "cipher": "Use AES/GCM/NoPadding with a 256-bit key.",
    "hash": "Use SHA-256 or stronger; for passwords use bcrypt or PBKDF2.",
    "random": "Use java.security.SecureRandom for tokens, keys and passwords.",
    "secret": "Do not hard-code secrets; read them from configuration or a secrets manager.",
    "cookie": "Call cookie.setSecure(true) and setHttpOnly(true).",
    "csrf": "Keep CSRF protection enabled for browser sessions.",
}
TITLE = {"sql": "SQL query", "cmd": "OS command", "path": "file path", "xss": "HTML response", "ldap": "LDAP query",
         "xpath": "XPath query", "ssrf": "server-side request (SSRF)", "redirect": "redirect (open redirect)",
         "expr": "expression evaluation", "deser": "deserialization", "regex": "regular expression", "xxe_t": "XML parser (XXE)"}
CWE = {"xxe_t": "CWE-611", "sql": "CWE-89", "cmd": "CWE-78", "path": "CWE-22", "xss": "CWE-79", "ldap": "CWE-90", "xpath": "CWE-643", "ssrf": "CWE-918",
       "redirect": "CWE-601", "expr": "CWE-917", "deser": "CWE-502", "regex": "CWE-625", "xxe": "CWE-611", "tls": "CWE-295",
       "cipher": "CWE-327", "hash": "CWE-328", "random": "CWE-330", "secret": "CWE-798", "cookie": "CWE-614", "csrf": "CWE-352"}
SEVERITY = {"xxe_t": "HIGH", "sql": "HIGH", "cmd": "HIGH", "path": "HIGH", "xss": "HIGH", "ldap": "HIGH", "xpath": "HIGH", "ssrf": "HIGH",
            "redirect": "MEDIUM", "expr": "HIGH", "deser": "HIGH", "regex": "LOW"}
SECRET_WORDS = re.compile(r"(?i)(password|passwd|pwd|secret|token|apikey|api_key|privatekey|private_key|salt|nonce|otp|credential|sessionid|session_id|resetcode|captcha|rememberme|remember_me|cookie)")
FILE_CLASSES = {"File", "FileInputStream", "FileOutputStream", "FileReader", "FileWriter", "RandomAccessFile", "PrintWriter",
                "ZipFile", "JarFile", "FileHandler"}
FILES_METHODS = {"newInputStream", "newOutputStream", "newBufferedReader", "newBufferedWriter", "readAllBytes", "readAllLines",
                 "readString", "write", "writeString", "copy", "move", "delete", "deleteIfExists", "lines", "createFile",
                 "createDirectories", "list", "walk", "newByteChannel"}


def _name_words(name):
    """DB_PASS -> {db, pass}; dbPwd -> {db, pwd}; userPassWord -> {user, pass, word}."""
    return {w.lower() for w in re.findall(r"[A-Z]+(?![a-z])|[A-Z]?[a-z]+|\d+", name)}


class _V:
    """Abstract value of a variable or expression."""
    __slots__ = ("t", "html", "redir", "san", "const", "coll", "orig")
    def __init__(self, t=False, html=False, redir=False, san=frozenset(), const=None, coll=None, orig=frozenset()):
        self.t, self.html, self.redir, self.san, self.const, self.coll = t, html, redir, frozenset(san), const, coll
        self.orig = frozenset(orig) if t else frozenset()     # entry points (file, line) the user data came from
    def join(self, o):
        if o is None: return self
        return _V(self.t or o.t, self.html or o.html, self.redir or o.redir,
                  (self.san & o.san) if (self.t and o.t) else (self.san if self.t else o.san), self.const if self.const == o.const else None,
                  orig=self.orig | o.orig)

def _summary(items):
    v = _V()
    for x in items: v = v.join(x)
    return _V(v.t, v.html, v.redir, v.san, orig=v.orig)
CLEAN = _V()


def _txt(n, src):
    return src[n.start_byte:n.end_byte].decode("utf-8", "replace")


VALIDATED = frozenset({"sql", "cmd", "path", "xss", "ldap", "xpath", "ssrf", "redirect", "expr", "regex", "xxe_t", "deser"})

COMMON_NAMES = {"get", "set", "put", "add", "run", "apply", "accept", "call", "equals", "toString", "hashCode", "execute",
                "handle", "process", "test", "map", "of", "build", "create", "init", "close", "write", "read", "print",
                "println", "append", "valueOf", "from", "parse", "format", "load", "save", "update", "delete", "find", "list"}


class Shared:
    """Method summaries shared by all files of one scan, so taint can follow calls into other files."""
    def __init__(self):
        self.param_taint, self.ret_taint, self.xml_prot = {}, {}, set()
        self.files_by_method = {}      # (name, arity) -> set of files that define it


class FileAnalysis:
    def __init__(self, source, shared=None, name=""):
        self.name = name
        self.src = source.encode("utf-8", "replace") if isinstance(source, str) else source
        self.tree = _PARSER.parse(self.src)
        self.root = self.tree.root_node
        self.findings = {}
        self.methods = []                       # method / constructor declaration nodes
        self._collect(self.root)
        self.shared = shared
        self.param_taint = shared.param_taint if shared else {}   # (name, arity) -> set of tainted parameter indexes
        self.ret_taint = shared.ret_taint if shared else {}       # (name, arity) -> _V of the returned value
        self.fields = {}                        # field name -> _V
        self.local_keys = {self.key(m) for m in self.methods}
        if shared is not None:
            for k in self.local_keys:
                if k[0] not in COMMON_NAMES and len(k[0]) > 3:
                    shared.files_by_method.setdefault(k, set()).add(self.name)
        txt = self.src.decode("utf-8", "replace")
        self.src_text = txt
        self.yaml_unsafe = bool(re.search(r"new\s+Yaml\s*\((?![^;]*SafeConstructor)", txt))
        self.default_typing = bool(re.search(r"(activate|enable)DefaultTyping", txt))
        self.xml_factory = bool(re.search(r"DocumentBuilderFactory|SAXParserFactory|XMLInputFactory|SAXReader|SAXBuilder|XMLReader", txt))
        self.xml_prot_methods = shared.xml_prot if shared is not None else set()
        self.field_consts = {}

    # ---------------------------------------------------------------- helpers
    def t(self, n): return _txt(n, self.src)
    def line(self, n): return n.start_point[0] + 1

    def _collect(self, n):
        stack = [n]
        while stack:
            x = stack.pop()
            if x.type in ("method_declaration", "constructor_declaration"):
                self.methods.append(x)
            stack.extend(reversed(x.children))

    def add(self, node, key, text, severity=None, cwe_key=None, origins=()):
        ln = self.line(node)
        k = (ln, key)
        if k not in self.findings:
            sev = severity or SEVERITY.get(key, "MEDIUM")
            self.findings[k] = {"line": ln, "finding": text, "fix": FIX[cwe_key or key], "severity": sev, "cwe": CWE[cwe_key or key], "type": key,
                                "origins": sorted(origins)}
        else:
            self.findings[k]["origins"] = sorted(set(map(tuple, self.findings[k].get("origins", []))) | set(origins))

    def annotations(self, decl):
        mods = next((c for c in decl.children if c.type == "modifiers"), None)
        out = set()
        if mods:
            for a in mods.children:
                if a.type in ("annotation", "marker_annotation"):
                    nm = a.child_by_field_name("name")
                    if nm is not None: out.add(self.t(nm).split(".")[-1])
        return out

    def key(self, m):
        name = m.child_by_field_name("name"); params = m.child_by_field_name("parameters")
        arity = sum(1 for c in params.children if c.type in ("formal_parameter", "spread_parameter")) if params else 0
        return (self.t(name) if name else "<init>", arity)

    def enclosing_class_is_web(self, m):
        p = m.parent
        while p is not None:
            if p.type == "class_declaration":
                return bool(self.annotations(p) & {"RestController", "Controller", "Path"}) or any(a.endswith("Controller") for a in self.annotations(p))
            p = p.parent
        return False

    # ---------------------------------------------------------------- constant folding
    def const_eval(self, n, env):
        ty = n.type
        if ty == "decimal_integer_literal":
            try: return int(self.t(n).rstrip("lL").replace("_", ""))
            except ValueError: return None
        if ty == "string_literal":
            s = self.t(n)
            return s[1:-1] if s.startswith('"') and s.endswith('"') and '\\' not in s else None
        if ty == "character_literal":
            s = self.t(n)
            return s[1:-1] if len(s) == 3 else None
        if ty in ("true", "false"): return ty == "true"
        if ty == "parenthesized_expression":
            return self.const_eval(n.named_children[0], env) if n.named_children else None
        if ty == "identifier":
            v = env.get(self.t(n)); return v.const if v is not None else None
        if ty == "binary_expression":
            a = self.const_eval(n.child_by_field_name("left"), env); b = self.const_eval(n.child_by_field_name("right"), env)
            op = self.t(n.child_by_field_name("operator"))
            if a is None or b is None: return None
            try:
                if isinstance(a, bool) or isinstance(b, bool):
                    return {"&&": a and b, "||": a or b, "==": a == b, "!=": a != b}.get(op)
                if isinstance(a, int) and isinstance(b, int):
                    return {"+": a + b, "-": a - b, "*": a * b, "/": (a // b if b else None), "%": (a % b if b else None),
                            ">": a > b, "<": a < b, ">=": a >= b, "<=": a <= b, "==": a == b, "!=": a != b}.get(op)
                if op == "+" and isinstance(a, str) and isinstance(b, str): return a + b
            except Exception:
                return None
            return None
        if ty == "unary_expression":
            v = self.const_eval(n.named_children[0], env) if n.named_children else None
            op = self.t(n.children[0])
            if op == "!" and isinstance(v, bool): return not v
            if op == "-" and isinstance(v, int) and not isinstance(v, bool): return -v
            return None
        if ty == "method_invocation":
            nm = self.t(n.child_by_field_name("name")); obj = n.child_by_field_name("object")
            args = n.child_by_field_name("arguments")
            if nm == "getProperty" and args is not None and len(args.named_children) == 2:
                return self.const_eval(args.named_children[1], env)        # configured value, or this default
            if nm == "charAt" and obj is not None and args is not None and args.named_children:
                s = self.const_eval(obj, env); i = self.const_eval(args.named_children[0], env)
                if isinstance(s, str) and isinstance(i, int) and 0 <= i < len(s): return s[i]
        return None

    # ---------------------------------------------------------------- expression evaluation
    def ev(self, n, env, m_ctx):
        if n is None: return CLEAN
        ty = n.type
        if ty == "string_literal" or ty == "text_block":
            s = self.t(n)
            return _V(html="<" in s and ">" in s or "<" in s and "=" in s, redir=s.startswith('"redirect:'), const=self.const_eval(n, env) if ty == "string_literal" else None)
        if ty in ("decimal_integer_literal", "character_literal", "true", "false"):
            return _V(const=self.const_eval(n, env))
        if ty == "identifier":
            nm = self.t(n)
            if nm in env: return env[nm]
            return self.fields.get(nm, CLEAN)
        if ty == "field_access":
            obj = n.child_by_field_name("object"); fld = n.child_by_field_name("field")
            if obj is not None and obj.type == "this": return self.fields.get(self.t(fld), CLEAN)
            return self.ev(obj, env, m_ctx)
        if ty in ("parenthesized_expression", "cast_expression"):
            inner = n.named_children[-1] if n.named_children else None
            if ty == "cast_expression":
                tnode = n.child_by_field_name("type")
                if tnode is not None and self.t(tnode) in NUMERIC_TYPES: return CLEAN
                inner = n.child_by_field_name("value")
            return self.ev(inner, env, m_ctx)
        if ty == "binary_expression":
            op = self.t(n.child_by_field_name("operator"))
            a = self.ev(n.child_by_field_name("left"), env, m_ctx); b = self.ev(n.child_by_field_name("right"), env, m_ctx)
            if op != "+": return _V(const=self.const_eval(n, env))       # comparisons / arithmetic give numbers or booleans
            v = a.join(b)
            return _V(v.t, (a.html or b.html) and v.t or (a.html or b.html), a.redir or b.redir, v.san, self.const_eval(n, env), orig=v.orig)
        if ty == "ternary_expression":
            c = self.const_eval(n.child_by_field_name("condition"), env)
            if c is True: return self.ev(n.child_by_field_name("consequence"), env, m_ctx)
            if c is False: return self.ev(n.child_by_field_name("alternative"), env, m_ctx)
            return self.ev(n.child_by_field_name("consequence"), env, m_ctx).join(self.ev(n.child_by_field_name("alternative"), env, m_ctx))
        if ty == "array_access":
            return self.ev(n.child_by_field_name("array"), env, m_ctx)
        if ty in ("array_creation_expression", "array_initializer", "element_value_array_initializer"):
            v = CLEAN
            for c in n.named_children: v = v.join(self.ev(c, env, m_ctx)) if c.type not in ("dimensions_expr", "dimensions") else v
            return _V(v.t, v.html, v.redir, v.san, orig=v.orig)
        if ty == "object_creation_expression":
            self._env = env                              # so a finding on "new File(x)" records x (used by the fix preview)
            tname = self.t(n.child_by_field_name("type")).split("<")[0].split(".")[-1]
            args = n.child_by_field_name("arguments")
            if tname in ("ArrayList", "LinkedList", "Vector", "Stack") and not (args and args.named_children):
                return _V(coll=[])
            if tname in ("HashMap", "LinkedHashMap", "TreeMap", "Hashtable", "Properties") and not (args and args.named_children):
                return _V(coll={})
            vals = [self.ev(a, env, m_ctx) for a in (args.named_children if args else [])]
            self.check_creation(n, tname, args, vals, env, m_ctx)
            if tname in NUMERIC_TYPES: return CLEAN
            v = CLEAN
            for x in vals: v = v.join(x)
            return _V(v.t, v.html, v.redir, v.san, orig=v.orig)
        if ty == "method_invocation":
            return self.ev_call(n, env, m_ctx)
        if ty == "assignment_expression":
            self.assign(n, env, m_ctx)
            return self.ev(n.child_by_field_name("right"), env, m_ctx)
        if ty == "lambda_expression":
            body = n.child_by_field_name("body")
            if body is not None:
                if body.type == "block": self.block(body, env, m_ctx)
                else: self.ev(body, env, m_ctx)
            return CLEAN
        if ty == "switch_expression":
            v = CLEAN
            for c in n.named_children:
                if c.type == "switch_block":
                    for grp in c.named_children:
                        for s in grp.named_children:
                            if s.type in ("expression_statement",) or s.type.endswith("expression"):
                                v = v.join(self.ev(s if not s.type == "expression_statement" else s.named_children[0], env, m_ctx))
                            elif s.type == "block": self.block(s, env, m_ctx)
            return v
        if ty in ("update_expression", "instanceof_expression", "class_literal", "null_literal", "this",
                  "hex_integer_literal", "decimal_floating_point_literal", "method_reference"):
            return CLEAN
        # anything else: join of children
        v = CLEAN
        for c in n.named_children: v = v.join(self.ev(c, env, m_ctx))
        return _V(v.t, v.html, v.redir, v.san, orig=v.orig)

    def ev_call(self, n, env, m_ctx):
        nm = self.t(n.child_by_field_name("name")); obj = n.child_by_field_name("object")
        args = n.child_by_field_name("arguments"); arg_nodes = args.named_children if args else []
        recv = self.ev(obj, env, m_ctx) if obj is not None else CLEAN
        vals = [self.ev(a, env, m_ctx) for a in arg_nodes]
        anyarg = CLEAN
        for v in vals: anyarg = anyarg.join(v)
        objtxt = self.t(obj) if obj is not None else ""
        self.check_call(n, nm, obj, objtxt, arg_nodes, vals, recv, env, m_ctx)
        if nm in ("escapeHtml", "safeFileName") and obj is None and len(vals) == 1:   # the fix preview's helpers: known sanitizers
            return _V(vals[0].t, False, False, vals[0].san | SANITIZERS[nm], orig=vals[0].orig)
        # summaries of methods in this file
        kna = (nm, len(arg_nodes))
        k = None
        if kna in self.local_keys:
            k = (self.name,) + kna                                   # method of this file
        elif self.shared is not None and obj is not None:
            owners = self.shared.files_by_method.get(kna, ())
            if len(owners) == 1: k = (next(iter(owners)),) + kna     # defined in exactly one other file: follow it
        if k is not None and (obj is None or objtxt == "this" or obj.type in ("object_creation_expression", "identifier", "field_access", "method_invocation")):
            for i, v in enumerate(vals):
                if v.t:
                    d = self.param_taint.setdefault(k, {})
                    d[i] = d.get(i, frozenset()) | v.orig
            if k in self.ret_taint:                       # summary of a method defined in this file
                return self.ret_taint[k]
            v = anyarg                                     # not analysed yet: assume it passes its arguments through
            return _V(v.t, v.html, v.redir, v.san, orig=v.orig)
        if self.is_console_input(nm, obj, objtxt, m_ctx):
            return _V(True, orig={m_ctx["origin"] + ("local",)})     # "local": typed by the person running the program
        if nm in SOURCE_CALLS and self.is_request(nm, obj, objtxt, m_ctx) or (nm == "getValue" and recv.t) or \
           (nm in ("getName",) and re.search(r"(?i)entry", objtxt) and re.search(r"(?i)zip|jar|tar|archive", m_ctx["types"].get(objtxt, "") + " " + objtxt)):
            return _V(True, orig={m_ctx["origin"]})
        # precise model of local lists / maps used with constant indexes and keys
        if obj is not None and obj.type == "identifier" and recv.coll is not None:
            cv = [self.const_eval(a, env) for a in arg_nodes]
            col = recv.coll
            if isinstance(col, list):
                if nm == "add" and len(vals) == 1: env[objtxt] = _V(coll=col + [vals[0]]); return CLEAN
                if nm == "remove" and len(cv) == 1 and isinstance(cv[0], int) and 0 <= cv[0] < len(col):
                    env[objtxt] = _V(coll=col[:cv[0]] + col[cv[0] + 1:]); return col[cv[0]]
                if nm == "get" and len(cv) == 1 and isinstance(cv[0], int) and 0 <= cv[0] < len(col): return col[cv[0]]
            if isinstance(col, dict):
                if nm == "put" and len(vals) == 2 and isinstance(cv[0], str): env[objtxt] = _V(coll={**col, cv[0]: vals[1]}); return CLEAN
                if nm in ("get", "getOrDefault", "getProperty") and cv and isinstance(cv[0], str) and cv[0] in col: return col[cv[0]]
            if nm in ("size", "isEmpty", "contains", "containsKey", "clear"): return CLEAN
            # any other use: forget the precise contents
            allv = list(col.values()) if isinstance(col, dict) else list(col)
            env[objtxt] = _summary(allv + ([anyarg] if anyarg.t else []))
            return _summary(allv)
        # side effects: collections / builders / setters taint their receiver
        # bean setters / getters: remember which property got user data (obj.setName(x) ... obj.getName())
        if obj is not None and obj.type == "identifier" and len(nm) > 3 and nm[3].isupper():
            if nm.startswith("set") and len(vals) == 1:
                env[objtxt + ".#" + nm[3:]] = vals[0]
                return CLEAN
            if nm.startswith("get") and (objtxt + ".#" + nm[3:]) in env:
                return env[objtxt + ".#" + nm[3:]].join(recv)
        if obj is not None and obj.type == "method_invocation" and anyarg.t and nm in ("add", "addAll", "put", "putAll", "append", "set"):
            root = obj
            while root is not None and root.type == "method_invocation": root = root.child_by_field_name("object")
            if root is not None and root.type == "identifier":
                rn = self.t(root); cur = env.get(rn, CLEAN)
                env[rn] = _V(True, cur.html or anyarg.html, cur.redir, cur.san & anyarg.san if cur.t else anyarg.san, orig=cur.orig | anyarg.orig)
        if obj is not None and obj.type == "identifier" and anyarg.t and nm in ("add", "addAll", "put", "putAll", "append", "insert", "push", "offer", "set", "setValue", "addElement", "write", "print", "println", "setProperty", "setAttribute", "addAttribute"):
            cur = env.get(objtxt, CLEAN)
            env[objtxt] = _V(True, cur.html or anyarg.html, cur.redir, cur.san & anyarg.san if cur.t else anyarg.san, orig=cur.orig | anyarg.orig)
        if nm in SANITIZERS or (nm == "getName" and "FilenameUtils" in objtxt) or (nm == "encode" and "URLEncoder" in objtxt) or (nm == "quote" and "Pattern" in objtxt):
            cats = SANITIZERS.get(nm, set()) | ({"path"} if nm == "getName" else set()) | ({"xss", "redirect"} if nm == "encode" else set()) | ({"regex"} if nm == "quote" else set())
            base = anyarg.join(recv) if obj is not None and "encoder" not in objtxt.lower() and "Utils" not in objtxt and "Encode" not in objtxt else anyarg
            return _V(base.t, False, False, base.san | cats, orig=base.orig)
        if nm in UNTAINT_CALLS or (nm == "valueOf" and re.match(r"(Integer|Long|Double|Float|Short|Boolean)$", objtxt)) or nm.startswith(("is", "has")):
            return CLEAN
        if nm in ("getFileName",) and recv.t:
            return _V(True, False, False, recv.san | {"path"}, orig=recv.orig)
        v = recv.join(anyarg) if (recv.t or anyarg.t) else CLEAN
        if nm == "format" and vals:
            v = _V(v.t, any(x.html for x in vals), v.redir, v.san, orig=v.orig)
        return _V(v.t, v.html, v.redir, v.san, orig=v.orig)

    def is_console_input(self, nm, obj, objtxt, m_ctx):
        """Text typed by the person running the program (Scanner, Console, BufferedReader on System.in, input dialog).
        Numbers (nextInt ...) are not counted: they cannot carry an injection."""
        t = m_ctx["types"].get(objtxt, "") if obj is not None and obj.type == "identifier" else ""
        if nm in ("nextLine", "next"):
            return t == "Scanner" or "new Scanner(" in objtxt.replace(" ", "")
        if nm in ("readLine", "readPassword"):
            if re.search(r"System\s*\.\s*console\s*\(\s*\)", objtxt) or t == "Console":
                return True
            return t in ("BufferedReader", "LineNumberReader") and bool(re.search(r"System\s*\.\s*in\b", self.src_text))
        if nm == "showInputDialog":
            return "JOptionPane" in objtxt or t == "JOptionPane"
        return False

    REQUEST_TYPES = {"HttpServletRequest", "ServletRequest", "HttpServletRequestWrapper", "MultipartHttpServletRequest",
                     "ServerHttpRequest", "WebRequest", "NativeWebRequest", "HttpRequest", "SeparateClassRequest", "Request"}
    def is_request(self, nm, obj, objtxt, m_ctx):
        """Request-style sources only count when called on something that is (or looks like) an HTTP request."""
        if nm in ("getOriginalFilename", "getTheParameter"):
            return True
        if obj is None:
            return False
        if obj.type == "identifier":
            t = m_ctx["types"].get(objtxt, "")
            if t: return t in self.REQUEST_TYPES or "Request" in t
        if obj.type == "method_invocation" and re.search(r"getRequest\(\)|currentRequestAttributes|getHttpServletRequest", objtxt):
            return True
        return bool(re.search(r"(?i)(^|\.)(req|request|httpRequest|servletRequest|scr|wrapper|exchange)\b", objtxt))

    # ---------------------------------------------------------------- sinks
    def sink(self, node, key, v, what):
        if v.t and key not in v.san:
            local = bool(v.orig) and all(len(o) == 3 for o in v.orig)
            if local and key == "path":
                # a file name typed by the person running the program: that person can usually open the file anyway,
                # so this is only a risk when the program has more rights than its user -> LOW (warning, does not fail)
                self.add(node, key, f"input typed by the person running the program reaches {TITLE[key]}", "LOW", origins=v.orig)
            else:
                self.add(node, key, f"untrusted input reaches {TITLE[key]}" + (f" ({what})" if what else ""), origins=v.orig)
            # remember which variables in the risky call carry the user data (used by the fix preview, autofix.py)
            env = getattr(self, "_env", None) or {}
            names = [x for x in dict.fromkeys(re.findall(r"\b[A-Za-z_]\w*\b", self.t(node))) if x in env and env[x].t and key not in env[x].san]
            f = self.findings[(self.line(node), key)]
            f["vars"] = list(dict.fromkeys(f.get("vars", []) + names))

    def check_call(self, n, nm, obj, objtxt, arg_nodes, vals, recv, env, m_ctx):
        self._env = env
        a0 = vals[0] if vals else CLEAN
        anyv = CLEAN
        for v in vals: anyv = anyv.join(v)
        low = objtxt.lower()
        base = objtxt.split(".")[-1]
        rtype = m_ctx["types"].get(objtxt, "") if obj is not None and obj.type == "identifier" else ""
        # SQL / JPA / Hibernate
        if nm in ("executeQuery", "executeUpdate", "executeLargeUpdate", "addBatch", "prepareStatement", "prepareCall", "nativeSQL") or \
           (nm == "execute" and vals and arg_nodes and not low.endswith(("executor", "service", "pool")) and "executor" not in low) or \
           (nm in ("createQuery", "createNativeQuery", "createSQLQuery")) or \
           (re.search(r"(?i)jdbc|template", objtxt) and nm in ("query", "queryForObject", "queryForList", "queryForMap", "queryForRowSet", "queryForLong", "queryForInt", "update", "batchUpdate", "execute")):
            self.sink(n, "sql", a0, self.t(arg_nodes[0])[:40] if arg_nodes else "")
        # OS command
        if (nm == "exec" and (re.search(r"(?i)runtime|getRuntime", objtxt) or rtype == "Runtime")) or nm == "command" and (re.search(r"(?i)pb|process|builder", objtxt) or rtype == "ProcessBuilder"):
            self.sink(n, "cmd", anyv, "")
        # file system
        if (nm in ("get", "of") and base in ("Paths", "Path")) or (nm in FILES_METHODS and base == "Files") or nm == "resolve" and arg_nodes or \
           nm in ("getResource", "getResourceAsStream") and arg_nodes or nm == "transferTo" and arg_nodes:
            if nm == "resolve" and not (rtype in ("Path", "File") or re.search(r"(?i)dir|path|folder|root|base|upload|tmp|temp", objtxt)):
                pass
            else:
                pv = CLEAN
                for an, v in zip(arg_nodes, vals):
                    at = m_ctx["types"].get(self.t(an), "")
                    if re.search(r"Stream|byte|Reader|Writer|Channel", at) or self.t(an) in ("in", "is", "input", "out", "os", "data", "bytes", "content"):
                        continue
                    pv = pv.join(v)
                self.sink(n, "path", pv, "")
        # HTML response
        if nm in ("print", "println", "write", "format", "printf", "append") and (re.search(r"(?i)resp\w*\.(getWriter|getOutputStream)\(\)", objtxt) or objtxt in m_ctx["resp_writers"]):
            self.sink(n, "xss", anyv, "")
        if nm in ("body", "ok") and m_ctx["web"] and anyv.html:
            self.sink(n, "xss", anyv, "")
        # LDAP / XPath
        if nm == "search" and (re.search(r"(?i)ctx|context|ldap|dir", objtxt) or re.search(r"DirContext|LdapContext|LdapTemplate|LDAPConnection", rtype)):
            self.sink(n, "ldap", anyv, "")
        if nm in ("evaluate", "compile", "selectNodes", "selectSingleNode") and (re.search(r"(?i)xp|xpath", objtxt) or rtype in ("XPath", "XPathExpression")):
            self.sink(n, "xpath", a0, "")
        # SSRF
        if nm in ("getForObject", "getForEntity", "postForObject", "postForEntity", "exchange", "headForHeaders", "put") and re.search(r"(?i)rest", objtxt) or \
           nm in ("uri",) and re.search(r"(?i)webclient|client|request", objtxt) or nm == "create" and base == "URI" and m_ctx.get("http") or \
           nm in ("openConnection", "openStream") and recv.t:
            self.sink(n, "ssrf", a0 if nm not in ("openConnection", "openStream") else recv, "")
        # open redirect
        if nm == "sendRedirect" or (nm in ("setHeader", "addHeader", "header", "add", "set") and arg_nodes and re.search(r"(?i)location|refresh", self.t(arg_nodes[0]))) or \
           nm in ("setLocation", "location") and m_ctx["web"]:
            if not (arg_nodes and re.match(r'(new\s+URI\(|URI\.create\()?\s*"/(?!/)', self.t(arg_nodes[-1]))):
                self.sink(n, "redirect", vals[-1] if vals else CLEAN, "")
        # expression injection
        if nm == "parseExpression" or (nm in ("getValue", "setValue", "parseExpression") and base == "Ognl") or nm == "createValueExpression":
            self.sink(n, "expr", a0, "")
        # regex
        if nm in ("compile", "matches") and base == "Pattern":
            self.sink(n, "regex", a0, "")
        # deserialization
        if nm in ("readObject", "readUnshared") and re.search(r"(?i)ois|objectin|in\b|input|stream", objtxt or "in"):
            pass  # handled by creation check (needs to know the stream type)
        if nm in ("fromXML",) and re.search(r"(?i)xstream", objtxt):
            self.add(n, "deser", "XStream.fromXML deserializes arbitrary classes", "HIGH" if anyv.t else "MEDIUM")
        if nm in ("load", "loadAll", "loadAs") and re.search(r"(?i)yaml", objtxt) and self.yaml_unsafe:
            self.add(n, "deser", "SnakeYAML load() without SafeConstructor", "HIGH" if anyv.t else "MEDIUM")
        if (nm == "unmarshal" or nm == "parse" and re.search(r"(?i)builder|parser|reader|sax|db\b", objtxt) and self.xml_factory) and anyv.t \
                and not m_ctx["xml_prot"]:
            unprot = frozenset(o for o in anyv.orig if o[:2] not in self.xml_prot_methods)
            if unprot: self.sink(n, "xxe_t", _V(True, orig=unprot), "")
        if nm in ("readValue", "readTree", "convertValue") and anyv.t and self.default_typing:
            self.sink(n, "deser", anyv, "")
        if nm in ("enableDefaultTyping", "activateDefaultTyping", "enableDefaultTypingAsProperty"):
            self.add(n, "deser", "Jackson default typing lets JSON choose classes to create", "MEDIUM")
        if nm in ("parseObject", "parse") and base in ("JSON", "JSONObject") and any("SupportAutoType" in self.t(a) for a in arg_nodes):
            self.add(n, "deser", "fastjson autoType enabled", "HIGH")
        # weak crypto / hashing / TLS
        if nm == "getInstance" and arg_nodes:
            cv = self.const_eval(arg_nodes[0], env)
            lit = cv if isinstance(cv, str) else self.t(arg_nodes[0]).strip('"')
            up = lit.upper()
            from_config = not (arg_nodes[0].type == "string_literal")
            if base == "Cipher" and re.match(r"(DES|DESEDE|RC2|RC4|ARCFOUR|BLOWFISH)\b", up):
                self.add(n, "cipher", f"weak cipher {lit}" + (" (default value)" if from_config else ""), "MEDIUM")
            elif base == "Cipher" and ("/ECB/" in up or up == "AES"):
                self.add(n, "cipher", f"ECB mode in {lit}" + (" (default value)" if from_config else ""), "LOW" if from_config else "MEDIUM")
            if base == "MessageDigest" and up in ("MD5", "SHA-1", "SHA1", "MD2", "MD4"):
                self.add(n, "hash", f"weak hash {lit}" + (" used for a secret" if m_ctx["secret_ctx"] else ""),
                         "MEDIUM" if m_ctx["secret_ctx"] else "LOW")
            if base == "SSLContext" and up in ("SSL", "SSLV3", "TLSV1", "TLSV1.1"):
                self.add(n, "tls", f"outdated protocol {lit}", "MEDIUM")
        if nm in ("setHostnameVerifier", "setDefaultHostnameVerifier", "setSSLHostnameVerifier") and arg_nodes and \
           re.search(r"ALLOW_ALL|NoopHostnameVerifier|->\s*true|return\s+true", self.t(arg_nodes[0])):
            self.add(n, "tls", "host name verification switched off", "HIGH")
        # cookies / CSRF
        if nm == "setSecure" and arg_nodes and self.t(arg_nodes[0]) == "false":
            self.add(n, "cookie", "cookie sent without the Secure flag", "MEDIUM")
        if nm == "disable" and obj is not None and re.search(r"csrf\(\)", objtxt) or nm == "csrf" and arg_nodes and "disable" in self.t(arg_nodes[0]):
            self.add(n, "csrf", "CSRF protection disabled", "MEDIUM")

    def check_creation(self, n, tname, args, vals, env, m_ctx):
        anyv = CLEAN
        for v in vals: anyv = anyv.join(v)
        if tname in FILE_CLASSES:
            self.sink(n, "path", anyv, "")
        elif tname == "ResponseEntity":
            if vals and vals[0].html and m_ctx["web"]: self.sink(n, "xss", vals[0], "")
            if vals and vals[0].redir: self.sink(n, "redirect", vals[0], "")
            if args is not None and re.search(r"FOUND|MOVED_PERMANENTLY|SEE_OTHER|TEMPORARY_REDIRECT|PERMANENT_REDIRECT|30[1278]", self.t(args)):
                for v in vals: self.sink(n, "redirect", v, "")
        elif tname in ("ProcessBuilder",):
            self.sink(n, "cmd", anyv, "")
        elif tname in ("HttpGet", "HttpPost", "HttpPut", "HttpDelete", "HttpHead", "Socket"):
            if m_ctx["web"] or m_ctx["has_source"]:
                self.sink(n, "ssrf", anyv, "")
        elif tname in ("ObjectInputStream", "XMLDecoder"):
            if not m_ctx.get("ois_filtered"):
                self.add(n, "deser", f"{tname} reads objects of any class" + (" from user input" if anyv.t else ""), "HIGH" if anyv.t else "MEDIUM")
        elif tname == "Yaml" and not (args and "SafeConstructor" in self.t(args)):
            m_ctx["yaml_unsafe"] = True
        elif tname == "Cookie":
            m_ctx.setdefault("cookies", []).append(n)
        elif tname in ("Random",) and m_ctx["secret_ctx"] and "Secure" not in self.t(n.child_by_field_name("type")):
            self.add(n, "random", "predictable java.util.Random used for a secret value", "MEDIUM")

    # ---------------------------------------------------------------- statements
    def assign(self, n, env, m_ctx):
        left = n.child_by_field_name("left"); right = n.child_by_field_name("right")
        op = self.t(n.child_by_field_name("operator")) if n.child_by_field_name("operator") is not None else "="
        v = self.ev(right, env, m_ctx)
        if left.type == "identifier":
            nm = self.t(left)
            if nm in env or nm not in self.fields:
                env[nm] = env.get(nm, CLEAN).join(v) if op == "+=" else v
            else:
                self.fields[nm] = self.fields[nm].join(v)
        elif left.type == "field_access":
            obj = left.child_by_field_name("object"); fld = self.t(left.child_by_field_name("field"))
            if obj is not None and obj.type == "this":
                self.fields[fld] = self.fields.get(fld, CLEAN).join(v)
            elif obj is not None and obj.type == "identifier" and v.t:
                env[self.t(obj)] = env.get(self.t(obj), CLEAN).join(v)
        elif left.type == "array_access":
            arr = left.child_by_field_name("array")
            if arr is not None and arr.type == "identifier" and v.t:
                env[self.t(arr)] = env.get(self.t(arr), CLEAN).join(v)

    def join_env(self, a, b):
        out = dict(a)
        for k, v in b.items(): out[k] = out[k].join(v) if k in out else v
        return out

    def block(self, n, env, m_ctx):
        for s in n.named_children: self.stmt(s, env, m_ctx)

    def stmt(self, s, env, m_ctx):
        ty = s.type
        if ty == "local_variable_declaration":
            tnode = s.child_by_field_name("type")
            numeric = tnode is not None and self.t(tnode) in NUMERIC_TYPES
            for d in s.named_children:
                if d.type == "variable_declarator":
                    nm = self.t(d.child_by_field_name("name")); val = d.child_by_field_name("value")
                    if tnode is not None: m_ctx["types"][nm] = self.t(tnode).split("<")[0].split(".")[-1]
                    if val is not None and re.search(r"(?i)resp\w*\.(getWriter|getOutputStream)\(\)", self.t(val)): m_ctx["resp_writers"].add(nm)
                    v = self.ev(val, env, m_ctx) if val is not None else CLEAN
                    c = self.const_eval(val, env) if val is not None else None
                    if c is not None and not v.t: v = _V(v.t, v.html, v.redir, v.san, c, v.coll, orig=v.orig)
                    env[nm] = _V(const=v.const) if numeric else v
        elif ty == "expression_statement":
            for c in s.named_children:
                if c.type == "switch_expression": self.stmt(c, env, m_ctx)
                else: self.ev(c, env, m_ctx)
        elif ty == "if_statement":
            cond = s.child_by_field_name("condition")
            c = self.const_eval(cond, env)
            self.ev(cond, env, m_ctx)
            cons, alt = s.child_by_field_name("consequence"), s.child_by_field_name("alternative")
            checked, negative = self.validation(cond, env)
            if checked and c is None:
                # input validation:  if (!valid(x)) return/throw;  ->  x is validated after the if
                #                    if (valid(x)) { use(x) }      ->  x is validated inside the branch
                guard = self.ends_abruptly(cons)
                if negative and guard and alt is None:
                    e1 = dict(env); self.stmt(cons, e1, m_ctx)
                    for nm in checked: env[nm] = _V(env[nm].t, env[nm].html, env[nm].redir, env[nm].san | VALIDATED, orig=env[nm].orig)
                    return
                if not negative:
                    e1 = dict(env)
                    for nm in checked: e1[nm] = _V(e1[nm].t, e1[nm].html, e1[nm].redir, e1[nm].san | VALIDATED, orig=e1[nm].orig)
                    self.stmt(cons, e1, m_ctx)
                    e2 = dict(env)
                    if alt is not None: self.stmt(alt, e2, m_ctx)
                    env.clear(); env.update(self.join_env(e1, e2))
                    return
            if c is True:
                self.stmt(cons, env, m_ctx)
            elif c is False:
                if alt is not None: self.stmt(alt, env, m_ctx)
            else:
                e1 = dict(env); self.stmt(cons, e1, m_ctx)
                e2 = dict(env)
                if alt is not None: self.stmt(alt, e2, m_ctx)
                env.clear(); env.update(self.join_env(e1, e2))
        elif ty in ("block", "constructor_body"):
            self.block(s, env, m_ctx)
        elif ty in ("while_statement", "do_statement", "for_statement"):
            for c in s.named_children:
                if c.type in ("local_variable_declaration",): self.stmt(c, env, m_ctx)
            for _ in range(2):
                e1 = dict(env)
                body = s.child_by_field_name("body")
                for c in s.named_children:
                    if c is not body and c.type not in ("local_variable_declaration", "block"): self.ev(c, e1, m_ctx)
                if body is not None: self.stmt(body, e1, m_ctx)
                env.update(self.join_env(env, e1))
        elif ty == "enhanced_for_statement":
            it = self.ev(s.child_by_field_name("value"), env, m_ctx)
            nm = self.t(s.child_by_field_name("name"))
            for _ in range(2):
                e1 = dict(env); e1[nm] = it
                self.stmt(s.child_by_field_name("body"), e1, m_ctx)
                env.update(self.join_env(env, e1))
        elif ty == "switch_expression" or ty == "switch_statement":
            cond = s.child_by_field_name("condition"); cv = self.const_eval(cond, env) if cond is not None else None
            body = s.child_by_field_name("body")
            if body is None: return
            groups = [g for g in body.named_children if g.type in ("switch_block_statement_group", "switch_rule")]
            chosen = None
            if cv is not None:
                for i, g in enumerate(groups):
                    labels = [c for c in g.named_children if c.type == "switch_label"]
                    for lab in labels:
                        lt = self.t(lab)
                        vals = [self.const_eval(x, env) for x in lab.named_children]
                        if cv in vals: chosen = i
                    if chosen is not None: break
                if chosen is None:
                    chosen = next((i for i, g in enumerate(groups) if any(self.t(c).startswith("default") for c in g.named_children if c.type == "switch_label")), None)
            if chosen is not None:
                for g in groups[chosen:]:                      # fall-through until break
                    stop = False
                    for c in g.named_children:
                        if c.type == "switch_label": continue
                        if c.type == "break_statement": stop = True; break
                        self.stmt(c, env, m_ctx)
                    if stop or g.type == "switch_rule": break
            else:
                acc = dict(env)
                for g in groups:
                    e1 = dict(env)
                    for c in g.named_children:
                        if c.type != "switch_label": self.stmt(c, e1, m_ctx)
                    acc = self.join_env(acc, e1)
                env.clear(); env.update(acc)
        elif ty in ("try_statement", "try_with_resources_statement"):
            for c in s.named_children:
                if c.type == "resource_specification":
                    for r in c.named_children:
                        if r.type == "resource":
                            nm = r.child_by_field_name("name"); val = r.child_by_field_name("value")
                            if nm is not None:
                                env[self.t(nm)] = self.ev(val, env, m_ctx)
                                rt = r.child_by_field_name("type")
                                if rt is not None: m_ctx["types"][self.t(nm)] = self.t(rt).split("<")[0].split(".")[-1]
                elif c.type == "block": self.block(c, env, m_ctx)
                elif c.type == "catch_clause":
                    b = c.child_by_field_name("body")
                    if b is not None: e1 = dict(env); self.block(b, e1, m_ctx); env.update(self.join_env(env, e1))
                elif c.type == "finally_clause":
                    for b in c.named_children: self.stmt(b, env, m_ctx)
        elif ty == "return_statement":
            if s.named_children:
                v = self.ev(s.named_children[0], env, m_ctx)
                m_ctx["ret"] = m_ctx["ret"].join(v)
                if m_ctx["web"] and v.t:
                    if v.html and "xss" not in v.san: self.add(s, "xss", "untrusted input reaches " + TITLE["xss"] + " (returned HTML)", origins=v.orig)
                    if v.redir and "redirect" not in v.san: self.add(s, "redirect", "untrusted input reaches " + TITLE["redirect"], origins=v.orig)
        elif ty in ("throw_statement", "synchronized_statement", "labeled_statement", "yield_statement", "assert_statement"):
            for c in s.named_children:
                if c.type == "block": self.block(c, env, m_ctx)
                else: self.ev(c, env, m_ctx)
        elif ty in ("local_class_declaration", "class_declaration"):
            pass

    VALIDATORS = re.compile(r"(?i)^(matches|isValid\w*|validate\w*|isAlphanumeric\w*|isNumeric\w*|isDigits|isAlpha|isInetAddress|"
                            r"isSafe\w*|isAllowed\w*|isPermitted\w*|isWhitelisted\w*|isAllowListed\w*|isTrusted\w*|check\w*)$")
    def validation(self, cond, env):
        """Tainted variables checked by a validation call in an if condition, and whether the check is negated."""
        if cond is None: return set(), False
        text = self.t(cond).strip()
        inner = text[1:-1].strip() if text.startswith("(") and text.endswith(")") else text
        negative = inner.startswith("!") or "== false" in inner or re.search(r"\bnot\b", inner) is not None
        checked = set()
        stack = [cond]
        while stack:
            x = stack.pop()
            if x.type == "method_invocation":
                nm = self.t(x.child_by_field_name("name")); obj = x.child_by_field_name("object")
                objtxt = self.t(obj) if obj is not None else ""
                is_val = bool(self.VALIDATORS.match(nm)) or (nm in ("contains", "containsKey") and re.search(r"(?i)allow|white|valid|permit|accept|safe|trust", objtxt)) \
                         or (nm == "startsWith" and re.search(r"(?i)canonical|normaliz|real", self.t(x)))
                if is_val:
                    for idn in self._idents(x):
                        if idn in env and env[idn].t: checked.add(idn)
            stack.extend(x.named_children)
        return checked, negative

    def _idents(self, n):
        out, stack = set(), [n]
        while stack:
            x = stack.pop()
            if x.type == "identifier": out.add(self.t(x))
            stack.extend(x.named_children)
        return out

    def ends_abruptly(self, n):
        if n is None: return False
        if n.type in ("return_statement", "throw_statement", "continue_statement", "break_statement"): return True
        if n.type == "block" and n.named_children: return self.ends_abruptly(n.named_children[-1])
        return False

    # ---------------------------------------------------------------- per method
    def run_method(self, m):
        k = (self.name,) + self.key(m)
        anns = self.annotations(m)
        web = bool(anns & WEB_METHOD_ANN) or any(a.endswith("Mapping") for a in anns) or (self.enclosing_class_is_web(m) and "public" in self.t(m)[:200])
        name = self.t(m.child_by_field_name("name")) if m.child_by_field_name("name") is not None else "<init>"
        body = m.child_by_field_name("body")
        src_text = self.t(body) if body is not None else ""
        rtype_node = m.child_by_field_name("type")
        rtxt = self.t(rtype_node).replace(" ", "") if rtype_node is not None else ""
        m_ctx = {"web": web, "name": name, "ret": CLEAN, "types": {}, "resp_writers": set(), "origin": (self.name, self.line(m)),
                 "raw_text": rtxt in ("String", "ResponseEntity<String>", "ResponseEntity<?>", "Object", "CharSequence", "Response") or "text/html" in self.t(m)[:400], "has_source": bool(re.search(r"\b(%s)\(" % "|".join(SOURCE_CALLS), src_text)) or bool(CONSOLE_SOURCE.search(src_text)) or web,
                 "secret_ctx": bool(SECRET_WORDS.search(name + " " + src_text)),
                 "ois_filtered": bool(re.search(r"resolveClass|setObjectInputFilter|ValidatingObjectInputStream|accept\(", src_text)),
                 "http": bool(re.search(r"HttpClient|HttpRequest|RestTemplate|WebClient|openConnection|openStream", src_text)),
                 "xml_prot": bool(re.search(r"disallow-doctype-decl|ACCESS_EXTERNAL_DTD|SUPPORT_DTD|external-general-entities|IS_SUPPORTING_EXTERNAL_ENTITIES", src_text))}
        if m_ctx["xml_prot"]: self.xml_prot_methods.add(m_ctx["origin"])
        env = {}
        params = m.child_by_field_name("parameters")
        idx = 0
        if params is not None:
            for p in params.named_children:
                if p.type not in ("formal_parameter", "spread_parameter"): continue
                pn = p.child_by_field_name("name"); pt = p.child_by_field_name("type")
                if pn is None:
                    pn = next((c for c in p.named_children if c.type == "variable_declarator"), None)
                    pn = pn.child_by_field_name("name") if pn is not None else None
                ptxt = self.t(pt) if pt is not None else ""
                own = bool(self.annotations(p) & WEB_PARAM_ANN) or (web and ptxt.split("<")[0].split(".")[-1] in TAINTED_TYPES)
                passed = self.param_taint.get(k, {}).get(idx)
                tainted = own or passed is not None
                if web and not (self.annotations(p)) and ptxt in ("String", "String[]") :
                    own = tainted = True  # plain String parameters of a request handler are bound from the request
                local_arg = name == "main" and ptxt.replace(" ", "") in ("String[]", "String...") and "static" in self.t(m)[:self.t(m).find("main")]
                if local_arg:
                    own = tainted = True  # command-line arguments
                if ptxt.split("<")[0] in NUMERIC_TYPES: tainted = False
                if pn is not None:
                    orig = ({m_ctx["origin"] + (("local",) if local_arg else ())} if own else set()) | set(passed or ())
                    env[self.t(pn)] = _V(t=tainted, orig=orig); m_ctx["types"][self.t(pn)] = ptxt.split("<")[0].split(".")[-1]
                idx += 1
        if body is not None:
            self.stmt(body, env, m_ctx)
        # summary: does the return value carry taint (from a source) or pass a tainted parameter through?
        r = m_ctx["ret"]
        prev = self.ret_taint.get(k)
        self.ret_taint[k] = r if prev is None else prev.join(r)
        # Cookie created without setSecure(true)
        for c in m_ctx.get("cookies", []):
            if "setSecure(true)" not in src_text.replace(" ", ""):
                self.add(c, "cookie", "cookie created without the Secure flag", "LOW")

    def config_checks(self):
        text = self.src.decode("utf-8", "replace")
        # XXE: XML parser factories without DTDs / external entities switched off
        prot_rx = (r"disallow-doctype-decl|FEATURE_SECURE_PROCESSING|ACCESS_EXTERNAL_DTD|ACCESS_EXTERNAL_SCHEMA|external-general-entities|"
                   r"setExpandEntityReferences\(\s*false|IS_SUPPORTING_EXTERNAL_ENTITIES|SUPPORT_DTD|load-external-dtd")
        for m in re.finditer(r"(?:(\w+)\s*=\s*)?\b(DocumentBuilderFactory|SAXParserFactory|XMLInputFactory|TransformerFactory|SchemaFactory|XMLReaderFactory|SAXTransformerFactory)\.(newInstance|newFactory|newDefaultInstance|createXMLReader)\s*\(|new\s+(SAXReader|SAXBuilder)\s*\(", text):
            var = m.group(1)
            # look for a protective setting on the same variable in the next 40 lines, or anywhere if not assigned
            window = text[m.start(): m.start() + 4000]
            if var:
                protected = re.search(r"\b%s\s*\.\s*(setFeature|setProperty|setAttribute|setExpandEntityReferences|setXIncludeAware)\s*\([^;]*(%s)" % (re.escape(var), prot_rx), window)
            else:
                protected = re.search(prot_rx, window[:600])
            if not protected:
                ln = text.count("\n", 0, m.start()) + 1
                k = (ln, "xxe")
                if k not in self.findings:
                    self.findings[k] = {"line": ln, "finding": "XML parser allows external entities (XXE)", "fix": FIX["xxe"], "severity": "MEDIUM", "cwe": CWE["xxe"], "type": "xxe"}
        # trust-all TrustManager: checkServerTrusted with an empty body
        for m in re.finditer(r"void\s+checkServerTrusted\s*\([^)]*\)\s*(throws[^{]*)?\{\s*\}", text):
            ln = text.count("\n", 0, m.start()) + 1
            self.findings[(ln, "tls")] = {"line": ln, "finding": "TrustManager accepts every certificate", "fix": FIX["tls"], "severity": "HIGH", "cwe": CWE["tls"], "type": "tls"}
        for m in re.finditer(r"boolean\s+verify\s*\(\s*String\s+\w+\s*,\s*SSLSession\s+\w+\s*\)\s*\{\s*return\s+true\s*;\s*\}", text):
            ln = text.count("\n", 0, m.start()) + 1
            self.findings[(ln, "tls")] = {"line": ln, "finding": "HostnameVerifier accepts every host", "fix": FIX["tls"], "severity": "HIGH", "cwe": CWE["tls"], "type": "tls"}
        # hard-coded credentials: a secret-named variable or field set to a non-trivial string literal
        for m in re.finditer(r'\b(?:String|char\[\])\s+(\w+)\s*=\s*"([^"]{6,})"\s*;', text):
            nm, val = m.group(1), m.group(2)
            if not (re.search(r"[Pp]assword|PASSWORD|[Pp]asswd|[Ss]ecret|SECRET|[Aa]pi[Kk]ey|API_KEY|[Pp]rivate[Kk]ey|[Aa]ccess[Tt]oken|ACCESS_TOKEN", nm)
                    or _name_words(nm) & {"pass", "pwd", "passwd", "passphrase", "pw"}):
                continue
            if " " in val and re.fullmatch(r"[A-Za-z ,.:;!?'()-]+", val):
                continue                     # a sentence ("Invalid password"), i.e. a message, not a secret
            if re.fullmatch(r"[a-z_.\-]+|[A-Z_.\-]+|\$\{.*\}|.*(%s|\{\d\}).*" % "%s", val) or val.lower().replace("_", "").replace("-", "") in nm.lower().replace("_", ""):
                continue                     # looks like a property / parameter name or a message, not a secret
            ln = text.count("\n", 0, m.start()) + 1
            self.findings[(ln, "secret")] = {"line": ln, "finding": f"hard-coded secret in {nm}", "fix": FIX["secret"], "severity": "MEDIUM", "cwe": CWE["secret"], "type": "secret"}
        for m in re.finditer(r'getConnection\s*\([^;]*?,\s*"[^"]*"\s*,\s*"([^"]+)"\s*\)', text):
            ln = text.count("\n", 0, m.start()) + 1
            self.findings[(ln, "secret")] = {"line": ln, "finding": "hard-coded database password", "fix": FIX["secret"], "severity": "MEDIUM", "cwe": CWE["secret"], "type": "secret"}
        # Math.random / new Random used to build a secret value
        for m in self.methods:
            body = m.child_by_field_name("body")
            if body is None: continue
            bt = self.t(body); nm = self.t(m.child_by_field_name("name")) if m.child_by_field_name("name") is not None else ""
            bt = re.sub(r'"(?:[^"\\\n]|\\.)*"', lambda q: '"' + " " * (len(q.group(0)) - 2) + '"', bt)   # text inside strings is not code
            wm = re.search(r"Math\.random\(|new\s+(?:java\.util\.)?Random\s*\(|ThreadLocalRandom\.current|RandomStringUtils\.random", bt)
            if wm and SECRET_WORDS.search(nm + " " + bt):
                ln = self.line(body) + bt.count("\n", 0, wm.start())
                self.findings.setdefault((ln, "random"), {"line": ln, "finding": "predictable random number used for a secret value", "fix": FIX["random"], "severity": "MEDIUM", "cwe": CWE["random"], "type": "random"})
        weak_vars = set(re.findall(r"(?<![\w.])(?:java\.util\.)?Random\s+(\w+)\s*=", text))
        weak = r"Math\.random\(|(?<!Secure)\bRandom\(\)|ThreadLocalRandom|RandomStringUtils\.random"
        if weak_vars: weak += r"|\b(?:%s)\.next" % "|".join(map(re.escape, weak_vars))
        code_text = re.sub(r'"(?:[^"\\\n]|\\.)*"', lambda q: '"' + " " * (len(q.group(0)) - 2) + '"', text)
        for m in re.finditer(r"(\w*(?:token|Token|TOKEN|password|Password|secret|Secret|otp|Otp|OTP|nonce|Nonce|salt|Salt|sessionId|SessionId|resetCode|captcha|rememberMe|RememberMe)\w*)\s*=\s*[^;]*(%s)" % weak, code_text):
            ln = text.count("\n", 0, m.start()) + 1
            self.findings[(ln, "random")] = {"line": ln, "finding": f"predictable random number used for {m.group(1)}", "fix": FIX["random"], "severity": "MEDIUM", "cwe": CWE["random"], "type": "random"}

    def one_round(self):
        self.findings = {}
        for m in self.methods:
            try:
                self.run_method(m)
            except RecursionError:
                pass

    def analyse(self):
        for rnd in range(4):
            before = (repr(sorted((k, sorted((i, sorted(o)) for i, o in v.items())) for k, v in self.param_taint.items())),
                      repr(sorted((k, v.t, sorted(v.orig)) for k, v in self.ret_taint.items())), repr(sorted((k, v.t) for k, v in self.fields.items())))
            last = rnd == 3
            self.findings = {}
            for m in self.methods:
                try:
                    self.run_method(m)
                except RecursionError:
                    pass
            after = (repr(sorted((k, sorted((i, sorted(o)) for i, o in v.items())) for k, v in self.param_taint.items())),
                     repr(sorted((k, v.t, sorted(v.orig)) for k, v in self.ret_taint.items())), repr(sorted((k, v.t) for k, v in self.fields.items())))
            if before == after and rnd > 0:
                break
        self.config_checks()
        return sorted(self.findings.values(), key=lambda f: (f["line"], f["type"]))


def analyse(source):
    """Findings for one Java source file (list of dicts with line, finding, fix, severity, cwe, type)."""
    try:
        return FileAnalysis(source).analyse()
    except Exception:
        return []


def analyse_project(sources, rounds=4):
    """sources: list of (name, java text). Analyses all files together so that untrusted input is followed
    into methods of other files (controller -> service -> helper). Returns {name: findings}."""
    shared = Shared()
    files = []
    for name, src in sources:
        try:
            files.append((name, FileAnalysis(src, shared, name)))
        except Exception:
            files.append((name, None))
    def state():
        return (repr(sorted((k, sorted((i, sorted(o)) for i, o in v.items())) for k, v in shared.param_taint.items())), repr(sorted((k, v.t, sorted(v.orig)) for k, v in shared.ret_taint.items())))
    for rnd in range(rounds):
        before = state()
        for _, fa in files:
            if fa is not None:
                try: fa.one_round()
                except Exception: pass
        if before == state() and rnd > 0:
            break
    out = {}
    for name, fa in files:
        if fa is None: out[name] = []; continue
        try:
            fa.config_checks()
            out[name] = sorted(fa.findings.values(), key=lambda f: (f["line"], f["type"]))
        except Exception:
            out[name] = []
    return out
