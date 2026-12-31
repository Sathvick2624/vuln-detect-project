"""
features.py - shared feature code for Project 237.

Used by extract_features.py (builds the feature table), train_models.py (training)
and devsecops_scan.py (scanning new code), so all three see a file the same way.
"""
import re

# ---------------------------------------------------------------- cleaning
def clean(src):
    """Remove comments, package/import lines and the servlet URL annotation.
    In the OWASP Benchmark the URL spells out the vulnerability category
    (e.g. /sqli-00/BenchmarkTest00008), which would leak the answer to the model."""
    src = re.sub(r"/\*.*?\*/", " ", src, flags=re.S)
    src = re.sub(r"//[^\n]*", " ", src)
    src = re.sub(r"@WebServlet\([^)]*\)", " ", src)
    src = re.sub(r"^\s*(package|import)\s+[^\n]*", " ", src, flags=re.M)
    return src

# ---------------------------------------------------------------- hand-crafted features
# (group, feature name, regular expression). Each feature = number of matches in the file.
PATTERNS = [
 # untrusted input sources
 ("source", "src_getParameter",       r"\bgetParameter\("),
 ("source", "src_getParameterValues", r"\bgetParameterValues\("),
 ("source", "src_getHeader",          r"\bgetHeaders?\("),
 ("source", "src_getCookies",         r"\bgetCookies\("),
 ("source", "src_getQueryString",     r"\bgetQueryString\("),
 ("source", "src_getTheValue",        r"\bgetTheValue\("),
 ("source", "src_getInputStream",     r"\bgetInputStream\(|\bgetReader\("),
 # dangerous sinks
 ("sink", "sink_sql_execute",         r"\.(execute|executeQuery|executeUpdate|executeBatch|queryForObject|queryForRowSet|query)\("),
 ("sink", "sink_sql_prepareStatement",r"\bprepareStatement\("),
 ("sink", "sink_cmd_exec",            r"\.exec\(|\bProcessBuilder\b"),
 ("sink", "sink_file_access",         r"\bnew\s+(java\.io\.)?(File|FileInputStream|FileOutputStream|FileReader|FileWriter)\b"),
 ("sink", "sink_html_write",          r"getWriter\(\)\s*\.\s*(print|println|write|format|printf)\(|\.getWriter\(\)"),
 ("sink", "sink_html_format",         r"\.format\(|\.printf\("),
 ("sink", "sink_cookie_add",          r"\baddCookie\("),
 ("sink", "sink_session_store",       r"\bsetAttribute\(|\bputValue\("),
 ("sink", "sink_xpath",               r"\bXPath\b|\.evaluate\(|\.compile\("),
 ("sink", "sink_ldap",                r"\bDirContext\b|\bLdapContext\b|\.search\("),
 ("sink", "sink_cipher",              r"\bCipher\.getInstance\("),
 ("sink", "sink_digest",              r"\bMessageDigest\.getInstance\("),
 ("sink", "sink_weak_random",         r"\bMath\.random\(|\bnew\s+(java\.util\.)?Random\b|\bThreadLocalRandom\b"),
 ("sink", "sink_secure_random",       r"\bSecureRandom\b"),
 # weak / strong algorithm literals
 ("crypto", "alg_DES",                r"\"DES[/\"]"),
 ("crypto", "alg_AES",                r"\"AES[/\"]"),
 ("crypto", "alg_MD5",                r"\"MD5\""),
 ("crypto", "alg_SHA1",               r"\"SHA-?1\""),
 ("crypto", "alg_SHA256_512",         r"\"SHA-?(256|384|512)\""),
 ("crypto", "alg_ECB_mode",           r"/ECB/"),
 ("crypto", "alg_properties_driven",  r"\bgetProperty\("),
 # protection / sanitisation
 ("guard", "guard_prepared_param",    r"\bset(String|Int|Long|Object)\("),
 ("guard", "guard_sql_placeholder",   r"\"[^\"]*\?[^\"]*\""),
 ("guard", "guard_encode_html",       r"\bencodeForHTML\(|\bescapeHtml|\bStringEscapeUtils\b|\bESAPI\b"),
 ("guard", "guard_secure_cookie",     r"\bsetSecure\(\s*true\s*\)"),
 ("guard", "guard_insecure_cookie",   r"\bsetSecure\(\s*false\s*\)"),
 ("guard", "guard_url_decode",        r"\bURLDecoder\.decode\("),
 ("guard", "guard_replace",           r"\.replace(All)?\("),
 ("guard", "guard_base64",            r"\bBase64\b|\bencodeBase64|\bdecodeBase64"),
 # data-flow "plumbing" that decides whether the tainted value really reaches the sink
 ("flow", "flow_helper_thing",        r"\bThingFactory\b|\bThingInterface\b|\.doSomething\("),
 ("flow", "flow_list_remove",         r"\.(remove|get)\(\s*\d\s*\)"),
 ("flow", "flow_map_put_get",         r"\.(put|get)\(\"[A-Za-z]+\""),
 ("flow", "flow_switch",              r"\bswitch\s*\("),
 ("flow", "flow_ternary",             r"\?[^?:\n]*:[^\n]*;"),
 ("flow", "flow_if",                  r"\bif\s*\("),
 ("flow", "flow_else",                r"\belse\b"),
 ("flow", "flow_const_arith_cond",    r"\(\s*\d+\s*[*+\-]\s*\d+\s*\)\s*[-+*]?\s*\w*\s*[<>]=?\s*\d+"),
 ("flow", "flow_string_concat",       r"\"\s*\+\s*\w|\w\s*\+\s*\""),
 ("flow", "flow_stringbuilder",       r"\bStringBuilder\b|\bStringBuffer\b"),
 ("flow", "flow_try_catch",           r"\btry\s*\{|\bcatch\s*\("),
 ("flow", "flow_response_header",     r"\bsetHeader\(|\baddHeader\("),
]
_COMPILED = [(g, n, re.compile(rx)) for g, n, rx in PATTERNS]
SIZE_FEATURES = ["size_lines", "size_chars", "size_methods"]
# Data-flow (taint) features from dataflow.py: does user input really reach a risky call?
# Set USE_DATAFLOW=0 in the environment to train the original version without them (for comparison).
import os as _os
import dataflow as _DF
USE_DATAFLOW = _os.environ.get("USE_DATAFLOW", "1") != "0"
DATAFLOW_FEATURES = list(_DF.DF_FEATURES) if USE_DATAFLOW else []
HAND_FEATURES = [n for _, n, _ in PATTERNS] + SIZE_FEATURES + DATAFLOW_FEATURES
GROUP_OF = {n: g for g, n, _ in PATTERNS}
GROUP_OF.update({n: "size" for n in SIZE_FEATURES})
GROUP_OF.update({n: "dataflow" for n in DATAFLOW_FEATURES})

def hand_features(cleaned):
    """dict: feature name -> value for one cleaned source file."""
    r = {n: len(rx.findall(cleaned)) for _, n, rx in _COMPILED}
    r["size_lines"] = sum(1 for l in cleaned.splitlines() if l.strip())
    r["size_chars"] = len(cleaned)
    r["size_methods"] = len(re.findall(r"\b(public|private|protected)\s+[\w<>\[\]]+\s+\w+\s*\(", cleaned))
    if USE_DATAFLOW:
        r.update(_DF.analyse(cleaned)[0])
    return r

# ---------------------------------------------------------------- tokens for TF-IDF
def code_tokens(cleaned):
    """Identifiers and API names. String contents are masked so literals do not act as tokens."""
    s = re.sub(r"\"[^\"\n]*\"", " STR ", cleaned)
    return re.findall(r"[A-Za-z_][A-Za-z0-9_]*", s)

TFIDF_ARGS = dict(tokenizer=code_tokens, lowercase=False, token_pattern=None,
                  min_df=5, max_df=0.95, sublinear_tf=True, max_features=800)

def read_java(path):
    with open(path, encoding="utf-8", errors="ignore") as f:
        return f.read()
