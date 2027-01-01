# Usage: python realworld/eval_syntax_repair.py <gson folder> <WebGoat folder>
# Breaks real, valid Java files in one place (deletes a ; ) } or swaps two letters of a keyword) and checks the repair.
import sys, os, glob, random, re, collections, json
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
import errorfix as E, syntax
random.seed(7)
files = [open(p).read() for p in sorted(glob.glob(os.path.join(sys.argv[1], 'gson/src/main/java/**/*.java'), recursive=True))]
files += [open(p).read() for p in sorted(glob.glob(os.path.join(sys.argv[2], 'src/main/java/**/*.java'), recursive=True))[:150]]
files = [f for f in files if not syntax._PARSER.parse(f.encode()).root_node.has_error and 'module ' not in f[:300]]
KW = ["public", "private", "return", "static", "void", "class", "final", "new", "while", "import"]
res = collections.defaultdict(collections.Counter)
def strip_comments(t): return re.sub(r'/\*.*?\*/|//[^\n]*', '', t, flags=re.S)
for trial in range(600):
    src = random.choice(files)
    kind = random.choice([";", ")", "}", "kw"])
    code_mask = list(src)
    # positions of the character outside strings/comments
    masked = re.sub(r'"(?:[^"\\\n]|\\.)*"|/\*.*?\*/|//[^\n]*', lambda m: ' ' * len(m.group(0)), src, flags=re.S)
    if kind == "kw":
        spots = [(m.start(), m.group(0)) for m in re.finditer(r'\b(%s)\b' % '|'.join(KW), masked)]
        if not spots: continue
        pos, w = random.choice(spots)
        i = random.randrange(len(w) - 1)
        bad = w[:i] + w[i + 1] + w[i] + w[i + 2:]          # swap two letters (pubilc, retrun ...)
        mutated = src[:pos] + bad + src[pos + len(w):]
    else:
        spots = [i for i, c in enumerate(masked) if c == kind]
        if not spots: continue
        pos = random.choice(spots); mutated = src[:pos] + src[pos + 1:]
    if not syntax._PARSER.parse(mutated.encode()).root_node.has_error:
        res[kind]["still valid (not a syntax error)"] += 1; continue
    fixed, notes, ok = E.repair_syntax(mutated)
    res[kind]["total"] += 1
    if fixed == src: res[kind]["restored exactly"] += 1
    elif ok and re.sub(r'\s', '', strip_comments(fixed)) == re.sub(r'\s', '', strip_comments(src)): res[kind]["restored (only spacing differs)"] += 1
    elif ok: res[kind]["valid syntax, different from original"] += 1
    else: res[kind]["not fixed (left for the user)"] += 1
tot = collections.Counter()
for k, c in res.items():
    print(k, dict(c)); tot.update(c)
print("ALL", dict(tot))
json.dump({"broken_files": tot["total"], "per_type": {k: dict(v) for k, v in res.items()}, "all": dict(tot)},
          open(os.path.join(os.path.dirname(os.path.abspath(__file__)), "syntax_repair_results.json"), "w"), indent=1)
