# Usage: python realworld/eval_autofix.py <path-to-BenchmarkJava>   (run from the project folder)
# Apply all automatic fixes to every OWASP Benchmark file that has findings; check the fixed files still parse,
# and count how many findings disappear.
import sys, glob, os, collections, json
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
import javaflow, autofix, syntax
files = sorted(glob.glob(os.path.join(sys.argv[1], 'src/main/java/org/owasp/benchmark/testcode/*.java')))
stat = collections.Counter(); per = collections.defaultdict(collections.Counter); broken = []
for fn in files:
    src = open(fn, encoding='utf-8', errors='ignore').read()
    fnd = javaflow.analyse(src)
    if not fnd: continue
    stat['files'] += 1
    fixed, applied, manual = autofix.apply_all(src, fnd)
    if syntax.check(fixed): broken.append(os.path.basename(fn)); continue
    after = {(x['type']) for x in javaflow.analyse(fixed)}
    left = collections.Counter(x['type'] for x in javaflow.analyse(fixed))
    for f in fnd:
        per[f['type']]['found'] += 1
    for f in applied:
        per[f['type']]['auto'] += 1
    for t, n in collections.Counter(f['type'] for f in fnd).items():
        per[t]['cleared'] += max(0, n - left.get(t, 0))
    stat['findings'] += len(fnd); stat['auto'] += len(applied); stat['cleared'] += max(0, len(fnd) - sum(left.values()))
    if stat['files'] % 400 == 0: print(stat['files'], flush=True)
print(dict(stat), 'broken:', len(broken), broken[:5])
for t, c in sorted(per.items()): print(f"{t:8} found {c['found']:5}  auto {c['auto']:5}  cleared {c['cleared']:5}")
json.dump({"stat": dict(stat), "broken": broken, "per_type": {k: dict(v) for k, v in per.items()}}, open(os.path.join(os.path.dirname(os.path.abspath(__file__)), 'autofix_benchmark.json'), 'w'), indent=1)
