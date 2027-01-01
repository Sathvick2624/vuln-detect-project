# Usage: python realworld/eval_autofix_compile.py <path-to-BenchmarkJava>   (run from the project folder)
import sys, glob, os
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
import javaflow, autofix, compilecheck
files = sorted(glob.glob(os.path.join(sys.argv[1], 'src/main/java/org/owasp/benchmark/testcode/*.java')))
orig, fixed = [], []
for fn in files:
    src = open(fn).read(); fnd = javaflow.analyse(src)
    fx, applied, _ = autofix.apply_all(src, fnd)
    if applied:
        n = os.path.basename(fn); orig.append((n, src)); fixed.append((n, fx))
print("files with automatic fixes:", len(fixed))
def errs(batch):
    tot = {}
    for i in range(0, len(batch), 200):
        r = compilecheck.check(batch[i:i + 200]); tot.update(r["errors"])
    return tot
eo, ef = errs(orig), errs(fixed)
print("real compile errors - original:", sum(map(len, eo.values())), " fixed:", sum(map(len, ef.values())))
new = {k: v for k, v in ef.items() if len(v) > len(eo.get(k, []))}
print("files where the fix added an error:", len(new))
for k, v in list(new.items())[:8]: print(k, v[:2])
