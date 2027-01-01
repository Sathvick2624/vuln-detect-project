# Usage: python realworld/eval_compile_false_errors.py <WebGoat folder> <gson folder>
# Both projects compile in reality, so every compile error reported here is a false alarm.
import sys, os, glob, collections
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
import compilecheck as C
root = os.path.join(sys.argv[1], 'src/main')
src = [(os.path.relpath(p, root), open(p, encoding='utf-8', errors='ignore').read()) for p in sorted(glob.glob(root + '/**/*.java', recursive=True))]
g = os.path.join(sys.argv[2], 'gson')
gs = [(os.path.relpath(p, g), open(p, encoding='utf-8', errors='ignore').read()) for p in sorted(glob.glob(g + '/**/*.java', recursive=True))]
gtest = [x for x in gs if x[0].startswith('src/test/')]
gmain = [x for x in gs if not x[0].startswith('src/test/')]
tot_files = tot_err = 0
for name, batch in [('WebGoat 1', src[:250]), ('WebGoat 2', src[250:500]), ('WebGoat 3', src[500:750]), ('gson main', gmain), ('gson tests 1', gtest[:250]), ('gson tests 2', gtest[250:500])]:
    if not batch: continue
    r = C.check(batch); errs = [(f, e) for f, es in r['errors'].items() for e in es]
    tot_files += len(batch); tot_err += len(errs)
    print(f"{name}: {len(batch)} files, false errors {len(errs)}", [e['message'][:70] for _, e in errs[:3]])
print("TOTAL", tot_files, "files", tot_err, "false errors")
