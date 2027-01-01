"""Fetch the Java files changed by vulnerability-fix commits: version before the fix (vulnerable) and after (fixed).
Usage: python fetch_fixes.py <list.csv with cve_id,repo_url,commit> <out_dir> [workers]
Only non-test .java files; commits touching more than MAX_FILES such files are skipped (too noisy to label)."""
import csv, os, subprocess, sys, json, hashlib, shutil
from concurrent.futures import ThreadPoolExecutor
MAX_FILES = 5
def run(cmd, cwd, timeout=240):
    return subprocess.run(cmd, cwd=cwd, capture_output=True, timeout=timeout)
def one(row, out, cache):
    cve, url, sha = row["cve_id"], row["repo_url"].rstrip("/").removesuffix(".git"), row["commit"]
    key = f"{cve}_{sha[:10]}"
    dst = os.path.join(out, key)
    if os.path.exists(os.path.join(dst, "meta.json")):
        return key, "cached"
    repo_dir = os.path.join(cache, hashlib.md5(url.encode()).hexdigest()[:12])
    try:
        if not os.path.isdir(repo_dir):
            os.makedirs(repo_dir); run(["git", "init", "-q"], repo_dir); run(["git", "remote", "add", "origin", url + ".git"], repo_dir)
        r = run(["git", "fetch", "-q", "--depth=2", "--filter=blob:none", "origin", sha], repo_dir)
        if r.returncode: return key, "fetch-failed " + r.stderr.decode()[-120:].strip()
        r = run(["git", "diff", "--name-only", "--diff-filter=M", f"{sha}~1", sha], repo_dir)
        if r.returncode: return key, "diff-failed"
        files = [f for f in r.stdout.decode().split("\n") if f.endswith(".java") and "/test/" not in f and "Test" not in os.path.basename(f)]
        if not files: return key, "no-java"
        if len(files) > MAX_FILES: return key, f"too-many {len(files)}"
        for side, rev in (("before", f"{sha}~1"), ("after", sha)):
            for f in files:
                b = run(["git", "show", f"{rev}:{f}"], repo_dir)
                if b.returncode: return key, "show-failed"
                p = os.path.join(dst, side, f.replace("/", "__"))
                os.makedirs(os.path.dirname(p), exist_ok=True); open(p, "wb").write(b.stdout)
        json.dump({"cve": cve, "repo": url, "commit": sha, "files": files, **{k: row[k] for k in row if k not in ("cve_id", "repo_url", "commit")}},
                  open(os.path.join(dst, "meta.json"), "w"))
        return key, f"ok {len(files)}"
    except subprocess.TimeoutExpired:
        shutil.rmtree(dst, ignore_errors=True); return key, "timeout"
if __name__ == "__main__":
    rows = list(csv.DictReader(open(sys.argv[1]))); out = sys.argv[2]; workers = int(sys.argv[3]) if len(sys.argv) > 3 else 8
    cache = os.path.join(os.path.dirname(out.rstrip("/")), "repo_cache"); os.makedirs(cache, exist_ok=True); os.makedirs(out, exist_ok=True)
    # one worker per repository at a time: group rows by repo
    by_repo = {}
    for r in rows: by_repo.setdefault(r["repo_url"], []).append(r)
    def do_repo(rs): return [one(r, out, cache) for r in rs]
    stats = {}
    with ThreadPoolExecutor(workers) as ex:
        for res in ex.map(do_repo, by_repo.values()):
            for key, st in res:
                stats[st.split()[0]] = stats.get(st.split()[0], 0) + 1
                print(key, st, flush=True)
    print("SUMMARY", stats)
