"""
github_fetch.py - scan a public GitHub repository from its link.

Accepts links such as
  https://github.com/owner/repo
  https://github.com/owner/repo/tree/branch/some/folder
  github.com/owner/repo.git
The repository is downloaded as one zip archive (GitHub's codeload service), read in memory, and only the .java files
are kept (inside the folder, when the link points at one). Nothing is written to disk and no code is run.
Limits keep a public server safe: download size, number of files and total size.
Set GITHUB_TOKEN on the server for a higher GitHub API limit (optional; public repositories need no token).
"""
import io, json, os, re, urllib.error, urllib.parse, urllib.request, zipfile

API = os.environ.get("GITHUB_API", "https://api.github.com")
CODELOAD = os.environ.get("GITHUB_CODELOAD", "https://codeload.github.com")
MAX_DOWNLOAD = 40 * 1024 * 1024
MAX_FILE = 1024 * 1024
TIMEOUT = 30
_URL = re.compile(r"^(?:https?://)?(?:www\.)?github\.com/([A-Za-z0-9-]{1,39})/([A-Za-z0-9._-]{1,100}?)(?:\.git)?(?:/(?:tree|blob)/([^?#]+))?/?(?:[?#].*)?$")


class FetchError(Exception):
    pass


def parse(url):
    """-> (owner, repo, ref_and_path or None). Only github.com links are accepted."""
    m = _URL.match((url or "").strip())
    if not m:
        raise FetchError("Paste a GitHub repository link, like https://github.com/owner/repository")
    return m.group(1), m.group(2), (urllib.parse.unquote(m.group(3)) if m.group(3) else None)


def _get(url, accept="application/vnd.github+json", limit=None):
    req = urllib.request.Request(url, headers={"Accept": accept, "User-Agent": "vuln-scanner-237"})
    tok = os.environ.get("GITHUB_TOKEN")
    if tok and url.startswith(API):
        req.add_header("Authorization", "Bearer " + tok)
    try:
        with urllib.request.urlopen(req, timeout=TIMEOUT) as r:
            if limit and int(r.headers.get("Content-Length") or 0) > limit:
                raise FetchError(f"The repository is larger than {limit // (1024 * 1024)} MB. Link to a folder inside it instead.")
            data = r.read(limit + 1 if limit else -1)
            if limit and len(data) > limit:
                raise FetchError(f"The repository is larger than {limit // (1024 * 1024)} MB. Link to a folder inside it instead.")
            return data
    except urllib.error.HTTPError as e:
        if e.code == 404:
            raise FetchError("Repository or branch not found. Check the link, and that the repository is public.")
        if e.code in (403, 429):
            raise FetchError("GitHub's limit for anonymous downloads was reached. Try again in a few minutes.")
        raise FetchError(f"GitHub answered with error {e.code}.")
    except urllib.error.URLError as e:
        raise FetchError(f"Could not reach GitHub ({e.reason}).")


def fetch(url, max_files=300, max_total=30 * 1024 * 1024):
    """-> (label, [(path, code)], notes). Raises FetchError with a message for the user."""
    owner, repo, rest = parse(url)
    info = json.loads(_get(f"{API}/repos/{owner}/{repo}"))
    if info.get("private"):
        raise FetchError("This repository is private. Only public repositories can be scanned.")
    branch, sub = info.get("default_branch") or "main", ""
    if rest:                                    # tree/<branch>/<folder>: branch names may contain '/', so try the longest match
        parts = rest.split("/")
        for k in range(len(parts), 0, -1):
            cand = "/".join(parts[:k])
            try:
                _get(f"{API}/repos/{owner}/{repo}/branches/{urllib.parse.quote(cand, safe='')}")
                branch, sub = cand, "/".join(parts[k:]); break
            except FetchError:
                continue
        else:
            raise FetchError("Branch not found in the link.")
    data = _get(f"{CODELOAD}/{owner}/{repo}/zip/refs/heads/{urllib.parse.quote(branch)}", accept="application/zip", limit=MAX_DOWNLOAD)
    try:
        zf = zipfile.ZipFile(io.BytesIO(data))
    except zipfile.BadZipFile:
        raise FetchError("GitHub sent something that is not a zip archive.")
    files, total, skipped, tests = [], 0, 0, 0
    names = [i for i in zf.infolist() if not i.is_dir() and i.filename.lower().endswith(".java")]
    names.sort(key=lambda i: (bool(re.search(r"(^|/)(test|tests|src/test)/", i.filename)), i.filename))   # main code first
    for i in names:
        path = i.filename.split("/", 1)[1] if "/" in i.filename else i.filename   # drop "repo-branch/"
        if sub and not (path == sub or path.startswith(sub.rstrip("/") + "/")):
            continue
        if i.file_size > MAX_FILE:
            skipped += 1; continue
        if len(files) >= max_files or total + i.file_size > max_total:
            skipped += 1; continue
        tests += bool(re.search(r"(^|/)(test|tests|src/test)/", path))
        total += i.file_size
        files.append((path, zf.read(i).decode("utf-8", errors="ignore")))
    if not files:
        raise FetchError("No .java files found" + (f" in {sub}" if sub else "") + ".")
    label = f"{owner}/{repo}" + (f" ({branch}" + (f": {sub}" if sub else "") + ")")
    notes = [f"Downloaded {owner}/{repo}, branch {branch}" + (f", folder {sub}" if sub else "") + f": {len(files)} Java files."]
    if skipped:
        notes.append(f"{skipped} more files were skipped (limit {max_files} files, 1 MB each). Link to a folder to scan a part.")
    return label, files, notes
