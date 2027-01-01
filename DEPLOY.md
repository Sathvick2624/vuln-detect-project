# Put the web app online (free, on Render)

The result is a public link such as `https://vuln-scanner-237.onrender.com` that works on any phone or laptop.
Render builds the `Dockerfile` in this folder. The image contains Python, the trained model, the Java compiler
(for the error check) and the servlet library (so servlet code is compile-checked fully).

## Why Render, not Hugging Face

| | Render (free plan) | Hugging Face Spaces |
|---|---|---|
| Cost for this app | Free, no card | Docker Spaces need a paid PRO plan since mid-2026 (free accounts: static pages only) |
| How it updates | Automatically on every push to GitHub | Upload files to the Space's own repository |
| Memory / CPU | 512 MB, shared CPU (enough: a 250-file scan with the compiler peaks at about 300 MB) | 16 GB, 2 vCPU |
| Sleeping | After 15 minutes without visitors; the next visit takes about 1 minute to wake | After 48 hours without visitors |
| Link | `https://<name>.onrender.com` | `https://huggingface.co/spaces/<user>/<name>` |

## Steps (about 15 minutes, once)

1. **Put the project on GitHub.** Use the same repository as before, or a new one. Upload everything *inside*
   the project folder, including `Dockerfile`, `render.yaml`, `requirements-web.txt`, `static/`, `templates/`,
   `samples/`, `lib/` and `out/` (the model `out/model.joblib` and `out/metrics.json` are required).
2. Open **https://render.com** → **Get Started** → **Sign in with GitHub**. No card is needed.
3. Click **New +** → **Blueprint** → choose the repository → **Apply**.
   (`render.yaml` tells Render: Docker, free plan, health check `/api/health`.)
   Alternative: **New +** → **Web Service** → choose the repository → Language **Docker** → Instance type **Free** → **Deploy**.
4. Wait for the first build (5–10 minutes). The log ends with `Booting worker` and the status turns **Live**.
5. Open the link shown at the top (`https://vuln-scanner-237.onrender.com`). Check `…/api/health`: it should show
   `"ok": true, "javac": true`.

From now on, every push to GitHub redeploys the site automatically.

## Good to know

- **First visit after a break takes about a minute** (free plan wakes up). Open the link a minute before a demo.
- **Nothing is stored permanently.** Uploaded code and results stay in memory for 2 hours (for the reports), then are deleted.
  A restart or redeploy clears them.
- **Limits** protect the free server: 8 MB per upload, 300 files per scan, 30 scans per network per 10 minutes
  (change with the `RATE_SCANS` environment variable in Render → Environment).
- **GitHub scans** use GitHub's public download limits. For heavy use, add a `GITHUB_TOKEN` environment variable
  (a GitHub personal access token with no permissions) in Render → Environment.
- **The compiler check** is skipped for scans of more than 250 files (syntax is still checked), to stay within the memory limit.

## Run the same container on your own computer (optional)

```
docker build -t vuln-scanner .
docker run -p 7860:7860 vuln-scanner
```
Then open http://localhost:7860

## Hugging Face (only with a PRO account)

Create a Space → SDK **Docker** → upload the same files, but keep the Space's own `README.md`
(its header must contain `sdk: docker` and `app_port: 7860`).
