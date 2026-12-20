# Deployment & Production-Like Validation (v0.2.0)

This page records real end-to-end validation performed on the release candidate,
beyond unit mocks.

## 1. Clean wheel install (fresh virtual environment)

Built `sharksleuth-0.2.0-py3-none-any.whl` + sdist with `python -m build`, installed
into a fresh venv with `--no-index --find-links dist`, and verified imports resolve
from `site-packages` (not the repo):

- `sharksleuth --version` → `SharkSleuth 0.2.0`
- `sharksleuth doctor --no-interfaces --json` → `ok=true`, 6 pass (Python 3.11.9, TShark 5.0.1, features, capinfos, editcap, dumpcap)
- `sharksleuth analyze examples/slow_http.pcap --json` → exit 0, 3 verified findings, `start_time` epoch (UTC rendering)
- `sharksleuth filter "HTTP 500s" --json` → `http.response.code == 500`, valid
- `sharksleuth tls check examples/tls.pcap --json` → `keylog_required`, 2 alerts, 5 next steps
- MCP stdio handshake from the venv → protocol `2025-06-18`, 18 tools listed

## 2. Container validation (Linux production-like environment)

`Dockerfile` builds on `ubuntu:24.04`, installs `tshark` **4.6.10** from Wireshark's
official stable PPA + Python 3.12, runs as non-root user `sharksleuth` (uid 10001),
zero Python runtime deps.

Validated on Docker Desktop (Linux container):

- `docker run --rm sharksleuth:0.2.0 --version` → `SharkSleuth 0.2.0`
- `docker run --rm sharksleuth:0.2.0 doctor --no-interfaces --json` → TShark 4.6.10 on Linux, 0 failures
- `docker run --rm sharksleuth:0.2.0 analyze /app/examples/slow_http.pcap --case-dir /tmp/case --json` → exit 0, 3 verified findings (UTC epoch path works on Linux/TShark 4.6.10)
- `... --fail-on high --json` → exit **3** (gate works in container)
- Build requires network for apt/PPA/pip.

Build/run:

```bash
docker build -t sharksleuth:0.2.0 .
docker run --rm sharksleuth:0.2.0 analyze /app/examples/slow_http.pcap --json
# Mount your captures read-only:
docker run --rm -v "$PWD/captures:/captures:ro" sharksleuth:0.2.0 analyze /captures/demo.pcap --case-dir /tmp/case
```

## 3. Real production LLM endpoint

Production Cloudflare Workers AI OpenAI-compatible endpoint tested with GLM-5.3
and DeepSeek V4.1 Flash; details and the bug fixed from the first real run are in
[`docs/REAL_LLM_EVAL.md`](REAL_LLM_EVAL.md).

## 4. Reproducible benchmark

`python scripts/benchmark.py --packets 20000 320000` — results in
[`docs/BENCHMARKS.md`](BENCHMARKS.md) and [`docs/BENCHMARKS.json`](BENCHMARKS.json).

## 5. CI / release

- `.github/workflows/ci.yml`: Ubuntu + Windows matrix (Python 3.11–3.13) with
  TShark install, repo-hygiene check, compile, full pytest, wheel/sdist build,
  SBOM generation/upload; macOS smoke job (continue-on-error due to cask install variance).
- `.github/workflows/release.yml`: on `v*` tag builds dists + SBOM, smoke-tests
  the wheel, creates GitHub release, attempts PyPI Trusted Publishing (OIDC;
  requires the PyPI project/environment to be configured).
- `.github/workflows/security.yml`: weekly hygiene + build + SBOM.

## 6. Not yet validated here

- Real GitHub-hosted CI runs (workflows are committed; this workspace ran the
  full suite on Windows and a Linux Docker container with TShark 4.6.10; GitHub
  runners are observed after the first push).
- PyPI publication (workflow prepared; no PyPI credentials used here).
- Live capture with Npcap / remote SSH capture (no Npcap/remote host).
- Multi-GB real enterprise captures (see benchmark limits).
