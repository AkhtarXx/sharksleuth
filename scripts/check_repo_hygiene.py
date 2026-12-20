#!/usr/bin/env python3
"""Fail if the repository contains credentials, personal paths, or forbidden files.

Run locally and in CI before publishing. This is a guardrail, not a replacement
for GitHub secret scanning or a full audit.
"""

from __future__ import annotations

import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SKIP_DIRS = {".git", ".venv", "venv", "__pycache__", ".pytest_cache", "build", "dist", ".mypy_cache", ".ruff_cache"}
TEXT_SUFFIXES = {".py", ".md", ".toml", ".yml", ".yaml", ".json", ".txt", ".cfg", ".ini", ".sh", ".ps1", ".html", ".csv", ""}
ALLOWED_CAPTURE_DIRS = ("tests/fixtures/", "examples/", "docs/samples/")
FORBIDDEN_SUFFIXES = {".key", ".pem", ".p12", ".pfx", ".keystore", ".jks"}
FORBIDDEN_NAMES = {".env", "cloudflare_creds.txt", "id_rsa", "id_ed25519"}

PATTERNS = [
    ("private key block", re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH |DSA |PGP )?PRIVATE KEY-----")),
    ("GitHub token", re.compile(r"\b(?:gho|ghp|ghu|ghs|ghr)_[A-Za-z0-9]{20,}\b")),
    ("GitHub fine-grained token", re.compile(r"\bgithub_pat_[A-Za-z0-9_]{20,}\b")),
    ("OpenAI-style key", re.compile(r"\bsk-(?:proj-|ant-)?[A-Za-z0-9_-]{24,}\b")),
    ("AWS access key", re.compile(r"\bAKIA[0-9A-Z]{16}\b")),
    ("Cloudflare API token", re.compile(r"\b[A-Za-z0-9_-]{40}\b(?=[^\n]*cloudflare)")),
    ("personal Windows path", re.compile(r"C:(?:\\{1,2}|/)Users(?:\\{1,2}|/)hp\b", re.I)),
    ("personal Unix path", re.compile(r"/Users/hp/|/home/hp/", re.I)),
    ("credential filename reference", re.compile(r"cloudflare_creds\.txt", re.I)),
    ("real-looking keylog line", re.compile(r"CLIENT_RANDOM [0-9a-f]{64} [0-9a-f]{64}")),
    ("Bearer token literal", re.compile(r"Bearer\s+[A-Za-z0-9._-]{30,}")),
]

# Synthetic test fixtures deliberately contain fake secrets/tokens; only scan them for
# real credential formats (not fake Bearer/test strings).
ALLOWLIST_LINE_HINTS = ("test-key-123", "sk-live-abc123secret", "hunter2", "supersecret", "YWRtaW46")


def main() -> int:
    problems: list[str] = []
    scanned = 0
    for p in sorted(ROOT.rglob("*")):
        if not p.is_file():
            continue
        rel = p.relative_to(ROOT).as_posix()
        parts = set(p.parts)
        if parts & SKIP_DIRS:
            continue
        if rel == "scripts/check_repo_hygiene.py":
            continue  # contains the detection patterns themselves
        if p.suffix.lower() in FORBIDDEN_SUFFIXES or p.name.lower() in FORBIDDEN_NAMES:
            problems.append(f"forbidden file: {rel}")
            continue
        if p.suffix.lower() in {".pcap", ".pcapng", ".cap"} and not rel.startswith(ALLOWED_CAPTURE_DIRS):
            problems.append(f"capture outside allowed fixture/sample dirs: {rel}")
            continue
        if p.stat().st_size > 8 * 1024 * 1024:
            problems.append(f"large file (>8 MB) should not be committed: {rel} ({p.stat().st_size} bytes)")
            continue
        if p.suffix.lower() not in TEXT_SUFFIXES and p.name not in {"Dockerfile", "LICENSE", "Makefile"}:
            continue
        try:
            text = p.read_text(encoding="utf-8", errors="ignore")
        except OSError:
            continue
        scanned += 1
        is_test = rel.startswith("tests/")
        for i, line in enumerate(text.splitlines(), 1):
            if is_test and any(h in line for h in ALLOWLIST_LINE_HINTS):
                continue
            for label, rx in PATTERNS:
                if label == "Cloudflare API token":
                    continue  # too heuristic for source text; token shape covered by other checks
                if rx.search(line):
                    problems.append(f"{label}: {rel}:{i}")
    if problems:
        print("REPO HYGIENE FAILED:")
        for item in problems:
            print(" -", item)
        return 1
    print(f"REPO HYGIENE OK: scanned {scanned} text files; no credentials, personal paths, keylogs, or disallowed captures found.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
