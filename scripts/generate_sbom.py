#!/usr/bin/env python3
"""Generate a minimal CycloneDX 1.5 JSON SBOM for SharkSleuth (stdlib only)."""

from __future__ import annotations

import argparse
import hashlib
import json
import sys
import tomllib
import uuid
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def _sha256(path: Path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest()


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--out", default="dist/sbom.cdx.json")
    args = ap.parse_args()
    pyproject = tomllib.loads((ROOT / "pyproject.toml").read_text(encoding="utf-8"))
    project = pyproject.get("project", {})
    build_requires = pyproject.get("build-system", {}).get("requires", [])
    components = []
    for req in build_requires:
        name = req.split(">=")[0].split("==")[0].strip()
        components.append({
            "type": "library",
            "name": name,
            "scope": "optional",
            "properties": [{"name": "sharksleuth:role", "value": "build-only dependency"}],
        })
    for req in project.get("dependencies", []) or []:
        name = req.split(">=")[0].split("==")[0].strip()
        components.append({"type": "library", "name": name, "scope": "required"})
    sbom = {
        "bomFormat": "CycloneDX",
        "specVersion": "1.5",
        "serialNumber": f"urn:uuid:{uuid.uuid4()}",
        "version": 1,
        "metadata": {
            "timestamp": datetime.now(timezone.utc).isoformat(timespec="seconds"),
            "tools": [{"vendor": "SharkSleuth", "name": "generate_sbom.py", "version": "0.2.0"}],
            "component": {
                "type": "application",
                "name": project.get("name", "sharksleuth"),
                "version": project.get("version", "0.0.0"),
                "licenses": [{"license": {"id": "MIT"}}],
                "purl": f"pkg:pypi/{project.get('name', 'sharksleuth')}@{project.get('version', '0.0.0')}",
            },
            "properties": [
                {"name": "sharksleuth:runtime_dependencies", "value": "none (Python standard library only)"},
                {"name": "sharksleuth:external_tool", "value": "Wireshark/tshark (separate GPL-2.0-or-later project; invoked via subprocess)"},
                {"name": "sharksleuth:source_sha256_pyproject", "value": _sha256(ROOT / "pyproject.toml")},
            ],
        },
        "components": components,
    }
    out = Path(args.out)
    if not out.is_absolute():
        out = ROOT / out
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(sbom, indent=2) + "\n", encoding="utf-8")
    print(f"Wrote SBOM: {out}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
