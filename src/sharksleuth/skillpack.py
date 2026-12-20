"""Bundled skill pack loader (progressive disclosure)."""

from __future__ import annotations

import json
import re
import shutil
from pathlib import Path
from typing import Any

from .util import SharkSleuthError

SKILLS_DIR = Path(__file__).resolve().parent / "skills"


def _parse_frontmatter(text: str) -> tuple[dict[str, str], str]:
    meta: dict[str, str] = {}
    body = text
    if text.startswith("---"):
        parts = text.split("---", 2)
        if len(parts) == 3:
            for line in parts[1].splitlines():
                if ":" in line:
                    k, v = line.split(":", 1)
                    meta[k.strip()] = v.strip().strip('"').strip("'")
            body = parts[2].lstrip("\n")
    return meta, body


def _fallback_skills() -> list[dict[str, Any]]:
    out: list[dict[str, Any]] = []
    if not SKILLS_DIR.exists():
        return out
    for d in sorted(SKILLS_DIR.iterdir()):
        if not d.is_dir() or not (d / "SKILL.md").exists():
            continue
        meta, body = _parse_frontmatter((d / "SKILL.md").read_text(encoding="utf-8"))
        out.append({
            "name": meta.get("name", d.name),
            "description": meta.get("description", body.splitlines()[0] if body else ""),
            "mvp": d.name in {"capture-intake", "coverage-audit", "tcp-health", "dns-analysis", "tls-decryption", "slow-app-triage", "reporting"},
            "file": f"{d.name}/SKILL.md",
        })
    return out


def load_manifest() -> list[dict[str, Any]]:
    manifest_path = SKILLS_DIR / "manifest.json"
    if manifest_path.exists():
        try:
            data = json.loads(manifest_path.read_text(encoding="utf-8"))
            if isinstance(data, list) and data:
                return data
        except (OSError, json.JSONDecodeError):
            pass
    return _fallback_skills()


def list_skills(*, mvp_only: bool = False) -> list[dict[str, Any]]:
    items = load_manifest()
    if mvp_only:
        items = [s for s in items if s.get("mvp")]
    return items


def get_skill(name: str) -> dict[str, Any]:
    if not re.match(r"^[a-z0-9][a-z0-9-]{1,60}$", name or ""):
        raise SharkSleuthError("Invalid skill name")
    entry = next((s for s in load_manifest() if s.get("name") == name), None)
    if not entry:
        raise SharkSleuthError(f"Unknown skill '{name}'. Use `sharksleuth skills list`.")
    p = (SKILLS_DIR / entry.get("file", f"{name}/SKILL.md")).resolve()
    if not p.exists() or not str(p).startswith(str(SKILLS_DIR.resolve())):
        raise SharkSleuthError(f"Skill file missing for '{name}'")
    text = p.read_text(encoding="utf-8")
    meta, body = _parse_frontmatter(text)
    return {"name": name, "description": entry.get("description") or meta.get("description", ""),
            "mvp": bool(entry.get("mvp")), "body": body, "meta": meta}


def install_skills(dest_dir: str | Path) -> list[str]:
    dest = Path(dest_dir).expanduser().resolve()
    dest.mkdir(parents=True, exist_ok=True)
    installed: list[str] = []
    for entry in load_manifest():
        name = entry.get("name", "")
        src = SKILLS_DIR / entry.get("file", f"{name}/SKILL.md")
        if not src.exists():
            continue
        target_dir = dest / name
        target_dir.mkdir(parents=True, exist_ok=True)
        shutil.copy2(src, target_dir / "SKILL.md")
        installed.append(str(target_dir / "SKILL.md"))
    # Copy any optional scripts/references bundled in skill folders.
    for d in SKILLS_DIR.iterdir():
        if not d.is_dir():
            continue
        for sub in ("scripts", "reference", "examples"):
            sp = d / sub
            if sp.exists() and sp.is_dir():
                target = dest / d.name / sub
                if target.exists():
                    shutil.rmtree(target)
                shutil.copytree(sp, target)
    return installed

