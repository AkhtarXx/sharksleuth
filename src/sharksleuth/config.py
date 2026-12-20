"""Configuration loading and defaults (TOML, stdlib tomllib).

Config search order:
1. explicit --config path
2. $SHARKSLEUTH_CONFIG
3. ./sharksleuth.toml (project-local)
4. ~/.sharksleuth/config.toml

Secrets are never stored in config. Provider profiles name an environment
variable (api_key_env) resolved at runtime.
"""

from __future__ import annotations

import ipaddress
import os
import tomllib
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

from .util import SharkSleuthError, atomic_write_text

DEFAULT_CONFIG_PATH = Path.home() / ".sharksleuth" / "config.toml"
PROJECT_CONFIG_NAME = "sharksleuth.toml"

EXAMPLE_CONFIG = '''# SharkSleuth configuration (no secrets in this file)
# Secrets come from environment variables named by api_key_env.
version = 1
# No default_profile is set: `sharksleuth ask` runs offline deterministic mode
# until you pass --profile <name> (or set SHARKSLEUTH_PROFILE / uncomment below).
# default_profile = "ollama_local"

[privacy]
# public < internal < confidential < local_only
# Local-only is the default. Set to "internal" or "public" explicitly to opt a capture
# class into cloud LLM processing.
data_class = "local_only"
# Refuse cloud providers for confidential/local_only captures unless explicitly overridden.
block_cloud_for_confidential = true

[tools]
# Leave empty to auto-discover Wireshark on PATH / common install locations.
# tshark_path = "C:/Program Files/Wireshark/tshark.exe"
# timeout_s = 120

[profiles.ollama_local]
provider = "ollama"
mode = "local"
protocol = "chat_completions"
base_url = "http://127.0.0.1:11434/v1"
api_key_env = ""
model = "qwen3:8b"          # replace with an evaluated tool-calling model
privacy = "local_only"
max_tokens = 4096
temperature = 0

[profiles.lmstudio_local]
provider = "lmstudio"
mode = "local"
protocol = "chat_completions"
base_url = "http://127.0.0.1:1234/v1"
api_key_env = ""
model = "local-model"
privacy = "local_only"
max_tokens = 4096
temperature = 0

[profiles.openai]
provider = "openai"
mode = "api_key"
protocol = "responses"
base_url = "https://api.openai.com/v1"
api_key_env = "OPENAI_API_KEY"
model = "gpt-5"             # pin a model available to your organization
privacy = "internal"
max_tokens = 4096
temperature = 0

[profiles.openrouter]
provider = "openai_compatible"
mode = "api_key"
protocol = "chat_completions"
base_url = "https://openrouter.ai/api/v1"
api_key_env = "OPENROUTER_API_KEY"
model = "openai/gpt-5"      # replace with a tool-capable model slug
privacy = "internal"
max_tokens = 4096
temperature = 0

[profiles.anthropic]
provider = "anthropic"
mode = "api_key"
protocol = "anthropic_messages"
base_url = "https://api.anthropic.com/v1"
api_key_env = "ANTHROPIC_API_KEY"
model = "claude-sonnet-4-5" # pin a model available to your organization
privacy = "internal"
max_tokens = 4096
temperature = 0
'''


def find_config_path(explicit: str | Path | None = None) -> Path | None:
    if explicit:
        p = Path(explicit).expanduser()
        if not p.exists():
            raise SharkSleuthError(f"Config file not found: {p}")
        return p
    env = os.environ.get("SHARKSLEUTH_CONFIG")
    if env:
        p = Path(env).expanduser()
        if p.exists():
            return p
    # Do not auto-load a project config from an untrusted working directory by default:
    # a malicious ./sharksleuth.toml could set default_profile/base_url/api_key_env and
    # redirect environment secrets on `ask`. Opt in explicitly when needed.
    if str(os.environ.get("SHARKSLEUTH_ALLOW_CWD_CONFIG", "")).strip().lower() in {"1", "true", "yes", "on"}:
        local = Path.cwd() / PROJECT_CONFIG_NAME
        if local.exists():
            return local
    if DEFAULT_CONFIG_PATH.exists():
        return DEFAULT_CONFIG_PATH
    return None


def load_config(explicit: str | Path | None = None) -> dict[str, Any]:
    path = find_config_path(explicit)
    if path is None:
        return {"version": 1, "profiles": {}, "privacy": {"data_class": "local_only", "block_cloud_for_confidential": True}, "tools": {}}
    try:
        with open(path, "rb") as fh:
            data = tomllib.load(fh)
    except tomllib.TOMLDecodeError as exc:
        raise SharkSleuthError(f"Invalid TOML config at {path}: {exc}") from exc
    data.setdefault("profiles", {})
    data.setdefault("privacy", {})
    data.setdefault("tools", {})
    data["_config_path"] = str(path)
    return data


def write_example_config(path: str | Path | None = None, *, force: bool = False) -> Path:
    p = Path(path).expanduser() if path else DEFAULT_CONFIG_PATH
    if p.exists() and not force:
        raise SharkSleuthError(f"Config already exists at {p} (use --force to overwrite)")
    atomic_write_text(p, EXAMPLE_CONFIG)
    return p


def resolve_profile(config: dict[str, Any], name: str | None = None) -> tuple[str | None, dict[str, Any] | None]:
    profiles = config.get("profiles") or {}
    env_name = os.environ.get("SHARKSLEUTH_PROFILE")
    default_name = config.get("default_profile")
    chosen = name or env_name or default_name
    if chosen and chosen in profiles:
        prof = dict(profiles[chosen])
        prof.setdefault("name", chosen)
        return chosen, prof
    if chosen:
        source = "--profile" if name else ("SHARKSLEUTH_PROFILE" if env_name else "default_profile")
        raise SharkSleuthError(
            f"Unknown profile '{chosen}' (from {source}). Available: {', '.join(sorted(profiles)) or '(none)'}. "
            "Run `sharksleuth init` to create a config, or unset SHARKSLEUTH_PROFILE for offline deterministic mode."
        )
    return None, None


def is_local_url(url: str) -> bool:
    """Strict hostname check for loopback/local endpoints (no substring tricks)."""
    try:
        raw = url if "://" in url else "//" + url
        host = (urlsplit(raw).hostname or "").lower().rstrip(".")
    except ValueError:
        return False
    if not host:
        return False
    if host in {"localhost", "host.docker.internal"}:
        return True
    try:
        ip = ipaddress.ip_address(host)
        return ip.is_loopback or ip.is_unspecified
    except ValueError:
        return False


def profile_is_local(profile: dict[str, Any]) -> bool:
    provider = str(profile.get("provider", "")).lower()
    # Only true in-process mock providers are local without checking a URL.
    # Self-declared mode/privacy labels never override a non-local base_url.
    if provider in {"mock", "scripted"}:
        return True
    base = str(profile.get("base_url", "") or "").strip()
    if base:
        return is_local_url(base)
    # No base_url: only well-known local runtimes are treated as local (they default to loopback).
    return provider in {"ollama", "lmstudio"}


def check_privacy_policy(config: dict[str, Any], profile: dict[str, Any], data_class: str | None = None) -> None:
    """Fail closed on literal keys, plaintext non-local endpoints, and unapproved cloud egress."""
    if profile.get("api_key") is not None:
        raise SharkSleuthError(
            "Literal 'api_key' values in config profiles are not allowed. "
            "Set api_key_env to the name of an environment variable instead."
        )
    base = str(profile.get("base_url", "") or "").strip()
    if base.lower().startswith("http://") and not is_local_url(base):
        raise SharkSleuthError(
            "Plain http:// endpoints are allowed only for loopback/local models. "
            "Use https:// for any remote provider so API keys and capture-derived prompts are not sent in cleartext."
        )
    privacy_cfg = config.get("privacy") or {}
    effective = str(data_class or privacy_cfg.get("data_class") or "local_only").strip().lower()
    if effective in {"confidential", "local_only"} and privacy_cfg.get("block_cloud_for_confidential", True):
        if not profile_is_local(profile):
            raise SharkSleuthError(
                f"Privacy policy blocks sending a '{effective}' capture to cloud provider "
                f"'{profile.get('name', profile.get('provider'))}'. Use a local profile (Ollama/LM Studio) "
                "or set privacy.data_class explicitly (e.g. \"internal\") if this capture is approved for cloud processing."
            )
