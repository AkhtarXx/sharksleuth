"""Small, dependency-free utilities shared across SharkSleuth."""

from __future__ import annotations

import hashlib
import json
import os
import re
import subprocess
import sys
import tempfile
import time
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterable, Sequence


class SharkSleuthError(RuntimeError):
    """Base error with a user-safe message."""


class ToolNotFoundError(SharkSleuthError):
    """A required Wireshark CLI tool could not be located."""


class ToolExecutionError(SharkSleuthError):
    """A Wireshark CLI tool failed in a way the caller must handle."""

    def __init__(self, message: str, *, argv: Sequence[str] | None = None,
                 returncode: int | None = None, stderr: str | None = None):
        super().__init__(message)
        self.argv = list(argv or [])
        self.returncode = returncode
        self.stderr = stderr or ""


class PolicyError(SharkSleuthError):
    """An operation was refused by a safety or path policy."""


def utc_now() -> datetime:
    return datetime.now(timezone.utc)


def now_iso() -> str:
    return utc_now().isoformat(timespec="seconds")


def sha256_file(path: str | Path, chunk_size: int = 1024 * 1024) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        while True:
            chunk = fh.read(chunk_size)
            if not chunk:
                break
            h.update(chunk)
    return h.hexdigest()


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def sha256_text(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8", errors="replace")).hexdigest()


def safe_slug(value: str, max_len: int = 48) -> str:
    cleaned = re.sub(r"[^A-Za-z0-9._-]+", "-", value).strip("-._")
    return (cleaned or "capture")[:max_len]


def human_bytes(n: int | float | None) -> str:
    if n is None:
        return "unknown"
    n = float(n)
    for unit in ("B", "KB", "MB", "GB", "TB"):
        if abs(n) < 1024 or unit == "TB":
            return f"{n:.0f} {unit}" if unit == "B" else f"{n:.1f} {unit}"
        n /= 1024.0
    return f"{n:.1f} TB"


def human_duration(seconds: float | int | None) -> str:
    if seconds is None:
        return "unknown"
    s = float(seconds)
    if s < 1:
        return f"{s * 1000:.0f} ms"
    if s < 60:
        return f"{s:.2f} s"
    if s < 3600:
        return f"{int(s // 60)}m {s % 60:.0f}s"
    return f"{int(s // 3600)}h {int((s % 3600) // 60)}m"


def truncate_text(text: str, limit: int = 4000, suffix: str = "\n…[truncated]") -> str:
    if text is None:
        return ""
    if len(text) <= limit:
        return text
    return text[: max(0, limit - len(suffix))] + suffix


def shorten(text: Any, limit: int = 120) -> str:
    s = str(text if text is not None else "").replace("\n", " ").replace("\r", " ")
    return s if len(s) <= limit else s[: max(0, limit - 1)] + "…"


def atomic_write_text(path: str | Path, text: str, encoding: str = "utf-8") -> Path:
    p = Path(path)
    p.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(prefix=p.name + ".", suffix=".tmp", dir=str(p.parent))
    try:
        with os.fdopen(fd, "w", encoding=encoding, newline="\n") as fh:
            fh.write(text)
        os.replace(tmp_name, p)
    finally:
        try:
            if os.path.exists(tmp_name):
                os.unlink(tmp_name)
        except OSError:
            pass
    return p


def write_json(path: str | Path, obj: Any) -> Path:
    return atomic_write_text(path, json.dumps(obj, indent=2, ensure_ascii=False) + "\n")


def read_json(path: str | Path, default: Any = None) -> Any:
    p = Path(path)
    if not p.exists():
        return default
    try:
        with open(p, "r", encoding="utf-8-sig") as fh:
            return json.load(fh)
    except (OSError, json.JSONDecodeError) as exc:
        raise SharkSleuthError(f"Could not read JSON from {p}: {exc}") from exc


def append_jsonl(path: str | Path, obj: Any) -> None:
    p = Path(path)
    p.parent.mkdir(parents=True, exist_ok=True)
    with open(p, "a", encoding="utf-8", newline="\n") as fh:
        fh.write(json.dumps(obj, ensure_ascii=False) + "\n")


def read_jsonl(path: str | Path) -> list[dict[str, Any]]:
    p = Path(path)
    if not p.exists():
        return []
    out: list[dict[str, Any]] = []
    with open(p, "r", encoding="utf-8") as fh:
        for line in fh:
            line = line.strip()
            if not line:
                continue
            try:
                out.append(json.loads(line))
            except json.JSONDecodeError:
                continue
    return out


def parse_int(value: Any, default: int | None = None) -> int | None:
    """Parse ints that may include thousands separators or unit suffixes."""
    if value is None:
        return default
    if isinstance(value, bool):
        return int(value)
    if isinstance(value, (int, float)):
        return int(value)
    s = str(value).strip().replace(",", "").replace("_", "")
    if not s or s.lower() in {"n/a", "unknown", "-", "none"}:
        return default
    m = re.match(r"^([-+]?\d+(?:\.\d+)?)\s*([kKmMgGtT]?)(?:i?[bB])?", s)
    if not m:
        return default
    num = float(m.group(1))
    unit = m.group(2).lower()
    mult = {"": 1, "k": 1000, "m": 1000**2, "g": 1000**3, "t": 1000**4}.get(unit, 1)
    return int(num * mult)


def parse_float(value: Any, default: float | None = None) -> float | None:
    if value is None:
        return default
    if isinstance(value, (int, float)):
        return float(value)
    s = str(value).strip().replace(",", "")
    if not s or s.lower() in {"n/a", "unknown", "-", "none"}:
        return default
    try:
        return float(s)
    except ValueError:
        m = re.search(r"[-+]?\d+(?:\.\d+)?", s)
        return float(m.group(0)) if m else default


def is_within(path: str | Path, root: str | Path) -> bool:
    """Return True if resolved path is inside (or equal to) resolved root."""
    try:
        p = Path(path).resolve(strict=False)
        r = Path(root).resolve(strict=False)
        p.relative_to(r)
        return True
    except (ValueError, OSError):
        return False


def ensure_within(path: str | Path, roots: Iterable[str | Path], *, label: str = "path") -> Path:
    p = Path(path).resolve(strict=False)
    root_list = [Path(r).resolve(strict=False) for r in roots]
    if not any(is_within(p, r) for r in root_list):
        raise PolicyError(f"{label} is outside the allowed directories: {p}")
    return p


def check_no_control_chars(text: str) -> bool:
    return not any(ord(c) < 32 and c not in "\n\r\t" for c in text)


def sanitize_for_model(text: str, limit: int = 12000) -> str:
    """Cap and strip dangerous control characters; caller wraps as untrusted data."""
    if text is None:
        return ""
    cleaned = "".join(c for c in text if c in "\n\r\t" or ord(c) >= 32)
    return truncate_text(cleaned, limit)


@dataclass
class ProcResult:
    argv: list[str]
    returncode: int
    stdout: str
    stderr: str
    duration_ms: int
    timed_out: bool = False

    @property
    def ok(self) -> bool:
        return self.returncode == 0 and not self.timed_out


_SECRET_ENV_NAME_RE = re.compile(
    r"(?i)(API_?KEY|ACCESS_KEY|SECRET|TOKEN|PASSWORD|PASSWD|CREDENTIAL|PRIVATE_KEY|AUTH_TOKEN|SESSION_COOKIE|SSLKEYLOG)"
)
_SECRET_ENV_PREFIXES = (
    "OPENAI_", "ANTHROPIC_", "OPENROUTER_", "CLOUDFLARE_", "AWS_", "AZURE_", "GOOGLE_", "GCP_",
    "DEEPSEEK_", "MISTRAL_", "GROQ_", "TOGETHER_", "FIREWORKS_", "XAI_", "GEMINI_", "HF_",
    "HUGGINGFACE_", "COHERE_", "SHARKSLEUTH_", "GH_", "GITHUB_TOKEN", "PYPI_", "TWINE_", "NPM_",
)
_SECRET_ENV_EXACT = {
    "HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "FTP_PROXY", "DATABASE_URL", "KUBECONFIG", "DOCKER_CONFIG",
    "CONNECTION_STRING", "REDIS_URL", "MONGODB_URI", "MONGO_URL",
}


def sanitized_subprocess_env(source: dict[str, str] | None = None) -> dict[str, str]:
    """Return a copy of the environment with provider/cloud/infra secrets removed.

    Wireshark/tshark/editcap/dumpcap are native parsers of untrusted files and must never
    inherit LLM/cloud API keys, signing keys, proxy credentials, or token variables.
    SSH_AUTH_SOCK is kept so key-only remote capture can still use an agent if configured.
    """
    env = dict(os.environ if source is None else source)
    for name in list(env):
        if name == "SSH_AUTH_SOCK":
            continue
        upper = name.upper()
        if upper in _SECRET_ENV_EXACT or _SECRET_ENV_NAME_RE.search(upper) or upper.startswith(_SECRET_ENV_PREFIXES):
            env.pop(name, None)
    return env


def run_subprocess(argv: Sequence[str], *, timeout: float | None = None,
                   cwd: str | Path | None = None, env: dict[str, str] | None = None,
                   max_output_bytes: int | None = None) -> ProcResult:
    """Run argv without a shell. Never raises on non-zero exit; returns ProcResult.

    When ``env`` is None, a sanitized copy of the parent environment is used (no API keys,
    tokens, signing keys, or keylog paths are inherited by child Wireshark tools).
    """
    argv_list = [str(a) for a in argv]
    start = time.monotonic()
    try:
        proc = subprocess.run(
            argv_list,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            timeout=timeout,
            cwd=str(cwd) if cwd else None,
            env=env if env is not None else sanitized_subprocess_env(),
            shell=False,
            check=False,
        )
        timed_out = False
        code = proc.returncode
        out_b = proc.stdout or b""
        err_b = proc.stderr or b""
    except subprocess.TimeoutExpired as exc:
        timed_out = True
        code = 124
        out_b = exc.stdout or b""
        err_b = exc.stderr or b""
    except FileNotFoundError as exc:
        raise ToolNotFoundError(f"Executable not found: {argv_list[0]}") from exc
    duration_ms = int((time.monotonic() - start) * 1000)
    if max_output_bytes is not None:
        out_b = out_b[:max_output_bytes]
        err_b = err_b[:max_output_bytes]
    out = decode_output(out_b)
    err = decode_output(err_b)
    return ProcResult(argv_list, code, out, err, duration_ms, timed_out)


def decode_output(data: bytes) -> str:
    if not data:
        return ""
    # Windows console dissection output can be UTF-16LE; piped output is normally UTF-8.
    if data.startswith(b"\xff\xfe") or data.startswith(b"\xfe\xff"):
        try:
            return data.decode("utf-16")
        except UnicodeDecodeError:
            pass
    try:
        return data.decode("utf-8")
    except UnicodeDecodeError:
        return data.decode("utf-8", errors="replace")


def python_version() -> str:
    return f"{sys.version_info.major}.{sys.version_info.minor}.{sys.version_info.micro}"


def redact_argv(argv: Sequence[str]) -> list[str]:
    """Redact likely secret values (keys, keylog paths) from argv for display/logging."""
    out: list[str] = []
    secret_flags = {"--api-key", "-k", "--password", "--token"}
    for i, a in enumerate(argv):
        s = str(a)
        low = s.lower()
        if re.search(r"(tls|ssl)\.keylog_file\s*:", low):
            out.append(re.sub(r"(?i)((?:tls|ssl)\.keylog_file\s*:).*$", r"\1<KEYLOG>", s))
        elif re.match(r"^(?:tls|ssl),", low):
            # editcap --inject-secrets takes a single "tls,<path>" argument.
            out.append(s.split(",", 1)[0] + ",<KEYLOG>")
        elif i > 0 and "keylog_file" in str(argv[i - 1]).lower():
            out.append("<KEYLOG>")
        elif i > 0 and str(argv[i - 1]).lower() == "--inject-secrets":
            out.append("<KEYLOG>")
        elif any(k in low for k in ("api_key=", "apikey=", "authorization:", "bearer ")):
            out.append(re.sub(r"(?i)(bearer\s+|api_key=)[^\s]+", r"\1***", s))
        elif i > 0 and str(argv[i - 1]).lower() in secret_flags:
            out.append("***")
        else:
            out.append(s)
    return out


# Redact the entire value of any Authorization/Proxy-Authorization header regardless of scheme
# (Basic/Bearer/Digest/Negotiate and non-standard schemes such as Token/AWS4/Hawk).
_AUTH_HEADER_RE = re.compile(r"(?im)^(\s*(?:proxy-)?authorization\s*:\s*)[^\r\n]*")
_COOKIE_HEADER_RE = re.compile(r"(?im)^(\s*(?:set-)?cookie\s*:\s*)[^\r\n]+")
_APIKEY_HEADER_RE = re.compile(
    r"(?im)^(\s*(?:x-)?api[_-]?key\s*:\s*)[^\r\n]*"
)
_AUTH_TOKEN_HEADER_RE = re.compile(
    r"(?im)^(\s*(?:x-)?(?:auth|access|refresh|id)[_-]?token\s*:\s*)[^\r\n]*"
)
_GENERIC_SENSITIVE_HEADER_RE = re.compile(
    # Do not treat protocol-tree labels ("Key:", "Value:", "String value:") as HTTP headers;
    # otherwise "Key: password" is redacted before the JSON member state machine can use it.
    r"(?im)^(?!\s*(?:key|value|string value|number value)\s*:)"
    r"(\s*[a-z0-9-]*(?:secret|token|key|auth|credential|password|session|cookie)[a-z0-9-]*\s*:\s*)[^\r\n]*"
)
_PASSWORD_LINE_RE = re.compile(r"(?im)^(\s*(?:password|passwd|pass)\s*[:=]\s*)[^\r\n]+")
_FTP_PASS_LINE_RE = re.compile(r"(?im)^(\s*PASS\s+)[^\r\n]+")
_REDIS_AUTH_LINE_RE = re.compile(r"(?im)^(\s*AUTH\s+)[^\r\n]+")
_IMAP_LOGIN_LINE_RE = re.compile(r"(?im)^(\s*(?:[A-Za-z0-9.$*+-]+\s+)?LOGIN\s+\S+\s+)[^\r\n]+")
_CREDENTIALS_LINE_RE = re.compile(r"(?im)^(\s*credentials\s*:\s*)[^\r\n]+")
_JSON_MEMBER_VALUE_RE = re.compile(
    r"(?im)^(\s*\[?(?:member|path) with value:\s*/?(?:password|passwd|secret|token|api[_-]?key|"
    r"access[_-]?token|refresh[_-]?token|id[_-]?token|session(?:id)?|authorization|credential(?:s)?)\s*:\s*)[^\]\r\n]*\]?\s*$"
)
_JSON_SECRET_RE = re.compile(
    r'(?i)("(?:password|passwd|pass|secret|token|api[_-]?key|access[_-]?token|refresh[_-]?token|'
    r'id[_-]?token|session(?:id)?|authorization|credential(?:s)?)"\s*:\s*")[^"]*(")'
)
_XML_SECRET_RE = re.compile(
    r"(?i)(<(?:password|passwd|pass|secret|token|api[_-]?key|access[_-]?token|refresh[_-]?token|"
    r"id[_-]?token|session(?:id)?|authorization|credential(?:s)?>)[^>]*>)[^<]*(</)"
)
_FORM_ITEM_SENSITIVE_RE = re.compile(
    r'(?im)^(\s*form item:\s*"[^"]*(?:pass(?:word|wd)?|pwd|token|secret|auth(?:orization)?|api[_-]?key|cookie|session|credential)[^"]*"\s*=\s*).*$'
)
_FORM_VALUE_LINE_RE = re.compile(r"(?im)^(\s*value\s*:\s*).*$")
_SECRET_PARAM_NAMES = (
    r"password|passwd|pwd|pass|ses|sid|sess|token|secret|client_?secret|refresh_?token|id_?token|access_?token|"
    r"api[_-]?key|apikey|auth(?:orization)?|session(?:id|_?key|_?token)?|sig(?:nature)?|credential(?:s)?|private[_-]?key|"
    r"code|otp|saml_?response|ticket|assertion|key|jwt|sso(?:_?token)?|nonce|oauth_?token|oauth_?verifier|"
    r"oauth_?consumer_?key|oauth_?signature|x-amz-[a-z-]+|awsaccesskeyid|auth_?code|access_?key(?:id)?|"
    r"secret_?access_?key|security_?token|relay_?state|id_?assertion"
)
_QUERY_PARAM_RE = re.compile(
    r"(?i)([?&](?:" + _SECRET_PARAM_NAMES + r")=)[^&\s\"'<>]+"
)
# Bare name=value pairs (form bodies / stream previews) without a leading ?/&.
_BARE_PARAM_RE = re.compile(
    r"(?i)(?<![?&A-Za-z0-9_])((?:" + _SECRET_PARAM_NAMES + r")=)[^&\s\"'<>]+"
)
# Strip an entire URI query string when it contains any name=value pair (unknown names included).
_QUERY_STRING_RE = re.compile(
    r"(?i)(\?)(?:[a-z0-9_%.\-~]+=[^&\s\"'<>]*)(?:&[^\s\"'<>]*)*"
)
# tshark -V prints lines like `Request URI Query […]: code=...&key=...`.
_QUERY_PARAM_LINE_RE = re.compile(
    r"(?im)^(\s*(?:request uri )?query(?: parameter)?\s*(?:\[[^\]]*\])?\s*:\s*).*$"
)
_REQUEST_ARG_LINE_RE = re.compile(r"(?im)^(\s*request (?:arg(?:ument)?|parameter)\s*:\s*)[^\r\n]*")
_JSON_VALUE_LINE_RE = re.compile(r"(?im)^(\s*\[?(?:string|number) value\s*:\s*)[^\r\n]*")
_SECRET_PATH_SEGMENT_RE = re.compile(
    r"(?i)(/(?:reset|auth|login|token|secret|key|session|password|credential)/)[^/\s\"'<>]+"
)
_SENSITIVE_KEY_LINE_RE = re.compile(
    r"(?i)(password|passwd|secret|token|api[_-]?key|access[_-]?token|refresh[_-]?token|id[_-]?token|authorization|credential)"
)


def redact_sensitive_text(text: str) -> str:
    """Redact common credential headers/lines from raw packet/stream previews."""
    if not text:
        return text
    text = _AUTH_HEADER_RE.sub(r"\1[REDACTED]", text)
    text = _COOKIE_HEADER_RE.sub(r"\1[REDACTED]", text)
    text = _APIKEY_HEADER_RE.sub(r"\1[REDACTED]", text)
    text = _AUTH_TOKEN_HEADER_RE.sub(r"\1[REDACTED]", text)
    text = _GENERIC_SENSITIVE_HEADER_RE.sub(r"\1[REDACTED]", text)
    text = _PASSWORD_LINE_RE.sub(r"\1[REDACTED]", text)
    text = _FTP_PASS_LINE_RE.sub(r"\1[REDACTED]", text)
    text = _REDIS_AUTH_LINE_RE.sub(r"\1[REDACTED]", text)
    text = _IMAP_LOGIN_LINE_RE.sub(r"\1[REDACTED]", text)
    text = _CREDENTIALS_LINE_RE.sub(r"\1[REDACTED]", text)
    text = _JSON_MEMBER_VALUE_RE.sub(r"\1[REDACTED]", text)
    text = _JSON_SECRET_RE.sub(r"\1[REDACTED]\2", text)
    text = _XML_SECRET_RE.sub(r"\1[REDACTED]\2", text)
    text = _QUERY_STRING_RE.sub(r"\1[REDACTED]", text)
    text = _QUERY_PARAM_RE.sub(r"\1[REDACTED]", text)
    text = _BARE_PARAM_RE.sub(r"\1[REDACTED]", text)
    text = _QUERY_PARAM_LINE_RE.sub(r"\1[REDACTED]", text)
    text = _REQUEST_ARG_LINE_RE.sub(r"\1[REDACTED]", text)
    text = _SECRET_PATH_SEGMENT_RE.sub(r"\1[REDACTED]", text)
    # tshark -V prints a sensitive key/form item followed by a separate "Value:" line,
    # and JSON dissectors may print `String value:` before the sensitive `Key:`.
    lines = text.splitlines(keepends=True)
    redact_next_value = False
    for i, line in enumerate(lines):
        if _FORM_ITEM_SENSITIVE_RE.match(line):
            lines[i] = _FORM_ITEM_SENSITIVE_RE.sub(r"\1[REDACTED]", line)
            redact_next_value = True
            continue
        if redact_next_value and _FORM_VALUE_LINE_RE.match(line):
            lines[i] = _FORM_VALUE_LINE_RE.sub(r"\1[REDACTED]", line)
            redact_next_value = False
            continue
        if redact_next_value and _JSON_VALUE_LINE_RE.match(line):
            lines[i] = _JSON_VALUE_LINE_RE.sub(r"\1[REDACTED]", line)
            redact_next_value = False
            continue
        if redact_next_value and re.match(r"(?i)^\s*(?:key|string|number)\s*:\s*", line):
            continue  # tshark -V emits Key/String/Number before Value for a member
        if _SENSITIVE_KEY_LINE_RE.search(line) and re.search(r"(?i)key|member|name", line):
            redact_next_value = True
            # JSON dissectors can print `String value:` immediately before the sensitive key;
            # redact the nearest preceding value line within a small window.
            for j in range(i - 1, max(-1, i - 4), -1):
                if re.match(r"(?i)^\s*\[?(?:string|number) value\s*:", lines[j]):
                    lines[j] = re.sub(r"(?i)^(\s*\[?(?:string|number) value\s*:\s*).*?$", r"\1[REDACTED]", lines[j])
                    break
            continue
        if line.strip():
            redact_next_value = False
    return "".join(lines)


def sanitize_rows(rows: Sequence[dict[str, Any]] | None) -> list[dict[str, Any]]:
    """Redact credential patterns (query-string tokens, auth headers, form secrets) from row values.

    Applied before evidence rows are written to the query ledger and before they are returned
    to the model, so URI/Info columns cannot persist or expose query-string credentials.
    """
    out: list[dict[str, Any]] = []
    for row in rows or []:
        if not isinstance(row, dict):
            continue
        clean: dict[str, Any] = {}
        for k, v in row.items():
            if isinstance(v, str) and v:
                clean[k] = redact_sensitive_text(v)
            else:
                clean[k] = v
        out.append(clean)
    return out


def clamp(value: float, lo: float, hi: float) -> float:
    return max(lo, min(hi, value))
