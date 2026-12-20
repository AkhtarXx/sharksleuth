"""Case workspace: manifest, append-only query ledger, coverage, findings, artifacts."""

from __future__ import annotations

import hashlib
import hmac
import json
import os
import platform
import re
import shutil
from pathlib import Path
from typing import Any, Sequence

from . import __version__
from .models import QueryRecord, compact_query_for_report, normalize_coverage, normalize_finding
from .util import (
    PolicyError,
    ProcResult,
    SharkSleuthError,
    append_jsonl,
    ensure_within,
    is_within,
    now_iso,
    read_json,
    read_jsonl,
    redact_argv,
    safe_slug,
    sha256_bytes,
    sha256_file,
    sha256_text,
    truncate_text,
    utc_now,
    write_json,
)
from .wireshark import (
    ToolPaths,
    capinfos_metadata,
    discover_tools,
    inject_tls_secrets,
    require_tools,
    version_info,
)


_CAPTURE_MAGICS = {
    b"\xd4\xc3\xb2\xa1",  # classic pcap, little-endian microseconds
    b"\xa1\xb2\xc3\xd4",  # classic pcap, big-endian microseconds
    b"\x4d\x3c\xb2\xa1",  # classic pcap, little-endian nanoseconds
    b"\xa1\xb2\x3c\x4d",  # classic pcap, big-endian nanoseconds
    b"\x0a\x0d\x0d\x0a",  # pcapng section header block
}


def validate_capture_file_basic(path: str | Path, *, max_bytes: int | None = None) -> Path:
    """Fast preflight: exists, regular file, non-empty, size cap, and pcap/pcapng magic.

    Runs before hashing or launching TShark, so non-capture files (even ones capinfos
    might auto-detect as another format) are rejected cheaply and fail closed.
    """
    p = Path(path).expanduser().resolve()
    if not p.exists():
        raise SharkSleuthError(f"Capture not found: {p}")
    if not p.is_file():
        raise SharkSleuthError(f"Capture is not a file: {p}")
    size = p.stat().st_size
    if size == 0:
        raise SharkSleuthError(f"Capture file is empty (0 bytes): {p}")
    if max_bytes is not None and size > int(max_bytes):
        raise SharkSleuthError(
            f"Capture is too large for this operation ({size:,} bytes; limit {int(max_bytes):,} bytes). "
            "Use the CLI analyze command or raise the configured limit."
        )
    try:
        with open(p, "rb") as fh:
            magic = fh.read(4)
    except OSError as exc:
        raise SharkSleuthError(f"Could not read capture {p}: {exc}") from exc
    if magic not in _CAPTURE_MAGICS:
        raise SharkSleuthError(
            f"Not a pcap or pcapng capture file (unrecognized magic bytes {magic.hex()}): {p}. "
            "SharkSleuth accepts classic pcap and pcapng captures."
        )
    return p


def _canonical(obj: Any) -> str:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


SIGNING_KEY_ENV = "SHARKSLEUTH_SIGNING_KEY"
REQUIRE_KEYED_ENV = "SHARKSLEUTH_REQUIRE_SIGNING_KEY"


def _require_keyed() -> bool:
    return str(os.environ.get(REQUIRE_KEYED_ENV, "")).strip().lower() in {"1", "true", "yes", "on"}


def _key_id(key: str) -> str:
    return hashlib.sha256(key.encode("utf-8")).hexdigest()[:12]


def _file_digest(path: Path, key: str | None = None) -> str:
    h = hmac.new(key.encode("utf-8"), digestmod=hashlib.sha256) if key else hashlib.sha256()
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest()


def _chain_hash(prev_hash: str, record_without_chain: dict[str, Any], key: str | None = None) -> str:
    payload = dict(record_without_chain)
    payload.pop("chain_hash", None)
    payload["prev_hash"] = prev_hash
    data = (prev_hash + "\n" + _canonical(payload)).encode("utf-8")
    if key:
        return hmac.new(key.encode("utf-8"), data, hashlib.sha256).hexdigest()
    return sha256_text(data.decode("utf-8"))


class Case:
    """A local case directory. The original capture is never modified."""

    def __init__(self, case_dir: str | Path, capture_path: str | Path, tools: ToolPaths,
                 *, manifest: dict[str, Any] | None = None, resume: bool = False):
        self.dir = Path(case_dir).resolve()
        self.raw_dir = self.dir / "raw"
        self.working_dir = self.dir / "working"
        self.artifacts_dir = self.dir / "artifacts"
        self.report_dir = self.dir / "report"
        self.export_root = self.dir / "exported"
        self.manifest_path = self.dir / "manifest.json"
        self.queries_path = self.dir / "queries.jsonl"
        self.coverage_path = self.dir / "coverage.json"
        self.findings_path = self.dir / "findings.json"
        self.original_capture = Path(capture_path).resolve()
        if not self.original_capture.exists():
            raise SharkSleuthError(f"Capture not found: {self.original_capture}")
        if not self.original_capture.is_file():
            raise SharkSleuthError(f"Capture is not a file: {self.original_capture}")
        self.tools = tools
        require_tools(tools)
        self.resume = resume
        for d in (self.dir, self.raw_dir, self.working_dir, self.artifacts_dir, self.report_dir, self.export_root):
            d.mkdir(parents=True, exist_ok=True)
        self.capture_sha256 = sha256_file(self.original_capture)
        self.active_capture: Path = self.original_capture
        self.manifest: dict[str, Any] = manifest or {}
        env_key = os.environ.get(SIGNING_KEY_ENV) or None
        self.env_signing_key: str | None = env_key
        existing_mode = ((self.manifest.get("integrity") or {}).get("mode") if self.manifest else None)
        # Keyed cases use the env key; unkeyed existing cases keep signing_key None but retain
        # env_signing_key so _integrity_key can refuse a keyed->unkeyed downgrade.
        self.signing_key: str | None = env_key if (not self.manifest or existing_mode == "hmac-sha256") else None
        # Strict query-ledger load: malformed JSONL must never be silently skipped.
        self._ledger_error: str | None = None
        raw_queries: list[dict[str, Any]] = []
        if self.queries_path.exists():
            try:
                with open(self.queries_path, "r", encoding="utf-8") as fh:
                    for lineno, line in enumerate(fh, start=1):
                        if not line.strip():
                            continue
                        try:
                            obj = json.loads(line)
                            if not isinstance(obj, dict):
                                raise ValueError("record is not an object")
                            raw_queries.append(obj)
                        except (json.JSONDecodeError, ValueError) as exc:
                            self._ledger_error = f"Malformed query ledger at line {lineno}: {exc}"
                            break
            except OSError as exc:
                self._ledger_error = f"Could not read query ledger: {exc}"
        self._queries: list[QueryRecord] = []
        for lineno, d in enumerate(raw_queries, start=1):
            try:
                self._queries.append(QueryRecord.from_dict(d))
            except (TypeError, ValueError) as exc:
                if self._ledger_error is None:
                    self._ledger_error = f"Malformed query ledger record {lineno}: {exc}"
                break
        max_num = 0
        for q in self._queries:
            m = re.match(r"^Q-(\d+)$", q.id or "")
            if m:
                max_num = max(max_num, int(m.group(1)))
        self._query_counter = max(max_num, len(self._queries))
        self._last_hash = self._queries[-1].chain_hash if self._queries else ""

    # ---------- construction / persistence ----------

    @classmethod
    def create(cls, capture_path: str | Path, *, case_dir: str | Path | None = None,
               tools: ToolPaths | None = None, tshark_path: str | None = None,
               config: dict[str, Any] | None = None, resume: bool = False,
               allow_broken_ledger: bool = False) -> "Case":
        tools = tools or discover_tools(tshark_path or ((config or {}).get("tools") or {}).get("tshark_path"))
        require_tools(tools)
        cap = validate_capture_file_basic(capture_path)
        if case_dir is None:
            stamp = utc_now().strftime("%Y%m%d-%H%M%S")
            base = Path.cwd() / "sharksleuth-cases"
            candidate = base / f"{safe_slug(cap.stem)}-{stamp}"
            n = 2
            while candidate.exists() and any(candidate.iterdir()):
                candidate = base / f"{safe_slug(cap.stem)}-{stamp}-{n}"
                n += 1
            case_dir = candidate
        cdir = Path(case_dir).resolve()
        manifest_path = cdir / "manifest.json"
        if cdir.exists() and any(cdir.iterdir()):
            if not resume:
                raise SharkSleuthError(
                    f"Case directory already exists and is not empty: {cdir}. "
                    "Use a new --case-dir, or pass --resume to continue an existing case for the same capture."
                )
            existing = read_json(manifest_path, None)
            if not existing:
                raise SharkSleuthError(f"Cannot resume: no manifest.json in {cdir}")
        else:
            existing = None
        case = cls(cdir, cap, tools, manifest=existing, resume=resume and existing is not None)
        if existing is not None:
            recorded_sha = (existing.get("capture") or {}).get("sha256")
            if not recorded_sha:
                raise SharkSleuthError("Cannot resume: existing manifest is missing capture.sha256; use a new --case-dir.")
            if recorded_sha != case.capture_sha256:
                raise SharkSleuthError("Existing case manifest belongs to a different capture; use a new --case-dir.")
            ok, msg = case.verify_query_chain()
            if not ok and not allow_broken_ledger:
                raise SharkSleuthError(f"Cannot resume: query ledger integrity check failed: {msg}")
            return case
        # New case: enforce keyed-evidence policy before creating an unkeyed manifest.
        if _require_keyed() and not (os.environ.get(SIGNING_KEY_ENV) or "").strip():
            raise SharkSleuthError(
                f"{REQUIRE_KEYED_ENV} is set but {SIGNING_KEY_ENV} is missing; refusing to create an unkeyed case"
            )
        # New case: run capinfos once and write the manifest.
        meta = capinfos_metadata(tools, cap)
        vi = version_info(tools)
        case.manifest = {
            "case_id": cdir.name,
            "tool_version": __version__,
            "created_at": now_iso(),
            "updated_at": now_iso(),
            "python": platform.python_version(),
            "platform": platform.platform(),
            "capture": {
                "path": str(cap),
                "name": cap.name,
                "sha256": case.capture_sha256,
                "size_bytes": cap.stat().st_size,
                "packets": meta.get("packets"),
                "duration_s": meta.get("duration_s"),
                "start_time": meta.get("start_time"),
                "end_time": meta.get("end_time"),
                "file_type": meta.get("file_type"),
                "encapsulation": meta.get("encapsulation"),
                "snaplen": meta.get("snaplen"),
                "strict_time_order": meta.get("strict_time_order"),
                "capinfos_sha256": meta.get("sha256"),
                "interfaces": meta.get("encapsulation"),
            },
            "toolchain": {
                "tshark_version": vi.get("version"),
                "tshark_line": vi.get("line"),
                "features": vi.get("features"),
                "tools": vi.get("tools"),
            },
            "decryption": {"enabled": False},
            "provider": None,
            "mode": "deterministic",
            "status": "created",
            "ledger_anchor": {"count": 0, "last_hash": ""},
            "artifact_anchors": {},
            "integrity": ({"mode": "hmac-sha256", "key_id": _key_id(case.signing_key)} if case.signing_key else {"mode": "unkeyed"}),
        }
        case.save_manifest()
        return case

    def save_manifest(self) -> None:
        self.manifest["updated_at"] = now_iso()
        write_json(self.manifest_path, self.manifest)

    def update_manifest(self, **kwargs: Any) -> None:
        for k, v in kwargs.items():
            self.manifest[k] = v
        self.save_manifest()

    @property
    def case_id(self) -> str:
        return str(self.manifest.get("case_id") or self.dir.name)

    @property
    def capture_meta(self) -> dict[str, Any]:
        return self.manifest.get("capture") or {}

    # ---------- safe paths / artifacts ----------

    def artifact_path(self, name: str) -> Path:
        safe = re.sub(r"[^A-Za-z0-9._-]+", "_", Path(name).name)
        if not safe or safe in {".", ".."}:
            raise PolicyError("Invalid artifact name")
        p = (self.artifacts_dir / safe).resolve()
        if not is_within(p, self.artifacts_dir):
            raise PolicyError("Artifact path escapes the case directory")
        return p

    def write_artifact(self, name: str, data: str | bytes) -> Path:
        p = self.artifact_path(name)
        if isinstance(data, str):
            p.write_text(data, encoding="utf-8", newline="\n")
        else:
            p.write_bytes(data)
        return p

    # ---------- query ledger ----------

    def next_query_id(self) -> str:
        existing = {q.id for q in self._queries}
        while True:
            self._query_counter += 1
            qid = f"Q-{self._query_counter:03d}"
            if qid not in existing:
                return qid

    def log_query(self, tool: str, argv: Sequence[str], *, exit_code: int = 0, duration_ms: int = 0,
                  stdout: str = "", summary: str = "", matched: int | None = None,
                  returned: int | None = None, truncated: bool = False, error: str | None = None,
                  rows: list[dict[str, Any]] | None = None, actor: str = "engine",
                  extra: dict[str, Any] | None = None, meta: dict[str, Any] | None = None,
                  row_cap: int = 500) -> QueryRecord:
        qid = self.next_query_id()
        rec = QueryRecord(
            id=qid, tool=tool, argv=redact_argv(list(argv)), exit_code=int(exit_code),
            duration_ms=int(duration_ms), started_at=now_iso(), stdout_sha256=sha256_text(stdout or ""),
            summary=truncate_text(summary or "", 600, suffix="…"), matched=matched,
            returned=returned, truncated=bool(truncated), error=truncate_text(error, 800) if error else None,
            rows=(rows or [])[:max(1, int(row_cap))], actor=actor, prev_hash=self._last_hash, meta=meta or {},
        )
        record_dict = rec.to_dict(include_rows=True)
        if extra:
            record_dict.update(extra)
        rec.chain_hash = _chain_hash(self._last_hash, record_dict, self.signing_key)
        record_dict["chain_hash"] = rec.chain_hash
        append_jsonl(self.queries_path, record_dict)
        self._queries.append(rec)
        self._last_hash = rec.chain_hash
        # Anchor the ledger in the manifest so trailing truncation/deletion is detectable.
        self.manifest["ledger_anchor"] = {"count": len(self._queries), "last_hash": self._last_hash}
        try:
            self.save_manifest()
        except OSError:
            pass
        return rec

    def log_proc(self, tool: str, argv: Sequence[str], result: ProcResult, *, summary: str = "",
                 matched: int | None = None, returned: int | None = None, truncated: bool = False,
                 rows: list[dict[str, Any]] | None = None, actor: str = "engine",
                 error: str | None = None, meta: dict[str, Any] | None = None,
                 row_cap: int = 500) -> QueryRecord:
        return self.log_query(
            tool, argv, exit_code=result.returncode, duration_ms=result.duration_ms,
            stdout=result.stdout, summary=summary, matched=matched, returned=returned,
            truncated=truncated, error=error or (result.stderr[:500] if result.returncode != 0 else None),
            rows=rows, actor=actor, meta=meta, row_cap=row_cap,
        )

    def load_queries(self, include_rows: bool = True) -> list[dict[str, Any]]:
        rows = [r for r in read_jsonl(self.queries_path) if isinstance(r, dict)]
        # Normalize the id key so a corrupt/legacy record cannot crash report/verify paths;
        # verify_query_chain still fails closed on the missing/invalid id.
        for r in rows:
            raw_id = r.get("id")
            if not isinstance(raw_id, str) or not raw_id:
                r["id"] = ""
        if not include_rows:
            for r in rows:
                r.pop("rows", None)
        return rows

    def get_query(self, qid: str) -> dict[str, Any] | None:
        for q in self.load_queries(include_rows=True):
            if q.get("id") == qid:
                return q
        return None

    def report_queries(self) -> list[dict[str, Any]]:
        return [compact_query_for_report(q) for q in self.load_queries(include_rows=False)]

    def _read_ledger_strict(self) -> tuple[list[dict[str, Any]] | None, str | None]:
        """Parse every non-empty JSONL line strictly; never skip corrupt/non-object records."""
        if not self.queries_path.exists():
            return [], None
        records: list[dict[str, Any]] = []
        try:
            with open(self.queries_path, "r", encoding="utf-8") as fh:
                for lineno, line in enumerate(fh, start=1):
                    if not line.strip():
                        continue
                    try:
                        obj = json.loads(line)
                    except json.JSONDecodeError as exc:
                        return None, f"Malformed query ledger at line {lineno}: {exc}"
                    if not isinstance(obj, dict):
                        return None, f"Malformed query ledger at line {lineno}: record is not a JSON object"
                    records.append(obj)
        except OSError as exc:
            return None, f"Could not read query ledger: {exc}"
        return records, None

    def _integrity_key(self) -> tuple[str | None, str | None]:
        """Return (signing_key, error) according to the manifest integrity mode."""
        mode = str((self.manifest.get("integrity") or {}).get("mode") or "unkeyed")
        if mode == "unkeyed":
            if getattr(self, "env_signing_key", None):
                return None, (f"{SIGNING_KEY_ENV} is set but the manifest integrity mode is 'unkeyed' "
                              "(possible keyed->unkeyed downgrade); refusing unkeyed verification")
            if _require_keyed():
                return None, "Keyed evidence required (SHARKSLEUTH_REQUIRE_SIGNING_KEY) but the manifest is unkeyed"
            return None, None
        if mode != "hmac-sha256":
            return None, f"Unknown manifest integrity mode: {mode!r}"
        if not self.signing_key:
            return None, f"Signing key required: set {SIGNING_KEY_ENV} for this keyed case"
        expected_id = str((self.manifest.get("integrity") or {}).get("key_id") or "")
        if expected_id and expected_id != _key_id(self.signing_key):
            return None, "Signing key does not match the manifest key_id"
        return self.signing_key, None

    def verify_query_chain(self) -> tuple[bool, str]:
        records, parse_error = self._read_ledger_strict()
        if parse_error or records is None:
            return False, parse_error or "Malformed query ledger"
        key, key_error = self._integrity_key()
        if key_error:
            return False, key_error
        prev = ""
        seen_ids: set[str] = set()
        for i, rec in enumerate(records, start=1):
            qid = rec.get("id")
            if not qid or qid in seen_ids:
                return False, f"Query chain broken at record {i}: missing or duplicate query id {qid!r}"
            seen_ids.add(qid)
            expected = _chain_hash(prev, rec, key)
            if rec.get("prev_hash", "") != prev:
                return False, f"Query chain broken at record {i} ({qid}): prev_hash mismatch"
            if rec.get("chain_hash", "") != expected:
                return False, f"Query chain broken at record {i} ({qid}): chain_hash mismatch"
            prev = rec.get("chain_hash", "")
        anchor = self.manifest.get("ledger_anchor")
        if not isinstance(anchor, dict) or not anchor:
            return False, "Query ledger manifest anchor is missing; the ledger cannot be verified end-to-end"
        try:
            anchor_count = int(anchor.get("count", -1))
        except (TypeError, ValueError):
            return False, "Query ledger manifest anchor is malformed (count is not an integer)"
        if anchor_count != len(records) or anchor.get("last_hash", "") != prev:
            return False, (f"Query ledger does not match manifest anchor: anchor count={anchor.get('count')} "
                           f"vs ledger {len(records)}; trailing records may have been removed or altered")
        return True, f"Query chain intact ({len(records)} records)"

    # ---------- coverage / findings ----------

    def _update_artifact_anchor(self, key: str, path: Path) -> None:
        anchors = dict(self.manifest.get("artifact_anchors") or {})
        anchors[key] = _file_digest(path, self.signing_key)
        self.manifest["artifact_anchors"] = anchors
        self.save_manifest()

    def check_artifact_anchors(self) -> tuple[bool, str]:
        """Check findings.json/coverage.json/report-data.json against manifest anchors.

        With SHARKSLEUTH_SIGNING_KEY set at case creation, anchors are HMAC-SHA256; otherwise
        they are unkeyed SHA-256 (accidental-edit detection only).
        """
        key, key_error = self._integrity_key()
        if key_error:
            return False, key_error
        anchors = self.manifest.get("artifact_anchors")
        if not isinstance(anchors, dict) or not anchors:
            return False, "Artifact integrity anchors are missing from the manifest (legacy or modified case)"
        for key, path, label in (("findings_sha256", self.findings_path, "findings.json"),
                                 ("coverage_sha256", self.coverage_path, "coverage.json")):
            expected = anchors.get(key)
            if not isinstance(expected, str) or not expected:
                return False, f"Artifact integrity anchor for {label} is missing from the manifest"
            if not path.exists():
                return False, f"Anchored artifact {label} is missing"
            if _file_digest(path, self.signing_key) != expected:
                return False, f"{label} does not match its manifest anchor (edited or replaced after analysis)"
        rd_path = self.artifacts_dir / "report-data.json"
        rd_expected = anchors.get("report_data_sha256")
        if rd_expected or rd_path.exists():
            if not isinstance(rd_expected, str) or not rd_expected:
                return False, "Artifact integrity anchor for artifacts/report-data.json is missing from the manifest"
            if not rd_path.exists():
                return False, "Anchored artifact artifacts/report-data.json is missing"
            if _file_digest(rd_path, self.signing_key) != rd_expected:
                return False, "artifacts/report-data.json does not match its manifest anchor (edited or replaced after analysis)"
        return True, "Findings, coverage, and report-data artifacts match manifest anchors"

    def write_coverage(self, checks: list[dict[str, Any]]) -> list[dict[str, Any]]:
        norm = [normalize_coverage(c) for c in checks]
        write_json(self.coverage_path, norm)
        self._update_artifact_anchor("coverage_sha256", self.coverage_path)
        return norm

    def load_coverage(self) -> list[dict[str, Any]]:
        data = read_json(self.coverage_path, [])
        if data is None:
            return []
        if not isinstance(data, list):
            raise SharkSleuthError(f"coverage.json must contain a JSON array: {self.coverage_path}")
        return [c for c in data if isinstance(c, dict)]

    def write_findings(self, findings: list[dict[str, Any]]) -> list[dict[str, Any]]:
        norm = [normalize_finding(f, index=i + 1) for i, f in enumerate(findings)]
        write_json(self.findings_path, norm)
        self._update_artifact_anchor("findings_sha256", self.findings_path)
        return norm

    def load_findings(self) -> list[dict[str, Any]]:
        data = read_json(self.findings_path, [])
        if data is None:
            return []
        if not isinstance(data, list):
            raise SharkSleuthError(f"findings.json must contain a JSON array: {self.findings_path}")
        return [f for f in data if isinstance(f, dict)]

    def add_artifact_json(self, name: str, obj: Any) -> Path:
        p = self.artifact_path(name)
        write_json(p, obj)
        if p.name == "report-data.json":
            self._update_artifact_anchor("report_data_sha256", p)
        return p

    # ---------- decryption ----------

    def prepare_decrypted(self, keylog: str | Path) -> dict[str, Any]:
        """Create a working copy with TLS secrets embedded; never modify the original."""
        keylog_path = Path(keylog).expanduser().resolve()
        if not keylog_path.exists():
            raise SharkSleuthError(f"TLS keylog not found: {keylog_path}")
        out = self.working_dir / f"decrypted-{self.capture_sha256[:8]}.pcapng"
        if out.exists():
            out.unlink()  # regenerate in our own working dir only
        res = inject_tls_secrets(self.tools, self.original_capture, keylog_path, out)
        if not res.get("ok"):
            err = (res.get("result").stderr if res.get("result") else "")[:800]
            err = err.replace(str(keylog_path), "<KEYLOG>").replace(keylog_path.name, "<KEYLOG>")
            raise SharkSleuthError(f"Could not inject TLS secrets: {err}")
        self.active_capture = out
        self.manifest["decryption"] = {
            "enabled": True,
            "method": "editcap --inject-secrets tls (working copy)",
            "working_copy": str(out),
            "original_unchanged": True,
            "decryption_verified": False,
            "note": "Working copy contains decryption secrets. Keep local; never share; delete when done.",
        }
        self.manifest["capture"]["working_sha256"] = sha256_file(out)
        self.save_manifest()
        # Log the operation without storing the keylog path.
        self.log_query(
            "editcap --inject-secrets", ["editcap", "--inject-secrets", "tls,<KEYLOG>", str(self.original_capture), str(out)],
            exit_code=0, duration_ms=0, stdout="", summary="Created decrypted working copy (keylog path redacted)", actor="engine",
        )
        # Verify keylog match and decoded TLS plaintext so coverage/tool readiness cannot be
        # satisfied merely by unrelated cleartext HTTP elsewhere in the capture.
        try:
            from .tls_readiness import assess_decryption
            info = assess_decryption(self, keylog_path)
            self.manifest["decryption"].update(info)
        except Exception as exc:  # noqa: BLE001
            self.manifest["decryption"].update({
                "decryption_verified": False,
                "verification_error": str(exc)[:300].replace(str(keylog_path), "<KEYLOG>").replace(keylog_path.name, "<KEYLOG>"),
            })
        self.save_manifest()
        return {"working_copy": str(out), "sha256": self.manifest["capture"]["working_sha256"],
                "decryption_verified": bool(self.manifest["decryption"].get("decryption_verified")),
                "matched_client_randoms": self.manifest["decryption"].get("matched_client_randoms"),
                "plaintext_frames": self.manifest["decryption"].get("plaintext_frames")}

    def working_capture(self) -> Path:
        return self.active_capture


class SavedCase:
    """Artifact-only view of a saved case for offline report rendering.

    Does not require the original capture or TShark to exist. Only report/rendering
    operations use this; ``verify`` still opens the full Case because it re-executes
    queries against the capture.
    """

    def __init__(self, case_dir: str | Path):
        self.dir = Path(case_dir).expanduser().resolve()
        self.manifest_path = self.dir / "manifest.json"
        manifest = read_json(self.manifest_path, None)
        if not manifest or not isinstance(manifest, dict):
            raise SharkSleuthError(f"No case manifest found in {self.dir}")
        self.manifest: dict[str, Any] = manifest
        mode = str((manifest.get("integrity") or {}).get("mode") or "unkeyed")
        env_key = os.environ.get(SIGNING_KEY_ENV) or None
        self.env_signing_key: str | None = env_key
        self.signing_key: str | None = env_key if mode == "hmac-sha256" else None
        self.artifacts_dir = self.dir / "artifacts"
        self.report_dir = self.dir / "report"
        self.queries_path = self.dir / "queries.jsonl"
        self.coverage_path = self.dir / "coverage.json"
        self.findings_path = self.dir / "findings.json"
        cap = (manifest.get("capture") or {}).get("path")
        self.original_capture = Path(cap) if cap else self.dir / "capture-unavailable"

    @property
    def case_id(self) -> str:
        return str(self.manifest.get("case_id") or self.dir.name)

    @property
    def capture_meta(self) -> dict[str, Any]:
        return self.manifest.get("capture") or {}

    def load_findings(self) -> list[dict[str, Any]]:
        data = read_json(self.findings_path, [])
        if data is None:
            return []
        if not isinstance(data, list):
            raise SharkSleuthError(f"findings.json must contain a JSON array: {self.findings_path}")
        return [f for f in data if isinstance(f, dict)]

    def load_coverage(self) -> list[dict[str, Any]]:
        data = read_json(self.coverage_path, [])
        if data is None:
            return []
        if not isinstance(data, list):
            raise SharkSleuthError(f"coverage.json must contain a JSON array: {self.coverage_path}")
        return [c for c in data if isinstance(c, dict)]

    def load_queries(self, include_rows: bool = True) -> list[dict[str, Any]]:
        rows = [r for r in read_jsonl(self.queries_path) if isinstance(r, dict)]
        # Normalize the id key so a corrupt/legacy record cannot crash offline report rendering;
        # verify_query_chain still fails closed on the missing/invalid id.
        for r in rows:
            raw_id = r.get("id")
            if not isinstance(raw_id, str) or not raw_id:
                r["id"] = ""
        if not include_rows:
            for r in rows:
                r.pop("rows", None)
        return rows

    def verify_query_chain(self) -> tuple[bool, str]:
        """Offline ledger integrity check for saved-case reporting (strict lines + manifest anchor)."""
        if not self.queries_path.exists():
            records: list[dict[str, Any]] = []
        else:
            records = []
            try:
                with open(self.queries_path, "r", encoding="utf-8") as fh:
                    for lineno, line in enumerate(fh, start=1):
                        if not line.strip():
                            continue
                        try:
                            obj = json.loads(line)
                        except json.JSONDecodeError as exc:
                            return False, f"Malformed query ledger at line {lineno}: {exc}"
                        if not isinstance(obj, dict):
                            return False, f"Malformed query ledger at line {lineno}: record is not a JSON object"
                        records.append(obj)
            except OSError as exc:
                return False, f"Could not read query ledger: {exc}"
        key, key_error = self._integrity_key()
        if key_error:
            return False, key_error
        prev = ""
        seen: set[str] = set()
        for i, rec in enumerate(records, start=1):
            qid = rec.get("id")
            if not qid or qid in seen:
                return False, f"Query chain broken at record {i}: missing or duplicate query id {qid!r}"
            seen.add(qid)
            expected = _chain_hash(prev, rec, self.signing_key)
            if rec.get("prev_hash", "") != prev or rec.get("chain_hash", "") != expected:
                return False, f"Query chain broken at record {i} ({qid}): hash mismatch"
            prev = rec.get("chain_hash", "")
        anchor = self.manifest.get("ledger_anchor")
        if not isinstance(anchor, dict) or not anchor:
            return False, "Query ledger manifest anchor is missing; the saved case cannot be verified end-to-end"
        try:
            ac = int(anchor.get("count", -1))
        except (TypeError, ValueError):
            return False, "Query ledger manifest anchor is malformed (count is not an integer)"
        if ac != len(records) or anchor.get("last_hash", "") != prev:
            return False, "Query ledger does not match manifest anchor (tail removed or altered)"
        return True, f"Query chain intact ({len(records)} records)"

    def _integrity_key(self) -> tuple[str | None, str | None]:
        mode = str((self.manifest.get("integrity") or {}).get("mode") or "unkeyed")
        if mode == "unkeyed":
            if getattr(self, "env_signing_key", None):
                return None, (f"{SIGNING_KEY_ENV} is set but the manifest integrity mode is 'unkeyed' "
                              "(possible keyed->unkeyed downgrade); refusing unkeyed verification")
            if _require_keyed():
                return None, "Keyed evidence required (SHARKSLEUTH_REQUIRE_SIGNING_KEY) but the manifest is unkeyed"
            return None, None
        if mode != "hmac-sha256":
            return None, f"Unknown manifest integrity mode: {mode!r}"
        if not self.signing_key:
            return None, f"Signing key required: set {SIGNING_KEY_ENV} for this keyed case"
        expected_id = str((self.manifest.get("integrity") or {}).get("key_id") or "")
        if expected_id and expected_id != _key_id(self.signing_key):
            return None, "Signing key does not match the manifest key_id"
        return self.signing_key, None

    def check_artifact_anchors(self) -> tuple[bool, str]:
        """Offline check of findings.json/coverage.json/report-data.json against manifest anchors."""
        key, key_error = self._integrity_key()
        if key_error:
            return False, key_error
        anchors = self.manifest.get("artifact_anchors")
        if not isinstance(anchors, dict) or not anchors:
            return False, "Artifact integrity anchors are missing from the manifest (legacy or modified case)"
        for key, path, label in (("findings_sha256", self.findings_path, "findings.json"),
                                 ("coverage_sha256", self.coverage_path, "coverage.json")):
            expected = anchors.get(key)
            if not isinstance(expected, str) or not expected:
                return False, f"Artifact integrity anchor for {label} is missing from the manifest"
            if not path.exists():
                return False, f"Anchored artifact {label} is missing"
            if _file_digest(path, self.signing_key) != expected:
                return False, f"{label} does not match its manifest anchor (edited or replaced after analysis)"
        rd_path = self.artifacts_dir / "report-data.json"
        rd_expected = anchors.get("report_data_sha256")
        if rd_expected or rd_path.exists():
            if not isinstance(rd_expected, str) or not rd_expected:
                return False, "Artifact integrity anchor for artifacts/report-data.json is missing from the manifest"
            if not rd_path.exists():
                return False, "Anchored artifact artifacts/report-data.json is missing"
            if _file_digest(rd_path, self.signing_key) != rd_expected:
                return False, "artifacts/report-data.json does not match its manifest anchor (edited or replaced after analysis)"
        return True, "Findings, coverage, and report-data artifacts match manifest anchors"

    def report_queries(self) -> list[dict[str, Any]]:
        return [compact_query_for_report(q) for q in self.load_queries(include_rows=False)]

    def add_artifact_json(self, name: str, obj: Any) -> Path:
        safe = re.sub(r"[^A-Za-z0-9._-]+", "_", Path(name).name)
        if not safe or safe in {".", ".."}:
            raise PolicyError("Invalid artifact name")
        p = (self.artifacts_dir / safe).resolve()
        if not is_within(p, self.artifacts_dir):
            raise PolicyError("Artifact path escapes the case directory")
        self.artifacts_dir.mkdir(parents=True, exist_ok=True)
        write_json(p, obj)
        if p.name == "report-data.json":
            mode = str((self.manifest.get("integrity") or {}).get("mode") or "unkeyed")
            if mode == "hmac-sha256" and not self.signing_key:
                # Do not re-anchor a keyed case with an unkeyed digest when the key is absent
                # (e.g. `report --allow-modified` without the key); that would corrupt anchors.
                return p
            anchors = dict(self.manifest.get("artifact_anchors") or {})
            anchors["report_data_sha256"] = _file_digest(p, self.signing_key)
            self.manifest["artifact_anchors"] = anchors
            write_json(self.manifest_path, self.manifest)
        return p
