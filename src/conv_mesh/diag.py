"""Local hybrid diagnostic ring and zero-code conv-mesh-diag/v1 exporter.

Pure Python 3.11+ stdlib. Strictly zero outbound network calls.
Default capture records slow-path and error transitions only (MAX=64 rows,
zero fast-path writes on clean allows). Opt-in CONV_MESH_DIAG_CAPTURE=1
records up to 256 events for active bug reproduction.
"""

from __future__ import annotations

import ast
import hashlib
import json
import os
import platform
import re
import secrets
import sqlite3
import sys
import threading
import time
import traceback
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Mapping, Optional, Sequence, Tuple
from urllib.parse import quote

from conv_mesh import __version__ as CONV_MESH_VERSION

DIAG_SCHEMA_VERSION = "conv-mesh-diag/v1"
MAX_BUNDLE_BYTES = 131072
DEFAULT_RING_MAX = 64
REPRO_RING_MAX = 256
VALID_REDACT_MODES: Tuple[str, ...] = ("strict", "paths-only", "none")

_TRUE_ENV_VALUES = frozenset({"1", "true", "yes", "on"})
_WIN_DRIVE_RE = re.compile(r"[A-Za-z]:(?:\\\\|\\|/)")
_POSIX_HOME_RE = re.compile(r"/(?:Users|home)/[A-Za-z0-9._-]+/")

_DIAG_SCHEMA_STATEMENTS: Tuple[str, ...] = (
    """
    CREATE TABLE IF NOT EXISTS mesh_diag_ring (
        event_id INTEGER PRIMARY KEY AUTOINCREMENT,
        recorded_ns INTEGER NOT NULL,
        event_kind TEXT NOT NULL,
        payload_json TEXT NOT NULL
    )
    """,
    "CREATE INDEX IF NOT EXISTS idx_mesh_diag_ring_kind ON mesh_diag_ring(event_kind, event_id)",
)


def is_full_diag_capture_enabled() -> bool:
    """Return True when opt-in full diagnostic repro capture is enabled."""
    raw = os.environ.get("CONV_MESH_DIAG_CAPTURE", "0")
    return str(raw).strip().lower() in _TRUE_ENV_VALUES


def _to_ro_uri(db_path: Path) -> str:
    posix_str = db_path.resolve().as_posix()
    encoded = quote(posix_str, safe="/:")
    if not encoded.startswith("/"):
        encoded = "/" + encoded
    return f"file:{encoded}?mode=ro"


def _open_rw(db_path: Path) -> sqlite3.Connection:
    db_path.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(str(db_path), timeout=3.0, isolation_level=None)
    conn.execute("PRAGMA busy_timeout=3000;")
    mode_row = conn.execute("PRAGMA journal_mode;").fetchone()
    if not mode_row or str(mode_row[0]).strip().lower() != "wal":
        conn.execute("PRAGMA journal_mode=WAL;")
    conn.execute("PRAGMA synchronous=NORMAL;")
    conn.execute("BEGIN IMMEDIATE")
    for stmt in _DIAG_SCHEMA_STATEMENTS:
        conn.execute(stmt)
    return conn


def _open_ro(db_path: Path) -> Optional[sqlite3.Connection]:
    if not db_path.is_file():
        return None
    conn = sqlite3.connect(_to_ro_uri(db_path), uri=True, timeout=1.5)
    conn.row_factory = sqlite3.Row
    return conn


def _type_skeleton(val: Any, *, depth: int = 0, max_depth: int = 4) -> Any:
    """Convert any JSON value into its key-and-type skeleton copying zero string values."""
    if val is None:
        return "null"
    if isinstance(val, bool):
        return "bool"
    if isinstance(val, int):
        return "int"
    if isinstance(val, float):
        return "float"
    if isinstance(val, str):
        return "str"
    if isinstance(val, Mapping):
        if depth >= max_depth:
            return "dict"
        out: Dict[str, Any] = {}
        for idx, (k, v) in enumerate(sorted(val.items(), key=lambda kv: str(kv[0]))):
            if idx >= 32:
                out["__truncated_keys__"] = "int"
                break
            clean_k = "".join(ch for ch in str(k)[:48] if 0x20 <= ord(ch) <= 0x7E)
            if clean_k:
                out[clean_k] = _type_skeleton(v, depth=depth + 1, max_depth=max_depth)
        return out
    if isinstance(val, (list, tuple)):
        if not val:
            return "list[]"
        if depth >= max_depth:
            return "list"
        first_sig = _type_skeleton(val[0], depth=depth + 1, max_depth=max_depth)
        if isinstance(first_sig, str):
            return f"list[{first_sig}]"
        return [first_sig]
    return type(val).__name__


def extract_wire_key_type_skeleton(
    payload: Any,
    *,
    detected_host_schema: str = "generic",
    hook_event: str = "PreToolUse",
    tool_category: str = "other",
) -> Dict[str, Any]:
    """Emit a zero-value IDE hook key-and-type skeleton."""
    tree = _type_skeleton(payload, depth=0, max_depth=4) if isinstance(payload, Mapping) else {}
    return {
        "detected_host_schema": str(detected_host_schema or "generic")[:32],
        "hook_event": str(hook_event or "PreToolUse")[:32],
        "tool_category": str(tool_category or "other")[:24],
        "key_type_tree": tree if isinstance(tree, dict) else {"value": str(tree)},
    }


def _loc_bucket(line_count: int) -> str:
    if line_count <= 50:
        return "1-50"
    if line_count <= 200:
        return "51-200"
    if line_count <= 500:
        return "201-500"
    if line_count <= 1500:
        return "501-1500"
    return "1500+"


def _line_ending_style(raw_bytes: bytes) -> str:
    has_crlf = b"\r\n" in raw_bytes
    stripped = raw_bytes.replace(b"\r\n", b"")
    has_lf = b"\n" in stripped
    if has_crlf and has_lf:
        return "mixed"
    if has_crlf:
        return "crlf"
    return "lf"


def _classify_python_spans_structural(source: str) -> Tuple[str, List[Dict[str, Any]]]:
    try:
        tree = ast.parse(source)
    except SyntaxError:
        return "syntax_error", []

    out: List[Dict[str, Any]] = []

    def _visit(nodes: Sequence[ast.AST], parent_qual: str = "", depth: int = 0) -> None:
        for node in nodes:
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
                qual = f"{parent_qual}.{node.name}" if parent_qual else node.name
                start = int(getattr(node, "lineno", 1) or 1)
                end = max(start, int(getattr(node, "end_lineno", start) or start))
                out.append(
                    {
                        "raw_sym": qual,
                        "raw_parent": parent_qual,
                        "node_kind": type(node).__name__,
                        "start_line": start,
                        "end_line": end,
                        "nesting_depth": depth,
                        "extractor_rule": "py_ast",
                    }
                )
                if isinstance(node, ast.ClassDef):
                    _visit(node.body, qual, depth + 1)

    _visit(tree.body)
    return "ok", out


def build_ast_topology_trace(
    file_path: Path | str,
    tool_args: Optional[Mapping[str, Any]] = None,
    *,
    peer_symbols: Sequence[str] = (),
    source_text: Optional[str] = None,
    advisory_outcome: str = "",
) -> Dict[str, Any]:
    """Capture structural AST span outline and edit-resolution telemetry (zero source code copied)."""
    from conv_mesh.hooks.symbol_advisory import (
        _collect_edit_line_ranges,
        _collect_edit_snippets,
        extract_edit_touched_symbols,
        extract_symbol_spans,
    )

    path = Path(file_path)
    ext = path.suffix.lower() or ".unknown"
    args = tool_args if isinstance(tool_args, Mapping) else {}
    raw_bytes = b""
    text = source_text
    parse_status = "ok"
    if text is None:
        try:
            if not path.is_file():
                parse_status = "io_error"
                text = ""
            elif path.stat().st_size > 512 * 1024:
                parse_status = "too_large"
                text = ""
            else:
                raw_bytes = path.read_bytes()
                text = raw_bytes.decode("utf-8", errors="ignore")
        except OSError:
            parse_status = "io_error"
            text = ""
    else:
        raw_bytes = text.encode("utf-8", errors="ignore")

    line_style = _line_ending_style(raw_bytes)
    loc_bucket = _loc_bucket(len(text.splitlines()) if text else 0)
    parser_backend = "python_ast" if ext in (".py", ".pyi") else "brace_regex"
    raw_spans: List[Dict[str, Any]] = []

    if parse_status == "ok":
        if ext in (".py", ".pyi"):
            parse_status, raw_spans = _classify_python_spans_structural(text)
        elif ext in (".rs", ".ts", ".tsx", ".js", ".jsx", ".mjs", ".cjs", ".go", ".c", ".cc", ".cpp", ".cxx", ".h", ".hh", ".hpp"):
            for name, st, en in extract_symbol_spans(text, ext):
                raw_spans.append(
                    {
                        "raw_sym": name,
                        "raw_parent": "",
                        "node_kind": "BraceDecl",
                        "start_line": int(st),
                        "end_line": int(en),
                        "nesting_depth": 0,
                        "extractor_rule": "brace_regex",
                    }
                )
        else:
            parse_status = "unsupported_ext"

    explicit_ranges = _collect_edit_line_ranges(args)
    snippets = _collect_edit_snippets(args)
    edit_ranges: List[List[int]] = [[int(s), int(e)] for s, e in explicit_ranges]
    match_method = "explicit_line_range" if explicit_ranges else "unresolved"
    if not explicit_ranges and snippets and text:
        for snip in snippets:
            pos = text.find(snip)
            if pos >= 0:
                s_ln = text.count("\n", 0, pos) + 1
                e_ln = s_ln + snip.count("\n")
                edit_ranges.append([s_ln, e_ln])
                match_method = "exact_text_offset"
                break

    own_syms = extract_edit_touched_symbols(path, args, source_text=text) if parse_status == "ok" else []
    if match_method == "unresolved" and own_syms:
        match_method = "def_regex_fallback"
    peer_list = [str(s).strip() for s in peer_symbols if str(s).strip()]
    overlap = sorted(set(own_syms) & set(peer_list))
    eff_outcome = advisory_outcome
    if not eff_outcome:
        if overlap:
            eff_outcome = "OVERLAP"
        elif own_syms and peer_list:
            eff_outcome = "DISJOINT"
        else:
            eff_outcome = "EMPTY_FALLBACK"

    return {
        "raw_file": str(path.as_posix()),
        "language_ext": ext[:16],
        "parser_backend": parser_backend,
        "parse_status": parse_status,
        "line_ending_style": line_style,
        "file_loc_bucket": loc_bucket,
        "raw_spans": raw_spans[:64],
        "edit_resolution": {
            "edit_line_ranges": edit_ranges[:16],
            "snippet_match_method": match_method,
            "raw_own_syms": own_syms[:12],
            "raw_peer_syms": peer_list[:12],
            "raw_overlap_syms": overlap[:12],
            "advisory_outcome": eff_outcome,
        },
    }


def sanitize_exception_frames(exc: BaseException, *, error_category: str = "INTERNAL_ERROR") -> Dict[str, Any]:
    """Extract only conv_mesh package frames (module, func, line) with zero raw paths or secrets."""
    trace_frames = traceback.extract_tb(exc.__traceback__) if exc.__traceback__ is not None else []
    frames_out: List[Dict[str, Any]] = []
    for fr in trace_frames:
        posix_fn = str(fr.filename or "").replace("\\", "/")
        idx = posix_fn.find("conv_mesh/")
        if idx < 0:
            continue
        mod_rel = posix_fn[idx:].removesuffix(".py").replace("/", ".")
        frames_out.append(
            {
                "module": mod_rel[:80],
                "func": str(fr.name or "<module>")[:64],
                "line": int(fr.lineno or 0),
            }
        )
    return {
        "exc_type": f"{type(exc).__module__}.{type(exc).__name__}"[:80],
        "error_category": str(error_category or "INTERNAL_ERROR")[:48],
        "frames": frames_out[:12],
    }


def record_diag_event(
    db_path: Path | str,
    event_kind: str,
    payload: Mapping[str, Any],
    *,
    full_capture: Optional[bool] = None,
    now_ns: Optional[int] = None,
) -> bool:
    """Append a bounded event to mesh_diag_ring (MAX=64 default, MAX=256 in repro mode)."""
    target = Path(db_path)
    eff_full = is_full_diag_capture_enabled() if full_capture is None else bool(full_capture)
    cap = REPRO_RING_MAX if eff_full else DEFAULT_RING_MAX
    ts = int(now_ns if now_ns is not None else time.time_ns())
    clean_kind = str(event_kind or "protocol_event").strip()[:32]
    try:
        blob = json.dumps(dict(payload), separators=(",", ":"), ensure_ascii=True, allow_nan=False)
    except Exception:
        return False
    if len(blob.encode("utf-8")) > 16384:
        return False

    conn: Optional[sqlite3.Connection] = None
    try:
        conn = _open_rw(target)
        cur = conn.execute(
            "INSERT INTO mesh_diag_ring (recorded_ns, event_kind, payload_json) VALUES (?, ?, ?)",
            (ts, clean_kind, blob),
        )
        max_id = int(cur.lastrowid or 0)
        if max_id > cap:
            conn.execute("DELETE FROM mesh_diag_ring WHERE event_id <= ?", (max_id - cap,))
        conn.execute("COMMIT")
        return True
    except Exception:
        if conn is not None and conn.in_transaction:
            try:
                conn.execute("ROLLBACK")
            except Exception:
                pass
        return False
    finally:
        if conn is not None:
            try:
                conn.close()
            except Exception:
                pass


class _EphemeralAnonymizer:
    """Per-export salted anonymizer preserving equality within one trace only."""

    def __init__(self, redact_mode: str = "strict") -> None:
        self.mode = redact_mode if redact_mode in VALID_REDACT_MODES else "strict"
        self._salt = secrets.token_bytes(16)
        self._files: Dict[str, str] = {}
        self._actors: Dict[str, str] = {}
        self._syms: Dict[str, str] = {}
        self._slots: Dict[str, str] = {}
        self.raw_paths_included = 0
        self.raw_identifiers_included = 0

    def _key(self, namespace: str, raw: str) -> str:
        return hashlib.sha256(self._salt + namespace.encode("ascii") + b"|" + raw.encode("utf-8", errors="ignore")).hexdigest()

    def map_file(self, raw_path: str) -> str:
        clean = str(raw_path or "").strip()
        if not clean:
            return ""
        if self.mode == "none":
            self.raw_paths_included += 1
            return clean
        k = self._key("file", clean.lower() if sys.platform == "win32" else clean)
        if k not in self._files:
            self._files[k] = f"file_{len(self._files) + 1:02d}"
        return self._files[k]

    def map_actor(self, raw_cid: str) -> str:
        clean = str(raw_cid or "").strip()
        if not clean:
            return "peer_0"
        if self.mode == "none":
            self.raw_identifiers_included += 1
            return clean[:48]
        k = self._key("actor", clean)
        if k not in self._actors:
            idx = len(self._actors)
            label = chr(ord("A") + idx) if idx < 26 else f"P{idx + 1}"
            self._actors[k] = f"peer_{label}"
        return self._actors[k]

    def map_sym(self, raw_sym: str) -> str:
        clean = str(raw_sym or "").strip()
        if not clean:
            return ""
        if self.mode in ("paths-only", "none"):
            self.raw_identifiers_included += 1
            return clean[:64]
        k = self._key("sym", clean)
        if k not in self._syms:
            self._syms[k] = f"sym_{len(self._syms) + 1:02d}"
        return self._syms[k]

    def map_slot(self, raw_slot: str) -> str:
        clean = str(raw_slot or "").strip()
        if not clean:
            return "slot_00"
        if self.mode == "none":
            self.raw_identifiers_included += 1
            return clean[:48]
        k = self._key("slot", clean.lower())
        if k not in self._slots:
            self._slots[k] = f"slot_{len(self._slots) + 1:02d}"
        return self._slots[k]


def _collect_host_sensitive_tokens() -> List[Tuple[str, str]]:
    tokens: List[Tuple[str, str]] = []
    home_str = str(Path.home())
    if len(home_str) >= 4:
        tokens.append(("home_dir", home_str))
        tokens.append(("home_dir_posix", home_str.replace("\\", "/")))
    for label, env_k in (("username", "USERNAME"), ("user", "USER"), ("computername", "COMPUTERNAME"), ("hostname", "HOSTNAME")):
        v = str(os.environ.get(env_k, "") or "").strip()
        if len(v) >= 4:
            tokens.append((label, v))
    node_name = str(platform.node() or "").strip()
    if len(node_name) >= 4:
        tokens.append(("platform_node", node_name))
    return tokens


def run_privacy_self_audit(
    payload_bytes: bytes,
    *,
    redact_mode: str = "strict",
    source_bytes_copied: int = 0,
    raw_paths_included: int = 0,
    raw_identifiers_included: int = 0,
) -> Dict[str, Any]:
    """Scan serialized bundle bytes for personal paths, usernames, hostnames, and size ceiling."""
    text = payload_bytes.decode("utf-8", errors="replace")
    low_text = text.lower()
    violations: List[str] = []
    user_or_host_hits = 0

    if len(payload_bytes) > MAX_BUNDLE_BYTES:
        violations.append(f"BUNDLE_TOO_LARGE:{len(payload_bytes)}>{MAX_BUNDLE_BYTES}")

    if redact_mode == "strict":
        if source_bytes_copied > 0:
            violations.append(f"SOURCE_BYTES_NONZERO:{source_bytes_copied}")
        if raw_paths_included > 0:
            violations.append(f"RAW_PATHS_NONZERO:{raw_paths_included}")
        if raw_identifiers_included > 0:
            violations.append(f"RAW_IDENTIFIERS_NONZERO:{raw_identifiers_included}")
        if _WIN_DRIVE_RE.search(text):
            violations.append("WINDOWS_DRIVE_PATH_DETECTED")
        if _POSIX_HOME_RE.search(text):
            violations.append("POSIX_HOME_PATH_DETECTED")
        for label, tok in _collect_host_sensitive_tokens():
            if tok.lower() in low_text:
                user_or_host_hits += 1
                violations.append(f"HOST_TOKEN_DETECTED:{label}")

    return {
        "source_bytes_copied": int(source_bytes_copied),
        "raw_paths_included": int(raw_paths_included),
        "raw_identifiers_included": int(raw_identifiers_included),
        "usernames_or_hostnames_included": int(user_or_host_hits),
        "bundle_bytes": len(payload_bytes),
        "self_audit_passed": len(violations) == 0,
        "violations": violations,
    }


def compute_bug_fingerprint(
    wire_skeletons: Sequence[Mapping[str, Any]],
    protocol_events: Sequence[Mapping[str, Any]],
    ast_traces: Sequence[Mapping[str, Any]],
    internal_exceptions: Sequence[Mapping[str, Any]],
) -> str:
    """Deterministic fingerprint over host schema, reason code, parser backend, and top frame."""
    host = str(wire_skeletons[-1].get("detected_host_schema") or "generic") if wire_skeletons else "generic"
    reason = "NONE"
    for ev in reversed(protocol_events):
        rc = str(ev.get("reason_code") or "").strip()
        if rc and rc not in ("ALLOW", "SLOT_ACQUIRED", "LEASE_ACQUIRED"):
            reason = rc
            break
    parser = str(ast_traces[-1].get("parser_backend") or "none") if ast_traces else "none"
    top_frame = "none"
    if internal_exceptions:
        frames = internal_exceptions[-1].get("frames") or ()
        if frames and isinstance(frames[-1], Mapping):
            f = frames[-1]
            top_frame = f"{f.get('module', '')}:{f.get('func', '')}:{f.get('line', 0)}"
    seed = f"{host}|{reason}|{parser}|{top_frame}".encode("utf-8")
    return "sha256:" + hashlib.sha256(seed).hexdigest()[:16]


def _serialize_bundle(bundle: Mapping[str, Any]) -> bytes:
    return (json.dumps(bundle, indent=2, ensure_ascii=True, allow_nan=False) + "\n").encode("utf-8")


def build_support_bundle(
    project_root: Path | str = ".",
    *,
    db_path: Optional[Path | str] = None,
    data_dir: Optional[Path | str] = None,
    redact_mode: str = "strict",
) -> Dict[str, Any]:
    """Assemble and self-audit a conv-mesh-diag/v1 bundle strictly read-only."""
    from conv_mesh.config import load_config
    from conv_mesh.hooks.ide_installers import detect_present_ides
    from conv_mesh.paths import resolve_db_path
    from conv_mesh.worktree_queue import check_git_version

    mode = str(redact_mode or "strict").strip().lower()
    if mode not in VALID_REDACT_MODES:
        raise ValueError(f"Invalid redact_mode {redact_mode!r}. Expected one of {VALID_REDACT_MODES}.")

    root = Path(project_root).expanduser().resolve()
    cfg = load_config(root, data_dir=data_dir)
    eff_db = Path(db_path).expanduser().resolve() if db_path is not None else resolve_db_path(root, config=cfg, ensure_exclude=False)
    _git_ok, git_ver, _git_msg = check_git_version(root)
    detected_ides = detect_present_ides(root)

    raw_rows: List[Tuple[int, int, str, Dict[str, Any]]] = []
    if eff_db.is_file():
        ro_conn: Optional[sqlite3.Connection] = None
        try:
            ro_conn = _open_ro(eff_db)
            if ro_conn is not None:
                tables = {str(r[0]) for r in ro_conn.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall()}
                if "mesh_diag_ring" in tables:
                    for row in ro_conn.execute(
                        "SELECT event_id, recorded_ns, event_kind, payload_json FROM mesh_diag_ring ORDER BY event_id ASC"
                    ).fetchall():
                        try:
                            parsed = json.loads(str(row["payload_json"] or "{}"))
                            if isinstance(parsed, dict):
                                raw_rows.append((int(row["event_id"]), int(row["recorded_ns"]), str(row["event_kind"]), parsed))
                        except Exception:
                            continue
        except Exception:
            pass
        finally:
            if ro_conn is not None:
                try:
                    ro_conn.close()
                except Exception:
                    pass

    anon = _EphemeralAnonymizer(redact_mode=mode)
    wire_skeletons: List[Dict[str, Any]] = []
    ast_traces: List[Dict[str, Any]] = []
    protocol_events: List[Dict[str, Any]] = []
    internal_exceptions: List[Dict[str, Any]] = []

    base_ns = raw_rows[0][1] if raw_rows else time.time_ns()
    seq = 0
    for _eid, rec_ns, kind, obj in raw_rows:
        if kind == "wire_skeleton":
            wire_skeletons.append(
                {
                    "detected_host_schema": str(obj.get("detected_host_schema") or "generic")[:32],
                    "hook_event": str(obj.get("hook_event") or "PreToolUse")[:32],
                    "tool_category": str(obj.get("tool_category") or "other")[:24],
                    "key_type_tree": obj.get("key_type_tree") if isinstance(obj.get("key_type_tree"), dict) else {},
                }
            )
        elif kind == "ast_topology":
            fid = anon.map_file(str(obj.get("raw_file") or obj.get("file_id") or ""))
            span_outline: List[Dict[str, Any]] = []
            for sp in obj.get("raw_spans") or obj.get("span_outline") or ():
                if not isinstance(sp, Mapping):
                    continue
                sid = anon.map_sym(str(sp.get("raw_sym") or sp.get("sym_id") or ""))
                pid = anon.map_sym(str(sp.get("raw_parent") or sp.get("parent_id") or ""))
                span_outline.append(
                    {
                        "sym_id": sid,
                        "parent_id": pid,
                        "node_kind": str(sp.get("node_kind") or "Unknown")[:32],
                        "start_line": int(sp.get("start_line") or 0),
                        "end_line": int(sp.get("end_line") or 0),
                        "nesting_depth": int(sp.get("nesting_depth") or 0),
                        "extractor_rule": str(sp.get("extractor_rule") or "unknown")[:24],
                    }
                )
            er = obj.get("edit_resolution") if isinstance(obj.get("edit_resolution"), Mapping) else {}
            ast_traces.append(
                {
                    "file_id": fid or "file_00",
                    "language_ext": str(obj.get("language_ext") or ".unknown")[:16],
                    "parser_backend": str(obj.get("parser_backend") or "unknown")[:24],
                    "parse_status": str(obj.get("parse_status") or "ok")[:24],
                    "line_ending_style": str(obj.get("line_ending_style") or "lf")[:16],
                    "file_loc_bucket": str(obj.get("file_loc_bucket") or "1-50")[:16],
                    "span_outline": span_outline[:64],
                    "edit_resolution": {
                        "edit_line_ranges": list(er.get("edit_line_ranges") or ())[:16],
                        "snippet_match_method": str(er.get("snippet_match_method") or "unresolved")[:32],
                        "own_sym_ids": [anon.map_sym(str(s)) for s in (er.get("raw_own_syms") or er.get("own_sym_ids") or ())[:12]],
                        "peer_sym_ids": [anon.map_sym(str(s)) for s in (er.get("raw_peer_syms") or er.get("peer_sym_ids") or ())[:12]],
                        "overlap_ids": [anon.map_sym(str(s)) for s in (er.get("raw_overlap_syms") or er.get("overlap_ids") or ())[:12]],
                        "advisory_outcome": str(er.get("advisory_outcome") or "EMPTY_FALLBACK")[:24],
                    },
                }
            )
        elif kind == "internal_exception":
            internal_exceptions.append(
                {
                    "exc_type": str(obj.get("exc_type") or "Exception")[:80],
                    "error_category": str(obj.get("error_category") or "INTERNAL_ERROR")[:48],
                    "frames": list(obj.get("frames") or ())[:12],
                }
            )
        else:
            seq += 1
            res_raw = str(obj.get("resource_id") or obj.get("resource_key") or "")
            res_kind = str(obj.get("resource_kind") or "file")
            res_mapped = anon.map_file(res_raw) if res_kind in ("file", "manifest") else anon.map_slot(res_raw)
            protocol_events.append(
                {
                    "seq": seq,
                    "rel_ms": round(max(0.0, (rec_ns - base_ns) / 1e6), 3),
                    "host_schema": str(obj.get("host_schema") or "generic")[:32],
                    "actor_id": anon.map_actor(str(obj.get("actor_id") or obj.get("owner_cid") or "")),
                    "resource_kind": res_kind[:16],
                    "resource_id": res_mapped or "res_00",
                    "op": str(obj.get("op") or "claim")[:24],
                    "fencing_token_before": int(obj.get("fencing_token_before") or 0),
                    "fencing_token_after": int(obj.get("fencing_token_after") or 0),
                    "decision": str(obj.get("decision") or "allow")[:16],
                    "reason_code": str(obj.get("reason_code") or "ALLOW")[:48],
                    "elapsed_ms": round(float(obj.get("elapsed_ms") or 0.0), 3),
                }
            )

    os_family = "windows" if sys.platform == "win32" else ("darwin" if sys.platform == "darwin" else "linux")
    py_ver = f"{sys.version_info[0]}.{sys.version_info[1]}.x"
    git_ver_str = f"{git_ver[0]}.{git_ver[1]}.x" if git_ver and len(git_ver) >= 2 else "unknown"
    sq_parts = sqlite3.sqlite_version.split(".")
    sq_ver_str = f"{sq_parts[0]}.{sq_parts[1]}.x" if len(sq_parts) >= 2 else sqlite3.sqlite_version

    bundle: Dict[str, Any] = {
        "schema": DIAG_SCHEMA_VERSION,
        "generated_utc": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "redact_mode": mode,
        "bug_fingerprint": compute_bug_fingerprint(wire_skeletons, protocol_events, ast_traces, internal_exceptions),
        "privacy_audit": {},
        "environment": {
            "conv_mesh_version": CONV_MESH_VERSION,
            "python_version": py_ver,
            "git_version": git_ver_str,
            "sqlite_version": sq_ver_str,
            "os_family": os_family,
            "detected_ides": list(detected_ides),
            "config_profile": {
                "slots_policy": str(cfg.slot_policy),
                "metrics_profile": str(getattr(cfg, "metrics_profile", "minimal")),
                "symbol_advisory": bool(getattr(cfg, "symbol_advisory", False)),
                "a2a_bridge": str(os.environ.get("CONV_MESH_ENABLE_A2A_BRIDGE", "0")).strip().lower() in _TRUE_ENV_VALUES,
                "trusted_tier_b": bool(cfg.trusted),
                "command_rule_count": len(cfg.command_rules),
                "hierarchy_parent_count": len(cfg.hierarchies),
            },
        },
        "wire_skeletons": wire_skeletons[-32:],
        "ast_topology_traces": ast_traces[-16:],
        "protocol_events": protocol_events[-128:],
        "internal_exceptions": internal_exceptions[-16:],
    }

    # Trim oldest events if serialized payload exceeds 128 KiB ceiling
    for _ in range(8):
        raw_pass = _serialize_bundle(bundle)
        if len(raw_pass) <= MAX_BUNDLE_BYTES - 512:
            break
        if len(bundle["protocol_events"]) > 16:
            bundle["protocol_events"] = bundle["protocol_events"][len(bundle["protocol_events"]) // 2 :]
        elif len(bundle["ast_topology_traces"]) > 2:
            bundle["ast_topology_traces"] = bundle["ast_topology_traces"][len(bundle["ast_topology_traces"]) // 2 :]
        elif len(bundle["wire_skeletons"]) > 4:
            bundle["wire_skeletons"] = bundle["wire_skeletons"][len(bundle["wire_skeletons"]) // 2 :]
        else:
            break

    # Two-pass privacy self-audit so bundle_bytes reflects exact final byte count
    bundle["privacy_audit"] = {
        "source_bytes_copied": 0,
        "raw_paths_included": anon.raw_paths_included,
        "raw_identifiers_included": anon.raw_identifiers_included,
        "usernames_or_hostnames_included": 0,
        "bundle_bytes": 0,
        "self_audit_passed": True,
        "violations": [],
    }
    first_bytes = _serialize_bundle(bundle)
    audit = run_privacy_self_audit(
        first_bytes,
        redact_mode=mode,
        source_bytes_copied=0,
        raw_paths_included=anon.raw_paths_included,
        raw_identifiers_included=anon.raw_identifiers_included,
    )
    bundle["privacy_audit"] = audit
    final_bytes = _serialize_bundle(bundle)
    audit["bundle_bytes"] = len(final_bytes)
    if len(final_bytes) > MAX_BUNDLE_BYTES:
        audit["self_audit_passed"] = False
        audit["violations"].append(f"BUNDLE_TOO_LARGE:{len(final_bytes)}>{MAX_BUNDLE_BYTES}")
    bundle["privacy_audit"] = audit
    return bundle


def format_support_bundle_header(bundle: Mapping[str, Any], saved_path: Optional[Path | str] = None) -> str:
    """Format a concise 15-line Markdown triage header for GitHub Issues or maintainer review."""
    env = bundle.get("environment") if isinstance(bundle.get("environment"), Mapping) else {}
    pa = bundle.get("privacy_audit") if isinstance(bundle.get("privacy_audit"), Mapping) else {}
    ides = ", ".join(env.get("detected_ides") or ()) or "generic"
    lines = [
        "### conv-mesh Diagnostic Summary (`conv-mesh-diag/v1`)",
        f"- **Fingerprint:** `{bundle.get('bug_fingerprint', 'unknown')}`",
        f"- **Version / Env:** `conv-mesh {env.get('conv_mesh_version', CONV_MESH_VERSION)}` | Python `{env.get('python_version', '?')}` | Git `{env.get('git_version', '?')}` | OS `{env.get('os_family', '?')}`",
        f"- **Detected IDEs:** `{ides}` | **Redact Mode:** `{bundle.get('redact_mode', 'strict')}`",
        f"- **Captured Counts:** `{len(bundle.get('protocol_events') or ())}` events | `{len(bundle.get('ast_topology_traces') or ())}` AST traces | `{len(bundle.get('wire_skeletons') or ())}` wire skeletons | `{len(bundle.get('internal_exceptions') or ())}` exceptions",
        f"- **Privacy Self-Audit:** `passed={pa.get('self_audit_passed', False)}` | `source_bytes={pa.get('source_bytes_copied', 0)}` | `raw_paths={pa.get('raw_paths_included', 0)}` | `raw_identifiers={pa.get('raw_identifiers_included', 0)}` | `size={pa.get('bundle_bytes', 0)} B`",
        "- **Zero Telemetry Notice:** This bundle was generated strictly on-disk; nothing was transmitted.",
        "- **Next Step:** Inspect the plain JSON file locally before attaching to a GitHub Issue (`Diagnostic / Scrubbed AST Log` template).",
    ]
    if saved_path:
        lines.append(f"- **Local Bundle Path:** `{str(saved_path).replace(chr(92), '/')}`")
    return "\n".join(lines) + "\n"


def export_support_bundle(
    project_root: Path | str = ".",
    *,
    db_path: Optional[Path | str] = None,
    data_dir: Optional[Path | str] = None,
    redact_mode: str = "strict",
    out_path: Optional[Path | str] = None,
) -> Dict[str, Any]:
    """Build, self-audit, and atomically write a conv-mesh-diag/v1 JSON bundle."""
    from conv_mesh.config import load_config
    from conv_mesh.paths import resolve_db_path

    bundle = build_support_bundle(
        project_root,
        db_path=db_path,
        data_dir=data_dir,
        redact_mode=redact_mode,
    )
    pa = bundle.get("privacy_audit", {})
    if redact_mode == "strict" and not bool(pa.get("self_audit_passed")):
        return {
            "ok": False,
            "reason": "PRIVACY_SELF_AUDIT_FAILED",
            "privacy_audit": pa,
            "path": "",
            "markdown_header": "",
        }

    if out_path is not None and str(out_path).strip():
        dest = Path(out_path).expanduser().resolve()
    else:
        root = Path(project_root).expanduser().resolve()
        cfg = load_config(root, data_dir=data_dir)
        eff_db = Path(db_path).expanduser().resolve() if db_path is not None else resolve_db_path(root, config=cfg, ensure_exclude=False)
        ts_slug = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
        dest = eff_db.parent / f"conv_mesh_support_bundle_{ts_slug}.json"

    payload_bytes = _serialize_bundle(bundle)
    if len(payload_bytes) > MAX_BUNDLE_BYTES:
        return {
            "ok": False,
            "reason": "BUNDLE_SIZE_CEILING_EXCEEDED",
            "bundle_bytes": len(payload_bytes),
            "path": "",
            "markdown_header": "",
        }

    dest.parent.mkdir(parents=True, exist_ok=True)
    tmp = dest.with_name(f".{dest.name}.{os.getpid()}.{threading.get_ident()}.{secrets.token_hex(4)}.tmp")
    with open(tmp, "wb") as fh:
        fh.write(payload_bytes)
        fh.flush()
        os.fsync(fh.fileno())
    os.replace(tmp, dest)

    return {
        "ok": True,
        "path": str(dest).replace("\\", "/"),
        "bug_fingerprint": bundle["bug_fingerprint"],
        "privacy_audit": bundle["privacy_audit"],
        "markdown_header": format_support_bundle_header(bundle, dest),
        "bundle": bundle,
    }
