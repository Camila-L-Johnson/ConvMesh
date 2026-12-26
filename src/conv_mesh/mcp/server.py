"""Bidirectional multi-workspace stdio MCP server with bounded worker pool."""

from __future__ import annotations

import hashlib
import importlib
import io
import json
import math
import os
import re
import secrets
import sys
import tempfile
import threading
import time
import traceback
import urllib.parse
import urllib.request
from collections import OrderedDict
from concurrent.futures import Future, ThreadPoolExecutor
from dataclasses import asdict, is_dataclass
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional, Sequence, Set, Tuple, Union

from conv_mesh.backend import (
    DEFAULT_MANIFEST_TTL_SEC,
    DEFAULT_SLOT_TTL_SEC,
    MeshBackend,
    create_mesh_backend,
    normalize_slot_key,
)
from conv_mesh.config import ConvMeshConfig, load_config
from conv_mesh.health import (
    NeutralHealthProvider,
    capture_node_health_snapshot,
    create_default_health_provider,
    detect_host_hardware_profile,
    get_local_node_id,
    is_pid_alive,
    resolve_hardware_profile_path,
    sync_node_hardware_to_mesh,
)
from conv_mesh.hooks.wire_adapter import SESSION_ENV_VARS
from conv_mesh.mailbox import poll_inbox as _ro_poll_inbox
from conv_mesh.paths import plugin_data_dir, resolve_db_path, resolve_git_common_dir, resolve_workspace_root, resolve_worktree_base
from conv_mesh.peer_discovery import discover_live_peers, inspect_peer_target_liveness
from conv_mesh.protocols import HealthProvider, MergeVerifier
from conv_mesh.worktree_queue import cleanup_worktree, create_worktree, enqueue_and_merge, list_merge_queue, list_worktrees

from conv_mesh import __version__ as _PKG_VERSION

SERVER_NAME = "conv-mesh"
SERVER_VERSION = _PKG_VERSION
SUPPORTED_PROTOCOL_VERSIONS: Tuple[str, ...] = (
    "2025-06-18",
    "2025-03-26",
    "2024-11-05",
)
PROTOCOL_VERSION = "2025-06-18"
MAX_WORKERS = 8
MAX_WAITER_WORKERS = 4
MAX_STDIN_LINE_BYTES = 4 * 1024 * 1024
MAX_INFLIGHT_REQUESTS = 64
MAX_WORKSPACE_LRU = 16

APP_RESOURCE_URI = "ui://conv-mesh/app.html"
APP_MIME_TYPE = "text/html;profile=mcp-app"
APP_HTML_PATH = Path(__file__).resolve().parent / "ui" / "app.html"
APP_RESOURCE_META: Dict[str, Any] = {
    "ui": {
        "prefersBorder": False,
        "csp": {
            "connectDomains": [],
            "resourceDomains": [],
            "frameDomains": [],
            "baseUriDomains": [],
        },
    }
}

_FALSE_ENV_VALUES = frozenset({"0", "false", "no", "off"})
_IDENTITY_HINT = (
    "Using session-local fallback cid; pass owner_cid or set CONV_MESH_HOLDER_ID "
    "for stable cross-process identity."
)
_EMOJI_RE = re.compile(
    "["
    "\U0001F300-\U0001F9FF"
    "\U0001FA00-\U0001FAFF"
    "\U00002600-\U000026FF"
    "\U00002700-\U000027BF"
    "\U0001F1E6-\U0001F1FF"
    "]",
    flags=re.UNICODE,
)


def _strip_emojis(text: Any) -> str:
    if text is None:
        return ""
    return _EMOJI_RE.sub("", str(text))


def _sanitize_json(value: Any) -> Any:
    if value is None or isinstance(value, (bool, int)):
        return value
    if isinstance(value, float):
        return value if math.isfinite(value) else None
    if isinstance(value, str):
        return _strip_emojis(value)
    if isinstance(value, Path):
        return _strip_emojis(str(value).replace("\\", "/"))
    if isinstance(value, dict):
        return {_strip_emojis(str(k)): _sanitize_json(v) for k, v in value.items()}
    if isinstance(value, (list, tuple)):
        return [_sanitize_json(v) for v in value]
    if isinstance(value, set):
        return [_sanitize_json(v) for v in sorted(value, key=str)]
    return _strip_emojis(str(value))


def _reject_nonstandard_json_constant(token: str) -> Any:
    raise ValueError(f"Non-RFC-8259 JSON constant not allowed: {token!r}")


def _parse_finite_json_float(raw: str) -> float:
    val = float(raw)
    if not math.isfinite(val):
        raise ValueError(f"Non-finite JSON float literal not allowed: {raw!r}")
    return val


def _json_loads_strict(text: str) -> Any:
    try:
        return json.loads(
            text,
            parse_float=_parse_finite_json_float,
            parse_constant=_reject_nonstandard_json_constant,
        )
    except ValueError as exc:
        if isinstance(exc, json.JSONDecodeError):
            raise
        raise json.JSONDecodeError(str(exc), text, 0) from exc


def _parse_bool(val: Any, default: bool, name: str) -> bool:
    if val is None:
        return default
    if isinstance(val, bool):
        return val
    if isinstance(val, int) and val in (0, 1):
        return bool(val)
    if isinstance(val, str):
        s = val.strip().lower()
        if s in ("true", "1", "yes", "on"):
            return True
        if s in ("false", "0", "no", "off"):
            return False
    raise ValueError(f"Invalid boolean for '{name}': {val!r}")


def _parse_int(val: Any, default: int, name: str, lo: int, hi: int) -> int:
    if val is None:
        return default
    if isinstance(val, bool) or not isinstance(val, (int, str)):
        raise ValueError(f"Invalid integer for '{name}': {val!r}")
    iv = int(val)
    if iv < lo or iv > hi:
        raise ValueError(f"Integer '{name}' out of range [{lo}, {hi}]: {iv}")
    return iv


def _parse_float(val: Any, default: float, name: str, lo: float, hi: float) -> float:
    if val is None:
        return default
    if isinstance(val, bool) or not isinstance(val, (int, float, str)):
        raise ValueError(f"Invalid number for '{name}': {val!r}")
    fv = float(val)
    if not math.isfinite(fv) or fv < lo or fv > hi:
        raise ValueError(f"Number '{name}' out of range [{lo}, {hi}]: {fv}")
    return fv


def _parse_optional_str(val: Any, name: str, default: str = "") -> str:
    if val is None:
        return default
    if not isinstance(val, str):
        raise ValueError(f"Expected string for '{name}', got {type(val).__name__}")
    cleaned = _strip_emojis(val).strip()
    return cleaned if cleaned else default


def _parse_required_str(val: Any, name: str) -> str:
    if val is None or not isinstance(val, str):
        if val is not None:
            raise ValueError(f"Expected string for '{name}', got {type(val).__name__}")
        raise ValueError(f"'{name}' must be a non-empty string.")
    cleaned = _strip_emojis(val).strip()
    if not cleaned:
        raise ValueError(f"'{name}' must be a non-empty string.")
    return cleaned


def _parse_str_list(val: Any, name: str) -> List[str]:
    if val is None:
        return []
    if isinstance(val, (list, tuple)):
        out: List[str] = []
        for item in val:
            if not isinstance(item, str):
                raise ValueError(f"Expected string items in '{name}', got {type(item).__name__}")
            s = _strip_emojis(item).strip()
            if s:
                out.append(s)
        return out
    raise ValueError(f"Expected list of strings for '{name}', got {type(val).__name__}")


def _resolve_file_list_arg(args: Dict[str, Any], *keys: str) -> List[str]:
    first_non_empty: Optional[List[str]] = None
    for key in keys:
        if key in args and args.get(key) is not None:
            parsed = _parse_str_list(args.get(key), key)
            if parsed and first_non_empty is None:
                first_non_empty = parsed
    return first_non_empty if first_non_empty is not None else []


def _uri_to_path(raw_uri: str) -> Optional[Path]:
    s = str(raw_uri or "").strip()
    if not s:
        return None
    if s.startswith("file://"):
        parsed = urllib.parse.urlparse(s)
        if parsed.netloc and parsed.netloc.lower() != "localhost":
            return None
        p_str = urllib.request.url2pathname(parsed.path)
        if not p_str:
            return None
        try:
            return Path(p_str).expanduser().resolve()
        except OSError:
            return None
    try:
        return Path(s).expanduser().resolve()
    except OSError:
        return None


def _norm_key(p: Path) -> str:
    s = p.resolve().as_posix()
    return s.lower() if sys.platform == "win32" else s


def _is_within_any_root(target: Path, allowed_roots: Sequence[Path]) -> bool:
    try:
        target_res = target.resolve()
    except OSError:
        return False
    for root in allowed_roots:
        try:
            root_res = root.resolve()
            if sys.platform == "win32":
                t_low = target_res.as_posix().lower().rstrip("/")
                r_low = root_res.as_posix().lower().rstrip("/")
                if t_low == r_low or t_low.startswith(r_low + "/"):
                    return True
            else:
                if target_res == root_res or target_res.is_relative_to(root_res):
                    return True
        except OSError:
            continue
    return False


def _load_trusted_provider(spec: str) -> Any:
    clean = str(spec or "").strip()
    if not clean or ":" not in clean:
        return None
    mod_name, attr_name = clean.split(":", 1)
    mod = importlib.import_module(mod_name)
    obj = getattr(mod, attr_name)
    return obj() if callable(obj) else obj


class McpSession:
    """Thread-safe bidirectional MCP session state with workspace LRU and root validation."""

    def __init__(self) -> None:
        self._lock = threading.RLock()
        self._stdout_lock = threading.Lock()
        self._out_stream: Any = None

        self.client_supports_roots: bool = False
        self.client_roots_list_changed: bool = False
        self.declared_roots: List[Path] = []
        self.active_workspace: Optional[Path] = None
        self.workspace_lru: OrderedDict[str, Dict[str, Any]] = OrderedDict()
        self.session_cid: Optional[str] = None
        self._fallback_cid: str = f"mcp_{os.getpid()}_{secrets.token_hex(4)}"

        self._next_req_id: int = 1
        self._pending: Dict[Any, Tuple[threading.Event, Dict[str, Any]]] = {}
        self._executor: Optional[ThreadPoolExecutor] = None
        self._roots_sync_event = threading.Event()
        self._roots_sync_event.set()
        self._roots_sync_inflight: int = 0
        self._awaiting_initialized_roots: bool = False

    @property
    def fallback_cid(self) -> str:
        with self._lock:
            return self.session_cid or self._fallback_cid

    def attach_output(self, out_stream: Any) -> None:
        with self._lock:
            self._out_stream = out_stream

    def write_frame(self, payload: Union[Dict[str, Any], List[Dict[str, Any]]]) -> None:
        out_stream = self._out_stream
        if out_stream is None:
            return
        line = json.dumps(_sanitize_json(payload), allow_nan=False) + "\n"
        with self._stdout_lock:
            if isinstance(out_stream, (io.RawIOBase, io.BufferedIOBase)) or (
                "b" in str(getattr(out_stream, "mode", ""))
            ):
                out_stream.write(line.encode("utf-8"))
            else:
                out_stream.write(line)
            out_stream.flush()

    def handle_incoming_response(self, msg: Dict[str, Any]) -> bool:
        if "id" not in msg or "method" in msg:
            return False
        msg_id = msg.get("id")
        with self._lock:
            entry = self._pending.pop(msg_id, None)
        if entry is not None:
            evt, box = entry
            box["result"] = msg.get("result")
            box["error"] = msg.get("error")
            evt.set()
        return True

    def send_client_request(
        self,
        method: str,
        params: Optional[Dict[str, Any]] = None,
        *,
        timeout_sec: float = 5.0,
    ) -> Dict[str, Any]:
        with self._lock:
            req_id = f"srv-{self._next_req_id}"
            self._next_req_id += 1
            evt = threading.Event()
            box: Dict[str, Any] = {}
            self._pending[req_id] = (evt, box)
        try:
            self.write_frame({"jsonrpc": "2.0", "id": req_id, "method": method, "params": params or {}})
            if not evt.wait(max(0.05, float(timeout_sec))):
                with self._lock:
                    self._pending.pop(req_id, None)
                raise TimeoutError(f"Client request '{method}' timed out after {timeout_sec}s")
            if box.get("error") is not None:
                raise RuntimeError(f"Client request '{method}' returned error: {box['error']}")
            res = box.get("result")
            return res if isinstance(res, dict) else {}
        except Exception:
            with self._lock:
                self._pending.pop(req_id, None)
            raise

    def update_declared_roots(self, raw_roots: Sequence[Any]) -> List[Path]:
        parsed: List[Path] = []
        seen: Set[str] = set()
        for item in raw_roots or ():
            uri = item.get("uri") if isinstance(item, dict) else str(item or "")
            p = _uri_to_path(str(uri or ""))
            if p is None or not p.exists():
                continue
            key = _norm_key(p)
            if key not in seen:
                seen.add(key)
                parsed.append(p)
        with self._lock:
            self.declared_roots = parsed
            for p in parsed:
                self._touch_workspace_locked(p)
            if parsed and (self.active_workspace is None or not _is_within_any_root(self.active_workspace, parsed)):
                self.active_workspace = parsed[0]
            self._awaiting_initialized_roots = False
            if self._roots_sync_inflight == 0:
                self._roots_sync_event.set()
        return list(parsed)

    def mark_roots_pending_init(self) -> None:
        with self._lock:
            if self.client_supports_roots and self._out_stream is not None:
                self._awaiting_initialized_roots = True
                self._roots_sync_event.clear()

    def begin_roots_sync(self) -> None:
        with self._lock:
            self._awaiting_initialized_roots = False
            self._roots_sync_inflight += 1
            self._roots_sync_event.clear()

    def end_roots_sync(self) -> None:
        with self._lock:
            self._awaiting_initialized_roots = False
            if self._roots_sync_inflight > 0:
                self._roots_sync_inflight -= 1
            if self._roots_sync_inflight == 0:
                self._roots_sync_event.set()

    def _wait_for_roots_sync(self, timeout_sec: float = 2.0) -> None:
        with self._lock:
            should_wait = (
                self.client_supports_roots
                and self._out_stream is not None
                and (self._awaiting_initialized_roots or self._roots_sync_inflight > 0)
            )
            evt = self._roots_sync_event
        if should_wait:
            evt.wait(max(0.05, float(timeout_sec)))

    def refresh_roots_from_client(
        self,
        *,
        timeout_sec: float = 3.0,
        already_begun: bool = False,
    ) -> List[Path]:
        if not already_begun:
            self.begin_roots_sync()
        try:
            with self._lock:
                supported = self.client_supports_roots
                has_out = self._out_stream is not None
            if not supported or not has_out:
                return []
            try:
                res = self.send_client_request("roots/list", {}, timeout_sec=timeout_sec)
                raw_roots = res.get("roots") if isinstance(res, dict) else []
                if isinstance(raw_roots, list):
                    return self.update_declared_roots(raw_roots)
            except Exception:
                pass
            return []
        finally:
            self.end_roots_sync()

    def _allowed_roots_locked(self) -> List[Path]:
        roots: List[Path] = list(self.declared_roots)
        env_allowed = os.environ.get("CONV_MESH_ALLOWED_ROOTS", "").strip()
        if env_allowed:
            for part in env_allowed.split(os.pathsep):
                s = part.strip()
                if s:
                    try:
                        roots.append(Path(s).expanduser().resolve())
                    except OSError:
                        pass
        return roots

    def _touch_workspace_locked(self, root: Path) -> Dict[str, Any]:
        key = _norm_key(root)
        existing = self.workspace_lru.get(key)
        if existing is not None:
            self.workspace_lru.move_to_end(key)
            existing["last_used_ns"] = time.time_ns()
            return existing
        git_info = resolve_git_common_dir(root)
        entry = {
            "key": key,
            "root": root,
            "name": root.name or str(root),
            "worktree_id": git_info.worktree_id,
            "is_git_repo": git_info.is_git_repo,
            "git_common_dir": git_info.git_common_dir,
            "last_used_ns": time.time_ns(),
        }
        self.workspace_lru[key] = entry
        while len(self.workspace_lru) > MAX_WORKSPACE_LRU:
            self.workspace_lru.popitem(last=False)
        return entry

    def resolve_workspace(
        self,
        args: Optional[Dict[str, Any]] = None,
        *,
        set_active: bool = False,
    ) -> Tuple[Path, ConvMeshConfig]:
        explicit_raw = ""
        if isinstance(args, dict) and args.get("project_root") is not None:
            explicit_raw = _parse_required_str(args.get("project_root"), "project_root")

        self._wait_for_roots_sync(timeout_sec=2.0)

        with self._lock:
            allowed = self._allowed_roots_locked()
            if self.client_supports_roots and not allowed:
                raise ValueError("project_root denied: client roots list is empty or pending")
            if explicit_raw:
                cand = Path(explicit_raw).expanduser().resolve()
                if allowed and not _is_within_any_root(cand, allowed):
                    raise ValueError(f"project_root outside declared allowed roots: {cand}")
                eff_root = cand
            elif self.active_workspace is not None:
                eff_root = self.active_workspace
            elif self.declared_roots:
                eff_root = self.declared_roots[0]
            else:
                eff_root = resolve_workspace_root()

            entry = self._touch_workspace_locked(eff_root)
            if set_active or self.active_workspace is None:
                self.active_workspace = eff_root
            if entry.get("git_common_dir") is not None:
                allowed = list(allowed) + [entry["git_common_dir"]]

        cfg = load_config(eff_root)
        return eff_root, cfg

    def validate_subpath(
        self,
        raw_path: str,
        workspace_root: Path,
        *,
        param_name: str,
        allow_data_and_git_dirs: bool = True,
        path_kind: str = "auto",
    ) -> Path:
        self._wait_for_roots_sync(timeout_sec=2.0)
        p = Path(raw_path).expanduser()
        ws_res = workspace_root.resolve()
        cand = (p if p.is_absolute() else (ws_res / p)).resolve()
        with self._lock:
            allowed = self._allowed_roots_locked()
            supports_roots = self.client_supports_roots
        if supports_roots and not allowed:
            raise ValueError(f"{param_name} denied: client roots list is empty or pending")

        kind = str(path_kind or "auto").strip().lower()
        if kind == "auto":
            if not allow_data_and_git_dirs:
                kind = "workspace"
            elif param_name in ("worktree_root", "worktree_path"):
                kind = "worktree"
            elif param_name == "db_path":
                kind = "db"
            else:
                kind = "db"

        pdata = plugin_data_dir().resolve()
        trusted_toml = (pdata / "trusted_repos.toml").resolve()
        if cand == trusted_toml or cand.name.lower() == "trusted_repos.toml" and _is_within_any_root(cand, [pdata]):
            raise ValueError(f"{param_name} targets restricted trust file: {cand}")

        git_info = resolve_git_common_dir(ws_res)
        git_common = git_info.git_common_dir.resolve() if git_info.git_common_dir is not None else None
        git_cm_dir = (git_common / "conv-mesh").resolve() if git_common is not None else None

        in_dot_git = any(part.lower() == ".git" for part in cand.parts)
        if git_common is not None and _is_within_any_root(cand, [git_common]):
            in_dot_git = True
        if in_dot_git:
            if kind != "db" or git_cm_dir is None or not _is_within_any_root(cand, [git_cm_dir]):
                raise ValueError(f"{param_name} inside restricted .git path: {cand}")

        if kind == "workspace":
            if not _is_within_any_root(cand, [ws_res]):
                raise ValueError(f"{param_name} outside workspace root: {cand}")
            if allowed and not _is_within_any_root(cand, allowed):
                raise ValueError(f"{param_name} outside allowed workspace roots: {cand}")
            if _is_within_any_root(cand, [pdata]):
                raise ValueError(f"{param_name} inside restricted plugin data dir: {cand}")
            return cand

        if kind == "worktree":
            wt_base = (pdata / "worktrees").resolve()
            if _is_within_any_root(cand, [pdata]) and not _is_within_any_root(cand, [wt_base]):
                raise ValueError(f"{param_name} inside restricted plugin data subdir: {cand}")
            base_roots: List[Path] = list(allowed) if allowed else [ws_res, Path(tempfile.gettempdir()).resolve()]
            extra_roots = base_roots + [wt_base]
            if not _is_within_any_root(cand, extra_roots):
                raise ValueError(f"{param_name} outside allowed worktree roots: {cand}")
            return cand

        # kind == "db"
        db_pdata_roots = [(pdata / "workspaces").resolve(), (pdata / "data").resolve()]
        if _is_within_any_root(cand, [pdata]) and not _is_within_any_root(cand, db_pdata_roots):
            raise ValueError(f"{param_name} inside restricted plugin data dir: {cand}")
        base_roots = list(allowed) if allowed else [ws_res, Path(tempfile.gettempdir()).resolve()]
        extra_roots = base_roots + db_pdata_roots
        if git_cm_dir is not None:
            extra_roots.append(git_cm_dir)
        if not _is_within_any_root(cand, extra_roots):
            raise ValueError(f"{param_name} outside allowed workspace/data roots: {cand}")
        return cand

    def list_workspaces(self) -> List[Dict[str, Any]]:
        with self._lock:
            active_key = _norm_key(self.active_workspace) if self.active_workspace is not None else ""
            out: List[Dict[str, Any]] = []
            for key, entry in reversed(list(self.workspace_lru.items())):
                out.append(
                    {
                        "path": str(entry["root"]).replace("\\", "/"),
                        "name": entry["name"],
                        "worktree_id": entry["worktree_id"],
                        "is_git_repo": entry["is_git_repo"],
                        "active": key == active_key,
                    }
                )
            return out


_DEFAULT_SESSION = McpSession()


def _resolve_cid_with_meta(
    args: Dict[str, Any],
    *keys: str,
    session: Optional[McpSession] = None,
) -> Tuple[str, bool]:
    for k in keys:
        if k in args and args.get(k) is not None:
            v = args.get(k)
            if not isinstance(v, str):
                raise ValueError(f"Expected string for '{k}', got {type(v).__name__}")
            cleaned = _strip_emojis(v).strip()
            if cleaned:
                return cleaned, False
    for env_key in SESSION_ENV_VARS:
        val = os.environ.get(env_key, "").strip()
        if val:
            return val, False
    if os.environ.get("CONV_MESH_LEGACY_PPID_CID", "").strip() == "1":
        return f"pid_{os.getppid()}", False
    eff_sess = session if session is not None else _DEFAULT_SESSION
    return eff_sess.fallback_cid, True


def _resolve_cid(args: Dict[str, Any], *keys: str, session: Optional[McpSession] = None) -> str:
    cid, _used_fallback = _resolve_cid_with_meta(args, *keys, session=session)
    return cid


def _resolve_session_db_and_backend(
    session: McpSession,
    args: Optional[Dict[str, Any]] = None,
    *,
    set_active_ws: bool = False,
    ensure_exclude: bool = True,
) -> Tuple[Path, ConvMeshConfig, Path, MeshBackend, HealthProvider]:
    eff_root, cfg = session.resolve_workspace(args, set_active=set_active_ws)
    explicit_db: Optional[Path] = None
    if isinstance(args, dict) and args.get("db_path") is not None:
        raw_db = _parse_required_str(args.get("db_path"), "db_path")
        explicit_db = session.validate_subpath(raw_db, eff_root, param_name="db_path")
    db_path = resolve_db_path(eff_root, db_path=explicit_db, config=cfg, ensure_exclude=ensure_exclude)

    hp: HealthProvider = create_default_health_provider(config=cfg)
    if cfg.trusted and cfg.health_provider:
        try:
            loaded_hp = _load_trusted_provider(cfg.health_provider)
            if isinstance(loaded_hp, HealthProvider):
                hp = loaded_hp
        except Exception:
            pass

    eff_prefix = str(getattr(cfg, "table_prefix", "mesh_") or "mesh_").strip() or "mesh_"
    backend = create_mesh_backend(
        db_path=db_path,
        project_root=eff_root,
        config=cfg,
        health_provider=hp,
        table_prefix=eff_prefix,
    )
    return eff_root, cfg, db_path, backend, hp


def _normalize_view_alias(view: str) -> str:
    low = str(view or "slots").strip().lower()
    mapping = {
        "slots": "slots",
        "leases": "slots",
        "overview": "slots",
        "worktrees": "worktrees",
        "merge_queue": "worktrees",
        "mailbox": "mailbox",
        "messages": "mailbox",
        "metrics": "metrics",
        "telemetry": "metrics",
        "analytics": "metrics",
    }
    return mapping.get(low, "slots")


def _enrich_slots_with_liveness(raw_slots: Any, *, local_node_id: str = "") -> List[Dict[str, Any]]:
    out: List[Dict[str, Any]] = []
    if not isinstance(raw_slots, list):
        return out
    loc_node = str(local_node_id or "").strip().lower()
    for item in raw_slots:
        if not isinstance(item, dict):
            continue
        row = dict(item)
        pid_val = int(row.get("pid") or 0)
        owner_node = str(row.get("owner_node_id") or "").strip().lower()
        slot_key = str(row.get("slot_key") or "")
        slot_node = slot_key.split(":", 1)[0].strip().lower() if ":" in slot_key else ""
        eff_node = owner_node or slot_node
        is_remote = bool(
            pid_val > 0
            and loc_node
            and eff_node
            and eff_node not in (loc_node, "local")
        )
        row["pid_remote"] = is_remote
        row["pid_alive"] = False if is_remote else bool(pid_val > 0 and is_pid_alive(pid_val))
        out.append(row)
    return out


def _build_coordination_metrics(
    *,
    slots: List[Dict[str, Any]],
    waiters: List[Dict[str, Any]],
    manifests: List[Dict[str, Any]],
    advisory_files: List[Dict[str, Any]],
    worktrees: List[Dict[str, Any]],
    merge_queue: List[Dict[str, Any]],
    mailbox: List[Dict[str, Any]],
    live_peers: Dict[str, Any],
) -> Dict[str, Any]:
    held = [s for s in slots if str(s.get("health_state") or "") == "HELD" and str(s.get("mode") or "") != "SHARED_PARENT"]
    tainted = [s for s in slots if str(s.get("health_state") or "") == "TAINTED_RECOVERY"]
    live_pid_held = [s for s in held if bool(s.get("pid_alive"))]
    merged_cnt = sum(1 for q in merge_queue if str(q.get("status") or "").upper() == "MERGED")
    conflict_cnt = sum(1 for q in merge_queue if str(q.get("status") or "").upper() == "CONFLICT")
    gate_failed_cnt = sum(1 for q in merge_queue if str(q.get("status") or "").upper() == "GATE_FAILED")
    open_mb = sum(1 for m in mailbox if str(m.get("status") or "").upper() == "OPEN")
    answered_mb = sum(1 for m in mailbox if str(m.get("status") or "").upper() == "ANSWERED")
    linked_wt = sum(1 for w in worktrees if not bool(w.get("is_main")) and not bool(w.get("is_bare")))
    peers_list = list(live_peers.get("peers") or []) if isinstance(live_peers, dict) else []
    active_cids = list(live_peers.get("active_top_level_cids") or []) if isinstance(live_peers, dict) else []
    total_merges = merged_cnt + conflict_cnt + gate_failed_cnt
    merge_pass_pct = round((100.0 * merged_cnt / total_merges), 1) if total_merges > 0 else 100.0
    return {
        "slots_total": len(slots),
        "slots_held": len(held),
        "slots_tainted": len(tainted),
        "slots_live_pid": len(live_pid_held),
        "waiters_active": len(waiters),
        "manifests_locked": len(manifests),
        "advisory_files_active": len(advisory_files),
        "worktrees_total": len(worktrees),
        "worktrees_linked": linked_wt,
        "merge_queue_total": len(merge_queue),
        "merge_queue_merged": merged_cnt,
        "merge_queue_conflicts": conflict_cnt,
        "merge_queue_gate_failed": gate_failed_cnt,
        "merge_pass_rate_pct": merge_pass_pct,
        "mailbox_open": open_mb,
        "mailbox_answered": answered_mb,
        "peers_active": len(active_cids),
        "peers_total": len(peers_list),
    }


def _compute_snapshot_digest(db_snap: Dict[str, Any], ws_root: Path) -> str:
    summary = {
        "workspace_root": str(ws_root).replace("\\", "/"),
        "slots": [(s.get("slot_key"), s.get("version"), s.get("health_state"), s.get("owner_cid")) for s in db_snap.get("slots", [])],
        "manifests": [(m.get("canonical_rel_path"), m.get("version"), m.get("owner_cid")) for m in db_snap.get("manifests", [])],
        "advisory_files": [(a.get("canonical_rel_path"), a.get("version")) for a in db_snap.get("advisory_files", [])],
        "merge_queue": [(q.get("queue_id"), q.get("status"), q.get("updated_ns")) for q in db_snap.get("merge_queue", [])],
        "mailbox_open_count": db_snap.get("mailbox_open_count", 0),
    }
    return hashlib.sha256(json.dumps(summary, sort_keys=True, allow_nan=False).encode("utf-8")).hexdigest()[:16]


def _list_worktrees_safe(
    project_root: Path,
    *,
    health_provider: Optional[HealthProvider] = None,
) -> Tuple[List[Dict[str, Any]], Optional[str]]:
    try:
        specs = list_worktrees(project_root=project_root, health_provider=health_provider)
    except Exception as exc:
        return [], f"worktree list error: {exc}"
    out: List[Dict[str, Any]] = []
    for idx, sp in enumerate(specs):
        d = sp.to_dict() if hasattr(sp, "to_dict") else asdict(sp)
        d["worktree_path"] = str(d.get("worktree_path") or "").replace("\\", "/")
        d["is_main"] = bool(idx == 0 and not d.get("is_bare") and not d.get("is_detached"))
        out.append(d)
    return out, None


def _has_selectable_workspace(session: McpSession, args: Optional[Dict[str, Any]]) -> bool:
    if isinstance(args, dict) and args.get("project_root") is not None:
        return True
    session._wait_for_roots_sync(timeout_sec=2.0)
    with session._lock:
        if session.client_supports_roots and not session._allowed_roots_locked():
            return False
    return True


def _build_unselected_workspace_snapshot(
    session: McpSession,
    *,
    cid: str = "",
    epoch_only: bool = False,
) -> Dict[str, Any]:
    now_ns = time.time_ns()
    if epoch_only:
        return {
            "ok": True,
            "epoch_only": True,
            "schema_version": 1,
            "workspace_selected": False,
            "workspace_root": "",
            "workspaces": session.list_workspaces(),
            "generated_ns": now_ns,
            "change_digest": "no-workspace",
        }
    local_node = capture_node_health_snapshot(node_id=get_local_node_id(None), config=None, now_ns=now_ns, include_hardware=True)
    return {
        "ok": True,
        "schema_version": 1,
        "server_name": SERVER_NAME,
        "server_version": SERVER_VERSION,
        "workspace_selected": False,
        "workspace_root": "",
        "workspaces": session.list_workspaces(),
        "db_path": "",
        "db_exists": False,
        "worktree_id": "",
        "generated_ns": now_ns,
        "viewer_cid": cid,
        "change_digest": "no-workspace",
        "config": {
            "trusted": False,
            "slot_policy": "open",
            "transport_backend": "sqlite",
            "base_branch": "main",
            "hierarchies": {},
        },
        "slots": [],
        "slot_holders": [],
        "waiters": [],
        "tainted_slots": [],
        "node_health": {
            "decision": "ALLOW",
            "allowed": True,
            "local_node": local_node.to_dict(),
            "nodes": [],
        },
        "manifests": [],
        "advisory_files": [],
        "worktrees": [],
        "worktrees_error": None,
        "merge_queue": [],
        "mailbox": [],
        "mailbox_open_count": 0,
        "live_peers": {"peers": [], "active_top_level_cids": []},
        "metrics": {
            "slots_total": 0,
            "slots_held": 0,
            "slots_tainted": 0,
            "slots_live_pid": 0,
            "waiters_active": 0,
            "manifests_locked": 0,
            "advisory_files_active": 0,
            "worktrees_total": 0,
            "worktrees_linked": 0,
            "merge_queue_total": 0,
            "merge_queue_merged": 0,
            "merge_queue_conflicts": 0,
            "merge_queue_gate_failed": 0,
            "merge_pass_rate_pct": 100.0,
            "mailbox_open": 0,
            "mailbox_answered": 0,
            "peers_active": 0,
            "peers_total": 0,
        },
    }


_HW_SYNC_LOCK = threading.Lock()
_HW_SYNC_LAST_TS: Dict[Tuple[str, str], float] = {}
_HW_SYNC_INTERVAL_SEC = 60.0


def _maybe_sync_local_hardware(
    eff_root: Path,
    cfg: ConvMeshConfig,
    db_path: Path,
    backend: MeshBackend,
    now_ns: int,
) -> None:
    """Optional opt-in hardware sync when CONV_MESH_SYNC_HW_ON_READ=1; read-only by default."""
    if str(os.environ.get("CONV_MESH_SYNC_HW_ON_READ", "0")).strip().lower() not in ("1", "true", "yes", "on"):
        return
    if str(os.environ.get("CONV_MESH_NO_HW_SYNC", "0")).strip().lower() in ("1", "true", "yes", "on"):
        return
    if not (db_path.is_file() or (eff_root / ".git").exists() or (eff_root / ".conv_mesh.toml").is_file()):
        return
    node_id = get_local_node_id(cfg)
    cache_key = (str(db_path), node_id)
    now_mono = time.monotonic()
    with _HW_SYNC_LOCK:
        last_ts = _HW_SYNC_LAST_TS.get(cache_key, 0.0)
        if last_ts > 0.0 and (now_mono - last_ts) < _HW_SYNC_INTERVAL_SEC:
            return
        _HW_SYNC_LAST_TS[cache_key] = now_mono
    try:
        prof = detect_host_hardware_profile(node_id=node_id, config=cfg, now_ns=now_ns, use_cache=True)
        need_file = not resolve_hardware_profile_path(db_path).is_file()
        sync_node_hardware_to_mesh(
            eff_root,
            config=cfg,
            db_path=db_path,
            backend=backend,
            profile=prof,
            ttl_sec=300.0,
            persist_file=need_file,
            register_db=True,
            now_ns=now_ns,
        )
    except Exception:
        pass


def _build_snapshot_payload(
    session: McpSession,
    *,
    args: Optional[Dict[str, Any]] = None,
    cid: str = "",
    include_worktrees: bool = True,
    max_items: int = 25,
    set_active_ws: bool = False,
) -> Dict[str, Any]:
    if not _has_selectable_workspace(session, args):
        return _build_unselected_workspace_snapshot(session, cid=cid, epoch_only=False)
    eff_root, cfg, db_path, backend, _hp = _resolve_session_db_and_backend(
        session, args, set_active_ws=set_active_ws, ensure_exclude=False
    )
    now_ns = time.time_ns()
    _maybe_sync_local_hardware(eff_root, cfg, db_path, backend, now_ns)
    mesh_snap = backend.status_snapshot(now_ns=now_ns)

    if type(backend).__name__ == "NatsJetStreamBackend":
        mb_res = backend.poll_inbox(cid or "*", include_answered=True, direction="all", limit=max_items, now_ns=now_ns)
        mailbox_items = mb_res.get("messages", []) if isinstance(mb_res, dict) else []
    else:
        mb_res = _ro_poll_inbox(
            cid=cid or "*",
            include_answered=True,
            direction="all",
            limit=max_items,
            db_path=db_path,
            project_root=eff_root,
            now_ns=now_ns,
        )
        mailbox_items = mb_res.get("messages", []) if isinstance(mb_res, dict) else []

    local_node = capture_node_health_snapshot(node_id=get_local_node_id(cfg), config=cfg, now_ns=now_ns, include_hardware=True)
    wt_list, wt_err = _list_worktrees_safe(eff_root, health_provider=_hp) if include_worktrees else ([], None)
    eff_prefix = str(getattr(cfg, "table_prefix", "mesh_") or "mesh_").strip() or "mesh_"
    live_peers = discover_live_peers(
        db_path=db_path,
        project_root=eff_root,
        include_archived=False,
        health_provider=_hp,
        table_prefix=eff_prefix,
    )
    enriched_slots = _enrich_slots_with_liveness(
        mesh_snap.get("slots", []),
        local_node_id=str(getattr(backend, "default_node_id", "") or ""),
    )
    waiters_list = list(mesh_snap.get("waiters") or [])
    manifests_list = list(mesh_snap.get("manifests") or [])
    advisory_list = list(mesh_snap.get("advisory_files") or [])
    mq_list = list(mesh_snap.get("merge_queue") or [])
    coord_metrics = _build_coordination_metrics(
        slots=enriched_slots,
        waiters=waiters_list,
        manifests=manifests_list,
        advisory_files=advisory_list,
        worktrees=wt_list,
        merge_queue=mq_list,
        mailbox=mailbox_items,
        live_peers=live_peers,
    )
    try:
        from conv_mesh.metrics import compute_optimization_metrics, resolve_metrics_profile

        coord_metrics["optimization"] = compute_optimization_metrics(
            db_path,
            snapshot=coord_metrics,
            top_n=int(getattr(cfg, "metrics_top_hotspots", 10) or 10),
            profile=resolve_metrics_profile(cfg),
            untrusted_ignored_keys=len(getattr(cfg, "untrusted_ignored_keys", ()) or ()),
            table_prefix=eff_prefix,
        )
    except Exception:
        pass

    return {
        "ok": bool(mesh_snap.get("ok", True)),
        "schema_version": 1,
        "server_name": SERVER_NAME,
        "server_version": SERVER_VERSION,
        "workspace_selected": True,
        "workspace_root": str(eff_root).replace("\\", "/"),
        "workspaces": session.list_workspaces(),
        "db_path": str(db_path).replace("\\", "/"),
        "db_exists": bool(db_path.is_file()),
        "worktree_id": str(mesh_snap.get("worktree_id") or "main"),
        "generated_ns": now_ns,
        "viewer_cid": cid,
        "change_digest": _compute_snapshot_digest(mesh_snap, eff_root),
        "config": {
            "trusted": cfg.trusted,
            "slot_policy": cfg.slot_policy,
            "transport_backend": cfg.transport_backend,
            "base_branch": cfg.base_branch,
            "hierarchies": {k: list(v) for k, v in cfg.hierarchies.items()},
        },
        "slots": enriched_slots,
        "slot_holders": mesh_snap.get("slot_holders", []),
        "waiters": waiters_list,
        "tainted_slots": mesh_snap.get("tainted_slots", []),
        "node_health": {
            "decision": "ALLOW",
            "allowed": True,
            "local_node": local_node.to_dict(),
            "nodes": list(mesh_snap.get("nodes") or []),
        },
        "manifests": manifests_list,
        "advisory_files": advisory_list,
        "worktrees": wt_list,
        "worktrees_error": wt_err,
        "merge_queue": mq_list,
        "mailbox": mailbox_items,
        "mailbox_open_count": int(mesh_snap.get("mailbox_open_count", 0) or 0),
        "live_peers": live_peers,
        "metrics": coord_metrics,
    }


def _handle_claim_slot(session: McpSession, args: Dict[str, Any]) -> Tuple[Dict[str, Any], bool]:
    eff_root, cfg, db_path, backend, _hp = _resolve_session_db_and_backend(session, args)
    raw_slot_arg = args.get("slot_name") if args.get("slot_name") is not None else args.get("slot_key")
    raw_slot = _parse_required_str(raw_slot_arg, "slot_name")
    slot_key = normalize_slot_key(raw_slot, default_node_id=backend.default_node_id, config=cfg)
    owner_cid, used_fallback_cid = _resolve_cid_with_meta(args, "owner_cid", "cid", session=session)
    action = _parse_optional_str(args.get("action"), "action", "claim").lower()
    if action not in ("claim", "acquire", "refresh", "release", "clear_taint"):
        raise ValueError(f"Invalid 'action': {action!r}; must be claim|refresh|release|clear_taint.")
    mode = _parse_optional_str(args.get("mode"), "mode", "EXCLUSIVE").upper()
    ttl_sec = _parse_float(args.get("ttl_sec"), cfg.default_ttl_sec, "ttl_sec", 0.1, 86400.0 * 30.0)
    fencing_token = _parse_int(args.get("fencing_token"), 0, "fencing_token", 0, (1 << 62))
    pid = _parse_int(args.get("pid"), 0, "pid", 0, 10_000_000)

    if action == "release":
        force_taint = _parse_optional_str(args.get("force_taint_reason"), "force_taint_reason")
        force_live_pid = _parse_bool(args.get("force_live_pid"), False, "force_live_pid")
        short_slot = slot_key.split(":", 1)[1].strip().lower() if ":" in slot_key else slot_key.strip().lower()
        gated_slots = (
            set(getattr(backend, "health_gated_slots", None) or ())
            | set(getattr(cfg, "health_gated_slots", None) or ())
        )
        eff_probe: Optional[Callable[..., Any]] = None
        if short_slot in gated_slots and (not force_taint) and hasattr(_hp, "evaluate_slot_release_health"):
            def _mcp_release_probe(
                *,
                acquired_ns: int = 0,
                fencing_token: int = 0,
                consume: bool = False,
                baseline_vram_mb: Optional[float] = None,
            ) -> Any:
                try:
                    return _hp.evaluate_slot_release_health(
                        slot_key,
                        acquired_ns=acquired_ns,
                        fencing_token=fencing_token,
                        consume=consume,
                        baseline_vram_mb=baseline_vram_mb,
                    )
                except TypeError:
                    return _hp.evaluate_slot_release_health(slot_key)

            eff_probe = _mcp_release_probe
        try:
            rel = backend.release_slot(
                slot_key,
                owner_cid,
                fencing_token=fencing_token,
                health_probe=eff_probe,
                force_taint_reason=force_taint,
                force_live_pid=force_live_pid,
                require_force_for_live_foreign_pid=True,
                protect_same_pid=True,
            )
        except TypeError:
            rel = backend.release_slot(
                slot_key,
                owner_cid,
                fencing_token=fencing_token,
                health_probe=eff_probe,
                force_taint_reason=force_taint,
            )
        ok = bool(rel.get("ok", False))
        out_rel: Dict[str, Any] = {
            "ok": ok,
            "action": "release",
            "slot_name": slot_key,
            "owner_cid": owner_cid,
            "lease_result": rel,
            "workspace_root": str(eff_root).replace("\\", "/"),
            "db_path": str(db_path).replace("\\", "/"),
        }
        if used_fallback_cid:
            out_rel["identity_hint"] = _IDENTITY_HINT
        return out_rel, not ok

    if action == "refresh":
        hb = backend.heartbeat_slot(slot_key, owner_cid, fencing_token=fencing_token, pid=pid, ttl_sec=ttl_sec)
        ok = bool(hb.get("ok", False))
        out_ref: Dict[str, Any] = {
            "ok": ok,
            "action": "refresh",
            "slot_name": slot_key,
            "owner_cid": owner_cid,
            "lease_result": hb,
            "workspace_root": str(eff_root).replace("\\", "/"),
            "db_path": str(db_path).replace("\\", "/"),
        }
        if used_fallback_cid:
            out_ref["identity_hint"] = _IDENTITY_HINT
        return out_ref, not ok

    if action == "clear_taint":
        clr = backend.clear_tainted_slot(slot_key, owner_cid)
        ok = bool(clr.get("ok", False))
        out_clr: Dict[str, Any] = {
            "ok": ok,
            "action": "clear_taint",
            "slot_name": slot_key,
            "owner_cid": owner_cid,
            "lease_result": clr,
            "workspace_root": str(eff_root).replace("\\", "/"),
            "db_path": str(db_path).replace("\\", "/"),
        }
        if used_fallback_cid:
            out_clr["identity_hint"] = _IDENTITY_HINT
        return out_clr, not ok

    raw_del = args.get("delegated_to_cid")
    delegated = _parse_optional_str(raw_del, "delegated_to_cid") if raw_del is not None else None
    claim_kwargs: Dict[str, Any] = {
        "mode": mode,
        "pid": pid,
        "parent_run_id": _parse_optional_str(args.get("parent_run_id"), "parent_run_id"),
        "intent_summary": _parse_optional_str(args.get("intent_summary"), "intent_summary"),
        "ttl_sec": ttl_sec,
        "strict": _parse_bool(args.get("strict"), True, "strict"),
    }
    root_cid = _parse_optional_str(args.get("root_conversation_id"), "root_conversation_id")
    if root_cid:
        claim_kwargs["root_conversation_id"] = root_cid
    if delegated is not None:
        claim_kwargs["delegated_to_cid"] = delegated
    dec = backend.try_claim_slot(slot_key, owner_cid, **claim_kwargs)
    lease_dict = dec.to_dict()
    out_claim: Dict[str, Any] = {
        "ok": bool(dec.allowed),
        "allowed": bool(dec.allowed),
        "fencing_token": int(lease_dict.get("fencing_token", 0) or 0),
        "action": action,
        "slot_name": slot_key,
        "slot_key": slot_key,
        "owner_cid": owner_cid,
        "lease": lease_dict,
        "workspace_root": str(eff_root).replace("\\", "/"),
        "db_path": str(db_path).replace("\\", "/"),
    }
    if used_fallback_cid:
        out_claim["identity_hint"] = _IDENTITY_HINT
    return out_claim, not bool(dec.allowed)


def _handle_wait_slot(session: McpSession, args: Dict[str, Any]) -> Tuple[Dict[str, Any], bool]:
    eff_root, cfg, db_path, backend, _hp = _resolve_session_db_and_backend(session, args)
    raw_slot_arg = args.get("slot_name") if args.get("slot_name") is not None else args.get("slot_key")
    raw_slot = _parse_required_str(raw_slot_arg, "slot_name")
    slot_key = normalize_slot_key(raw_slot, default_node_id=backend.default_node_id, config=cfg)
    owner_cid, used_fallback_cid = _resolve_cid_with_meta(args, "owner_cid", "cid", session=session)
    timeout_sec = _parse_float(args.get("timeout_sec"), 30.0, "timeout_sec", 0.0, 600.0)
    poll_interval_sec = _parse_float(args.get("poll_interval_sec"), 0.25, "poll_interval_sec", 0.01, 5.0)
    mode = _parse_optional_str(args.get("mode"), "mode", "EXCLUSIVE").upper()
    ttl_sec = _parse_float(args.get("ttl_sec"), cfg.default_ttl_sec, "ttl_sec", 0.1, 86400.0 * 30.0)
    pid = _parse_int(args.get("pid"), 0, "pid", 0, 10_000_000)

    dec = backend.wait_slot(
        slot_key,
        owner_cid,
        timeout_sec=timeout_sec,
        poll_interval_sec=poll_interval_sec,
        mode=mode,
        pid=pid,
        parent_run_id=_parse_optional_str(args.get("parent_run_id"), "parent_run_id"),
        intent_summary=_parse_optional_str(args.get("intent_summary"), "intent_summary"),
        ttl_sec=ttl_sec,
    )
    lease_dict = dec.to_dict()
    out_wait: Dict[str, Any] = {
        "ok": bool(dec.allowed),
        "allowed": bool(dec.allowed),
        "fencing_token": int(lease_dict.get("fencing_token", 0) or 0),
        "slot_name": slot_key,
        "slot_key": slot_key,
        "owner_cid": owner_cid,
        "lease": lease_dict,
        "workspace_root": str(eff_root).replace("\\", "/"),
        "db_path": str(db_path).replace("\\", "/"),
    }
    if used_fallback_cid:
        out_wait["identity_hint"] = _IDENTITY_HINT
    return out_wait, not bool(dec.allowed)


def _handle_claim_manifest(session: McpSession, args: Dict[str, Any]) -> Tuple[Dict[str, Any], bool]:
    eff_root, cfg, db_path, backend, _hp = _resolve_session_db_and_backend(session, args)
    manifest_path = _parse_required_str(args.get("manifest_path"), "manifest_path")
    session.validate_subpath(
        manifest_path,
        eff_root,
        param_name="manifest_path",
        allow_data_and_git_dirs=False,
    )
    action = _parse_optional_str(args.get("action"), "action", "claim").lower()
    if action not in ("claim", "release"):
        raise ValueError(f"Invalid 'action' for mesh_claim_manifest: {action!r}; expected claim|release.")
    owner_cid, used_fallback_cid = _resolve_cid_with_meta(args, "owner_cid", "cid", session=session)

    if action == "release":
        new_sha256 = _parse_optional_str(args.get("new_sha256"), "new_sha256")
        worktree_id = _parse_optional_str(args.get("worktree_id"), "worktree_id")
        fencing_token = _parse_int(args.get("fencing_token"), 0, "fencing_token", 0, (1 << 62))
        rel_kwargs: Dict[str, Any] = {"new_sha256": new_sha256}
        if worktree_id:
            rel_kwargs["worktree_id"] = worktree_id
        if fencing_token > 0:
            rel_kwargs["fencing_token"] = fencing_token
        try:
            res = backend.release_manifest(manifest_path, owner_cid, **rel_kwargs)
        except TypeError:
            res = None
            for drop_key in ("fencing_token", "worktree_id"):
                if drop_key in rel_kwargs:
                    reduced = {k: v for k, v in rel_kwargs.items() if k != drop_key}
                    try:
                        res = backend.release_manifest(manifest_path, owner_cid, **reduced)
                        break
                    except TypeError:
                        continue
            if res is None:
                res = backend.release_manifest(manifest_path, owner_cid, new_sha256=new_sha256)
        ok = bool(res.get("ok", False))
        out_mrel: Dict[str, Any] = {
            "ok": ok,
            "action": "release",
            "manifest_path": manifest_path,
            "owner_cid": owner_cid,
            "lease_result": res,
            "workspace_root": str(eff_root).replace("\\", "/"),
            "db_path": str(db_path).replace("\\", "/"),
        }
        if worktree_id:
            out_mrel["worktree_id"] = worktree_id
        if used_fallback_cid:
            out_mrel["identity_hint"] = _IDENTITY_HINT
        return out_mrel, not ok

    raw_del = args.get("delegated_to_cid")
    delegated = _parse_optional_str(raw_del, "delegated_to_cid") if raw_del is not None else None
    manifest_kwargs: Dict[str, Any] = {
        "file_sha256": _parse_optional_str(args.get("file_sha256"), "file_sha256"),
        "parent_run_id": _parse_optional_str(args.get("parent_run_id"), "parent_run_id"),
        "intent_summary": _parse_optional_str(args.get("intent_summary"), "intent_summary"),
        "ttl_sec": _parse_float(args.get("ttl_sec"), cfg.manifest_ttl_sec, "ttl_sec", 1.0, 86400.0 * 30.0),
        "strict": _parse_bool(args.get("strict"), True, "strict"),
    }
    if delegated is not None:
        manifest_kwargs["delegated_to_cid"] = delegated
    dec = backend.claim_manifest(manifest_path, owner_cid, **manifest_kwargs)
    out_mclm: Dict[str, Any] = {
        "ok": bool(dec.allowed),
        "action": "claim",
        "manifest_path": dec.resource_key or manifest_path,
        "owner_cid": owner_cid,
        "lease": dec.to_dict(),
        "workspace_root": str(eff_root).replace("\\", "/"),
        "db_path": str(db_path).replace("\\", "/"),
    }
    if used_fallback_cid:
        out_mclm["identity_hint"] = _IDENTITY_HINT
    return out_mclm, not bool(dec.allowed)


def _handle_ask_peer(session: McpSession, args: Dict[str, Any]) -> Tuple[Dict[str, Any], bool]:
    eff_root, _cfg, db_path, backend, _hp = _resolve_session_db_and_backend(session, args)
    from_cid, used_fallback_cid = _resolve_cid_with_meta(args, "from_cid", "owner_cid", "cid", session=session)
    to_cid = _parse_optional_str(args.get("to_cid"), "to_cid", "*")
    question = _parse_required_str(args.get("question"), "question")
    topic_files = _resolve_file_list_arg(args, "topic_files", "files", "target_files")
    subject = _parse_optional_str(args.get("subject"), "subject")
    ttl_sec = _parse_float(args.get("ttl_sec"), 3600.0, "ttl_sec", 1.0, 86400.0 * 30.0)
    force = _parse_bool(args.get("force"), False, "force")

    liveness_info: Optional[Dict[str, Any]] = None
    if to_cid and to_cid != "*" and not force:
        liveness_info = inspect_peer_target_liveness(to_cid, db_path=db_path, project_root=eff_root)
        if liveness_info.get("should_reject"):
            out_rej: Dict[str, Any] = {
                "ok": False,
                "reason": str(liveness_info.get("reason") or "INACTIVE_OR_CHILD_TARGET_REJECTED"),
                "detail": str(liveness_info.get("detail") or ""),
                "from_cid": from_cid,
                "to_cid": to_cid,
                "target_peer": liveness_info.get("target_peer"),
                "suggested_root_cid": str(liveness_info.get("suggested_root_cid") or ""),
                "active_top_level_cids": list(liveness_info.get("active_top_level_cids") or []),
                "override_hint": "Pass force=true to override or target suggested_root_cid / '*'.",
                "workspace_root": str(eff_root).replace("\\", "/"),
                "db_path": str(db_path).replace("\\", "/"),
            }
            if used_fallback_cid:
                out_rej["identity_hint"] = _IDENTITY_HINT
            return out_rej, True

    res = backend.ask_peer(
        from_cid,
        to_cid,
        question,
        topic_files=topic_files,
        subject=subject,
        ttl_sec=ttl_sec,
        force=True,
    )
    if liveness_info is not None:
        res["target_liveness"] = liveness_info
    res["workspace_root"] = str(eff_root).replace("\\", "/")
    res["db_path"] = str(db_path).replace("\\", "/")
    if used_fallback_cid:
        res["identity_hint"] = _IDENTITY_HINT
    return res, not bool(res.get("ok", True))


def _handle_answer_peer(session: McpSession, args: Dict[str, Any]) -> Tuple[Dict[str, Any], bool]:
    eff_root, _cfg, db_path, backend, _hp = _resolve_session_db_and_backend(session, args)
    msg_id = _parse_required_str(args.get("msg_id"), "msg_id")
    responder_cid, used_fallback_cid = _resolve_cid_with_meta(args, "responder_cid", "cid", "owner_cid", session=session)
    answer = _parse_required_str(args.get("answer"), "answer")
    res = backend.answer_peer(msg_id, responder_cid, answer)
    res["workspace_root"] = str(eff_root).replace("\\", "/")
    res["db_path"] = str(db_path).replace("\\", "/")
    if used_fallback_cid:
        res["identity_hint"] = _IDENTITY_HINT
    return res, not bool(res.get("ok", True))


def _handle_poll_inbox(session: McpSession, args: Dict[str, Any]) -> Tuple[Dict[str, Any], bool]:
    eff_root, _cfg, db_path, backend, _hp = _resolve_session_db_and_backend(session, args, ensure_exclude=False)
    cid, used_fallback_cid = _resolve_cid_with_meta(args, "cid", "reader_cid", "owner_cid", session=session)
    include_answered = _parse_bool(args.get("include_answered"), True, "include_answered")
    direction = _parse_optional_str(args.get("direction"), "direction", "incoming").lower()
    if direction not in ("incoming", "outgoing", "all"):
        raise ValueError(f"Invalid 'direction': {direction!r}; expected incoming | outgoing | all.")
    topic_files = _resolve_file_list_arg(args, "topic_files", "target_files", "files")
    limit = _parse_int(args.get("limit"), 25, "limit", 1, 200)

    if type(backend).__name__ == "NatsJetStreamBackend":
        mb_res = backend.poll_inbox(cid, include_answered=include_answered, direction=direction, limit=limit)
        if topic_files and isinstance(mb_res.get("messages"), list):
            norm_topics = {
                str(tf).replace("\\", "/").lstrip("./").lower()
                for tf in topic_files
                if str(tf).strip()
            }
            filtered = [
                m
                for m in mb_res["messages"]
                if set(str(f).replace("\\", "/").lstrip("./").lower() for f in (m.get("topic_files") or [])) & norm_topics
            ]
            mb_res = dict(mb_res)
            mb_res["messages"] = filtered
            mb_res["count"] = len(filtered)
    else:
        mb_res = _ro_poll_inbox(
            cid=cid,
            include_answered=include_answered,
            direction=direction,
            topic_files=topic_files or None,
            limit=limit,
            db_path=db_path,
            project_root=eff_root,
        )

    snap = backend.status_snapshot()
    messages = mb_res.get("messages", [])
    out_poll: Dict[str, Any] = {
        "ok": bool(mb_res.get("ok", True)),
        "cid": cid,
        "direction": direction,
        "messages": messages,
        "message_count": len(messages),
        "open_count": int(mb_res.get("open_count", 0) or 0),
        "slots": snap.get("slots", []),
        "manifests": snap.get("manifests", []),
        "advisory_files": snap.get("advisory_files", []),
        "workspace_root": str(eff_root).replace("\\", "/"),
        "db_path": str(db_path).replace("\\", "/"),
    }
    if used_fallback_cid:
        out_poll["identity_hint"] = _IDENTITY_HINT
    return out_poll, not bool(mb_res.get("ok", True))


def _handle_status(session: McpSession, args: Dict[str, Any]) -> Tuple[Dict[str, Any], bool]:
    reap_expired = _parse_bool(args.get("reap_expired"), False, "reap_expired")
    eff_root, cfg, db_path, backend, _hp = _resolve_session_db_and_backend(
        session, args, ensure_exclude=bool(reap_expired)
    )
    cid = _parse_optional_str(args.get("cid"), "cid")
    include_idle_peers = _parse_bool(args.get("include_idle_peers"), False, "include_idle_peers")

    reap_res = backend.reap_expired() if reap_expired else None
    now_ns = time.time_ns()
    _maybe_sync_local_hardware(eff_root, cfg, db_path, backend, now_ns)
    snap = backend.status_snapshot(now_ns=now_ns)
    eff_prefix = str(getattr(cfg, "table_prefix", "mesh_") or "mesh_").strip() or "mesh_"
    live_peers = discover_live_peers(
        db_path=db_path,
        project_root=eff_root,
        include_archived=False,
        health_provider=_hp,
        table_prefix=eff_prefix,
    )

    now_ns = time.time_ns()
    active_worker_leases: List[Dict[str, Any]] = []
    active_owner_cids: Set[str] = set()
    for s in snap.get("slots", []) or []:
        if str(s.get("health_state") or "") == "HELD" and str(s.get("mode") or "") != "SHARED_PARENT":
            oc = str(s.get("owner_cid") or "")
            if oc:
                active_owner_cids.add(oc)
            exp_s = int(s.get("expires_ns") or 0)
            active_worker_leases.append(
                {
                    "kind": "compute_slot",
                    "resource": str(s.get("slot_key") or ""),
                    "owner_cid": oc,
                    "parent_run_id": str(s.get("parent_run_id") or ""),
                    "ttl_remaining_sec": round(max(0.0, (exp_s - now_ns) / 1e9), 2) if exp_s > 0 else 0.0,
                    "intent_summary": str(s.get("intent_summary") or "")[:120],
                }
            )
    for kind_lbl, coll_key in (("manifest", "manifests"), ("advisory_file", "advisory_files")):
        for m in snap.get(coll_key, []) or []:
            oc = str(m.get("owner_cid") or "")
            if oc:
                active_owner_cids.add(oc)
            exp_m = int(m.get("expires_ns") or 0)
            active_worker_leases.append(
                {
                    "kind": kind_lbl,
                    "resource": str(m.get("canonical_rel_path") or ""),
                    "owner_cid": oc,
                    "parent_run_id": str(m.get("parent_run_id") or ""),
                    "ttl_remaining_sec": round(max(0.0, (exp_m - now_ns) / 1e9), 2) if exp_m > 0 else 0.0,
                    "intent_summary": str(m.get("intent_summary") or "")[:120],
                }
            )

    if not include_idle_peers and isinstance(live_peers, dict) and isinstance(live_peers.get("peers"), list):
        all_peers = list(live_peers["peers"])
        kept_peers = [
            p
            for p in all_peers
            if (
                str(p.get("peer_class") or p.get("status") or "") != "IDLE_TOP_LEVEL"
                or bool(p.get("is_running"))
                or int(p.get("active_file_leases") or 0) > 0
                or int(p.get("active_compute_leases") or 0) > 0
                or str(p.get("cid") or "") in active_owner_cids
            )
        ]
        live_peers = dict(live_peers)
        live_peers["peers"] = kept_peers
        live_peers["total_peers_before_filter"] = len(all_peers)
        live_peers["idle_peers_omitted_count"] = max(0, len(all_peers) - len(kept_peers))
        live_peers["include_idle_peers"] = False

    local_node = capture_node_health_snapshot(node_id=get_local_node_id(cfg), config=cfg, now_ns=now_ns, include_hardware=True)
    enriched_slots = _enrich_slots_with_liveness(
        snap.get("slots", []),
        local_node_id=str(getattr(backend, "default_node_id", "") or ""),
    )
    coord_metrics = _build_coordination_metrics(
        slots=enriched_slots,
        waiters=list(snap.get("waiters") or []),
        manifests=list(snap.get("manifests") or []),
        advisory_files=list(snap.get("advisory_files") or []),
        worktrees=[],
        merge_queue=list(snap.get("merge_queue") or []),
        mailbox=[],
        live_peers=live_peers,
    )
    coord_metrics["mailbox_open"] = int(snap.get("mailbox_open_count", 0) or 0)
    try:
        from conv_mesh.metrics import compute_optimization_metrics, resolve_metrics_profile

        coord_metrics["optimization"] = compute_optimization_metrics(
            db_path,
            snapshot=coord_metrics,
            top_n=int(getattr(cfg, "metrics_top_hotspots", 10) or 10),
            profile=resolve_metrics_profile(cfg),
            untrusted_ignored_keys=len(getattr(cfg, "untrusted_ignored_keys", ()) or ()),
            table_prefix=eff_prefix,
        )
    except Exception:
        pass
    return {
        "ok": bool(snap.get("ok", True)),
        "schema_version": 1,
        "server_version": SERVER_VERSION,
        "cid": cid,
        "include_idle_peers": include_idle_peers,
        "workspace_root": str(eff_root).replace("\\", "/"),
        "workspaces": session.list_workspaces(),
        "db_path": str(db_path).replace("\\", "/"),
        "db_exists": bool(db_path.is_file()),
        "reap_result": reap_res,
        "status": snap.get("status", "NOMINAL"),
        "slots": enriched_slots,
        "slot_holders": snap.get("slot_holders", []),
        "waiters": snap.get("waiters", []),
        "tainted_slots": snap.get("tainted_slots", []),
        "nodes": list(snap.get("nodes") or []),
        "manifests": snap.get("manifests", []),
        "advisory_files": snap.get("advisory_files", []),
        "active_worker_leases": active_worker_leases,
        "merge_queue": snap.get("merge_queue", []),
        "mailbox_open_count": snap.get("mailbox_open_count", 0),
        "node_health": {
            "decision": "ALLOW",
            "allowed": True,
            "local_node": local_node.to_dict(),
            "nodes": list(snap.get("nodes") or []),
        },
        "live_peers": live_peers,
        "metrics": coord_metrics,
    }, not bool(snap.get("ok", True))


def _handle_open_panel(session: McpSession, args: Dict[str, Any]) -> Tuple[Dict[str, Any], bool]:
    raw_view = _parse_optional_str(args.get("view"), "view", "slots")
    view = _normalize_view_alias(raw_view)
    cid = _parse_optional_str(args.get("cid"), "cid")
    filter_text = _parse_optional_str(args.get("filter_text"), "filter_text")
    snap = _build_snapshot_payload(
        session,
        args=args,
        cid=cid,
        include_worktrees=True,
        max_items=15,
        set_active_ws=bool(args.get("project_root")),
    )
    snap["initial_view"] = view
    snap["filter_text"] = filter_text
    return snap, not bool(snap.get("ok", True))


def _is_main_worktree_target(target_p: Path, eff_root: Path, wt_list: List[Dict[str, Any]]) -> bool:
    try:
        t_res = target_p.resolve()
        r_res = eff_root.resolve()
    except OSError:
        t_res, r_res = target_p, eff_root
    if _norm_key(t_res) == _norm_key(r_res):
        return True
    if t_res in r_res.parents:
        return True
    for wt in wt_list:
        if not wt.get("is_main"):
            continue
        raw_p = str(wt.get("worktree_path") or "").strip()
        if raw_p:
            try:
                if _norm_key(t_res) == _norm_key(Path(raw_p)):
                    return True
            except OSError:
                pass
    return False


def _is_registered_non_main_worktree(target_p: Path, wt_list: List[Dict[str, Any]]) -> bool:
    try:
        t_key = _norm_key(target_p)
    except OSError:
        return False
    for wt in wt_list:
        if wt.get("is_main") or wt.get("is_bare"):
            continue
        raw_p = str(wt.get("worktree_path") or "").strip()
        if raw_p:
            try:
                if _norm_key(Path(raw_p)) == t_key:
                    return True
            except OSError:
                continue
    return False


def _handle_mesh_worktree(session: McpSession, args: Dict[str, Any]) -> Tuple[Dict[str, Any], bool]:
    if os.environ.get("CONV_MESH_ENABLE_MCP_WORKTREE_TOOLS", "1").strip().lower() in _FALSE_ENV_VALUES:
        return {
            "ok": False,
            "enabled": False,
            "status": "DISABLED_BY_FLAG",
            "reason": "CONV_MESH_ENABLE_MCP_WORKTREE_TOOLS=0",
        }, True

    action = _parse_optional_str(args.get("action"), "action", "list").lower()
    if action not in ("list", "create", "enqueue_merge", "cleanup", "status"):
        raise ValueError(
            f"Invalid 'action' for mesh_worktree: {action!r}; expected list|create|enqueue_merge|cleanup|status."
        )

    eff_root, cfg, db_path, backend, hp = _resolve_session_db_and_backend(session, args)
    eff_prefix = str(getattr(cfg, "table_prefix", "mesh_") or "mesh_").strip() or "mesh_"
    raw_wt_root = _parse_optional_str(args.get("worktree_root"), "worktree_root")
    eff_wt_root: Optional[Path] = (
        session.validate_subpath(raw_wt_root, eff_root, param_name="worktree_root", path_kind="worktree")
        if raw_wt_root
        else resolve_worktree_base(project_root=eff_root, config=cfg)
    )

    if action == "list":
        wt_list, wt_err = _list_worktrees_safe(eff_root, health_provider=hp)
        ok = wt_err is None
        return {
            "ok": ok,
            "action": "list",
            "worktrees": wt_list,
            "count": len(wt_list),
            "worktrees_error": wt_err,
            "project_root": str(eff_root).replace("\\", "/"),
        }, not ok

    if action == "create":
        run_id = _parse_optional_str(args.get("run_id"), "run_id", "manual")
        branch_name = _parse_required_str(args.get("branch_name"), "branch_name")
        base_ref = _parse_optional_str(args.get("base_ref"), "base_ref", "HEAD")
        raw_path = _parse_optional_str(args.get("worktree_path"), "worktree_path")
        path_arg = (
            session.validate_subpath(raw_path, eff_root, param_name="worktree_path", path_kind="worktree")
            if raw_path
            else None
        )
        try:
            spec = create_worktree(
                run_id,
                branch_name,
                base_ref=base_ref,
                project_root=eff_root,
                worktree_root=eff_wt_root,
                path=path_arg,
                config=cfg,
                health_provider=hp,
            )
        except (RuntimeError, OSError, ValueError) as exc:
            return {
                "ok": False,
                "action": "create",
                "status": "CREATE_WORKTREE_FAILED",
                "branch_name": branch_name,
                "error": str(exc),
            }, True
        wt_d = spec.to_dict() if hasattr(spec, "to_dict") else asdict(spec)
        wt_d["worktree_path"] = str(wt_d.get("worktree_path") or "").replace("\\", "/")
        wt_d["is_main"] = False
        return {
            "ok": True,
            "action": "create",
            "worktree": wt_d,
            "worktree_path": wt_d.get("worktree_path", ""),
            "branch_name": wt_d.get("branch_name", branch_name),
        }, False

    if action == "enqueue_merge":
        branch_name = _parse_required_str(args.get("branch_name"), "branch_name")
        base_branch = _parse_optional_str(args.get("base_branch"), "base_branch", cfg.base_branch or "main")
        owner_cid, used_fallback_cid = _resolve_cid_with_meta(args, "owner_cid", "cid", session=session)
        test_targets = _parse_str_list(args.get("test_targets"), "test_targets")

        verifier: Optional[MergeVerifier] = None
        if cfg.trusted and cfg.verifier_provider:
            try:
                loaded_v = _load_trusted_provider(cfg.verifier_provider)
                if isinstance(loaded_v, MergeVerifier):
                    verifier = loaded_v
            except Exception:
                verifier = None

        res = enqueue_and_merge(
            branch_name=branch_name,
            base_branch=base_branch,
            owner_cid=owner_cid,
            project_root=eff_root,
            worktree_root=eff_wt_root,
            db_path=db_path,
            backend=backend,
            config=cfg,
            health_provider=hp,
            verifier=verifier,
            test_targets=test_targets or None,
            table_prefix=eff_prefix,
        )
        res_d = res.to_dict() if hasattr(res, "to_dict") else (asdict(res) if is_dataclass(res) else dict(res))
        res_d.setdefault("action", "enqueue_merge")
        if used_fallback_cid:
            res_d["identity_hint"] = _IDENTITY_HINT
        ok = bool(res_d.get("ok", False))
        return res_d, not ok

    if action == "cleanup":
        worktree_path = _parse_required_str(args.get("worktree_path"), "worktree_path")
        target_p = session.validate_subpath(
            worktree_path,
            eff_root,
            param_name="worktree_path",
            path_kind="worktree",
        )
        wt_list, wt_err = _list_worktrees_safe(eff_root, health_provider=hp)
        if _is_main_worktree_target(target_p, eff_root, wt_list):
            return {
                "ok": False,
                "action": "cleanup",
                "status": "CANNOT_CLEANUP_MAIN_WORKTREE",
                "reason": "CANNOT_CLEANUP_MAIN_WORKTREE",
                "worktree_path": str(target_p).replace("\\", "/"),
                "error": "Refusing to remove the main repository checkout.",
            }, True
        if wt_err is not None or not _is_registered_non_main_worktree(target_p, wt_list):
            return {
                "ok": False,
                "action": "cleanup",
                "status": "UNREGISTERED_WORKTREE_PATH",
                "reason": "UNREGISTERED_WORKTREE_PATH",
                "worktree_path": str(target_p).replace("\\", "/"),
                "error": wt_err or "Refusing to remove a path that is not a registered non-main Git worktree.",
            }, True
        branch_name = _parse_optional_str(args.get("branch_name"), "branch_name")
        delete_branch = _parse_bool(args.get("delete_branch"), False, "delete_branch")
        force = _parse_bool(args.get("force"), False, "force")
        removed = bool(
            cleanup_worktree(
                target_p,
                branch_name=branch_name,
                delete_branch=delete_branch,
                project_root=eff_root,
                force=force,
            )
        )
        return {
            "ok": removed,
            "action": "cleanup",
            "removed": removed,
            "worktree_path": str(target_p).replace("\\", "/"),
            "branch_name": branch_name,
            "delete_branch": delete_branch,
        }, not removed

    limit = _parse_int(args.get("limit"), 50, "limit", 1, 500)
    wt_list, wt_err = _list_worktrees_safe(eff_root, health_provider=hp)
    slot_res = backend.get_slot_status("local:merge_queue")
    local_mq_slot = slot_res.get("slot") if isinstance(slot_res, dict) else None
    mq_ro = list_merge_queue(db_path=db_path, project_root=eff_root, limit=limit, table_prefix=eff_prefix)
    mq_entries = list(mq_ro.get("entries") or [])
    return {
        "ok": True,
        "action": "status",
        "worktrees": wt_list,
        "worktrees_error": wt_err,
        "merge_queue": mq_entries,
        "local_merge_queue_slot": local_mq_slot,
        "project_root": str(eff_root).replace("\\", "/"),
        "db_path": str(db_path).replace("\\", "/"),
    }, False


def _handle_app_snapshot(session: McpSession, args: Dict[str, Any]) -> Tuple[Dict[str, Any], bool]:
    epoch_only = _parse_bool(args.get("epoch_only"), False, "epoch_only")
    set_active = bool(args.get("project_root"))
    cid = _parse_optional_str(args.get("cid"), "cid")
    if not _has_selectable_workspace(session, args):
        snap = _build_unselected_workspace_snapshot(session, cid=cid, epoch_only=epoch_only)
        return snap, False
    if epoch_only:
        eff_root, _cfg, db_path, backend, _hp = _resolve_session_db_and_backend(
            session, args, set_active_ws=set_active, ensure_exclude=False
        )
        mesh_snap = backend.status_snapshot()
        return {
            "ok": bool(mesh_snap.get("ok", True)),
            "epoch_only": True,
            "schema_version": 1,
            "workspace_selected": True,
            "workspace_root": str(eff_root).replace("\\", "/"),
            "generated_ns": time.time_ns(),
            "change_digest": _compute_snapshot_digest(mesh_snap, eff_root),
        }, not bool(mesh_snap.get("ok", True))

    include_worktrees = _parse_bool(args.get("include_worktrees"), True, "include_worktrees")
    max_items = _parse_int(args.get("max_items"), 25, "max_items", 1, 100)
    snap = _build_snapshot_payload(
        session,
        args=args,
        cid=cid,
        include_worktrees=include_worktrees,
        max_items=max_items,
        set_active_ws=set_active,
    )
    return snap, not bool(snap.get("ok", True))


def _handle_app_action(session: McpSession, args: Dict[str, Any]) -> Tuple[Dict[str, Any], bool]:
    action = _parse_required_str(args.get("action"), "action").lower()
    raw_params = args.get("params")
    if raw_params is None:
        params: Dict[str, Any] = {}
    elif isinstance(raw_params, dict):
        params = dict(raw_params)
    else:
        raise ValueError("'params' must be an object or null.")

    for shared_k in ("db_path", "project_root"):
        if shared_k not in params and args.get(shared_k):
            params[shared_k] = args[shared_k]

    set_active_ws = False
    if action == "select_workspace":
        eff_root, _cfg = session.resolve_workspace(params, set_active=True)
        set_active_ws = True
        res: Dict[str, Any] = {"ok": True, "action": "select_workspace", "workspace_root": str(eff_root).replace("\\", "/")}
        is_err = False
    elif action in ("claim_slot", "claim_compute_slot"):
        params.setdefault("action", "claim")
        res, is_err = _handle_claim_slot(session, params)
    elif action in ("release_slot", "release_compute_slot"):
        params["action"] = "release"
        res, is_err = _handle_claim_slot(session, params)
    elif action == "clear_taint":
        params["action"] = "clear_taint"
        res, is_err = _handle_claim_slot(session, params)
    elif action == "claim_manifest":
        params["action"] = "claim"
        res, is_err = _handle_claim_manifest(session, params)
    elif action in ("release_manifest", "release_file_lease"):
        if "manifest_path" not in params:
            params["manifest_path"] = params.get("canonical_rel_path") or params.get("file_path") or ""
        for lease_k in ("worktree_id", "fencing_token"):
            if lease_k not in params and args.get(lease_k) is not None:
                params[lease_k] = args[lease_k]
        params["action"] = "release"
        res, is_err = _handle_claim_manifest(session, params)
    elif action == "ask_peer":
        res, is_err = _handle_ask_peer(session, params)
    elif action == "answer_peer":
        res, is_err = _handle_answer_peer(session, params)
    elif action == "merge_worktree":
        params["action"] = "enqueue_merge"
        res, is_err = _handle_mesh_worktree(session, params)
    elif action == "create_worktree":
        params["action"] = "create"
        res, is_err = _handle_mesh_worktree(session, params)
    elif action == "cleanup_worktree":
        params["action"] = "cleanup"
        res, is_err = _handle_mesh_worktree(session, params)
    elif action == "list_worktrees":
        params["action"] = "list"
        res, is_err = _handle_mesh_worktree(session, params)
    elif action == "reap_expired":
        _r, _c, _d, backend, _h = _resolve_session_db_and_backend(session, params)
        res = backend.reap_expired()
        is_err = not bool(res.get("ok", True))
    else:
        raise ValueError(f"Unsupported app action: {action!r}")

    snap_cid = _parse_optional_str(params.get("cid"), "cid") or _parse_optional_str(params.get("owner_cid"), "owner_cid")
    snap = _build_snapshot_payload(session, args=params, cid=snap_cid, max_items=20, set_active_ws=set_active_ws)
    return {"ok": not is_err, "action": action, "action_result": res, "snapshot": snap}, is_err


TOOLS: List[Dict[str, Any]] = [
    {
        "name": "mesh_claim_slot",
        "title": "Claim or Release Compute Slot",
        "description": "Claim, refresh, release, or clear_taint on a compute slot (<node>:<slot> or short slot name).",
        "annotations": {
            "title": "Claim or Release Compute Slot",
            "readOnlyHint": False,
            "destructiveHint": False,
            "idempotentHint": False,
            "openWorldHint": False,
        },
        "_meta": {"ui": {"visibility": ["model", "app"]}},
        "inputSchema": {
            "type": "object",
            "properties": {
                "slot_name": {"type": "string", "description": "Compute slot name (e.g. docker, gpu_train, or <node>:<slot>)"},
                "action": {"type": "string", "enum": ["claim", "acquire", "refresh", "release", "clear_taint"], "default": "claim"},
                "mode": {"type": "string", "enum": ["EXCLUSIVE", "SHARED_PARENT", "EXCLUSIVE_DRAIN"], "default": "EXCLUSIVE"},
                "owner_cid": {"type": "string"},
                "intent_summary": {"type": "string"},
                "ttl_sec": {"type": "number", "default": 20.0},
                "strict": {"type": "boolean", "default": True},
                "fencing_token": {"type": "integer", "default": 0},
                "force_live_pid": {"type": "boolean", "default": False},
                "delegated_to_cid": {"type": "string"},
                "project_root": {"type": "string"},
                "db_path": {"type": "string"},
            },
            "required": ["slot_name"],
        },
    },
    {
        "name": "mesh_wait_slot",
        "title": "Wait for Compute Slot",
        "description": "Bounded FIFO wait for a compute slot with drain and health-state enforcement.",
        "annotations": {
            "title": "Wait for Compute Slot",
            "readOnlyHint": False,
            "destructiveHint": False,
            "idempotentHint": False,
            "openWorldHint": False,
        },
        "_meta": {"ui": {"visibility": ["model", "app"]}},
        "inputSchema": {
            "type": "object",
            "properties": {
                "slot_name": {"type": "string"},
                "timeout_sec": {"type": "number", "default": 30.0},
                "mode": {"type": "string", "enum": ["EXCLUSIVE", "EXCLUSIVE_DRAIN"], "default": "EXCLUSIVE"},
                "owner_cid": {"type": "string"},
                "intent_summary": {"type": "string"},
                "ttl_sec": {"type": "number", "default": 20.0},
                "project_root": {"type": "string"},
                "db_path": {"type": "string"},
            },
            "required": ["slot_name"],
        },
    },
    {
        "name": "mesh_claim_manifest",
        "title": "Claim or Release Lockfile Lease",
        "description": "Claim or release a hard-exclusive lockfile or manifest with SHA-256 OCC (e.g. Cargo.lock, package-lock.json).",
        "annotations": {
            "title": "Claim or Release Lockfile Lease",
            "readOnlyHint": False,
            "destructiveHint": False,
            "idempotentHint": False,
            "openWorldHint": False,
        },
        "_meta": {"ui": {"visibility": ["model", "app"]}},
        "inputSchema": {
            "type": "object",
            "properties": {
                "manifest_path": {"type": "string"},
                "action": {"type": "string", "enum": ["claim", "release"], "default": "claim"},
                "owner_cid": {"type": "string"},
                "file_sha256": {"type": "string"},
                "new_sha256": {"type": "string"},
                "worktree_id": {"type": "string"},
                "fencing_token": {"type": "integer", "default": 0},
                "intent_summary": {"type": "string"},
                "ttl_sec": {"type": "number", "default": 120.0},
                "delegated_to_cid": {"type": "string"},
                "project_root": {"type": "string"},
                "db_path": {"type": "string"},
            },
            "required": ["manifest_path"],
        },
    },
    {
        "name": "mesh_ask_peer",
        "title": "Send Peer Mailbox Question",
        "description": "Send an async peer Q&A message through the coordination mailbox.",
        "annotations": {
            "title": "Send Peer Mailbox Question",
            "readOnlyHint": False,
            "destructiveHint": False,
            "idempotentHint": False,
            "openWorldHint": False,
        },
        "_meta": {"ui": {"visibility": ["model", "app"]}},
        "inputSchema": {
            "type": "object",
            "properties": {
                "from_cid": {"type": "string"},
                "to_cid": {"type": "string", "default": "*"},
                "question": {"type": "string"},
                "topic_files": {"type": "array", "items": {"type": "string"}},
                "subject": {"type": "string", "default": ""},
                "ttl_sec": {"type": "number", "default": 3600.0},
                "force": {"type": "boolean", "default": False},
                "project_root": {"type": "string"},
                "db_path": {"type": "string"},
            },
            "required": ["question"],
        },
    },
    {
        "name": "mesh_answer_peer",
        "title": "Answer Peer Mailbox Question",
        "description": "Answer an open peer Q&A mailbox message.",
        "annotations": {
            "title": "Answer Peer Mailbox Question",
            "readOnlyHint": False,
            "destructiveHint": False,
            "idempotentHint": True,
            "openWorldHint": False,
        },
        "_meta": {"ui": {"visibility": ["model", "app"]}},
        "inputSchema": {
            "type": "object",
            "properties": {
                "msg_id": {"type": "string"},
                "responder_cid": {"type": "string"},
                "answer": {"type": "string"},
                "project_root": {"type": "string"},
                "db_path": {"type": "string"},
            },
            "required": ["msg_id", "answer"],
        },
    },
    {
        "name": "mesh_poll_inbox",
        "title": "Poll Peer Mailbox (Read-Only)",
        "description": "Read-only (?mode=ro) poll of peer Q&A mailbox and active slots/manifests.",
        "annotations": {
            "title": "Poll Peer Mailbox (Read-Only)",
            "readOnlyHint": True,
            "destructiveHint": False,
            "idempotentHint": True,
            "openWorldHint": False,
        },
        "_meta": {"ui": {"visibility": ["model", "app"]}},
        "inputSchema": {
            "type": "object",
            "properties": {
                "cid": {"type": "string"},
                "include_answered": {"type": "boolean", "default": True},
                "direction": {"type": "string", "enum": ["incoming", "outgoing", "all"], "default": "incoming"},
                "limit": {"type": "integer", "default": 25},
                "project_root": {"type": "string"},
                "db_path": {"type": "string"},
            },
        },
    },
    {
        "name": "mesh_status",
        "title": "Inspect Conv Mesh Status",
        "description": "Inspect compute slots, node health, manifests, merge queue, and live peers.",
        "annotations": {
            "title": "Inspect Conv Mesh Status",
            "readOnlyHint": False,
            "destructiveHint": False,
            "idempotentHint": True,
            "openWorldHint": False,
        },
        "_meta": {"ui": {"visibility": ["model", "app"]}},
        "inputSchema": {
            "type": "object",
            "properties": {
                "cid": {"type": "string"},
                "reap_expired": {"type": "boolean", "default": False},
                "include_idle_peers": {"type": "boolean", "default": False},
                "project_root": {"type": "string"},
                "db_path": {"type": "string"},
            },
        },
    },
    {
        "name": "mesh_open_panel",
        "title": "Open Conv Mesh Panel",
        "description": "Open the 4-panel Conv Mesh MCP App side pane (Slots & Health, Worktrees & Merge Queue, Peer Mailbox, Metrics).",
        "annotations": {
            "title": "Open Conv Mesh Panel",
            "readOnlyHint": True,
            "destructiveHint": False,
            "idempotentHint": True,
            "openWorldHint": False,
        },
        "_meta": {
            "ui": {
                "resourceUri": APP_RESOURCE_URI,
                "visibility": ["model", "app"],
            },
            "com.google.antigravity/ui": {
                "entrypoints": [
                    {"type": "aux_pane", "title": "Conv Mesh"},
                    {"type": "global", "title": "Conv Mesh"},
                ]
            },
        },
        "inputSchema": {
            "type": "object",
            "properties": {
                "view": {"type": "string", "default": "slots"},
                "cid": {"type": "string"},
                "filter_text": {"type": "string"},
                "project_root": {"type": "string"},
            },
        },
    },
    {
        "name": "mesh_worktree",
        "title": "Manage Git Worktrees and Merge Queue",
        "description": "Manage isolated Git worktrees and run serialized merges via git merge-tree (list, create, enqueue_merge, cleanup, status).",
        "annotations": {
            "title": "Manage Git Worktrees and Merge Queue",
            "readOnlyHint": False,
            "destructiveHint": True,
            "idempotentHint": False,
            "openWorldHint": False,
        },
        "_meta": {"ui": {"visibility": ["model", "app"]}},
        "inputSchema": {
            "type": "object",
            "properties": {
                "action": {"type": "string", "enum": ["list", "create", "enqueue_merge", "cleanup", "status"], "default": "list"},
                "run_id": {"type": "string", "default": "manual"},
                "branch_name": {"type": "string"},
                "base_ref": {"type": "string", "default": "HEAD"},
                "base_branch": {"type": "string", "default": "main"},
                "worktree_path": {"type": "string"},
                "delete_branch": {"type": "boolean", "default": False},
                "force": {"type": "boolean", "default": False},
                "owner_cid": {"type": "string"},
                "test_targets": {"type": "array", "items": {"type": "string"}},
                "project_root": {"type": "string"},
                "worktree_root": {"type": "string"},
                "db_path": {"type": "string"},
                "limit": {"type": "integer", "default": 50},
            },
            "required": ["action"],
        },
    },
    {
        "name": "mesh_app_snapshot",
        "title": "Read Conv Mesh UI Snapshot",
        "description": "App-only read-only snapshot unifying slots, node health, manifests, worktrees, merge queue, mailbox, and workspaces.",
        "annotations": {
            "title": "Read Conv Mesh UI Snapshot",
            "readOnlyHint": True,
            "destructiveHint": False,
            "idempotentHint": True,
            "openWorldHint": False,
        },
        "_meta": {"ui": {"visibility": ["app"]}},
        "inputSchema": {
            "type": "object",
            "properties": {
                "cid": {"type": "string"},
                "project_root": {"type": "string"},
                "include_worktrees": {"type": "boolean", "default": True},
                "epoch_only": {"type": "boolean", "default": False},
                "max_items": {"type": "integer", "default": 25},
            },
        },
    },
    {
        "name": "mesh_app_action",
        "title": "Execute Conv Mesh UI Action",
        "description": "App-only action dispatcher for the 4-panel Conv Mesh UI.",
        "annotations": {
            "title": "Execute Conv Mesh UI Action",
            "readOnlyHint": False,
            "destructiveHint": True,
            "idempotentHint": False,
            "openWorldHint": False,
        },
        "_meta": {"ui": {"visibility": ["app"]}},
        "inputSchema": {
            "type": "object",
            "properties": {
                "action": {
                    "type": "string",
                    "enum": [
                        "select_workspace",
                        "claim_slot",
                        "release_slot",
                        "clear_taint",
                        "claim_manifest",
                        "release_manifest",
                        "ask_peer",
                        "answer_peer",
                        "merge_worktree",
                        "create_worktree",
                        "cleanup_worktree",
                        "list_worktrees",
                        "reap_expired",
                    ],
                },
                "params": {"type": "object", "default": {}},
            },
            "required": ["action"],
        },
    },
]

TOOL_HANDLERS: Dict[str, Callable[[McpSession, Dict[str, Any]], Tuple[Dict[str, Any], bool]]] = {
    "mesh_claim_slot": _handle_claim_slot,
    "mesh_wait_slot": _handle_wait_slot,
    "mesh_claim_manifest": _handle_claim_manifest,
    "mesh_ask_peer": _handle_ask_peer,
    "mesh_answer_peer": _handle_answer_peer,
    "mesh_poll_inbox": _handle_poll_inbox,
    "mesh_status": _handle_status,
    "mesh_open_panel": _handle_open_panel,
    "mesh_worktree": _handle_mesh_worktree,
    "mesh_app_snapshot": _handle_app_snapshot,
    "mesh_app_action": _handle_app_action,
}


def _summarize_tool_payload(payload: Dict[str, Any], *, tool_name: str = "") -> str:
    ok = bool(payload.get("ok", True))
    if tool_name in ("mesh_open_panel", "mesh_app_snapshot"):
        if payload.get("workspace_selected") is False:
            return "Conv Mesh panel ready (workspace_selected=False; waiting for workspace selection)."
        if payload.get("epoch_only"):
            return f"Conv Mesh epoch: ok={ok} digest={payload.get('change_digest', '')}"
        m = payload.get("metrics") if isinstance(payload.get("metrics"), dict) else {}
        ws_root = str(payload.get("workspace_root") or "")
        ws_name = Path(ws_root).name if ws_root else "n/a"
        return (
            f"Conv Mesh {tool_name}: ok={ok} ws={ws_name} "
            f"slots={m.get('slots_held', 0)}/{m.get('slots_total', 0)} "
            f"tainted={m.get('slots_tainted', 0)} manifests={m.get('manifests_locked', 0)} "
            f"worktrees={m.get('worktrees_total', 0)} mailbox_open={m.get('mailbox_open', 0)} "
            f"digest={payload.get('change_digest', '')}"
        )
    if tool_name == "mesh_status":
        m = payload.get("metrics") if isinstance(payload.get("metrics"), dict) else {}
        return (
            f"Conv Mesh status={payload.get('status', 'NOMINAL')}: ok={ok} "
            f"slots_held={m.get('slots_held', 0)}/{m.get('slots_total', 0)} "
            f"tainted={m.get('slots_tainted', 0)} manifests={m.get('manifests_locked', 0)} "
            f"mailbox_open={payload.get('mailbox_open_count', 0)}"
        )
    if tool_name in ("mesh_claim_slot", "mesh_wait_slot"):
        lease = payload.get("lease") if isinstance(payload.get("lease"), dict) else payload.get("lease_result") or {}
        reason = lease.get("reason") or payload.get("reason") or ""
        return (
            f"Conv Mesh {tool_name} ({payload.get('action', 'claim')}): ok={ok} "
            f"slot={payload.get('slot_name', '')} fencing_token={payload.get('fencing_token', 0)} reason={reason}"
        )
    if tool_name == "mesh_claim_manifest":
        lease = payload.get("lease") if isinstance(payload.get("lease"), dict) else payload.get("lease_result") or {}
        reason = lease.get("reason") or payload.get("reason") or ""
        return (
            f"Conv Mesh {tool_name} ({payload.get('action', 'claim')}): ok={ok} "
            f"manifest={payload.get('manifest_path', '')} reason={reason}"
        )
    if tool_name in ("mesh_ask_peer", "mesh_answer_peer", "mesh_poll_inbox"):
        return (
            f"Conv Mesh {tool_name}: ok={ok} msg_id={payload.get('msg_id', '')} "
            f"count={payload.get('message_count', payload.get('count', 0))} "
            f"open={payload.get('open_count', 0)} reason={payload.get('reason', '')}"
        ).strip()
    if tool_name in ("mesh_worktree", "mesh_app_action"):
        return (
            f"Conv Mesh {tool_name} ({payload.get('action', '')}): ok={ok} "
            f"status={payload.get('status', '')} count={payload.get('count', '')}"
        ).strip()
    compact = json.dumps(payload, separators=(",", ":"), allow_nan=False)
    return compact if len(compact) <= 512 else (compact[:509] + "...")


def _make_tool_result(
    payload: Dict[str, Any],
    *,
    is_error: bool = False,
    tool_name: str = "",
) -> Dict[str, Any]:
    sanitized = _sanitize_json(payload)
    summary_text = _summarize_tool_payload(sanitized, tool_name=tool_name)
    res: Dict[str, Any] = {
        "content": [{"type": "text", "text": summary_text}],
        "structuredContent": sanitized,
    }
    if is_error:
        res["isError"] = True
    return res


def _load_app_html() -> str:
    override = os.environ.get("CONV_MESH_APP_HTML", "").strip()
    target = Path(override) if override else APP_HTML_PATH
    if not target.is_file():
        raise FileNotFoundError(f"MCP App HTML file missing: {target}")
    text = target.read_text(encoding="utf-8")
    if not text.strip():
        raise ValueError(f"MCP App HTML file is empty: {target}")
    if len(text.encode("utf-8")) > 10 * 1024 * 1024:
        raise ValueError("MCP App HTML exceeds 10 MiB MCP App ceiling.")
    return text.replace("__SERVER_VERSION__", SERVER_VERSION)


def _process_single_message(
    msg: Any,
    *,
    session: Optional[McpSession] = None,
    handlers: Optional[Dict[str, Callable[..., Tuple[Dict[str, Any], bool]]]] = None,
    executor: Optional[ThreadPoolExecutor] = None,
) -> Optional[Dict[str, Any]]:
    sess = session if session is not None else _DEFAULT_SESSION
    if not isinstance(msg, dict):
        return {
            "jsonrpc": "2.0",
            "id": None,
            "error": {"code": -32600, "message": "Invalid Request: expected JSON object."},
        }

    # Incoming response to a server-initiated request (e.g. roots/list)
    if "id" in msg and "method" not in msg:
        sess.handle_incoming_response(msg)
        return None

    method = msg.get("method")
    msg_id = msg.get("id")

    # Notifications (no id)
    if "id" not in msg or msg_id is None:
        if method == "notifications/initialized":
            if sess.client_supports_roots:
                sess.begin_roots_sync()
                if executor is not None:
                    try:
                        executor.submit(sess.refresh_roots_from_client, already_begun=True)
                    except Exception:
                        sess.end_roots_sync()
                else:
                    sess.refresh_roots_from_client(already_begun=True)
        elif method == "notifications/roots/list_changed":
            sess.begin_roots_sync()
            if executor is not None:
                try:
                    executor.submit(sess.refresh_roots_from_client, already_begun=True)
                except Exception:
                    sess.end_roots_sync()
            else:
                sess.refresh_roots_from_client(already_begun=True)
        return None

    if not isinstance(method, str) or not method:
        return {
            "jsonrpc": "2.0",
            "id": msg_id,
            "error": {"code": -32600, "message": "Invalid Request: missing string 'method'."},
        }

    if method == "initialize":
        raw_params = msg.get("params")
        negotiated_version = PROTOCOL_VERSION
        if isinstance(raw_params, dict):
            raw_sid = raw_params.get("sessionId")
            if not (isinstance(raw_sid, str) and raw_sid.strip()):
                raw_sid = raw_params.get("session_id")
            if isinstance(raw_sid, str):
                clean_sid = _strip_emojis(raw_sid).strip()
                if clean_sid:
                    with sess._lock:
                        sess.session_cid = clean_sid[:128]
            req_ver = raw_params.get("protocolVersion")
            if isinstance(req_ver, str) and req_ver.strip() in SUPPORTED_PROTOCOL_VERSIONS:
                negotiated_version = req_ver.strip()
            caps = raw_params.get("capabilities")
            if isinstance(caps, dict) and isinstance(caps.get("roots"), dict):
                roots_cap = caps["roots"]
                sess.client_supports_roots = True
                sess.client_roots_list_changed = bool(roots_cap.get("listChanged", False))
                sess.mark_roots_pending_init()
        if not sess.client_supports_roots and not os.environ.get("CONV_MESH_ALLOWED_ROOTS", "").strip():
            with sess._lock:
                if not sess.declared_roots:
                    init_ws = resolve_workspace_root()
                    sess.declared_roots = [init_ws]
                    if sess.active_workspace is None:
                        sess.active_workspace = init_ws
                    sess._touch_workspace_locked(init_ws)
        return {
            "jsonrpc": "2.0",
            "id": msg_id,
            "result": {
                "protocolVersion": negotiated_version,
                "capabilities": {"tools": {}, "resources": {}},
                "serverInfo": {"name": SERVER_NAME, "version": SERVER_VERSION},
                "instructions": "Use mesh_claim_slot, mesh_claim_manifest, mesh_worktree, and mesh_ask_peer to coordinate multi-agent edits.",
            },
        }

    if method == "ping":
        return {"jsonrpc": "2.0", "id": msg_id, "result": {}}

    if method == "tools/list":
        return {"jsonrpc": "2.0", "id": msg_id, "result": {"tools": TOOLS}}

    if method == "resources/list":
        res_list: List[Dict[str, Any]] = [
            {
                "uri": APP_RESOURCE_URI,
                "name": "Conv Mesh Side Pane",
                "description": "4-panel Conv Mesh MCP App side pane.",
                "mimeType": APP_MIME_TYPE,
                "_meta": APP_RESOURCE_META,
            }
        ]
        if str(os.environ.get("CONV_MESH_ENABLE_A2A_BRIDGE", "0")).strip().lower() in ("1", "true", "yes", "on"):
            from conv_mesh.a2a_bridge import A2A_AGENT_CARD_MIME, A2A_AGENT_CARD_URI

            res_list.append(
                {
                    "uri": A2A_AGENT_CARD_URI,
                    "name": "Conv Mesh Local A2A Agent Card",
                    "description": "Opt-in local Agent2Agent (A2A) capability card reflecting live mesh peers and slots.",
                    "mimeType": A2A_AGENT_CARD_MIME,
                }
            )
        return {
            "jsonrpc": "2.0",
            "id": msg_id,
            "result": {"resources": res_list},
        }

    if method == "resources/read":
        raw_params = msg.get("params")
        if not isinstance(raw_params, dict):
            return {
                "jsonrpc": "2.0",
                "id": msg_id,
                "error": {"code": -32602, "message": "Invalid params: expected object with 'uri'."},
            }
        uri = raw_params.get("uri")
        a2a_on = str(os.environ.get("CONV_MESH_ENABLE_A2A_BRIDGE", "0")).strip().lower() in ("1", "true", "yes", "on")
        is_a2a_card = bool(a2a_on and isinstance(uri, str) and uri == "a2a://conv-mesh/agent-card.json")
        if not isinstance(uri, str) or (uri != APP_RESOURCE_URI and not is_a2a_card):
            return {
                "jsonrpc": "2.0",
                "id": msg_id,
                "error": {"code": -32602, "message": f"Unknown resource URI: {uri!r}"},
            }
        if is_a2a_card:
            try:
                from conv_mesh.a2a_bridge import A2A_AGENT_CARD_MIME, A2A_AGENT_CARD_URI, export_live_agent_card

                sess._wait_for_roots_sync(timeout_sec=2.0)
                with sess._lock:
                    card_root = sess.active_workspace or (sess.declared_roots[0] if sess.declared_roots else None)
                card_obj = export_live_agent_card(project_root=card_root, version=SERVER_VERSION)
                card_json = json.dumps(_sanitize_json(card_obj), indent=2, allow_nan=False)
                return {
                    "jsonrpc": "2.0",
                    "id": msg_id,
                    "result": {
                        "contents": [
                            {
                                "uri": A2A_AGENT_CARD_URI,
                                "mimeType": A2A_AGENT_CARD_MIME,
                                "text": card_json,
                            }
                        ]
                    },
                }
            except Exception as exc:
                return {
                    "jsonrpc": "2.0",
                    "id": msg_id,
                    "error": {"code": -32000, "message": f"Failed to build A2A Agent Card: {type(exc).__name__}"},
                }
        try:
            html_text = _load_app_html()
        except Exception as exc:
            if str(os.environ.get("CONV_MESH_MCP_DEBUG", "0")).strip().lower() in ("1", "true", "yes", "on"):
                try:
                    sys.stderr.write(f"[conv-mesh-mcp] resources/read {uri} error: {exc}\n")
                except Exception:
                    pass
            return {
                "jsonrpc": "2.0",
                "id": msg_id,
                "error": {"code": -32000, "message": f"Failed to read resource {uri}: {type(exc).__name__}"},
            }
        return {
            "jsonrpc": "2.0",
            "id": msg_id,
            "result": {
                "contents": [
                    {
                        "uri": APP_RESOURCE_URI,
                        "mimeType": APP_MIME_TYPE,
                        "text": html_text,
                        "_meta": APP_RESOURCE_META,
                    }
                ]
            },
        }

    if method == "tools/call":
        raw_params = msg.get("params")
        if raw_params is None:
            params: Dict[str, Any] = {}
        elif isinstance(raw_params, dict):
            params = raw_params
        else:
            return {
                "jsonrpc": "2.0",
                "id": msg_id,
                "error": {"code": -32602, "message": "Invalid params: expected object or null."},
            }
        tool_name = params.get("name")
        if not isinstance(tool_name, str) or not tool_name:
            return {
                "jsonrpc": "2.0",
                "id": msg_id,
                "error": {"code": -32602, "message": "Invalid params: 'name' must be a non-empty string."},
            }
        raw_args = params.get("arguments")
        if raw_args is None:
            tool_args: Dict[str, Any] = {}
        elif isinstance(raw_args, dict):
            tool_args = raw_args
        else:
            return {
                "jsonrpc": "2.0",
                "id": msg_id,
                "error": {"code": -32602, "message": "Invalid params: 'arguments' must be an object or null."},
            }

        active_handlers = handlers if handlers is not None else TOOL_HANDLERS
        handler = active_handlers.get(tool_name)
        if handler is None:
            return {
                "jsonrpc": "2.0",
                "id": msg_id,
                "error": {"code": -32601, "message": f"Method not found: {tool_name}"},
            }
        try:
            if handlers is not None:
                try:
                    payload, is_err = handler(tool_args)  # type: ignore[call-arg]
                except TypeError:
                    payload, is_err = handler(sess, tool_args)
            else:
                payload, is_err = handler(sess, tool_args)
            return {"jsonrpc": "2.0", "id": msg_id, "result": _make_tool_result(payload, is_error=is_err, tool_name=tool_name)}
        except ValueError as ve:
            return {
                "jsonrpc": "2.0",
                "id": msg_id,
                "error": {"code": -32602, "message": f"Invalid params in {tool_name}: {ve}"},
            }
        except Exception as exc:
            if os.environ.get("CONV_MESH_MCP_DEBUG", "").strip() == "1":
                try:
                    sys.stderr.write(f"[conv-mesh-mcp] {tool_name} error:\n{traceback.format_exc()}\n")
                except Exception:
                    pass
            return {
                "jsonrpc": "2.0",
                "id": msg_id,
                "error": {
                    "code": -32000,
                    "message": f"Execution error in {tool_name}: {type(exc).__name__}",
                },
            }

    return {
        "jsonrpc": "2.0",
        "id": msg_id,
        "error": {"code": -32601, "message": f"Unsupported method: {method}"},
    }


def process_jsonrpc_message(
    msg: Any,
    *,
    session: Optional[McpSession] = None,
    handlers: Optional[Dict[str, Callable[..., Tuple[Dict[str, Any], bool]]]] = None,
) -> Optional[Union[Dict[str, Any], List[Dict[str, Any]]]]:
    if isinstance(msg, list):
        if len(msg) == 0:
            return {
                "jsonrpc": "2.0",
                "id": None,
                "error": {"code": -32600, "message": "Invalid Request: empty batch array."},
            }
        responses = [
            r
            for r in (_process_single_message(item, session=session, handlers=handlers) for item in msg)
            if r is not None
        ]
        return responses if responses else None
    return _process_single_message(msg, session=session, handlers=handlers)


def _read_bounded_stdin_line(in_stream: Any, max_bytes: int) -> Tuple[Optional[str], bool]:
    raw_chunk = in_stream.readline(max_bytes + 1)
    if not raw_chunk:
        return None, False
    is_bytes = isinstance(raw_chunk, (bytes, bytearray))
    chunk_len = len(raw_chunk) if is_bytes else len(str(raw_chunk).encode("utf-8", errors="replace"))
    has_nl = raw_chunk.endswith(b"\n") if is_bytes else str(raw_chunk).endswith("\n")
    if chunk_len > max_bytes and not has_nl:
        while True:
            drain = in_stream.readline(65536)
            if not drain:
                break
            if (isinstance(drain, (bytes, bytearray)) and drain.endswith(b"\n")) or (
                not isinstance(drain, (bytes, bytearray)) and str(drain).endswith("\n")
            ):
                break
        return "", True
    if chunk_len > max_bytes:
        return "", True
    text = (
        raw_chunk.decode("utf-8-sig", errors="replace").strip()
        if is_bytes
        else str(raw_chunk).lstrip("\ufeff").strip()
    )
    return text, False


def run_stdio_server(
    stdin_stream: Any = None,
    stdout_stream: Any = None,
    handlers: Optional[Dict[str, Callable[..., Tuple[Dict[str, Any], bool]]]] = None,
    *,
    session: Optional[McpSession] = None,
    max_workers: int = MAX_WORKERS,
    max_waiter_workers: int = MAX_WAITER_WORKERS,
    max_line_bytes: int = MAX_STDIN_LINE_BYTES,
    max_inflight: int = MAX_INFLIGHT_REQUESTS,
) -> None:
    in_stream = stdin_stream if stdin_stream is not None else sys.stdin
    out_stream = stdout_stream if stdout_stream is not None else sys.stdout
    if stdin_stream is None and hasattr(in_stream, "reconfigure"):
        in_stream.reconfigure(encoding="utf-8")
    if stdout_stream is None and hasattr(out_stream, "reconfigure"):
        out_stream.reconfigure(encoding="utf-8")

    sess = session if session is not None else McpSession()
    sess.attach_output(out_stream)

    futures: List[Future[Any]] = []
    waiter_futures: List[Future[Any]] = []
    futures_lock = threading.Lock()
    eff_max_inflight = max(1, int(max_inflight))
    eff_max_waiter_inflight = max(1, int(max_waiter_workers) * 4)
    eff_max_bytes = max(1024, int(max_line_bytes))

    def _dispatch_one(msg_obj: Any, pool: ThreadPoolExecutor, waiter_pool: ThreadPoolExecutor) -> None:
        if isinstance(msg_obj, dict) and msg_obj.get("method") == "tools/call":
            raw_params = msg_obj.get("params")
            t_name = str(raw_params.get("name") or "") if isinstance(raw_params, dict) else ""
            is_waiter = t_name == "mesh_wait_slot"
            target_pool = waiter_pool if is_waiter else pool
            with futures_lock:
                bucket = waiter_futures if is_waiter else futures
                cap = eff_max_waiter_inflight if is_waiter else eff_max_inflight
                bucket[:] = [f for f in bucket if not f.done()]
                if len(bucket) >= cap:
                    sess.write_frame(
                        {
                            "jsonrpc": "2.0",
                            "id": msg_obj.get("id"),
                            "error": {
                                "code": -32001,
                                "message": "Server overloaded: max in-flight requests exceeded.",
                            },
                        }
                    )
                    return

            def _run_tool() -> None:
                resp = _process_single_message(msg_obj, session=sess, handlers=handlers, executor=pool)
                if resp is not None:
                    sess.write_frame(resp)

            fut = target_pool.submit(_run_tool)
            with futures_lock:
                if is_waiter:
                    waiter_futures.append(fut)
                else:
                    futures.append(fut)
            return

        resp = _process_single_message(msg_obj, session=sess, handlers=handlers, executor=pool)
        if resp is not None:
            sess.write_frame(resp)

    with (
        ThreadPoolExecutor(max_workers=max(1, int(max_workers)), thread_name_prefix="conv-mesh-mcp") as pool,
        ThreadPoolExecutor(max_workers=max(1, int(max_waiter_workers)), thread_name_prefix="conv-mesh-waiter") as waiter_pool,
    ):
        sess._executor = pool
        try:
            while True:
                line, too_large = _read_bounded_stdin_line(in_stream, eff_max_bytes)
                if line is None:
                    break
                if too_large:
                    sess.write_frame(
                        {
                            "jsonrpc": "2.0",
                            "id": None,
                            "error": {
                                "code": -32600,
                                "message": f"Invalid Request: frame exceeds {eff_max_bytes} byte limit.",
                            },
                        }
                    )
                    continue
                if not line:
                    continue
                try:
                    msg = _json_loads_strict(line)
                    if isinstance(msg, list):
                        if len(msg) == 0:
                            sess.write_frame(
                                {
                                    "jsonrpc": "2.0",
                                    "id": None,
                                    "error": {"code": -32600, "message": "Invalid Request: empty batch array."},
                                }
                            )
                        else:
                            for item in msg:
                                _dispatch_one(item, pool, waiter_pool)
                    else:
                        _dispatch_one(msg, pool, waiter_pool)
                except json.JSONDecodeError as jde:
                    sess.write_frame(
                        {
                            "jsonrpc": "2.0",
                            "id": None,
                            "error": {"code": -32700, "message": f"Parse error: {jde}"},
                        }
                    )
                except Exception as exc:
                    sess.write_frame(
                        {
                            "jsonrpc": "2.0",
                            "id": None,
                            "error": {"code": -32603, "message": f"Internal server error: {type(exc).__name__}"},
                        }
                    )
        finally:
            with futures_lock:
                pending_futs = list(futures) + list(waiter_futures)
            for fut in pending_futs:
                try:
                    fut.result(timeout=30.0)
                except Exception:
                    pass
            sess._executor = None


def main() -> int:
    run_stdio_server()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
