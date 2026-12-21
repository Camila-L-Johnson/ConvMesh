"""Worktree-scoped SQLite WAL MeshBackend and SlotLeaseGuard."""

from __future__ import annotations

import atexit
import contextlib
import ctypes
import hashlib
import json
from decimal import Decimal, InvalidOperation, ROUND_CEILING, ROUND_FLOOR
import math
import os
import random
import re
import shutil
import sqlite3
import sys
import tempfile
import threading
import time
from pathlib import Path
from typing import AbstractSet, Any, Callable, Dict, Iterator, List, Mapping, Optional, Sequence, Set, Tuple
from urllib.parse import quote

from conv_mesh.backend import (
    DEFAULT_ADVISORY_FILE_TTL_SEC,
    DEFAULT_HEARTBEAT_SEC,
    DEFAULT_INHERITED_SLOTS_ENV_KEY,
    DEFAULT_MANIFEST_TTL_SEC,
    DEFAULT_NODE_ID,
    DEFAULT_SLOT_EVENT_PREFIX,
    DEFAULT_SLOT_TTL_SEC,
    MAX_TTL_SEC,
    VALID_SLOT_MODES,
    SlotDecision,
    exact_cid_equal,
    format_inherited_slots_env,
    get_child_slots,
    is_parent_slot,
    parse_inherited_slots_env,
    resolve_slot_parent,
    split_slot_key,
    try_normalize_slot_key,
)
from conv_mesh.config import DEFAULT_MANIFESTS, ConvMeshConfig, load_config
from conv_mesh.health import (
    NeutralHealthProvider,
    create_default_health_provider,
    evaluate_health_predicate,
    get_local_node_id,
    is_pid_alive,
)
from conv_mesh.mailbox import (
    answer_peer as _mailbox_answer_peer,
    ask_peer as _mailbox_ask_peer,
    cids_match,
    poll_inbox as _mailbox_poll_inbox,
)
from conv_mesh.paths import (
    _is_ephemeral_non_repo_path,
    _is_hard_exclusive_manifest,
    _normalize_canonical_rel_path,
    ensure_git_info_exclude,
    resolve_db_path,
    resolve_git_common_dir,
    resolve_workspace_root,
)
from conv_mesh.protocols import HealthCheckResult, HealthProvider

_SQLITE_INT64_MAX = (1 << 63) - 1
SQLITE_TIMEOUT_SEC = 5.0
SQLITE_BUSY_TIMEOUT_MS = 5000
_MAX_SQLITE_BUSY_RETRIES = 16
_FALSE_ENV_VALUES = frozenset({"0", "false", "no", "off"})
_WIN32_WAIT_FAILED = 0xFFFFFFFF
_WIN32_INVALID_HANDLE_VALUE = ctypes.c_void_p(-1).value
_TABLE_PREFIX_RE = re.compile(r"^[a-z][a-z0-9_]{0,31}$")

_REGISTERED_TEST_DIRS: Set[Path] = set()
_CLEANUP_LOCK = threading.Lock()
_INHERITED_ENV_LOCK = threading.Lock()
_GUARD_THREAD_LOCAL = threading.local()
_KERNEL32: Any = None
_KERNEL32_LOCK = threading.Lock()
_SCHEMA_CACHE_LOCK = threading.Lock()
_SCHEMA_READY_FILES: Set[Tuple[int, int, str]] = set()
_SQLITE_NO_CKPT_ON_CLOSE = getattr(sqlite3, "SQLITE_DBCONFIG_NO_CKPT_ON_CLOSE", None)
_SQLITE_HAS_RETURNING = getattr(sqlite3, "sqlite_version_info", (0, 0, 0)) >= (3, 35, 0)
_SCHEMA_USER_VERSION_TAG = 0x434D0300  # "CM" + schema v3 tag (bits 8..30); lower 8 bits = prefix mask


def _schema_prefix_bit(table_prefix: str) -> int:
    if table_prefix == "mesh_":
        return 0x01
    digest = hashlib.sha256(table_prefix.encode("ascii", "ignore")).digest()[0]
    return 1 << (1 + (digest % 7))


def _apply_fast_wal_config(conn: sqlite3.Connection, *, ckpt_on_close: bool = False) -> None:
    if not ckpt_on_close and _SQLITE_NO_CKPT_ON_CLOSE is not None and hasattr(conn, "setconfig"):
        try:
            conn.setconfig(_SQLITE_NO_CKPT_ON_CLOSE, True)
        except Exception:
            pass


def _invoke_health_probe(
    probe: Callable[..., Any],
    *,
    acquired_ns: int = 0,
    fencing_token: int = 0,
    consume: bool = False,
    baseline_vram_mb: Optional[float] = None,
) -> Any:
    try:
        return probe(
            acquired_ns=acquired_ns,
            fencing_token=fencing_token,
            consume=consume,
            baseline_vram_mb=baseline_vram_mb,
        )
    except TypeError:
        try:
            return probe(
                acquired_ns=acquired_ns,
                fencing_token=fencing_token,
                consume=consume,
            )
        except TypeError:
            return probe()


def is_win32_slot_events_enabled() -> bool:
    raw = os.environ.get("CONV_MESH_ENABLE_WIN32_SLOT_EVENTS", "1")
    return str(raw).strip().lower() not in _FALSE_ENV_VALUES


def is_lineage_delegation_enabled() -> bool:
    raw = os.environ.get("CONV_MESH_ENABLE_LINEAGE_DELEGATION", "1")
    return str(raw).strip().lower() not in _FALSE_ENV_VALUES


def _slot_event_name(db_path: Path, norm_slot: str, prefix: str = DEFAULT_SLOT_EVENT_PREFIX) -> str:
    key_src = f"{Path(db_path).resolve().as_posix().lower()}|{norm_slot}"
    digest = hashlib.sha256(key_src.encode("utf-8")).hexdigest()[:16]
    return f"{prefix}{digest}"


def _is_valid_win32_handle(handle: Any) -> bool:
    if not handle:
        return False
    try:
        val = int(handle)
    except (TypeError, ValueError):
        return False
    return val != 0 and val != _WIN32_INVALID_HANDLE_VALUE


def _get_win32_kernel32() -> Any:
    global _KERNEL32
    if _KERNEL32 is not None:
        return _KERNEL32
    with _KERNEL32_LOCK:
        if _KERNEL32 is not None:
            return _KERNEL32
        from ctypes import wintypes

        k32 = ctypes.WinDLL("kernel32", use_last_error=True)
        k32.OpenProcess.argtypes = [wintypes.DWORD, wintypes.BOOL, wintypes.DWORD]
        k32.OpenProcess.restype = wintypes.HANDLE
        k32.GetExitCodeProcess.argtypes = [wintypes.HANDLE, ctypes.POINTER(wintypes.DWORD)]
        k32.GetExitCodeProcess.restype = wintypes.BOOL
        k32.CreateEventW.argtypes = [wintypes.LPVOID, wintypes.BOOL, wintypes.BOOL, wintypes.LPCWSTR]
        k32.CreateEventW.restype = wintypes.HANDLE
        k32.SetEvent.argtypes = [wintypes.HANDLE]
        k32.SetEvent.restype = wintypes.BOOL
        k32.ResetEvent.argtypes = [wintypes.HANDLE]
        k32.ResetEvent.restype = wintypes.BOOL
        k32.WaitForSingleObject.argtypes = [wintypes.HANDLE, wintypes.DWORD]
        k32.WaitForSingleObject.restype = wintypes.DWORD
        k32.CloseHandle.argtypes = [wintypes.HANDLE]
        k32.CloseHandle.restype = wintypes.BOOL
        _KERNEL32 = k32
        return k32


def _build_schema_statements(table_prefix: str) -> Tuple[str, ...]:
    slots_tbl = f"{table_prefix}slots"
    holders_tbl = f"{table_prefix}slot_holders"
    waiters_tbl = f"{table_prefix}waiters"
    nodes_tbl = f"{table_prefix}nodes"
    mq_tbl = f"{table_prefix}merge_queue"
    return (
        """
        CREATE TABLE IF NOT EXISTS file_leases (
            worktree_id TEXT NOT NULL DEFAULT 'main',
            canonical_rel_path TEXT NOT NULL,
            owner_cid TEXT NOT NULL,
            owner_pid INTEGER NOT NULL DEFAULT 0,
            parent_run_id TEXT NOT NULL DEFAULT '',
            file_sha256 TEXT NOT NULL DEFAULT '',
            intent_summary TEXT NOT NULL DEFAULT '',
            acquired_ns INTEGER NOT NULL,
            expires_ns INTEGER NOT NULL,
            version INTEGER NOT NULL DEFAULT 1,
            fencing_token INTEGER NOT NULL DEFAULT 1,
            last_edit_ns INTEGER NOT NULL DEFAULT 0,
            delegated_to_cid TEXT NOT NULL DEFAULT '',
            PRIMARY KEY (worktree_id, canonical_rel_path)
        )
        """,
        "CREATE INDEX IF NOT EXISTS idx_file_leases_expires ON file_leases(expires_ns)",
        "CREATE INDEX IF NOT EXISTS idx_file_leases_owner ON file_leases(owner_cid)",
        """
        CREATE TABLE IF NOT EXISTS mesh_fencing_seq (
            seq_key TEXT PRIMARY KEY,
            next_token INTEGER NOT NULL DEFAULT 1
        )
        """,
        """
        CREATE TABLE IF NOT EXISTS mesh_mailbox (
            msg_id TEXT PRIMARY KEY,
            from_cid TEXT NOT NULL,
            to_cid TEXT NOT NULL DEFAULT '',
            msg_type TEXT NOT NULL DEFAULT 'QNA',
            status TEXT NOT NULL DEFAULT 'OPEN',
            topic_files_json TEXT NOT NULL DEFAULT '[]',
            subject TEXT NOT NULL DEFAULT '',
            body TEXT NOT NULL,
            reply_cid TEXT NOT NULL DEFAULT '',
            reply_body TEXT NOT NULL DEFAULT '',
            created_ns INTEGER NOT NULL,
            answered_ns INTEGER NOT NULL DEFAULT 0,
            expires_ns INTEGER NOT NULL DEFAULT 0
        )
        """,
        "CREATE INDEX IF NOT EXISTS idx_mesh_mailbox_to_status ON mesh_mailbox(to_cid, status)",
        "CREATE INDEX IF NOT EXISTS idx_mesh_mailbox_created_ns ON mesh_mailbox(created_ns)",
        """
        CREATE TABLE IF NOT EXISTS mesh_mailbox_deliveries (
            msg_id TEXT NOT NULL,
            recipient_cid TEXT NOT NULL,
            delivered_ns INTEGER NOT NULL,
            PRIMARY KEY (msg_id, recipient_cid)
        )
        """,
        "CREATE INDEX IF NOT EXISTS idx_mesh_mailbox_deliveries_recipient ON mesh_mailbox_deliveries(recipient_cid)",
        f"""
        CREATE TABLE IF NOT EXISTS {slots_tbl} (
            slot_key TEXT PRIMARY KEY,
            parent_slot TEXT NOT NULL DEFAULT '',
            mode TEXT NOT NULL DEFAULT 'EXCLUSIVE',
            owner_cid TEXT NOT NULL DEFAULT '',
            pid INTEGER NOT NULL DEFAULT 0,
            parent_run_id TEXT NOT NULL DEFAULT '',
            intent_summary TEXT NOT NULL DEFAULT '',
            fencing_token INTEGER NOT NULL DEFAULT 0,
            version INTEGER NOT NULL DEFAULT 0,
            health_state TEXT NOT NULL DEFAULT 'CLEAN_FREE',
            taint_reason TEXT NOT NULL DEFAULT '',
            acquired_ns INTEGER NOT NULL DEFAULT 0,
            heartbeat_ns INTEGER NOT NULL DEFAULT 0,
            expires_ns INTEGER NOT NULL DEFAULT 0,
            delegated_to_cid TEXT NOT NULL DEFAULT '',
            baseline_vram_mb REAL
        )
        """,
        f"CREATE INDEX IF NOT EXISTS idx_{slots_tbl}_parent ON {slots_tbl}(parent_slot)",
        f"CREATE INDEX IF NOT EXISTS idx_{slots_tbl}_expires ON {slots_tbl}(expires_ns)",
        f"""
        CREATE TABLE IF NOT EXISTS {holders_tbl} (
            parent_slot TEXT NOT NULL,
            child_slot TEXT NOT NULL,
            owner_cid TEXT NOT NULL,
            pid INTEGER NOT NULL DEFAULT 0,
            fencing_token INTEGER NOT NULL DEFAULT 0,
            acquired_ns INTEGER NOT NULL DEFAULT 0,
            expires_ns INTEGER NOT NULL DEFAULT 0,
            PRIMARY KEY (parent_slot, child_slot)
        )
        """,
        f"""
        CREATE TABLE IF NOT EXISTS {waiters_tbl} (
            waiter_id TEXT PRIMARY KEY,
            slot_key TEXT NOT NULL,
            owner_cid TEXT NOT NULL,
            pid INTEGER NOT NULL DEFAULT 0,
            mode TEXT NOT NULL DEFAULT 'EXCLUSIVE',
            enqueued_ns INTEGER NOT NULL,
            expires_ns INTEGER NOT NULL
        )
        """,
        f"CREATE INDEX IF NOT EXISTS idx_{waiters_tbl}_slot ON {waiters_tbl}(slot_key, enqueued_ns)",
        f"""
        CREATE TABLE IF NOT EXISTS {nodes_tbl} (
            node_id TEXT PRIMARY KEY,
            payload_json TEXT NOT NULL,
            updated_ns INTEGER NOT NULL,
            expires_ns INTEGER NOT NULL
        )
        """,
        f"""
        CREATE TABLE IF NOT EXISTS {mq_tbl} (
            queue_id TEXT PRIMARY KEY,
            branch_name TEXT NOT NULL,
            worktree_path TEXT NOT NULL DEFAULT '',
            base_sha TEXT NOT NULL DEFAULT '',
            merged_tree_sha TEXT NOT NULL DEFAULT '',
            owner_cid TEXT NOT NULL DEFAULT '',
            status TEXT NOT NULL DEFAULT 'QUEUED',
            referee_passed INTEGER NOT NULL DEFAULT 0,
            pytest_passed INTEGER NOT NULL DEFAULT 0,
            detail TEXT NOT NULL DEFAULT '',
            created_ns INTEGER NOT NULL,
            updated_ns INTEGER NOT NULL
        )
        """,
    )


def _is_test_runtime_detected() -> bool:
    """Detect active test runner via env/argv/pytest (avoids sys.modules['unittest'] poisoning by torch)."""
    if (
        "pytest" in sys.modules
        or os.environ.get("PYTEST_CURRENT_TEST")
        or os.environ.get("TEST_MOCK_MODE") == "1"
    ):
        return True
    for arg in getattr(sys, "argv", ()):
        arg_low = str(arg).lower()
        base = os.path.basename(arg_low)
        if (
            "pytest" in arg_low
            or "unittest" in arg_low
            or arg_low == "--unittest"
            or "test_suite.py" in base
            or base.startswith("test_")
            or base.endswith("_test.py")
        ):
            return True
    return False


def resolve_conv_mesh_db_path(
    db_path: Optional[Path | str] = None,
    isolated_test_dir: Optional[Path | str] = None,
    *,
    project_root: Optional[Path | str] = None,
    isolated_test_mode: Optional[bool] = None,
    config: Optional[ConvMeshConfig] = None,
) -> Path:
    if db_path is not None:
        return Path(db_path).expanduser().resolve()
    if isolated_test_dir is not None:
        return (Path(isolated_test_dir).expanduser().resolve() / "conv_mesh.db").resolve()
    env_db = os.environ.get("CONV_MESH_DB_PATH", "").strip()
    if env_db:
        return Path(env_db).expanduser().resolve()

    eff_root = Path(project_root).resolve() if project_root is not None else resolve_workspace_root()
    use_isolated = bool(isolated_test_mode) if isolated_test_mode is not None else False
    if use_isolated:
        test_dir = (Path(tempfile.gettempdir()) / f"conv_mesh_test_{os.getpid()}").resolve()
        with _CLEANUP_LOCK:
            _REGISTERED_TEST_DIRS.add(test_dir)
        return (test_dir / "conv_mesh.db").resolve()

    return resolve_db_path(eff_root, config=config, ensure_exclude=True)


def _cleanup_registered_test_dirs() -> None:
    with _CLEANUP_LOCK:
        dirs = list(_REGISTERED_TEST_DIRS)
    for d in dirs:
        if not (d.is_dir() and d.name.startswith("conv_mesh_test_")):
            continue
        for attempt in range(3):
            try:
                shutil.rmtree(d, ignore_errors=False)
                break
            except OSError:
                if not d.exists():
                    break
                if attempt < 2:
                    time.sleep(0.02)
                else:
                    shutil.rmtree(d, ignore_errors=True)


atexit.register(_cleanup_registered_test_dirs)


def cleanup_isolated_test_db(path: Path | str) -> bool:
    p = Path(path).resolve()
    for candidate in (p, *p.parents):
        if candidate.name.startswith("conv_mesh_test_"):
            for attempt in range(5):
                if not candidate.exists():
                    break
                shutil.rmtree(candidate, ignore_errors=True)
                if not candidate.exists():
                    break
                time.sleep(0.02 * (attempt + 1))
            with _CLEANUP_LOCK:
                _REGISTERED_TEST_DIRS.discard(candidate)
            return True
    removed = False
    for sidecar in (p, Path(f"{p}-wal"), Path(f"{p}-shm"), Path(f"{p}.mailbox_open")):
        if sidecar.is_file():
            try:
                sidecar.unlink()
                removed = True
            except OSError:
                pass
    return removed


def _sec_to_ns_exact(val: float, *, ceil: bool = False) -> int:
    try:
        d = Decimal(str(val)) * Decimal(1_000_000_000)
        return int(d.to_integral_value(rounding=ROUND_CEILING if ceil else ROUND_FLOOR))
    except (InvalidOperation, ValueError):
        return int(math.ceil(val * 1_000_000_000)) if ceil else int(val * 1_000_000_000)


def _parse_nonneg_finite_sec(raw: Any, label: str) -> Tuple[bool, float, str]:
    if isinstance(raw, bool):
        return False, 0.0, f"INVALID_{label}: boolean {label.lower()} is not allowed"
    try:
        val = float(raw)
    except (TypeError, ValueError):
        return False, 0.0, f"INVALID_{label}: non-numeric {label.lower()}={raw!r}"
    if not math.isfinite(val) or val < 0.0:
        return False, 0.0, f"INVALID_{label}: {label.lower()}={raw!r} must be finite >= 0"
    return True, val, ""


def _validate_ttl_ns(
    ttl_sec: Any,
    *,
    max_clock_skew_sec: Any = 0.0,
    min_ttl_sec: Any = 0.0,
) -> Tuple[bool, int, str]:
    if isinstance(ttl_sec, bool):
        return False, 0, "INVALID_TTL: boolean ttl_sec is not allowed"
    try:
        val = float(ttl_sec)
    except (TypeError, ValueError):
        return False, 0, f"INVALID_TTL: non-numeric ttl_sec={ttl_sec!r}"
    if not math.isfinite(val) or val <= 0.0 or val > MAX_TTL_SEC:
        return False, 0, f"INVALID_TTL: ttl_sec={ttl_sec!r} must be finite and in (0, {MAX_TTL_SEC}]"
    raw_ns = _sec_to_ns_exact(val, ceil=False)
    if raw_ns < 1:
        return False, 0, f"INVALID_TTL: sub-nanosecond ttl_sec={ttl_sec!r} quantizes below 1 ns"
    ok_sk, skew_s, err_sk = _parse_nonneg_finite_sec(max_clock_skew_sec, "CLOCK_SKEW")
    if not ok_sk:
        return False, 0, err_sk
    skew_ns = _sec_to_ns_exact(skew_s, ceil=True) if skew_s > 0.0 else 0
    if skew_ns > 0 and raw_ns <= 2 * skew_ns:
        return (
            False,
            0,
            f"TTL_BELOW_CLOCK_SKEW_FLOOR: ttl_ns={raw_ns} must strictly exceed 2*delta_clk={2 * skew_ns}",
        )
    ok_mn, min_s, err_mn = _parse_nonneg_finite_sec(min_ttl_sec, "MIN_TTL")
    if not ok_mn or min_s > MAX_TTL_SEC:
        return False, 0, (err_mn or f"INVALID_MIN_TTL: min_ttl_sec={min_ttl_sec!r} exceeds MAX_TTL_SEC")
    if min_s > 0.0:
        min_ns = _sec_to_ns_exact(min_s, ceil=True)
        if raw_ns < min_ns:
            return False, 0, f"TTL_BELOW_MIN_FLOOR: ttl_ns={raw_ns} < min_ttl_ns={min_ns}"
    return True, raw_ns, ""


def compute_safe_stop_ns(expires_ns: int, max_clock_skew_sec: Any) -> int:
    """Local-clock stop-use threshold guarding against 2*delta_clk peer skew (strict denial on invalid input)."""
    if isinstance(expires_ns, bool) or not isinstance(expires_ns, int) or expires_ns <= 0:
        return 0
    ok_sk, skew_s, _ = _parse_nonneg_finite_sec(max_clock_skew_sec, "CLOCK_SKEW")
    if not ok_sk:
        return 0
    if skew_s == 0.0:
        return expires_ns
    skew_ns = _sec_to_ns_exact(skew_s, ceil=True)
    return max(0, expires_ns - 2 * skew_ns)


def check_heartbeat_skew_headroom(
    *,
    ttl_sec: Any,
    heartbeat_period_sec: Any,
    rpc_latency_sec: Any,
    max_clock_skew_sec: Any,
) -> Tuple[bool, int]:
    """Exact integer-ns heartbeat liveness check: P_hb + L_rpc + 2*delta_clk < ttl_ns."""
    ok_ttl, ttl_ns, _ = _validate_ttl_ns(ttl_sec, max_clock_skew_sec=max_clock_skew_sec)
    if not ok_ttl:
        return False, 0
    ok_hb, hb_s, _ = _parse_nonneg_finite_sec(heartbeat_period_sec, "HEARTBEAT")
    ok_rpc, rpc_s, _ = _parse_nonneg_finite_sec(rpc_latency_sec, "RPC_LATENCY")
    ok_sk, sk_s, _ = _parse_nonneg_finite_sec(max_clock_skew_sec, "CLOCK_SKEW")
    if not (ok_hb and ok_rpc and ok_sk):
        return False, 0
    hb_ns = _sec_to_ns_exact(hb_s, ceil=True)
    rpc_ns = _sec_to_ns_exact(rpc_s, ceil=True)
    skew_ns = _sec_to_ns_exact(sk_s, ceil=True)
    margin_ns = ttl_ns - (hb_ns + rpc_ns + 2 * skew_ns)
    return margin_ns > 0, margin_ns


def _parse_fencing_token(raw: Any) -> Tuple[bool, int]:
    if raw is None:
        return True, 0
    if isinstance(raw, (bool, float)):
        return False, 0
    if isinstance(raw, str):
        s = raw.strip()
        if not s or not s.isdigit():
            return False, 0
        raw = s
    elif not isinstance(raw, int):
        return False, 0
    try:
        val = int(raw)
    except (TypeError, ValueError, OverflowError):
        return False, 0
    if val < 0:
        return False, 0
    return True, val


def _is_sqlite_busy_error(exc: BaseException) -> bool:
    if not isinstance(exc, sqlite3.OperationalError):
        return False
    msg = str(exc).lower()
    return "locked" in msg or "busy" in msg or "disk i/o" in msg or "i/o error" in msg


def _revalidate_health_check(
    health_check: HealthCheckResult,
    *,
    force_taint_reason: str = "",
    checked_ns: int,
    max_vram_delta_mb: float = -1.0,
    min_ram_avail_mb: float = 0.0,
) -> HealthCheckResult:
    forced = str(force_taint_reason or "").strip()
    if not forced and (not bool(health_check.clean) or str(health_check.state) != "CLEAN_FREE"):
        forced = str(health_check.reason or "").strip() or "HEALTH_CHECK_UNVERIFIED"
    return evaluate_health_predicate(
        health_check.vram_delta_mb,
        health_check.ram_avail_mb,
        health_check.isolation_viol,
        force_taint_reason=forced,
        checked_ns=checked_ns,
        max_vram_delta_mb=max_vram_delta_mb,
        min_ram_avail_mb=min_ram_avail_mb,
    )


from conv_mesh.paths import (
    compute_file_sha256 as _compute_file_sha256,
    resolve_disk_target as _resolve_disk_target,
)


class SqliteLocalBackend:
    """Worktree-scoped SQLite WAL backend implementing MeshBackend protocol."""

    def __init__(
        self,
        db_path: Optional[Path | str] = None,
        isolated_test_dir: Optional[Path | str] = None,
        *,
        project_root: Optional[Path | str] = None,
        isolated_test_mode: Optional[bool] = None,
        default_node_id: Optional[str] = None,
        pid_alive_fn: Optional[Callable[[int], bool]] = None,
        config: Optional[ConvMeshConfig] = None,
        health_provider: Optional[HealthProvider] = None,
        slot_event_prefix: str = DEFAULT_SLOT_EVENT_PREFIX,
        inherited_slots_env_key: str = DEFAULT_INHERITED_SLOTS_ENV_KEY,
        worktree_id: Optional[str] = None,
        health_gated_slots: Optional[AbstractSet[str]] = None,
        table_prefix: str = "mesh_",
        legacy_sync_fn: Optional[Callable[[sqlite3.Connection, str, Optional[Dict[str, Any]]], None]] = None,
        legacy_busy_fn: Optional[Callable[[sqlite3.Connection, str, str, int], Optional[Dict[str, Any]]]] = None,
        lineage_delegation_fn: Optional[Callable[[], bool]] = None,
    ) -> None:
        self.project_root = (
            Path(project_root).resolve() if project_root is not None else resolve_workspace_root()
        )
        self.config = config if config is not None else load_config(self.project_root)
        self.health_provider: HealthProvider = (
            health_provider if health_provider is not None else create_default_health_provider(config=self.config)
        )
        self.db_path = resolve_conv_mesh_db_path(
            db_path=db_path,
            isolated_test_dir=isolated_test_dir,
            project_root=self.project_root,
            isolated_test_mode=isolated_test_mode,
            config=self.config,
        )
        if worktree_id is not None:
            self.worktree_id = str(worktree_id).strip() or "main"
        else:
            git_info = resolve_git_common_dir(self.project_root)
            self.worktree_id = git_info.worktree_id
            if (
                db_path is None
                and isolated_test_dir is None
                and not isolated_test_mode
                and git_info.is_git_repo
                and git_info.git_common_dir is not None
            ):
                ensure_git_info_exclude(git_info.git_common_dir)

        self.default_node_id = str(
            default_node_id or self.health_provider.get_local_node_id() or get_local_node_id(self.config) or DEFAULT_NODE_ID
        ).strip().lower()
        self._is_pid_alive = pid_alive_fn or is_pid_alive
        self.slot_event_prefix = str(slot_event_prefix or DEFAULT_SLOT_EVENT_PREFIX)
        self.inherited_slots_env_key = str(inherited_slots_env_key or DEFAULT_INHERITED_SLOTS_ENV_KEY)
        self.health_gated_slots: AbstractSet[str] = (
            frozenset(str(s).strip().lower() for s in health_gated_slots)
            if health_gated_slots is not None
            else self.config.health_gated_slots
        )
        if not _TABLE_PREFIX_RE.match(str(table_prefix or "")):
            raise ValueError(f"Invalid table_prefix: {table_prefix!r}")
        self._table_prefix = str(table_prefix)
        self._slots_tbl = f"{self._table_prefix}slots"
        self._holders_tbl = f"{self._table_prefix}slot_holders"
        self._waiters_tbl = f"{self._table_prefix}waiters"
        self._nodes_tbl = f"{self._table_prefix}nodes"
        self._mq_tbl = f"{self._table_prefix}merge_queue"
        self._schema_stmts = _build_schema_statements(self._table_prefix)
        self._legacy_sync_fn = legacy_sync_fn
        self._legacy_busy_fn = legacy_busy_fn
        self._lineage_delegation_fn = lineage_delegation_fn or is_lineage_delegation_enabled
        self._schema_ready = False
        self._schema_file_id: Optional[Tuple[int, int]] = None
        self._lock = threading.Lock()

    @staticmethod
    def _migrate_file_leases_if_legacy(conn: sqlite3.Connection) -> None:
        cols_info = conn.execute("PRAGMA table_info(file_leases)").fetchall()
        if not cols_info:
            return
        col_names = {str(r[1]).lower() for r in cols_info}
        pk_cols = [str(r[1]).lower() for r in cols_info if int(r[5] or 0) > 0]
        if "worktree_id" in col_names and len(pk_cols) >= 2:
            return
        conn.execute("ALTER TABLE file_leases RENAME TO _file_leases_legacy_tmp")
        conn.execute(
            """
            CREATE TABLE file_leases (
                worktree_id TEXT NOT NULL DEFAULT 'main',
                canonical_rel_path TEXT NOT NULL,
                owner_cid TEXT NOT NULL,
                owner_pid INTEGER NOT NULL DEFAULT 0,
                parent_run_id TEXT NOT NULL DEFAULT '',
                file_sha256 TEXT NOT NULL DEFAULT '',
                intent_summary TEXT NOT NULL DEFAULT '',
                acquired_ns INTEGER NOT NULL,
                expires_ns INTEGER NOT NULL,
                version INTEGER NOT NULL DEFAULT 1,
                fencing_token INTEGER NOT NULL DEFAULT 1,
                last_edit_ns INTEGER NOT NULL DEFAULT 0,
                delegated_to_cid TEXT NOT NULL DEFAULT '',
                PRIMARY KEY (worktree_id, canonical_rel_path)
            )
            """
        )
        has_ft = "fencing_token" in col_names
        has_le = "last_edit_ns" in col_names
        has_del = "delegated_to_cid" in col_names
        has_pid = "owner_pid" in col_names
        ft_expr = "fencing_token" if has_ft else "1"
        le_expr = "last_edit_ns" if has_le else "0"
        del_expr = "delegated_to_cid" if has_del else "''"
        pid_expr = "owner_pid" if has_pid else "0"
        conn.execute(
            f"""
            INSERT INTO file_leases (
                worktree_id, canonical_rel_path, owner_cid, owner_pid, parent_run_id, file_sha256,
                intent_summary, acquired_ns, expires_ns, version, fencing_token, last_edit_ns, delegated_to_cid
            )
            SELECT 'main', canonical_rel_path, owner_cid, {pid_expr}, parent_run_id, file_sha256,
                   intent_summary, acquired_ns, expires_ns, version, {ft_expr}, {le_expr}, {del_expr}
              FROM _file_leases_legacy_tmp
            """
        )
        conn.execute("DROP TABLE _file_leases_legacy_tmp")
        conn.execute("CREATE INDEX IF NOT EXISTS idx_file_leases_expires ON file_leases(expires_ns)")
        conn.execute("CREATE INDEX IF NOT EXISTS idx_file_leases_owner ON file_leases(owner_cid)")

    def _ensure_delegation_columns_in_tx(self, conn: sqlite3.Connection) -> None:
        for tbl in (self._slots_tbl, "file_leases"):
            cols = {str(r[1]).lower() for r in conn.execute(f"PRAGMA table_info({tbl})").fetchall()}
            if cols and "delegated_to_cid" not in cols:
                conn.execute(f"ALTER TABLE {tbl} ADD COLUMN delegated_to_cid TEXT NOT NULL DEFAULT ''")
            if tbl == "file_leases" and cols and "owner_pid" not in cols:
                conn.execute("ALTER TABLE file_leases ADD COLUMN owner_pid INTEGER NOT NULL DEFAULT 0")
            if tbl == self._slots_tbl and cols and "baseline_vram_mb" not in cols:
                conn.execute(f"ALTER TABLE {tbl} ADD COLUMN baseline_vram_mb REAL")
        w_cols = {str(r[1]).lower() for r in conn.execute(f"PRAGMA table_info({self._waiters_tbl})").fetchall()}
        if w_cols and "mode" not in w_cols:
            conn.execute(f"ALTER TABLE {self._waiters_tbl} ADD COLUMN mode TEXT NOT NULL DEFAULT 'EXCLUSIVE'")

    def _sample_slot_baseline_safe(self, norm_slot: str) -> Optional[float]:
        sampler = getattr(self.health_provider, "sample_slot_vram_baseline", None)
        if not callable(sampler):
            return None
        try:
            res = sampler(norm_slot)
            if res is None:
                return None
            fval = float(res)
            return round(fval, 2) if (math.isfinite(fval) and fval >= 0.0) else None
        except (OSError, ValueError, TypeError):
            return None

    def _commit_post_acquire_baseline(self, norm_slot: str, clean_cid: str, dec: SlotDecision) -> None:
        if not dec.allowed or str(dec.reason or "") not in ("SLOT_ACQUIRED", "SLOT_DELEGATED"):
            return
        baseline = self._sample_slot_baseline_safe(norm_slot)
        if baseline is None:
            return
        tok = int(dec.fencing_token or 0)

        def _do_upd(conn: sqlite3.Connection) -> None:
            self._ensure_tables_in_tx(conn)
            conn.execute(
                f"""
                UPDATE {self._slots_tbl}
                   SET baseline_vram_mb = ?
                 WHERE slot_key = ?
                   AND owner_cid = ?
                   AND fencing_token = ?
                   AND health_state = 'HELD'
                """,
                (baseline, norm_slot, clean_cid, tok),
            )

        try:
            self._run_with_retry(_do_upd)
        except Exception:
            pass

    def _get_db_file_id(self) -> Optional[Tuple[int, int]]:
        try:
            st = self.db_path.stat()
            return (int(st.st_dev), int(st.st_ino))
        except OSError:
            return None

    def _is_schema_cached_for_file(self, fid: Tuple[int, int]) -> bool:
        with _SCHEMA_CACHE_LOCK:
            return (fid[0], fid[1], self._table_prefix) in _SCHEMA_READY_FILES

    def _invalidate_schema_cache(self) -> None:
        fid = self._schema_file_id or self._get_db_file_id()
        self._schema_ready = False
        self._schema_file_id = None
        if fid is not None:
            with _SCHEMA_CACHE_LOCK:
                _SCHEMA_READY_FILES.discard((fid[0], fid[1], self._table_prefix))

    def _ensure_tables_in_tx(self, conn: sqlite3.Connection) -> None:
        fid = self._schema_file_id or self._get_db_file_id()
        if fid is not None:
            with _SCHEMA_CACHE_LOCK:
                if (fid[0], fid[1], self._table_prefix) in _SCHEMA_READY_FILES:
                    self._schema_file_id = fid
                    return
        tables = {
            str(r[0])
            for r in conn.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall()
        }
        required = (
            "file_leases",
            self._slots_tbl,
            self._holders_tbl,
            self._waiters_tbl,
            "mesh_fencing_seq",
            "mesh_mailbox_deliveries",
        )
        if any(tbl not in tables for tbl in required):
            for stmt in self._schema_stmts:
                conn.execute(stmt)
        self._migrate_file_leases_if_legacy(conn)
        self._ensure_delegation_columns_in_tx(conn)
        conn.execute("INSERT OR IGNORE INTO mesh_fencing_seq (seq_key, next_token) VALUES ('global', 1)")
        prefix_bit = _schema_prefix_bit(self._table_prefix)
        if prefix_bit != 0:
            try:
                uv_row = conn.execute("PRAGMA user_version;").fetchone()
                cur_uv = int(uv_row[0] or 0) if uv_row is not None else 0
                if (cur_uv & ~0xFF) == _SCHEMA_USER_VERSION_TAG:
                    new_uv = cur_uv | prefix_bit
                else:
                    new_uv = _SCHEMA_USER_VERSION_TAG | prefix_bit
                if new_uv != cur_uv:
                    conn.execute(f"PRAGMA user_version = {int(new_uv)};")
            except sqlite3.Error:
                pass
        if fid is None:
            fid = self._get_db_file_id()
        if fid is not None:
            self._schema_file_id = fid
            with _SCHEMA_CACHE_LOCK:
                if len(_SCHEMA_READY_FILES) >= 512:
                    _SCHEMA_READY_FILES.clear()
                _SCHEMA_READY_FILES.add((fid[0], fid[1], self._table_prefix))

    def _next_fencing_token_in_tx(self, conn: sqlite3.Connection) -> int:
        if _SQLITE_HAS_RETURNING:
            row_ret = conn.execute(
                "UPDATE mesh_fencing_seq SET next_token = MAX(1, next_token) + 1 "
                "WHERE seq_key = 'global' RETURNING next_token - 1"
            ).fetchone()
            if row_ret is not None:
                return max(1, int(row_ret[0] or 1))
        row = conn.execute("SELECT next_token FROM mesh_fencing_seq WHERE seq_key = 'global'").fetchone()
        if row is None:
            m1 = conn.execute("SELECT COALESCE(MAX(fencing_token), 0) FROM file_leases").fetchone()[0]
            m3 = conn.execute(f"SELECT COALESCE(MAX(fencing_token), 0) FROM {self._slots_tbl}").fetchone()[0]
            tok = max(int(m1 or 0), int(m3 or 0)) + 1
            conn.execute("INSERT INTO mesh_fencing_seq (seq_key, next_token) VALUES ('global', ?)", (tok + 1,))
            return tok
        tok = max(1, int(row[0] or 1))
        conn.execute("UPDATE mesh_fencing_seq SET next_token = ? WHERE seq_key = 'global'", (tok + 1,))
        return tok

    @contextlib.contextmanager
    def _connect(
        self,
        *,
        write: bool = False,
        force_schema_check: bool = False,
        ckpt_on_close: bool = False,
    ) -> Iterator[sqlite3.Connection]:
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        db_key = str(self.db_path)
        prefix_bit = _schema_prefix_bit(self._table_prefix)
        base_ensure = type(self)._ensure_tables_in_tx is SqliteLocalBackend._ensure_tables_in_tx
        with self._lock:
            cur_fid: Optional[Tuple[int, int]] = None
            try:
                st = self.db_path.stat()
                if st.st_size < 4096:
                    self._invalidate_schema_cache()
                else:
                    cur_fid = (int(st.st_dev), int(st.st_ino))
                    if self._schema_file_id != cur_fid:
                        self._schema_file_id = cur_fid
                        self._schema_ready = False if force_schema_check else self._is_schema_cached_for_file(cur_fid)
            except OSError:
                self._invalidate_schema_cache()
            conn: Optional[sqlite3.Connection] = None
            pending_schema_ready = False
            for attempt in range(_MAX_SQLITE_BUSY_RETRIES):
                candidate: Optional[sqlite3.Connection] = None
                pending_schema_ready = False
                try:
                    candidate = sqlite3.connect(db_key, timeout=SQLITE_TIMEOUT_SEC, isolation_level=None)
                    _apply_fast_wal_config(candidate, ckpt_on_close=ckpt_on_close)
                    candidate.row_factory = sqlite3.Row
                    candidate.execute(f"PRAGMA busy_timeout={SQLITE_BUSY_TIMEOUT_MS};")
                    candidate.execute("PRAGMA synchronous=NORMAL;")
                    candidate.execute("PRAGMA temp_store=MEMORY;")
                    candidate.execute("PRAGMA foreign_keys=ON;")
                    uv_matched = False
                    if not self._schema_ready and not force_schema_check and cur_fid is not None and prefix_bit != 0:
                        uv_row = candidate.execute("PRAGMA user_version;").fetchone()
                        cur_uv = int(uv_row[0] or 0) if uv_row is not None else 0
                        if (cur_uv & ~0xFF) == _SCHEMA_USER_VERSION_TAG and (cur_uv & prefix_bit) != 0:
                            uv_matched = True
                            self._schema_file_id = cur_fid
                            with _SCHEMA_CACHE_LOCK:
                                if len(_SCHEMA_READY_FILES) >= 512:
                                    _SCHEMA_READY_FILES.clear()
                                _SCHEMA_READY_FILES.add((cur_fid[0], cur_fid[1], self._table_prefix))
                            if base_ensure:
                                self._schema_ready = True
                    if not self._schema_ready:
                        if not uv_matched:
                            mode_row = candidate.execute("PRAGMA journal_mode;").fetchone()
                            cur_mode = str(mode_row[0]).strip().lower() if mode_row and mode_row[0] is not None else ""
                            if cur_mode != "wal":
                                candidate.execute("PRAGMA journal_mode=WAL;")
                            candidate.execute("PRAGMA wal_autocheckpoint=1000;")
                        candidate.execute("BEGIN IMMEDIATE")
                        try:
                            self._ensure_tables_in_tx(candidate)
                            if write:
                                pending_schema_ready = True
                            else:
                                candidate.execute("COMMIT")
                                self._schema_ready = True
                        except Exception:
                            self._invalidate_schema_cache()
                            if candidate.in_transaction:
                                try:
                                    candidate.execute("ROLLBACK")
                                except Exception:
                                    pass
                            raise
                    elif write:
                        candidate.execute("BEGIN IMMEDIATE")
                    conn = candidate
                    candidate = None
                    break
                except sqlite3.DatabaseError as exc:
                    if candidate is not None:
                        try:
                            if candidate.in_transaction:
                                candidate.execute("ROLLBACK")
                        except Exception:
                            pass
                        try:
                            candidate.close()
                        except Exception:
                            pass
                        candidate = None
                    if not isinstance(exc, sqlite3.OperationalError) or not _is_sqlite_busy_error(exc) or attempt >= _MAX_SQLITE_BUSY_RETRIES - 1:
                        raise
                    self._invalidate_schema_cache()
                    time.sleep(min(0.2, 0.01 * (1.5 ** min(attempt, 8))) + random.uniform(0.002, 0.015))
                except Exception:
                    if candidate is not None:
                        try:
                            if candidate.in_transaction:
                                candidate.execute("ROLLBACK")
                        except Exception:
                            pass
                        try:
                            candidate.close()
                        except Exception:
                            pass
                    raise

            if conn is None:
                raise sqlite3.OperationalError("SQLite connection unavailable after retries")
            try:
                yield conn
                if write and conn.in_transaction:
                    for c_attempt in range(8):
                        try:
                            conn.execute("COMMIT")
                            break
                        except sqlite3.OperationalError as exc:
                            if not _is_sqlite_busy_error(exc) or c_attempt >= 7:
                                raise
                            time.sleep(0.01 + random.uniform(0.002, 0.015))
                if pending_schema_ready:
                    self._schema_ready = True
            except Exception:
                if pending_schema_ready:
                    self._invalidate_schema_cache()
                if write and conn.in_transaction:
                    try:
                        conn.execute("ROLLBACK")
                    except Exception:
                        pass
                raise
            finally:
                try:
                    conn.close()
                except Exception:
                    pass

    @contextlib.contextmanager
    def _connect_ro(self) -> Iterator[Optional[sqlite3.Connection]]:
        if not self.db_path.is_file():
            yield None
            return
        posix_str = self.db_path.resolve().as_posix()
        encoded = quote(posix_str, safe="/:")
        if not encoded.startswith("/"):
            encoded = "/" + encoded
        conn: Optional[sqlite3.Connection] = None
        try:
            conn = sqlite3.connect(f"file:{encoded}?mode=ro", uri=True, timeout=2.0)
            conn.row_factory = sqlite3.Row
            yield conn
        finally:
            if conn is not None:
                try:
                    conn.close()
                except Exception:
                    pass

    def ensure_schema(self) -> Path:
        self._invalidate_schema_cache()
        for attempt in range(_MAX_SQLITE_BUSY_RETRIES):
            try:
                with self._connect(write=False, force_schema_check=True, ckpt_on_close=True):
                    return self.db_path
            except sqlite3.OperationalError as exc:
                self._invalidate_schema_cache()
                if not _is_sqlite_busy_error(exc) or attempt >= _MAX_SQLITE_BUSY_RETRIES - 1:
                    raise
                time.sleep(min(0.2, 0.01 * (1.5 ** min(attempt, 8))) + random.uniform(0.002, 0.015))
        return self.db_path

    def _run_with_retry(
        self,
        fn: Callable[[sqlite3.Connection], Any],
        *,
        write: bool = True,
    ) -> Any:
        schema_retried = False
        for attempt in range(_MAX_SQLITE_BUSY_RETRIES):
            try:
                with self._connect(write=write) as conn:
                    return fn(conn)
            except sqlite3.OperationalError as exc:
                self._invalidate_schema_cache()
                msg = str(exc).lower()
                if not schema_retried and ("no such table" in msg or "no such column" in msg):
                    schema_retried = True
                    continue
                if not _is_sqlite_busy_error(exc) or attempt >= _MAX_SQLITE_BUSY_RETRIES - 1:
                    raise
                time.sleep(min(0.2, 0.01 * (1.5 ** min(attempt, 8))) + random.uniform(0.002, 0.015))
        raise RuntimeError("Unreachable SQLite retry loop termination")

    @staticmethod
    def _eval_crash_evict_probe(health_probe: Optional[Callable[[], HealthCheckResult]]) -> HealthCheckResult:
        cur_ns = time.time_ns()
        if health_probe is None:
            return HealthCheckResult(
                clean=False,
                state="TAINTED_RECOVERY",
                vram_delta_mb=0.0,
                ram_avail_mb=0.0,
                isolation_viol=0,
                reason="CRASH_EVICT_HEALTH_UNVERIFIED",
                checked_ns=cur_ns,
            )
        try:
            res = health_probe()
            if isinstance(res, HealthCheckResult) or (
                res is not None
                and hasattr(res, "clean")
                and hasattr(res, "state")
                and hasattr(res, "vram_delta_mb")
                and hasattr(res, "ram_avail_mb")
                and hasattr(res, "isolation_viol")
            ):
                return _revalidate_health_check(res, checked_ns=cur_ns)
        except Exception as exc:
            return HealthCheckResult(
                clean=False,
                state="TAINTED_RECOVERY",
                vram_delta_mb=0.0,
                ram_avail_mb=0.0,
                isolation_viol=0,
                reason=f"CRASH_EVICT_PROBE_EXCEPTION:{type(exc).__name__}",
                checked_ns=cur_ns,
            )
        return HealthCheckResult(
            clean=False,
            state="TAINTED_RECOVERY",
            vram_delta_mb=0.0,
            ram_avail_mb=0.0,
            isolation_viol=0,
            reason="CRASH_EVICT_HEALTH_UNVERIFIED",
            checked_ns=cur_ns,
        )

    def _is_health_gated_slot(self, norm_slot: str) -> bool:
        try:
            _node, short = split_slot_key(norm_slot, default_node_id=self.default_node_id)
        except ValueError:
            return False
        return short in self.health_gated_slots

    def _open_win32_slot_event(self, norm_slot: str) -> Optional[Tuple[Any, Any]]:
        if sys.platform != "win32" or not is_win32_slot_events_enabled():
            return None
        try:
            k32 = _get_win32_kernel32()
            evt_name = _slot_event_name(self.db_path, norm_slot, self.slot_event_prefix)
            h_evt = k32.CreateEventW(None, True, False, evt_name)
            if not _is_valid_win32_handle(h_evt):
                return None
            return k32, h_evt
        except Exception:
            return None

    def _signal_win32_slot_events(self, slot_keys: Sequence[str]) -> None:
        if not slot_keys or sys.platform != "win32" or not is_win32_slot_events_enabled():
            return
        unique_slots: List[str] = []
        seen: Set[str] = set()
        for raw_slot in slot_keys:
            ns = str(raw_slot or "").strip()
            if ns and ns not in seen:
                seen.add(ns)
                unique_slots.append(ns)
        if not unique_slots:
            return
        try:
            k32 = _get_win32_kernel32()
        except Exception:
            return
        for ns in unique_slots:
            h_evt = None
            try:
                evt_name = _slot_event_name(self.db_path, ns, self.slot_event_prefix)
                h_evt = k32.CreateEventW(None, True, False, evt_name)
                if _is_valid_win32_handle(h_evt):
                    k32.SetEvent(h_evt)
            except Exception:
                pass
            finally:
                if _is_valid_win32_handle(h_evt):
                    try:
                        k32.CloseHandle(h_evt)
                    except Exception:
                        pass

    def _call_evict_in_tx(
        self,
        conn: sqlite3.Connection,
        cur_ns: int,
        *,
        target_slot: Optional[str] = None,
        health_probe: Optional[Callable[[], HealthCheckResult]] = None,
        evicted_slots_out: Optional[List[str]] = None,
        evicted_records_out: Optional[List[Dict[str, Any]]] = None,
    ) -> Dict[str, int]:
        if evicted_records_out is None:
            return self._evict_expired_and_dead_in_tx(
                conn,
                cur_ns,
                target_slot=target_slot,
                health_probe=health_probe,
                evicted_slots_out=evicted_slots_out,
            )
        prev = getattr(self, "_tx_evicted_records_out", None)
        self._tx_evicted_records_out = evicted_records_out
        try:
            try:
                return self._evict_expired_and_dead_in_tx(
                    conn,
                    cur_ns,
                    target_slot=target_slot,
                    health_probe=health_probe,
                    evicted_slots_out=evicted_slots_out,
                    evicted_records_out=evicted_records_out,
                )
            except TypeError as exc:
                if "evicted_records_out" not in str(exc):
                    raise
                return self._evict_expired_and_dead_in_tx(
                    conn,
                    cur_ns,
                    target_slot=target_slot,
                    health_probe=health_probe,
                    evicted_slots_out=evicted_slots_out,
                )
        finally:
            self._tx_evicted_records_out = prev

    def _evict_expired_and_dead_in_tx(
        self,
        conn: sqlite3.Connection,
        cur_ns: int,
        *,
        target_slot: Optional[str] = None,
        health_probe: Optional[Callable[[], HealthCheckResult]] = None,
        evicted_slots_out: Optional[List[str]] = None,
        evicted_records_out: Optional[List[Dict[str, Any]]] = None,
    ) -> Dict[str, int]:
        counts = {"slots_evicted": 0, "slots_tainted": 0, "waiters_evicted": 0, "file_leases_evicted": 0}
        self._ensure_tables_in_tx(conn)
        eff_records_out = (
            evicted_records_out
            if evicted_records_out is not None
            else getattr(self, "_tx_evicted_records_out", None)
        )

        all_fl_rows = conn.execute(
            "SELECT worktree_id, canonical_rel_path, owner_cid, owner_pid, expires_ns, fencing_token "
            "FROM file_leases WHERE expires_ns <= ? OR owner_pid > 0",
            (cur_ns,),
        ).fetchall()
        stale_fl_keys: List[Tuple[str, str]] = []
        for fl_r in all_fl_rows:
            fl_exp = int(fl_r["expires_ns"] or 0) <= cur_ns
            fl_pid = int(fl_r["owner_pid"] or 0)
            fl_dead_pid = fl_pid > 0 and not self._is_pid_alive(fl_pid)
            if fl_exp or fl_dead_pid:
                stale_fl_keys.append((str(fl_r["worktree_id"]), str(fl_r["canonical_rel_path"])))
                if eff_records_out is not None:
                    fl_tok = int(fl_r["fencing_token"] or 0)
                    eff_records_out.append(
                        {
                            "actor_id": str(fl_r["owner_cid"] or ""),
                            "resource_kind": "manifest",
                            "resource_id": str(fl_r["canonical_rel_path"] or ""),
                            "op": "reap",
                            "fencing_token_before": fl_tok,
                            "fencing_token_after": fl_tok,
                            "decision": "allow",
                            "reason_code": "LEASE_EXPIRED_REAPED" if fl_exp else "LEASE_DEAD_PID_REAPED",
                        }
                    )
        if stale_fl_keys:
            conn.executemany(
                "DELETE FROM file_leases WHERE worktree_id = ? AND canonical_rel_path = ?",
                stale_fl_keys,
            )
        counts["file_leases_evicted"] = len(stale_fl_keys)

        waiter_rows = conn.execute(f"SELECT waiter_id, pid, expires_ns FROM {self._waiters_tbl}").fetchall()
        dead_waiters: List[Tuple[str]] = []
        for wr in waiter_rows:
            w_pid = int(wr["pid"] or 0)
            if int(wr["expires_ns"] or 0) <= cur_ns or (w_pid > 0 and not self._is_pid_alive(w_pid)):
                dead_waiters.append((str(wr["waiter_id"]),))
        if dead_waiters:
            conn.executemany(f"DELETE FROM {self._waiters_tbl} WHERE waiter_id = ?", dead_waiters)
            counts["waiters_evicted"] = len(dead_waiters)

        holder_rows = conn.execute(
            f"SELECT parent_slot, child_slot, pid, expires_ns FROM {self._holders_tbl}"
        ).fetchall()
        for hr in holder_rows:
            h_pid = int(hr["pid"] or 0)
            if int(hr["expires_ns"] or 0) <= cur_ns or (h_pid > 0 and not self._is_pid_alive(h_pid)):
                conn.execute(
                    f"DELETE FROM {self._holders_tbl} WHERE parent_slot = ? AND child_slot = ?",
                    (str(hr["parent_slot"]), str(hr["child_slot"])),
                )

        slot_rows = conn.execute(
            f"SELECT * FROM {self._slots_tbl} WHERE health_state = 'HELD' ORDER BY (parent_slot != '') DESC, slot_key ASC"
        ).fetchall()
        for sr in slot_rows:
            s_key = str(sr["slot_key"])
            s_mode = str(sr["mode"] or "EXCLUSIVE")
            s_pid = int(sr["pid"] or 0)
            s_exp = int(sr["expires_ns"] or 0)

            if s_mode == "SHARED_PARENT":
                rem = conn.execute(
                    f"SELECT COUNT(*) FROM {self._holders_tbl} WHERE parent_slot = ? AND expires_ns > ?",
                    (s_key, cur_ns),
                ).fetchone()[0]
                tainted_children = conn.execute(
                    f"SELECT COUNT(*) FROM {self._slots_tbl} WHERE parent_slot = ? AND health_state = 'TAINTED_RECOVERY'",
                    (s_key,),
                ).fetchone()[0]
                if int(rem or 0) == 0 and int(tainted_children or 0) == 0:
                    upd_cur = conn.execute(
                        f"""
                        UPDATE {self._slots_tbl}
                           SET mode = 'EXCLUSIVE',
                               owner_cid = '',
                               pid = 0,
                               parent_run_id = '',
                               intent_summary = '',
                               health_state = 'CLEAN_FREE',
                               taint_reason = '',
                               acquired_ns = 0,
                               heartbeat_ns = ?,
                               expires_ns = 0,
                               version = version + 1
                         WHERE slot_key = ? AND health_state = 'HELD' AND mode = 'SHARED_PARENT'
                        """,
                        (cur_ns, s_key),
                    )
                    if int(upd_cur.rowcount or 0) > 0:
                        if self._legacy_sync_fn is not None:
                            self._legacy_sync_fn(conn, s_key, None)
                        counts["slots_evicted"] += 1
                        if evicted_slots_out is not None:
                            evicted_slots_out.append(s_key)
                continue

            is_dead = (s_exp <= cur_ns) or (s_pid > 0 and not self._is_pid_alive(s_pid))
            if not is_dead:
                continue

            p_slot = str(sr["parent_slot"] or "")
            if p_slot:
                conn.execute(
                    f"DELETE FROM {self._holders_tbl} WHERE parent_slot = ? AND child_slot = ?",
                    (p_slot, s_key),
                )
            if self._legacy_sync_fn is not None:
                self._legacy_sync_fn(conn, s_key, None)

            if self._is_health_gated_slot(s_key):
                probe_fn = health_probe if (target_slot is None or s_key == target_slot) else None
                hc = self._eval_crash_evict_probe(probe_fn)
                s_tok = int(sr["fencing_token"] or 0)
                s_owner = str(sr["owner_cid"] or "")
                if hc.clean:
                    conn.execute(
                        f"""
                        UPDATE {self._slots_tbl}
                           SET mode = 'EXCLUSIVE',
                               owner_cid = '',
                               pid = 0,
                               parent_run_id = '',
                               intent_summary = '',
                               health_state = 'CLEAN_FREE',
                               taint_reason = '',
                               acquired_ns = 0,
                               heartbeat_ns = ?,
                               expires_ns = 0,
                               delegated_to_cid = '',
                               baseline_vram_mb = NULL,
                               version = version + 1
                         WHERE slot_key = ?
                        """,
                        (cur_ns, s_key),
                    )
                    counts["slots_evicted"] += 1
                    if eff_records_out is not None:
                        eff_records_out.append(
                            {
                                "actor_id": s_owner,
                                "resource_kind": "compute",
                                "resource_id": s_key,
                                "op": "reap",
                                "fencing_token_before": s_tok,
                                "fencing_token_after": s_tok,
                                "decision": "allow",
                                "reason_code": "SLOT_EXPIRED_REAPED",
                            }
                        )
                else:
                    t_reason_ev = hc.reason or "CRASH_EVICT_HEALTH_UNVERIFIED"
                    conn.execute(
                        f"""
                        UPDATE {self._slots_tbl}
                           SET mode = 'EXCLUSIVE',
                               owner_cid = '',
                               pid = 0,
                               parent_run_id = '',
                               intent_summary = '',
                               health_state = 'TAINTED_RECOVERY',
                               taint_reason = ?,
                               acquired_ns = 0,
                               heartbeat_ns = ?,
                               expires_ns = 0,
                               delegated_to_cid = '',
                               version = version + 1
                         WHERE slot_key = ?
                        """,
                        (t_reason_ev, cur_ns, s_key),
                    )
                    counts["slots_tainted"] += 1
                    if eff_records_out is not None:
                        eff_records_out.append(
                            {
                                "actor_id": s_owner,
                                "resource_kind": "compute",
                                "resource_id": s_key,
                                "op": "taint",
                                "fencing_token_before": s_tok,
                                "fencing_token_after": s_tok,
                                "decision": "deny",
                                "reason_code": str(t_reason_ev).split(":", 1)[0][:48],
                            }
                        )
                    if p_slot:
                        rem_ev = conn.execute(
                            f"SELECT COUNT(*) FROM {self._holders_tbl} WHERE parent_slot = ? AND expires_ns > ?",
                            (p_slot, cur_ns),
                        ).fetchone()[0]
                        p_ev_row = conn.execute(
                            f"SELECT fencing_token, health_state, taint_reason FROM {self._slots_tbl} WHERE slot_key = ?",
                            (p_slot,),
                        ).fetchone()
                        p_ev_tok = int(p_ev_row["fencing_token"] or 0) if p_ev_row is not None else 0
                        p_ev_health = str(p_ev_row["health_state"] or "") if p_ev_row is not None else ""
                        p_ev_reason = str(p_ev_row["taint_reason"] or "") if p_ev_row is not None else ""
                        p_has_direct_taint = (
                            p_ev_health == "TAINTED_RECOVERY"
                            and not p_ev_reason.startswith("CHILD_TAINTED:")
                        )
                        p_taint_ev = p_ev_reason if p_has_direct_taint else f"CHILD_TAINTED:{s_key}:{t_reason_ev}"
                        if int(rem_ev or 0) == 0:
                            p_cur_ev = conn.execute(
                                f"""
                                UPDATE {self._slots_tbl}
                                   SET mode = 'EXCLUSIVE',
                                       owner_cid = '',
                                       pid = 0,
                                       parent_run_id = '',
                                       intent_summary = '',
                                       health_state = 'TAINTED_RECOVERY',
                                       taint_reason = ?,
                                       acquired_ns = 0,
                                       heartbeat_ns = ?,
                                       expires_ns = 0,
                                       version = version + 1
                                 WHERE slot_key = ? AND mode = 'SHARED_PARENT'
                                """,
                                (p_taint_ev, cur_ns, p_slot),
                            )
                        else:
                            p_cur_ev = conn.execute(
                                f"""
                                UPDATE {self._slots_tbl}
                                   SET health_state = 'TAINTED_RECOVERY',
                                       taint_reason = ?,
                                       heartbeat_ns = ?,
                                       version = version + 1
                                 WHERE slot_key = ? AND mode = 'SHARED_PARENT'
                                """,
                                (p_taint_ev, cur_ns, p_slot),
                            )
                        if int(p_cur_ev.rowcount or 0) > 0:
                            if evicted_slots_out is not None:
                                evicted_slots_out.append(p_slot)
                            if eff_records_out is not None:
                                eff_records_out.append(
                                    {
                                        "actor_id": s_owner,
                                        "resource_kind": "compute",
                                        "resource_id": p_slot,
                                        "op": "taint",
                                        "fencing_token_before": p_ev_tok,
                                        "fencing_token_after": p_ev_tok,
                                        "decision": "deny",
                                        "reason_code": "TAINTED_RECOVERY",
                                    }
                                )
                if evicted_slots_out is not None:
                    evicted_slots_out.append(s_key)
            else:
                s_tok = int(sr["fencing_token"] or 0)
                s_owner = str(sr["owner_cid"] or "")
                conn.execute(
                    f"""
                    UPDATE {self._slots_tbl}
                       SET mode = 'EXCLUSIVE',
                           owner_cid = '',
                           pid = 0,
                           parent_run_id = '',
                           intent_summary = '',
                           health_state = 'CLEAN_FREE',
                           taint_reason = '',
                           acquired_ns = 0,
                           heartbeat_ns = ?,
                           expires_ns = 0,
                           delegated_to_cid = '',
                           baseline_vram_mb = NULL,
                           version = version + 1
                     WHERE slot_key = ?
                    """,
                    (cur_ns, s_key),
                )
                counts["slots_evicted"] += 1
                if evicted_slots_out is not None:
                    evicted_slots_out.append(s_key)
                if eff_records_out is not None:
                    eff_records_out.append(
                        {
                            "actor_id": s_owner,
                            "resource_kind": "compute",
                            "resource_id": s_key,
                            "op": "reap",
                            "fencing_token_before": s_tok,
                            "fencing_token_after": s_tok,
                            "decision": "allow",
                            "reason_code": "SLOT_EXPIRED_REAPED",
                        }
                    )

        shared_rows = conn.execute(
            f"SELECT slot_key FROM {self._slots_tbl} WHERE health_state = 'HELD' AND mode = 'SHARED_PARENT'"
        ).fetchall()
        for pr in shared_rows:
            pkey = str(pr["slot_key"])
            rem = conn.execute(
                f"SELECT COUNT(*) FROM {self._holders_tbl} WHERE parent_slot = ? AND expires_ns > ?",
                (pkey, cur_ns),
            ).fetchone()[0]
            tainted_children = conn.execute(
                f"SELECT COUNT(*) FROM {self._slots_tbl} WHERE parent_slot = ? AND health_state = 'TAINTED_RECOVERY'",
                (pkey,),
            ).fetchone()[0]
            if int(rem or 0) == 0 and int(tainted_children or 0) == 0:
                upd_cur = conn.execute(
                    f"""
                    UPDATE {self._slots_tbl}
                       SET mode = 'EXCLUSIVE',
                           owner_cid = '',
                           pid = 0,
                           parent_run_id = '',
                           intent_summary = '',
                           health_state = 'CLEAN_FREE',
                           taint_reason = '',
                           acquired_ns = 0,
                           heartbeat_ns = ?,
                           expires_ns = 0,
                           version = version + 1
                     WHERE slot_key = ? AND health_state = 'HELD' AND mode = 'SHARED_PARENT'
                    """,
                    (cur_ns, pkey),
                )
                if int(upd_cur.rowcount or 0) > 0:
                    if self._legacy_sync_fn is not None:
                        self._legacy_sync_fn(conn, pkey, None)
                    counts["slots_evicted"] += 1
                    if evicted_slots_out is not None:
                        evicted_slots_out.append(pkey)

        return counts

    def _try_claim_slot_in_tx(
        self,
        conn: sqlite3.Connection,
        norm_slot: str,
        clean_cid: str,
        *,
        mode: str,
        pid: int,
        parent_run_id: str,
        intent_summary: str,
        exp_ns: int,
        cur_ns: int,
        strict: bool,
        allow_waiter_id: Optional[str] = None,
        health_probe: Optional[Callable[[], HealthCheckResult]] = None,
        evicted_slots_out: Optional[List[str]] = None,
        evicted_records_out: Optional[List[Dict[str, Any]]] = None,
        delegated_to_cid: Optional[str] = None,
        root_conversation_id: str = "",
        pre_baseline_vram_mb: Optional[float] = None,
        meta_out: Optional[Dict[str, Any]] = None,
    ) -> SlotDecision:
        _ = (strict, pre_baseline_vram_mb)
        self._call_evict_in_tx(
            conn,
            cur_ns,
            target_slot=norm_slot,
            health_probe=health_probe,
            evicted_slots_out=evicted_slots_out,
            evicted_records_out=evicted_records_out,
        )

        with _INHERITED_ENV_LOCK:
            inherited_map = parse_inherited_slots_env(
                os.environ.get(self.inherited_slots_env_key),
                default_node_id=self.default_node_id,
                config=self.config,
            )
        inh_tok = inherited_map.get(norm_slot, 0)
        row = conn.execute(f"SELECT * FROM {self._slots_tbl} WHERE slot_key = ?", (norm_slot,)).fetchone()
        if inh_tok > 0 and row is not None:
            r_health = str(row["health_state"] or "CLEAN_FREE")
            r_tok = int(row["fencing_token"] or 0)
            r_exp = int(row["expires_ns"] or 0)
            r_pid = int(row["pid"] or 0)
            r_owner_inh = str(row["owner_cid"] or "")
            same_or_lineage = (
                exact_cid_equal(clean_cid, r_owner_inh)
                or (bool(parent_run_id) and exact_cid_equal(parent_run_id, r_owner_inh))
                or (bool(root_conversation_id) and exact_cid_equal(root_conversation_id, r_owner_inh))
            )
            inh_skew_s = getattr(self.config, "max_clock_skew_sec", 0.0) if self.config is not None else 0.0
            if (
                same_or_lineage
                and r_health == "HELD"
                and r_tok == inh_tok
                and compute_safe_stop_ns(r_exp, inh_skew_s) > cur_ns
                and (r_pid == 0 or self._is_pid_alive(r_pid))
            ):
                return SlotDecision(
                    allowed=True,
                    decision="allow",
                    resource_kind="compute",
                    resource_key=norm_slot,
                    mode=str(row["mode"] or mode),
                    owner_cid=clean_cid,
                    holder_cid=r_owner_inh,
                    holder_pid=r_pid,
                    holder_parent_run_id=str(row["parent_run_id"] or ""),
                    holder_intent=str(row["intent_summary"] or ""),
                    fencing_token=r_tok,
                    version=int(row["version"] or 0),
                    acquired_ns=int(row["acquired_ns"] or 0),
                    expires_ns=r_exp,
                    health_state=r_health,
                    is_hard_exclusive=True,
                    reason="INHERITED_PARENT_SLOT",
                )

        if row is not None and str(row["health_state"]) == "TAINTED_RECOVERY":
            t_reason = str(row["taint_reason"] or "HEALTH_UNVERIFIED")
            return SlotDecision(
                allowed=False,
                decision="deny",
                resource_kind="compute",
                resource_key=norm_slot,
                mode=mode,
                owner_cid=clean_cid,
                health_state="TAINTED_RECOVERY",
                fencing_token=int(row["fencing_token"] or 0),
                version=int(row["version"] or 0),
                reason=f"SLOT_TAINTED_RECOVERY: {t_reason}",
                additional_context=f"[CONV_MESH_TAINTED] Slot '{norm_slot}' is in TAINTED_RECOVERY ({t_reason}).",
            )

        is_current_holder = (
            row is not None
            and str(row["health_state"]) == "HELD"
            and str(row["owner_cid"] or "") == clean_cid
        )
        row_delegated = (
            str(row["delegated_to_cid"] or "").strip()
            if (row is not None and "delegated_to_cid" in row.keys())
            else ""
        )
        is_delegated_transferee = (
            bool(self._lineage_delegation_fn())
            and row is not None
            and str(row["health_state"]) == "HELD"
            and str(row["owner_cid"] or "") != clean_cid
            and bool(row_delegated)
            and exact_cid_equal(row_delegated, clean_cid)
            and (int(row["pid"] or 0) == 0 or not self._is_pid_alive(int(row["pid"] or 0)))
        )

        parent_slot = resolve_slot_parent(
            norm_slot,
            default_node_id=self.default_node_id,
            config=self.config,
        )
        if parent_slot is not None:
            p_row = conn.execute(f"SELECT * FROM {self._slots_tbl} WHERE slot_key = ?", (parent_slot,)).fetchone()
            if p_row is not None:
                p_health = str(p_row["health_state"] or "CLEAN_FREE")
                p_mode = str(p_row["mode"] or "EXCLUSIVE")
                if p_health == "TAINTED_RECOVERY":
                    return SlotDecision(
                        allowed=False,
                        decision="deny",
                        resource_kind="compute",
                        resource_key=norm_slot,
                        mode=mode,
                        owner_cid=clean_cid,
                        holder_cid=str(p_row["owner_cid"] or ""),
                        holder_pid=int(p_row["pid"] or 0),
                        health_state="TAINTED_RECOVERY",
                        reason=f"PARENT_SLOT_TAINTED: {p_row['taint_reason'] or parent_slot}",
                    )
                if p_health == "HELD" and p_mode in ("EXCLUSIVE_DRAIN", "EXCLUSIVE"):
                    reason_code = "PARENT_DRAIN_IN_PROGRESS" if p_mode == "EXCLUSIVE_DRAIN" else "PARENT_SLOT_EXCLUSIVE"
                    return SlotDecision(
                        allowed=False,
                        decision="deny",
                        resource_kind="compute",
                        resource_key=norm_slot,
                        mode=mode,
                        owner_cid=clean_cid,
                        holder_cid=str(p_row["owner_cid"] or ""),
                        holder_pid=int(p_row["pid"] or 0),
                        holder_intent=str(p_row["intent_summary"] or ""),
                        expires_ns=int(p_row["expires_ns"] or 0),
                        health_state="HELD",
                        reason=f"{reason_code}: '{parent_slot}' is in {p_mode}",
                    )
            if not is_current_holder and not is_delegated_transferee:
                drain_w = conn.execute(
                    f"""
                    SELECT waiter_id, owner_cid, pid, mode
                      FROM {self._waiters_tbl}
                     WHERE slot_key = ? AND expires_ns > ? AND mode IN ('EXCLUSIVE_DRAIN', 'EXCLUSIVE')
                     ORDER BY enqueued_ns ASC, waiter_id ASC
                     LIMIT 1
                    """,
                    (parent_slot, cur_ns),
                ).fetchone()
                if drain_w is not None:
                    dw_cid = str(drain_w["owner_cid"] or "")
                    dw_pid = int(drain_w["pid"] or 0)
                    return SlotDecision(
                        allowed=False,
                        decision="deny",
                        resource_kind="compute",
                        resource_key=norm_slot,
                        mode=mode,
                        owner_cid=clean_cid,
                        holder_cid=dw_cid,
                        holder_pid=dw_pid,
                        health_state=str(p_row["health_state"]) if p_row is not None else "CLEAN_FREE",
                        reason=f"PARENT_DRAIN_WAITING: '{dw_cid}' queued for drain on '{parent_slot}'",
                    )

        if is_parent_slot(norm_slot, default_node_id=self.default_node_id, config=self.config) and mode in (
            "EXCLUSIVE_DRAIN",
            "EXCLUSIVE",
        ):
            tainted_children = conn.execute(
                f"SELECT slot_key FROM {self._slots_tbl} WHERE parent_slot = ? AND health_state = 'TAINTED_RECOVERY'",
                (norm_slot,),
            ).fetchall()
            if tainted_children:
                t_names = [str(r["slot_key"]) for r in tainted_children]
                return SlotDecision(
                    allowed=False,
                    decision="deny",
                    resource_kind="compute",
                    resource_key=norm_slot,
                    mode=mode,
                    owner_cid=clean_cid,
                    health_state="TAINTED_RECOVERY",
                    reason=f"PARENT_CHILDREN_TAINTED: {', '.join(sorted(set(t_names)))}",
                    additional_context=f"Cannot acquire {mode} on '{norm_slot}' while child slots are tainted.",
                )
            active_holders = conn.execute(
                f"SELECT child_slot, owner_cid FROM {self._holders_tbl} WHERE parent_slot = ? AND expires_ns > ?",
                (norm_slot, cur_ns),
            ).fetchall()
            active_children = conn.execute(
                f"SELECT slot_key, owner_cid FROM {self._slots_tbl} WHERE parent_slot = ? AND health_state = 'HELD' AND expires_ns > ?",
                (norm_slot, cur_ns),
            ).fetchall()
            if active_holders or active_children:
                names = [str(r["child_slot"]) for r in active_holders] + [str(r["slot_key"]) for r in active_children]
                return SlotDecision(
                    allowed=False,
                    decision="deny",
                    resource_kind="compute",
                    resource_key=norm_slot,
                    mode=mode,
                    owner_cid=clean_cid,
                    health_state="HELD",
                    reason=f"PARENT_CHILDREN_ACTIVE: {', '.join(sorted(set(names)))}",
                    additional_context=f"Cannot acquire {mode} on '{norm_slot}' while child slots are active.",
                )

        if not is_current_holder and not is_delegated_transferee:
            head_w = conn.execute(
                f"""
                SELECT waiter_id, owner_cid, pid
                  FROM {self._waiters_tbl}
                 WHERE slot_key = ? AND expires_ns > ?
                 ORDER BY enqueued_ns ASC, waiter_id ASC
                 LIMIT 1
                """,
                (norm_slot, cur_ns),
            ).fetchone()
            if head_w is not None:
                hw_id = str(head_w["waiter_id"])
                hw_cid = str(head_w["owner_cid"])
                hw_pid = int(head_w["pid"] or 0)
                same_caller = (allow_waiter_id is not None and hw_id == allow_waiter_id) or (
                    allow_waiter_id is None and hw_cid == clean_cid and hw_pid == pid
                )
                if not same_caller:
                    return SlotDecision(
                        allowed=False,
                        decision="deny",
                        resource_kind="compute",
                        resource_key=norm_slot,
                        mode=mode,
                        owner_cid=clean_cid,
                        holder_cid=hw_cid,
                        holder_pid=hw_pid,
                        health_state=str(row["health_state"]) if row is not None else "CLEAN_FREE",
                        reason=f"COMPUTE_SLOT_WAIT_QUEUE_AHEAD: '{hw_cid}' ahead in FIFO queue",
                    )

        if self._legacy_busy_fn is not None:
            busy_info = self._legacy_busy_fn(conn, norm_slot, clean_cid, cur_ns)
            if isinstance(busy_info, dict):
                delegating_parent = str(row["owner_cid"] or "") if (is_delegated_transferee and row is not None) else ""
                busy_holder = str(busy_info.get("holder_cid") or "")
                if not (is_delegated_transferee and delegating_parent and busy_holder == delegating_parent):
                    return SlotDecision(
                        allowed=False,
                        decision="deny",
                        resource_kind="compute",
                        resource_key=norm_slot,
                        mode=mode,
                        owner_cid=clean_cid,
                        holder_cid=busy_holder,
                        holder_parent_run_id=str(busy_info.get("holder_parent_run_id") or ""),
                        holder_intent=str(busy_info.get("holder_intent") or ""),
                        version=int(busy_info.get("version") or 0),
                        fencing_token=int(busy_info.get("fencing_token") or 0),
                        acquired_ns=int(busy_info.get("acquired_ns") or 0),
                        expires_ns=int(busy_info.get("expires_ns") or 0),
                        health_state="HELD",
                        reason=str(busy_info.get("reason") or "COMPUTE_SLOT_BUSY"),
                    )

        is_upgrade = False
        is_renew = False
        is_delegated = False
        if row is not None and str(row["health_state"]) == "HELD":
            r_owner = str(row["owner_cid"] or "")
            r_pid = int(row["pid"] or 0)
            if r_owner != clean_cid:
                if is_delegated_transferee:
                    is_delegated = True
                else:
                    return SlotDecision(
                        allowed=False,
                        decision="deny",
                        resource_kind="compute",
                        resource_key=norm_slot,
                        mode=mode,
                        owner_cid=clean_cid,
                        holder_cid=r_owner,
                        holder_pid=r_pid,
                        holder_parent_run_id=str(row["parent_run_id"] or ""),
                        holder_intent=str(row["intent_summary"] or ""),
                        fencing_token=int(row["fencing_token"] or 0),
                        version=int(row["version"] or 0),
                        acquired_ns=int(row["acquired_ns"] or 0),
                        expires_ns=int(row["expires_ns"] or 0),
                        health_state="HELD",
                        reason=f"COMPUTE_SLOT_BUSY: '{norm_slot}' held by '{r_owner}' (pid={r_pid})",
                    )
            elif r_pid == 0 and pid > 0:
                is_upgrade = True
            elif r_pid == pid:
                is_renew = True
            elif r_pid > 0 and self._is_pid_alive(r_pid) and pid != r_pid:
                return SlotDecision(
                    allowed=False,
                    decision="deny",
                    resource_kind="compute",
                    resource_key=norm_slot,
                    mode=mode,
                    owner_cid=clean_cid,
                    holder_cid=r_owner,
                    holder_pid=r_pid,
                    holder_parent_run_id=str(row["parent_run_id"] or ""),
                    holder_intent=str(row["intent_summary"] or ""),
                    fencing_token=int(row["fencing_token"] or 0),
                    version=int(row["version"] or 0),
                    acquired_ns=int(row["acquired_ns"] or 0),
                    expires_ns=int(row["expires_ns"] or 0),
                    health_state="HELD",
                    reason=f"COMPUTE_SLOT_BUSY: '{norm_slot}' held by live pid={r_pid} for '{r_owner}'",
                )
            else:
                is_renew = True

        delegated_from_cid = ""
        delegated_from_snapshot: Optional[Dict[str, Any]] = None
        if is_delegated and row is not None:
            delegated_from_cid = str(row["owner_cid"] or "")
            delegated_from_snapshot = {
                "owner_cid": delegated_from_cid,
                "mode": str(row["mode"] or "EXCLUSIVE"),
                "pid": int(row["pid"] or 0),
                "parent_run_id": str(row["parent_run_id"] or ""),
                "intent_summary": str(row["intent_summary"] or ""),
                "acquired_ns": int(row["acquired_ns"] or 0),
                "expires_ns": int(row["expires_ns"] or 0),
            }

        if is_renew and row is not None and int(row["fencing_token"] or 0) > 0:
            new_tok = int(row["fencing_token"])
        else:
            new_tok = self._next_fencing_token_in_tx(conn)
        pre_tok = (
            int(row["fencing_token"] or 0)
            if (row is not None and str(row["health_state"] or "") == "HELD")
            else 0
        )
        if meta_out is not None:
            meta_out["fencing_token_before"] = pre_tok
            meta_out["parent_resource_id"] = parent_slot or ""
        prev_ver = int(row["version"] or 0) if row is not None else 0
        new_ver = prev_ver + 1
        clean_root = str(root_conversation_id or "").strip()
        inferred_parent = parent_run_id or (
            clean_root if (clean_root and not exact_cid_equal(clean_root, clean_cid)) else ""
        )
        eff_parent_run = inferred_parent if inferred_parent else (str(row["parent_run_id"] or "") if row is not None else "")
        existing_intent = str(row["intent_summary"] or "") if row is not None else ""
        preserve_existing = is_upgrade or is_renew or is_delegated
        if preserve_existing and existing_intent and (
            not intent_summary or (intent_summary.startswith("[hook]") and not existing_intent.startswith("[hook]"))
        ):
            eff_intent = existing_intent
        else:
            eff_intent = intent_summary if intent_summary else existing_intent
        acq_ns = (
            int(row["acquired_ns"] or cur_ns)
            if preserve_existing and row is not None and int(row["acquired_ns"] or 0) > 0
            else cur_ns
        )
        eff_exp_ns = max(exp_ns, int(row["expires_ns"] or 0)) if preserve_existing and row is not None else exp_ns
        delegation_on = bool(self._lineage_delegation_fn())
        if not delegation_on:
            eff_delegated = ""
        elif is_delegated:
            eff_delegated = str(delegated_to_cid).strip() if delegated_to_cid is not None else ""
        elif is_upgrade or is_renew:
            eff_delegated = str(delegated_to_cid).strip() if delegated_to_cid is not None else row_delegated
        else:
            eff_delegated = str(delegated_to_cid or "").strip()

        existing_base: Optional[float] = None
        if row is not None and "baseline_vram_mb" in row.keys() and row["baseline_vram_mb"] is not None:
            try:
                existing_base = float(row["baseline_vram_mb"])
            except (TypeError, ValueError):
                existing_base = None
        eff_baseline = existing_base if preserve_existing else None

        conn.execute(
            f"""
            INSERT INTO {self._slots_tbl} (
                slot_key, parent_slot, mode, owner_cid, pid, parent_run_id,
                intent_summary, fencing_token, version, health_state, taint_reason,
                acquired_ns, heartbeat_ns, expires_ns, delegated_to_cid, baseline_vram_mb
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, 'HELD', '', ?, ?, ?, ?, ?)
            ON CONFLICT(slot_key) DO UPDATE SET
                parent_slot = excluded.parent_slot,
                mode = excluded.mode,
                owner_cid = excluded.owner_cid,
                pid = excluded.pid,
                parent_run_id = excluded.parent_run_id,
                intent_summary = excluded.intent_summary,
                fencing_token = excluded.fencing_token,
                version = excluded.version,
                health_state = 'HELD',
                taint_reason = '',
                acquired_ns = excluded.acquired_ns,
                heartbeat_ns = excluded.heartbeat_ns,
                expires_ns = excluded.expires_ns,
                delegated_to_cid = excluded.delegated_to_cid,
                baseline_vram_mb = excluded.baseline_vram_mb
            """,
            (
                norm_slot,
                parent_slot or "",
                mode,
                clean_cid,
                pid,
                eff_parent_run,
                eff_intent,
                new_tok,
                new_ver,
                acq_ns,
                cur_ns,
                eff_exp_ns,
                eff_delegated,
                eff_baseline,
            ),
        )

        if parent_slot is not None:
            conn.execute(
                f"""
                INSERT INTO {self._holders_tbl} (
                    parent_slot, child_slot, owner_cid, pid, fencing_token, acquired_ns, expires_ns
                ) VALUES (?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(parent_slot, child_slot) DO UPDATE SET
                    owner_cid = excluded.owner_cid,
                    pid = excluded.pid,
                    fencing_token = excluded.fencing_token,
                    acquired_ns = excluded.acquired_ns,
                    expires_ns = excluded.expires_ns
                """,
                (parent_slot, norm_slot, clean_cid, pid, new_tok, acq_ns, eff_exp_ns),
            )
            p_existing = conn.execute(
                f"SELECT version, fencing_token, acquired_ns, expires_ns FROM {self._slots_tbl} WHERE slot_key = ?",
                (parent_slot,),
            ).fetchone()
            p_ver = (int(p_existing["version"] or 0) + 1) if p_existing is not None else 1
            p_tok = self._next_fencing_token_in_tx(conn)
            p_acq = (
                int(p_existing["acquired_ns"] or cur_ns)
                if p_existing is not None and int(p_existing["acquired_ns"] or 0) > 0
                else cur_ns
            )
            p_exp = max(eff_exp_ns, int(p_existing["expires_ns"] or 0) if p_existing is not None else 0)
            conn.execute(
                f"""
                INSERT INTO {self._slots_tbl} (
                    slot_key, parent_slot, mode, owner_cid, pid, parent_run_id,
                    intent_summary, fencing_token, version, health_state, taint_reason,
                    acquired_ns, heartbeat_ns, expires_ns
                ) VALUES (?, '', 'SHARED_PARENT', 'SHARED_PARENT', 0, '', 'active_children', ?, ?, 'HELD', '', ?, ?, ?)
                ON CONFLICT(slot_key) DO UPDATE SET
                    mode = 'SHARED_PARENT',
                    owner_cid = 'SHARED_PARENT',
                    pid = 0,
                    fencing_token = excluded.fencing_token,
                    version = excluded.version,
                    health_state = 'HELD',
                    taint_reason = '',
                    acquired_ns = excluded.acquired_ns,
                    heartbeat_ns = excluded.heartbeat_ns,
                    expires_ns = excluded.expires_ns
                """,
                (parent_slot, p_tok, p_ver, p_acq, cur_ns, p_exp),
            )

        if self._legacy_sync_fn is not None:
            self._legacy_sync_fn(
                conn,
                norm_slot,
                {
                    "owner_cid": clean_cid,
                    "parent_run_id": eff_parent_run,
                    "intent_summary": eff_intent,
                    "acquired_ns": acq_ns,
                    "expires_ns": eff_exp_ns,
                    "version": new_ver,
                    "fencing_token": new_tok,
                },
            )

        reason = (
            "SLOT_DELEGATED"
            if is_delegated
            else ("SLOT_UPGRADED_TO_RUNNER" if is_upgrade else ("SLOT_RENEWED" if is_renew else "SLOT_ACQUIRED"))
        )
        return SlotDecision(
            allowed=True,
            decision="allow",
            resource_kind="compute",
            resource_key=norm_slot,
            mode=mode,
            owner_cid=clean_cid,
            holder_cid=clean_cid,
            holder_pid=pid,
            holder_parent_run_id=eff_parent_run,
            holder_intent=eff_intent,
            fencing_token=new_tok,
            version=new_ver,
            acquired_ns=acq_ns,
            expires_ns=eff_exp_ns,
            health_state="HELD",
            is_hard_exclusive=True,
            reason=reason,
            delegated_from_cid=delegated_from_cid,
            delegated_from_snapshot=delegated_from_snapshot,
        )

    def try_claim_slot(
        self,
        slot_key: str,
        owner_cid: str,
        *,
        mode: str = "EXCLUSIVE",
        pid: int = 0,
        parent_run_id: str = "",
        root_conversation_id: str = "",
        intent_summary: str = "",
        ttl_sec: float = DEFAULT_SLOT_TTL_SEC,
        strict: bool = True,
        now_ns: Optional[int] = None,
        health_probe: Optional[Callable[[], HealthCheckResult]] = None,
        delegated_to_cid: Optional[str] = None,
    ) -> SlotDecision:
        clean_cid = str(owner_cid or "").strip()
        norm_slot = try_normalize_slot_key(slot_key, default_node_id=self.default_node_id, config=self.config)
        eff_mode = str(mode or "EXCLUSIVE").strip().upper()
        if norm_slot is None:
            return SlotDecision(
                allowed=False,
                decision="deny",
                resource_kind="compute",
                resource_key=str(slot_key or ""),
                mode=eff_mode,
                owner_cid=clean_cid,
                reason=f"UNKNOWN_COMPUTE_SLOT: {slot_key!r}",
            )
        if not clean_cid:
            return SlotDecision(
                allowed=False,
                decision="deny",
                resource_kind="compute",
                resource_key=norm_slot,
                mode=eff_mode,
                owner_cid="",
                reason="INVALID_OWNER_CID",
            )
        if eff_mode not in VALID_SLOT_MODES or eff_mode == "SHARED_PARENT":
            return SlotDecision(
                allowed=False,
                decision="deny",
                resource_kind="compute",
                resource_key=norm_slot,
                mode=eff_mode,
                owner_cid=clean_cid,
                reason=f"INVALID_SLOT_MODE: {eff_mode!r}",
            )
        ttl_ok, eff_ttl_ns, ttl_err = _validate_ttl_ns(
            ttl_sec,
            max_clock_skew_sec=getattr(self.config, 'max_clock_skew_sec', 0.0),
            min_ttl_sec=getattr(self.config, 'min_ttl_sec', 0.0),
        )
        if not ttl_ok:
            return SlotDecision(
                allowed=False,
                decision="deny",
                resource_kind="compute",
                resource_key=norm_slot,
                mode=eff_mode,
                owner_cid=clean_cid,
                reason=ttl_err,
            )

        cur_ns = int(now_ns if now_ns is not None else time.time_ns())
        exp_ns = min(_SQLITE_INT64_MAX, cur_ns + eff_ttl_ns)
        eff_pid = max(0, int(pid))
        claim_meta: Dict[str, Any] = {}

        def _do_claim(conn: sqlite3.Connection) -> Tuple[SlotDecision, List[str], List[Dict[str, Any]]]:
            evicted: List[str] = []
            ev_records: List[Dict[str, Any]] = []
            dec = self._try_claim_slot_in_tx(
                conn,
                norm_slot,
                clean_cid,
                mode=eff_mode,
                pid=eff_pid,
                parent_run_id=str(parent_run_id or ""),
                intent_summary=str(intent_summary or ""),
                exp_ns=exp_ns,
                cur_ns=cur_ns,
                strict=bool(strict),
                health_probe=health_probe,
                evicted_slots_out=evicted,
                evicted_records_out=ev_records,
                delegated_to_cid=delegated_to_cid,
                root_conversation_id=str(root_conversation_id or ""),
                meta_out=claim_meta,
            )
            evicted_all_count = len(evicted)
            claim_updates: Dict[str, float] = {}
            if evicted_all_count > 0:
                claim_updates["stale_pids_reaped"] = float(evicted_all_count)
            if dec.allowed and str(dec.reason or "") in ("SLOT_ACQUIRED", "SLOT_DELEGATED"):
                claim_updates["slot_claims_total"] = 1.0
            elif not dec.allowed:
                claim_updates["slot_denials_total"] = 1.0
                if str(dec.health_state or "") == "TAINTED_RECOVERY":
                    claim_updates["tainted_cascades_blocked"] = 1.0
            if claim_updates:
                self._record_backend_metrics_in_tx_safe(conn, updates=claim_updates, now_ns=cur_ns)
            return dec, evicted, ev_records

        dec, evicted, ev_records = self._run_with_retry(_do_claim)
        if dec.allowed:
            self._commit_post_acquire_baseline(norm_slot, clean_cid, dec)
        if dec.allowed:
            evicted = [s for s in evicted if s != norm_slot]
        if evicted:
            self._signal_win32_slot_events(evicted)
        diag_on = os.environ.get("CONV_MESH_DIAG_CAPTURE", "0").strip().lower() in ("1", "true", "yes", "on")
        self._emit_slot_claim_diag_safe(norm_slot, clean_cid, eff_mode, dec, claim_meta, ev_records, diag_on=diag_on)
        return dec

    def _emit_slot_claim_diag_safe(
        self,
        norm_slot: str,
        clean_cid: str,
        eff_mode: str,
        dec: SlotDecision,
        claim_meta: Mapping[str, Any],
        ev_records: Sequence[Mapping[str, Any]],
        *,
        diag_on: bool,
    ) -> None:
        if diag_on and ev_records:
            for ev_rec in ev_records:
                self._record_diag_event_safe(ev_rec)
        if not dec.allowed or diag_on:
            parent_res = str(claim_meta.get("parent_resource_id") or "")
            tok_before = (
                int(claim_meta["fencing_token_before"])
                if (dec.allowed and "fencing_token_before" in claim_meta)
                else int(dec.fencing_token or 0)
            )
            self._record_diag_event_safe(
                {
                    "actor_id": clean_cid,
                    "resource_kind": "compute",
                    "resource_id": norm_slot,
                    "parent_resource_id": parent_res,
                    "op": "drain_claim" if eff_mode == "EXCLUSIVE_DRAIN" else ("child_claim" if parent_res else "claim"),
                    "fencing_token_before": tok_before,
                    "fencing_token_after": int(dec.fencing_token or 0),
                    "decision": "allow" if dec.allowed else "deny",
                    "reason_code": str(dec.reason or "").split(":", 1)[0][:48],
                }
            )

    def wait_slot(
        self,
        slot_key: str,
        owner_cid: str,
        *,
        timeout_sec: float = 30.0,
        poll_interval_sec: float = 0.25,
        mode: str = "EXCLUSIVE",
        pid: int = 0,
        parent_run_id: str = "",
        root_conversation_id: str = "",
        intent_summary: str = "",
        ttl_sec: float = DEFAULT_SLOT_TTL_SEC,
        health_probe: Optional[Callable[[], HealthCheckResult]] = None,
        now_ns: Optional[int] = None,
        allow_zero_pid: bool = False,
    ) -> SlotDecision:
        clean_cid = str(owner_cid or "").strip()
        norm_slot = try_normalize_slot_key(slot_key, default_node_id=self.default_node_id, config=self.config)
        eff_mode = str(mode or "EXCLUSIVE").strip().upper()
        if norm_slot is None:
            return SlotDecision(
                allowed=False,
                decision="deny",
                resource_kind="compute",
                resource_key=str(slot_key or ""),
                mode=eff_mode,
                owner_cid=clean_cid,
                reason=f"UNKNOWN_COMPUTE_SLOT: {slot_key!r}",
            )
        if not clean_cid:
            return SlotDecision(
                allowed=False,
                decision="deny",
                resource_kind="compute",
                resource_key=norm_slot,
                mode=eff_mode,
                owner_cid="",
                reason="INVALID_OWNER_CID",
            )
        if eff_mode not in VALID_SLOT_MODES or eff_mode == "SHARED_PARENT":
            return SlotDecision(
                allowed=False,
                decision="deny",
                resource_kind="compute",
                resource_key=norm_slot,
                mode=eff_mode,
                owner_cid=clean_cid,
                reason=f"INVALID_SLOT_MODE: {eff_mode!r}",
            )
        ttl_ok, eff_ttl_ns, ttl_err = _validate_ttl_ns(
            ttl_sec,
            max_clock_skew_sec=getattr(self.config, 'max_clock_skew_sec', 0.0),
            min_ttl_sec=getattr(self.config, 'min_ttl_sec', 0.0),
        )
        if not ttl_ok:
            return SlotDecision(
                allowed=False,
                decision="deny",
                resource_kind="compute",
                resource_key=norm_slot,
                mode=eff_mode,
                owner_cid=clean_cid,
                reason=ttl_err,
            )

        eff_timeout = max(0.0, float(timeout_sec)) if math.isfinite(float(timeout_sec)) else 0.0
        eff_poll = max(0.01, min(1.0, float(poll_interval_sec)))
        eff_pid = int(pid) if int(pid) > 0 else (0 if allow_zero_pid else os.getpid())

        first_ns = int(now_ns if now_ns is not None else time.time_ns())
        first_exp = min(_SQLITE_INT64_MAX, first_ns + eff_ttl_ns)

        diag_on = os.environ.get("CONV_MESH_DIAG_CAPTURE", "0").strip().lower() in ("1", "true", "yes", "on")
        fast_meta: Dict[str, Any] = {}

        def _fast_claim(conn: sqlite3.Connection) -> Tuple[SlotDecision, List[str], List[Dict[str, Any]]]:
            evicted: List[str] = []
            ev_records: List[Dict[str, Any]] = []
            d = self._try_claim_slot_in_tx(
                conn,
                norm_slot,
                clean_cid,
                mode=eff_mode,
                pid=eff_pid,
                parent_run_id=str(parent_run_id or ""),
                intent_summary=str(intent_summary or ""),
                exp_ns=first_exp,
                cur_ns=first_ns,
                strict=True,
                health_probe=health_probe,
                evicted_slots_out=evicted,
                evicted_records_out=ev_records,
                root_conversation_id=str(root_conversation_id or ""),
                meta_out=fast_meta,
            )
            return d, evicted, ev_records

        fast, fast_evicted, fast_ev_records = self._run_with_retry(_fast_claim)
        if fast.allowed:
            self._commit_post_acquire_baseline(norm_slot, clean_cid, fast)
            fast_evicted = [s for s in fast_evicted if s != norm_slot]
        if fast_evicted:
            self._signal_win32_slot_events(fast_evicted)
        if fast.allowed or fast.health_state == "TAINTED_RECOVERY" or eff_timeout <= 0.0:
            self._emit_slot_claim_diag_safe(
                norm_slot,
                clean_cid,
                eff_mode,
                fast,
                fast_meta,
                fast_ev_records,
                diag_on=diag_on,
            )
            return fast

        enq_ns = time.time_ns()
        waiter_exp_ns = min(_SQLITE_INT64_MAX, enq_ns + max(eff_ttl_ns, int((eff_timeout + 10.0) * 1e9)))
        waiter_id = f"w_{enq_ns}_{os.getpid()}_{threading.get_ident()}_{random.randint(1000, 9999)}"
        self._run_with_retry(
            lambda conn: conn.execute(
                f"""
                INSERT INTO {self._waiters_tbl} (waiter_id, slot_key, owner_cid, pid, mode, enqueued_ns, expires_ns)
                VALUES (?, ?, ?, ?, ?, ?, ?)
                """,
                (waiter_id, norm_slot, clean_cid, eff_pid, eff_mode, enq_ns, waiter_exp_ns),
            )
        )

        deadline = time.monotonic() + eff_timeout
        last_dec: Optional[SlotDecision] = None
        evt_pair: Optional[Tuple[Any, Any]] = None
        try:
            evt_pair = self._open_win32_slot_event(norm_slot)
            while True:
                if evt_pair is not None:
                    try:
                        evt_pair[0].ResetEvent(evt_pair[1])
                    except Exception:
                        pass

                cur_ns = time.time_ns()
                exp_ns = min(_SQLITE_INT64_MAX, cur_ns + eff_ttl_ns)

                poll_meta: Dict[str, Any] = {}

                def _poll_once(conn: sqlite3.Connection) -> Tuple[SlotDecision, List[str], List[Dict[str, Any]]]:
                    evicted: List[str] = []
                    ev_records: List[Dict[str, Any]] = []
                    d = self._try_claim_slot_in_tx(
                        conn,
                        norm_slot,
                        clean_cid,
                        mode=eff_mode,
                        pid=eff_pid,
                        parent_run_id=str(parent_run_id or ""),
                        intent_summary=str(intent_summary or ""),
                        exp_ns=exp_ns,
                        cur_ns=cur_ns,
                        strict=True,
                        allow_waiter_id=waiter_id,
                        health_probe=health_probe,
                        evicted_slots_out=evicted,
                        evicted_records_out=ev_records,
                        root_conversation_id=str(root_conversation_id or ""),
                        meta_out=poll_meta,
                    )
                    if d.allowed:
                        conn.execute(f"DELETE FROM {self._waiters_tbl} WHERE waiter_id = ?", (waiter_id,))
                    return d, evicted, ev_records

                dec, poll_evicted, poll_ev_records = self._run_with_retry(_poll_once)
                if dec.allowed:
                    self._commit_post_acquire_baseline(norm_slot, clean_cid, dec)
                    poll_evicted = [s for s in poll_evicted if s != norm_slot]
                if poll_evicted:
                    self._signal_win32_slot_events(poll_evicted)
                if dec.allowed:
                    self._emit_slot_claim_diag_safe(
                        norm_slot,
                        clean_cid,
                        eff_mode,
                        dec,
                        poll_meta,
                        poll_ev_records,
                        diag_on=diag_on,
                    )
                    return dec
                last_dec = dec
                if dec.health_state == "TAINTED_RECOVERY":
                    self._emit_slot_claim_diag_safe(
                        norm_slot,
                        clean_cid,
                        eff_mode,
                        dec,
                        poll_meta,
                        poll_ev_records,
                        diag_on=diag_on,
                    )
                    return dec
                remaining = deadline - time.monotonic()
                if remaining <= 0.0:
                    timeout_dec = SlotDecision(
                        allowed=False,
                        decision="deny",
                        resource_kind="compute",
                        resource_key=norm_slot,
                        mode=eff_mode,
                        owner_cid=clean_cid,
                        holder_cid=last_dec.holder_cid if last_dec else "",
                        holder_pid=last_dec.holder_pid if last_dec else 0,
                        health_state=last_dec.health_state if last_dec else "HELD",
                        reason=f"WAIT_SLOT_TIMEOUT ({eff_timeout:.2f}s): {last_dec.reason if last_dec else 'BUSY'}",
                    )
                    self._emit_slot_claim_diag_safe(
                        norm_slot,
                        clean_cid,
                        eff_mode,
                        timeout_dec,
                        poll_meta,
                        poll_ev_records,
                        diag_on=diag_on,
                    )
                    return timeout_dec
                if evt_pair is not None:
                    wait_ms = max(1, int(min(eff_poll, remaining) * 1000.0))
                    try:
                        wait_rc = int(evt_pair[0].WaitForSingleObject(evt_pair[1], wait_ms))
                    except Exception:
                        wait_rc = _WIN32_WAIT_FAILED
                    if wait_rc == _WIN32_WAIT_FAILED:
                        time.sleep(min(eff_poll, remaining))
                else:
                    time.sleep(min(eff_poll, remaining))
        finally:
            if evt_pair is not None:
                try:
                    evt_pair[0].CloseHandle(evt_pair[1])
                except Exception:
                    pass
            try:
                self._run_with_retry(
                    lambda conn: conn.execute(f"DELETE FROM {self._waiters_tbl} WHERE waiter_id = ?", (waiter_id,))
                )
            except Exception:
                pass
            try:
                wake_slots = [norm_slot]
                if is_parent_slot(norm_slot, default_node_id=self.default_node_id, config=self.config):
                    wake_slots.extend(
                        get_child_slots(norm_slot, default_node_id=self.default_node_id, config=self.config)
                    )
                self._signal_win32_slot_events(wake_slots)
            except Exception:
                pass

    def heartbeat_slot(
        self,
        slot_key: str,
        owner_cid: str,
        *,
        fencing_token: int = 0,
        pid: int = 0,
        ttl_sec: float = DEFAULT_SLOT_TTL_SEC,
        now_ns: Optional[int] = None,
        require_fencing_token: bool = False,
    ) -> Dict[str, Any]:
        norm_slot = try_normalize_slot_key(slot_key, default_node_id=self.default_node_id, config=self.config)
        clean_cid = str(owner_cid or "").strip()
        if norm_slot is None:
            return {"ok": False, "action": "unknown_slot", "reason": f"UNKNOWN_COMPUTE_SLOT: {slot_key!r}"}
        if not clean_cid:
            return {"ok": False, "action": "invalid_owner_cid", "reason": "INVALID_OWNER_CID"}
        ttl_ok, eff_ttl_ns, ttl_err = _validate_ttl_ns(
            ttl_sec,
            max_clock_skew_sec=getattr(self.config, 'max_clock_skew_sec', 0.0),
            min_ttl_sec=getattr(self.config, 'min_ttl_sec', 0.0),
        )
        if not ttl_ok:
            return {"ok": False, "action": "invalid_ttl", "reason": ttl_err}
        tok_ok, req_fencing_tok = _parse_fencing_token(fencing_token)
        if not tok_ok:
            return {"ok": False, "action": "invalid_fencing_token", "slot_key": norm_slot, "reason": "INVALID_FENCING_TOKEN"}
        if require_fencing_token and req_fencing_tok <= 0:
            return {"ok": False, "action": "fencing_token_required", "slot_key": norm_slot, "reason": "FENCING_TOKEN_REQUIRED"}

        cur_ns = int(now_ns if now_ns is not None else time.time_ns())
        exp_ns = min(_SQLITE_INT64_MAX, cur_ns + eff_ttl_ns)

        def _do_hb(conn: sqlite3.Connection) -> Tuple[Dict[str, Any], List[str], List[Dict[str, Any]]]:
            evicted: List[str] = []
            ev_records: List[Dict[str, Any]] = []
            self._call_evict_in_tx(
                conn,
                cur_ns,
                target_slot=norm_slot,
                evicted_slots_out=evicted,
                evicted_records_out=ev_records,
            )
            row = conn.execute(f"SELECT * FROM {self._slots_tbl} WHERE slot_key = ?", (norm_slot,)).fetchone()
            if row is None or str(row["health_state"]) == "CLEAN_FREE":
                return {"ok": False, "action": "not_found", "slot_key": norm_slot, "reason": "SLOT_NOT_HELD"}, evicted, ev_records
            if str(row["health_state"]) == "TAINTED_RECOVERY":
                return {
                    "ok": False,
                    "action": "tainted",
                    "slot_key": norm_slot,
                    "health_state": "TAINTED_RECOVERY",
                    "reason": str(row["taint_reason"] or "SLOT_TAINTED_RECOVERY"),
                }, evicted, ev_records
            if str(row["owner_cid"]) != clean_cid:
                return {
                    "ok": False,
                    "action": "not_owner",
                    "slot_key": norm_slot,
                    "holder_cid": str(row["owner_cid"]),
                    "reason": "NOT_SLOT_OWNER",
                }, evicted, ev_records
            cur_tok = int(row["fencing_token"] or 0)
            if req_fencing_tok > 0 and cur_tok != req_fencing_tok:
                return {
                    "ok": False,
                    "action": "fencing_mismatch",
                    "slot_key": norm_slot,
                    "expected_fencing_token": cur_tok,
                    "provided_fencing_token": req_fencing_tok,
                    "reason": "FENCING_TOKEN_MISMATCH",
                }, evicted, ev_records
            eff_pid = int(pid) if int(pid or 0) > 0 else int(row["pid"] or 0)
            eff_exp_ns = max(exp_ns, int(row["expires_ns"] or 0))
            conn.execute(
                f"""
                UPDATE {self._slots_tbl}
                   SET heartbeat_ns = ?,
                       expires_ns = MAX(expires_ns, ?),
                       pid = ?
                 WHERE slot_key = ?
                """,
                (cur_ns, exp_ns, eff_pid, norm_slot),
            )
            p_slot = str(row["parent_slot"] or "")
            if p_slot:
                conn.execute(
                    f"""
                    UPDATE {self._holders_tbl}
                       SET expires_ns = MAX(expires_ns, ?),
                           pid = ?
                     WHERE parent_slot = ? AND child_slot = ?
                    """,
                    (exp_ns, eff_pid, p_slot, norm_slot),
                )
                conn.execute(
                    f"""
                    UPDATE {self._slots_tbl}
                       SET heartbeat_ns = ?,
                           expires_ns = MAX(expires_ns, ?)
                     WHERE slot_key = ? AND mode = 'SHARED_PARENT' AND health_state = 'HELD'
                    """,
                    (cur_ns, exp_ns, p_slot),
                )
            if self._legacy_sync_fn is not None:
                self._legacy_sync_fn(
                    conn,
                    norm_slot,
                    {
                        "owner_cid": clean_cid,
                        "parent_run_id": str(row["parent_run_id"] or ""),
                        "intent_summary": str(row["intent_summary"] or ""),
                        "acquired_ns": int(row["acquired_ns"] or cur_ns),
                        "expires_ns": eff_exp_ns,
                        "version": int(row["version"] or 1),
                        "fencing_token": cur_tok,
                    },
                )
            return {
                "ok": True,
                "action": "heartbeated",
                "slot_key": norm_slot,
                "owner_cid": clean_cid,
                "pid": eff_pid,
                "fencing_token": cur_tok,
                "expires_ns": eff_exp_ns,
            }, evicted, ev_records

        res, evicted, ev_records = self._run_with_retry(_do_hb)
        if evicted:
            self._signal_win32_slot_events(evicted)
        if ev_records and os.environ.get("CONV_MESH_DIAG_CAPTURE", "0").strip().lower() in ("1", "true", "yes", "on"):
            for ev_rec in ev_records:
                self._record_diag_event_safe(ev_rec)
        return res

    def release_slot(
        self,
        slot_key: str,
        owner_cid: str,
        *,
        fencing_token: int = 0,
        health_check: Optional[HealthCheckResult] = None,
        health_probe: Optional[Callable[..., HealthCheckResult]] = None,
        force_taint_reason: str = "",
        force_live_pid: bool = False,
        require_force_for_live_foreign_pid: bool = False,
        protect_same_pid: bool = False,
        now_ns: Optional[int] = None,
        require_fencing_token: bool = False,
    ) -> Dict[str, Any]:
        norm_slot = try_normalize_slot_key(slot_key, default_node_id=self.default_node_id, config=self.config)
        clean_cid = str(owner_cid or "").strip()
        if norm_slot is None:
            return {"ok": False, "action": "unknown_slot", "reason": f"UNKNOWN_COMPUTE_SLOT: {slot_key!r}"}
        if not clean_cid:
            return {"ok": False, "action": "invalid_owner_cid", "reason": "INVALID_OWNER_CID"}

        cur_ns = int(now_ns if now_ns is not None else time.time_ns())
        forced = str(force_taint_reason or "").strip()
        tok_ok, eff_fencing_token = _parse_fencing_token(fencing_token)
        if not tok_ok:
            return {"ok": False, "action": "invalid_fencing_token", "slot_key": norm_slot, "reason": "INVALID_FENCING_TOKEN"}
        if require_fencing_token and eff_fencing_token <= 0:
            return {"ok": False, "action": "fencing_token_required", "slot_key": norm_slot, "reason": "FENCING_TOKEN_REQUIRED"}
        resolved_hc: Optional[HealthCheckResult] = None
        eff_probe = health_probe
        if health_check is None and not forced and eff_probe is None and self.health_provider is not None:
            try:
                _n, rel_short = split_slot_key(norm_slot, default_node_id=self.default_node_id)
            except ValueError:
                rel_short = ""
            rel_gated_attr = getattr(self, "release_health_gated_slots", None)
            eff_rel_gated = rel_gated_attr if rel_gated_attr is not None else self.health_gated_slots
            if rel_short in eff_rel_gated:
                hp_ref = self.health_provider

                def _auto_release_probe(
                    *,
                    acquired_ns: int = 0,
                    fencing_token: int = 0,
                    consume: bool = False,
                    baseline_vram_mb: Optional[float] = None,
                ) -> Any:
                    try:
                        return hp_ref.evaluate_slot_release_health(
                            norm_slot,
                            acquired_ns=acquired_ns,
                            fencing_token=fencing_token,
                            consume=consume,
                            baseline_vram_mb=baseline_vram_mb,
                        )
                    except TypeError:
                        try:
                            return hp_ref.evaluate_slot_release_health(
                                norm_slot,
                                acquired_ns=acquired_ns,
                                fencing_token=fencing_token,
                                consume=consume,
                            )
                        except TypeError:
                            return hp_ref.evaluate_slot_release_health(norm_slot)

                eff_probe = _auto_release_probe

        if health_check is not None:
            resolved_hc = _revalidate_health_check(health_check, force_taint_reason=forced, checked_ns=cur_ns)
        elif forced:
            resolved_hc = HealthCheckResult(
                clean=False,
                state="TAINTED_RECOVERY",
                vram_delta_mb=0.0,
                ram_avail_mb=0.0,
                isolation_viol=0,
                reason=forced,
                checked_ns=cur_ns,
            )
        elif eff_probe is not None:
            def _precheck_rel(
                conn: sqlite3.Connection,
            ) -> Tuple[Optional[Dict[str, Any]], int, int, Optional[float], List[str]]:
                signaled_pre: List[str] = []
                self._evict_expired_and_dead_in_tx(
                    conn,
                    cur_ns,
                    target_slot=norm_slot,
                    evicted_slots_out=signaled_pre,
                )
                row_pre = conn.execute(f"SELECT * FROM {self._slots_tbl} WHERE slot_key = ?", (norm_slot,)).fetchone()
                if row_pre is None or str(row_pre["health_state"]) == "CLEAN_FREE":
                    if self._legacy_sync_fn is not None:
                        self._legacy_sync_fn(conn, norm_slot, None)
                    return (
                        {
                            "ok": True,
                            "action": "already_free",
                            "status": "ALREADY_FREE",
                            "slot_key": norm_slot,
                            "owner_cid": clean_cid,
                            "health_state": "CLEAN_FREE",
                        },
                        0,
                        0,
                        None,
                        signaled_pre,
                    )
                if str(row_pre["health_state"]) == "TAINTED_RECOVERY":
                    return (
                        {
                            "ok": False,
                            "action": "tainted",
                            "status": "TAINTED_RECOVERY",
                            "slot_key": norm_slot,
                            "health_state": "TAINTED_RECOVERY",
                            "reason": str(row_pre["taint_reason"] or "SLOT_TAINTED_RECOVERY"),
                        },
                        0,
                        0,
                        None,
                        signaled_pre,
                    )
                r_owner_pre = str(row_pre["owner_cid"] or "")
                if r_owner_pre != clean_cid:
                    return (
                        {
                            "ok": False,
                            "action": "not_owner",
                            "slot_key": norm_slot,
                            "owner_cid": clean_cid,
                            "holder_cid": r_owner_pre,
                            "reason": "NOT_SLOT_OWNER",
                        },
                        0,
                        0,
                        None,
                        signaled_pre,
                    )
                cur_tok_pre = int(row_pre["fencing_token"] or 0)
                if eff_fencing_token > 0 and cur_tok_pre != eff_fencing_token:
                    return (
                        {
                            "ok": False,
                            "action": "fencing_mismatch",
                            "slot_key": norm_slot,
                            "expected_fencing_token": cur_tok_pre,
                            "provided_fencing_token": eff_fencing_token,
                            "reason": "FENCING_TOKEN_MISMATCH",
                        },
                        0,
                        0,
                        None,
                        signaled_pre,
                    )
                r_pid_pre = int(row_pre["pid"] or 0)
                pid_is_protected_pre = (
                    require_force_for_live_foreign_pid
                    and r_pid_pre > 0
                    and (protect_same_pid or r_pid_pre != os.getpid())
                    and self._is_pid_alive(r_pid_pre)
                )
                if pid_is_protected_pre and not force_live_pid:
                    self._record_backend_metrics_in_tx_safe(
                        conn,
                        updates={"live_pid_blocks_total": 1.0},
                        now_ns=cur_ns,
                    )
                    return (
                        {
                            "ok": False,
                            "action": "live_pid_protected",
                            "status": "HELD",
                            "slot_key": norm_slot,
                            "owner_cid": clean_cid,
                            "holder_cid": r_owner_pre,
                            "holder_pid": r_pid_pre,
                            "fencing_token": cur_tok_pre,
                            "reason": "LIVE_PID_HOLDER_PROTECTED",
                        },
                        0,
                        0,
                        None,
                        signaled_pre,
                    )
                if pid_is_protected_pre and force_live_pid and eff_fencing_token <= 0:
                    return (
                        {
                            "ok": False,
                            "action": "fencing_token_required",
                            "status": "HELD",
                            "slot_key": norm_slot,
                            "owner_cid": clean_cid,
                            "holder_cid": r_owner_pre,
                            "holder_pid": r_pid_pre,
                            "expected_fencing_token": cur_tok_pre,
                            "reason": "FENCING_TOKEN_REQUIRED_FOR_FORCE_RELEASE",
                        },
                        0,
                        0,
                        None,
                        signaled_pre,
                    )
                snap_base_pre: Optional[float] = None
                if "baseline_vram_mb" in row_pre.keys() and row_pre["baseline_vram_mb"] is not None:
                    try:
                        snap_base_pre = float(row_pre["baseline_vram_mb"])
                    except (TypeError, ValueError):
                        snap_base_pre = None
                return None, cur_tok_pre, int(row_pre["acquired_ns"] or 0), snap_base_pre, signaled_pre

            early_res, snap_tok, snap_acq_ns, snap_base_vram, sig_pre = self._run_with_retry(_precheck_rel)
            if sig_pre:
                self._signal_win32_slot_events(sig_pre)
            if early_res is not None:
                return early_res
            eff_fencing_token = snap_tok
            try:
                probed = _invoke_health_probe(
                    eff_probe,
                    acquired_ns=snap_acq_ns,
                    fencing_token=snap_tok,
                    consume=False,
                    baseline_vram_mb=snap_base_vram,
                )
                if probed is not None:
                    resolved_hc = _revalidate_health_check(probed, force_taint_reason=forced, checked_ns=cur_ns)
                else:
                    resolved_hc = HealthCheckResult(
                        clean=False,
                        state="TAINTED_RECOVERY",
                        vram_delta_mb=0.0,
                        ram_avail_mb=0.0,
                        isolation_viol=0,
                        reason="HEALTH_PROBE_RETURNED_NONE",
                        checked_ns=cur_ns,
                    )
            except Exception as probe_exc:
                resolved_hc = HealthCheckResult(
                    clean=False,
                    state="TAINTED_RECOVERY",
                    vram_delta_mb=0.0,
                    ram_avail_mb=0.0,
                    isolation_viol=0,
                    reason=f"HEALTH_PROBE_EXCEPTION:{type(probe_exc).__name__}",
                    checked_ns=cur_ns,
                )

        rel_meta: Dict[str, Any] = {}

        def _do_rel(conn: sqlite3.Connection) -> Tuple[Dict[str, Any], List[str]]:
            signaled: List[str] = []

            def _finalize_rel(res_dict: Dict[str, Any]) -> Tuple[Dict[str, Any], List[str]]:
                rel_updates: Dict[str, float] = {}
                rel_max: Dict[str, float] = {}
                rel_min: Dict[str, float] = {}
                if str(res_dict.get("action") or "") == "tainted":
                    rel_updates["tainted_events_total"] = 1.0
                elif str(res_dict.get("reason") or "") == "LIVE_PID_HOLDER_PROTECTED":
                    rel_updates["live_pid_blocks_total"] = 1.0
                if resolved_hc is not None:
                    v_delta = float(getattr(resolved_hc, "vram_delta_mb", 0.0) or 0.0)
                    r_avail = float(getattr(resolved_hc, "ram_avail_mb", 0.0) or 0.0)
                    if v_delta > 0.0:
                        rel_max["peak_vram_delta_mb"] = v_delta
                    if r_avail > 0.0:
                        rel_min["min_ram_avail_mb"] = r_avail
                if rel_updates or rel_max or rel_min:
                    self._record_backend_metrics_in_tx_safe(
                        conn,
                        updates=rel_updates,
                        max_updates=rel_max,
                        min_updates=rel_min,
                        now_ns=cur_ns,
                    )
                return res_dict, signaled

            self._evict_expired_and_dead_in_tx(
                conn,
                cur_ns,
                target_slot=norm_slot,
                evicted_slots_out=signaled,
            )
            row = conn.execute(f"SELECT * FROM {self._slots_tbl} WHERE slot_key = ?", (norm_slot,)).fetchone()
            if row is None or str(row["health_state"]) == "CLEAN_FREE":
                if self._legacy_sync_fn is not None:
                    self._legacy_sync_fn(conn, norm_slot, None)
                return _finalize_rel({
                    "ok": True,
                    "action": "already_free",
                    "status": "ALREADY_FREE",
                    "slot_key": norm_slot,
                    "owner_cid": clean_cid,
                    "health_state": "CLEAN_FREE",
                })
            if str(row["health_state"]) == "TAINTED_RECOVERY":
                return _finalize_rel({
                    "ok": False,
                    "action": "tainted",
                    "status": "TAINTED_RECOVERY",
                    "slot_key": norm_slot,
                    "health_state": "TAINTED_RECOVERY",
                    "reason": str(row["taint_reason"] or "SLOT_TAINTED_RECOVERY"),
                })

            r_owner = str(row["owner_cid"] or "")
            if r_owner != clean_cid:
                return _finalize_rel({
                    "ok": False,
                    "action": "not_owner",
                    "slot_key": norm_slot,
                    "owner_cid": clean_cid,
                    "holder_cid": r_owner,
                    "reason": "NOT_SLOT_OWNER",
                })

            cur_tok = int(row["fencing_token"] or 0)
            row_acq_ns = int(row["acquired_ns"] or 0)
            if eff_fencing_token > 0 and cur_tok != eff_fencing_token:
                return _finalize_rel({
                    "ok": False,
                    "action": "fencing_mismatch",
                    "slot_key": norm_slot,
                    "expected_fencing_token": cur_tok,
                    "provided_fencing_token": eff_fencing_token,
                    "reason": "FENCING_TOKEN_MISMATCH",
                })
            r_pid = int(row["pid"] or 0)
            pid_is_protected = (
                require_force_for_live_foreign_pid
                and r_pid > 0
                and (protect_same_pid or r_pid != os.getpid())
                and self._is_pid_alive(r_pid)
            )
            if pid_is_protected and not force_live_pid:
                return _finalize_rel({
                    "ok": False,
                    "action": "live_pid_protected",
                    "status": "HELD",
                    "slot_key": norm_slot,
                    "owner_cid": clean_cid,
                    "holder_cid": r_owner,
                    "holder_pid": r_pid,
                    "fencing_token": cur_tok,
                    "reason": "LIVE_PID_HOLDER_PROTECTED",
                })
            if pid_is_protected and force_live_pid and eff_fencing_token <= 0:
                return _finalize_rel({
                    "ok": False,
                    "action": "fencing_token_required",
                    "status": "HELD",
                    "slot_key": norm_slot,
                    "owner_cid": clean_cid,
                    "holder_cid": r_owner,
                    "holder_pid": r_pid,
                    "expected_fencing_token": cur_tok,
                    "reason": "FENCING_TOKEN_REQUIRED_FOR_FORCE_RELEASE",
                })

            eff_hc = resolved_hc
            is_clean = True if eff_hc is None else bool(eff_hc.clean)
            p_slot = str(row["parent_slot"] or "")
            rel_meta["parent_resource_id"] = p_slot
            if p_slot:
                conn.execute(
                    f"DELETE FROM {self._holders_tbl} WHERE parent_slot = ? AND child_slot = ?",
                    (p_slot, norm_slot),
                )
                rem = conn.execute(
                    f"SELECT COUNT(*) FROM {self._holders_tbl} WHERE parent_slot = ? AND expires_ns > ?",
                    (p_slot, cur_ns),
                ).fetchone()[0]
                if not is_clean:
                    t_reason_child = (eff_hc.reason if eff_hc is not None else "") or "HEALTH_CHECK_FAILED"
                    p_row_t = conn.execute(
                        f"SELECT fencing_token, health_state, taint_reason FROM {self._slots_tbl} WHERE slot_key = ?",
                        (p_slot,),
                    ).fetchone()
                    p_taint_tok = int(p_row_t["fencing_token"] or 0) if p_row_t is not None else 0
                    p_rel_health = str(p_row_t["health_state"] or "") if p_row_t is not None else ""
                    p_rel_reason = str(p_row_t["taint_reason"] or "") if p_row_t is not None else ""
                    p_rel_direct_taint = (
                        p_rel_health == "TAINTED_RECOVERY"
                        and not p_rel_reason.startswith("CHILD_TAINTED:")
                    )
                    p_taint_reason = (
                        p_rel_reason if p_rel_direct_taint else f"CHILD_TAINTED:{norm_slot}:{t_reason_child}"
                    )
                    if int(rem or 0) == 0:
                        p_cur = conn.execute(
                            f"""
                            UPDATE {self._slots_tbl}
                               SET mode = 'EXCLUSIVE',
                                   owner_cid = '',
                                   pid = 0,
                                   parent_run_id = '',
                                   intent_summary = '',
                                   health_state = 'TAINTED_RECOVERY',
                                   taint_reason = ?,
                                   acquired_ns = 0,
                                   heartbeat_ns = ?,
                                   expires_ns = 0,
                                   version = version + 1
                             WHERE slot_key = ? AND mode = 'SHARED_PARENT'
                            """,
                            (p_taint_reason, cur_ns, p_slot),
                        )
                    else:
                        p_cur = conn.execute(
                            f"""
                            UPDATE {self._slots_tbl}
                               SET health_state = 'TAINTED_RECOVERY',
                                   taint_reason = ?,
                                   heartbeat_ns = ?,
                                   version = version + 1
                             WHERE slot_key = ? AND mode = 'SHARED_PARENT'
                            """,
                            (p_taint_reason, cur_ns, p_slot),
                        )
                    if self._legacy_sync_fn is not None:
                        self._legacy_sync_fn(conn, p_slot, None)
                    if int(p_cur.rowcount or 0) > 0:
                        signaled.append(p_slot)
                        rel_meta["parent_tainted_slot"] = p_slot
                        rel_meta["parent_tainted_tok"] = p_taint_tok
                        rel_meta["parent_taint_reason"] = p_taint_reason
                elif int(rem or 0) == 0:
                    tainted_children = conn.execute(
                        f"SELECT COUNT(*) FROM {self._slots_tbl} WHERE parent_slot = ? AND slot_key != ? AND health_state = 'TAINTED_RECOVERY'",
                        (p_slot, norm_slot),
                    ).fetchone()[0]
                    if int(tainted_children or 0) == 0:
                        p_cur = conn.execute(
                            f"""
                            UPDATE {self._slots_tbl}
                               SET mode = 'EXCLUSIVE',
                                   owner_cid = '',
                                   pid = 0,
                                   parent_run_id = '',
                                   intent_summary = '',
                                   health_state = 'CLEAN_FREE',
                                   taint_reason = '',
                                   acquired_ns = 0,
                                   heartbeat_ns = ?,
                                   expires_ns = 0,
                                   version = version + 1
                             WHERE slot_key = ? AND mode = 'SHARED_PARENT' AND health_state = 'HELD'
                            """,
                            (cur_ns, p_slot),
                        )
                        if int(p_cur.rowcount or 0) > 0:
                            if self._legacy_sync_fn is not None:
                                self._legacy_sync_fn(conn, p_slot, None)
                            signaled.append(p_slot)

            if self._legacy_sync_fn is not None:
                self._legacy_sync_fn(conn, norm_slot, None)
            new_ver = int(row["version"] or 0) + 1

            if is_clean:
                conn.execute(
                    f"""
                    UPDATE {self._slots_tbl}
                       SET mode = 'EXCLUSIVE',
                           owner_cid = '',
                           pid = 0,
                           parent_run_id = '',
                           intent_summary = '',
                           health_state = 'CLEAN_FREE',
                           taint_reason = '',
                           acquired_ns = 0,
                           heartbeat_ns = ?,
                           expires_ns = 0,
                           version = ?,
                           delegated_to_cid = '',
                           baseline_vram_mb = NULL
                     WHERE slot_key = ?
                    """,
                    (cur_ns, new_ver, norm_slot),
                )
                signaled.append(norm_slot)
                return _finalize_rel({
                    "ok": True,
                    "action": "released",
                    "status": "CLEAN_FREE",
                    "slot_key": norm_slot,
                    "owner_cid": clean_cid,
                    "fencing_token": cur_tok,
                    "acquired_ns": row_acq_ns,
                    "version": new_ver,
                    "health_state": "CLEAN_FREE",
                })

            t_reason = (eff_hc.reason if eff_hc is not None else "") or "HEALTH_CHECK_FAILED"
            conn.execute(
                f"""
                UPDATE {self._slots_tbl}
                   SET mode = 'EXCLUSIVE',
                       owner_cid = '',
                       pid = 0,
                       parent_run_id = '',
                       intent_summary = '',
                       health_state = 'TAINTED_RECOVERY',
                       taint_reason = ?,
                       acquired_ns = 0,
                       heartbeat_ns = ?,
                       expires_ns = 0,
                       version = ?,
                       delegated_to_cid = ''
                 WHERE slot_key = ?
                """,
                (t_reason, cur_ns, new_ver, norm_slot),
            )
            signaled.append(norm_slot)
            return _finalize_rel({
                "ok": False,
                "action": "tainted",
                "status": "TAINTED_RECOVERY",
                "slot_key": norm_slot,
                "owner_cid": clean_cid,
                "fencing_token": cur_tok,
                "acquired_ns": row_acq_ns,
                "version": new_ver,
                "health_state": "TAINTED_RECOVERY",
                "reason": t_reason,
            })

        res, signaled = self._run_with_retry(_do_rel)
        if signaled:
            self._signal_win32_slot_events(signaled)
        diag_on = os.environ.get("CONV_MESH_DIAG_CAPTURE", "0").strip().lower() in ("1", "true", "yes", "on")
        if str(res.get("action") or "") == "tainted" or str(res.get("reason") or "") == "LIVE_PID_HOLDER_PROTECTED" or diag_on:
            self._record_diag_event_safe(
                {
                    "actor_id": clean_cid,
                    "resource_kind": "compute",
                    "resource_id": norm_slot,
                    "parent_resource_id": str(rel_meta.get("parent_resource_id") or ""),
                    "op": "taint" if str(res.get("action") or "") == "tainted" else "release",
                    "fencing_token_before": int(res.get("fencing_token") or 0),
                    "fencing_token_after": int(res.get("fencing_token") or 0),
                    "decision": "allow" if res.get("ok") else "deny",
                    "reason_code": str(res.get("status") or res.get("reason") or "RELEASED").split(":", 1)[0][:48],
                }
            )
            if rel_meta.get("parent_tainted_slot"):
                p_t_tok = int(rel_meta.get("parent_tainted_tok") or 0)
                self._record_diag_event_safe(
                    {
                        "actor_id": clean_cid,
                        "resource_kind": "compute",
                        "resource_id": str(rel_meta["parent_tainted_slot"]),
                        "op": "taint",
                        "fencing_token_before": p_t_tok,
                        "fencing_token_after": p_t_tok,
                        "decision": "deny",
                        "reason_code": "TAINTED_RECOVERY",
                    }
                )
        return res

    def restore_delegated_slot(
        self,
        slot_key: str,
        current_owner_cid: str,
        restore_parent_cid: str,
        *,
        fencing_token: Optional[int] = None,
        parent_snapshot: Optional[Mapping[str, Any]] = None,
        now_ns: Optional[int] = None,
        require_fencing_token: bool = False,
    ) -> Dict[str, Any]:
        norm_slot = try_normalize_slot_key(slot_key, default_node_id=self.default_node_id, config=self.config)
        clean_cid = str(current_owner_cid or "").strip()
        clean_parent = str(restore_parent_cid or "").strip()
        if norm_slot is None:
            return {"ok": False, "action": "unknown_slot", "reason": f"UNKNOWN_COMPUTE_SLOT: {slot_key!r}"}
        if not clean_cid or not clean_parent:
            return {"ok": False, "action": "invalid_owner_cid", "reason": "INVALID_OWNER_CID"}
        tok_ok, req_tok = _parse_fencing_token(fencing_token)
        if not tok_ok:
            return {"ok": False, "action": "invalid_fencing_token", "slot_key": norm_slot, "reason": "INVALID_FENCING_TOKEN"}
        if (fencing_token is not None or require_fencing_token) and req_tok <= 0:
            return {"ok": False, "action": "fencing_token_required", "slot_key": norm_slot, "reason": "FENCING_TOKEN_REQUIRED"}

        cur_ns = int(now_ns if now_ns is not None else time.time_ns())
        max_exp_ns = min(_SQLITE_INT64_MAX, cur_ns + int(MAX_TTL_SEC * 1_000_000_000))
        snap = dict(parent_snapshot) if isinstance(parent_snapshot, Mapping) else {}

        restore_meta: Dict[str, Any] = {"fencing_token_before": 0}

        def _do_restore(conn: sqlite3.Connection) -> Dict[str, Any]:
            self._ensure_tables_in_tx(conn)
            self._evict_expired_and_dead_in_tx(conn, cur_ns, target_slot=norm_slot)
            row = conn.execute(f"SELECT * FROM {self._slots_tbl} WHERE slot_key = ?", (norm_slot,)).fetchone()
            if row is None or str(row["health_state"]) != "HELD" or int(row["expires_ns"] or 0) <= cur_ns:
                return {"ok": False, "action": "not_held", "slot_key": norm_slot, "reason": "SLOT_NOT_HELD"}
            restore_meta["fencing_token_before"] = int(row["fencing_token"] or 0)
            r_owner = str(row["owner_cid"] or "")
            if r_owner != clean_cid:
                return {
                    "ok": False,
                    "action": "not_owner",
                    "slot_key": norm_slot,
                    "owner_cid": clean_cid,
                    "holder_cid": r_owner,
                    "reason": "NOT_SLOT_OWNER",
                }
            cur_tok = int(row["fencing_token"] or 0)
            if req_tok > 0 and cur_tok != req_tok:
                return {
                    "ok": False,
                    "action": "fencing_mismatch",
                    "slot_key": norm_slot,
                    "expected_fencing_token": cur_tok,
                    "provided_fencing_token": req_tok,
                    "reason": "FENCING_TOKEN_MISMATCH",
                }
            new_tok = self._next_fencing_token_in_tx(conn)
            new_ver = int(row["version"] or 0) + 1
            restored_mode = str(snap.get("mode") if "mode" in snap else (row["mode"] or "EXCLUSIVE")).strip().upper()
            if restored_mode not in ("EXCLUSIVE", "EXCLUSIVE_DRAIN"):
                restored_mode = "EXCLUSIVE"
            restored_parent_run = str(
                snap["parent_run_id"] if "parent_run_id" in snap else (row["parent_run_id"] or "")
            )
            restored_intent = str(
                snap["intent_summary"] if "intent_summary" in snap else (row["intent_summary"] or "")
            )
            raw_acq = snap.get("acquired_ns") if "acquired_ns" in snap else row["acquired_ns"]
            restored_acq_ns = int(raw_acq) if (raw_acq is not None and not isinstance(raw_acq, bool) and int(raw_acq) > 0) else int(row["acquired_ns"] or cur_ns)
            restored_acq_ns = min(cur_ns, max(0, restored_acq_ns))
            raw_exp = snap.get("expires_ns") if "expires_ns" in snap else row["expires_ns"]
            restored_exp_ns = int(raw_exp) if (raw_exp is not None and not isinstance(raw_exp, bool) and int(raw_exp) > 0) else int(row["expires_ns"] or cur_ns)
            if restored_exp_ns <= cur_ns:
                return {"ok": False, "action": "expired", "slot_key": norm_slot, "reason": "RESTORE_SNAPSHOT_EXPIRED"}
            _ok_sk, _sk_s, _ = _parse_nonneg_finite_sec(getattr(self.config, "max_clock_skew_sec", 0.0), "CLOCK_SKEW")
            if not _ok_sk:
                return {"ok": False, "action": "invalid_clock_skew", "slot_key": norm_slot, "reason": "INVALID_CLOCK_SKEW"}
            _sk_ns = _sec_to_ns_exact(_sk_s, ceil=True) if _sk_s > 0.0 else 0
            if _sk_ns > 0 and (restored_exp_ns - cur_ns) <= 2 * _sk_ns:
                return {"ok": False, "action": "skew_expired", "slot_key": norm_slot, "reason": "RESTORE_SNAPSHOT_BELOW_CLOCK_SKEW_FLOOR"}
            restored_exp_ns = min(restored_exp_ns, max_exp_ns)
            conn.execute(
                f"""
                UPDATE {self._slots_tbl}
                   SET mode = ?,
                       owner_cid = ?,
                       pid = 0,
                       parent_run_id = ?,
                       intent_summary = ?,
                       fencing_token = ?,
                       version = ?,
                       health_state = 'HELD',
                       taint_reason = '',
                       acquired_ns = ?,
                       heartbeat_ns = ?,
                       expires_ns = ?,
                       delegated_to_cid = ?
                 WHERE slot_key = ?
                """,
                (
                    restored_mode,
                    clean_parent,
                    restored_parent_run,
                    restored_intent,
                    new_tok,
                    new_ver,
                    restored_acq_ns,
                    cur_ns,
                    restored_exp_ns,
                    clean_cid,
                    norm_slot,
                ),
            )
            p_slot = str(row["parent_slot"] or "")
            if p_slot:
                conn.execute(
                    f"""
                    INSERT INTO {self._holders_tbl} (
                        parent_slot, child_slot, owner_cid, pid, fencing_token, acquired_ns, expires_ns
                    ) VALUES (?, ?, ?, 0, ?, ?, ?)
                    ON CONFLICT(parent_slot, child_slot) DO UPDATE SET
                        owner_cid = excluded.owner_cid,
                        pid = 0,
                        fencing_token = excluded.fencing_token,
                        acquired_ns = excluded.acquired_ns,
                        expires_ns = excluded.expires_ns
                    """,
                    (p_slot, norm_slot, clean_parent, new_tok, restored_acq_ns, restored_exp_ns),
                )
            if self._legacy_sync_fn is not None:
                self._legacy_sync_fn(
                    conn,
                    norm_slot,
                    {
                        "owner_cid": clean_parent,
                        "parent_run_id": restored_parent_run,
                        "intent_summary": restored_intent,
                        "acquired_ns": restored_acq_ns,
                        "expires_ns": restored_exp_ns,
                        "version": new_ver,
                        "fencing_token": new_tok,
                    },
                )
            return {
                "ok": True,
                "action": "restored_to_parent",
                "status": "HELD",
                "slot_key": norm_slot,
                "owner_cid": clean_parent,
                "delegated_to_cid": clean_cid,
                "fencing_token": new_tok,
                "version": new_ver,
                "health_state": "HELD",
            }

        res = self._run_with_retry(_do_restore)
        if os.environ.get("CONV_MESH_DIAG_CAPTURE", "0").strip().lower() in ("1", "true", "yes", "on"):
            tok_b = int(restore_meta.get("fencing_token_before") or 0)
            tok_a = int(res.get("fencing_token") or tok_b) if res.get("ok") else tok_b
            self._record_diag_event_safe(
                {
                    "actor_id": clean_parent,
                    "resource_kind": "compute",
                    "resource_id": norm_slot,
                    "op": "restore_delegated",
                    "fencing_token_before": tok_b,
                    "fencing_token_after": tok_a,
                    "decision": "allow" if res.get("ok") else "deny",
                    "reason_code": str(res.get("reason") or res.get("action") or "RESTORED").split(":", 1)[0][:48],
                }
            )
        return res

    def clear_tainted_slot(
        self,
        slot_key: str,
        owner_cid: str,
        *,
        health_check: Optional[HealthCheckResult] = None,
        now_ns: Optional[int] = None,
    ) -> Dict[str, Any]:
        norm_slot = try_normalize_slot_key(slot_key, default_node_id=self.default_node_id, config=self.config)
        clean_cid = str(owner_cid or "").strip()
        if norm_slot is None:
            return {"ok": False, "action": "unknown_slot", "reason": f"UNKNOWN_COMPUTE_SLOT: {slot_key!r}"}
        if not clean_cid:
            return {"ok": False, "action": "invalid_owner_cid", "reason": "INVALID_OWNER_CID"}

        cur_ns = int(now_ns if now_ns is not None else time.time_ns())
        persisted_base: Optional[float] = None
        persisted_tok = 0
        if health_check is None:
            def _read_taint_meta(conn: sqlite3.Connection) -> Tuple[int, Optional[float]]:
                r = conn.execute(f"SELECT * FROM {self._slots_tbl} WHERE slot_key = ?", (norm_slot,)).fetchone()
                if r is None:
                    return 0, None
                tok_v = int(r["fencing_token"] or 0)
                base_v: Optional[float] = None
                if "baseline_vram_mb" in r.keys() and r["baseline_vram_mb"] is not None:
                    try:
                        base_v = float(r["baseline_vram_mb"])
                    except (TypeError, ValueError):
                        base_v = None
                return tok_v, base_v
            persisted_tok, persisted_base = self._run_with_retry(_read_taint_meta)
        if health_check is not None:
            raw_hc = health_check
        else:
            try:
                raw_hc = self.health_provider.evaluate_slot_release_health(
                    norm_slot,
                    fencing_token=persisted_tok,
                    consume=True,
                    now_ns=cur_ns,
                    baseline_vram_mb=persisted_base,
                )
            except TypeError:
                raw_hc = self.health_provider.evaluate_slot_release_health(norm_slot, now_ns=cur_ns)
        eff_hc = _revalidate_health_check(raw_hc, checked_ns=cur_ns)
        if not eff_hc.clean:
            return {
                "ok": False,
                "action": "still_tainted",
                "slot_key": norm_slot,
                "health_state": "TAINTED_RECOVERY",
                "reason": eff_hc.reason,
            }

        clear_meta: Dict[str, Any] = {}

        def _do_clear(conn: sqlite3.Connection) -> Tuple[Dict[str, Any], List[str], List[Dict[str, Any]]]:
            clear_meta.clear()
            signaled: List[str] = []
            ev_records: List[Dict[str, Any]] = []
            self._call_evict_in_tx(
                conn,
                cur_ns,
                target_slot=norm_slot,
                health_probe=lambda: eff_hc,
                evicted_slots_out=signaled,
                evicted_records_out=ev_records,
            )
            row = conn.execute(f"SELECT * FROM {self._slots_tbl} WHERE slot_key = ?", (norm_slot,)).fetchone()
            cur_tok = int(row["fencing_token"] or 0) if row is not None else 0
            clear_meta["fencing_token"] = cur_tok
            if row is None or str(row["health_state"]) == "CLEAN_FREE":
                return {
                    "ok": True,
                    "action": "already_clean",
                    "slot_key": norm_slot,
                    "health_state": "CLEAN_FREE",
                }, signaled, ev_records
            if str(row["health_state"]) != "TAINTED_RECOVERY":
                return {
                    "ok": False,
                    "action": "slot_held",
                    "slot_key": norm_slot,
                    "health_state": str(row["health_state"]),
                    "reason": "CANNOT_CLEAR_ACTIVE_HELD_SLOT",
                }, signaled, ev_records
            active_children = conn.execute(
                f"SELECT COUNT(*) FROM {self._holders_tbl} WHERE parent_slot = ? AND expires_ns > ?",
                (norm_slot, cur_ns),
            ).fetchone()[0]
            if int(active_children or 0) > 0:
                return {
                    "ok": False,
                    "action": "children_active",
                    "slot_key": norm_slot,
                    "health_state": str(row["health_state"]),
                    "active_children": int(active_children),
                    "reason": "ACTIVE_CHILDREN_PRESENT",
                }, signaled, ev_records
            held_child_rows = conn.execute(
                f"SELECT slot_key FROM {self._slots_tbl} WHERE parent_slot = ? AND health_state = 'HELD' ORDER BY slot_key ASC",
                (norm_slot,),
            ).fetchall()
            if held_child_rows:
                return {
                    "ok": False,
                    "action": "children_active",
                    "slot_key": norm_slot,
                    "health_state": str(row["health_state"]),
                    "active_children": len(held_child_rows),
                    "reason": "ACTIVE_CHILDREN_PRESENT",
                }, signaled, ev_records
            tainted_child_rows = conn.execute(
                f"SELECT slot_key FROM {self._slots_tbl} WHERE parent_slot = ? AND health_state = 'TAINTED_RECOVERY' ORDER BY slot_key ASC",
                (norm_slot,),
            ).fetchall()
            if tainted_child_rows:
                return {
                    "ok": False,
                    "action": "children_tainted",
                    "slot_key": norm_slot,
                    "health_state": str(row["health_state"]),
                    "tainted_children": [str(r["slot_key"]) for r in tainted_child_rows],
                    "reason": "TAINTED_CHILDREN_PRESENT",
                }, signaled, ev_records
            new_ver = int(row["version"] or 0) + 1
            conn.execute(
                f"""
                UPDATE {self._slots_tbl}
                   SET mode = 'EXCLUSIVE',
                       owner_cid = '',
                       pid = 0,
                       parent_run_id = '',
                       intent_summary = '',
                       health_state = 'CLEAN_FREE',
                       taint_reason = '',
                       acquired_ns = 0,
                       heartbeat_ns = ?,
                       expires_ns = 0,
                       delegated_to_cid = '',
                       baseline_vram_mb = NULL,
                       version = ?
                 WHERE slot_key = ?
                """,
                (cur_ns, new_ver, norm_slot),
            )
            signaled.append(norm_slot)
            p_slot = str(row["parent_slot"] or "")
            if p_slot:
                p_row = conn.execute(f"SELECT * FROM {self._slots_tbl} WHERE slot_key = ?", (p_slot,)).fetchone()
                if (
                    p_row is not None
                    and str(p_row["health_state"]) == "TAINTED_RECOVERY"
                    and str(p_row["taint_reason"] or "").startswith("CHILD_TAINTED:")
                ):
                    p_active = conn.execute(
                        f"SELECT COUNT(*) FROM {self._holders_tbl} WHERE parent_slot = ? AND expires_ns > ?",
                        (p_slot, cur_ns),
                    ).fetchone()[0]
                    rem_tainted_rows = conn.execute(
                        f"SELECT slot_key, taint_reason FROM {self._slots_tbl} WHERE parent_slot = ? AND slot_key != ? AND health_state = 'TAINTED_RECOVERY' ORDER BY slot_key ASC",
                        (p_slot, norm_slot),
                    ).fetchall()
                    if int(p_active or 0) == 0 and not rem_tainted_rows:
                        p_tok = int(p_row["fencing_token"] or 0)
                        p_new_ver = int(p_row["version"] or 0) + 1
                        conn.execute(
                            f"""
                            UPDATE {self._slots_tbl}
                               SET mode = 'EXCLUSIVE',
                                   owner_cid = '',
                                   pid = 0,
                                   parent_run_id = '',
                                   intent_summary = '',
                                   health_state = 'CLEAN_FREE',
                                   taint_reason = '',
                                   acquired_ns = 0,
                                   heartbeat_ns = ?,
                                   expires_ns = 0,
                                   delegated_to_cid = '',
                                   baseline_vram_mb = NULL,
                                   version = ?
                             WHERE slot_key = ?
                            """,
                            (cur_ns, p_new_ver, p_slot),
                        )
                        if self._legacy_sync_fn is not None:
                            self._legacy_sync_fn(conn, p_slot, None)
                        signaled.append(p_slot)
                        clear_meta["cleared_parent_slot"] = p_slot
                        clear_meta["cleared_parent_token"] = p_tok
                    elif rem_tainted_rows:
                        rem_slot = str(rem_tainted_rows[0]["slot_key"] or "")
                        rem_reason = str(rem_tainted_rows[0]["taint_reason"] or "HEALTH_UNVERIFIED")
                        new_p_reason = f"CHILD_TAINTED:{rem_slot}:{rem_reason}"
                        if str(p_row["taint_reason"] or "") != new_p_reason:
                            p_new_ver = int(p_row["version"] or 0) + 1
                            conn.execute(
                                f"""
                                UPDATE {self._slots_tbl}
                                   SET taint_reason = ?,
                                       heartbeat_ns = ?,
                                       version = ?
                                 WHERE slot_key = ? AND health_state = 'TAINTED_RECOVERY'
                                """,
                                (new_p_reason, cur_ns, p_new_ver, p_slot),
                            )
            return {
                "ok": True,
                "action": "cleared",
                "slot_key": norm_slot,
                "cleared_by": clean_cid,
                "version": new_ver,
                "health_state": "CLEAN_FREE",
            }, signaled, ev_records

        res, signaled, ev_records = self._run_with_retry(_do_clear)
        if signaled:
            self._signal_win32_slot_events(signaled)
        if os.environ.get("CONV_MESH_DIAG_CAPTURE", "0").strip().lower() in ("1", "true", "yes", "on"):
            for ev_rec in ev_records:
                self._record_diag_event_safe(ev_rec)
            tok_c = int(clear_meta.get("fencing_token") or 0)
            self._record_diag_event_safe(
                {
                    "actor_id": clean_cid,
                    "resource_kind": "compute",
                    "resource_id": norm_slot,
                    "op": "clear_taint",
                    "fencing_token_before": tok_c,
                    "fencing_token_after": tok_c,
                    "decision": "allow" if res.get("ok") else "deny",
                    "reason_code": str(res.get("reason") or res.get("action") or "CLEARED").split(":", 1)[0][:48],
                }
            )
            p_cleared = str(clear_meta.get("cleared_parent_slot") or "")
            if res.get("ok") and p_cleared:
                p_tok_c = int(clear_meta.get("cleared_parent_token") or 0)
                self._record_diag_event_safe(
                    {
                        "actor_id": clean_cid,
                        "resource_kind": "compute",
                        "resource_id": p_cleared,
                        "op": "clear_taint",
                        "fencing_token_before": p_tok_c,
                        "fencing_token_after": p_tok_c,
                        "decision": "allow",
                        "reason_code": "CLEARED",
                    }
                )
        return res

    def claim_manifest(
        self,
        manifest_path: str,
        owner_cid: str,
        *,
        file_sha256: str = "",
        parent_run_id: str = "",
        root_conversation_id: str = "",
        intent_summary: str = "",
        ttl_sec: float = DEFAULT_MANIFEST_TTL_SEC,
        strict: bool = True,
        now_ns: Optional[int] = None,
        delegated_to_cid: Optional[str] = None,
        pid: Optional[int] = None,
        require_sha256: bool = False,
    ) -> SlotDecision:
        _ = strict
        rel_path = _normalize_canonical_rel_path(manifest_path, self.project_root)
        clean_cid = str(owner_cid or "").strip()
        if not clean_cid:
            return SlotDecision(
                allowed=False,
                decision="deny",
                resource_kind="manifest",
                resource_key=rel_path,
                mode="EXCLUSIVE",
                owner_cid="",
                is_hard_exclusive=True,
                reason="INVALID_OWNER_CID",
            )
        if not rel_path:
            return SlotDecision(
                allowed=False,
                decision="deny",
                resource_kind="manifest",
                resource_key="",
                mode="EXCLUSIVE",
                owner_cid=clean_cid,
                is_hard_exclusive=True,
                reason="EMPTY_RESOURCE_PATH",
            )
        if require_sha256 and not str(file_sha256 or "").strip():
            return SlotDecision(
                allowed=False,
                decision="deny",
                resource_kind="manifest",
                resource_key=rel_path,
                mode="EXCLUSIVE",
                owner_cid=clean_cid,
                is_hard_exclusive=True,
                reason="EMPTY_SHA256_REJECTED",
            )
        ttl_ok, eff_ttl_ns, ttl_err = _validate_ttl_ns(
            ttl_sec,
            max_clock_skew_sec=getattr(self.config, 'max_clock_skew_sec', 0.0),
            min_ttl_sec=getattr(self.config, 'min_ttl_sec', 0.0),
        )
        if not ttl_ok:
            return SlotDecision(
                allowed=False,
                decision="deny",
                resource_kind="manifest",
                resource_key=rel_path,
                mode="EXCLUSIVE",
                owner_cid=clean_cid,
                is_hard_exclusive=True,
                reason=ttl_err,
            )

        disk_target = _resolve_disk_target(manifest_path, rel_path, self.project_root, enforce_root=True)
        cur_ns = int(now_ns if now_ns is not None else time.time_ns())
        exp_ns = min(_SQLITE_INT64_MAX, cur_ns + eff_ttl_ns)
        wt_id = self.worktree_id
        eff_owner_pid = int(pid) if (pid is not None and not isinstance(pid, bool) and int(pid) > 0) else 0

        man_meta: Dict[str, Any] = {"fencing_token_before": 0}

        def _do_claim_manifest(conn: sqlite3.Connection) -> SlotDecision:
            self._ensure_tables_in_tx(conn)
            all_rows = conn.execute(
                "SELECT worktree_id, canonical_rel_path, owner_cid, owner_pid, expires_ns, fencing_token "
                "FROM file_leases WHERE expires_ns <= ? OR owner_pid > 0",
                (cur_ns,),
            ).fetchall()
            stale_keys: List[Tuple[str, str]] = []
            evicted_list: List[Dict[str, Any]] = []
            for r in all_rows:
                is_exp = int(r["expires_ns"] or 0) <= cur_ns
                r_pid = int(r["owner_pid"] or 0)
                is_dead_pid = r_pid > 0 and not self._is_pid_alive(r_pid)
                if is_exp or is_dead_pid:
                    stale_keys.append((str(r["worktree_id"]), str(r["canonical_rel_path"])))
                    evicted_list.append(
                        {
                            "actor_id": str(r["owner_cid"] or ""),
                            "resource_kind": "manifest",
                            "resource_id": str(r["canonical_rel_path"] or ""),
                            "op": "reap",
                            "fencing_token_before": int(r["fencing_token"] or 0),
                            "fencing_token_after": int(r["fencing_token"] or 0),
                            "decision": "allow",
                            "reason_code": "LEASE_EXPIRED_REAPED" if is_exp else "LEASE_DEAD_PID_REAPED",
                        }
                    )
            if stale_keys:
                man_meta["evicted_leases"] = evicted_list
                conn.executemany(
                    "DELETE FROM file_leases WHERE worktree_id = ? AND canonical_rel_path = ?",
                    stale_keys,
                )
            disk_sha = _compute_file_sha256(disk_target) if disk_target is not None else ""
            row = conn.execute(
                "SELECT * FROM file_leases WHERE worktree_id = ? AND canonical_rel_path = ?",
                (wt_id, rel_path),
            ).fetchone()
            row_owner = str(row["owner_cid"]) if row is not None else ""
            row_sha = str(row["file_sha256"]) if row is not None else ""
            row_ver = int(row["version"]) if row is not None else 0
            row_delegated = (
                str(row["delegated_to_cid"] or "").strip()
                if (row is not None and "delegated_to_cid" in row.keys())
                else ""
            )
            is_delegated_transferee = (
                bool(self._lineage_delegation_fn())
                and row is not None
                and row_owner != clean_cid
                and bool(row_delegated)
                and exact_cid_equal(row_delegated, clean_cid)
            )

            if file_sha256 and not disk_sha:
                msg = (
                    f"[CONV_MESH_OCC_MISSING] Target '{rel_path}' missing on disk "
                    f"(expected={file_sha256[:12]})."
                )
                return SlotDecision(
                    allowed=False,
                    decision="deny",
                    resource_kind="manifest",
                    resource_key=rel_path,
                    mode="EXCLUSIVE",
                    owner_cid=clean_cid,
                    holder_cid=row_owner,
                    holder_parent_run_id=str(row["parent_run_id"]) if row is not None else "",
                    holder_intent=str(row["intent_summary"]) if row is not None else "",
                    version=row_ver,
                    fencing_token=int(row["fencing_token"]) if row is not None else 0,
                    acquired_ns=int(row["acquired_ns"]) if row is not None else 0,
                    expires_ns=int(row["expires_ns"]) if row is not None else 0,
                    is_hard_exclusive=True,
                    reason=f"MVCC_OCC_FILE_MISSING: {msg}",
                    additional_context=msg,
                )

            occ_drift = False
            expected_occ_sha = file_sha256
            if file_sha256:
                if disk_sha and disk_sha != file_sha256:
                    occ_drift = True
                elif row is not None and row_sha and row_sha != file_sha256 and row_owner != clean_cid:
                    occ_drift = True
            elif is_delegated_transferee and row_sha:
                expected_occ_sha = row_sha
                if not disk_sha or disk_sha != row_sha:
                    occ_drift = True

            if occ_drift:
                msg = (
                    f"[CONV_MESH_OCC_DRIFT] '{rel_path}' changed "
                    f"(expected={expected_occ_sha[:12]}, disk={disk_sha[:12] or 'missing'}, holder={row_owner or 'external'})."
                )
                return SlotDecision(
                    allowed=False,
                    decision="deny",
                    resource_kind="manifest",
                    resource_key=rel_path,
                    mode="EXCLUSIVE",
                    owner_cid=clean_cid,
                    holder_cid=row_owner,
                    holder_parent_run_id=str(row["parent_run_id"]) if row is not None else "",
                    holder_intent=str(row["intent_summary"]) if row is not None else "",
                    version=row_ver,
                    fencing_token=int(row["fencing_token"]) if row is not None else 0,
                    acquired_ns=int(row["acquired_ns"]) if row is not None else 0,
                    expires_ns=int(row["expires_ns"]) if row is not None else 0,
                    is_hard_exclusive=True,
                    reason=f"MVCC_OCC_SHA256_DRIFT: {msg}",
                    additional_context=msg,
                )

            if row is not None and row_owner != clean_cid and not is_delegated_transferee:
                msg = (
                    f"[CONV_MESH_HARD_LOCK] Hard-exclusive manifest '{rel_path}' is "
                    f"actively leased by '{row_owner}'."
                )
                return SlotDecision(
                    allowed=False,
                    decision="deny",
                    resource_kind="manifest",
                    resource_key=rel_path,
                    mode="EXCLUSIVE",
                    owner_cid=clean_cid,
                    holder_cid=row_owner,
                    holder_parent_run_id=str(row["parent_run_id"]),
                    holder_intent=str(row["intent_summary"]),
                    version=row_ver,
                    fencing_token=int(row["fencing_token"]),
                    acquired_ns=int(row["acquired_ns"]),
                    expires_ns=int(row["expires_ns"]),
                    is_hard_exclusive=True,
                    reason=f"HARD_EXCLUSIVE_LEASE_CONFLICT: {msg}",
                    additional_context=msg,
                )

            delegated_from_cid = ""
            delegated_from_snapshot: Optional[Dict[str, Any]] = None
            if is_delegated_transferee and row is not None:
                delegated_from_cid = row_owner
                delegated_from_snapshot = {
                    "owner_cid": row_owner,
                    "parent_run_id": str(row["parent_run_id"] or ""),
                    "file_sha256": row_sha,
                    "intent_summary": str(row["intent_summary"] or ""),
                    "acquired_ns": int(row["acquired_ns"] or 0),
                    "expires_ns": int(row["expires_ns"] or 0),
                }

            new_ver = (row_ver + 1) if row is not None else 1
            pre_tok = int(row["fencing_token"] or 0) if row is not None else 0
            man_meta["fencing_token_before"] = pre_tok
            if row is not None and row_owner == clean_cid and not is_delegated_transferee and pre_tok > 0:
                new_tok = pre_tok
            else:
                new_tok = self._next_fencing_token_in_tx(conn)
            eff_sha = file_sha256 or disk_sha or row_sha
            clean_root = str(root_conversation_id or "").strip()
            inferred_parent = parent_run_id or (
                clean_root if (clean_root and not exact_cid_equal(clean_root, clean_cid)) else ""
            )
            eff_parent = inferred_parent or (str(row["parent_run_id"]) if row is not None else "")
            eff_intent = intent_summary or (str(row["intent_summary"]) if row is not None else "")
            eff_exp_ns = max(exp_ns, int(row["expires_ns"] or 0)) if row is not None else exp_ns
            delegation_on = bool(self._lineage_delegation_fn())
            if not delegation_on:
                eff_delegated = ""
            elif is_delegated_transferee:
                eff_delegated = str(delegated_to_cid).strip() if delegated_to_cid is not None else ""
            elif row is not None:
                eff_delegated = str(delegated_to_cid).strip() if delegated_to_cid is not None else row_delegated
            else:
                eff_delegated = str(delegated_to_cid or "").strip()

            if row is not None:
                conn.execute(
                    """
                    UPDATE file_leases
                       SET owner_cid = ?,
                           owner_pid = ?,
                           parent_run_id = ?,
                           file_sha256 = ?,
                           intent_summary = ?,
                           acquired_ns = ?,
                           expires_ns = ?,
                           version = ?,
                           fencing_token = ?,
                           last_edit_ns = ?,
                           delegated_to_cid = ?
                     WHERE worktree_id = ? AND canonical_rel_path = ?
                    """,
                    (
                        clean_cid,
                        eff_owner_pid,
                        eff_parent,
                        eff_sha,
                        eff_intent,
                        cur_ns,
                        eff_exp_ns,
                        new_ver,
                        new_tok,
                        cur_ns,
                        eff_delegated,
                        wt_id,
                        rel_path,
                    ),
                )
                reason = "LEASE_DELEGATED" if is_delegated_transferee else "LEASE_RENEWED"
            else:
                conn.execute(
                    """
                    INSERT INTO file_leases (
                        worktree_id, canonical_rel_path, owner_cid, owner_pid, parent_run_id, file_sha256,
                        intent_summary, acquired_ns, expires_ns, version, fencing_token, last_edit_ns, delegated_to_cid
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        wt_id,
                        rel_path,
                        clean_cid,
                        eff_owner_pid,
                        eff_parent,
                        eff_sha,
                        eff_intent,
                        cur_ns,
                        eff_exp_ns,
                        new_ver,
                        new_tok,
                        cur_ns,
                        eff_delegated,
                    ),
                )
                reason = "LEASE_ACQUIRED"

            return SlotDecision(
                allowed=True,
                decision="allow",
                resource_kind="manifest",
                resource_key=rel_path,
                mode="EXCLUSIVE",
                owner_cid=clean_cid,
                holder_cid=clean_cid,
                holder_parent_run_id=eff_parent,
                holder_intent=eff_intent,
                fencing_token=new_tok,
                version=new_ver,
                acquired_ns=cur_ns,
                expires_ns=eff_exp_ns,
                is_hard_exclusive=True,
                reason=reason,
                delegated_from_cid=delegated_from_cid,
                delegated_from_snapshot=delegated_from_snapshot,
            )

        dec_man = self._run_with_retry(_do_claim_manifest)
        if not dec_man.allowed:
            self._record_backend_metrics_safe(
                updates={"manifest_occ_blocks": 1.0},
                hotspot=(rel_path, 0, 1, 0),
            )
        diag_on = os.environ.get("CONV_MESH_DIAG_CAPTURE", "0").strip().lower() in ("1", "true", "yes", "on")
        if diag_on and man_meta.get("evicted_leases"):
            for ev_l in man_meta["evicted_leases"]:
                self._record_diag_event_safe(ev_l)
        if not dec_man.allowed or diag_on:
            tok_b = int(man_meta.get("fencing_token_before") or 0) if dec_man.allowed else int(dec_man.fencing_token or 0)
            self._record_diag_event_safe(
                {
                    "actor_id": clean_cid,
                    "resource_kind": "manifest",
                    "resource_id": rel_path,
                    "op": "claim",
                    "fencing_token_before": tok_b,
                    "fencing_token_after": int(dec_man.fencing_token or 0),
                    "decision": "allow" if dec_man.allowed else "deny",
                    "reason_code": str(dec_man.reason or "").split(":", 1)[0][:48],
                }
            )
        return dec_man

    def _record_diag_event_safe(self, payload: Mapping[str, Any]) -> None:
        try:
            from conv_mesh.diag import record_diag_event

            record_diag_event(self.db_path, "protocol_event", payload)
        except Exception:
            pass

    def _is_metrics_enabled(self) -> bool:
        env_mp = os.environ.get("CONV_MESH_METRICS_PROFILE", "").strip().lower()
        cfg_mp = (
            str(getattr(self.config, "metrics_profile", "minimal") or "minimal").strip().lower()
            if self.config is not None
            else "minimal"
        )
        return (env_mp or cfg_mp) != "off"

    def _metrics_db_key(self) -> str:
        fid = self._schema_file_id
        if fid is not None:
            return f"{self.db_path.as_posix().lower()}|{fid[0]}:{fid[1]}"
        return self.db_path.as_posix().lower()

    def _record_backend_metrics_in_tx_safe(
        self,
        conn: sqlite3.Connection,
        *,
        updates: Optional[Mapping[str, float]] = None,
        max_updates: Optional[Mapping[str, float]] = None,
        min_updates: Optional[Mapping[str, float]] = None,
        now_ns: Optional[int] = None,
    ) -> None:
        if not updates and not max_updates and not min_updates:
            return
        if not self._is_metrics_enabled():
            return
        try:
            from conv_mesh.metrics import record_counters_in_tx

            record_counters_in_tx(
                conn,
                updates or {},
                max_updates=max_updates,
                min_updates=min_updates,
                now_ns=now_ns,
                db_key=self._metrics_db_key(),
            )
        except Exception:
            pass

    def _record_backend_metrics_safe(
        self,
        *,
        updates: Optional[Mapping[str, float]] = None,
        max_updates: Optional[Mapping[str, float]] = None,
        min_updates: Optional[Mapping[str, float]] = None,
        hotspot: Optional[Tuple[str, int, int, int]] = None,
    ) -> None:
        if not updates and not max_updates and not min_updates and hotspot is None:
            return
        if not self._is_metrics_enabled():
            return
        try:
            from conv_mesh.metrics import record_counters_batch, record_hotspot

            if updates or max_updates or min_updates:
                record_counters_batch(
                    self.db_path,
                    updates or {},
                    max_updates=max_updates,
                    min_updates=min_updates,
                )
            if hotspot is not None:
                res_k, c_cnt, o_cnt, s_cnt = hotspot
                record_hotspot(self.db_path, res_k, collision=c_cnt, occ_block=o_cnt, symbol_overlap=s_cnt)
        except Exception:
            pass

    def restore_delegated_manifest(
        self,
        manifest_path: str,
        current_owner_cid: str,
        restore_parent_cid: str,
        *,
        fencing_token: Optional[int] = None,
        parent_snapshot: Optional[Mapping[str, Any]] = None,
        now_ns: Optional[int] = None,
        require_fencing_token: bool = False,
    ) -> Dict[str, Any]:
        rel_path = _normalize_canonical_rel_path(manifest_path, self.project_root)
        clean_cid = str(current_owner_cid or "").strip()
        clean_parent = str(restore_parent_cid or "").strip()
        if not rel_path or not clean_cid or not clean_parent:
            return {"ok": False, "action": "invalid_args", "reason": "INVALID_ARGS"}
        tok_ok, req_tok = _parse_fencing_token(fencing_token)
        if not tok_ok:
            return {"ok": False, "action": "invalid_fencing_token", "resource_key": rel_path, "reason": "INVALID_FENCING_TOKEN"}
        if (fencing_token is not None or require_fencing_token) and req_tok <= 0:
            return {"ok": False, "action": "fencing_token_required", "resource_key": rel_path, "reason": "FENCING_TOKEN_REQUIRED"}
        cur_ns = int(now_ns if now_ns is not None else time.time_ns())
        max_exp_ns = min(_SQLITE_INT64_MAX, cur_ns + int(MAX_TTL_SEC * 1_000_000_000))
        wt_id = self.worktree_id
        snap = dict(parent_snapshot) if isinstance(parent_snapshot, Mapping) else {}

        restore_man_meta: Dict[str, Any] = {"fencing_token_before": 0}

        def _do_restore_manifest(conn: sqlite3.Connection) -> Dict[str, Any]:
            self._ensure_tables_in_tx(conn)
            conn.execute("DELETE FROM file_leases WHERE expires_ns <= ?", (cur_ns,))
            row = conn.execute(
                "SELECT * FROM file_leases WHERE worktree_id = ? AND canonical_rel_path = ?",
                (wt_id, rel_path),
            ).fetchone()
            if row is None or int(row["expires_ns"] or 0) <= cur_ns:
                return {"ok": False, "action": "not_found", "resource_key": rel_path, "reason": "LEASE_NOT_FOUND"}
            restore_man_meta["fencing_token_before"] = int(row["fencing_token"] or 0)
            if str(row["owner_cid"] or "") != clean_cid:
                return {
                    "ok": False,
                    "action": "not_owner",
                    "resource_key": rel_path,
                    "holder_cid": str(row["owner_cid"] or ""),
                    "reason": "NOT_LEASE_OWNER",
                }
            cur_tok = int(row["fencing_token"] or 0)
            if req_tok > 0 and cur_tok != req_tok:
                return {
                    "ok": False,
                    "action": "fencing_mismatch",
                    "resource_key": rel_path,
                    "expected_fencing_token": cur_tok,
                    "provided_fencing_token": req_tok,
                    "reason": "FENCING_TOKEN_MISMATCH",
                }
            new_tok = self._next_fencing_token_in_tx(conn)
            new_ver = int(row["version"] or 0) + 1
            restored_parent_run = str(
                snap["parent_run_id"] if "parent_run_id" in snap else (row["parent_run_id"] or "")
            )
            restored_sha = str(snap["file_sha256"] if "file_sha256" in snap else (row["file_sha256"] or ""))
            restored_intent = str(
                snap["intent_summary"] if "intent_summary" in snap else (row["intent_summary"] or "")
            )
            raw_acq = snap.get("acquired_ns") if "acquired_ns" in snap else row["acquired_ns"]
            restored_acq_ns = int(raw_acq) if (raw_acq is not None and not isinstance(raw_acq, bool) and int(raw_acq) > 0) else int(row["acquired_ns"] or cur_ns)
            restored_acq_ns = min(cur_ns, max(0, restored_acq_ns))
            raw_exp = snap.get("expires_ns") if "expires_ns" in snap else row["expires_ns"]
            restored_exp_ns = int(raw_exp) if (raw_exp is not None and not isinstance(raw_exp, bool) and int(raw_exp) > 0) else int(row["expires_ns"] or cur_ns)
            if restored_exp_ns <= cur_ns:
                return {"ok": False, "action": "expired", "resource_key": rel_path, "reason": "RESTORE_SNAPSHOT_EXPIRED"}
            _ok_sk, _sk_s, _ = _parse_nonneg_finite_sec(getattr(self.config, "max_clock_skew_sec", 0.0), "CLOCK_SKEW")
            if not _ok_sk:
                return {"ok": False, "action": "invalid_clock_skew", "resource_key": rel_path, "reason": "INVALID_CLOCK_SKEW"}
            _sk_ns = _sec_to_ns_exact(_sk_s, ceil=True) if _sk_s > 0.0 else 0
            if _sk_ns > 0 and (restored_exp_ns - cur_ns) <= 2 * _sk_ns:
                return {"ok": False, "action": "skew_expired", "resource_key": rel_path, "reason": "RESTORE_SNAPSHOT_BELOW_CLOCK_SKEW_FLOOR"}
            restored_exp_ns = min(restored_exp_ns, max_exp_ns)
            conn.execute(
                """
                UPDATE file_leases
                   SET owner_cid = ?,
                       parent_run_id = ?,
                       file_sha256 = ?,
                       intent_summary = ?,
                       acquired_ns = ?,
                       expires_ns = ?,
                       version = ?,
                       fencing_token = ?,
                       last_edit_ns = ?,
                       delegated_to_cid = ?
                 WHERE worktree_id = ? AND canonical_rel_path = ?
                """,
                (
                    clean_parent,
                    restored_parent_run,
                    restored_sha,
                    restored_intent,
                    restored_acq_ns,
                    restored_exp_ns,
                    new_ver,
                    new_tok,
                    cur_ns,
                    clean_cid,
                    wt_id,
                    rel_path,
                ),
            )
            return {
                "ok": True,
                "action": "restored_to_parent",
                "resource_key": rel_path,
                "owner_cid": clean_parent,
                "delegated_to_cid": clean_cid,
                "fencing_token": new_tok,
                "version": new_ver,
            }

        res = self._run_with_retry(_do_restore_manifest)
        if os.environ.get("CONV_MESH_DIAG_CAPTURE", "0").strip().lower() in ("1", "true", "yes", "on"):
            tok_b = int(restore_man_meta.get("fencing_token_before") or 0)
            tok_a = int(res.get("fencing_token") or tok_b) if res.get("ok") else tok_b
            self._record_diag_event_safe(
                {
                    "actor_id": clean_parent,
                    "resource_kind": "manifest",
                    "resource_id": rel_path,
                    "op": "restore_delegated",
                    "fencing_token_before": tok_b,
                    "fencing_token_after": tok_a,
                    "decision": "allow" if res.get("ok") else "deny",
                    "reason_code": str(res.get("reason") or res.get("action") or "RESTORED").split(":", 1)[0][:48],
                }
            )
        return res

    def release_manifest(
        self,
        manifest_path: str,
        owner_cid: str,
        *,
        new_sha256: str = "",
        fencing_token: Optional[int] = None,
        worktree_id: Optional[str] = None,
        now_ns: Optional[int] = None,
        require_fencing_token: bool = False,
    ) -> Dict[str, Any]:
        rel_path = _normalize_canonical_rel_path(manifest_path, self.project_root)
        clean_cid = str(owner_cid or "").strip()
        if not clean_cid:
            return {"ok": False, "action": "invalid_owner_cid", "reason": "INVALID_OWNER_CID"}
        tok_ok, req_tok = _parse_fencing_token(fencing_token)
        eff_wt = str(worktree_id or "").strip()
        wt_id = eff_wt if eff_wt else self.worktree_id
        if not tok_ok:
            return {
                "ok": False,
                "action": "invalid_fencing_token",
                "reason": "INVALID_FENCING_TOKEN",
                "canonical_rel_path": rel_path,
                "worktree_id": wt_id,
            }
        if (fencing_token is not None or require_fencing_token) and req_tok <= 0:
            return {
                "ok": False,
                "action": "fencing_token_required",
                "reason": "FENCING_TOKEN_REQUIRED",
                "canonical_rel_path": rel_path,
                "worktree_id": wt_id,
                "provided_fencing_token": req_tok,
            }
        cur_ns = int(now_ns if now_ns is not None else time.time_ns())

        rel_man_meta: Dict[str, Any] = {"fencing_token": 0, "evicted_leases": []}

        def _do_rel_manifest(conn: sqlite3.Connection) -> Dict[str, Any]:
            self._ensure_tables_in_tx(conn)
            exp_rows = conn.execute(
                "SELECT canonical_rel_path, owner_cid, fencing_token FROM file_leases WHERE expires_ns <= ?",
                (cur_ns,),
            ).fetchall()
            if exp_rows:
                rel_man_meta["evicted_leases"] = [
                    {
                        "actor_id": str(r["owner_cid"] or ""),
                        "resource_kind": "manifest",
                        "resource_id": str(r["canonical_rel_path"] or ""),
                        "op": "reap",
                        "fencing_token_before": int(r["fencing_token"] or 0),
                        "fencing_token_after": int(r["fencing_token"] or 0),
                        "decision": "allow",
                        "reason_code": "LEASE_EXPIRED_REAPED",
                    }
                    for r in exp_rows
                ]
                conn.execute("DELETE FROM file_leases WHERE expires_ns <= ?", (cur_ns,))
            row = conn.execute(
                "SELECT * FROM file_leases WHERE worktree_id = ? AND canonical_rel_path = ?",
                (wt_id, rel_path),
            ).fetchone()
            if row is None:
                return {
                    "ok": True,
                    "action": "already_free",
                    "canonical_rel_path": rel_path,
                    "worktree_id": wt_id,
                    "owner_cid": clean_cid,
                }
            tok_r = int(row["fencing_token"] or 0)
            rel_man_meta["fencing_token"] = tok_r
            if str(row["owner_cid"]) != clean_cid:
                return {
                    "ok": False,
                    "action": "not_owner",
                    "canonical_rel_path": rel_path,
                    "worktree_id": wt_id,
                    "holder_cid": str(row["owner_cid"]),
                    "fencing_token": tok_r,
                }
            if (fencing_token is not None or require_fencing_token) and tok_r != req_tok:
                return {
                    "ok": False,
                    "action": "fencing_mismatch",
                    "reason": "FENCING_TOKEN_MISMATCH",
                    "canonical_rel_path": rel_path,
                    "worktree_id": wt_id,
                    "expected_fencing_token": tok_r,
                    "provided_fencing_token": req_tok,
                }
            conn.execute(
                "DELETE FROM file_leases WHERE worktree_id = ? AND canonical_rel_path = ?",
                (wt_id, rel_path),
            )
            return {
                "ok": True,
                "action": "released",
                "canonical_rel_path": rel_path,
                "worktree_id": wt_id,
                "owner_cid": clean_cid,
                "new_sha256": new_sha256,
                "fencing_token": tok_r,
            }

        res = self._run_with_retry(_do_rel_manifest)
        if os.environ.get("CONV_MESH_DIAG_CAPTURE", "0").strip().lower() in ("1", "true", "yes", "on"):
            for ev_l in rel_man_meta.get("evicted_leases", []):
                self._record_diag_event_safe(ev_l)
            tok_m = int(res.get("fencing_token") or rel_man_meta.get("fencing_token") or 0)
            self._record_diag_event_safe(
                {
                    "actor_id": clean_cid,
                    "resource_kind": "manifest",
                    "resource_id": rel_path,
                    "op": "release",
                    "fencing_token_before": tok_m,
                    "fencing_token_after": tok_m,
                    "decision": "allow" if res.get("ok") else "deny",
                    "reason_code": str(res.get("action") or "RELEASED").upper()[:48],
                }
            )
        return res

    def advisory_file_touch(
        self,
        file_path: str,
        owner_cid: str,
        *,
        parent_run_id: str = "",
        root_conversation_id: str = "",
        intent_summary: str = "",
        ttl_sec: float = DEFAULT_ADVISORY_FILE_TTL_SEC,
        release_prior: bool = True,
        now_ns: Optional[int] = None,
        pid: Optional[int] = None,
    ) -> SlotDecision:
        rel_path = _normalize_canonical_rel_path(file_path, self.project_root)
        clean_cid = str(owner_cid or "").strip()
        if not clean_cid:
            return SlotDecision(
                allowed=False,
                decision="deny",
                resource_kind="advisory_file",
                resource_key=rel_path,
                mode="EXCLUSIVE",
                owner_cid="",
                is_hard_exclusive=False,
                reason="INVALID_OWNER_CID",
            )
        if not rel_path:
            return SlotDecision(
                allowed=True,
                decision="allow",
                resource_kind="advisory_file",
                resource_key="",
                mode="EXCLUSIVE",
                owner_cid=clean_cid,
                is_hard_exclusive=False,
                reason="EMPTY_RESOURCE_PATH",
            )
        if _is_ephemeral_non_repo_path(file_path, self.project_root):
            return SlotDecision(
                allowed=True,
                decision="allow",
                resource_kind="advisory_file",
                resource_key=rel_path,
                mode="EXCLUSIVE",
                owner_cid=clean_cid,
                is_hard_exclusive=False,
                reason="EPHEMERAL_NON_REPO_PATH_SKIPPED",
            )
        ttl_ok, eff_ttl_ns, ttl_err = _validate_ttl_ns(
            ttl_sec,
            max_clock_skew_sec=getattr(self.config, 'max_clock_skew_sec', 0.0),
            min_ttl_sec=getattr(self.config, 'min_ttl_sec', 0.0),
        )
        if not ttl_ok:
            return SlotDecision(
                allowed=False,
                decision="deny",
                resource_kind="advisory_file",
                resource_key=rel_path,
                mode="EXCLUSIVE",
                owner_cid=clean_cid,
                is_hard_exclusive=False,
                reason=ttl_err,
            )

        manifests = self.config.effective_manifests if self.config is not None else DEFAULT_MANIFESTS
        clean_root = str(root_conversation_id or "").strip()
        eff_parent_adv = parent_run_id or (
            clean_root if (clean_root and not exact_cid_equal(clean_root, clean_cid)) else ""
        )
        if _is_hard_exclusive_manifest(rel_path, manifests):
            return self.claim_manifest(
                file_path,
                clean_cid,
                parent_run_id=eff_parent_adv,
                root_conversation_id=clean_root,
                intent_summary=intent_summary,
                ttl_sec=max(float(ttl_sec), self.config.manifest_ttl_sec if self.config is not None else DEFAULT_MANIFEST_TTL_SEC),
                now_ns=now_ns,
                pid=pid,
            )

        cur_ns = int(now_ns if now_ns is not None else time.time_ns())
        exp_ns = min(_SQLITE_INT64_MAX, cur_ns + eff_ttl_ns)
        disk_target = _resolve_disk_target(file_path, rel_path, self.project_root, enforce_root=True)
        disk_sha = _compute_file_sha256(disk_target) if disk_target is not None else ""
        wt_id = self.worktree_id
        adv_owner_pid = int(pid) if (pid is not None and not isinstance(pid, bool) and int(pid) > 0) else 0

        def _do_advisory_touch(conn: sqlite3.Connection) -> SlotDecision:
            self._ensure_tables_in_tx(conn)
            conn.execute("DELETE FROM file_leases WHERE expires_ns <= ? AND owner_pid = 0", (cur_ns,))
            pid_rows = conn.execute(
                "SELECT worktree_id, canonical_rel_path, owner_pid, expires_ns FROM file_leases WHERE owner_pid > 0"
            ).fetchall()
            stale_adv = [
                (str(r["worktree_id"]), str(r["canonical_rel_path"]))
                for r in pid_rows
                if int(r["expires_ns"] or 0) <= cur_ns
                or not self._is_pid_alive(int(r["owner_pid"] or 0))
            ]
            if stale_adv:
                conn.executemany(
                    "DELETE FROM file_leases WHERE worktree_id = ? AND canonical_rel_path = ?",
                    stale_adv,
                )
            row = conn.execute(
                "SELECT * FROM file_leases WHERE worktree_id = ? AND canonical_rel_path = ?",
                (wt_id, rel_path),
            ).fetchone()
            if row is not None and str(row["owner_cid"]) != clean_cid:
                row_owner = str(row["owner_cid"])
                notice = (
                    f"[CONV_MESH_COLLISION] Shared file '{rel_path}' is actively edited by "
                    f"'{row_owner}' (intent={row['intent_summary'] or 'unspecified'})."
                )
                return SlotDecision(
                    allowed=True,
                    decision="allow",
                    resource_kind="advisory_file",
                    resource_key=rel_path,
                    mode="EXCLUSIVE",
                    owner_cid=clean_cid,
                    holder_cid=row_owner,
                    holder_parent_run_id=str(row["parent_run_id"]),
                    holder_intent=str(row["intent_summary"]),
                    version=int(row["version"] or 0),
                    fencing_token=int(row["fencing_token"] or 0),
                    acquired_ns=int(row["acquired_ns"] or 0),
                    expires_ns=int(row["expires_ns"] or 0),
                    is_hard_exclusive=False,
                    shared_collision=True,
                    reason="SHARED_FILE_LEASE_COLLISION",
                    additional_context=notice,
                )

            new_ver = (int(row["version"]) + 1) if row is not None else 1
            new_tok = self._next_fencing_token_in_tx(conn)
            eff_exp_ns = max(int(row["expires_ns"] or 0), exp_ns) if row is not None else exp_ns
            if row is not None:
                conn.execute(
                    """
                    UPDATE file_leases
                       SET owner_pid = ?, parent_run_id = ?, file_sha256 = ?, intent_summary = ?,
                           acquired_ns = ?, expires_ns = MAX(expires_ns, ?), version = ?, fencing_token = ?, last_edit_ns = ?
                     WHERE worktree_id = ? AND canonical_rel_path = ?
                    """,
                    (adv_owner_pid, eff_parent_adv, disk_sha, intent_summary, cur_ns, exp_ns, new_ver, new_tok, cur_ns, wt_id, rel_path),
                )
            else:
                conn.execute(
                    """
                    INSERT INTO file_leases (
                        worktree_id, canonical_rel_path, owner_cid, owner_pid, parent_run_id, file_sha256,
                        intent_summary, acquired_ns, expires_ns, version, fencing_token, last_edit_ns
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        wt_id,
                        rel_path,
                        clean_cid,
                        adv_owner_pid,
                        eff_parent_adv,
                        disk_sha,
                        intent_summary,
                        cur_ns,
                        exp_ns,
                        new_ver,
                        new_tok,
                        cur_ns,
                    ),
                )
            if release_prior:
                prior_rows = conn.execute(
                    "SELECT canonical_rel_path FROM file_leases WHERE worktree_id = ? AND owner_cid = ? AND canonical_rel_path != ?",
                    (wt_id, clean_cid, rel_path),
                ).fetchall()
                to_del = [
                    str(pr["canonical_rel_path"] or "")
                    for pr in prior_rows
                    if str(pr["canonical_rel_path"] or "")
                    and not _is_hard_exclusive_manifest(str(pr["canonical_rel_path"] or ""), manifests)
                ]
                if to_del:
                    ph = ",".join("?" for _ in to_del)
                    conn.execute(
                        f"DELETE FROM file_leases WHERE worktree_id = ? AND owner_cid = ? AND canonical_rel_path IN ({ph})",
                        (wt_id, clean_cid, *to_del),
                    )
            return SlotDecision(
                allowed=True,
                decision="allow",
                resource_kind="advisory_file",
                resource_key=rel_path,
                mode="EXCLUSIVE",
                owner_cid=clean_cid,
                holder_cid=clean_cid,
                holder_parent_run_id=parent_run_id,
                holder_intent=intent_summary,
                fencing_token=new_tok,
                version=new_ver,
                acquired_ns=cur_ns,
                expires_ns=eff_exp_ns,
                is_hard_exclusive=False,
                reason="LEASE_RENEWED" if row is not None else "LEASE_ACQUIRED",
            )

        return self._run_with_retry(_do_advisory_touch)

    def release_advisory_file(
        self,
        file_path: str,
        owner_cid: str,
        *,
        release: bool = True,
        ttl_sec: float = DEFAULT_ADVISORY_FILE_TTL_SEC,
        now_ns: Optional[int] = None,
    ) -> Dict[str, Any]:
        rel_path = _normalize_canonical_rel_path(file_path, self.project_root)
        clean_cid = str(owner_cid or "").strip()
        if not clean_cid:
            return {"ok": False, "action": "invalid_owner_cid", "reason": "INVALID_OWNER_CID"}
        cur_ns = int(now_ns if now_ns is not None else time.time_ns())
        wt_id = self.worktree_id

        def _do_rel_advisory(conn: sqlite3.Connection) -> Dict[str, Any]:
            self._ensure_tables_in_tx(conn)
            conn.execute("DELETE FROM file_leases WHERE expires_ns <= ?", (cur_ns,))
            row = conn.execute(
                "SELECT * FROM file_leases WHERE worktree_id = ? AND canonical_rel_path = ?",
                (wt_id, rel_path),
            ).fetchone()
            if row is None:
                return {
                    "ok": True,
                    "action": "not_found",
                    "canonical_rel_path": rel_path,
                    "worktree_id": wt_id,
                    "owner_cid": clean_cid,
                }
            tok_r = int(row["fencing_token"] or 0)
            if str(row["owner_cid"]) != clean_cid:
                return {
                    "ok": False,
                    "action": "not_owner",
                    "canonical_rel_path": rel_path,
                    "worktree_id": wt_id,
                    "holder_cid": str(row["owner_cid"]),
                    "fencing_token": tok_r,
                }
            if release:
                conn.execute(
                    "DELETE FROM file_leases WHERE worktree_id = ? AND canonical_rel_path = ?",
                    (wt_id, rel_path),
                )
                return {
                    "ok": True,
                    "action": "released",
                    "canonical_rel_path": rel_path,
                    "worktree_id": wt_id,
                    "owner_cid": clean_cid,
                }
            ttl_ok, eff_ttl_ns, ttl_err = _validate_ttl_ns(
            ttl_sec,
            max_clock_skew_sec=getattr(self.config, 'max_clock_skew_sec', 0.0),
            min_ttl_sec=getattr(self.config, 'min_ttl_sec', 0.0),
        )
            if not ttl_ok:
                return {"ok": False, "action": "invalid_ttl", "reason": ttl_err}
            exp_ns = min(_SQLITE_INT64_MAX, cur_ns + eff_ttl_ns)
            eff_exp_ns = max(int(row["expires_ns"] or 0), exp_ns)
            conn.execute(
                "UPDATE file_leases SET expires_ns = MAX(expires_ns, ?), last_edit_ns = ? WHERE worktree_id = ? AND canonical_rel_path = ?",
                (exp_ns, cur_ns, wt_id, rel_path),
            )
            return {
                "ok": True,
                "action": "refreshed",
                "canonical_rel_path": rel_path,
                "worktree_id": wt_id,
                "owner_cid": clean_cid,
                "expires_ns": eff_exp_ns,
            }

        return self._run_with_retry(_do_rel_advisory)

    def get_slot_status(
        self,
        slot_key: Optional[str] = None,
        *,
        now_ns: Optional[int] = None,
    ) -> Dict[str, Any]:
        cur_ns = int(now_ns if now_ns is not None else time.time_ns())
        norm_target = (
            try_normalize_slot_key(slot_key, default_node_id=self.default_node_id, config=self.config)
            if slot_key
            else None
        )
        slots: List[Dict[str, Any]] = []
        holders: List[Dict[str, Any]] = []
        waiters: List[Dict[str, Any]] = []
        try:
            with self._connect_ro() as conn:
                if conn is None:
                    return {"ok": True, "now_ns": cur_ns, "slots": [], "holders": [], "waiters": [], "slot": None}
                tables = {str(r[0]) for r in conn.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall()}
                if self._slots_tbl in tables:
                    if norm_target:
                        rows = conn.execute(
                            f"SELECT * FROM {self._slots_tbl} WHERE slot_key = ?", (norm_target,)
                        ).fetchall()
                    else:
                        rows = conn.execute(f"SELECT * FROM {self._slots_tbl} ORDER BY slot_key ASC").fetchall()
                    slots = [dict(r) for r in rows]
                if self._holders_tbl in tables:
                    h_rows = conn.execute(
                        f"SELECT * FROM {self._holders_tbl} WHERE expires_ns > ? ORDER BY parent_slot, child_slot",
                        (cur_ns,),
                    ).fetchall()
                    holders = [dict(r) for r in h_rows]
                if self._waiters_tbl in tables:
                    w_rows = conn.execute(
                        f"SELECT * FROM {self._waiters_tbl} WHERE expires_ns > ? ORDER BY enqueued_ns ASC",
                        (cur_ns,),
                    ).fetchall()
                    waiters = [dict(r) for r in w_rows]
        except sqlite3.Error as exc:
            return {
                "ok": False,
                "error": "DB_READ_FAILED",
                "reason": f"DB_READ_FAILED:{type(exc).__name__}: {exc}",
                "now_ns": cur_ns,
                "slots": [],
                "holders": [],
                "waiters": [],
                "slot": None,
            }
        return {
            "ok": True,
            "now_ns": cur_ns,
            "slots": slots,
            "holders": holders,
            "waiters": waiters,
            "slot": slots[0] if (norm_target and slots) else None,
        }

    def ask_peer(
        self,
        from_cid: str,
        to_cid: str,
        question: str,
        *,
        topic_files: Sequence[str] = (),
        subject: str = "",
        ttl_sec: float = 3600.0,
        force: bool = False,
        now_ns: Optional[int] = None,
    ) -> Dict[str, Any]:
        ttl_ok, _eff_ttl_ns, ttl_err = _validate_ttl_ns(
            ttl_sec,
            max_clock_skew_sec=getattr(self.config, "max_clock_skew_sec", 0.0),
            min_ttl_sec=getattr(self.config, "min_ttl_sec", 0.0),
        )
        if not ttl_ok:
            return {"ok": False, "enabled": True, "reason": ttl_err}
        return _mailbox_ask_peer(
            from_cid=from_cid,
            to_cid=to_cid,
            question=question,
            topic_files=topic_files,
            subject=subject,
            ttl_sec=ttl_sec,
            force=force,
            db_path=self.db_path,
            project_root=self.project_root,
            now_ns=now_ns,
        )

    def answer_peer(
        self,
        msg_id: str,
        responder_cid: str,
        answer: str,
        *,
        now_ns: Optional[int] = None,
    ) -> Dict[str, Any]:
        return _mailbox_answer_peer(
            msg_id=msg_id,
            responder_cid=responder_cid,
            answer=answer,
            db_path=self.db_path,
            project_root=self.project_root,
            now_ns=now_ns,
        )

    def poll_inbox(
        self,
        cid: str,
        *,
        include_answered: bool = True,
        direction: str = "incoming",
        limit: int = 25,
        now_ns: Optional[int] = None,
    ) -> Dict[str, Any]:
        return _mailbox_poll_inbox(
            cid=cid,
            include_answered=include_answered,
            direction=direction,
            limit=limit,
            db_path=self.db_path,
            project_root=self.project_root,
            now_ns=now_ns,
        )

    def register_node_health(
        self,
        node_id: str,
        health_payload: Dict[str, Any],
        *,
        ttl_sec: float = 15.0,
        now_ns: Optional[int] = None,
    ) -> Dict[str, Any]:
        clean_node = str(node_id or "").strip().lower()
        if not clean_node:
            return {"ok": False, "reason": "INVALID_NODE_ID"}
        ttl_ok, eff_ttl_ns, ttl_err = _validate_ttl_ns(
            ttl_sec,
            max_clock_skew_sec=getattr(self.config, 'max_clock_skew_sec', 0.0),
            min_ttl_sec=getattr(self.config, 'min_ttl_sec', 0.0),
        )
        if not ttl_ok:
            return {"ok": False, "reason": ttl_err}
        cur_ns = int(now_ns if now_ns is not None else time.time_ns())
        exp_ns = min(_SQLITE_INT64_MAX, cur_ns + eff_ttl_ns)
        payload_json = json.dumps(health_payload or {}, sort_keys=True, ensure_ascii=True, allow_nan=False)

        def _do_reg_node(conn: sqlite3.Connection) -> None:
            conn.execute(
                f"""
                INSERT INTO {self._nodes_tbl} (node_id, payload_json, updated_ns, expires_ns)
                VALUES (?, ?, ?, ?)
                ON CONFLICT(node_id) DO UPDATE SET
                    payload_json = excluded.payload_json,
                    updated_ns = excluded.updated_ns,
                    expires_ns = excluded.expires_ns
                """,
                (clean_node, payload_json, cur_ns, exp_ns),
            )

        self._run_with_retry(_do_reg_node)
        return {"ok": True, "node_id": clean_node, "updated_ns": cur_ns, "expires_ns": exp_ns}

    def reap_expired(
        self,
        *,
        now_ns: Optional[int] = None,
        health_probe: Optional[Callable[[], HealthCheckResult]] = None,
    ) -> Dict[str, Any]:
        cur_ns = int(now_ns if now_ns is not None else time.time_ns())

        def _do_reap(conn: sqlite3.Connection) -> Tuple[Dict[str, Any], List[str], List[Dict[str, Any]]]:
            signaled: List[str] = []
            ev_records: List[Dict[str, Any]] = []
            ev = self._call_evict_in_tx(
                conn,
                cur_ns,
                health_probe=health_probe,
                evicted_slots_out=signaled,
                evicted_records_out=ev_records,
            )
            mb_cur = conn.execute(
                "DELETE FROM mesh_mailbox WHERE expires_ns > 0 AND expires_ns <= ?",
                (cur_ns,),
            )
            mb_ev = int(mb_cur.rowcount or 0)
            nd_cur = conn.execute(f"DELETE FROM {self._nodes_tbl} WHERE expires_ns <= ?", (cur_ns,))
            nd_ev = int(nd_cur.rowcount or 0)
            return {
                "ok": True,
                "now_ns": cur_ns,
                "slots_evicted": ev["slots_evicted"],
                "slots_tainted": ev["slots_tainted"],
                "waiters_evicted": ev["waiters_evicted"],
                "file_leases_evicted": ev["file_leases_evicted"],
                "mailbox_reaped": mb_ev,
                "nodes_reaped": nd_ev,
            }, signaled, ev_records

        res, signaled, ev_records = self._run_with_retry(_do_reap)
        if signaled:
            self._signal_win32_slot_events(signaled)
        if ev_records and os.environ.get("CONV_MESH_DIAG_CAPTURE", "0").strip().lower() in ("1", "true", "yes", "on"):
            for ev_rec in ev_records:
                self._record_diag_event_safe(ev_rec)
        return res

    def get_file_lease_owners(
        self,
        rel_paths: Sequence[str],
        *,
        now_ns: Optional[int] = None,
    ) -> Dict[str, str]:
        clean_rels = [str(r or "").strip() for r in rel_paths if str(r or "").strip()]
        if not clean_rels:
            return {}
        cur_ns = int(now_ns if now_ns is not None else time.time_ns())
        owners: Dict[str, str] = {}
        try:
            with self._connect_ro() as conn:
                if conn is None:
                    return owners
                placeholders = ",".join("?" for _ in clean_rels)
                rows = conn.execute(
                    f"SELECT canonical_rel_path, owner_cid FROM file_leases "
                    f"WHERE worktree_id = ? AND expires_ns > ? AND canonical_rel_path IN ({placeholders})",
                    [self.worktree_id, cur_ns, *clean_rels],
                ).fetchall()
                for r in rows:
                    owners[str(r["canonical_rel_path"] or "")] = str(r["owner_cid"] or "")
        except sqlite3.Error:
            pass
        return owners

    def status_snapshot(
        self,
        *,
        now_ns: Optional[int] = None,
    ) -> Dict[str, Any]:
        cur_ns = int(now_ns if now_ns is not None else time.time_ns())
        manifests = self.config.effective_manifests if self.config is not None else DEFAULT_MANIFESTS
        out: Dict[str, Any] = {
            "ok": True,
            "schema_version": 3,
            "worktree_id": self.worktree_id,
            "db_path": str(self.db_path).replace("\\", "/"),
            "now_ns": cur_ns,
            "slots": [],
            "slot_holders": [],
            "waiters": [],
            "nodes": [],
            "manifests": [],
            "advisory_files": [],
            "merge_queue": [],
            "mailbox_open_count": 0,
            "tainted_slots": [],
            "status": "NOMINAL",
        }
        try:
            with self._connect_ro() as conn:
                if conn is None:
                    return out
                tables = {str(r[0]) for r in conn.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall()}
                if self._slots_tbl in tables:
                    slots = [
                        dict(r) for r in conn.execute(f"SELECT * FROM {self._slots_tbl} ORDER BY slot_key ASC").fetchall()
                    ]
                    out["slots"] = slots
                    tainted = [s["slot_key"] for s in slots if str(s.get("health_state")) == "TAINTED_RECOVERY"]
                    out["tainted_slots"] = tainted
                    if tainted:
                        out["status"] = "DEGRADED"
                if self._holders_tbl in tables:
                    out["slot_holders"] = [
                        dict(r)
                        for r in conn.execute(
                            f"SELECT * FROM {self._holders_tbl} WHERE expires_ns > ? ORDER BY parent_slot, child_slot",
                            (cur_ns,),
                        ).fetchall()
                    ]
                if self._waiters_tbl in tables:
                    out["waiters"] = [
                        dict(r)
                        for r in conn.execute(
                            f"SELECT * FROM {self._waiters_tbl} WHERE expires_ns > ? ORDER BY enqueued_ns ASC",
                            (cur_ns,),
                        ).fetchall()
                    ]
                if self._nodes_tbl in tables:
                    n_rows = conn.execute(
                        f"SELECT node_id, payload_json, updated_ns, expires_ns FROM {self._nodes_tbl} WHERE expires_ns > ? ORDER BY node_id ASC",
                        (cur_ns,),
                    ).fetchall()
                    nodes: List[Dict[str, Any]] = []
                    for nr in n_rows:
                        try:
                            payload = json.loads(str(nr["payload_json"]))
                        except Exception:
                            payload = {}
                        nodes.append(
                            {
                                "node_id": str(nr["node_id"]),
                                "payload": payload,
                                "updated_ns": int(nr["updated_ns"]),
                                "expires_ns": int(nr["expires_ns"]),
                            }
                        )
                    out["nodes"] = nodes
                if "file_leases" in tables:
                    fl_rows = conn.execute(
                        "SELECT * FROM file_leases WHERE expires_ns > ? ORDER BY worktree_id ASC, canonical_rel_path ASC",
                        (cur_ns,),
                    ).fetchall()
                    for fr in fl_rows:
                        fd = dict(fr)
                        fd.setdefault("worktree_id", "main")
                        if _is_hard_exclusive_manifest(str(fd.get("canonical_rel_path", "")), manifests):
                            out["manifests"].append(fd)
                        else:
                            out["advisory_files"].append(fd)
                if self._mq_tbl in tables:
                    out["merge_queue"] = [
                        dict(r)
                        for r in conn.execute(
                            f"SELECT * FROM {self._mq_tbl} ORDER BY created_ns DESC LIMIT 50"
                        ).fetchall()
                    ]
                if "mesh_mailbox" in tables:
                    cnt = conn.execute(
                        "SELECT COUNT(*) FROM mesh_mailbox WHERE status = 'OPEN' AND (expires_ns = 0 OR expires_ns > ?)",
                        (cur_ns,),
                    ).fetchone()[0]
                    out["mailbox_open_count"] = int(cnt or 0)
        except sqlite3.Error as exc:
            out["ok"] = False
            out["status"] = "DB_READ_FAILED"
            out["error"] = "DB_READ_FAILED"
            out["reason"] = f"DB_READ_FAILED:{type(exc).__name__}: {exc}"
        return out


class SlotLeaseGuard:
    """Context manager acquiring a compute slot with background heartbeat and clean release."""

    def __init__(
        self,
        backend: Any,
        slot_key: str,
        owner_cid: str,
        *,
        mode: str = "EXCLUSIVE",
        pid: Optional[int] = None,
        parent_run_id: str = "",
        intent_summary: str = "",
        ttl_sec: float = DEFAULT_SLOT_TTL_SEC,
        heartbeat_sec: float = DEFAULT_HEARTBEAT_SEC,
        timeout_sec: float = 30.0,
        poll_interval_sec: float = 0.1,
        wait: bool = True,
        health_probe: Optional[Callable[[], HealthCheckResult]] = None,
        health_provider: Optional[HealthProvider] = None,
        inherited_slots_env_key: Optional[str] = None,
        raise_on_deny: bool = True,
        rpc_latency_sec: float = 0.0,
        strict_skew_heartbeat: bool = False,
        max_clock_skew_sec: Optional[float] = None,
    ) -> None:
        self.backend = backend
        def_node = str(getattr(backend, "default_node_id", DEFAULT_NODE_ID) or DEFAULT_NODE_ID)
        cfg = getattr(backend, "config", None)
        self.slot_key = try_normalize_slot_key(slot_key, default_node_id=def_node, config=cfg) or str(slot_key)
        self.owner_cid = str(owner_cid or "").strip()
        self.mode = str(mode or "EXCLUSIVE").strip().upper()
        self.pid = os.getpid() if pid is None else max(0, int(pid))
        self.parent_run_id = str(parent_run_id or "")
        self.intent_summary = str(intent_summary or "")
        ok_ttl_init, _, _ = _validate_ttl_ns(ttl_sec)
        self.ttl_sec: Any = float(ttl_sec) if ok_ttl_init else ttl_sec
        ok_hb_init, hb_s_init, _ = _parse_nonneg_finite_sec(heartbeat_sec, "HEARTBEAT")
        self.heartbeat_sec: Any = max(0.05, hb_s_init) if ok_hb_init else heartbeat_sec
        self.timeout_sec = float(timeout_sec)
        self.poll_interval_sec = float(poll_interval_sec)
        self.wait = bool(wait)
        self.health_probe = health_probe
        self.health_provider: Optional[HealthProvider] = (
            health_provider if health_provider is not None else getattr(backend, "health_provider", None)
        )
        self.inherited_slots_env_key = str(
            inherited_slots_env_key
            or getattr(backend, "inherited_slots_env_key", DEFAULT_INHERITED_SLOTS_ENV_KEY)
            or DEFAULT_INHERITED_SLOTS_ENV_KEY
        )
        self.raise_on_deny = bool(raise_on_deny)
        self.rpc_latency_sec = rpc_latency_sec
        self.strict_skew_heartbeat = bool(strict_skew_heartbeat)
        self._max_clock_skew_override: Any = max_clock_skew_sec

        self.decision: Any = None
        self.acquired: bool = False
        self.inherited: bool = False
        self.fencing_token: int = 0
        self.expires_ns: int = 0
        self.heartbeat_headroom_ok: bool = True
        self.heartbeat_headroom_margin_ns: int = 0
        self.release_health_check: Optional[HealthCheckResult] = None
        self.release_result: Optional[Dict[str, Any]] = None

        self._state_lock = threading.Lock()
        self._lease_lost: bool = False
        self._released: bool = False
        self._stop_event = threading.Event()
        self._hb_thread: Optional[threading.Thread] = None
        self._env_modified: bool = False
        self._tl_pushed: Optional[Tuple[str, int, str]] = None

    def child_env(self, base_env: Optional[Dict[str, str]] = None) -> Dict[str, str]:
        env = dict(os.environ if base_env is None else base_env)
        def_node = str(getattr(self.backend, "default_node_id", DEFAULT_NODE_ID) or DEFAULT_NODE_ID)
        cfg = getattr(self.backend, "config", None)
        cur = parse_inherited_slots_env(
            env.get(self.inherited_slots_env_key),
            default_node_id=def_node,
            config=cfg,
        )
        if self.acquired and self.fencing_token > 0:
            cur[self.slot_key] = self.fencing_token
            if self.owner_cid:
                env["CONV_MESH_PARENT_CID"] = self.owner_cid
        if cur:
            env[self.inherited_slots_env_key] = format_inherited_slots_env(cur)
        return env

    def _heartbeat_loop(self) -> None:
        if self.health_provider is not None:
            try:
                self.health_provider.ensure_worker_affinity()
            except Exception:
                pass
        ok_hb_w, hb_wait_s, _ = _parse_nonneg_finite_sec(self.heartbeat_sec, "HEARTBEAT")
        wait_interval = max(0.05, hb_wait_s) if ok_hb_w else 0.05
        while not self._stop_event.wait(wait_interval):
            try:
                try:
                    res = self.backend.heartbeat_slot(
                        self.slot_key,
                        self.owner_cid,
                        fencing_token=self.fencing_token,
                        pid=self.pid,
                        ttl_sec=self.ttl_sec,
                        require_fencing_token=(int(self.fencing_token or 0) > 0),
                    )
                except TypeError:
                    res = self.backend.heartbeat_slot(
                        self.slot_key,
                        self.owner_cid,
                        fencing_token=self.fencing_token,
                        pid=self.pid,
                        ttl_sec=self.ttl_sec,
                    )
                if not isinstance(res, dict) or not res.get("ok"):
                    with self._state_lock:
                        self._lease_lost = True
                        self.expires_ns = 0
                    break
                new_exp = res.get("expires_ns")
                if new_exp is not None and not isinstance(new_exp, bool) and int(new_exp) > 0:
                    with self._state_lock:
                        if not self._lease_lost and not self._released:
                            self.expires_ns = max(self.expires_ns, int(new_exp))
            except Exception:
                pass

    def _effective_skew_sec(self) -> Any:
        cfg = getattr(self.backend, "config", None)
        bk_raw = getattr(cfg, "max_clock_skew_sec", 0.0) if cfg is not None else 0.0
        ok_bk, bk_s, _ = _parse_nonneg_finite_sec(bk_raw, "CLOCK_SKEW")
        if not ok_bk:
            return bk_raw
        if self._max_clock_skew_override is None:
            return bk_s
        ok_ov, ov_s, _ = _parse_nonneg_finite_sec(self._max_clock_skew_override, "CLOCK_SKEW")
        if not ok_ov:
            return self._max_clock_skew_override
        return max(bk_s, ov_s)

    @property
    def safe_stop_ns(self) -> int:
        with self._state_lock:
            if not self.acquired or self._lease_lost or self._released or self.expires_ns <= 0:
                return 0
            exp_snap = self.expires_ns
        return compute_safe_stop_ns(exp_snap, self._effective_skew_sec())

    def remaining_safe_ns(self, now_ns: Optional[int] = None) -> int:
        if now_ns is not None:
            if isinstance(now_ns, bool) or not isinstance(now_ns, int) or now_ns <= 0:
                return 0
            cur_ns = now_ns
        else:
            cur_ns = time.time_ns()
        with self._state_lock:
            acq = self.acquired
            inh = self.inherited
            lost = self._lease_lost
            rel = self._released
            exp_snap = self.expires_ns
            tok_snap = self.fencing_token
        if not acq or lost or rel:
            return 0
        if inh:
            try:
                st_resp = self.backend.get_slot_status(self.slot_key)
                if not isinstance(st_resp, dict) or not st_resp.get("ok"):
                    return 0
                slot_row = st_resp.get("slot") or {}
                if (
                    str(slot_row.get("health_state") or "") != "HELD"
                    or tok_snap <= 0
                    or int(slot_row.get("fencing_token") or 0) != tok_snap
                ):
                    return 0
                exp_snap = int(slot_row.get("expires_ns") or 0)
            except Exception:
                return 0
        if exp_snap <= 0:
            return 0
        stop_ns = compute_safe_stop_ns(exp_snap, self._effective_skew_sec())
        if stop_ns <= 0:
            return 0
        return max(0, stop_ns - cur_ns)

    def is_within_safe_window(self, now_ns: Optional[int] = None) -> bool:
        return self.remaining_safe_ns(now_ns=now_ns) > 0

    def heartbeat_skew_headroom(self) -> Tuple[bool, int]:
        return check_heartbeat_skew_headroom(
            ttl_sec=self.ttl_sec,
            heartbeat_period_sec=self.heartbeat_sec,
            rpc_latency_sec=self.rpc_latency_sec,
            max_clock_skew_sec=self._effective_skew_sec(),
        )

    def __enter__(self) -> "SlotLeaseGuard":
        skew_enter = self._effective_skew_sec()
        hb_ok, hb_margin = self.heartbeat_skew_headroom()
        self.heartbeat_headroom_ok = hb_ok
        self.heartbeat_headroom_margin_ns = hb_margin
        if self.strict_skew_heartbeat and not hb_ok:
            raise ValueError(
                f"SlotLeaseGuard heartbeat/skew headroom violated: margin_ns={hb_margin} "
                f"(ttl_sec={self.ttl_sec}, heartbeat_sec={self.heartbeat_sec}, "
                f"rpc_latency_sec={self.rpc_latency_sec}, max_clock_skew_sec={skew_enter})"
            )
        eff_parent_run = self.parent_run_id
        if not eff_parent_run:
            tl_stack = getattr(_GUARD_THREAD_LOCAL, "stack", None)
            if tl_stack:
                def_node = str(getattr(self.backend, "default_node_id", DEFAULT_NODE_ID) or DEFAULT_NODE_ID)
                cfg = getattr(self.backend, "config", None)
                norm_self = try_normalize_slot_key(self.slot_key, default_node_id=def_node, config=cfg) or self.slot_key
                for s_key, _s_tok, s_owner in reversed(tl_stack):
                    if s_key == norm_self and s_owner:
                        eff_parent_run = s_owner
                        break
        if self.wait:
            dec = self.backend.wait_slot(
                self.slot_key,
                self.owner_cid,
                timeout_sec=self.timeout_sec,
                poll_interval_sec=self.poll_interval_sec,
                mode=self.mode,
                pid=self.pid,
                parent_run_id=eff_parent_run,
                intent_summary=self.intent_summary,
                ttl_sec=self.ttl_sec,
                health_probe=self.health_probe,
            )
        else:
            dec = self.backend.try_claim_slot(
                self.slot_key,
                self.owner_cid,
                mode=self.mode,
                pid=self.pid,
                parent_run_id=eff_parent_run,
                intent_summary=self.intent_summary,
                ttl_sec=self.ttl_sec,
                health_probe=self.health_probe,
            )
        self.decision = dec
        if not dec.allowed:
            if self.raise_on_deny:
                raise RuntimeError(f"Mesh slot '{self.slot_key}' denied: {dec.reason}")
            return self

        with self._state_lock:
            self.acquired = True
            self._lease_lost = False
            self._released = False
            self.fencing_token = int(dec.fencing_token or 0)
            self.expires_ns = int(getattr(dec, "expires_ns", 0) or 0)
            self.slot_key = dec.resource_key or self.slot_key
        if dec.reason == "INHERITED_PARENT_SLOT":
            with self._state_lock:
                self.inherited = True
            return self

        if self.fencing_token > 0:
            def_node = str(getattr(self.backend, "default_node_id", DEFAULT_NODE_ID) or DEFAULT_NODE_ID)
            cfg = getattr(self.backend, "config", None)
            with _INHERITED_ENV_LOCK:
                cur_inh = parse_inherited_slots_env(
                    os.environ.get(self.inherited_slots_env_key),
                    default_node_id=def_node,
                    config=cfg,
                )
                cur_inh[self.slot_key] = self.fencing_token
                os.environ[self.inherited_slots_env_key] = format_inherited_slots_env(cur_inh)
                self._env_modified = True
            tl_stack = getattr(_GUARD_THREAD_LOCAL, "stack", None)
            if tl_stack is None:
                tl_stack = []
                _GUARD_THREAD_LOCAL.stack = tl_stack
            entry = (self.slot_key, self.fencing_token, self.owner_cid)
            tl_stack.append(entry)
            self._tl_pushed = entry

        self._stop_event.clear()
        self._hb_thread = threading.Thread(
            target=self._heartbeat_loop,
            name=f"conv-mesh-hb-{self.slot_key}",
            daemon=True,
        )
        self._hb_thread.start()
        return self

    def __exit__(self, exc_type: Any, exc_val: Any, exc_tb: Any) -> bool:
        with self._state_lock:
            was_acquired = self.acquired
            was_inherited = self.inherited
            self._released = True
            self.acquired = False
            self.expires_ns = 0
        if not was_acquired or was_inherited:
            return False
        try:
            self._stop_event.set()
            if self._hb_thread is not None and self._hb_thread.is_alive():
                self._hb_thread.join(timeout=2.0)
        finally:
            if self._tl_pushed is not None:
                tl_stack = getattr(_GUARD_THREAD_LOCAL, "stack", None)
                if tl_stack:
                    try:
                        tl_stack.remove(self._tl_pushed)
                    except ValueError:
                        pass
                self._tl_pushed = None
            if self._env_modified:
                def_node = str(getattr(self.backend, "default_node_id", DEFAULT_NODE_ID) or DEFAULT_NODE_ID)
                cfg = getattr(self.backend, "config", None)
                with _INHERITED_ENV_LOCK:
                    cur_inh = parse_inherited_slots_env(
                        os.environ.get(self.inherited_slots_env_key),
                        default_node_id=def_node,
                        config=cfg,
                    )
                    if cur_inh.get(self.slot_key) == self.fencing_token:
                        cur_inh.pop(self.slot_key, None)
                        if cur_inh:
                            os.environ[self.inherited_slots_env_key] = format_inherited_slots_env(cur_inh)
                        else:
                            os.environ.pop(self.inherited_slots_env_key, None)
            hc: Optional[HealthCheckResult] = self.release_health_check
            force_taint = ""
            lazy_probe: Optional[Callable[..., Any]] = None
            if hc is None and self.health_probe is not None:
                lazy_probe = self.health_probe
            elif hc is None:
                try:
                    def_node = str(getattr(self.backend, "default_node_id", DEFAULT_NODE_ID) or DEFAULT_NODE_ID)
                    _n, short_slot = split_slot_key(self.slot_key, default_node_id=def_node)
                except ValueError:
                    short_slot = ""
                rel_gated_attr = getattr(self.backend, "release_health_gated_slots", None)
                if rel_gated_attr is not None:
                    gated = set(rel_gated_attr)
                else:
                    gated = set(getattr(self.backend, "health_gated_slots", frozenset()) or ())
                if short_slot in gated and self.health_provider is not None:
                    hp_ref = self.health_provider
                    s_key = self.slot_key

                    def _guard_lazy_probe(
                        *,
                        acquired_ns: int = 0,
                        fencing_token: int = 0,
                        consume: bool = False,
                        baseline_vram_mb: Optional[float] = None,
                    ) -> Any:
                        try:
                            return hp_ref.evaluate_slot_release_health(
                                s_key,
                                acquired_ns=acquired_ns,
                                fencing_token=fencing_token,
                                consume=consume,
                                baseline_vram_mb=baseline_vram_mb,
                            )
                        except TypeError:
                            try:
                                return hp_ref.evaluate_slot_release_health(
                                    s_key,
                                    acquired_ns=acquired_ns,
                                    fencing_token=fencing_token,
                                    consume=consume,
                                )
                            except TypeError:
                                return hp_ref.evaluate_slot_release_health(s_key)

                    lazy_probe = _guard_lazy_probe
            try:
                self.release_result = self.backend.release_slot(
                    self.slot_key,
                    self.owner_cid,
                    fencing_token=self.fencing_token,
                    health_check=hc,
                    health_probe=lazy_probe,
                    force_taint_reason=force_taint,
                    require_fencing_token=(int(self.fencing_token or 0) > 0),
                )
            except TypeError:
                if hc is None and lazy_probe is not None:
                    try:
                        hc = _invoke_health_probe(lazy_probe, fencing_token=self.fencing_token, consume=False)
                    except Exception as probe_exc:
                        force_taint = f"HEALTH_PROBE_EXCEPTION:{type(probe_exc).__name__}"
                        hc = HealthCheckResult(
                            clean=False,
                            state="TAINTED_RECOVERY",
                            vram_delta_mb=0.0,
                            ram_avail_mb=0.0,
                            isolation_viol=0,
                            reason=force_taint,
                            checked_ns=time.time_ns(),
                        )
                self.release_result = self.backend.release_slot(
                    self.slot_key,
                    self.owner_cid,
                    fencing_token=self.fencing_token,
                    health_check=hc,
                    force_taint_reason=force_taint,
                )
        return False
