"""Portable two-phase PreToolUse hook engine (< 5 ms in-proc, -S -O safe)."""

from __future__ import annotations

import os
import sys
import time
from pathlib import Path

TYPE_CHECKING = False
if TYPE_CHECKING:
    from typing import Any, Callable, Dict, List, Optional, Sequence, Set, Tuple
    from conv_mesh.config import ConvMeshConfig


class _LazyLock:
    __slots__ = ("_lock",)

    def __init__(self) -> None:
        self._lock: Any = None

    def __enter__(self) -> "_LazyLock":
        if self._lock is None and "threading" in sys.modules:
            self._lock = sys.modules["threading"].Lock()
        if self._lock is not None:
            self._lock.acquire()
        return self

    def __exit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
        if self._lock is not None:
            self._lock.release()


from conv_mesh.hooks.wire_adapter import (
    extract_intent_summary,
    is_command_tool,
    is_file_edit_tool,
    normalize_hook_input,
)
from conv_mesh.paths import (
    DEFAULT_MANIFEST_NAMES,
    _is_ephemeral_non_repo_path,
    _is_hard_exclusive_manifest,
    _normalize_canonical_rel_path,
    _validate_ttl_ns,
    is_plugin_root_path,
    plugin_data_dir,
    resolve_db_path,
    resolve_git_common_dir,
    resolve_workspace_root,
    resolve_workspace_root_optional,
)

_DEFAULT_MANIFESTS_EFF = (
    frozenset(m.lower() for m in DEFAULT_MANIFEST_NAMES)
    if sys.platform == "win32"
    else DEFAULT_MANIFEST_NAMES
)


class _DefaultHookConfig:
    __slots__ = (
        "trusted",
        "config_sha256",
        "health_provider",
        "policy_provider",
        "posttool_provider",
        "command_rules",
        "effective_manifests",
        "hooks_strict",
        "advisory_file_ttl_sec",
        "manifest_ttl_sec",
        "release_prior_advisory_on_next_edit",
        "auto_release_advisory_on_posttool",
        "symbol_advisory",
        "metrics_profile",
        "metrics_latency_ring_size",
        "db_path",
        "worktree_root",
        "transport_backend",
        "nats_url",
        "max_clock_skew_sec",
        "min_ttl_sec",
    )

    def __init__(self) -> None:
        self.trusted = False
        self.config_sha256 = ""
        self.health_provider = ""
        self.policy_provider = ""
        self.posttool_provider = ""
        self.command_rules = ()
        self.effective_manifests = _DEFAULT_MANIFESTS_EFF
        self.hooks_strict = True
        self.advisory_file_ttl_sec = 45.0
        self.manifest_ttl_sec = 120.0
        self.release_prior_advisory_on_next_edit = True
        self.auto_release_advisory_on_posttool = False
        self.symbol_advisory = False
        env_mp = os.environ.get("CONV_MESH_METRICS_PROFILE", "").strip().lower()
        self.metrics_profile = env_mp if env_mp in ("off", "minimal", "finops", "hardware", "full") else "minimal"
        self.metrics_latency_ring_size = 256
        self.db_path = os.environ.get("CONV_MESH_DB_PATH", "").strip()
        self.worktree_root = os.environ.get("CONV_MESH_WORKTREE_ROOT", "").strip()
        env_t = os.environ.get("CONV_MESH_TRANSPORT", "").strip().lower()
        self.transport_backend = env_t if env_t in ("sqlite", "nats") else "sqlite"
        self.nats_url = os.environ.get("CONV_MESH_NATS_URL", "").strip()
        self.max_clock_skew_sec = 0.0
        env_skew = os.environ.get("CONV_MESH_MAX_CLOCK_SKEW_SEC", "").strip()
        if env_skew:
            try:
                sk_v = float(env_skew)
                if sk_v == sk_v and abs(sk_v) != float("inf") and sk_v >= 0.0:
                    self.max_clock_skew_sec = sk_v
            except (TypeError, ValueError):
                pass
        self.min_ttl_sec = 0.0
        env_min_ttl = os.environ.get("CONV_MESH_MIN_TTL_SEC", "").strip()
        if env_min_ttl:
            try:
                mn_v = float(env_min_ttl)
                if mn_v == mn_v and abs(mn_v) != float("inf") and mn_v >= 0.0:
                    self.min_ttl_sec = mn_v
            except (TypeError, ValueError):
                pass


def _load_config_fast(eff_root: Path, *, force_full: bool = False) -> Any:
    if not force_full:
        if not (eff_root / ".conv_mesh.toml").is_file() and not (plugin_data_dir() / "trusted_repos.toml").is_file():
            return _DefaultHookConfig()
    from conv_mesh.config import load_config

    return load_config(eff_root)


def _ensure_full_config(eff_root: Path, eff_cfg: Any) -> Any:
    if isinstance(eff_cfg, _DefaultHookConfig):
        from conv_mesh.config import load_config

        return load_config(eff_root)
    return eff_cfg

_FALSE_ENV_VALUES = frozenset({"0", "false", "no", "off"})
_SQLITE_INT64_MAX = (1 << 63) - 1
_EPHEMERAL_MARKERS = (
    "/.gemini/antigravity/brain/",
    "/.gemini/antigravity/scratch/",
    "/.gemini/antigravity-ide/brain/",
    "/.gemini/antigravity-ide/scratch/",
)

_CACHE_LOCK = _LazyLock()
_BACKEND_CACHE: Dict[Tuple[str, str, str, str], Any] = {}
_PROVIDER_CACHE: Dict[Tuple[str, str], Any] = {}
_WS_CACHE: Dict[Tuple[str, str, Tuple[str, ...], str], Path] = {}
_WS_OPT_CACHE: Dict[Tuple[str, str, Tuple[str, ...], str, str, str], Optional[Path]] = {}
_GIT_CACHE: Dict[str, Any] = {}
_WT_ID_CACHE: Dict[str, str] = {}
_DB_CACHE: Dict[Tuple[str, str, str, str, bool], Path] = {}
_REL_CACHE: Dict[Tuple[str, str], str] = {}
_RESOLVED_PATH_CACHE: Dict[str, Path] = {}
_SCHEMA_READY_DBS: Set[str] = set()
_MEMO_MAX = 1024


def _fast_resolve_path(raw: Path | str) -> Path:
    if isinstance(raw, Path):
        s = str(raw)
        if raw.is_absolute() and ".." not in s and "~" not in s:
            return raw
    else:
        s = str(raw)
    with _CACHE_LOCK:
        hit = _RESOLVED_PATH_CACHE.get(s)
    if hit is not None:
        return hit
    p = Path(s)
    if p.is_absolute() and ".." not in s and "~" not in s:
        res = p
    else:
        res = p.expanduser().resolve()
    with _CACHE_LOCK:
        if len(_RESOLVED_PATH_CACHE) >= _MEMO_MAX:
            _RESOLVED_PATH_CACHE.clear()
        _RESOLVED_PATH_CACHE[s] = res
    return res


def is_lease_mesh_enabled() -> bool:
    raw = os.environ.get("CONV_MESH_ENABLE_LEASE_MESH", "1")
    return str(raw).strip().lower() not in _FALSE_ENV_VALUES


def is_active_wakeup_enabled() -> bool:
    raw = os.environ.get("CONV_MESH_ENABLE_ACTIVE_WAKEUP", "1")
    return str(raw).strip().lower() not in _FALSE_ENV_VALUES


def is_symbol_advisory_enabled(cfg: Any = None) -> bool:
    raw = os.environ.get("CONV_MESH_ENABLE_SYMBOL_ADVISORY", "").strip().lower()
    if raw:
        return raw in ("1", "true", "yes", "on")
    return bool(getattr(cfg, "symbol_advisory", False))


def _resolve_metrics_profile_fast(cfg: Any = None) -> str:
    env_raw = os.environ.get("CONV_MESH_METRICS_PROFILE", "").strip().lower()
    if env_raw in ("off", "minimal", "finops", "hardware", "full"):
        return env_raw
    cfg_raw = str(getattr(cfg, "metrics_profile", "minimal") or "minimal").strip().lower()
    return cfg_raw if cfg_raw in ("off", "minimal", "finops", "hardware", "full") else "minimal"


def _record_pretool_metrics_if_needed(
    db_path: Optional[Path],
    cfg: Any,
    result: Dict[str, Any],
    *,
    target_rel: str = "",
    elapsed_ms: float = 0.0,
) -> None:
    prof = _resolve_metrics_profile_fast(cfg)
    if prof == "off" or db_path is None:
        return
    add_ctx = str(result.get("additionalContext") or "")
    is_deny = str(result.get("decision") or "allow").strip().lower() != "allow"
    if not add_ctx and not is_deny and prof not in ("finops", "full"):
        return
    try:
        from conv_mesh.metrics import record_counters_batch, record_hotspot, record_latency_sample

        updates: Dict[str, float] = {}
        if prof in ("finops", "full"):
            updates["turns_observed"] = 1.0
        if add_ctx:
            updates["turns_with_context_mutation"] = 1.0
            updates["hook_ctx_chars_injected"] = float(len(add_ctx))
            if "[MESH_MAILBOX_OPEN]" in add_ctx:
                updates["mailbox_wakeups"] = 1.0
            if "[CONV_MESH_COLLISION]" in add_ctx:
                updates["advisory_collisions"] = 1.0
            if "[CONV_MESH_SYMBOL_OVERLAP]" in add_ctx:
                updates["symbol_overlaps"] = 1.0
            if "[CONV_MESH_SYMBOL_DISJOINT]" in add_ctx:
                updates["symbol_disjoints"] = 1.0
        if updates:
            record_counters_batch(db_path, updates)
        if target_rel and ("[CONV_MESH_COLLISION]" in add_ctx or "[CONV_MESH_SYMBOL_OVERLAP]" in add_ctx):
            record_hotspot(
                db_path,
                target_rel,
                collision=1 if "[CONV_MESH_COLLISION]" in add_ctx else 0,
                symbol_overlap=1 if "[CONV_MESH_SYMBOL_OVERLAP]" in add_ctx else 0,
            )
        if prof == "full" and elapsed_ms >= 0.0:
            ring_sz = int(getattr(cfg, "metrics_latency_ring_size", 256) or 256)
            record_latency_sample(db_path, "hook_pretool_ms", elapsed_ms, ring_size=ring_sz)
    except Exception:
        pass


def _is_full_diag_fast() -> bool:
    return os.environ.get("CONV_MESH_DIAG_CAPTURE", "0").strip().lower() in ("1", "true", "yes", "on")


def _record_pretool_diag_if_needed(
    db_path: Optional[Path],
    norm: Dict[str, Any],
    result: Dict[str, Any],
    *,
    target_rel: str = "",
    target_abs: Optional[Path] = None,
    elapsed_ms: float = 0.0,
) -> None:
    if db_path is None:
        return
    full_cap = _is_full_diag_fast()
    dec = str(result.get("decision") or "allow").strip().lower()
    add_ctx = str(result.get("additionalContext") or "")
    host_schema = str(norm.get("host_schema") or "generic")
    is_non_nominal = bool(
        dec != "allow"
        or "[CONV_MESH_SYMBOL_OVERLAP]" in add_ctx
        or "[CONV_MESH_OCC_" in add_ctx
        or "[CONV_MESH_HARD_LOCK]" in add_ctx
        or "[CONV_MESH_TAINTED]" in add_ctx
    )
    if not full_cap and not is_non_nominal:
        return
    try:
        from conv_mesh.diag import build_ast_topology_trace, extract_wire_key_type_skeleton, record_diag_event

        tool_name = str(norm.get("tool_name") or "")
        cat = "command" if is_command_tool(tool_name) else ("file_edit" if is_file_edit_tool(tool_name) else "other")
        if full_cap or host_schema == "generic" or dec != "allow":
            skel = extract_wire_key_type_skeleton(
                norm.get("raw_payload") or {},
                detected_host_schema=host_schema,
                hook_event=str(norm.get("hook_event") or "PreToolUse"),
                tool_category=cat,
            )
            record_diag_event(db_path, "wire_skeleton", skel, full_capture=full_cap)
        if target_abs is not None and ("[CONV_MESH_SYMBOL_OVERLAP]" in add_ctx or "[CONV_MESH_SYMBOL_DISJOINT]" in add_ctx):
            outcome = "OVERLAP" if "[CONV_MESH_SYMBOL_OVERLAP]" in add_ctx else "DISJOINT"
            trace = build_ast_topology_trace(
                target_abs,
                norm.get("tool_args") if isinstance(norm.get("tool_args"), dict) else {},
                advisory_outcome=outcome,
            )
            record_diag_event(db_path, "ast_topology", trace, full_capture=full_cap)
        reason_code = str(result.get("reason") or ("ALLOW" if dec == "allow" else "DENY")).split(":", 1)[0].strip()[:48]
        record_diag_event(
            db_path,
            "protocol_event",
            {
                "host_schema": host_schema,
                "actor_id": str(norm.get("conversation_id") or ""),
                "resource_kind": "file" if target_rel else "compute",
                "resource_id": target_rel or tool_name,
                "op": "advisory" if "[CONV_MESH_" in add_ctx else ("claim" if cat == "command" else "occ_check"),
                "decision": dec,
                "reason_code": reason_code or "ALLOW",
                "elapsed_ms": round(elapsed_ms, 3),
            },
            full_capture=full_cap,
        )
    except Exception:
        pass


_HEX_CHARS = frozenset("0123456789abcdef")
_UUID_HYPHEN_POS = (8, 13, 18, 23)


def _is_full_uuid_fast(s: str) -> bool:
    if len(s) != 36:
        return False
    for idx, ch in enumerate(s):
        if idx in _UUID_HYPHEN_POS:
            if ch != "-":
                return False
        elif ch not in _HEX_CHARS:
            return False
    return True


def _is_uuid_prefix_fast(s: str) -> bool:
    if len(s) < 8:
        return False
    for idx, ch in enumerate(s):
        if idx < 8:
            if ch not in _HEX_CHARS:
                return False
        elif ch not in _HEX_CHARS and ch != "-":
            return False
    return True


def _exact_cid_equal_fast(cid_a: str, cid_b: str) -> bool:
    a = str(cid_a or "").strip()
    b = str(cid_b or "").strip()
    if not a or not b:
        return False
    if a == b:
        return True
    al = a.lower()
    bl = b.lower()
    if al != bl:
        return False
    return _is_full_uuid_fast(al) or _is_uuid_prefix_fast(al)


def _canonical_cid_token_fast(cid: str) -> str:
    raw = str(cid or "").strip()
    if not raw:
        return ""
    low = raw.lower()
    if _is_full_uuid_fast(low) or _is_uuid_prefix_fast(low):
        return low
    return raw


def _canonical_mailbox_recipient_key(to_cid: str, caller_cid: str) -> str:
    raw_to = str(to_cid or "").strip()
    raw_caller = str(caller_cid or "").strip()
    if raw_to not in ("", "*") and _cids_match_fast(raw_to, raw_caller):
        return _canonical_cid_token_fast(raw_to)
    return _canonical_cid_token_fast(raw_caller)


def _cids_match_fast(cid_a: str, cid_b: str) -> bool:
    a = str(cid_a or "").strip()
    b = str(cid_b or "").strip()
    if not a or not b:
        return False
    if a == b:
        return True
    al = a.lower()
    bl = b.lower()
    a_full = _is_full_uuid_fast(al)
    b_full = _is_full_uuid_fast(bl)
    a_pref = _is_uuid_prefix_fast(al)
    b_pref = _is_uuid_prefix_fast(bl)
    if al == bl and (a_full or a_pref):
        return True
    if a_full and b_pref and al.startswith(bl):
        return True
    if b_full and a_pref and bl.startswith(al):
        return True
    return False


def _to_sqlite_ro_uri(db_path: Path) -> str:
    raw = str(db_path).replace("\\", "/")
    if not raw.startswith("/"):
        raw = "/" + raw
    encoded = raw.replace("%", "%25").replace("#", "%23").replace("?", "%3F").replace(" ", "%20")
    return f"file:{encoded}?mode=ro"


def _unlink_mailbox_sidecar_quiet(
    db_path: Optional[Path],
    *,
    expected_mtime_ns: Optional[int] = None,
) -> None:
    if db_path is None:
        return
    try:
        sidecar = Path(f"{db_path}.mailbox_open")
        if expected_mtime_ns is not None:
            st = os.stat(str(sidecar))
            if int(st.st_mtime_ns) != int(expected_mtime_ns):
                return
        if sidecar.exists():
            sidecar.unlink()
    except OSError:
        pass


def _format_mailbox_wakeup_advisory(unread: Sequence[Dict[str, Any]], *, root_cid: str = "") -> str:
    if not unread:
        return ""
    total = len(unread)
    items: List[str] = []
    any_via_root = False
    for row in unread[:3]:
        mid = str(row.get("msg_id") or "")
        fcid = str(row.get("from_cid") or "")[:8]
        subj = str(row.get("subject") or "").strip()
        if row.get("via_root"):
            any_via_root = True
        preview = f" ({subj[:48]})" if subj else ""
        items.append(f"{mid} from {fcid}{preview}")
    extra = f" (+{total - 3} more)" if total > 3 else ""
    summary = ", ".join(items)
    clean_root = str(root_cid or "").strip()
    if any_via_root and clean_root:
        text = (
            f"[MESH_MAILBOX_OPEN root={clean_root[:8]}] {total} unread ask(s): "
            f"{summary}{extra}; call mesh_poll_inbox(cid={clean_root})"
        )
    else:
        text = f"[MESH_MAILBOX_OPEN] {total} unread ask(s): {summary}{extra}; call mesh_poll_inbox"
    return text.encode("ascii", errors="ignore").decode("ascii")[:512]


def _extract_unread_mailbox_from_conn(
    conn: Any,
    cid: str,
    cur_ns: int,
    *,
    db_path: Optional[Path] = None,
    allow_sidecar_unlink: bool = False,
    sidecar_mtime_ns: Optional[int] = None,
    root_cid: str = "",
) -> Tuple[List[Dict[str, Any]], bool]:
    _ = (db_path, allow_sidecar_unlink, sidecar_mtime_ns)
    clean_cid = str(cid or "").strip()
    if not clean_cid:
        return [], False
    clean_root = str(root_cid or "").strip()
    has_distinct_root = bool(clean_root and not _cids_match_fast(clean_root, clean_cid))
    try:
        rows = conn.execute(
            """
            SELECT msg_id, from_cid, to_cid, subject
              FROM mesh_mailbox
             WHERE status = 'OPEN'
               AND (expires_ns = 0 OR expires_ns > ?)
             ORDER BY created_ns ASC, msg_id ASC
            """,
            (cur_ns,),
        ).fetchall()
    except Exception:
        return [], False

    if not rows:
        return [], True

    candidates: List[Dict[str, Any]] = []
    for r in rows:
        mid = str(r[0] or "").strip()
        from_c = str(r[1] or "").strip()
        to_c = str(r[2] or "").strip()
        subj = str(r[3] or "").strip()
        if not mid:
            continue
        direct_target = to_c in ("", "*") or _cids_match_fast(to_c, clean_cid)
        root_target = (
            has_distinct_root
            and to_c not in ("", "*")
            and _cids_match_fast(to_c, clean_root)
            and not _cids_match_fast(from_c, clean_cid)
        )
        if not direct_target and not root_target:
            continue
        if to_c in ("", "*") and (
            _cids_match_fast(from_c, clean_cid)
            or (has_distinct_root and _cids_match_fast(from_c, clean_root))
        ):
            continue
        candidates.append(
            {
                "msg_id": mid,
                "from_cid": from_c,
                "to_cid": to_c,
                "subject": subj,
                "via_root": bool(root_target and not direct_target),
            }
        )

    if not candidates:
        return [], False

    canon_key_by_mid = {
        c["msg_id"]: _canonical_mailbox_recipient_key(c["to_cid"], clean_cid)
        for c in candidates
    }
    delivered_ids: Set[str] = set()
    try:
        cand_ids = [c["msg_id"] for c in candidates]
        for off in range(0, len(cand_ids), 500):
            chunk = cand_ids[off : off + 500]
            placeholders = ",".join("?" for _ in chunk)
            d_rows = conn.execute(
                f"SELECT msg_id, recipient_cid FROM mesh_mailbox_deliveries WHERE msg_id IN ({placeholders})",
                tuple(chunk),
            ).fetchall()
            for dr in d_rows:
                d_mid = str(dr[0] or "").strip()
                d_rcp = str(dr[1] or "").strip()
                if not d_mid or not d_rcp:
                    continue
                expected_key = canon_key_by_mid.get(d_mid, "")
                if (expected_key and _exact_cid_equal_fast(d_rcp, expected_key)) or _exact_cid_equal_fast(d_rcp, clean_cid):
                    delivered_ids.add(d_mid)
    except Exception:
        delivered_ids = set()

    return [c for c in candidates if c["msg_id"] not in delivered_ids], False


def _mark_mailbox_delivered_in_tx(conn: Any, unread_rows: Sequence[Any], cid: str, cur_ns: int) -> List[str]:
    clean_caller = _canonical_cid_token_fast(cid)
    if not clean_caller or not unread_rows:
        return []
    conn.execute(
        """
        CREATE TABLE IF NOT EXISTS mesh_mailbox_deliveries (
            msg_id TEXT NOT NULL,
            recipient_cid TEXT NOT NULL,
            delivered_ns INTEGER NOT NULL,
            PRIMARY KEY (msg_id, recipient_cid)
        )
        """
    )
    conn.execute(
        "CREATE INDEX IF NOT EXISTS idx_mesh_mailbox_deliveries_rcp ON mesh_mailbox_deliveries(recipient_cid)"
    )
    claimed_ids: List[str] = []
    for item in unread_rows:
        if isinstance(item, dict):
            mid = str(item.get("msg_id") or "").strip()
            rcp_key = _canonical_mailbox_recipient_key(str(item.get("to_cid") or ""), cid)
        else:
            mid = str(item or "").strip()
            rcp_key = clean_caller
        if not mid or not rcp_key:
            continue
        cur = conn.execute(
            """
            INSERT OR IGNORE INTO mesh_mailbox_deliveries (msg_id, recipient_cid, delivered_ns)
            VALUES (?, ?, ?)
            """,
            (mid, rcp_key, cur_ns),
        )
        if int(getattr(cur, "rowcount", 0) or 0) == 1:
            claimed_ids.append(mid)
    return claimed_ids


def _check_unread_mailbox_hint_fast(
    db_path: Optional[Path],
    cid: str,
    *,
    require_sidecar: bool = True,
    root_cid: str = "",
) -> str:
    clean_cid = str(cid or "").strip()
    if db_path is None or not clean_cid:
        return ""
    sidecar_str = f"{db_path}.mailbox_open"
    before_mtime_ns: Optional[int] = None
    try:
        before_mtime_ns = int(os.stat(sidecar_str).st_mtime_ns)
    except OSError:
        if require_sidecar:
            return ""
    if not os.path.isfile(str(db_path)):
        return ""
    import sqlite3

    cur_ns = time.time_ns()
    unread: List[Dict[str, Any]] = []
    saw_zero_open = False
    ro_conn: Optional[sqlite3.Connection] = None
    try:
        ro_conn = sqlite3.connect(_to_sqlite_ro_uri(db_path), uri=True, timeout=1.0)
        unread, saw_zero_open = _extract_unread_mailbox_from_conn(
            ro_conn,
            clean_cid,
            cur_ns,
            db_path=db_path,
            root_cid=root_cid,
        )
    except Exception:
        return ""
    finally:
        if ro_conn is not None:
            try:
                ro_conn.close()
            except Exception:
                pass

    if saw_zero_open and before_mtime_ns is not None:
        heal_conn: Optional[sqlite3.Connection] = None
        should_unlink = False
        try:
            heal_conn = sqlite3.connect(str(db_path), timeout=1.0, isolation_level=None)
            heal_conn.execute("PRAGMA busy_timeout=1000;")
            heal_conn.execute("BEGIN IMMEDIATE")
            rem = int(
                heal_conn.execute(
                    "SELECT COUNT(*) FROM mesh_mailbox WHERE status = 'OPEN' AND (expires_ns = 0 OR expires_ns > ?)",
                    (time.time_ns(),),
                ).fetchone()[0]
                or 0
            )
            should_unlink = rem == 0
            heal_conn.execute("COMMIT")
        except Exception:
            should_unlink = False
            if heal_conn is not None and heal_conn.in_transaction:
                try:
                    heal_conn.execute("ROLLBACK")
                except Exception:
                    pass
        finally:
            if heal_conn is not None:
                try:
                    heal_conn.close()
                except Exception:
                    pass
        if should_unlink:
            _unlink_mailbox_sidecar_quiet(db_path, expected_mtime_ns=before_mtime_ns)
        return ""

    if not unread:
        return ""

    rw_conn: Optional[sqlite3.Connection] = None
    delivered_ok = False
    rw_saw_zero_open = False
    claimed_ids: List[str] = []
    claimed_rows: List[Dict[str, Any]] = []
    try:
        rw_conn = sqlite3.connect(str(db_path), timeout=2.0, isolation_level=None)
        rw_conn.execute("PRAGMA busy_timeout=2000;")
        rw_conn.execute("BEGIN IMMEDIATE")
        tx_ns = time.time_ns()
        rw_unread, rw_saw_zero_open = _extract_unread_mailbox_from_conn(
            rw_conn,
            clean_cid,
            tx_ns,
            db_path=db_path,
            root_cid=root_cid,
        )
        batch_rows = rw_unread[:3]
        if batch_rows:
            claimed_ids = _mark_mailbox_delivered_in_tx(rw_conn, batch_rows, clean_cid, tx_ns)
            claimed_set = set(claimed_ids)
            claimed_rows = [m for m in batch_rows if m["msg_id"] in claimed_set]
        rw_conn.execute("COMMIT")
        delivered_ok = True
    except Exception:
        delivered_ok = False
        rw_saw_zero_open = False
        claimed_ids = []
        claimed_rows = []
        if rw_conn is not None and rw_conn.in_transaction:
            try:
                rw_conn.execute("ROLLBACK")
            except Exception:
                pass
    finally:
        if rw_conn is not None:
            try:
                rw_conn.close()
            except Exception:
                pass
    if delivered_ok and rw_saw_zero_open and before_mtime_ns is not None:
        _unlink_mailbox_sidecar_quiet(db_path, expected_mtime_ns=before_mtime_ns)
    if not delivered_ok or not claimed_ids:
        return ""
    if os.environ.get("CONV_MESH_DIAG_CAPTURE", "0").strip().lower() in ("1", "true", "yes", "on"):
        try:
            from conv_mesh.diag import record_diag_event

            record_diag_event(
                db_path,
                "protocol_event",
                {
                    "actor_id": clean_cid,
                    "resource_kind": "mailbox",
                    "resource_id": str(claimed_ids[0]),
                    "op": "mailbox_wakeup",
                    "batch_count": len(claimed_ids),
                    "decision": "allow",
                    "reason_code": "MAILBOX_WAKEUP_DELIVERED",
                },
            )
        except Exception:
            pass
    return _format_mailbox_wakeup_advisory(claimed_rows, root_cid=root_cid)


def _finalize_allow_result(
    pre_ctx_parts: Sequence[str],
    extra_parts: Sequence[str] = (),
    *,
    db_path: Optional[Path] = None,
    cid: str = "",
    root_cid: str = "",
    active_wakeup: bool = False,
    already_checked_mailbox: bool = False,
    require_sidecar: bool = True,
) -> Dict[str, Any]:
    parts: List[str] = []
    if pre_ctx_parts:
        parts.extend(str(p) for p in pre_ctx_parts if str(p or "").strip())
    if extra_parts:
        parts.extend(str(p) for p in extra_parts if str(p or "").strip())
    if active_wakeup and not already_checked_mailbox and db_path is not None and cid:
        hint = _check_unread_mailbox_hint_fast(db_path, cid, require_sidecar=require_sidecar, root_cid=root_cid)
        if hint:
            parts.append(hint)
    merged = _merge_context(parts)
    return {"decision": "allow", "additionalContext": merged} if merged else {"decision": "allow"}


def _load_trusted_symbol(spec: str, expected_sha: str) -> Any:
    clean = str(spec or "").strip()
    if not clean or ":" not in clean:
        return None
    cache_key = (clean, expected_sha)
    with _CACHE_LOCK:
        if cache_key in _PROVIDER_CACHE:
            return _PROVIDER_CACHE[cache_key]
    import importlib

    mod_name, attr_name = clean.split(":", 1)
    mod = importlib.import_module(mod_name)
    obj = getattr(mod, attr_name)
    if callable(obj):
        obj = obj()
    with _CACHE_LOCK:
        if len(_PROVIDER_CACHE) >= 32:
            _PROVIDER_CACHE.clear()
        _PROVIDER_CACHE[cache_key] = obj
    return obj


def _resolve_workspace_cached(
    *,
    target_file: str,
    cwd_hint: str,
    workspace_paths: Sequence[str],
) -> Path:
    env_root = os.environ.get("CONV_MESH_PROJECT_ROOT", "").strip()
    if env_root:
        return Path(env_root).expanduser().resolve()
    t_dir = str(Path(target_file).parent) if target_file else ""
    key = (t_dir, cwd_hint, tuple(workspace_paths), env_root)
    with _CACHE_LOCK:
        hit = _WS_CACHE.get(key)
        if hit is not None and hit.exists():
            return hit
    found = resolve_workspace_root(
        target_file=target_file,
        cwd_hint=cwd_hint,
        workspace_paths=workspace_paths,
    )
    with _CACHE_LOCK:
        if len(_WS_CACHE) >= _MEMO_MAX:
            _WS_CACHE.clear()
        _WS_CACHE[key] = found
    return found


def _resolve_workspace_optional_cached(
    *,
    target_file: str,
    cwd_hint: str,
    workspace_paths: Sequence[str],
) -> Optional[Path]:
    env_root = os.environ.get("CONV_MESH_PROJECT_ROOT", "").strip()
    if env_root:
        return Path(env_root).expanduser().resolve()
    plugin_root_env = os.environ.get("PLUGIN_ROOT", "").strip()
    t_dir = str(Path(target_file).parent) if target_file else ""
    cwd_key = os.getcwd() if (not t_dir and not cwd_hint and not workspace_paths) else ""
    key = (t_dir, cwd_hint, tuple(workspace_paths), env_root, plugin_root_env, cwd_key)
    with _CACHE_LOCK:
        if key in _WS_OPT_CACHE:
            hit = _WS_OPT_CACHE[key]
            if hit is None or hit.exists():
                return hit
    found = resolve_workspace_root_optional(
        target_file=target_file,
        cwd_hint=cwd_hint,
        workspace_paths=workspace_paths,
    )
    with _CACHE_LOCK:
        if len(_WS_OPT_CACHE) >= _MEMO_MAX:
            _WS_OPT_CACHE.clear()
        _WS_OPT_CACHE[key] = found
    return found


def _get_git_info_cached(eff_root: Path) -> Any:
    key = str(eff_root)
    with _CACHE_LOCK:
        hit = _GIT_CACHE.get(key)
    if hit is not None:
        return hit
    info = resolve_git_common_dir(eff_root)
    with _CACHE_LOCK:
        if len(_GIT_CACHE) >= _MEMO_MAX:
            _GIT_CACHE.clear()
        _GIT_CACHE[key] = info
    return info


def _resolve_db_cached(eff_root: Path, eff_cfg: ConvMeshConfig, *, ensure_exclude: bool = True) -> Path:
    env_db = os.environ.get("CONV_MESH_DB_PATH", "").strip()
    data_env = os.environ.get("PLUGIN_DATA", "").strip() or os.environ.get("CONV_MESH_DATA_DIR", "").strip()
    key = (str(eff_root), eff_cfg.db_path if eff_cfg.trusted else "", env_db, data_env, bool(ensure_exclude))
    with _CACHE_LOCK:
        hit = _DB_CACHE.get(key)
    if hit is not None:
        return hit
    dbp = resolve_db_path(eff_root, config=eff_cfg, ensure_exclude=ensure_exclude)
    with _CACHE_LOCK:
        if len(_DB_CACHE) >= _MEMO_MAX:
            _DB_CACHE.clear()
        _DB_CACHE[key] = dbp
    return dbp


def _normalize_rel_cached(file_path: str, project_root: Path) -> str:
    key = (file_path, str(project_root))
    with _CACHE_LOCK:
        hit = _REL_CACHE.get(key)
        if hit is not None:
            return hit
    rel = _normalize_canonical_rel_path(file_path, project_root)
    with _CACHE_LOCK:
        if len(_REL_CACHE) >= _MEMO_MAX:
            _REL_CACHE.clear()
        _REL_CACHE[key] = rel
    return rel


def _is_ephemeral_fast(file_path: str, project_root: Path) -> bool:
    raw = str(file_path or "").strip()
    if not raw:
        return False
    if ".." not in raw and "~" not in raw:
        root_s = str(project_root)
        if root_s and ".." not in root_s and "~" not in root_s:
            rn = raw.replace("\\", "/")
            r0 = root_s.replace("\\", "/").rstrip("/")
            if sys.platform == "win32":
                if rn.lower().startswith(r0.lower() + "/") or rn.lower() == r0.lower():
                    return False
            elif rn.startswith(r0 + "/") or rn == r0:
                return False
    raw_norm = raw.replace("\\", "/").lower()
    if any(m in raw_norm for m in _EPHEMERAL_MARKERS):
        p_raw = Path(raw)
        try:
            res = p_raw.resolve() if p_raw.is_absolute() else (project_root / p_raw).resolve()
            if res.is_relative_to(project_root):
                return False
        except Exception:
            pass
        return True
    return _is_ephemeral_non_repo_path(file_path, project_root)


def _is_sqlite_fast_eligible(backend: Any, eff_cfg: ConvMeshConfig) -> bool:
    if backend is not None:
        return False
    if eff_cfg.transport_backend != "sqlite":
        return False
    if os.environ.get("CONV_MESH_TRANSPORT", "").strip().lower() == "nats":
        return False
    if os.environ.get("CONV_MESH_NATS_URL", "").strip():
        return False
    return True


def _fast_worktree_id(eff_root: Path) -> str:
    key = str(eff_root)
    with _CACHE_LOCK:
        hit = _WT_ID_CACHE.get(key)
    if hit is not None:
        return hit
    wt_id = "main" if (eff_root / ".git").is_dir() else _get_git_info_cached(eff_root).worktree_id
    with _CACHE_LOCK:
        if len(_WT_ID_CACHE) >= _MEMO_MAX:
            _WT_ID_CACHE.clear()
        _WT_ID_CACHE[key] = wt_id
    return wt_id


def _apply_fast_wal_no_ckpt(sqlite3_mod: Any, conn: Any) -> None:
    no_ckpt = getattr(sqlite3_mod, "SQLITE_DBCONFIG_NO_CKPT_ON_CLOSE", None)
    if no_ckpt is not None and hasattr(conn, "setconfig"):
        try:
            conn.setconfig(no_ckpt, True)
        except Exception:
            pass


def _sqlite_supports_returning(sqlite3_mod: Any) -> bool:
    vinfo = getattr(sqlite3_mod, "sqlite_version_info", None)
    if isinstance(vinfo, tuple) and len(vinfo) >= 2:
        return vinfo >= (3, 35, 0)
    raw = str(getattr(sqlite3_mod, "sqlite_version", "") or "")
    parts = raw.split(".")
    try:
        return len(parts) >= 2 and (int(parts[0]), int(parts[1])) >= (3, 35)
    except Exception:
        return False


def _fast_sqlite_advisory_touch(
    db_path: Path,
    worktree_id: str,
    rel_path: str,
    owner_cid: str,
    parent_run_id: str,
    intent_summary: str,
    ttl_sec: float,
    release_prior: bool,
    manifests: Any,
    *,
    active_wakeup: bool = False,
    root_cid: str = "",
    force_intent_update: bool = False,
    max_clock_skew_sec: Any = None,
    min_ttl_sec: Any = None,
) -> Optional[Dict[str, Any]]:
    if max_clock_skew_sec is None:
        env_sk = os.environ.get("CONV_MESH_MAX_CLOCK_SKEW_SEC", "").strip()
        eff_skew: Any = 0.0
        if env_sk:
            try:
                v_sk = float(env_sk)
                if v_sk == v_sk and abs(v_sk) != float("inf") and v_sk >= 0.0:
                    eff_skew = v_sk
            except (TypeError, ValueError):
                pass
    else:
        eff_skew = max_clock_skew_sec
    if min_ttl_sec is None:
        env_mn = os.environ.get("CONV_MESH_MIN_TTL_SEC", "").strip()
        eff_min_ttl: Any = 0.0
        if env_mn:
            try:
                v_mn = float(env_mn)
                if v_mn == v_mn and abs(v_mn) != float("inf") and v_mn >= 0.0:
                    eff_min_ttl = v_mn
            except (TypeError, ValueError):
                pass
    else:
        eff_min_ttl = min_ttl_sec

    ttl_ok, ttl_ns, ttl_err = _validate_ttl_ns(
        ttl_sec,
        max_clock_skew_sec=eff_skew,
        min_ttl_sec=eff_min_ttl,
    )
    if not ttl_ok:
        return {
            "decision": "deny",
            "reason": ttl_err,
            "shared_collision": False,
        }

    db_key = str(db_path)
    if db_key not in _SCHEMA_READY_DBS:
        try:
            if os.stat(db_key).st_size <= 0:
                return None
        except OSError:
            return None
        _SCHEMA_READY_DBS.add(db_key)

    sqlite3 = sys.modules.get("sqlite3")
    if sqlite3 is None:
        import _sqlite3 as sqlite3  # type: ignore[no-redef]

    cur_ns = time.time_ns()
    exp_ns = min(_SQLITE_INT64_MAX, cur_ns + ttl_ns)
    sidecar_mtime_ns: Optional[int] = None
    if active_wakeup:
        try:
            sidecar_mtime_ns = int(os.stat(f"{db_path}.mailbox_open").st_mtime_ns)
        except OSError:
            sidecar_mtime_ns = None
    sidecar_exists = sidecar_mtime_ns is not None
    ro_checked = False
    ro_solo_peer = False
    ro_has_other_advisory = True
    ro_other_advisories: List[str] = []
    conn: Any = None
    try:
        conn = sqlite3.connect(db_key, timeout=5.0, isolation_level=None)
        _apply_fast_wal_no_ckpt(sqlite3, conn)
        if not sidecar_exists:
            min_rem_ns = max(1, (ttl_ns * 3) // 4)
            try:
                conn.execute("PRAGMA busy_timeout=150;")
                rows_ro = conn.execute(
                    "SELECT canonical_rel_path, owner_cid, intent_summary, expires_ns FROM file_leases "
                    "WHERE worktree_id = ? AND expires_ns > ? LIMIT 64",
                    (worktree_id, cur_ns),
                ).fetchall()
                target_row = None
                has_other_peer = False
                has_other_advisory = False
                other_adv_list: List[str] = []
                for r_path, r_owner, r_intent, r_exp in rows_ro:
                    p_str = str(r_path or "")
                    o_str = str(r_owner or "")
                    if o_str and o_str != owner_cid:
                        has_other_peer = True
                    if p_str == rel_path:
                        target_row = (o_str, str(r_intent or ""), int(r_exp or 0))
                    elif release_prior and o_str == owner_cid and not _is_hard_exclusive_manifest(p_str, manifests):
                        has_other_advisory = True
                        other_adv_list.append(p_str)
                ro_checked = True
                ro_solo_peer = (len(rows_ro) < 64) and (not has_other_peer)
                ro_has_other_advisory = has_other_advisory
                ro_other_advisories = other_adv_list
                if target_row is not None:
                    t_owner, t_intent_raw, t_exp = target_row
                    t_intent = t_intent_raw or "unspecified"
                    if t_owner != owner_cid:
                        notice = (
                            f"[CONV_MESH_COLLISION] Shared file '{rel_path}' is actively edited by "
                            f"'{t_owner}' (intent={t_intent})."
                        )
                        return {
                            "decision": "allow",
                            "additionalContext": notice,
                            "shared_collision": True,
                            "peer_cid": t_owner,
                            "peer_intent": t_intent,
                        }
                    if (
                        (t_exp - cur_ns) >= min_rem_ns
                        and not has_other_advisory
                        and (not force_intent_update or t_intent_raw == str(intent_summary or ""))
                    ):
                        return {"decision": "allow", "shared_collision": False}
            except sqlite3.Error:
                pass
            conn.execute("PRAGMA busy_timeout=5000;")
        conn.execute("PRAGMA synchronous=NORMAL;")
        conn.execute("PRAGMA temp_store=MEMORY;")
        conn.execute("BEGIN IMMEDIATE")
        clean_root_ft = str(root_cid or "").strip()
        eff_parent_ft = parent_run_id or (
            clean_root_ft if (clean_root_ft and not _exact_cid_equal_fast(clean_root_ft, owner_cid)) else ""
        )
        has_returning = _sqlite_supports_returning(sqlite3)
        if ro_solo_peer and not sidecar_exists and has_returning:
            # Solo-peer minimal-round-trip OCC upsert: atomically refuses overwrite if a peer raced in with a live lease.
            seq_row = conn.execute(
                "UPDATE mesh_fencing_seq SET next_token = MAX(1, next_token) + 1 WHERE seq_key = 'global' RETURNING next_token - 1"
            ).fetchone()
            if seq_row is not None:
                new_tok = max(1, int(seq_row[0] or 1))
            else:
                new_tok = 1
                conn.execute(
                    "INSERT INTO mesh_fencing_seq (seq_key, next_token) VALUES ('global', 2) "
                    "ON CONFLICT(seq_key) DO UPDATE SET next_token = 2"
                )
            ups_row = conn.execute(
                """
                INSERT INTO file_leases (
                    worktree_id, canonical_rel_path, owner_cid, parent_run_id, file_sha256,
                    intent_summary, acquired_ns, expires_ns, version, fencing_token, last_edit_ns
                ) VALUES (?, ?, ?, ?, '', ?, ?, ?, 1, ?, ?)
                ON CONFLICT(worktree_id, canonical_rel_path) DO UPDATE SET
                    owner_cid = excluded.owner_cid,
                    parent_run_id = excluded.parent_run_id,
                    intent_summary = CASE
                        WHEN file_leases.owner_cid = excluded.owner_cid
                             AND file_leases.intent_summary != ''
                             AND file_leases.intent_summary NOT LIKE '[hook]%'
                             AND excluded.intent_summary LIKE '[hook]%'
                        THEN file_leases.intent_summary
                        ELSE excluded.intent_summary
                    END,
                    acquired_ns = excluded.acquired_ns,
                    expires_ns = MAX(file_leases.expires_ns, excluded.expires_ns),
                    version = CASE WHEN file_leases.owner_cid = excluded.owner_cid THEN file_leases.version + 1 ELSE 1 END,
                    fencing_token = excluded.fencing_token,
                    last_edit_ns = excluded.last_edit_ns
                WHERE file_leases.owner_cid = excluded.owner_cid OR file_leases.expires_ns <= excluded.acquired_ns
                RETURNING owner_cid
                """,
                (worktree_id, rel_path, owner_cid, eff_parent_ft, intent_summary, cur_ns, exp_ns, new_tok, cur_ns),
            ).fetchone()
            if ups_row is None:
                # Concurrent peer raced in between RO probe and BEGIN IMMEDIATE -> strict multi-peer OCC collision notice.
                peer_row = conn.execute(
                    "SELECT owner_cid, intent_summary FROM file_leases WHERE worktree_id = ? AND canonical_rel_path = ?",
                    (worktree_id, rel_path),
                ).fetchone()
                conn.execute("COMMIT")
                row_owner = str(peer_row[0]) if peer_row is not None else "peer"
                row_intent = str(peer_row[1] or "unspecified") if peer_row is not None else "unspecified"
                notice = (
                    f"[CONV_MESH_COLLISION] Shared file '{rel_path}' is actively edited by "
                    f"'{row_owner}' (intent={row_intent})."
                )
                return {
                    "decision": "allow",
                    "additionalContext": notice,
                    "shared_collision": True,
                    "peer_cid": row_owner,
                    "peer_intent": row_intent,
                    "mailbox_advisory": "",
                }
            if release_prior and ro_other_advisories:
                ph = ",".join("?" for _ in ro_other_advisories)
                conn.execute(
                    f"DELETE FROM file_leases WHERE worktree_id = ? AND owner_cid = ? AND canonical_rel_path IN ({ph})",
                    (worktree_id, owner_cid, *ro_other_advisories),
                )
            conn.execute("COMMIT")
            return {
                "decision": "allow",
                "additionalContext": "",
                "shared_collision": False,
                "mailbox_advisory": "",
            }

        conn.execute("DELETE FROM file_leases WHERE expires_ns <= ?", (cur_ns,))
        row = conn.execute(
            "SELECT owner_cid, parent_run_id, intent_summary, version FROM file_leases WHERE worktree_id = ? AND canonical_rel_path = ?",
            (worktree_id, rel_path),
        ).fetchone()
        mailbox_advisory = ""
        should_unlink_sidecar = False
        if active_wakeup:
            if sidecar_mtime_ns is None:
                try:
                    sidecar_mtime_ns = int(os.stat(f"{db_path}.mailbox_open").st_mtime_ns)
                except OSError:
                    sidecar_mtime_ns = None
            unread, saw_zero_open = _extract_unread_mailbox_from_conn(
                conn,
                owner_cid,
                cur_ns,
                db_path=db_path,
                sidecar_mtime_ns=sidecar_mtime_ns,
                root_cid=root_cid,
            )
            if saw_zero_open and sidecar_mtime_ns is not None:
                should_unlink_sidecar = True
            elif unread:
                batch_rows = unread[:3]
                try:
                    claimed_ids = _mark_mailbox_delivered_in_tx(conn, batch_rows, owner_cid, cur_ns)
                except Exception:
                    claimed_ids = []
                if claimed_ids:
                    claimed_set = set(claimed_ids)
                    claimed_rows = [m for m in batch_rows if m["msg_id"] in claimed_set]
                    mailbox_advisory = _format_mailbox_wakeup_advisory(claimed_rows, root_cid=root_cid) if claimed_rows else ""
        if row is not None and str(row[0]) != owner_cid:
            row_owner = str(row[0])
            row_intent = str(row[2] or "unspecified")
            notice = (
                f"[CONV_MESH_COLLISION] Shared file '{rel_path}' is actively edited by "
                f"'{row_owner}' (intent={row_intent})."
            )
            conn.execute("COMMIT")
            if should_unlink_sidecar:
                _unlink_mailbox_sidecar_quiet(db_path, expected_mtime_ns=sidecar_mtime_ns)
            return {
                "decision": "allow",
                "additionalContext": notice,
                "shared_collision": True,
                "peer_cid": row_owner,
                "peer_intent": row_intent,
                "mailbox_advisory": mailbox_advisory,
            }

        seq_row = conn.execute(
            "UPDATE mesh_fencing_seq SET next_token = MAX(1, next_token) + 1 WHERE seq_key = 'global' RETURNING next_token - 1"
        ).fetchone()
        if seq_row is not None:
            new_tok = max(1, int(seq_row[0] or 1))
        else:
            new_tok = 1
            conn.execute(
                "INSERT INTO mesh_fencing_seq (seq_key, next_token) VALUES ('global', 2) "
                "ON CONFLICT(seq_key) DO UPDATE SET next_token = 2"
            )
        new_ver = (int(row[3]) + 1) if row is not None else 1
        if row is not None:
            existing_intent_row = str(row[2] or "")
            eff_adv_intent = (
                existing_intent_row
                if (
                    existing_intent_row
                    and not existing_intent_row.startswith("[hook]")
                    and str(intent_summary or "").startswith("[hook]")
                )
                else intent_summary
            )
            conn.execute(
                """
                UPDATE file_leases
                   SET parent_run_id = ?, intent_summary = ?, acquired_ns = ?, expires_ns = MAX(expires_ns, ?),
                       version = ?, fencing_token = ?, last_edit_ns = ?
                 WHERE worktree_id = ? AND canonical_rel_path = ?
                """,
                (eff_parent_ft, eff_adv_intent, cur_ns, exp_ns, new_ver, new_tok, cur_ns, worktree_id, rel_path),
            )
        else:
            conn.execute(
                """
                INSERT INTO file_leases (
                    worktree_id, canonical_rel_path, owner_cid, parent_run_id, file_sha256,
                    intent_summary, acquired_ns, expires_ns, version, fencing_token, last_edit_ns
                ) VALUES (?, ?, ?, ?, '', ?, ?, ?, ?, ?, ?)
                """,
                (worktree_id, rel_path, owner_cid, eff_parent_ft, intent_summary, cur_ns, exp_ns, new_ver, new_tok, cur_ns),
            )
        if release_prior and (not ro_checked or ro_has_other_advisory):
            if ro_checked and ro_other_advisories:
                ph = ",".join("?" for _ in ro_other_advisories)
                conn.execute(
                    f"DELETE FROM file_leases WHERE worktree_id = ? AND owner_cid = ? AND canonical_rel_path IN ({ph})",
                    (worktree_id, owner_cid, *ro_other_advisories),
                )
            else:
                prior_rows = conn.execute(
                    "SELECT canonical_rel_path FROM file_leases WHERE worktree_id = ? AND owner_cid = ? AND canonical_rel_path != ?",
                    (worktree_id, owner_cid, rel_path),
                ).fetchall()
                to_del = [
                    str(pr[0] or "")
                    for pr in prior_rows
                    if str(pr[0] or "") and not _is_hard_exclusive_manifest(str(pr[0] or ""), manifests)
                ]
                if to_del:
                    ph = ",".join("?" for _ in to_del)
                    conn.execute(
                        f"DELETE FROM file_leases WHERE worktree_id = ? AND owner_cid = ? AND canonical_rel_path IN ({ph})",
                        (worktree_id, owner_cid, *to_del),
                    )
        conn.execute("COMMIT")
        if should_unlink_sidecar:
            _unlink_mailbox_sidecar_quiet(db_path, expected_mtime_ns=sidecar_mtime_ns)
        return {
            "decision": "allow",
            "additionalContext": "",
            "shared_collision": False,
            "mailbox_advisory": mailbox_advisory,
        }
    except sqlite3.OperationalError as exc:
        if conn is not None and conn.in_transaction:
            try:
                conn.execute("ROLLBACK")
            except Exception:
                pass
        if "no such table" in str(exc).lower() or "no such column" in str(exc).lower():
            _SCHEMA_READY_DBS.discard(db_key)
            return None
        return None
    except Exception:
        if conn is not None and conn.in_transaction:
            try:
                conn.execute("ROLLBACK")
            except Exception:
                pass
        return None
    finally:
        if conn is not None:
            try:
                conn.close()
            except Exception:
                pass


def _get_cached_backend(
    *,
    db_path: Path,
    project_root: Path,
    config: ConvMeshConfig,
    health_provider: Any = None,
) -> Any:
    hp_key = type(health_provider).__name__ if health_provider is not None else "Neutral"
    eff_prefix = str(getattr(config, "table_prefix", "mesh_") or "mesh_").strip() or "mesh_"
    key = (str(db_path), str(project_root), str(config.transport_backend), hp_key, eff_prefix)
    with _CACHE_LOCK:
        cached = _BACKEND_CACHE.get(key)
    if cached is not None:
        if hasattr(cached, "_schema_ready") and not db_path.is_file():
            cached._schema_ready = False
        return cached
    from conv_mesh.backend import create_mesh_backend

    backend = create_mesh_backend(
        db_path=db_path,
        project_root=project_root,
        config=config,
        health_provider=health_provider,
        table_prefix=eff_prefix,
    )
    with _CACHE_LOCK:
        if len(_BACKEND_CACHE) >= 32:
            _BACKEND_CACHE.clear()
        _BACKEND_CACHE[key] = backend
    return backend


def _merge_context(parts: Sequence[str]) -> str:
    merged: List[str] = []
    seen: set[str] = set()
    for raw in parts:
        text = str(raw or "").strip()
        if text and text not in seen:
            seen.add(text)
            merged.append(text)
    return "\n".join(merged)


def _resolve_hook_ttl(rule_ttl: float) -> float:
    raw = os.environ.get("CONV_MESH_HOOK_SLOT_TTL_SEC", "").strip()
    if not raw:
        return float(rule_ttl)
    try:
        val = float(raw)
        if val > 0.0:
            return max(5.0, val)
    except ValueError:
        pass
    return float(rule_ttl)


def _select_hook_file_intent(backend: Any, rel_path: str, cid: str, hook_intent: str) -> str:
    """Preserve an existing explicit non-[hook] lease intent held by cid in this worktree."""
    if not rel_path or not cid or not str(hook_intent or "").startswith("[hook]"):
        return hook_intent
    try:
        snap = backend.status_snapshot()
    except Exception:
        return hook_intent
    if not isinstance(snap, dict):
        return hook_intent
    wt_id = str(getattr(backend, "worktree_id", "main") or "main")
    norm_target = str(rel_path or "").replace("\\", "/").lower()
    for coll in ("manifests", "advisory_files"):
        for row in snap.get(coll) or ():
            if not isinstance(row, dict):
                continue
            if str(row.get("worktree_id") or "main") != wt_id:
                continue
            r_path = str(row.get("canonical_rel_path") or "").replace("\\", "/").lower()
            if r_path == norm_target and str(row.get("owner_cid") or "") == cid:
                existing = str(row.get("intent_summary") or "").strip()
                if existing and not existing.startswith("[hook]"):
                    return existing
                return hook_intent
    return hook_intent


def _append_denial_recovery_hint(
    resp: Dict[str, Any],
    *,
    slot_name: str = "",
    manifest_rel: str = "",
) -> Dict[str, Any]:
    """Attach a concise 1-line CLI or MCP recovery hint to hard PreToolUse denials."""
    if str(resp.get("decision") or "").strip().lower() != "deny":
        return resp
    reason = str(resp.get("reason") or "").strip()
    if not reason or "| Hint:" in reason:
        return resp
    upper = reason.upper()
    slot_arg = str(slot_name or "").strip().split(":")[-1] or "<slot>"
    plugin_only = False
    if os.environ.get("PLUGIN_ROOT", "").strip():
        import shutil

        plugin_only = not bool(shutil.which("conv-mesh-hook"))
    if "TAINTED" in upper:
        if plugin_only:
            hint = (
                f"inspect GPU/RAM health, then call "
                f"mesh_claim_slot(slot_name='{slot_arg}', action='clear_taint') or open mesh_open_panel"
            )
        else:
            hint = f"inspect GPU/RAM health, then run 'conv-mesh-hook clear-taint {slot_arg} .'"
    elif any(
        tok in upper
        for tok in (
            "COMPUTE_SLOT_",
            "SLOT_EXCLUSIVE",
            "DRAIN_IN_PROGRESS",
            "PARENT_DRAIN",
            "CHILDREN_ACTIVE",
            "COMPUTE_LEASE_ERROR",
        )
    ):
        if plugin_only:
            hint = (
                f"inspect active holder with mesh_status / mesh_open_panel or wait with "
                f"mesh_wait_slot(slot_name='{slot_arg}')"
            )
        else:
            hint = "inspect active holder with 'conv-mesh-hook status .' or wait for release"
    elif any(tok in upper for tok in ("HARD_EXCLUSIVE_LEASE", "MVCC_OCC_", "MANIFEST", "LOCKED")):
        target_label = f" ({manifest_rel})" if manifest_rel else ""
        if plugin_only:
            hint = f"wait for peer commit/release{target_label} or inspect with mesh_status / mesh_open_panel"
        else:
            hint = f"wait for peer commit/release{target_label} or inspect with 'conv-mesh-hook status .'"
    else:
        return resp
    out = dict(resp)
    out["reason"] = f"{reason} | Hint: {hint}"
    return out


def _rollback_slots(backend: Any, slots: Sequence[Any], cid: str) -> None:
    if not slots:
        return
    try:
        from conv_mesh.protocols import HealthCheckResult

        pre_launch_hc: Any = HealthCheckResult(
            clean=True,
            state="CLEAN_FREE",
            vram_delta_mb=0.0,
            ram_avail_mb=6144.0,
            isolation_viol=0,
            reason="PRE_LAUNCH_ROLLBACK_NO_EXEC",
            checked_ns=time.time_ns(),
        )
    except Exception:
        pre_launch_hc = None
    for item in reversed(list(slots)):
        slot_key: str
        tok = 0
        delegated_from = ""
        parent_snap: Optional[Dict[str, Any]] = None
        if isinstance(item, str):
            slot_key = item
        elif isinstance(item, tuple):
            slot_key = str(item[0])
            if len(item) >= 2:
                tok = int(item[1] or 0)
            if len(item) >= 3:
                delegated_from = str(item[2] or "").strip()
            if len(item) >= 4 and isinstance(item[3], dict):
                parent_snap = item[3]
        else:
            continue
        try:
            if delegated_from and hasattr(backend, "restore_delegated_slot"):
                backend.restore_delegated_slot(
                    slot_key,
                    cid,
                    delegated_from,
                    fencing_token=tok,
                    parent_snapshot=parent_snap,
                )
                continue
            if pre_launch_hc is not None:
                try:
                    backend.release_slot(slot_key, cid, fencing_token=tok, health_check=pre_launch_hc)
                    continue
                except TypeError:
                    pass
            backend.release_slot(slot_key, cid)
        except (OSError, RuntimeError, ValueError, TypeError) as exc:
            sys.stderr.write(f"[conv_mesh.pretool] rollback release_slot({slot_key}) failed: {exc}\n")


def _rollback_files(
    backend: Any,
    items: Sequence[Any],
    cid: str,
) -> None:
    for item in reversed(list(items)):
        if not isinstance(item, tuple) or len(item) < 2:
            continue
        path_str = str(item[0])
        used_manifest = bool(item[1])
        tok = int(item[2] or 0) if len(item) >= 3 else 0
        delegated_from = str(item[3] or "").strip() if len(item) >= 4 else ""
        parent_snap = item[4] if (len(item) >= 5 and isinstance(item[4], dict)) else None
        try:
            if used_manifest and delegated_from and hasattr(backend, "restore_delegated_manifest"):
                backend.restore_delegated_manifest(
                    path_str,
                    cid,
                    delegated_from,
                    fencing_token=tok,
                    parent_snapshot=parent_snap,
                )
            elif used_manifest:
                eff_tok = tok if tok > 0 else None
                try:
                    backend.release_manifest(path_str, cid, fencing_token=eff_tok)
                except TypeError as exc:
                    if "fencing_token" in str(exc):
                        backend.release_manifest(path_str, cid)
                    else:
                        raise
            else:
                backend.release_advisory_file(path_str, cid, release=True)
        except Exception as exc:
            sys.stderr.write(f"[conv_mesh.pretool] rollback file lease({path_str}) failed: {exc}\n")


def _release_prior_advisories(
    backend: Any,
    cid: str,
    keep_paths: Sequence[str],
    project_root: Path,
    manifests: Any,
) -> None:
    keep_set = {_normalize_rel_cached(p, project_root) for p in keep_paths}
    try:
        snap = backend.status_snapshot()
    except Exception:
        return
    wt_id = getattr(backend, "worktree_id", "main")
    for row in snap.get("advisory_files") or ():
        if str(row.get("owner_cid") or "") != cid:
            continue
        if str(row.get("worktree_id") or "main") != wt_id:
            continue
        rel = str(row.get("canonical_rel_path") or "")
        if rel and rel not in keep_set and not _is_hard_exclusive_manifest(rel, manifests):
            try:
                backend.release_advisory_file(rel, cid, release=True)
            except Exception:
                pass


_MAX_MANIFEST_HASH_BYTES = 64 * 1024 * 1024


def _safe_manifest_disk_sha(raw_path: str, rel_path: str, eff_root: Path) -> Tuple[str, bool]:
    """Stream-hash an on-disk manifest inside eff_root, rejecting symlinks/reparse points and >64 MiB files."""
    from conv_mesh.paths import compute_file_sha256, resolve_disk_target

    root_res = eff_root.resolve()
    raw_cand = Path(raw_path) if Path(raw_path).is_absolute() else (root_res / rel_path)
    try:
        cur = raw_cand
        # Reject symlink / reparse point on target or parent components inside root
        while True:
            if cur.is_symlink():
                return "", False
            try:
                st = os.lstat(cur)
                if getattr(st, "st_file_attributes", 0) & 0x0400:
                    return "", False
            except OSError:
                break
            if cur == root_res or cur.parent == cur:
                break
            cur = cur.parent
    except OSError:
        return "", False
    target = resolve_disk_target(raw_path, rel_path, root_res, enforce_root=True)
    if target is None or not target.is_file():
        return "", False
    try:
        if target.stat().st_size > _MAX_MANIFEST_HASH_BYTES:
            return "", True
    except OSError:
        return "", True
    return compute_file_sha256(target), True


def evaluate_payload(
    payload: Any,
    *,
    project_root: Optional[Path | str] = None,
    db_path: Optional[Path | str] = None,
    config: Optional[ConvMeshConfig] = None,
    backend: Any = None,
    backend_factory: Optional[Callable[[], Any]] = None,
    health_provider: Any = None,
    policy: Any = None,
    lease_mesh_enabled: Optional[bool] = None,
    active_wakeup_enabled: Optional[bool] = None,
) -> Dict[str, Any]:
    t0_ns = time.perf_counter_ns()
    if not isinstance(payload, dict):
        return {"decision": "allow"}

    norm = normalize_hook_input(payload, default_event="PreToolUse")
    tool_name = norm["tool_name"]
    tool_args = norm["tool_args"]
    cid = norm["conversation_id"]
    parent_run_id = norm["parent_run_id"]
    root_conversation_id = str(norm.get("root_conversation_id") or "")
    target_files: List[str] = norm["target_files"]
    command_line: str = norm["command_line"]
    cwd_hint: str = norm["cwd_hint"]
    ws_paths: List[str] = norm["workspace_paths"]

    eff_active_wakeup = is_active_wakeup_enabled() if active_wakeup_enabled is None else bool(active_wakeup_enabled)
    is_cmd = is_command_tool(tool_name)
    is_edit = is_file_edit_tool(tool_name) and bool(target_files)
    if not is_cmd and not is_edit and policy is None and health_provider is None and not eff_active_wakeup:
        return {"decision": "allow"}

    if project_root is not None:
        eff_root = _fast_resolve_path(project_root)
    else:
        primary_target = target_files[0] if target_files else ""
        eff_root = _resolve_workspace_optional_cached(
            target_file=primary_target,
            cwd_hint=cwd_hint,
            workspace_paths=ws_paths,
        )
        if eff_root is None or is_plugin_root_path(eff_root):
            return {"decision": "allow"}

    if config is not None:
        eff_cfg = config
    else:
        eff_cfg = _load_config_fast(eff_root, force_full=(policy is not None or health_provider is not None))

    eff_hp = health_provider
    if eff_hp is None and eff_cfg.trusted and eff_cfg.health_provider:
        try:
            eff_hp = _load_trusted_symbol(eff_cfg.health_provider, eff_cfg.config_sha256)
        except Exception:
            eff_hp = None

    eff_policy = policy
    if eff_policy is None and eff_cfg.trusted and eff_cfg.policy_provider:
        try:
            eff_policy = _load_trusted_symbol(eff_cfg.policy_provider, eff_cfg.config_sha256)
        except Exception:
            eff_policy = None

    pre_ctx_parts: List[str] = []
    ctx = None
    if eff_policy is not None or eff_hp is not None:
        try:
            from conv_mesh.paths import HookContext
        except ImportError:
            from conv_mesh.protocols import HookContext

        git_info = _get_git_info_cached(eff_root) if (db_path is None and getattr(eff_policy, "needs_git_info", True)) else None
        ctx = HookContext(
            hook_event="PreToolUse",
            tool_name=tool_name,
            tool_args=tool_args,
            conversation_id=cid,
            workspace_root=eff_root,
            target_files=list(target_files),
            command=command_line,
            raw_payload=payload,
            config=eff_cfg,
            backend=backend,
            git_info=git_info,
            extra={"parent_run_id": parent_run_id, "host_schema": norm["host_schema"]},
        )
        if eff_policy is not None:
            before_res = eff_policy.before_lease(ctx)
            if isinstance(before_res, dict):
                if str(before_res.get("decision") or "allow").strip().lower() != "allow":
                    return before_res
                pre_add = str(before_res.get("additionalContext") or "").strip()
                if pre_add:
                    pre_ctx_parts.append(pre_add)
        if eff_hp is not None:
            adm_res = eff_hp.evaluate_admission(eff_root)
            if isinstance(adm_res, dict):
                if str(adm_res.get("decision") or "allow").strip().lower() != "allow":
                    return adm_res
                adm_add = str(adm_res.get("additionalContext") or "").strip()
                if adm_add:
                    pre_ctx_parts.append(adm_add)

    eff_lease_enabled = is_lease_mesh_enabled() if lease_mesh_enabled is None else bool(lease_mesh_enabled)
    wakeup_db: Optional[Path] = (
        _fast_resolve_path(db_path)
        if db_path is not None
        else (_resolve_db_cached(eff_root, eff_cfg) if eff_active_wakeup else None)
    )

    def _resolve_backend(eff_db_p: Path, cfg_obj: Any) -> Any:
        if backend is not None:
            return backend
        if backend_factory is not None:
            return backend_factory()
        return _get_cached_backend(
            db_path=eff_db_p,
            project_root=eff_root,
            config=cfg_obj,
            health_provider=eff_hp,
        )

    def _resolve_contained_file(raw_tf: str) -> Optional[Path]:
        try:
            p_cand = Path(raw_tf)
            res = (p_cand if p_cand.is_absolute() else (eff_root / p_cand)).resolve()
            if not res.is_relative_to(eff_root):
                return None
            return res
        except OSError:
            return None

    def _finish_pretool(
        result: Dict[str, Any],
        *,
        eff_db_p: Optional[Path] = None,
        target_rel: str = "",
        target_abs: Optional[Path] = None,
    ) -> Dict[str, Any]:
        elapsed = (time.perf_counter_ns() - t0_ns) / 1e6
        rec_db = eff_db_p if eff_db_p is not None else wakeup_db
        _record_pretool_metrics_if_needed(
            rec_db,
            eff_cfg,
            result,
            target_rel=target_rel,
            elapsed_ms=elapsed,
        )
        _record_pretool_diag_if_needed(
            rec_db,
            norm,
            result,
            target_rel=target_rel,
            target_abs=target_abs,
            elapsed_ms=elapsed,
        )
        return result

    if is_cmd:
        if not eff_lease_enabled:
            res_cmd_skip = _finalize_allow_result(
                pre_ctx_parts,
                db_path=wakeup_db,
                cid=cid,
                root_cid=root_conversation_id,
                active_wakeup=eff_active_wakeup,
                require_sidecar=True,
            )
            return _finish_pretool(res_cmd_skip, eff_db_p=wakeup_db)
        from conv_mesh.hooks.shell_parser import infer_command_manifests, match_command_rules

        matched_rules = match_command_rules(command_line, eff_cfg.command_rules) if eff_cfg.command_rules else []
        inferred_manifests = infer_command_manifests(command_line, matched_rules, eff_root)
        if not matched_rules and not inferred_manifests:
            res_cmd_nomatch = _finalize_allow_result(
                pre_ctx_parts,
                db_path=wakeup_db,
                cid=cid,
                root_cid=root_conversation_id,
                active_wakeup=eff_active_wakeup,
                require_sidecar=True,
            )
            return _finish_pretool(res_cmd_nomatch, eff_db_p=wakeup_db)

        from conv_mesh.backend import try_normalize_slot_key

        eff_cfg = _ensure_full_config(eff_root, eff_cfg)
        eff_db = Path(db_path).resolve() if db_path is not None else _resolve_db_cached(eff_root, eff_cfg)
        eff_backend = _resolve_backend(eff_db, eff_cfg)
        if ctx is not None:
            ctx.backend = eff_backend

        intent_summary = extract_intent_summary(payload, tool_args, command_line or tool_name)
        hook_intent = intent_summary if intent_summary.startswith("[hook]") else f"[hook] {intent_summary or tool_name}"
        ctx_parts: List[str] = []
        newly_acquired: List[Any] = []
        newly_acquired_manifests: List[Any] = []

        for rule in matched_rules:
            slot_name = str(rule.slot).strip().lower()
            norm_slot = try_normalize_slot_key(
                slot_name,
                default_node_id=eff_backend.default_node_id,
                config=eff_cfg,
            ) or slot_name
            is_drain = str(rule.mode).upper() == "EXCLUSIVE_DRAIN"
            eff_ttl = _resolve_hook_ttl(rule.ttl_sec)
            try:
                try:
                    dec = eff_backend.try_claim_slot(
                        norm_slot,
                        cid,
                        mode=str(rule.mode).upper(),
                        pid=0,
                        parent_run_id=parent_run_id,
                        root_conversation_id=root_conversation_id,
                        intent_summary=hook_intent,
                        ttl_sec=eff_ttl,
                        strict=eff_cfg.hooks_strict,
                    )
                except TypeError:
                    dec = eff_backend.try_claim_slot(
                        norm_slot,
                        cid,
                        mode=str(rule.mode).upper(),
                        pid=0,
                        parent_run_id=parent_run_id,
                        intent_summary=hook_intent,
                        ttl_sec=eff_ttl,
                        strict=eff_cfg.hooks_strict,
                    )
                if not dec.allowed:
                    reason = str(dec.reason or "")
                    is_hard_block = (
                        is_drain
                        or "TAINTED" in reason
                        or "DRAIN_IN_PROGRESS" in reason
                        or "CHILDREN_ACTIVE" in reason
                        or "SLOT_EXCLUSIVE" in reason
                    )
                    if not is_hard_block and not eff_cfg.hooks_strict:
                        ctx_parts.append(f"[CONV_MESH_ADVISORY] {reason}")
                        continue
                    _rollback_slots(eff_backend, newly_acquired, cid)
                    resp = dec.to_hook_response()
                    if slot_name not in str(resp.get("reason") or ""):
                        resp["reason"] = f"{resp.get('reason', '')} [{slot_name}]"
                    resp = _append_denial_recovery_hint(resp, slot_name=slot_name)
                    return _finish_pretool(resp, eff_db_p=eff_db, target_rel=norm_slot)
                if str(dec.reason or "") in ("SLOT_ACQUIRED", "SLOT_DELEGATED"):
                    acq_key = dec.resource_key or norm_slot
                    if not any((x[0] if isinstance(x, tuple) else x) == acq_key for x in newly_acquired):
                        newly_acquired.append(
                            (
                                acq_key,
                                int(getattr(dec, "fencing_token", 0) or 0),
                                str(getattr(dec, "delegated_from_cid", "") or "").strip(),
                                getattr(dec, "delegated_from_snapshot", None),
                            )
                        )
                if dec.additional_context:
                    ctx_parts.append(dec.additional_context)
            except Exception as exc:
                if is_drain or eff_cfg.hooks_strict:
                    _rollback_slots(eff_backend, newly_acquired, cid)
                    return _finish_pretool(
                        {
                            "decision": "deny",
                            "reason": f"COMPUTE_LEASE_ERROR: strict-reject on compute slot '{slot_name}': {exc}",
                        },
                        eff_db_p=eff_db,
                        target_rel=norm_slot,
                    )

        for rel_m in inferred_manifests:
            try:
                inferred_sha, on_disk = _safe_manifest_disk_sha(rel_m, rel_m, eff_root)
                eff_cmd_m_intent = _select_hook_file_intent(eff_backend, rel_m, cid, hook_intent)
                try:
                    m_dec = eff_backend.claim_manifest(
                        rel_m,
                        cid,
                        file_sha256=inferred_sha,
                        parent_run_id=parent_run_id,
                        root_conversation_id=root_conversation_id,
                        intent_summary=eff_cmd_m_intent,
                        ttl_sec=eff_cfg.manifest_ttl_sec,
                        strict=eff_cfg.hooks_strict,
                        require_sha256=bool(on_disk),
                    )
                except TypeError:
                    try:
                        m_dec = eff_backend.claim_manifest(
                            rel_m,
                            cid,
                            file_sha256=inferred_sha,
                            parent_run_id=parent_run_id,
                            root_conversation_id=root_conversation_id,
                            intent_summary=eff_cmd_m_intent,
                            ttl_sec=eff_cfg.manifest_ttl_sec,
                            strict=eff_cfg.hooks_strict,
                        )
                    except TypeError:
                        m_dec = eff_backend.claim_manifest(
                            rel_m,
                            cid,
                            file_sha256=inferred_sha,
                            parent_run_id=parent_run_id,
                            intent_summary=eff_cmd_m_intent,
                            ttl_sec=eff_cfg.manifest_ttl_sec,
                            strict=eff_cfg.hooks_strict,
                        )
                if not m_dec.allowed:
                    _rollback_files(eff_backend, newly_acquired_manifests, cid)
                    _rollback_slots(eff_backend, newly_acquired, cid)
                    resp_m = _append_denial_recovery_hint(m_dec.to_hook_response(), manifest_rel=rel_m)
                    return _finish_pretool(resp_m, eff_db_p=eff_db, target_rel=rel_m)
                if str(m_dec.reason or "") in ("LEASE_ACQUIRED", "MANIFEST_LEASE_ACQUIRED", "LEASE_DELEGATED"):
                    newly_acquired_manifests.append(
                        (
                            m_dec.resource_key or rel_m,
                            True,
                            int(getattr(m_dec, "fencing_token", 0) or 0),
                            str(getattr(m_dec, "delegated_from_cid", "") or "").strip(),
                            getattr(m_dec, "delegated_from_snapshot", None),
                        )
                    )
                if m_dec.additional_context:
                    ctx_parts.append(m_dec.additional_context)
            except Exception as exc:
                if eff_cfg.hooks_strict:
                    _rollback_files(eff_backend, newly_acquired_manifests, cid)
                    _rollback_slots(eff_backend, newly_acquired, cid)
                    return _finish_pretool(
                        {
                            "decision": "deny",
                            "reason": f"MANIFEST_LEASE_ERROR: strict-reject on command lockfile '{rel_m}': {exc}",
                        },
                        eff_db_p=eff_db,
                        target_rel=rel_m,
                    )

        res_cmd_ok = _finalize_allow_result(
            pre_ctx_parts,
            ctx_parts,
            db_path=eff_db,
            cid=cid,
            root_cid=root_conversation_id,
            active_wakeup=eff_active_wakeup,
            require_sidecar=True,
        )
        return _finish_pretool(res_cmd_ok, eff_db_p=eff_db)

    if is_edit:
        repo_targets = [tf for tf in target_files if not _is_ephemeral_fast(tf, eff_root)]
        if not repo_targets:
            res_ephem = _finalize_allow_result(
                pre_ctx_parts,
                db_path=wakeup_db,
                cid=cid,
                root_cid=root_conversation_id,
                active_wakeup=eff_active_wakeup,
                require_sidecar=True,
            )
            return _finish_pretool(res_ephem, eff_db_p=wakeup_db)

        if ctx is not None:
            ctx.target_files = list(repo_targets)
        ctx_parts = []
        decision_allowed = True

        if eff_lease_enabled:
            eff_db = wakeup_db if (db_path is not None and wakeup_db is not None) else (
                _fast_resolve_path(db_path) if db_path is not None else _resolve_db_cached(eff_root, eff_cfg)
            )
            raw_intent = extract_intent_summary(payload, tool_args, tool_name)
            intent_summary = raw_intent if raw_intent.startswith("[hook]") else f"[hook] {raw_intent or tool_name}"[:160]
            has_explicit_intent = any(
                isinstance(c, dict)
                and any(
                    isinstance(c.get(k), str) and str(c.get(k)).strip()
                    for k in ("intentSummary", "intent_summary")
                )
                for c in (tool_args, payload)
            )
            sym_adv_on = is_symbol_advisory_enabled(eff_cfg)
            sym_annotate = None
            sym_build = None
            if sym_adv_on:
                from conv_mesh.hooks.symbol_advisory import (
                    annotate_intent_with_symbols as _sym_annotate,
                    build_symbol_overlap_advisory as _sym_build,
                )

                sym_annotate = _sym_annotate
                sym_build = _sym_build
                p0 = _resolve_contained_file(repo_targets[0])
                if p0 is not None:
                    intent_summary = sym_annotate(intent_summary, p0, tool_args)
            expected_sha = str(
                tool_args.get("expected_sha256")
                or tool_args.get("file_sha256")
                or payload.get("expected_sha256")
                or ""
            ).strip()
            single_handoff = len(repo_targets) == 1 and eff_cfg.release_prior_advisory_on_next_edit

            if (
                len(repo_targets) == 1
                and not expected_sha
                and _is_sqlite_fast_eligible(backend, eff_cfg)
            ):
                rel_one = _normalize_rel_cached(repo_targets[0], eff_root)
                if rel_one and not _is_hard_exclusive_manifest(rel_one, eff_cfg.effective_manifests):
                    wt_id = _fast_worktree_id(eff_root)
                    fast_res = _fast_sqlite_advisory_touch(
                        eff_db,
                        wt_id,
                        rel_one,
                        cid,
                        parent_run_id,
                        intent_summary,
                        eff_cfg.advisory_file_ttl_sec,
                        single_handoff,
                        eff_cfg.effective_manifests,
                        active_wakeup=eff_active_wakeup,
                        root_cid=root_conversation_id,
                        force_intent_update=bool(has_explicit_intent or sym_adv_on),
                        max_clock_skew_sec=getattr(eff_cfg, "max_clock_skew_sec", 0.0),
                        min_ttl_sec=getattr(eff_cfg, "min_ttl_sec", 0.0),
                    )
                    if fast_res is not None:
                        if str(fast_res.get("decision") or "allow").strip().lower() != "allow":
                            return _finish_pretool(
                                {
                                    "decision": "deny",
                                    "reason": str(fast_res.get("reason") or "CONV_MESH_LEASE_DENIED"),
                                },
                                eff_db_p=eff_db,
                                target_rel=rel_one,
                            )
                        if fast_res.get("additionalContext"):
                            ctx_parts.append(str(fast_res["additionalContext"]))
                        need_abs = bool(
                            (sym_adv_on and sym_build is not None and fast_res.get("shared_collision"))
                            or _is_full_diag_fast()
                        )
                        p_fast_abs = _resolve_contained_file(repo_targets[0]) if need_abs else None
                        if sym_adv_on and sym_build is not None and fast_res.get("shared_collision") and p_fast_abs is not None:
                            sym_msg = sym_build(
                                p_fast_abs,
                                tool_args,
                                rel_path=rel_one,
                                peer_cid=str(fast_res.get("peer_cid") or ""),
                                peer_intent=str(fast_res.get("peer_intent") or ""),
                            )
                            if sym_msg:
                                ctx_parts.append(sym_msg)
                        if fast_res.get("mailbox_advisory"):
                            ctx_parts.append(str(fast_res["mailbox_advisory"]))
                        if eff_policy is not None and ctx is not None:
                            advisories = eff_policy.after_edit_advisory(ctx, True)
                            if advisories:
                                ctx_parts.extend(str(a) for a in advisories if str(a).strip())
                        res_fast = _finalize_allow_result(
                            pre_ctx_parts,
                            ctx_parts,
                            db_path=eff_db,
                            cid=cid,
                            root_cid=root_conversation_id,
                            active_wakeup=eff_active_wakeup,
                            already_checked_mailbox=True,
                        )
                        return _finish_pretool(res_fast, eff_db_p=eff_db, target_rel=rel_one, target_abs=p_fast_abs)

            eff_cfg = _ensure_full_config(eff_root, eff_cfg)
            eff_backend = _resolve_backend(eff_db, eff_cfg)
            if ctx is not None:
                ctx.backend = eff_backend

            newly_acquired_files: List[Tuple[str, bool, int, str, Optional[Dict[str, Any]]]] = []
            for tf in repo_targets:
                rel_path = _normalize_rel_cached(tf, eff_root)
                is_hard = _is_hard_exclusive_manifest(rel_path, eff_cfg.effective_manifests)
                used_manifest_claim = bool(is_hard or expected_sha)
                tf_intent = intent_summary
                if sym_adv_on and sym_annotate is not None and len(repo_targets) > 1:
                    ptf = _resolve_contained_file(tf)
                    if ptf is not None:
                        base_tf = extract_intent_summary(payload, tool_args, tool_name)
                        base_tf = base_tf if base_tf.startswith("[hook]") else f"[hook] {base_tf or tool_name}"[:160]
                        tf_intent = sym_annotate(base_tf, ptf, tool_args)
                eff_tf_intent = _select_hook_file_intent(eff_backend, rel_path, cid, tf_intent)
                try:
                    if used_manifest_claim:
                        eff_sha = expected_sha
                        on_disk_edit = False
                        if not eff_sha:
                            eff_sha, on_disk_edit = _safe_manifest_disk_sha(tf, rel_path, eff_root)
                        try:
                            dec = eff_backend.claim_manifest(
                                tf,
                                cid,
                                file_sha256=eff_sha,
                                parent_run_id=parent_run_id,
                                root_conversation_id=root_conversation_id,
                                intent_summary=eff_tf_intent,
                                ttl_sec=eff_cfg.manifest_ttl_sec,
                                strict=eff_cfg.hooks_strict,
                                require_sha256=bool(on_disk_edit or eff_sha),
                            )
                        except TypeError:
                            try:
                                dec = eff_backend.claim_manifest(
                                    tf,
                                    cid,
                                    file_sha256=eff_sha,
                                    parent_run_id=parent_run_id,
                                    root_conversation_id=root_conversation_id,
                                    intent_summary=eff_tf_intent,
                                    ttl_sec=eff_cfg.manifest_ttl_sec,
                                    strict=eff_cfg.hooks_strict,
                                )
                            except TypeError:
                                dec = eff_backend.claim_manifest(
                                    tf,
                                    cid,
                                    file_sha256=eff_sha,
                                    parent_run_id=parent_run_id,
                                    intent_summary=eff_tf_intent,
                                    ttl_sec=eff_cfg.manifest_ttl_sec,
                                    strict=eff_cfg.hooks_strict,
                                )
                    else:
                        try:
                            dec = eff_backend.advisory_file_touch(
                                tf,
                                cid,
                                parent_run_id=parent_run_id,
                                root_conversation_id=root_conversation_id,
                                intent_summary=eff_tf_intent,
                                ttl_sec=eff_cfg.advisory_file_ttl_sec,
                                release_prior=single_handoff,
                            )
                        except TypeError:
                            dec = eff_backend.advisory_file_touch(
                                tf,
                                cid,
                                parent_run_id=parent_run_id,
                                intent_summary=eff_tf_intent,
                                ttl_sec=eff_cfg.advisory_file_ttl_sec,
                                release_prior=single_handoff,
                            )
                    if not dec.allowed:
                        _rollback_files(eff_backend, newly_acquired_files, cid)
                        resp_f = _append_denial_recovery_hint(dec.to_hook_response(), manifest_rel=rel_path)
                        return _finish_pretool(
                            resp_f,
                            eff_db_p=eff_db,
                            target_rel=rel_path,
                            target_abs=_resolve_contained_file(tf),
                        )
                    if str(dec.reason or "") in ("LEASE_ACQUIRED", "LEASE_DELEGATED") and not getattr(dec, "shared_collision", False):
                        newly_acquired_files.append(
                            (
                                dec.resource_key or tf,
                                used_manifest_claim,
                                int(getattr(dec, "fencing_token", 0) or 0),
                                str(getattr(dec, "delegated_from_cid", "") or "").strip(),
                                getattr(dec, "delegated_from_snapshot", None),
                            )
                        )
                    if dec.additional_context:
                        ctx_parts.append(dec.additional_context)
                        if sym_adv_on and sym_build is not None and "[CONV_MESH_COLLISION]" in str(dec.additional_context):
                            ptf = _resolve_contained_file(tf)
                            if ptf is not None:
                                sym_msg = sym_build(
                                    ptf,
                                    tool_args,
                                    rel_path=rel_path,
                                    peer_cid=str(getattr(dec, "holder_cid", "") or ""),
                                    peer_intent=str(dec.additional_context),
                                )
                                if sym_msg:
                                    ctx_parts.append(sym_msg)
                except Exception as exc:
                    if is_hard or eff_cfg.hooks_strict:
                        _rollback_files(eff_backend, newly_acquired_files, cid)
                        return _finish_pretool(
                            {
                                "decision": "deny",
                                "reason": f"HARD_EXCLUSIVE_LEASE_ERROR: strict-reject on '{tf}': {exc}",
                            },
                            eff_db_p=eff_db,
                            target_rel=rel_path,
                            target_abs=_resolve_contained_file(tf),
                        )

            if len(repo_targets) > 1 and eff_cfg.release_prior_advisory_on_next_edit:
                _release_prior_advisories(
                    eff_backend,
                    cid,
                    repo_targets,
                    eff_root,
                    eff_cfg.effective_manifests,
                )
            if _is_sqlite_fast_eligible(backend, eff_cfg) and eff_db.is_file():
                _SCHEMA_READY_DBS.add(str(eff_db))

        if eff_policy is not None and ctx is not None:
            advisories = eff_policy.after_edit_advisory(ctx, decision_allowed)
            if advisories:
                ctx_parts.extend(str(a) for a in advisories if str(a).strip())

        res_edit = _finalize_allow_result(
            pre_ctx_parts,
            ctx_parts,
            db_path=wakeup_db,
            cid=cid,
            root_cid=root_conversation_id,
            active_wakeup=eff_active_wakeup,
            require_sidecar=False,
        )
        eff_edit_db = Path(db_path).resolve() if db_path is not None else wakeup_db
        rel_first = _normalize_rel_cached(repo_targets[0], eff_root) if repo_targets else ""
        p_edit_abs = _resolve_contained_file(repo_targets[0]) if repo_targets else None
        return _finish_pretool(res_edit, eff_db_p=eff_edit_db, target_rel=rel_first, target_abs=p_edit_abs)

    res_other = _finalize_allow_result(
        pre_ctx_parts,
        db_path=wakeup_db,
        cid=cid,
        root_cid=root_conversation_id,
        active_wakeup=eff_active_wakeup,
        require_sidecar=True,
    )
    return _finish_pretool(res_other, eff_db_p=wakeup_db)


def handle_pre_invocation(
    payload: Any,
    *,
    project_root: Optional[Path | str] = None,
    db_path: Optional[Path | str] = None,
    config: Optional[ConvMeshConfig] = None,
    active_wakeup_enabled: Optional[bool] = None,
) -> Dict[str, Any]:
    if not isinstance(payload, dict):
        return {}
    eff_active_wakeup = is_active_wakeup_enabled() if active_wakeup_enabled is None else bool(active_wakeup_enabled)
    if not eff_active_wakeup:
        return {}
    norm = normalize_hook_input(payload, default_event="PreInvocation")
    cid = norm["conversation_id"]
    if not cid:
        return {}
    root_cid = str(norm.get("root_conversation_id") or "")
    if project_root is not None:
        eff_root = _fast_resolve_path(project_root)
    else:
        eff_root = _resolve_workspace_optional_cached(
            target_file="",
            cwd_hint=norm["cwd_hint"],
            workspace_paths=norm["workspace_paths"],
        )
        if eff_root is None or is_plugin_root_path(eff_root):
            return {}
    if db_path is not None:
        eff_db = _fast_resolve_path(db_path)
    else:
        eff_cfg = config if config is not None else _load_config_fast(eff_root)
        eff_db = _resolve_db_cached(eff_root, eff_cfg, ensure_exclude=False)
    try:
        os.stat(f"{eff_db}.mailbox_open")
    except OSError:
        return {}
    hint = _check_unread_mailbox_hint_fast(eff_db, cid, require_sidecar=True, root_cid=root_cid)
    if not hint:
        return {}
    return {"additionalContext": hint}
