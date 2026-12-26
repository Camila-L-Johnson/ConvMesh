"""Portable PostToolUse hook engine (< 10 ms in-proc, -S -O safe)."""

from __future__ import annotations

import os
import sys
import time
from pathlib import Path

TYPE_CHECKING = False
if TYPE_CHECKING:
    from typing import Any, Callable, Dict, List, Optional, Tuple
    from conv_mesh.config import ConvMeshConfig

from conv_mesh.hooks.pretool import (
    _apply_fast_wal_no_ckpt,
    _ensure_full_config,
    _fast_resolve_path,
    _fast_worktree_id,
    _get_cached_backend,
    _get_git_info_cached,
    _is_ephemeral_fast,
    _is_sqlite_fast_eligible,
    _load_config_fast,
    _normalize_rel_cached,
    _resolve_db_cached,
    _resolve_workspace_cached,
    _resolve_workspace_optional_cached,
    _to_sqlite_ro_uri,
    is_lease_mesh_enabled,
)
from conv_mesh.hooks.wire_adapter import is_command_tool, is_file_edit_tool, normalize_hook_input
from conv_mesh.paths import (
    _is_hard_exclusive_manifest,
    _validate_ttl_ns,
    compute_file_sha256 as _compute_file_sha256,
    is_plugin_root_path,
    resolve_disk_target as _resolve_disk_target,
)

_PRESERVE_MCP_REMAINING_NS = 60_000_000_000
_CREATE_OR_OVERWRITE_TOOLS = frozenset({"write_file", "write_to_file", "write", "create_file", "write_file_content"})
_SQLITE_INT64_MAX = (1 << 63) - 1
_POSTTOOL_CACHE: Dict[Tuple[str, str], Any] = {}


def _load_trusted_posttool_policy(spec: str, expected_sha: str) -> Any:
    clean = str(spec or "").strip()
    if not clean or ":" not in clean:
        return None
    key = (clean, expected_sha)
    if key in _POSTTOOL_CACHE:
        return _POSTTOOL_CACHE[key]
    from conv_mesh.protocols import PostToolPolicy
    import importlib

    mod_name, attr_name = clean.split(":", 1)
    mod = importlib.import_module(mod_name)
    obj = getattr(mod, attr_name)
    if callable(obj):
        obj = obj()
    if isinstance(obj, PostToolPolicy):
        if len(_POSTTOOL_CACHE) >= 32:
            _POSTTOOL_CACHE.clear()
        _POSTTOOL_CACHE[key] = obj
        return obj
    return None


def _release_hook_slot_safe(
    backend: Any,
    slot_key: str,
    cid: str,
    *,
    has_error: bool = False,
    health_provider: Any = None,
    config: Any = None,
) -> Dict[str, Any]:
    from conv_mesh.backend import try_normalize_slot_key

    norm_slot = try_normalize_slot_key(
        slot_key,
        default_node_id=backend.default_node_id,
        config=getattr(backend, "config", None) or config,
    ) or slot_key

    status_res = backend.get_slot_status(norm_slot)
    slot_row = status_res.get("slot") if isinstance(status_res, dict) else None
    if slot_row is None or str(slot_row.get("health_state")) == "CLEAN_FREE":
        return {"ok": True, "action": "already_free", "status": "ALREADY_FREE", "health_state": "CLEAN_FREE"}

    if str(slot_row.get("owner_cid") or "") != cid:
        return {"ok": True, "action": "skipped_not_owner", "status": str(slot_row.get("health_state") or "HELD")}

    holder_pid = int(slot_row.get("pid") or 0)
    if holder_pid not in (0, os.getpid()):
        return {"ok": True, "action": "skipped_live_runner", "status": "HELD_BY_RUNNER"}

    slot_intent = str(slot_row.get("intent_summary") or "")
    slot_exp_ns = int(slot_row.get("expires_ns") or 0)
    if holder_pid == 0 and (not slot_intent.startswith("[hook]")) and (slot_exp_ns - time.time_ns()) > _PRESERVE_MCP_REMAINING_NS:
        return {"ok": True, "action": "preserved_explicit_mcp_claim", "status": "HELD", "health_state": "HELD"}

    tok = int(slot_row.get("fencing_token") or 0)
    short_slot = norm_slot.split(":", 1)[1].strip().lower() if ":" in norm_slot else norm_slot.strip().lower()
    rel_gated_attr = getattr(backend, "release_health_gated_slots", None)
    taint_gated = (
        set(rel_gated_attr or ())
        | set(getattr(backend, "health_gated_slots", None) or ())
        | set(getattr(backend, "_health_gated_slots", None) or ())
    )
    for cfg_obj in (getattr(backend, "config", None), config):
        if cfg_obj is not None:
            taint_gated |= set(getattr(cfg_obj, "health_gated_slots", None) or ())
    probe_gated = set(rel_gated_attr) if rel_gated_attr is not None else taint_gated
    taint_reason = "HOOK_COMMAND_ERROR" if (has_error and short_slot in taint_gated) else ""
    eff_hp = getattr(backend, "health_provider", None) or health_provider
    eff_probe: Optional[Callable[..., Any]] = None
    if short_slot in probe_gated and (not taint_reason) and eff_hp is not None and hasattr(eff_hp, "evaluate_slot_release_health"):
        def _lazy_posttool_probe(
            *,
            acquired_ns: int = 0,
            fencing_token: int = 0,
            consume: bool = False,
            baseline_vram_mb: Optional[float] = None,
        ) -> Any:
            try:
                return eff_hp.evaluate_slot_release_health(
                    norm_slot,
                    acquired_ns=acquired_ns,
                    fencing_token=fencing_token,
                    consume=consume,
                    baseline_vram_mb=baseline_vram_mb,
                )
            except TypeError:
                try:
                    return eff_hp.evaluate_slot_release_health(
                        norm_slot,
                        acquired_ns=acquired_ns,
                        fencing_token=fencing_token,
                        consume=consume,
                    )
                except TypeError:
                    return eff_hp.evaluate_slot_release_health(norm_slot)

        eff_probe = _lazy_posttool_probe
    try:
        return backend.release_slot(
            norm_slot,
            cid,
            fencing_token=tok,
            health_probe=eff_probe,
            force_taint_reason=taint_reason,
        )
    except TypeError:
        eff_hc: Any = None
        if eff_probe is not None:
            try:
                eff_hc = eff_probe()
            except Exception:
                taint_reason = "HOOK_RELEASE_HEALTH_PROBE_ERROR"
        try:
            return backend.release_slot(
                norm_slot,
                cid,
                fencing_token=tok,
                health_check=eff_hc,
                force_taint_reason=taint_reason,
            )
        except TypeError:
            return backend.release_slot(norm_slot, cid)


def _release_hook_manifest_safe(
    backend: Any,
    manifest_rel: str,
    cid: str,
) -> Dict[str, Any]:
    clean_rel = str(manifest_rel or "").strip()
    if not clean_rel or not cid:
        return {"ok": True, "action": "skipped_empty"}
    try:
        snap = backend.status_snapshot()
    except Exception:
        return {"ok": False, "action": "status_error"}
    norm_target = clean_rel.replace("\\", "/").lower()
    matched_row: Optional[Dict[str, Any]] = None
    for row in (snap.get("manifests") or ()) if isinstance(snap, dict) else ():
        if not isinstance(row, dict):
            continue
        r_path = str(row.get("canonical_rel_path") or "").replace("\\", "/").lower()
        if r_path == norm_target:
            matched_row = row
            break
    if matched_row is None:
        return {"ok": True, "action": "already_free"}
    if str(matched_row.get("owner_cid") or "") != cid:
        return {"ok": True, "action": "skipped_not_owner"}
    intent = str(matched_row.get("intent_summary") or "")
    if not intent.startswith("[hook]"):
        return {"ok": True, "action": "preserved_explicit_mcp_claim"}
    try:
        return backend.release_manifest(clean_rel, cid)
    except Exception:
        return {"ok": False, "action": "release_error"}


def _fast_sqlite_refresh_or_release(
    db_path: Path,
    worktree_id: str,
    repo_files: List[str],
    owner_cid: str,
    *,
    explicit_rel: bool,
    auto_rel: bool,
    project_root: Path,
    config: ConvMeshConfig,
    hydrate_empty_sha: bool = True,
) -> bool:
    cur_ns = time.time_ns()
    norm_items: List[Tuple[str, str, bool]] = []
    for tf in repo_files:
        rel = _normalize_rel_cached(tf, project_root)
        if rel:
            norm_items.append((tf, rel, _is_hard_exclusive_manifest(rel, config.effective_manifests)))
    if not norm_items:
        return True

    eff_skew = getattr(config, "max_clock_skew_sec", 0.0)
    eff_min_ttl = getattr(config, "min_ttl_sec", 0.0)
    validated_ttl_ns: Dict[bool, int] = {}
    for _tf, _rel, is_m in norm_items:
        should_rel = explicit_rel or (auto_rel and not is_m)
        if not should_rel and is_m not in validated_ttl_ns:
            eff_ttl = config.manifest_ttl_sec if is_m else config.advisory_file_ttl_sec
            ttl_ok, eff_ttl_ns, _ttl_err = _validate_ttl_ns(
                eff_ttl,
                max_clock_skew_sec=eff_skew,
                min_ttl_sec=eff_min_ttl,
            )
            if not ttl_ok:
                return False
            validated_ttl_ns[is_m] = eff_ttl_ns

    if not db_path.is_file():
        return True
    any_manifest = any(is_m for _tf, _rel, is_m in norm_items)

    sqlite3 = sys.modules.get("sqlite3")
    if sqlite3 is None:
        import _sqlite3 as sqlite3  # type: ignore[no-redef]
    precomputed_shas: Dict[str, str] = {}
    if any_manifest and not explicit_rel:
        for tf, rel, is_m in norm_items:
            if is_m:
                dt = _resolve_disk_target(tf, rel, project_root, enforce_root=True)
                sha_val = _compute_file_sha256(dt) if dt is not None else ""
                if sha_val:
                    precomputed_shas[rel] = sha_val
    conn: Any = None
    eff_timeout = 5.0 if (any_manifest or explicit_rel or auto_rel) else 0.35
    eff_busy_ms = 5000 if (any_manifest or explicit_rel or auto_rel) else 250
    try:
        conn = sqlite3.connect(str(db_path), timeout=eff_timeout, isolation_level=None)
        _apply_fast_wal_no_ckpt(sqlite3, conn)
        if (not any_manifest) and (not explicit_rel) and (not auto_rel):
            # Read-only TTL refresh hysteresis: skip SQLite write lock when advisory lease is still fresh (>= 75% TTL)
            min_rem_ns = max(1, (validated_ttl_ns[False] * 3) // 4)
            try:
                conn.execute("PRAGMA busy_timeout=150;")
                placeholders = ",".join("?" for _ in norm_items)
                rels = [rel for _tf, rel, _is_m in norm_items]
                rows_ro = conn.execute(
                    f"SELECT canonical_rel_path, owner_cid, expires_ns, file_sha256 FROM file_leases "
                    f"WHERE worktree_id = ? AND canonical_rel_path IN ({placeholders})",
                    (worktree_id, *rels),
                ).fetchall()
                by_rel = {str(r[0]): (str(r[1] or ""), int(r[2] or 0), str(r[3] or "")) for r in rows_ro}
                needs_write = False
                for rel in rels:
                    info = by_rel.get(rel)
                    if info is None:
                        continue
                    r_owner, r_exp, r_sha = info
                    # Hydrate empty file_sha256 once for newly created files while preserving >=75% TTL hysteresis
                    if r_owner == owner_cid and ((r_exp - cur_ns) < min_rem_ns or (hydrate_empty_sha and not r_sha)):
                        needs_write = True
                        break
                if not needs_write:
                    return True
            except sqlite3.Error:
                pass

        conn.execute(f"PRAGMA busy_timeout={eff_busy_ms};")
        conn.execute("PRAGMA synchronous=NORMAL;")
        conn.execute("BEGIN IMMEDIATE")
        for _tf, rel, is_manifest in norm_items:
            should_release = explicit_rel or (auto_rel and not is_manifest)
            row = conn.execute(
                "SELECT owner_cid, file_sha256 FROM file_leases WHERE worktree_id = ? AND canonical_rel_path = ?",
                (worktree_id, rel),
            ).fetchone()
            if row is None or str(row[0]) != owner_cid:
                continue
            if should_release:
                conn.execute(
                    "DELETE FROM file_leases WHERE worktree_id = ? AND canonical_rel_path = ? AND owner_cid = ?",
                    (worktree_id, rel, owner_cid),
                )
            else:
                exp_ns = min(_SQLITE_INT64_MAX, cur_ns + validated_ttl_ns[is_manifest])
                existing_sha = str(row[1] or "").strip()
                if is_manifest:
                    new_sha = precomputed_shas.get(rel, "")
                elif hydrate_empty_sha and not existing_sha:
                    dt = _resolve_disk_target(_tf, rel, project_root, enforce_root=True)
                    new_sha = _compute_file_sha256(dt) if dt is not None else ""
                else:
                    new_sha = ""
                if new_sha:
                    conn.execute(
                        """
                        UPDATE file_leases
                           SET file_sha256 = ?, expires_ns = MAX(expires_ns, ?), last_edit_ns = ?
                         WHERE worktree_id = ? AND canonical_rel_path = ? AND owner_cid = ?
                        """,
                        (new_sha, exp_ns, cur_ns, worktree_id, rel, owner_cid),
                    )
                    continue
                conn.execute(
                    """
                    UPDATE file_leases
                       SET expires_ns = MAX(expires_ns, ?), last_edit_ns = ?
                     WHERE worktree_id = ? AND canonical_rel_path = ? AND owner_cid = ?
                    """,
                    (exp_ns, cur_ns, worktree_id, rel, owner_cid),
                )
        conn.execute("COMMIT")
        return True
    except sqlite3.OperationalError as exc:
        if conn is not None and conn.in_transaction:
            try:
                conn.execute("ROLLBACK")
            except Exception:
                pass
        low_err = str(exc).lower()
        if (not any_manifest) and (not explicit_rel) and (not auto_rel) and ("locked" in low_err or "busy" in low_err):
            return True
        return False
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


def _refresh_or_release_file_leases(
    backend: Any,
    repo_files: List[str],
    owner_cid: str,
    *,
    explicit_rel: bool,
    auto_rel: bool,
    project_root: Path,
    config: ConvMeshConfig,
) -> None:
    from conv_mesh.sqlite_backend import _compute_file_sha256, _resolve_disk_target

    cur_ns = time.time_ns()
    wt_id = str(getattr(backend, "worktree_id", "main") or "main")
    norm_rels = [_normalize_rel_cached(tf, project_root) for tf in repo_files]
    norm_rels = [r for r in norm_rels if r]
    active_by_key: Dict[str, str] = {}
    if norm_rels and hasattr(backend, "get_file_lease_owners"):
        try:
            active_by_key = dict(backend.get_file_lease_owners(norm_rels, now_ns=cur_ns) or {})
        except Exception:
            active_by_key = {}
    else:
        snap = backend.status_snapshot(now_ns=cur_ns)
        for coll in ("manifests", "advisory_files"):
            for item in snap.get(coll) or ():
                if str(item.get("worktree_id") or "main") == wt_id:
                    active_by_key[str(item.get("canonical_rel_path") or "")] = str(item.get("owner_cid") or "")

    for tf in repo_files:
        rel = _normalize_rel_cached(tf, project_root)
        if not rel or active_by_key.get(rel) != owner_cid:
            continue
        is_manifest = _is_hard_exclusive_manifest(rel, config.effective_manifests)
        should_release = explicit_rel or (auto_rel and not is_manifest)
        if should_release:
            if is_manifest:
                backend.release_manifest(tf, owner_cid, now_ns=cur_ns)
            else:
                backend.release_advisory_file(tf, owner_cid, release=True, now_ns=cur_ns)
        elif is_manifest:
            dt = _resolve_disk_target(tf, rel, project_root, enforce_root=True)
            new_sha = _compute_file_sha256(dt) if dt is not None else ""
            backend.claim_manifest(
                tf,
                owner_cid,
                file_sha256=new_sha,
                ttl_sec=config.manifest_ttl_sec,
                now_ns=cur_ns,
            )
        else:
            backend.release_advisory_file(
                tf,
                owner_cid,
                release=False,
                ttl_sec=config.advisory_file_ttl_sec,
                now_ns=cur_ns,
            )


def _fast_sqlite_release_hook_leases_on_error(
    db_path: Path,
    worktree_id: str,
    repo_files: List[str],
    owner_cid: str,
    *,
    project_root: Path,
) -> bool:
    if not db_path.is_file():
        return True
    rels = [_normalize_rel_cached(tf, project_root) for tf in repo_files]
    rels = [r for r in rels if r]
    if not rels:
        return True
    sqlite3 = sys.modules.get("sqlite3")
    if sqlite3 is None:
        import _sqlite3 as sqlite3  # type: ignore[no-redef]
    conn: Any = None
    try:
        conn = sqlite3.connect(str(db_path), timeout=5.0, isolation_level=None)
        _apply_fast_wal_no_ckpt(sqlite3, conn)
        conn.execute("PRAGMA busy_timeout=5000;")
        conn.execute("PRAGMA synchronous=NORMAL;")
        conn.execute("BEGIN IMMEDIATE")
        for rel in rels:
            row = conn.execute(
                "SELECT owner_cid, intent_summary FROM file_leases WHERE worktree_id = ? AND canonical_rel_path = ?",
                (worktree_id, rel),
            ).fetchone()
            if row is None or str(row[0] or "") != owner_cid:
                continue
            intent = str(row[1] or "")
            if not intent.startswith("[hook]"):
                continue
            conn.execute(
                "DELETE FROM file_leases WHERE worktree_id = ? AND canonical_rel_path = ? AND owner_cid = ?",
                (worktree_id, rel, owner_cid),
            )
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


def _release_hook_file_leases_on_error(
    backend: Any,
    repo_files: List[str],
    owner_cid: str,
    *,
    project_root: Path,
    config: ConvMeshConfig,
) -> None:
    cur_ns = time.time_ns()
    wt_id = str(getattr(backend, "worktree_id", "main") or "main")
    norm_rels = {_normalize_rel_cached(tf, project_root) for tf in repo_files}
    norm_rels.discard("")
    if not norm_rels:
        return
    try:
        snap = backend.status_snapshot(now_ns=cur_ns)
    except Exception:
        return
    if not isinstance(snap, dict):
        return
    for coll in ("manifests", "advisory_files"):
        for row in snap.get(coll) or ():
            if not isinstance(row, dict):
                continue
            if str(row.get("worktree_id") or "main") != wt_id:
                continue
            rel = str(row.get("canonical_rel_path") or "")
            if rel not in norm_rels:
                continue
            if str(row.get("owner_cid") or "") != owner_cid:
                continue
            intent = str(row.get("intent_summary") or "")
            if not intent.startswith("[hook]"):
                continue
            try:
                if coll == "manifests" or _is_hard_exclusive_manifest(rel, config.effective_manifests):
                    backend.release_manifest(rel, owner_cid, now_ns=cur_ns)
                else:
                    backend.release_advisory_file(rel, owner_cid, release=True, now_ns=cur_ns)
            except Exception:
                pass


def _has_hook_owned_state_ro(
    db_path: Path,
    worktree_id: str,
    cid: str,
    table_prefix: str = "mesh_",
) -> bool:
    sqlite3 = sys.modules.get("sqlite3")
    if sqlite3 is None:
        import _sqlite3 as sqlite3  # type: ignore[no-redef]
    slots_tbl = f"{table_prefix}slots"
    conn: Any = None
    try:
        conn = sqlite3.connect(_to_sqlite_ro_uri(db_path), uri=True, timeout=1.0)
        try:
            f_row = conn.execute(
                "SELECT 1 FROM file_leases WHERE worktree_id = ? AND owner_cid = ? AND intent_summary LIKE '[hook]%' LIMIT 1",
                (worktree_id, cid),
            ).fetchone()
            if f_row is not None:
                return True
        except Exception:
            pass
        try:
            s_rows = conn.execute(
                f"SELECT pid, mode, intent_summary FROM {slots_tbl} WHERE health_state = 'HELD' AND owner_cid = ?",
                (cid,),
            ).fetchall()
            cur_pid = os.getpid()
            for r_pid, r_mode, r_intent in s_rows:
                if str(r_mode or "").upper() == "SHARED_PARENT":
                    continue
                if int(r_pid or 0) not in (0, cur_pid):
                    continue
                if str(r_intent or "").startswith("[hook]"):
                    return True
        except Exception:
            pass
        return False
    except Exception:
        return True
    finally:
        if conn is not None:
            try:
                conn.close()
            except Exception:
                pass


def handle_stop(
    payload: Any,
    *,
    project_root: Optional[Path | str] = None,
    db_path: Optional[Path | str] = None,
    config: Optional[ConvMeshConfig] = None,
    backend: Any = None,
) -> Dict[str, Any]:
    if not isinstance(payload, dict):
        return {}
    norm = normalize_hook_input(payload, default_event="Stop")
    cid = norm["conversation_id"]
    if not cid:
        return {}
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
    eff_cfg = config if config is not None else _load_config_fast(eff_root)
    eff_db = _fast_resolve_path(db_path) if db_path is not None else _resolve_db_cached(eff_root, eff_cfg, ensure_exclude=False)
    if backend is None and _is_sqlite_fast_eligible(None, eff_cfg):
        if not eff_db.is_file():
            return {}
        wt_id_fast = _fast_worktree_id(eff_root)
        eff_prefix = str(getattr(eff_cfg, "table_prefix", "mesh_") or "mesh_").strip() or "mesh_"
        if not _has_hook_owned_state_ro(eff_db, wt_id_fast, cid, eff_prefix):
            return {}

    eff_cfg = _ensure_full_config(eff_root, eff_cfg)
    eff_hp: Any = None
    if getattr(eff_cfg, "trusted", False) and getattr(eff_cfg, "health_provider", ""):
        from conv_mesh.health import create_default_health_provider

        try:
            eff_hp = create_default_health_provider(config=eff_cfg)
        except Exception:
            eff_hp = None

    if backend is not None:
        eff_backend = backend
    else:
        eff_backend = _get_cached_backend(
            db_path=eff_db,
            project_root=eff_root,
            config=eff_cfg,
            health_provider=eff_hp,
        )

    try:
        snap = eff_backend.status_snapshot()
    except Exception:
        return {}
    if not isinstance(snap, dict):
        return {}

    wt_id = str(getattr(eff_backend, "worktree_id", "main") or "main")
    for row in snap.get("advisory_files") or ():
        if not isinstance(row, dict):
            continue
        if str(row.get("worktree_id") or "main") != wt_id:
            continue
        if str(row.get("owner_cid") or "") != cid:
            continue
        if not str(row.get("intent_summary") or "").startswith("[hook]"):
            continue
        rel = str(row.get("canonical_rel_path") or "")
        if rel:
            try:
                eff_backend.release_advisory_file(rel, cid, release=True)
            except Exception:
                pass

    for row in snap.get("manifests") or ():
        if not isinstance(row, dict):
            continue
        if str(row.get("worktree_id") or "main") != wt_id:
            continue
        if str(row.get("owner_cid") or "") != cid:
            continue
        if not str(row.get("intent_summary") or "").startswith("[hook]"):
            continue
        rel = str(row.get("canonical_rel_path") or "")
        if rel:
            try:
                eff_backend.release_manifest(rel, cid)
            except Exception:
                pass

    cur_pid = os.getpid()
    for slot in snap.get("slots") or ():
        if not isinstance(slot, dict):
            continue
        if str(slot.get("health_state") or "") != "HELD":
            continue
        if str(slot.get("mode") or "").upper() == "SHARED_PARENT":
            continue
        if str(slot.get("owner_cid") or "") != cid:
            continue
        if int(slot.get("pid") or 0) not in (0, cur_pid):
            continue
        if not str(slot.get("intent_summary") or "").startswith("[hook]"):
            continue
        slot_key = str(slot.get("slot_key") or "").strip()
        if slot_key:
            try:
                _release_hook_slot_safe(
                    eff_backend,
                    slot_key,
                    cid,
                    has_error=False,
                    health_provider=eff_hp,
                    config=eff_cfg,
                )
            except Exception:
                pass

    return {}


def handle_post_tool_use(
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
) -> Dict[str, Any]:
    if not isinstance(payload, dict):
        return {}

    norm = normalize_hook_input(payload, default_event="PostToolUse")
    tool_name = norm["tool_name"]
    tool_args = norm["tool_args"]
    cid = norm["conversation_id"]
    target_files: List[str] = norm["target_files"]
    command_line: str = norm["command_line"]
    cwd_hint: str = norm["cwd_hint"]
    ws_paths: List[str] = norm["workspace_paths"]
    has_error: bool = bool(norm["has_error"])
    explicit_release: bool = bool(norm["release_lease"])

    is_cmd = is_command_tool(tool_name)
    is_edit = is_file_edit_tool(tool_name) and bool(target_files)
    if not is_cmd and not is_edit:
        return {}

    if project_root is not None:
        eff_root = _fast_resolve_path(project_root)
    else:
        primary = target_files[0] if target_files else ""
        eff_root = _resolve_workspace_optional_cached(
            target_file=primary,
            cwd_hint=cwd_hint,
            workspace_paths=ws_paths,
        )
        if eff_root is None or is_plugin_root_path(eff_root):
            return {}

    eff_cfg = config if config is not None else _load_config_fast(eff_root, force_full=(policy is not None))
    eff_lease_enabled = is_lease_mesh_enabled() if lease_mesh_enabled is None else bool(lease_mesh_enabled)

    if is_cmd:
        if not eff_lease_enabled:
            return {}
        from conv_mesh.hooks.shell_parser import infer_command_manifests, match_command_rules

        matched_rules = match_command_rules(command_line, eff_cfg.command_rules) if eff_cfg.command_rules else []
        inferred_manifests = infer_command_manifests(command_line, matched_rules, eff_root)
        if not matched_rules and not inferred_manifests:
            return {}
        eff_cfg = _ensure_full_config(eff_root, eff_cfg)
        eff_hp = health_provider
        if eff_hp is None and eff_cfg.trusted and eff_cfg.health_provider:
            from conv_mesh.health import create_default_health_provider

            try:
                eff_hp = create_default_health_provider(config=eff_cfg)
            except Exception:
                eff_hp = None
        eff_db = _fast_resolve_path(db_path) if db_path is not None else _resolve_db_cached(eff_root, eff_cfg)
        if backend is not None:
            eff_backend = backend
        elif backend_factory is not None:
            eff_backend = backend_factory()
        else:
            eff_backend = _get_cached_backend(
                db_path=eff_db,
                project_root=eff_root,
                config=eff_cfg,
                health_provider=eff_hp,
            )
        for rule in matched_rules:
            _release_hook_slot_safe(
                eff_backend,
                str(rule.slot),
                cid,
                has_error=has_error,
                health_provider=eff_hp,
                config=eff_cfg,
            )
        for rel_m in inferred_manifests:
            _release_hook_manifest_safe(eff_backend, rel_m, cid)
        return {}

    repo_targets = [tf for tf in target_files if not _is_ephemeral_fast(tf, eff_root)]
    if not repo_targets:
        return {}

    eff_policy = policy
    if eff_policy is None and eff_cfg.trusted and eff_cfg.posttool_provider:
        try:
            eff_policy = _load_trusted_posttool_policy(eff_cfg.posttool_provider, eff_cfg.config_sha256)
        except Exception:
            eff_policy = None

    violations: List[Dict[str, Any]] = []
    ctx_parts: List[str] = []

    if eff_policy is not None:
        try:
            from conv_mesh.paths import HookContext
        except ImportError:
            from conv_mesh.protocols import HookContext

        git_info = _get_git_info_cached(eff_root) if (db_path is None and getattr(eff_policy, "needs_git_info", True)) else None
        ctx = HookContext(
            hook_event="PostToolUse",
            tool_name=tool_name,
            tool_args=tool_args,
            conversation_id=cid,
            workspace_root=eff_root,
            target_files=list(repo_targets),
            command=command_line,
            raw_payload=payload,
            config=eff_cfg,
            backend=backend,
            git_info=git_info,
            extra={"has_error": has_error, "host_schema": norm["host_schema"]},
        )
        res = eff_policy.inspect_post_tool(ctx)
        if isinstance(res, dict):
            v_list = res.get("violations")
            if isinstance(v_list, list):
                violations.extend(v for v in v_list if isinstance(v, dict))
            add_ctx = str(res.get("additionalContext") or "").strip()
            if add_ctx:
                ctx_parts.append(add_ctx)

    if not has_error and eff_lease_enabled:
        eff_db = _fast_resolve_path(db_path) if db_path is not None else _resolve_db_cached(eff_root, eff_cfg)
        auto_rel = bool(eff_cfg.auto_release_advisory_on_posttool) and not violations
        hydrate_sha = str(tool_name or "").strip().lower() in _CREATE_OR_OVERWRITE_TOOLS
        handled = False
        if _is_sqlite_fast_eligible(backend, eff_cfg):
            wt_id = _fast_worktree_id(eff_root)
            handled = _fast_sqlite_refresh_or_release(
                eff_db,
                wt_id,
                repo_targets,
                cid,
                explicit_rel=explicit_release,
                auto_rel=auto_rel,
                project_root=eff_root,
                config=eff_cfg,
                hydrate_empty_sha=hydrate_sha,
            )
        if not handled:
            eff_cfg = _ensure_full_config(eff_root, eff_cfg)
            if backend is not None:
                eff_backend = backend
            elif backend_factory is not None:
                eff_backend = backend_factory()
            else:
                eff_backend = _get_cached_backend(
                    db_path=eff_db,
                    project_root=eff_root,
                    config=eff_cfg,
                    health_provider=health_provider,
                )
            _refresh_or_release_file_leases(
                eff_backend,
                repo_targets,
                cid,
                explicit_rel=explicit_release,
                auto_rel=auto_rel,
                project_root=eff_root,
                config=eff_cfg,
            )
    elif has_error and eff_lease_enabled:
        eff_db = _fast_resolve_path(db_path) if db_path is not None else _resolve_db_cached(eff_root, eff_cfg, ensure_exclude=False)
        handled_err = False
        if _is_sqlite_fast_eligible(backend, eff_cfg):
            wt_id = _fast_worktree_id(eff_root)
            handled_err = _fast_sqlite_release_hook_leases_on_error(
                eff_db,
                wt_id,
                repo_targets,
                cid,
                project_root=eff_root,
            )
        if not handled_err:
            eff_cfg = _ensure_full_config(eff_root, eff_cfg)
            if backend is not None:
                eff_backend = backend
            elif backend_factory is not None:
                eff_backend = backend_factory()
            else:
                eff_backend = _get_cached_backend(
                    db_path=eff_db,
                    project_root=eff_root,
                    config=eff_cfg,
                    health_provider=health_provider,
                )
            _release_hook_file_leases_on_error(
                eff_backend,
                repo_targets,
                cid,
                project_root=eff_root,
                config=eff_cfg,
            )

    if violations or ctx_parts:
        out: Dict[str, Any] = {}
        if ctx_parts:
            out["additionalContext"] = "\n".join(ctx_parts)
        if violations:
            out["violations"] = violations
        return out
    return {}
