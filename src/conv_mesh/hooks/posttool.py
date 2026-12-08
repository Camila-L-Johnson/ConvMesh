"""Portable PostToolUse hook engine (< 10 ms in-proc, -S -O safe)."""

from __future__ import annotations

import os
import time
from pathlib import Path

TYPE_CHECKING = False
if TYPE_CHECKING:
    from typing import Any, Callable, Dict, List, Optional, Tuple
    from conv_mesh.config import ConvMeshConfig

from conv_mesh.hooks.pretool import (
    _ensure_full_config,
    _fast_worktree_id,
    _get_cached_backend,
    _get_git_info_cached,
    _is_ephemeral_fast,
    _is_sqlite_fast_eligible,
    _load_config_fast,
    _normalize_rel_cached,
    _resolve_db_cached,
    _resolve_workspace_cached,
    is_lease_mesh_enabled,
)
from conv_mesh.hooks.wire_adapter import is_command_tool, is_file_edit_tool, normalize_hook_input
from conv_mesh.paths import _is_hard_exclusive_manifest

_PRESERVE_MCP_REMAINING_NS = 60_000_000_000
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
    gated = (
        set(getattr(backend, "release_health_gated_slots", None) or ())
        | set(getattr(backend, "health_gated_slots", None) or ())
        | set(getattr(backend, "_health_gated_slots", None) or ())
    )
    for cfg_obj in (getattr(backend, "config", None), config):
        if cfg_obj is not None:
            gated |= set(getattr(cfg_obj, "health_gated_slots", None) or ())
    taint_reason = "HOOK_COMMAND_ERROR" if (has_error and short_slot in gated) else ""
    eff_hp = getattr(backend, "health_provider", None) or health_provider
    eff_probe: Optional[Callable[..., Any]] = None
    if short_slot in gated and (not taint_reason) and eff_hp is not None and hasattr(eff_hp, "evaluate_slot_release_health"):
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
) -> bool:
    if not db_path.is_file():
        return True
    import sqlite3

    cur_ns = time.time_ns()
    norm_items: List[Tuple[str, str, bool]] = []
    for tf in repo_files:
        rel = _normalize_rel_cached(tf, project_root)
        if rel:
            norm_items.append((tf, rel, _is_hard_exclusive_manifest(rel, config.effective_manifests)))
    if not norm_items:
        return True
    any_manifest = any(is_m for _tf, _rel, is_m in norm_items)
    precomputed_shas: Dict[str, str] = {}
    if any_manifest and not explicit_rel:
        from conv_mesh.sqlite_backend import _compute_file_sha256, _resolve_disk_target

        for tf, rel, is_m in norm_items:
            if is_m:
                dt = _resolve_disk_target(tf, rel, project_root, enforce_root=True)
                sha_val = _compute_file_sha256(dt) if dt is not None else ""
                if sha_val:
                    precomputed_shas[rel] = sha_val
    conn: Optional[sqlite3.Connection] = None
    eff_timeout = 5.0 if (any_manifest or explicit_rel or auto_rel) else 0.35
    eff_busy_ms = 5000 if (any_manifest or explicit_rel or auto_rel) else 250
    try:
        if (not any_manifest) and (not explicit_rel) and (not auto_rel):
            # Read-only TTL refresh hysteresis: skip SQLite write lock when advisory lease is still fresh (>= 75% TTL)
            min_rem_ns = max(1, int(float(config.advisory_file_ttl_sec) * 0.75 * 1e9))
            ro_conn: Optional[sqlite3.Connection] = None
            try:
                from urllib.parse import quote as _url_quote

                ro_uri = f"file:{_url_quote(db_path.as_posix(), safe='/:')}?mode=ro"
                ro_conn = sqlite3.connect(ro_uri, uri=True, timeout=0.2, isolation_level=None)
                ro_conn.execute("PRAGMA busy_timeout=150;")
                placeholders = ",".join("?" for _ in norm_items)
                rels = [rel for _tf, rel, _is_m in norm_items]
                rows_ro = ro_conn.execute(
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
                    if r_owner == owner_cid and ((r_exp - cur_ns) < min_rem_ns or not r_sha):
                        needs_write = True
                        break
                if not needs_write:
                    return True
            except sqlite3.Error:
                pass
            finally:
                if ro_conn is not None:
                    try:
                        ro_conn.close()
                    except sqlite3.Error:
                        pass

        conn = sqlite3.connect(str(db_path), timeout=eff_timeout, isolation_level=None)
        conn.row_factory = sqlite3.Row
        conn.execute(f"PRAGMA busy_timeout={eff_busy_ms};")
        conn.execute("PRAGMA synchronous=NORMAL;")
        conn.execute("BEGIN IMMEDIATE")
        for _tf, rel, is_manifest in norm_items:
            should_release = explicit_rel or (auto_rel and not is_manifest)
            row = conn.execute(
                "SELECT owner_cid, file_sha256 FROM file_leases WHERE worktree_id = ? AND canonical_rel_path = ?",
                (worktree_id, rel),
            ).fetchone()
            if row is None or str(row["owner_cid"]) != owner_cid:
                continue
            if should_release:
                conn.execute(
                    "DELETE FROM file_leases WHERE worktree_id = ? AND canonical_rel_path = ? AND owner_cid = ?",
                    (worktree_id, rel, owner_cid),
                )
            else:
                eff_ttl = config.manifest_ttl_sec if is_manifest else config.advisory_file_ttl_sec
                exp_ns = min(_SQLITE_INT64_MAX, cur_ns + max(1, int(float(eff_ttl) * 1e9)))
                existing_sha = str(row["file_sha256"] or "").strip()
                if is_manifest:
                    new_sha = precomputed_shas.get(rel, "")
                elif not existing_sha:
                    from conv_mesh.sqlite_backend import (
                        _compute_file_sha256 as _post_sha256,
                        _resolve_disk_target as _post_resolve_disk,
                    )

                    dt = _post_resolve_disk(_tf, rel, project_root, enforce_root=True)
                    new_sha = _post_sha256(dt) if dt is not None else ""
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
        eff_root = Path(project_root).expanduser().resolve()
    else:
        primary = target_files[0] if target_files else ""
        eff_root = _resolve_workspace_cached(
            target_file=primary,
            cwd_hint=cwd_hint,
            workspace_paths=ws_paths,
        )

    eff_cfg = config if config is not None else _load_config_fast(eff_root, force_full=(policy is not None))
    eff_lease_enabled = is_lease_mesh_enabled() if lease_mesh_enabled is None else bool(lease_mesh_enabled)

    if is_cmd:
        if not eff_cfg.command_rules or not eff_lease_enabled:
            return {}
        from conv_mesh.hooks.shell_parser import match_command_rules

        matched_rules = match_command_rules(command_line, eff_cfg.command_rules)
        if not matched_rules:
            return {}
        eff_cfg = _ensure_full_config(eff_root, eff_cfg)
        eff_hp = health_provider
        if eff_hp is None and eff_cfg.trusted and eff_cfg.health_provider:
            from conv_mesh.health import create_default_health_provider

            try:
                eff_hp = create_default_health_provider(config=eff_cfg)
            except Exception:
                eff_hp = None
        eff_db = Path(db_path).resolve() if db_path is not None else _resolve_db_cached(eff_root, eff_cfg)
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
        eff_db = Path(db_path).resolve() if db_path is not None else _resolve_db_cached(eff_root, eff_cfg)
        auto_rel = bool(eff_cfg.auto_release_advisory_on_posttool) and not violations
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

    if violations or ctx_parts:
        out: Dict[str, Any] = {}
        if ctx_parts:
            out["additionalContext"] = "\n".join(ctx_parts)
        if violations:
            out["violations"] = violations
        return out
    return {}
