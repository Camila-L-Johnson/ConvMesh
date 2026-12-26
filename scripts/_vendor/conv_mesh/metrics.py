"""Local pure-stdlib 6-family optimization telemetry engine for conv-mesh.

Zero outbound telemetry and zero external dependencies. Stores additive
counters, hot-file contention stats, and opt-in bounded latency samples inside
the workspace SQLite WAL database. Never imported on steady-state read-only
PreToolUse paths when [metrics] profile is 'off' or 'minimal'.
"""

from __future__ import annotations

import math
import os
import sqlite3
import threading
import time
from pathlib import Path
from typing import Any, Dict, List, Mapping, Optional, Sequence, Set, Tuple
from urllib.parse import quote

VALID_METRICS_PROFILES: Tuple[str, ...] = ("off", "minimal", "finops", "hardware", "full")
DEFAULT_METRICS_PROFILE = "minimal"
DEFAULT_LATENCY_RING_SIZE = 256
DEFAULT_TOP_HOTSPOTS = 10

_METRICS_SCHEMA_STATEMENTS: Tuple[str, ...] = (
    """
    CREATE TABLE IF NOT EXISTS mesh_metric_counters (
        metric_key TEXT PRIMARY KEY,
        value_num REAL NOT NULL DEFAULT 0.0,
        updated_ns INTEGER NOT NULL
    )
    """,
    """
    CREATE TABLE IF NOT EXISTS mesh_metric_hotspots (
        resource_key TEXT PRIMARY KEY,
        collisions INTEGER NOT NULL DEFAULT 0,
        occ_blocks INTEGER NOT NULL DEFAULT 0,
        symbol_overlaps INTEGER NOT NULL DEFAULT 0,
        last_seen_ns INTEGER NOT NULL
    )
    """,
    """
    CREATE TABLE IF NOT EXISTS mesh_metric_samples (
        sample_id INTEGER PRIMARY KEY AUTOINCREMENT,
        metric_kind TEXT NOT NULL,
        value_ms REAL NOT NULL,
        recorded_ns INTEGER NOT NULL
    )
    """,
    "CREATE INDEX IF NOT EXISTS idx_mesh_metric_samples_kind ON mesh_metric_samples(metric_kind, sample_id)",
)

_METRICS_SCHEMA_LOCK = threading.Lock()
_METRICS_SCHEMA_READY: Set[str] = set()


def _make_metrics_db_key(db_path: Path | str) -> str:
    p = Path(db_path)
    try:
        st = p.stat()
        return f"{p.resolve().as_posix().lower()}|{st.st_dev}:{st.st_ino}"
    except OSError:
        return p.resolve().as_posix().lower()


def _ensure_metrics_schema_in_tx(conn: sqlite3.Connection, db_key: str = "") -> bool:
    """Ensure metrics tables exist once per db_key; returns True if DDL was skipped via cache."""
    key = str(db_key or "")
    if key:
        with _METRICS_SCHEMA_LOCK:
            if key in _METRICS_SCHEMA_READY:
                return True
    for stmt in _METRICS_SCHEMA_STATEMENTS:
        conn.execute(stmt)
    if key:
        with _METRICS_SCHEMA_LOCK:
            if len(_METRICS_SCHEMA_READY) >= 512:
                _METRICS_SCHEMA_READY.clear()
            _METRICS_SCHEMA_READY.add(key)
    return False


def _invalidate_metrics_schema_key(db_key: str) -> None:
    key = str(db_key or "")
    if key:
        with _METRICS_SCHEMA_LOCK:
            _METRICS_SCHEMA_READY.discard(key)


def resolve_metrics_profile(config: Any = None) -> str:
    """Resolve active metrics profile from env override or ConvMeshConfig."""
    env_raw = os.environ.get("CONV_MESH_METRICS_PROFILE", "").strip().lower()
    if env_raw in VALID_METRICS_PROFILES:
        return env_raw
    cfg_raw = str(getattr(config, "metrics_profile", DEFAULT_METRICS_PROFILE) or DEFAULT_METRICS_PROFILE).strip().lower()
    return cfg_raw if cfg_raw in VALID_METRICS_PROFILES else DEFAULT_METRICS_PROFILE


def _to_ro_uri(db_path: Path) -> str:
    posix_str = db_path.resolve().as_posix()
    encoded = quote(posix_str, safe="/:")
    if not encoded.startswith("/"):
        encoded = "/" + encoded
    return f"file:{encoded}?mode=ro"


def _open_rw(db_path: Path, *, ensure_schema: bool = True) -> sqlite3.Connection:
    db_path.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(str(db_path), timeout=3.0, isolation_level=None)
    conn.execute("PRAGMA busy_timeout=3000;")
    mode_row = conn.execute("PRAGMA journal_mode;").fetchone()
    if not mode_row or str(mode_row[0]).strip().lower() != "wal":
        conn.execute("PRAGMA journal_mode=WAL;")
    conn.execute("PRAGMA synchronous=NORMAL;")
    conn.execute("BEGIN IMMEDIATE")
    if ensure_schema:
        for stmt in _METRICS_SCHEMA_STATEMENTS:
            conn.execute(stmt)
    return conn


def _open_ro(db_path: Path) -> Optional[sqlite3.Connection]:
    if not db_path.is_file():
        return None
    conn = sqlite3.connect(_to_ro_uri(db_path), uri=True, timeout=1.5)
    conn.row_factory = sqlite3.Row
    return conn


def _finite_float(val: Any, default: float = 0.0) -> float:
    if isinstance(val, bool) or val is None:
        return default
    try:
        fv = float(val)
        return fv if math.isfinite(fv) else default
    except (TypeError, ValueError):
        return default


def _percentile(values: Sequence[float], q: float) -> Optional[float]:
    clean = sorted(_finite_float(v) for v in values if math.isfinite(_finite_float(v, float("nan"))))
    if not clean:
        return None
    idx = min(len(clean) - 1, max(0, int(round((len(clean) - 1) * q))))
    return round(clean[idx], 3)


def _execute_counter_upserts_in_tx(
    conn: sqlite3.Connection,
    updates: Mapping[str, float],
    max_updates: Optional[Mapping[str, float]],
    min_updates: Optional[Mapping[str, float]],
    ts: int,
) -> None:
    for key, delta in updates.items():
        clean_k = str(key or "").strip()
        d_val = _finite_float(delta, 0.0)
        if not clean_k or d_val == 0.0:
            continue
        conn.execute(
            """
            INSERT INTO mesh_metric_counters (metric_key, value_num, updated_ns)
            VALUES (?, ?, ?)
            ON CONFLICT(metric_key) DO UPDATE SET
                value_num = value_num + excluded.value_num,
                updated_ns = excluded.updated_ns
            """,
            (clean_k, d_val, ts),
        )
    if max_updates:
        for key, raw_v in max_updates.items():
            clean_k = str(key or "").strip()
            v = _finite_float(raw_v, float("nan"))
            if not clean_k or not math.isfinite(v):
                continue
            conn.execute(
                """
                INSERT INTO mesh_metric_counters (metric_key, value_num, updated_ns)
                VALUES (?, ?, ?)
                ON CONFLICT(metric_key) DO UPDATE SET
                    value_num = MAX(value_num, excluded.value_num),
                    updated_ns = excluded.updated_ns
                """,
                (clean_k, v, ts),
            )
    if min_updates:
        for key, raw_v in min_updates.items():
            clean_k = str(key or "").strip()
            v = _finite_float(raw_v, float("nan"))
            if not clean_k or not math.isfinite(v) or v <= 0.0:
                continue
            conn.execute(
                """
                INSERT INTO mesh_metric_counters (metric_key, value_num, updated_ns)
                VALUES (?, ?, ?)
                ON CONFLICT(metric_key) DO UPDATE SET
                    value_num = MIN(value_num, excluded.value_num),
                    updated_ns = excluded.updated_ns
                """,
                (clean_k, v, ts),
            )


def record_counters_in_tx(
    conn: sqlite3.Connection,
    updates: Mapping[str, float],
    *,
    max_updates: Optional[Mapping[str, float]] = None,
    min_updates: Optional[Mapping[str, float]] = None,
    now_ns: Optional[int] = None,
    db_key: str = "",
) -> bool:
    """Upsert counter and min/max gauge keys inside a caller's already-open transaction."""
    if not updates and not max_updates and not min_updates:
        return True
    ts = int(now_ns if now_ns is not None else time.time_ns())
    key = str(db_key or "")
    try:
        was_cached = _ensure_metrics_schema_in_tx(conn, key)
        try:
            _execute_counter_upserts_in_tx(conn, updates, max_updates, min_updates, ts)
        except sqlite3.OperationalError as exc:
            _invalidate_metrics_schema_key(key)
            err_msg = str(exc).lower()
            if was_cached and ("no such table" in err_msg or "no such column" in err_msg):
                _ensure_metrics_schema_in_tx(conn, key)
                _execute_counter_upserts_in_tx(conn, updates, max_updates, min_updates, ts)
            else:
                return False
        return True
    except sqlite3.OperationalError:
        _invalidate_metrics_schema_key(key)
        return False
    except Exception:
        return False


def record_counters_batch(
    db_path: Path | str,
    updates: Mapping[str, float],
    *,
    max_updates: Optional[Mapping[str, float]] = None,
    min_updates: Optional[Mapping[str, float]] = None,
    now_ns: Optional[int] = None,
) -> bool:
    """Atomically increment counter keys and update min/max gauge keys."""
    if not updates and not max_updates and not min_updates:
        return True
    target = Path(db_path)
    ts = int(now_ns if now_ns is not None else time.time_ns())
    conn: Optional[sqlite3.Connection] = None
    try:
        conn = _open_rw(target, ensure_schema=False)
        ok = record_counters_in_tx(
            conn,
            updates,
            max_updates=max_updates,
            min_updates=min_updates,
            now_ns=ts,
            db_key=_make_metrics_db_key(target),
        )
        if not ok:
            if conn.in_transaction:
                conn.execute("ROLLBACK")
            return False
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


def record_counter(db_path: Path | str, metric_key: str, delta: float = 1.0) -> bool:
    return record_counters_batch(db_path, {metric_key: delta})


def record_hotspot(
    db_path: Path | str,
    resource_key: str,
    *,
    collision: int = 0,
    occ_block: int = 0,
    symbol_overlap: int = 0,
    now_ns: Optional[int] = None,
) -> bool:
    """Increment contention counts for a specific repository file path."""
    clean_res = str(resource_key or "").strip()[:240]
    if not clean_res or (collision <= 0 and occ_block <= 0 and symbol_overlap <= 0):
        return True
    target = Path(db_path)
    ts = int(now_ns if now_ns is not None else time.time_ns())
    conn: Optional[sqlite3.Connection] = None
    try:
        conn = _open_rw(target)
        conn.execute(
            """
            INSERT INTO mesh_metric_hotspots (
                resource_key, collisions, occ_blocks, symbol_overlaps, last_seen_ns
            ) VALUES (?, ?, ?, ?, ?)
            ON CONFLICT(resource_key) DO UPDATE SET
                collisions = collisions + excluded.collisions,
                occ_blocks = occ_blocks + excluded.occ_blocks,
                symbol_overlaps = symbol_overlaps + excluded.symbol_overlaps,
                last_seen_ns = excluded.last_seen_ns
            """,
            (clean_res, max(0, int(collision)), max(0, int(occ_block)), max(0, int(symbol_overlap)), ts),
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


def record_latency_sample(
    db_path: Path | str,
    metric_kind: str,
    value_ms: float,
    *,
    ring_size: int = DEFAULT_LATENCY_RING_SIZE,
    now_ns: Optional[int] = None,
) -> bool:
    """Append a bounded rolling latency sample (milliseconds) for P50/P95 tracking."""
    clean_kind = str(metric_kind or "").strip()[:64]
    val = _finite_float(value_ms, float("nan"))
    if not clean_kind or not math.isfinite(val) or val < 0.0:
        return False
    cap = max(16, min(2048, int(ring_size or DEFAULT_LATENCY_RING_SIZE)))
    target = Path(db_path)
    ts = int(now_ns if now_ns is not None else time.time_ns())
    conn: Optional[sqlite3.Connection] = None
    try:
        conn = _open_rw(target)
        conn.execute(
            "INSERT INTO mesh_metric_samples (metric_kind, value_ms, recorded_ns) VALUES (?, ?, ?)",
            (clean_kind, round(val, 4), ts),
        )
        # Keep only the most recent `cap` samples for this kind
        conn.execute(
            """
            DELETE FROM mesh_metric_samples
             WHERE metric_kind = ?
               AND sample_id NOT IN (
                   SELECT sample_id
                     FROM mesh_metric_samples
                    WHERE metric_kind = ?
                    ORDER BY sample_id DESC
                    LIMIT ?
               )
            """,
            (clean_kind, clean_kind, cap),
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


def reset_metrics(db_path: Path | str) -> Dict[str, Any]:
    """Reset recorded metric counters, hotspot leaderboard, and latency samples."""
    target = Path(db_path)
    if not target.is_file():
        return {"ok": True, "cleared": False, "reason": "DB_NOT_FOUND"}
    conn: Optional[sqlite3.Connection] = None
    try:
        conn = _open_rw(target)
        c_del = conn.execute("DELETE FROM mesh_metric_counters").rowcount
        h_del = conn.execute("DELETE FROM mesh_metric_hotspots").rowcount
        s_del = conn.execute("DELETE FROM mesh_metric_samples").rowcount
        conn.execute("COMMIT")
        return {
            "ok": True,
            "cleared": True,
            "counters_cleared": int(c_del or 0),
            "hotspots_cleared": int(h_del or 0),
            "samples_cleared": int(s_del or 0),
        }
    except Exception as exc:
        if conn is not None and conn.in_transaction:
            try:
                conn.execute("ROLLBACK")
            except Exception:
                pass
        return {"ok": False, "cleared": False, "error": str(exc)}
    finally:
        if conn is not None:
            try:
                conn.close()
            except Exception:
                pass


def compute_optimization_metrics(
    db_path: Optional[Path | str],
    *,
    snapshot: Optional[Mapping[str, Any]] = None,
    top_n: int = DEFAULT_TOP_HOTSPOTS,
    profile: str = DEFAULT_METRICS_PROFILE,
    untrusted_ignored_keys: int = 0,
    table_prefix: str = "mesh_",
) -> Dict[str, Any]:
    """Compute all 6 universal optimization metric families read-only (?mode=ro)."""
    counters: Dict[str, float] = {}
    hotspots: List[Dict[str, Any]] = []
    samples_by_kind: Dict[str, List[float]] = {}
    mailbox_rtts_ms: List[float] = []
    mailbox_open_cnt = 0
    mailbox_answered_cnt = 0
    merge_merged = 0
    merge_conflicts = 0
    merge_gate_failed = 0
    merge_elapsed_samples: List[float] = []

    eff_top = max(1, min(50, int(top_n or DEFAULT_TOP_HOTSPOTS)))
    eff_db = Path(db_path) if db_path is not None else None
    mq_tbl = f"{str(table_prefix or 'mesh_').strip() or 'mesh_'}merge_queue"

    if eff_db is not None and eff_db.is_file():
        ro_conn: Optional[sqlite3.Connection] = None
        try:
            ro_conn = _open_ro(eff_db)
            if ro_conn is not None:
                tables = {
                    str(r[0])
                    for r in ro_conn.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall()
                }
                if "mesh_metric_counters" in tables:
                    for row in ro_conn.execute("SELECT metric_key, value_num FROM mesh_metric_counters").fetchall():
                        counters[str(row["metric_key"])] = _finite_float(row["value_num"], 0.0)
                if "mesh_metric_hotspots" in tables:
                    h_rows = ro_conn.execute(
                        """
                        SELECT resource_key, collisions, occ_blocks, symbol_overlaps, last_seen_ns
                          FROM mesh_metric_hotspots
                         ORDER BY (occ_blocks * 3 + symbol_overlaps * 2 + collisions) DESC, last_seen_ns DESC
                         LIMIT ?
                        """,
                        (eff_top,),
                    ).fetchall()
                    for hr in h_rows:
                        c_val = int(hr["collisions"] or 0)
                        o_val = int(hr["occ_blocks"] or 0)
                        s_val = int(hr["symbol_overlaps"] or 0)
                        hotspots.append(
                            {
                                "resource_key": str(hr["resource_key"]),
                                "collisions": c_val,
                                "occ_blocks": o_val,
                                "symbol_overlaps": s_val,
                                "total_events": c_val + o_val + s_val,
                            }
                        )
                if "mesh_metric_samples" in tables:
                    for sr in ro_conn.execute(
                        "SELECT metric_kind, value_ms FROM mesh_metric_samples ORDER BY sample_id ASC"
                    ).fetchall():
                        kind = str(sr["metric_kind"] or "")
                        val = _finite_float(sr["value_ms"], float("nan"))
                        if kind and math.isfinite(val):
                            samples_by_kind.setdefault(kind, []).append(val)
                if "mesh_mailbox" in tables:
                    for mr in ro_conn.execute(
                        "SELECT status, created_ns, answered_ns FROM mesh_mailbox"
                    ).fetchall():
                        st = str(mr["status"] or "").upper()
                        if st == "OPEN":
                            mailbox_open_cnt += 1
                        elif st == "ANSWERED":
                            mailbox_answered_cnt += 1
                            c_ns = int(mr["created_ns"] or 0)
                            a_ns = int(mr["answered_ns"] or 0)
                            if c_ns > 0 and a_ns >= c_ns:
                                mailbox_rtts_ms.append((a_ns - c_ns) / 1e6)
                if mq_tbl in tables:
                    for qr in ro_conn.execute(
                        f"SELECT status, created_ns, updated_ns FROM {mq_tbl}"
                    ).fetchall():
                        st = str(qr["status"] or "").upper()
                        if st == "MERGED":
                            merge_merged += 1
                        elif st == "CONFLICT":
                            merge_conflicts += 1
                        elif st == "GATE_FAILED":
                            merge_gate_failed += 1
                        c_ns = int(qr["created_ns"] or 0)
                        u_ns = int(qr["updated_ns"] or 0)
                        if c_ns > 0 and u_ns >= c_ns:
                            merge_elapsed_samples.append((u_ns - c_ns) / 1e6)
        except Exception:
            pass
        finally:
            if ro_conn is not None:
                try:
                    ro_conn.close()
                except Exception:
                    pass

    # Merge snapshot counts when provided (works even before DB write occurs)
    snap = snapshot if isinstance(snapshot, Mapping) else {}
    snap_wt = int(snap.get("worktrees_linked", 0) or 0)
    snap_peers = int(snap.get("peers_active", 0) or 0)
    if not (merge_merged or merge_conflicts or merge_gate_failed):
        merge_merged = int(snap.get("merge_queue_merged", 0) or 0)
        merge_conflicts = int(snap.get("merge_queue_conflicts", 0) or 0)
        merge_gate_failed = int(snap.get("merge_queue_gate_failed", 0) or 0)
    if not (mailbox_open_cnt or mailbox_answered_cnt):
        mailbox_open_cnt = int(snap.get("mailbox_open", 0) or 0)
        mailbox_answered_cnt = int(snap.get("mailbox_answered", 0) or 0)

    def _ci(key: str) -> int:
        return max(0, int(round(counters.get(key, 0.0))))

    mutated_turns = _ci("turns_with_context_mutation")
    ctx_chars = _ci("hook_ctx_chars_injected")
    slot_claims = _ci("slot_claims_total")
    slot_denials = _ci("slot_denials_total")
    occ_blocks = _ci("manifest_occ_blocks")
    adv_collisions = _ci("advisory_collisions")
    sym_overlaps = _ci("symbol_overlaps")
    sym_disjoints = _ci("symbol_disjoints")
    tainted_events = _ci("tainted_events_total")
    tainted_blocked = _ci("tainted_cascades_blocked")
    stale_reaped = _ci("stale_pids_reaped")
    live_pid_blocks = _ci("live_pid_blocks_total")
    mb_wakeups = _ci("mailbox_wakeups")
    recorded_turns = _ci("turns_observed")

    total_merges = merge_merged + merge_conflicts + merge_gate_failed
    merge_pass_pct = round((100.0 * merge_merged / total_merges), 1) if total_merges > 0 else 100.0
    verify_denom = merge_merged + merge_gate_failed
    verify_pass_pct = round((100.0 * merge_merged / verify_denom), 1) if verify_denom > 0 else 100.0

    inferred_turns = max(
        recorded_turns,
        mutated_turns + slot_claims + total_merges + int(snap.get("advisory_files_active", 0) or 0),
    )
    if inferred_turns > 0:
        preserved_pct = round(max(0.0, min(100.0, 100.0 * (inferred_turns - mutated_turns) / inferred_turns)), 2)
    else:
        preserved_pct = 100.0

    claim_attempts = slot_claims + slot_denials
    contention_pct = round((100.0 * slot_denials / claim_attempts), 2) if claim_attempts > 0 else 0.0

    total_mb = mailbox_open_cnt + mailbox_answered_cnt
    mb_answered_pct = round((100.0 * mailbox_answered_cnt / total_mb), 1) if total_mb > 0 else 100.0

    peak_vram = counters.get("peak_vram_delta_mb")
    min_ram = counters.get("min_ram_avail_mb")
    hook_samples = samples_by_kind.get("hook_pretool_ms", [])
    wait_samples = samples_by_kind.get("slot_wait_ms", [])
    merge_samples = samples_by_kind.get("merge_elapsed_ms", []) or merge_elapsed_samples

    return {
        "ok": True,
        "profile": str(profile or DEFAULT_METRICS_PROFILE),
        "local_only": True,
        "token_kv_cache": {
            "turns_observed": inferred_turns,
            "turns_with_context_mutation": mutated_turns,
            "prefix_preserved_turns_pct": preserved_pct,
            "hook_ctx_chars_injected": ctx_chars,
            "est_injected_tokens": round(ctx_chars / 4.0, 1),
            "estimation_mode": "char_div_4_estimate",
            "mailbox_wakeups": mb_wakeups,
            "conflict_retries_prevented": occ_blocks + tainted_blocked + sym_overlaps,
        },
        "latency_and_queue": {
            "hook_pretool_p50_ms": _percentile(hook_samples, 0.50),
            "hook_pretool_p95_ms": _percentile(hook_samples, 0.95),
            "hook_sample_count": len(hook_samples),
            "slot_wait_p50_ms": _percentile(wait_samples, 0.50),
            "slot_wait_p95_ms": _percentile(wait_samples, 0.95),
            "slot_claims_total": slot_claims,
            "slot_denials_total": slot_denials,
            "contention_ratio_pct": contention_pct,
        },
        "collisions_and_merges": {
            "manifest_occ_blocks": occ_blocks,
            "advisory_collisions": adv_collisions,
            "symbol_overlaps": sym_overlaps,
            "symbol_disjoints": sym_disjoints,
            "merge_total": total_merges,
            "merge_pass_rate_pct": merge_pass_pct,
            "merge_elapsed_p50_ms": _percentile(merge_samples, 0.50),
            "top_hotspots": hotspots,
        },
        "hardware_resilience": {
            "tainted_events_total": tainted_events,
            "tainted_cascades_blocked": tainted_blocked,
            "stale_pids_reaped": stale_reaped,
            "peak_vram_delta_mb": round(float(peak_vram), 2) if peak_vram is not None else None,
            "min_ram_avail_mb": round(float(min_ram), 2) if min_ram is not None else None,
        },
        "parallelism_and_mailbox": {
            "mailbox_open": mailbox_open_cnt,
            "mailbox_answered": mailbox_answered_cnt,
            "mailbox_answered_ratio_pct": mb_answered_pct,
            "mailbox_rtt_p50_ms": _percentile(mailbox_rtts_ms, 0.50),
            "active_worktrees": snap_wt,
            "active_peers": snap_peers,
            "effective_parallelism_hint": max(1, snap_wt + (1 if snap_peers > 0 else 0)),
        },
        "trust_and_safety": {
            "untrusted_ignored_keys": max(0, int(untrusted_ignored_keys or 0)),
            "live_pid_blocks_total": live_pid_blocks,
            "verify_gate_pass_rate_pct": verify_pass_pct,
        },
    }


def format_metrics_markdown(report: Mapping[str, Any]) -> str:
    """Format the 6 optimization metric families as a concise Markdown table."""
    tk = report.get("token_kv_cache", {})
    lq = report.get("latency_and_queue", {})
    cm = report.get("collisions_and_merges", {})
    hw = report.get("hardware_resilience", {})
    pm = report.get("parallelism_and_mailbox", {})
    ts = report.get("trust_and_safety", {})

    def _fmt_ms(v: Any) -> str:
        return f"{v} ms" if v is not None else "n/a (profile=full)"

    lines = [
        f"### conv-mesh Optimization Metrics (profile=`{report.get('profile', 'minimal')}`, local-only)",
        "",
        (
            f"> Summary: `{tk.get('prefix_preserved_turns_pct', 100.0)}%` prefix-preserved turns | "
            f"`{cm.get('manifest_occ_blocks', 0)}` lockfile OCC blocks | "
            f"`{hw.get('tainted_cascades_blocked', 0)}` taint cascades blocked | "
            f"`{hw.get('stale_pids_reaped', 0)}` stale PIDs reaped"
        ),
        "",
        "| Metric Family | Key Indicators |",
        "| :--- | :--- |",
        (
            f"| 1. Token & KV-Cache | Prefix preserved: `{tk.get('prefix_preserved_turns_pct', 100.0)}%` "
            f"| Est. injected tokens: `{tk.get('est_injected_tokens', 0.0)}` (`char/4` est.) "
            f"| Retries prevented: `{tk.get('conflict_retries_prevented', 0)}` |"
        ),
        (
            f"| 2. Latency & Queue | Hook P50/P95: `{_fmt_ms(lq.get('hook_pretool_p50_ms'))}` / "
            f"`{_fmt_ms(lq.get('hook_pretool_p95_ms'))}` "
            f"| Contention: `{lq.get('contention_ratio_pct', 0.0)}%` "
            f"(`{lq.get('slot_denials_total', 0)}` denials / `{lq.get('slot_claims_total', 0)}` claims) |"
        ),
        (
            f"| 3. Collisions & Merges | OCC blocks: `{cm.get('manifest_occ_blocks', 0)}` "
            f"| Advisory collisions: `{cm.get('advisory_collisions', 0)}` "
            f"| Symbol overlaps/disjoints: `{cm.get('symbol_overlaps', 0)}` / `{cm.get('symbol_disjoints', 0)}` "
            f"| Merge pass: `{cm.get('merge_pass_rate_pct', 100.0)}%` |"
        ),
        (
            f"| 4. Hardware Resilience | Tainted events: `{hw.get('tainted_events_total', 0)}` "
            f"| Cascades blocked: `{hw.get('tainted_cascades_blocked', 0)}` "
            f"| Stale PIDs reaped: `{hw.get('stale_pids_reaped', 0)}` |"
        ),
        (
            f"| 5. Parallelism & Mailbox | Mailbox answered: `{pm.get('mailbox_answered_ratio_pct', 100.0)}%` "
            f"| RTT P50: `{_fmt_ms(pm.get('mailbox_rtt_p50_ms'))}` "
            f"| Linked worktrees: `{pm.get('active_worktrees', 0)}` |"
        ),
        (
            f"| 6. Trust & Safety | Untrusted keys ignored: `{ts.get('untrusted_ignored_keys', 0)}` "
            f"| Live-PID blocks: `{ts.get('live_pid_blocks_total', 0)}` "
            f"| Verify gate pass: `{ts.get('verify_gate_pass_rate_pct', 100.0)}%` |"
        ),
    ]
    hotspots = cm.get("top_hotspots") or []
    if hotspots:
        lines.extend(["", "#### Top Colliding Files", "", "| File | OCC Blocks | Symbol Overlaps | Advisory Collisions |", "| :--- | ---: | ---: | ---: |"])
        for h in hotspots[:10]:
            lines.append(
                f"| `{h['resource_key']}` | {h['occ_blocks']} | {h['symbol_overlaps']} | {h['collisions']} |"
            )
    return "\n".join(lines) + "\n"


def format_metrics_prometheus(report: Mapping[str, Any]) -> str:
    """Format optimization metrics in standard Prometheus text exposition format (pure stdlib)."""
    tk = report.get("token_kv_cache", {})
    lq = report.get("latency_and_queue", {})
    cm = report.get("collisions_and_merges", {})
    hw = report.get("hardware_resilience", {})
    pm = report.get("parallelism_and_mailbox", {})
    ts = report.get("trust_and_safety", {})

    entries: List[Tuple[str, str, str, Any]] = [
        ("conv_mesh_prefix_preserved_turns_pct", "gauge", "Percent of observed turns without hook context mutation.", tk.get("prefix_preserved_turns_pct", 100.0)),
        ("conv_mesh_hook_ctx_chars_injected_total", "counter", "Total characters injected via hook additionalContext.", tk.get("hook_ctx_chars_injected", 0)),
        ("conv_mesh_est_injected_tokens_total", "counter", "Estimated injected hook tokens (chars / 4).", tk.get("est_injected_tokens", 0.0)),
        ("conv_mesh_conflict_retries_prevented_total", "counter", "Total lockfile OCC, taint, and symbol overlap conflicts prevented.", tk.get("conflict_retries_prevented", 0)),
        ("conv_mesh_slot_claims_total", "counter", "Total compute slot claims recorded.", lq.get("slot_claims_total", 0)),
        ("conv_mesh_slot_denials_total", "counter", "Total compute slot denials recorded.", lq.get("slot_denials_total", 0)),
        ("conv_mesh_slot_contention_ratio_pct", "gauge", "Percentage of slot attempts denied due to contention.", lq.get("contention_ratio_pct", 0.0)),
        ("conv_mesh_manifest_occ_blocks_total", "counter", "Total lockfile SHA-256 OCC blocks.", cm.get("manifest_occ_blocks", 0)),
        ("conv_mesh_advisory_collisions_total", "counter", "Total advisory file edit collisions detected.", cm.get("advisory_collisions", 0)),
        ("conv_mesh_symbol_overlaps_total", "counter", "Total overlapping AST symbol edits detected.", cm.get("symbol_overlaps", 0)),
        ("conv_mesh_symbol_disjoints_total", "counter", "Total disjoint-symbol shared-file edits detected.", cm.get("symbol_disjoints", 0)),
        ("conv_mesh_merge_pass_rate_pct", "gauge", "Percentage of serialized worktree merges passing.", cm.get("merge_pass_rate_pct", 100.0)),
        ("conv_mesh_tainted_events_total", "counter", "Total TAINTED_RECOVERY fault transitions.", hw.get("tainted_events_total", 0)),
        ("conv_mesh_tainted_cascades_blocked_total", "counter", "Total cascading claims blocked while slot tainted.", hw.get("tainted_cascades_blocked", 0)),
        ("conv_mesh_stale_pids_reaped_total", "counter", "Total dead-PID slot leases automatically reaped.", hw.get("stale_pids_reaped", 0)),
        ("conv_mesh_mailbox_answered_ratio_pct", "gauge", "Percentage of peer mailbox asks answered.", pm.get("mailbox_answered_ratio_pct", 100.0)),
        ("conv_mesh_untrusted_ignored_keys", "gauge", "Count of untrusted Tier-B config keys ignored.", ts.get("untrusted_ignored_keys", 0)),
        ("conv_mesh_live_pid_blocks_total", "counter", "Total foreign live-PID release attempts blocked.", ts.get("live_pid_blocks_total", 0)),
    ]
    if lq.get("hook_pretool_p50_ms") is not None:
        entries.append(("conv_mesh_hook_pretool_p50_ms", "gauge", "Hook PreToolUse P50 latency in ms.", lq["hook_pretool_p50_ms"]))
    if lq.get("hook_pretool_p95_ms") is not None:
        entries.append(("conv_mesh_hook_pretool_p95_ms", "gauge", "Hook PreToolUse P95 latency in ms.", lq["hook_pretool_p95_ms"]))

    lines: List[str] = []
    for name, mtype, help_txt, val in entries:
        num = _finite_float(val, 0.0)
        lines.append(f"# HELP {name} {help_txt}")
        lines.append(f"# TYPE {name} {mtype}")
        lines.append(f"{name} {num}")
    return "\n".join(lines) + "\n"


def format_metrics_otel_json(report: Mapping[str, Any], *, service_version: str = "") -> Dict[str, Any]:
    """Build an OpenTelemetry OTLP/JSON resourceMetrics envelope using pure stdlib."""
    if not service_version:
        from conv_mesh import __version__ as _pkg_ver

        service_version = str(_pkg_ver)
    now_ns_str = str(time.time_ns())
    tk = report.get("token_kv_cache", {})
    lq = report.get("latency_and_queue", {})
    cm = report.get("collisions_and_merges", {})
    hw = report.get("hardware_resilience", {})
    pm = report.get("parallelism_and_mailbox", {})
    ts = report.get("trust_and_safety", {})

    def _gauge(name: str, unit: str, val: Any) -> Dict[str, Any]:
        return {
            "name": name,
            "unit": unit,
            "gauge": {
                "dataPoints": [
                    {
                        "timeUnixNano": now_ns_str,
                        "asDouble": _finite_float(val, 0.0),
                    }
                ]
            },
        }

    def _sum(name: str, unit: str, val: Any) -> Dict[str, Any]:
        return {
            "name": name,
            "unit": unit,
            "sum": {
                "aggregationTemporality": 2,
                "isMonotonic": True,
                "dataPoints": [
                    {
                        "timeUnixNano": now_ns_str,
                        "asDouble": _finite_float(val, 0.0),
                    }
                ],
            },
        }

    metrics_list: List[Dict[str, Any]] = [
        _gauge("conv_mesh.kv_cache.prefix_preserved_pct", "%", tk.get("prefix_preserved_turns_pct", 100.0)),
        _sum("conv_mesh.kv_cache.est_injected_tokens", "{token}", tk.get("est_injected_tokens", 0.0)),
        _sum("conv_mesh.conflicts.retries_prevented", "{event}", tk.get("conflict_retries_prevented", 0)),
        _sum("conv_mesh.slots.claims", "{claim}", lq.get("slot_claims_total", 0)),
        _sum("conv_mesh.slots.denials", "{denial}", lq.get("slot_denials_total", 0)),
        _sum("conv_mesh.files.occ_blocks", "{block}", cm.get("manifest_occ_blocks", 0)),
        _sum("conv_mesh.files.advisory_collisions", "{collision}", cm.get("advisory_collisions", 0)),
        _sum("conv_mesh.files.symbol_overlaps", "{overlap}", cm.get("symbol_overlaps", 0)),
        _gauge("conv_mesh.merge_queue.pass_rate_pct", "%", cm.get("merge_pass_rate_pct", 100.0)),
        _sum("conv_mesh.hardware.tainted_cascades_blocked", "{block}", hw.get("tainted_cascades_blocked", 0)),
        _sum("conv_mesh.hardware.stale_pids_reaped", "{pid}", hw.get("stale_pids_reaped", 0)),
        _gauge("conv_mesh.mailbox.answered_ratio_pct", "%", pm.get("mailbox_answered_ratio_pct", 100.0)),
        _sum("conv_mesh.safety.live_pid_blocks", "{block}", ts.get("live_pid_blocks_total", 0)),
    ]
    if lq.get("hook_pretool_p50_ms") is not None:
        metrics_list.append(_gauge("conv_mesh.hooks.pretool_p50", "ms", lq["hook_pretool_p50_ms"]))
    if lq.get("hook_pretool_p95_ms") is not None:
        metrics_list.append(_gauge("conv_mesh.hooks.pretool_p95", "ms", lq["hook_pretool_p95_ms"]))

    return {
        "resourceMetrics": [
            {
                "resource": {
                    "attributes": [
                        {"key": "service.name", "value": {"stringValue": "conv-mesh"}},
                        {"key": "service.version", "value": {"stringValue": str(service_version)}},
                        {"key": "conv_mesh.metrics.profile", "value": {"stringValue": str(report.get("profile", "minimal"))}},
                    ]
                },
                "scopeMetrics": [
                    {
                        "scope": {"name": "conv_mesh.metrics", "version": str(service_version)},
                        "metrics": metrics_list,
                    }
                ],
            }
        ]
    }
